// Copyright 2026 J3nna Technologies, LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied. See the License for the specific language governing
// permissions and limitations under the License.

package agentkit

// Enroll is the agent-side of the console's enrollment flow. An agent calls it to register with the
// authority and obtain (a) its console-signed grant and (b) the authority root public key — everything
// needed to join the mesh under authorized discovery. The operator approves the request in the console
// (matching the out-of-band code), then this returns and the agent Opens with the same identity file.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/J3nnaAI/mesh/jip"
)

// Enroll registers with the console at consoleURL and BLOCKS until an operator approves (or ctx ends),
// returning the issued grant + the authority root pubkey. Pass them as Options.Grant +
// Options.AuthorityRoot (with the SAME identityFile) to Open under authorized discovery. onOOB receives
// the out-of-band code to display so the operator can confirm it; nil = no callback.
func Enroll(ctx context.Context, consoleURL, clientName, identityFile string, tier int, onOOB func(string)) (*jip.Grant, []byte, error) {
	id, pub, err := jip.EnsureIdentity(identityFile)
	if err != nil {
		return nil, nil, fmt.Errorf("identity: %w", err)
	}
	base := strings.TrimRight(consoleURL, "/")
	hc := &http.Client{Timeout: 15 * time.Second, Transport: InsecureLoopbackTransport()}

	// The console may not be reachable yet — under an orchestrator (Docker Compose / Kubernetes) the
	// console and this agent can start concurrently with no ordering guarantee. Retry the initial contact
	// with backoff until it succeeds or ctx ends, instead of failing fast (which would crash-loop the pod).
	root, err := retry(ctx, "fetch authority root", func() ([]byte, error) { return fetchRoot(ctx, hc, base) })
	if err != nil {
		return nil, nil, err
	}

	reqBody, _ := json.Marshal(map[string]any{
		"kind": "agent", "client_name": clientName, "subject": string(id),
		"public_key": base64.StdEncoding.EncodeToString(pub), "tier": tier,
	})
	var sub struct {
		RequestID string `json:"request_id"`
		Oob       string `json:"oob"`
	}
	if _, err := retry(ctx, "submit enrollment", func() ([]byte, error) {
		return nil, doJSON(ctx, hc, http.MethodPost, base+"/enroll", reqBody, &sub)
	}); err != nil {
		return nil, nil, err
	}
	if sub.RequestID == "" {
		return nil, nil, fmt.Errorf("enrollment: no request id returned")
	}
	if onOOB != nil {
		onOOB(sub.Oob)
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		var st struct {
			Status string     `json:"status"`
			Grant  *jip.Grant `json:"grant"`
		}
		if err := doJSON(ctx, hc, http.MethodGet, base+"/enroll/"+sub.RequestID, nil, &st); err == nil {
			switch st.Status {
			case "approved":
				if st.Grant == nil {
					return nil, nil, fmt.Errorf("approved but no grant returned")
				}
				return st.Grant, root, nil
			case "denied":
				return nil, nil, fmt.Errorf("enrollment denied by operator")
			}
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-tick.C:
		}
	}
}

// retry runs fn with a fixed backoff until it succeeds or ctx ends — used for the initial console
// contact so an agent started before the console is reachable waits for it instead of crashing.
func retry(ctx context.Context, what string, fn func() ([]byte, error)) ([]byte, error) {
	const backoff = 2 * time.Second
	for {
		out, err := fn()
		if err == nil {
			return out, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%s: %w (last error: %v)", what, ctx.Err(), err)
		case <-time.After(backoff):
		}
	}
}

func fetchRoot(ctx context.Context, hc *http.Client, base string) ([]byte, error) {
	var a struct {
		RootPublicKey string `json:"root_public_key"`
	}
	if err := doJSON(ctx, hc, http.MethodGet, base+"/authority", nil, &a); err != nil {
		return nil, err
	}
	root, err := base64.StdEncoding.DecodeString(a.RootPublicKey)
	if err != nil || len(root) == 0 {
		return nil, fmt.Errorf("bad authority root key")
	}
	return root, nil
}

func doJSON(ctx context.Context, hc *http.Client, method, url string, body []byte, out any) error {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("%s %s: %d: %s", method, url, resp.StatusCode, string(raw))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// EnrollSecure is THE secure enrollment entrypoint (the secure-by-default path): it generates the node's TLS
// leaf keypair, asks the console to issue an identity-bound leaf at approval, and returns ready-to-use
// *jip.SecureOptions. Pass them straight to Open(Secure:) — the agent writes ZERO security code. The leaf
// PRIVATE key never leaves the agent (only the pubkey is sent). Returns (grant, root-pubkey-for-grants,
// secureOptions, err).
//
// It is also RESTART-SAFE by default, transparently: the first run blocks on operator approval, and every
// restart after that re-establishes approval-free (last-known-trust — see enrollWithLastKnownTrust). The
// author does nothing to get this; there is no second function to remember and no flag to set. Run KeepFresh
// alongside Open as usual.
func EnrollSecure(ctx context.Context, consoleURL, clientName, identityFile string, tier int, onOOB func(string)) (*jip.Grant, []byte, *jip.SecureOptions, error) {
	// Restart-safety is the DEFAULT, by design — the author calls this one entrypoint and never thinks about
	// it. The credential bundle is cached beside the identity file the author already provides (see
	// defaultCredsFile); the FIRST run blocks on the operator approving the OOB, and every restart after that
	// re-establishes approval-free via last-known-trust re-enrollment (no human in the loop, no pile-up of
	// enrollment entries). A revoked identity is correctly forced back to approval. This is what "secure ⟺
	// frictionless" means: zero security code AND zero restart ceremony at the call site.
	return enrollWithLastKnownTrust(ctx, consoleURL, clientName, identityFile, defaultCredsFile(identityFile), tier, onOOB)
}

// secureMaterials is everything the OOB enrollment yields, in PERSISTABLE form (raw key + DERs, not the
// parsed *SecureOptions whose CertPool can't be turned back into the root DER). LoadOrReEnrollSecure writes
// these to a credential bundle so a restart resumes on last-known trust instead of a fresh operator approval.
type secureMaterials struct {
	grant       *jip.Grant
	root        []byte // authority root PUBKEY (for grants)
	leafPriv    ed25519.PrivateKey
	leafCertDER []byte
	interDER    []byte
	rootCertDER []byte // authority root CERT (TLS trust anchor)
}

// enrollSecureRaw runs the operator-approved secure enrollment and returns the raw materials. EnrollSecure
// wraps it into *SecureOptions; the persistence path keeps the raw form so it can be serialized + re-loaded.
func enrollSecureRaw(ctx context.Context, consoleURL, clientName, identityFile string, tier int, onOOB func(string)) (*secureMaterials, error) {
	// Load identity ONCE → id, pub, and a matching proof-of-possession. (Loading twice diverges when the
	// identity file is unreadable/unpersistable, breaking the PoP — see jip.EnrollIdentity.)
	id, pub, pop, err := jip.EnrollIdentity(identityFile)
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	leafPub, leafPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(consoleURL, "/")
	hc := &http.Client{Timeout: 15 * time.Second, Transport: InsecureLoopbackTransport()}

	root, err := retry(ctx, "fetch authority root", func() ([]byte, error) { return fetchRoot(ctx, hc, base) })
	if err != nil {
		return nil, err
	}
	reqBody, _ := json.Marshal(map[string]any{
		"kind": "agent", "client_name": clientName, "subject": string(id),
		"public_key":      base64.StdEncoding.EncodeToString(pub),
		"leaf_public_key": base64.StdEncoding.EncodeToString(leafPub),
		"pop":             base64.StdEncoding.EncodeToString(pop), "tier": tier,
	})
	var sub struct {
		RequestID string `json:"request_id"`
		Oob       string `json:"oob"`
	}
	if _, err := retry(ctx, "submit enrollment", func() ([]byte, error) {
		return nil, doJSON(ctx, hc, http.MethodPost, base+"/enroll", reqBody, &sub)
	}); err != nil {
		return nil, err
	}
	if sub.RequestID == "" {
		return nil, fmt.Errorf("enrollment: no request id returned")
	}
	if onOOB != nil {
		onOOB(sub.Oob)
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		var st struct {
			Status          string     `json:"status"`
			Grant           *jip.Grant `json:"grant"`
			LeafCertDER     []byte     `json:"leaf_cert_der"`
			IntermediateDER []byte     `json:"intermediate_der"`
			RootCertDER     []byte     `json:"root_cert_der"`
		}
		if err := doJSON(ctx, hc, http.MethodGet, base+"/enroll/"+sub.RequestID, nil, &st); err == nil {
			switch st.Status {
			case "approved":
				if st.Grant == nil {
					return nil, fmt.Errorf("approved but no grant returned")
				}
				return &secureMaterials{
					grant: st.Grant, root: root, leafPriv: leafPriv,
					leafCertDER: st.LeafCertDER, interDER: st.IntermediateDER, rootCertDER: st.RootCertDER,
				}, nil
			case "denied":
				return nil, fmt.Errorf("enrollment denied by operator")
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tick.C:
		}
	}
}

// buildSecureOptions assembles the agent's TLS material from the console's issued leaf + chain. The pool
// anchors ONLY on the served root (never the system store) — the trust anchor for verifying every peer.
func buildSecureOptions(leafKey ed25519.PrivateKey, leafDER, interDER, rootDER []byte) (*jip.SecureOptions, error) {
	if len(leafDER) == 0 || len(rootDER) == 0 {
		return nil, fmt.Errorf("enroll: approved without a TLS leaf — is the console CA enabled?")
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, fmt.Errorf("parse leaf: %w", err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, fmt.Errorf("parse root: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	var inters []*x509.Certificate
	if len(interDER) > 0 {
		if inter, err := x509.ParseCertificate(interDER); err == nil {
			inters = append(inters, inter)
		}
	}
	return &jip.SecureOptions{Leaf: leaf, LeafKey: leafKey, Authority: pool, Intermediates: inters}, nil
}
