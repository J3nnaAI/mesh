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

// Last-known-trust persistence — what makes a SECURE mesh agent systemd-manageable. EnrollSecure blocks on
// an operator approval, which is right for a first join but wrong for a service that restarts: we don't want
// a human in the loop every reboot. LoadOrReEnrollSecure caches the issued credential and, on restart,
// re-establishes approval-free via /renew — the same last-known-trust principle as a running peer riding its
// grant through a console outage (agentkit.KeepFresh) and the monotonic transport latch (jip §G2), extended
// across a process restart and past the grant's short TTL. Revocation still dominates (the console rejects a
// revoked id at /renew), so trust resumes but a deprovisioned agent does not.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/J3nnaAI/mesh/jip"
)

// defaultCredsFile derives where an agent's credential bundle lives from the identity file it already
// provides — beside it, same basename, ".creds" extension (e.g. node.json → node.creds). This is what makes
// restart-safety automatic: EnrollSecure persists here without the author choosing a path or even knowing
// the bundle exists. An empty identity file (ephemeral, in-memory key) yields "" → no persistence (there is
// no stable identity to resume anyway).
func defaultCredsFile(identityFile string) string {
	id := strings.TrimSpace(identityFile)
	if id == "" {
		return ""
	}
	return strings.TrimSuffix(id, filepath.Ext(id)) + ".creds"
}

// credBundle is an agent's persisted last-known-trust credential: the authority-signed grant plus the TLS
// leaf material the console issued at enrollment, cached so a restart resumes instead of re-approving. It
// holds the leaf PRIVATE key, exactly as the identity file holds the node key — both are secrets (written
// 0600). The grant is re-verified against the cached root on load, so a tampered bundle is never trusted.
type credBundle struct {
	Grant       *jip.Grant `json:"grant"`
	Root        []byte     `json:"root"`           // authority root PUBKEY (verifies grants)
	LeafKey     []byte     `json:"leaf_key"`       // the agent's own ed25519 TLS leaf private key
	LeafCertDER []byte     `json:"leaf_cert_der"`  // identity-bound leaf the console issued
	InterDER    []byte     `json:"intermediate_der,omitempty"`
	RootCertDER []byte     `json:"root_cert_der"` // authority root CERT (TLS trust anchor)
}

func saveBundle(path string, m *secureMaterials) error {
	b, err := json.Marshal(credBundle{
		Grant: m.grant, Root: m.root, LeafKey: m.leafPriv,
		LeafCertDER: m.leafCertDER, InterDER: m.interDER, RootCertDER: m.rootCertDER,
	})
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func loadBundle(path string) (*secureMaterials, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c credBundle
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.Grant == nil || len(c.LeafKey) != ed25519.PrivateKeySize || len(c.LeafCertDER) == 0 || len(c.RootCertDER) == 0 {
		return nil, fmt.Errorf("credential bundle incomplete")
	}
	return &secureMaterials{
		grant: c.Grant, root: c.Root, leafPriv: ed25519.PrivateKey(c.LeafKey),
		leafCertDER: c.LeafCertDER, interDER: c.InterDER, rootCertDER: c.RootCertDER,
	}, nil
}

// enrollWithLastKnownTrust is the implementation behind EnrollSecure — secure enrollment with automatic
// last-known-trust persistence, so a secure agent survives restarts WITHOUT a fresh operator approval (it
// can run under systemd). It is NOT exported: an agent author calls EnrollSecure and gets this for free,
// with credFile derived from the identity file. The contract:
//
//   - No usable bundle (first run / unreadable / tampered / foreign authority) → run the operator-approved
//     enrollment, cache the bundle, return.
//   - Bundle present, its grant verifies against the cached root, and the TLS leaf is still valid →
//     re-establish approval-free via POST /renew (last-known-trust re-enrollment — works even past the
//     grant's short TTL), refresh the cache, return the fresh grant.
//   - Console DECLINES the re-enroll (revoked / forbidden) → fall back to operator enrollment: the operator
//     deprovisioned this id, so re-admission must go back through approval. (Revocation dominates.)
//   - Console UNREACHABLE → resume on the cached grant; KeepFresh recovers it when the console returns
//     (fail-closed at the peer level — the agent comes up but isn't admitted until it can renew).
//   - TLS leaf EXPIRED (down longer than its 30-day life) → operator enrollment (a new leaf must be issued).
//
// credFile == "" disables persistence (a pure operator-approved enrollment, e.g. an ephemeral identity).
func enrollWithLastKnownTrust(ctx context.Context, consoleURL, clientName, identityFile, credFile string, tier int, onOOB func(string)) (*jip.Grant, []byte, *jip.SecureOptions, error) {
	fresh := func() (*jip.Grant, []byte, *jip.SecureOptions, error) {
		m, err := enrollSecureRaw(ctx, consoleURL, clientName, identityFile, tier, onOOB)
		if err != nil {
			return nil, nil, nil, err
		}
		secure, err := buildSecureOptions(m.leafPriv, m.leafCertDER, m.interDER, m.rootCertDER)
		if err != nil {
			return nil, nil, nil, err
		}
		if credFile != "" {
			if err := saveBundle(credFile, m); err != nil {
				return nil, nil, nil, fmt.Errorf("persist credential bundle: %w", err)
			}
		}
		return m.grant, m.root, secure, nil
	}

	if credFile == "" {
		return fresh()
	}
	m, err := loadBundle(credFile)
	if err != nil {
		return fresh() // no/unusable bundle → first-run operator approval
	}
	// Treat the cached bundle as UNTRUSTED until checked: the grant must have been issued by the authority
	// whose root we cached (a tampered/foreign bundle is discarded + re-enrolled), and the TLS leaf must
	// still be within its validity window.
	if jip.VerifyGrantIssued(*m.grant, ed25519.PublicKey(m.root)) != nil {
		return fresh()
	}
	leaf, err := x509.ParseCertificate(m.leafCertDER)
	if err != nil || time.Now().After(leaf.NotAfter) {
		return fresh() // leaf lapsed (>30d down) → a fresh one must be issued under operator approval
	}
	secure, err := buildSecureOptions(m.leafPriv, m.leafCertDER, m.interDER, m.rootCertDER)
	if err != nil {
		return fresh()
	}
	// Approval-free re-enrollment: present the (possibly lapsed) grant + a fresh PoP to /renew.
	freshGrant, status, rerr := reEnroll(ctx, consoleURL, identityFile, *m.grant)
	switch {
	case rerr == nil && freshGrant != nil:
		if jip.VerifyGrant(*freshGrant, ed25519.PublicKey(m.root), time.Now()) != nil {
			return fresh() // console returned a grant that doesn't verify against the cached root → distrust
		}
		m.grant = freshGrant
		_ = saveBundle(credFile, m) // refresh the cache; best-effort
		return freshGrant, m.root, secure, nil
	case status == http.StatusForbidden || status == http.StatusUnauthorized:
		return fresh() // console declined (revoked / unrecognized) → re-admission needs an operator
	default:
		// Console unreachable / transient. Resume on last-known trust; KeepFresh recovers once it returns
		// (it re-renews, and /renew accepts a lapsed grant). Fail-closed: peers won't admit a lapsed grant.
		return m.grant, m.root, secure, nil
	}
}

// reEnroll POSTs a signed renewal for an existing (possibly expired) grant and returns the re-issued grant.
// It returns the HTTP status so the caller can tell a console DECLINE (revoked → re-approve) from
// unreachability (→ resume on last-known trust). The renewal signature is the proof-of-possession.
func reEnroll(ctx context.Context, consoleURL, identityFile string, cur jip.Grant) (*jip.Grant, int, error) {
	req, err := jip.SignRenewalWithIdentity(identityFile, cur, time.Now().Unix())
	if err != nil {
		return nil, 0, err
	}
	body, _ := json.Marshal(req)
	base := strings.TrimRight(consoleURL, "/")
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/renew", bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hc := &http.Client{Timeout: 15 * time.Second, Transport: InsecureLoopbackTransport()}
	resp, err := hc.Do(hreq)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("renew: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var g jip.Grant
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, resp.StatusCode, err
	}
	return &g, resp.StatusCode, nil
}
