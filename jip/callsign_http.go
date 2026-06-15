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
package jip

// callsign_http.go — the HTTP face of CallProof (PRD-002, zero-trust call signing). The mesh already signs
// MCP tool calls over (tool, argsHash, ts); this file applies the SAME primitive to plain cross-boundary
// HTTP calls so every mutating request carries a per-request ed25519 signature the callee verifies
// fail-closed. No new crypto: an HTTP call is modelled as a CallProof whose `tool` is the canonical route
// ("METHOD /path") and whose ArgsHash is sha256(raw request body). SignHTTP/VerifyCallProofHash are the two
// ends; NonceCache closes the within-window replay gap (R3); EnforceMode drives the warn→fail-closed rollout.
//
// One primitive everywhere: a service signs outbound mutations with SignHTTP + AttachProofHeader, and gates
// inbound mutations with an HTTPVerifier whose Resolve() maps a caller node id to its trusted (pinned or
// granted) public key. Default EnforceOff means wiring a boundary changes nothing until the flag is flipped.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CallProofHeader carries a base64(JSON(CallProof)) on an HTTP request. Canonical (Go) header casing.
const CallProofHeader = "X-J3nna-Callproof"

// HTTPRoute is the canonical "tool" string a CallProof binds to for an HTTP call: the uppercased method and
// the request PATH (no query — mutations don't authorize off the query string, and omitting it avoids
// encoding-mismatch between signer and verifier). Both ends MUST derive this identically.
func HTTPRoute(method, path string) string { return strings.ToUpper(method) + " " + path }

// HTTPBodyHash is the canonical argument digest for an HTTP call: sha256 of the exact bytes that will be
// sent as the request body. Binds the proof to THIS payload — a captured proof can't be replayed with a
// tampered body (including by a TLS-terminating intermediary).
func HTTPBodyHash(body []byte) []byte {
	h := sha256.Sum256(body)
	return h[:]
}

// SignHTTP builds a CallProof for an outbound HTTP mutation: signs (route, sha256(body), now) with the
// caller's key. Attach it with AttachProofHeader before sending.
func SignHTTP(nodeID UUID, priv ed25519.PrivateKey, method, path string, body []byte, now time.Time) CallProof {
	return SignCallProof(nodeID, priv, HTTPRoute(method, path), HTTPBodyHash(body), now)
}

// SignHTTP signs an outbound HTTP call with THIS node's mesh identity — the HTTP counterpart of SignCall, so
// an agent that already has a mesh keypair can authenticate a cross-boundary REST mutation (e.g. a persona
// calling enginelab) without a second credential. The callee verifies it against the node's pinned pubkey.
func (n *Node) SignHTTP(method, path string, body []byte, now time.Time) CallProof {
	return SignHTTP(n.self.ID, n.self.Priv, method, path, body, now)
}

// EncodeProofHeader / DecodeProofHeader marshal a CallProof to/from the header value.
func EncodeProofHeader(p CallProof) (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func DecodeProofHeader(v string) (CallProof, error) {
	var p CallProof
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	return p, nil
}

// AttachProofHeader sets CallProofHeader on an outbound request's headers.
func AttachProofHeader(h http.Header, p CallProof) error {
	v, err := EncodeProofHeader(p)
	if err != nil {
		return err
	}
	h.Set(CallProofHeader, v)
	return nil
}

// ---------------------------------------------------------------------------
// Nonce cache — reject within-window replays (R3)
// ---------------------------------------------------------------------------

// NonceCache remembers proofs seen within the freshness window and reports a replay. A proof is keyed by its
// signature bytes: a replayed request presents the byte-identical proof, while two distinct legitimate calls
// differ in timestamp (and usually argsHash), so they never collide. Entries expire after the window, after
// which VerifyCallProofHash's freshness check rejects the proof anyway. Bounded + lazily evicted; in-process
// per service (a shared/CAS backend can replace the map later for multi-replica without changing callers).
type NonceCache struct {
	mu     sync.Mutex
	seen   map[string]int64 // sig -> unix-milli expiry
	ttlMs  int64
	evictN int // scan-evict once the map grows past this
}

// NewNonceCache returns a cache whose entries live 2× the proof freshness window (long enough to cover any
// in-window replay, short enough to stay small).
func NewNonceCache() *NonceCache {
	return &NonceCache{seen: make(map[string]int64), ttlMs: int64(2 * callProofMaxSkew / time.Millisecond), evictN: 4096}
}

// SeenBefore records the proof and returns true if it was already recorded within the window (a replay).
// First sight of a proof returns false. A nil cache never reports a replay (cache disabled).
func (c *NonceCache) SeenBefore(p CallProof, now time.Time) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	nowMs := now.UnixMilli()
	if len(c.seen) > c.evictN {
		for k, exp := range c.seen {
			if exp < nowMs {
				delete(c.seen, k)
			}
		}
	}
	key := string(p.Signature)
	if exp, ok := c.seen[key]; ok && exp >= nowMs {
		return true
	}
	c.seen[key] = nowMs + c.ttlMs
	return false
}

// ---------------------------------------------------------------------------
// Enforcement mode — the warn → fail-closed rollout switch
// ---------------------------------------------------------------------------

// EnforceMode controls how an HTTPVerifier treats an inbound mutation.
type EnforceMode int

const (
	// EnforceOff — signing is not checked at all (the boundary behaves exactly as before wiring). Default.
	EnforceOff EnforceMode = iota
	// EnforceWarn — verify and report invalid/absent signatures, but still allow the call (dry-run telemetry).
	EnforceWarn
	// EnforceClosed — verify and REJECT any call without a valid, fresh, non-replayed proof (zero-trust).
	EnforceClosed
)

// ParseEnforceMode reads a mode from a config/env string. Unknown/empty ⇒ EnforceOff (fail-safe for rollout:
// an unset flag never breaks a live path).
func ParseEnforceMode(s string) EnforceMode {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "warn", "observe", "dry-run", "dryrun":
		return EnforceWarn
	case "enforce", "closed", "fail-closed", "on", "strict":
		return EnforceClosed
	default:
		return EnforceOff
	}
}

func (m EnforceMode) String() string {
	switch m {
	case EnforceWarn:
		return "warn"
	case EnforceClosed:
		return "enforce"
	default:
		return "off"
	}
}

// ---------------------------------------------------------------------------
// HTTPVerifier — the inbound gate any mutating handler can share
// ---------------------------------------------------------------------------

// HTTPVerifier verifies the CallProof on an inbound HTTP mutation. Resolve maps a caller's node id to the
// trusted public key the callee pins for it (a pinned-config key for fixed infra peers, or a verified grant's
// key for dynamic principals) — that resolution is the trust root and is supplied per service. Nonce is
// optional (nil disables replay rejection); Now is optional (nil ⇒ time.Now), for tests.
type HTTPVerifier struct {
	Mode    EnforceMode
	Resolve func(subject UUID) (ed25519.PublicKey, bool)
	Nonce   *NonceCache
	Now     func() time.Time
}

// GateResult is the outcome of gating one request.
type GateResult struct {
	Allowed bool  // whether the handler should proceed
	Subject UUID  // the verified caller (empty unless a proof verified)
	Err     error // why verification failed, for warn/enforce logging (nil on success or when Mode==off)
}

func (v *HTTPVerifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Gate verifies the request's proof against (method, path, body) and applies the enforcement mode. The caller
// must pass the exact body bytes it will hand the handler (read once, then re-buffer r.Body). In EnforceOff
// it does no work and always allows. In EnforceWarn it verifies and reports Err but always allows. In
// EnforceClosed it allows only a valid, fresh, non-replayed, trusted-key proof.
func (v *HTTPVerifier) Gate(r *http.Request, body []byte) GateResult {
	if v == nil || v.Mode == EnforceOff {
		return GateResult{Allowed: true}
	}
	subject, err := v.verify(r, body)
	if v.Mode == EnforceWarn {
		return GateResult{Allowed: true, Subject: subject, Err: err}
	}
	return GateResult{Allowed: err == nil, Subject: subject, Err: err}
}

// verify is the pure check: decode header → resolve trusted key → VerifyCallProofHash → nonce. Fail-closed.
func (v *HTTPVerifier) verify(r *http.Request, body []byte) (UUID, error) {
	raw := r.Header.Get(CallProofHeader)
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("missing call-proof header")
	}
	p, err := DecodeProofHeader(raw)
	if err != nil {
		return "", errors.New("malformed call-proof header")
	}
	if v.Resolve == nil {
		return "", errors.New("no trust root configured")
	}
	pub, ok := v.Resolve(p.NodeID)
	if !ok {
		return p.NodeID, errors.New("caller is not a trusted signer")
	}
	now := v.now()
	if err := VerifyCallProofHash(p, pub, HTTPRoute(r.Method, r.URL.Path), HTTPBodyHash(body), now); err != nil {
		return p.NodeID, err
	}
	if v.Nonce.SeenBefore(p, now) {
		return p.NodeID, errors.New("call-proof replay rejected")
	}
	return p.NodeID, nil
}