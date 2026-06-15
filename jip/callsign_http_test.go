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

import (
	"bytes"
	"crypto/ed25519"
	"net/http/httptest"
	"testing"
	"time"
)

// newSigner returns a node id + keypair for a test caller.
func newSigner(t *testing.T) (UUID, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return UUID("11111111-1111-1111-1111-111111111111"), pub, priv
}

func TestVerifyHTTP_Roundtrip(t *testing.T) {
	id, pub, priv := newSigner(t)
	now := time.UnixMilli(1_700_000_000_000)
	body := []byte(`{"goal":"do the thing"}`)
	proof := SignHTTP(id, priv, "POST", "/forge/agents", body, now)

	r := httptest.NewRequest("POST", "/forge/agents", bytes.NewReader(body))
	if err := AttachProofHeader(r.Header, proof); err != nil {
		t.Fatalf("attach: %v", err)
	}
	v := &HTTPVerifier{
		Mode:    EnforceClosed,
		Nonce:   NewNonceCache(),
		Now:     func() time.Time { return now },
		Resolve: func(s UUID) (ed25519.PublicKey, bool) { return pub, s == id },
	}
	res := v.Gate(r, body)
	if !res.Allowed || res.Err != nil {
		t.Fatalf("valid proof rejected: allowed=%v err=%v", res.Allowed, res.Err)
	}
	if res.Subject != id {
		t.Fatalf("subject = %q, want %q", res.Subject, id)
	}
}

func TestVerifyHTTP_TamperedBodyRejected(t *testing.T) {
	id, pub, priv := newSigner(t)
	now := time.UnixMilli(1_700_000_000_000)
	body := []byte(`{"goal":"benign"}`)
	proof := SignHTTP(id, priv, "POST", "/forge/agents", body, now)

	tampered := []byte(`{"goal":"malicious"}`)
	r := httptest.NewRequest("POST", "/forge/agents", bytes.NewReader(tampered))
	_ = AttachProofHeader(r.Header, proof)
	v := &HTTPVerifier{Mode: EnforceClosed, Now: func() time.Time { return now },
		Resolve: func(s UUID) (ed25519.PublicKey, bool) { return pub, true }}
	if res := v.Gate(r, tampered); res.Allowed {
		t.Fatal("tampered body was allowed — proof not bound to payload")
	}
}

func TestVerifyHTTP_WrongRouteRejected(t *testing.T) {
	id, pub, priv := newSigner(t)
	now := time.UnixMilli(1_700_000_000_000)
	body := []byte(`{}`)
	proof := SignHTTP(id, priv, "POST", "/forge/agents", body, now)

	// Same body+proof replayed against a different (more dangerous) path.
	r := httptest.NewRequest("POST", "/users/admin/roles", bytes.NewReader(body))
	_ = AttachProofHeader(r.Header, proof)
	v := &HTTPVerifier{Mode: EnforceClosed, Now: func() time.Time { return now },
		Resolve: func(s UUID) (ed25519.PublicKey, bool) { return pub, true }}
	if res := v.Gate(r, body); res.Allowed {
		t.Fatal("proof for one route was accepted on another")
	}
}

func TestVerifyHTTP_UntrustedSignerRejected(t *testing.T) {
	id, _, priv := newSigner(t)
	now := time.UnixMilli(1_700_000_000_000)
	body := []byte(`{}`)
	proof := SignHTTP(id, priv, "POST", "/forge/agents", body, now)

	r := httptest.NewRequest("POST", "/forge/agents", bytes.NewReader(body))
	_ = AttachProofHeader(r.Header, proof)
	// Resolve says: not a trusted caller.
	v := &HTTPVerifier{Mode: EnforceClosed, Now: func() time.Time { return now },
		Resolve: func(s UUID) (ed25519.PublicKey, bool) { return nil, false }}
	if res := v.Gate(r, body); res.Allowed {
		t.Fatal("untrusted signer was allowed")
	}
}

func TestVerifyHTTP_ReplayRejected(t *testing.T) {
	id, pub, priv := newSigner(t)
	now := time.UnixMilli(1_700_000_000_000)
	body := []byte(`{"x":1}`)
	proof := SignHTTP(id, priv, "POST", "/forge/agents", body, now)
	v := &HTTPVerifier{Mode: EnforceClosed, Nonce: NewNonceCache(), Now: func() time.Time { return now },
		Resolve: func(s UUID) (ed25519.PublicKey, bool) { return pub, true }}

	r1 := httptest.NewRequest("POST", "/forge/agents", bytes.NewReader(body))
	_ = AttachProofHeader(r1.Header, proof)
	if res := v.Gate(r1, body); !res.Allowed {
		t.Fatalf("first call rejected: %v", res.Err)
	}
	r2 := httptest.NewRequest("POST", "/forge/agents", bytes.NewReader(body))
	_ = AttachProofHeader(r2.Header, proof)
	if res := v.Gate(r2, body); res.Allowed {
		t.Fatal("replayed identical proof was allowed — nonce cache failed")
	}
}

func TestVerifyHTTP_StaleProofRejected(t *testing.T) {
	id, pub, priv := newSigner(t)
	signedAt := time.UnixMilli(1_700_000_000_000)
	body := []byte(`{}`)
	proof := SignHTTP(id, priv, "POST", "/forge/agents", body, signedAt)

	r := httptest.NewRequest("POST", "/forge/agents", bytes.NewReader(body))
	_ = AttachProofHeader(r.Header, proof)
	// Verifier clock is well past the freshness window.
	late := signedAt.Add(5 * time.Minute)
	v := &HTTPVerifier{Mode: EnforceClosed, Now: func() time.Time { return late },
		Resolve: func(s UUID) (ed25519.PublicKey, bool) { return pub, true }}
	if res := v.Gate(r, body); res.Allowed {
		t.Fatal("stale proof outside freshness window was allowed")
	}
}

func TestVerifyHTTP_ModeOffAllowsUnsigned(t *testing.T) {
	body := []byte(`{}`)
	r := httptest.NewRequest("POST", "/forge/agents", bytes.NewReader(body))
	v := &HTTPVerifier{Mode: EnforceOff} // no Resolve, no proof
	if res := v.Gate(r, body); !res.Allowed || res.Err != nil {
		t.Fatalf("off-mode should allow unsigned with no error: allowed=%v err=%v", res.Allowed, res.Err)
	}
}

func TestVerifyHTTP_ModeWarnAllowsButReports(t *testing.T) {
	body := []byte(`{}`)
	r := httptest.NewRequest("POST", "/forge/agents", bytes.NewReader(body)) // unsigned
	v := &HTTPVerifier{Mode: EnforceWarn, Resolve: func(UUID) (ed25519.PublicKey, bool) { return nil, false }}
	res := v.Gate(r, body)
	if !res.Allowed {
		t.Fatal("warn-mode must allow an unsigned call")
	}
	if res.Err == nil {
		t.Fatal("warn-mode must report the missing/invalid proof for telemetry")
	}
}

func TestParseEnforceMode(t *testing.T) {
	cases := map[string]EnforceMode{
		"":          EnforceOff,
		"off":       EnforceOff,
		"garbage":   EnforceOff,
		"warn":      EnforceWarn,
		"dry-run":   EnforceWarn,
		"enforce":   EnforceClosed,
		"fail-closed": EnforceClosed,
		"ON":        EnforceClosed,
	}
	for in, want := range cases {
		if got := ParseEnforceMode(in); got != want {
			t.Errorf("ParseEnforceMode(%q) = %v, want %v", in, got, want)
		}
	}
}