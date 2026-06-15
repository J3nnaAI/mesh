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
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

// G2: the transport posture (secure flag + ordered endpoints) is INSIDE the signature — an attacker who
// flips secure or rewrites an endpoint invalidates the presence signature.
func TestSignedPosture_IsTamperEvident(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	base := PresencePayload{
		Protocol: ProtocolVersion, ID: "node-A", PublicKey: []byte(pub), MCPPath: "/mcp",
		Secure: true, Endpoints: []string{"https://10.0.0.5:8451", "https://100.64.0.2:8451"},
	}
	rec, err := sign(priv, base)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	good, _ := base.canonicalBytes()
	if !ed25519.Verify(pub, good, rec.Signature) {
		t.Fatal("legit signature must verify")
	}
	// Flip secure -> false: signature must no longer cover the canonical bytes.
	flipped := base
	flipped.Secure = false
	bad, _ := flipped.canonicalBytes()
	if ed25519.Verify(pub, bad, rec.Signature) {
		t.Fatal("DOWNGRADE: flipping secure must break the signature")
	}
	// Rewrite an endpoint (MITM swaps in their own host).
	swapped := base
	swapped.Endpoints = []string{"https://10.0.0.5:8451", "https://evil.example:8451"}
	bad2, _ := swapped.canonicalBytes()
	if ed25519.Verify(pub, bad2, rec.Signature) {
		t.Fatal("ENDPOINT SWAP: rewriting an endpoint must break the signature")
	}
	// Reorder endpoints: order is signed (callers try in order), so reordering must break it too.
	reordered := base
	reordered.Endpoints = []string{"https://100.64.0.2:8451", "https://10.0.0.5:8451"}
	bad3, _ := reordered.canonicalBytes()
	if ed25519.Verify(pub, bad3, rec.Signature) {
		t.Fatal("REORDER: endpoint order is signed and must be tamper-evident")
	}
}

// canonicalBytes stays deterministic (same input -> same bytes) — required for cross-language signatures.
func TestCanonicalBytes_Deterministic(t *testing.T) {
	p := PresencePayload{Protocol: ProtocolVersion, ID: "x", PublicKey: make([]byte, 32),
		Secure: true, Endpoints: []string{"https://a:1", "https://b:2"}}
	a, _ := p.canonicalBytes()
	b, _ := p.canonicalBytes()
	if string(a) != string(b) {
		t.Fatal("canonicalBytes must be deterministic")
	}
}

func TestRoutableEndpoints(t *testing.T) {
	// Concrete routable IP -> advertise exactly it, with the requested scheme.
	got, err := RoutableEndpoints("203.0.113.5:8451", "https")
	if err != nil || len(got) != 1 || got[0] != "https://203.0.113.5:8451" {
		t.Fatalf("concrete IP: got %v err %v", got, err)
	}
	// Loopback bind is non-routable -> fail loud (never gossip loopback).
	if _, err := RoutableEndpoints("127.0.0.1:8451", "https"); !errors.Is(err, ErrNoRoutableIP) {
		t.Fatalf("loopback must be ErrNoRoutableIP, got %v", err)
	}
	// IPv6 concrete -> bracketed.
	got6, err := RoutableEndpoints("[2001:db8::1]:8451", "https")
	if err != nil || got6[0] != "https://[2001:db8::1]:8451" {
		t.Fatalf("ipv6: got %v err %v", got6, err)
	}
	// Unspecified bind -> either resolves routable IPs (none loopback) or fails loud; never 0.0.0.0.
	un, err := RoutableEndpoints("0.0.0.0:8451", "https")
	if err != nil && !errors.Is(err, ErrNoRoutableIP) {
		t.Fatalf("0.0.0.0: unexpected err %v", err)
	}
	for _, e := range un {
		if strings.Contains(e, "0.0.0.0") || strings.Contains(e, "127.0.0.1") {
			t.Fatalf("advertised set must never contain 0.0.0.0/loopback: %v", un)
		}
		if !strings.HasPrefix(e, "https://") {
			t.Fatalf("secure scheme expected: %v", e)
		}
	}
}

func TestSecureLatch_Monotonic(t *testing.T) {
	l := newSecureLatch(nil)
	if l.latched("a") {
		t.Fatal("fresh id must not be latched")
	}
	l.observe("a", true)
	if !l.latched("a") {
		t.Fatal("observing secure=true must latch")
	}
	// secure=false never un-latches and never latches a new id.
	l.observe("a", false)
	if !l.latched("a") {
		t.Fatal("latch must be monotonic — secure=false cannot clear it")
	}
	l.observe("b", false)
	if l.latched("b") {
		t.Fatal("secure=false must not latch a new id")
	}
	// load seeds durable state.
	l2 := newSecureLatch(nil)
	l2.load(map[UUID]bool{"c": true})
	if !l2.latched("c") {
		t.Fatal("load must seed the latch")
	}
}

func TestIsPlaintextEndpoint(t *testing.T) {
	if !isPlaintextEndpoint("http://x:1") || isPlaintextEndpoint("https://x:1") {
		t.Fatal("plaintext classification wrong")
	}
}

func TestChooseDial_DowngradeDefense(t *testing.T) {
	// Secure peer with an https endpoint → secure dial.
	d, err := chooseDial(PresencePayload{ID: "A", Secure: true, Endpoints: []string{"https://10.0.0.5:8451"}}, newSecureLatch(nil), false)
	if err != nil || !d.secure || d.endpoint != "https://10.0.0.5:8451" {
		t.Fatalf("secure peer: %+v err=%v", d, err)
	}
	// LATCHED peer that now (attacker) presents only http:// → refuse (downgrade attempt).
	l := newSecureLatch(nil)
	l.observe("A", true) // we saw A secure before
	if _, err := chooseDial(PresencePayload{ID: "A", Secure: false, Endpoints: []string{"http://10.0.0.5:8451"}}, l, false); !errors.Is(err, ErrRefusePlaintext) {
		t.Fatalf("latched id presenting plaintext must be refused, got %v", err)
	}
	// A SECURE node refuses to dial any peer over plaintext.
	if _, err := chooseDial(PresencePayload{ID: "B", Secure: false, Endpoints: []string{"http://10.0.0.5:8451"}}, newSecureLatch(nil), true); !errors.Is(err, ErrRefusePlaintext) {
		t.Fatalf("secure self must refuse plaintext, got %v", err)
	}
	// Dev path: insecure self + never-secure peer + http endpoint → plaintext allowed.
	d, err = chooseDial(PresencePayload{ID: "C", Secure: false, Endpoint: "http://127.0.0.1:8451"}, newSecureLatch(nil), false)
	if err != nil || d.secure {
		t.Fatalf("dev plaintext should be allowed: %+v err=%v", d, err)
	}
	// Prefer https when both are offered, in signed order.
	d, _ = chooseDial(PresencePayload{ID: "D", Secure: true, Endpoints: []string{"https://a:1", "https://b:2"}}, newSecureLatch(nil), false)
	if d.endpoint != "https://a:1" {
		t.Fatalf("ordered endpoint preference broken: %v", d.endpoint)
	}
}

func TestSplitSeedPin(t *testing.T) {
	cases := []struct {
		in    string
		url   string
		id    string
		pinned bool
	}{
		{"https://10.0.0.2:8451#node-7", "https://10.0.0.2:8451", "node-7", true},
		{"https://10.0.0.2:8451", "https://10.0.0.2:8451", "", false},
		{"https://10.0.0.2:8451#", "https://10.0.0.2:8451#", "", false}, // empty uuid → not a pin
	}
	for _, c := range cases {
		u, id, pinned := splitSeedPin(c.in)
		if u != c.url || string(id) != c.id || pinned != c.pinned {
			t.Errorf("splitSeedPin(%q) = (%q,%q,%v), want (%q,%q,%v)", c.in, u, id, pinned, c.url, c.id, c.pinned)
		}
	}
}