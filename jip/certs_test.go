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
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"errors"
	"testing"
	"time"
)

func mkCA(t *testing.T, name string) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	ca, err := SelfSignedCA(priv, name, time.Hour)
	if err != nil {
		t.Fatalf("SelfSignedCA: %v", err)
	}
	return ca, priv
}

func poolOf(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

func mkLeaf(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, id UUID, grant string) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	leafPub, leafKey, _ := ed25519.GenerateKey(rand.Reader)
	leaf, err := IssueLeafCert(ca, caKey, id, grant, leafPub, time.Hour)
	if err != nil {
		t.Fatalf("IssueLeafCert: %v", err)
	}
	return leaf, leafKey
}

// Matrix test 4: a chain-valid leaf whose UUID != the target UUID is rejected.
func TestVerifyLeaf_IdentityPinned(t *testing.T) {
	ca, caKey := mkCA(t, "authority")
	leaf, _ := mkLeaf(t, ca, caKey, "node-A", "grant-1")
	pool := poolOf(ca)

	id, err := VerifyPeerLeaf([][]byte{leaf.Raw}, pool, "node-A")
	if err != nil || id != "node-A" {
		t.Fatalf("valid leaf for A must verify: id=%q err=%v", id, err)
	}
	if _, err := VerifyPeerLeaf([][]byte{leaf.Raw}, pool, "node-B"); !errors.Is(err, ErrCertIdentity) {
		t.Fatalf("wrong-UUID must be ErrCertIdentity, got %v", err)
	}
}

// Matrix test 5: a cert that is otherwise valid but does NOT chain to OUR authority is rejected — even if a
// system trust store would accept it (we never use the system pool).
func TestVerifyLeaf_RejectsNonAuthority(t *testing.T) {
	ours, _ := mkCA(t, "our-authority")
	theirs, theirsKey := mkCA(t, "attacker-authority")
	rogue, _ := mkLeaf(t, theirs, theirsKey, "node-A", "grant-1") // valid leaf for A, but signed by a different CA
	if _, err := VerifyPeerLeaf([][]byte{rogue.Raw}, poolOf(ours), "node-A"); !errors.Is(err, ErrCertChain) {
		t.Fatalf("non-authority cert must be ErrCertChain, got %v", err)
	}
}

// A CA cert presented as a leaf is rejected (not a serverAuth end-entity).
func TestVerifyLeaf_RejectsCAAsLeaf(t *testing.T) {
	ca, _ := mkCA(t, "authority")
	if _, err := VerifyPeerLeaf([][]byte{ca.Raw}, poolOf(ca), ""); err == nil {
		t.Fatal("a CA presented as a leaf must be rejected")
	}
}

// Per-handshake revocation: the leaf's embedded grant id, when in the CRL, fails the dial.
func TestSecureClientTLS_RevocationCheck(t *testing.T) {
	ca, caKey := mkCA(t, "authority")
	leaf, _ := mkLeaf(t, ca, caKey, "node-A", "grant-1")
	pool := poolOf(ca)

	live := secureClientTLS(pool, "node-A", fakeCRL{})
	if err := live.VerifyPeerCertificate([][]byte{leaf.Raw}, nil); err != nil {
		t.Fatalf("non-revoked leaf must pass: %v", err)
	}
	revoked := secureClientTLS(pool, "node-A", fakeCRL{ids: map[string]bool{"grant-1": true}})
	if err := revoked.VerifyPeerCertificate([][]byte{leaf.Raw}, nil); !errors.Is(err, ErrCertRevoked) {
		t.Fatalf("revoked grant must be ErrCertRevoked, got %v", err)
	}
	// And the verifier never falls through to the system pool: client config must skip stock verification.
	if !live.InsecureSkipVerify || live.MinVersion != 0x0304 {
		t.Fatal("secure client TLS must use custom verification + TLS1.3")
	}
}

func TestUUIDAndGrantFromCert(t *testing.T) {
	ca, caKey := mkCA(t, "authority")
	leaf, _ := mkLeaf(t, ca, caKey, "node-Z", "grant-9")
	if id, ok := uuidFromCert(leaf); !ok || id != "node-Z" {
		t.Fatalf("uuidFromCert: %q %v", id, ok)
	}
	if g, ok := grantIDFromCert(leaf); !ok || g != "grant-9" {
		t.Fatalf("grantIDFromCert: %q %v", g, ok)
	}
}

type fakeCRL struct{ ids map[string]bool }

func (f fakeCRL) revoked(id string) bool { return f.ids[id] }

func TestSecureDialClient_PinsPeer(t *testing.T) {
	ca, caKey := mkCA(t, "authority")
	leafA, _ := mkLeaf(t, ca, caKey, "node-A", "g1")
	pool := poolOf(ca)

	cfgA := secureDialClient(pool, "node-A", fakeCRL{}, 0).Transport.(*http.Transport).TLSClientConfig
	if err := cfgA.VerifyPeerCertificate([][]byte{leafA.Raw}, nil); err != nil {
		t.Fatalf("client pinned to A must accept A's leaf: %v", err)
	}
	cfgB := secureDialClient(pool, "node-B", fakeCRL{}, 0).Transport.(*http.Transport).TLSClientConfig
	if err := cfgB.VerifyPeerCertificate([][]byte{leafA.Raw}, nil); !errors.Is(err, ErrCertIdentity) {
		t.Fatalf("client pinned to B must reject A's leaf (no UUID cross-talk), got %v", err)
	}
}

func TestSecureNode_LifecycleGuards(t *testing.T) {
	// No secure material -> not secure; ListenAndServeTLS refuses.
	n, err := New(Options{Caps: []string{"x"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if n.Secure() {
		t.Fatal("a node without an enrollment cert must NOT be secure")
	}
	if err := n.ListenAndServeTLS(context.Background(), "0.0.0.0:0"); err == nil {
		t.Fatal("secure serve must refuse without an identity-bound cert")
	}
	// With material -> secure; a loopback bind fails loud (never advertise loopback).
	ca, caKey := mkCA(t, "authority")
	leaf, leafKey := mkLeaf(t, ca, caKey, "node-A", "g1")
	n2, err := New(Options{Caps: []string{"x"}, Secure: &SecureOptions{Leaf: leaf, LeafKey: leafKey, Authority: poolOf(ca)}})
	if err != nil {
		t.Fatalf("New secure: %v", err)
	}
	if !n2.Secure() {
		t.Fatal("a node with an enrollment cert MUST be secure")
	}
	if err := n2.ListenAndServeTLS(context.Background(), "127.0.0.1:0"); !errors.Is(err, ErrNoRoutableIP) {
		t.Fatalf("loopback bind must fail loud (never advertise loopback), got %v", err)
	}
}

func TestExportedSecureDial_OneVerifier(t *testing.T) {
	ca, caKey := mkCA(t, "authority")
	leaf, _ := mkLeaf(t, ca, caKey, "node-A", "g1")
	pool := poolOf(ca)
	// Exported entry pins the same way the internal one does.
	cfg := SecureDialClient(pool, "node-A", func(string) bool { return false }, 0).Transport.(*http.Transport).TLSClientConfig
	if err := cfg.VerifyPeerCertificate([][]byte{leaf.Raw}, nil); err != nil {
		t.Fatalf("exported dialer must accept A: %v", err)
	}
	// nil CRL is fine.
	if SecureClientTLSConfig(pool, "node-A", nil).VerifyPeerCertificate([][]byte{leaf.Raw}, nil) != nil {
		t.Fatal("nil crl must not break verification")
	}
}