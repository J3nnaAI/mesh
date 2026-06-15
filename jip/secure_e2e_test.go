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
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

// twoTierCA builds an offline-root → online-intermediate issuer for the e2e test.
func twoTierCA(t *testing.T) *IssuingCA {
	t.Helper()
	_, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, interPriv, _ := ed25519.GenerateKey(rand.Reader)
	rootKS, interKS := NewMemKeyStore(rootPriv), NewMemKeyStore(interPriv)
	root, err := NewRootCA(rootKS, "e2e-root", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := NewIntermediateCA(root, rootKS, interKS, "e2e-issuing", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return NewIssuingCA(root, inter, interKS)
}

// newSecureNode enrolls a node against ca, serves it over identity-bound TLS (presenting leaf+intermediate),
// and returns the node + its https advertise URL. Mirrors the real lifecycle: enroll → leaf for THIS id →
// serve TLS → gossip the https endpoint.
func newSecureNode(t *testing.T, ca *IssuingCA, dir, name string) (*Node, string) {
	t.Helper()
	idFile := filepath.Join(dir, name+".id")
	id, _, err := EnsureIdentity(idFile)
	if err != nil {
		t.Fatal(err)
	}
	leafPub, leafPriv, _ := ed25519.GenerateKey(rand.Reader)
	leaf, err := ca.IssueNodeLeaf(id, "grant-"+name, leafPub, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	adv := fmt.Sprintf("https://127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port)
	n, err := New(Options{
		Caps: []string{"ping"}, Advertise: adv, IdentityFile: idFile, Interval: time.Hour, // no auto-gossip; we drive it
		Secure: &SecureOptions{Leaf: leaf, LeafKey: leafPriv, Authority: ca.AuthorityPool(), Intermediates: []*x509.Certificate{ca.Intermediate()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	n.RegisterHandlers(mux)
	srv := &http.Server{Handler: mux, TLSConfig: SecureServerTLSConfig(leaf, leafPriv, ca.Intermediate().Raw)}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return n, adv
}

// THE end-to-end proof: two SECURE nodes, each serving identity-bound TLS behind a two-tier CA, discover and
// gossip over that TLS with per-UUID pinning through the shared verifier — and a registry/DNS lie about a
// peer's identity is caught by the pinning (MITM defeated).
func TestSecureMesh_GossipOverIdentityBoundTLS(t *testing.T) {
	dir := t.TempDir()
	ca := twoTierCA(t)
	a, aURL := newSecureNode(t, ca, dir, "alpha")
	b, bURL := newSecureNode(t, ca, dir, "bravo")

	// Simulate prior discovery / pinned seeds: each side knows the other's signed presence (its https
	// endpoint + UUID). (Bootstrapping an UNKNOWN seed needs a UUID-pinned seed — separate design item.)
	now := time.Now()
	if rec, err := b.self.signedPresence(now); err == nil {
		_ = a.reg.upsert(rec)
	} else {
		t.Fatal(err)
	}
	if rec, err := a.self.signedPresence(now); err == nil {
		_ = b.reg.upsert(rec)
	} else {
		t.Fatal(err)
	}

	// A gossips to B over https — secure dial resolves bURL→B's UUID and pins B's leaf to the authority.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.gossip.exchangeWith(ctx, bURL); err != nil {
		t.Fatalf("secure gossip A→B over identity-bound TLS must succeed: %v", err)
	}
	if err := b.gossip.exchangeWith(ctx, aURL); err != nil {
		t.Fatalf("secure gossip B→A must succeed: %v", err)
	}

	// MITM defense: a node whose registry has been LIED to — B's endpoint mapped to an attacker UUID — pins
	// the wrong identity, so B's real leaf fails the UUID assertion and the dial is refused.
	lied := newRegistry(nil)
	fake := PresencePayload{ID: "attacker-uuid", Endpoint: bURL, Endpoints: []string{bURL}}
	lied.records[fake.ID] = PresenceRecord{Payload: fake}
	if id, ok := registryUUIDForAddr(lied, hostPortOf(bURL)); !ok || id != "attacker-uuid" {
		t.Fatalf("resolver setup: got %q ok=%v", id, ok)
	}
	badClient := secureRegistryClient(lied, ca.AuthorityPool(), nil, 2*time.Second, nil)
	if _, err := badClient.Get(bURL + "/whoami"); !errors.Is(err, ErrCertIdentity) && err == nil {
		t.Fatal("a registry/DNS lie about identity must be caught by UUID pinning")
	}
}