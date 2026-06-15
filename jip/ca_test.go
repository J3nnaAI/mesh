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
	"testing"
	"time"
)

// G4: the two-tier console CA — offline root → online issuing intermediate → node leaf — produces a chain
// that verifies to the ROOT (the peers' anchor) with the UUID pinned, and logs every issuance.
func TestIssuingCA_TwoTierChainVerifies(t *testing.T) {
	_, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, interPriv, _ := ed25519.GenerateKey(rand.Reader)
	rootKS, interKS := NewMemKeyStore(rootPriv), NewMemKeyStore(interPriv)

	root, err := NewRootCA(rootKS, "j3nna root", time.Hour)
	if err != nil {
		t.Fatalf("root: %v", err)
	}
	inter, err := NewIntermediateCA(root, rootKS, interKS, "j3nna issuing", time.Hour)
	if err != nil {
		t.Fatalf("intermediate: %v", err)
	}
	ca := NewIssuingCA(root, inter, interKS)

	leafPub, _, _ := ed25519.GenerateKey(rand.Reader)
	leaf, err := ca.IssueNodeLeaf("node-A", "g1", leafPub, time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	// A peer presents [leaf, intermediate]; verification chains to the ROOT pool ONLY and pins the UUID.
	id, err := VerifyPeerLeaf([][]byte{leaf.Raw, inter.Raw}, ca.AuthorityPool(), "node-A")
	if err != nil || id != "node-A" {
		t.Fatalf("two-tier chain must verify to root: id=%q err=%v", id, err)
	}
	// Wrong UUID is still rejected through the chain.
	if _, err := VerifyPeerLeaf([][]byte{leaf.Raw, inter.Raw}, ca.AuthorityPool(), "node-B"); !errors.Is(err, ErrCertIdentity) {
		t.Fatalf("wrong uuid must reject, got %v", err)
	}
	// A leaf WITHOUT the intermediate in the chain cannot build to root → rejected (proves two-tier).
	if _, err := VerifyPeerLeaf([][]byte{leaf.Raw}, ca.AuthorityPool(), "node-A"); !errors.Is(err, ErrCertChain) {
		t.Fatalf("leaf alone (no intermediate) must fail to chain, got %v", err)
	}
	// Transparency log recorded the issuance.
	if recs := ca.Issuances(); len(recs) != 1 || recs[0].NodeID != "node-A" || recs[0].GrantID != "g1" {
		t.Fatalf("issuance log: %+v", recs)
	}
}