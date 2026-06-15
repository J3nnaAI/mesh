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

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/J3nnaAI/mesh/jip"
)

// The client-side assembly: given the console's issued leaf+chain, buildSecureOptions yields SecureOptions
// whose Authority pool verifies the leaf (UUID-pinned) — the agent is ready to Open(Secure:) with zero
// security code. Mirrors what EnrollSecure returns on approval.
func TestBuildSecureOptions(t *testing.T) {
	_, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, interPriv, _ := ed25519.GenerateKey(rand.Reader)
	rootKS, interKS := jip.NewMemKeyStore(rootPriv), jip.NewMemKeyStore(interPriv)
	root, _ := jip.NewRootCA(rootKS, "root", time.Hour)
	inter, _ := jip.NewIntermediateCA(root, rootKS, interKS, "inter", time.Hour)
	ca := jip.NewIssuingCA(root, inter, interKS)

	leafPub, leafPriv, _ := ed25519.GenerateKey(rand.Reader)
	leaf, _ := ca.IssueNodeLeaf("node-9", "g9", leafPub, time.Hour)

	so, err := buildSecureOptions(leafPriv, leaf.Raw, inter.Raw, root.Raw)
	if err != nil {
		t.Fatalf("buildSecureOptions: %v", err)
	}
	if so.Leaf == nil || so.LeafKey == nil || so.Authority == nil || len(so.Intermediates) != 1 {
		t.Fatalf("incomplete SecureOptions: %+v", so)
	}
	// The assembled pool verifies the leaf, UUID-pinned (this is the anchor the node will verify peers with).
	id, err := jip.VerifyPeerLeaf([][]byte{so.Leaf.Raw, so.Intermediates[0].Raw}, so.Authority, "node-9")
	if err != nil || id != "node-9" {
		t.Fatalf("assembled pool must verify the leaf: id=%q err=%v", id, err)
	}
	// Missing leaf → clear error (approved without CA).
	if _, err := buildSecureOptions(leafPriv, nil, nil, root.Raw); err == nil {
		t.Fatal("missing leaf must error")
	}
}