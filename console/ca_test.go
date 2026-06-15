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
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/J3nnaAI/mesh/jip"
)

// G4 server side: the console builds a two-tier CA over its existing ed25519 root key; a leaf it issues at
// enrollment verifies — through the served root DER — pinned to the agent's mesh UUID. Proves one trust
// anchor serves both grants (ed25519 pubkey) and TLS (the root cert).
func TestMeshCA_IssuesVerifiableLeaf(t *testing.T) {
	_, rootPriv, _ := ed25519.GenerateKey(rand.Reader)  // the authority's existing grant-signing root
	_, interPriv, _ := ed25519.GenerateKey(rand.Reader) // the online issuing intermediate's own key

	ca, err := newMeshCA(rootPriv, interPriv, 24*time.Hour)
	if err != nil {
		t.Fatalf("newMeshCA: %v", err)
	}

	// Enroll a node: issue its identity-bound leaf for its leaf pubkey, bound to its grant.
	leafPub, _, _ := ed25519.GenerateKey(rand.Reader)
	leaf, err := ca.IssueNodeLeaf("node-7", "grant-7", leafPub, time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeLeaf: %v", err)
	}

	// An agent rebuilds the pool from the SERVED root DER and verifies the chain [leaf, intermediate].
	pool, err := AuthorityPoolFromRoot(ca.RootCertDER())
	if err != nil {
		t.Fatalf("AuthorityPoolFromRoot: %v", err)
	}
	id, err := jip.VerifyPeerLeaf([][]byte{leaf.Raw, ca.Intermediate().Raw}, pool, "node-7")
	if err != nil || id != "node-7" {
		t.Fatalf("served-root pool must verify the enrolled leaf: id=%q err=%v", id, err)
	}
	// The transparency log recorded it.
	if recs := ca.Issuances(); len(recs) != 1 || recs[0].NodeID != "node-7" {
		t.Fatalf("issuance log: %+v", recs)
	}
}