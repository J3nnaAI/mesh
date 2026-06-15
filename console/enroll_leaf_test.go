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

// G4 issuance: on approval the console issues an identity-bound leaf for the agent's SEPARATE leaf pubkey,
// bound to its UUID + grant, and returns the chain the agent verifies peers with. The agent then builds the
// exact SecureOptions it Opens with — proving the enroll→cert→verify loop end to end (console side).
func TestEnrollIssuesUsableLeaf(t *testing.T) {
	_, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, interPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, err := newMeshCA(rootPriv, interPriv, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	es := newEnrollStore()

	// Agent generated its TLS leaf keypair and sent the PUBKEY (console never sees the private key).
	leafPub, _, _ := ed25519.GenerateKey(rand.Reader)
	req := &enrollReq{Kind: "agent", Subject: "agent-42", PublicKey: make([]byte, 32), LeafPub: leafPub}

	if err := es.issueAgentLeaf(ca, req, "grant-42"); err != nil {
		t.Fatalf("issueAgentLeaf: %v", err)
	}
	if len(req.LeafCertDER) == 0 || len(req.IntermediateDER) == 0 || len(req.RootCertDER) == 0 {
		t.Fatal("approval must return leaf + intermediate + root DER")
	}

	// The agent rebuilds its verification pool from the served root and confirms ITS OWN leaf chains + pins.
	pool, err := AuthorityPoolFromRoot(req.RootCertDER)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	id, err := jip.VerifyPeerLeaf([][]byte{req.LeafCertDER, req.IntermediateDER}, pool, "agent-42")
	if err != nil || id != "agent-42" {
		t.Fatalf("issued leaf must verify to served root, UUID-pinned: id=%q err=%v", id, err)
	}

	// No CA / no leaf pubkey → additive no-op (legacy enroll keeps working).
	plain := &enrollReq{Kind: "agent", Subject: "x"}
	if err := es.issueAgentLeaf(nil, plain, "g"); err != nil || plain.LeafCertDER != nil {
		t.Fatalf("nil CA must be a no-op: err=%v der=%v", err, plain.LeafCertDER)
	}
}