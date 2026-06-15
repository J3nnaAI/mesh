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
	"errors"
	"path/filepath"
	"testing"

	"github.com/J3nnaAI/mesh/jip"
)

func TestVerifyPoP(t *testing.T) {
	// A real identity proves possession; verifyPoP (→ jip.VerifyEnrollProof) accepts it.
	idFile := filepath.Join(t.TempDir(), "n.id")
	id, pub, err := jip.EnsureIdentity(idFile)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := jip.EnrollProofOfPossession(idFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyPoP(string(id), pub, sig); err != nil {
		t.Fatalf("valid PoP must pass: %v", err)
	}
	// A proof for a key you don't hold (different identity) must fail against this subject/pubkey.
	otherFile := filepath.Join(t.TempDir(), "o.id")
	_, _, _ = jip.EnsureIdentity(otherFile)
	otherSig, _ := jip.EnrollProofOfPossession(otherFile)
	if err := verifyPoP(string(id), pub, otherSig); !errors.Is(err, ErrPoP) {
		t.Fatalf("a proof from a different key must fail, got %v", err)
	}
}

func TestOOBBinding_SensitiveToKeySwap(t *testing.T) {
	pubA, _, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)
	a1 := oobBinding("node-1", pubA)
	if a1 != oobBinding("node-1", pubA) {
		t.Fatal("binding must be stable for the same identity")
	}
	if a1 == oobBinding("node-1", pubB) {
		t.Fatal("a swapped pubkey MUST change the operator-confirmed tag (that's the defense)")
	}
}

func TestUUIDRegistry_FirstClaimWins(t *testing.T) {
	reg := newUUIDRegistry()
	pubA, _, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := reg.claim("node-1", pubA); err != nil {
		t.Fatalf("first claim must succeed: %v", err)
	}
	if err := reg.claim("node-1", pubA); err != nil {
		t.Fatalf("same-key re-claim (renewal) must be idempotent: %v", err)
	}
	if err := reg.claim("node-1", pubB); !errors.Is(err, ErrUUIDClaimed) {
		t.Fatalf("a different key claiming an existing id must be refused, got %v", err)
	}
}

func TestGuardDevAutoApprove(t *testing.T) {
	if err := guardDevAutoApprove(true); err != nil {
		t.Fatalf("unset backdoor under enforcement is fine: %v", err)
	}
	t.Setenv("CONSOLE_DEV_AUTOAPPROVE", "1")
	if err := guardDevAutoApprove(false); err != nil {
		t.Fatalf("not enforcing → dev bypass tolerated: %v", err)
	}
	if err := guardDevAutoApprove(true); !errors.Is(err, ErrDevAutoApprove) {
		t.Fatalf("enforcing + backdoor set must refuse to start, got %v", err)
	}
}