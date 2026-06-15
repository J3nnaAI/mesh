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

// Enrollment hardening primitives (ADR §G4). Enrollment is the moment an untrusted key becomes a trusted
// identity bound to a TLS cert — so it is exactly where a MITM tries to slip in. These pure, deterministic
// building blocks are the defenses the ingress composes; isolated here so each is independently testable
// before the deliberate handler integration wires them in.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/J3nnaAI/mesh/jip"
)

var (
	// ErrPoP — the requester did not prove possession of the private key for the pubkey it is enrolling.
	ErrPoP = errors.New("enroll: proof-of-possession failed — requester does not hold the claimed key")
	// ErrUUIDClaimed — the node id is already bound to a DIFFERENT key (first-claim-wins).
	ErrUUIDClaimed = errors.New("enroll: node id already claimed by a different key (first-claim-wins)")
	// ErrDevAutoApprove — the CI/dev auto-approve backdoor is set while enforcing secure enrollment.
	ErrDevAutoApprove = errors.New("enroll: CONSOLE_DEV_AUTOAPPROVE is set under secure enforcement — refusing to start")
)

// verifyPoP checks the requester proved possession of the private key for pubkey — so a caller can never
// enroll a key it does not control. The challenge + verification live in jip (VerifyEnrollProof) so the
// console, the agent, and every language SDK agree byte-for-byte.
func verifyPoP(subject string, pubkey, sig []byte) error {
	if !jip.VerifyEnrollProof(subject, pubkey, sig) {
		return ErrPoP
	}
	return nil
}

// oobBinding derives a stable display tag from hash(subject,pubkey) so the code the OPERATOR confirms is
// cryptographically bound to the exact identity being approved: a MITM that swaps the pubkey changes the
// tag, so the operator's out-of-band match fails. Complements the random oobCode with an identity binding.
func oobBinding(subject string, pubkey []byte) string {
	sum := sha256.Sum256(append(append([]byte(subject), 0), pubkey...))
	return hex.EncodeToString(sum[:4]) // 8 hex chars — human-comparable, identity-bound
}

// uuidRegistry enforces first-claim-wins: a node id is permanently bound to the first pubkey that claims it,
// so a later attacker cannot enroll an EXISTING id under a key it controls (identity-takeover defense). A
// re-enroll by the SAME key is idempotent (legitimate renewal / restart).
type uuidRegistry struct {
	mu     sync.Mutex
	claims map[string]string // uuid -> hex(pubkey)
}

func newUUIDRegistry() *uuidRegistry { return &uuidRegistry{claims: map[string]string{}} }

func (u *uuidRegistry) claim(uuid string, pubkey []byte) error {
	key := hex.EncodeToString(pubkey)
	u.mu.Lock()
	defer u.mu.Unlock()
	if existing, ok := u.claims[uuid]; ok {
		if existing != key {
			return fmt.Errorf("%w: %s", ErrUUIDClaimed, uuid)
		}
		return nil // same key re-claiming its own id — fine
	}
	u.claims[uuid] = key
	return nil
}

// guardDevAutoApprove refuses to start when the dev auto-approve backdoor is set under secure enforcement —
// a production deploy must never silently retain the CI bypass. ADR §G4: refuse-to-start, not warn.
func guardDevAutoApprove(enforcing bool) error {
	if enforcing && os.Getenv("CONSOLE_DEV_AUTOAPPROVE") != "" {
		return ErrDevAutoApprove
	}
	return nil
}
