// Copyright 2026 J3nna Technologies, LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package jip

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"
)

// TestVerifyGrantIssuedIgnoresExpiry is the core last-known-trust property: a grant that has EXPIRED still
// verifies as validly-issued (proof of prior approval) even though VerifyGrant rejects it for liveness. This
// is what lets a peer down past the short TTL re-enroll from its lapsed grant.
func TestVerifyGrantIssuedIgnoresExpiry(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(nil)
	peer := newControlledPeer()

	expired := peer.grant(rootPriv, -time.Hour) // issued, then lapsed
	if err := VerifyGrant(expired, rootPub, time.Now()); err == nil {
		t.Fatalf("VerifyGrant must reject an expired grant (liveness)")
	}
	if err := VerifyGrantIssued(expired, rootPub); err != nil {
		t.Fatalf("VerifyGrantIssued must accept an expired-but-validly-signed grant: %v", err)
	}
}

// TestVerifyGrantIssuedRejectsForged proves it is still a real authority check: a grant signed by another
// key, a tampered field, or verification under the wrong root are all rejected — expiry is the ONLY thing
// relaxed, not the signature.
func TestVerifyGrantIssuedRejectsForged(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(nil)
	peer := newControlledPeer()

	// Signed by a key that is not the authority root.
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	forged := peer.grant(otherPriv, time.Hour)
	if err := VerifyGrantIssued(forged, rootPub); err == nil {
		t.Fatalf("a grant not signed by the authority root must be rejected")
	}

	// Valid grant, but a field is tampered after signing (signature no longer matches).
	good := peer.grant(rootPriv, time.Hour)
	tampered := good
	tampered.Tier = good.Tier + 99
	if err := VerifyGrantIssued(tampered, rootPub); err == nil {
		t.Fatalf("a tampered grant must be rejected")
	}

	// Verified under the WRONG root.
	wrongRoot, _, _ := ed25519.GenerateKey(nil)
	if err := VerifyGrantIssued(good, wrongRoot); err == nil {
		t.Fatalf("verification under the wrong root must fail")
	}
}

// TestSignRenewalWithIdentityRoundTrip covers the standalone (no-Node) renewal signer used at cold start:
// it signs with the key in the identity file, so the result passes VerifyRenewal; and it refuses to sign a
// grant pinned to a DIFFERENT subject (a mismatched/foreign grant).
func TestSignRenewalWithIdentityRoundTrip(t *testing.T) {
	_, rootPriv, _ := ed25519.GenerateKey(nil)
	idFile := filepath.Join(t.TempDir(), "id.json")
	id, pub, err := EnsureIdentity(idFile)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	now := time.Now()
	g := Grant{ID: string(id) + "-g", Subject: string(id), PublicKey: pub, Tier: 1,
		IssuedAt: now.Add(-time.Hour).Unix(), NotAfter: now.Add(-time.Minute).Unix()} // lapsed, like a restart
	g.Signature = ed25519.Sign(rootPriv, GrantSigningBytes(g))

	req, err := SignRenewalWithIdentity(idFile, g, time.Now().Unix())
	if err != nil {
		t.Fatalf("SignRenewalWithIdentity: %v", err)
	}
	if err := VerifyRenewal(req, time.Now()); err != nil {
		t.Fatalf("a renewal signed from the identity file must verify (this is the cold-start PoP): %v", err)
	}

	// A grant for a different subject must not be signable by this identity.
	other := g
	other.Subject = string(id) + "-not-me"
	if _, err := SignRenewalWithIdentity(idFile, other, time.Now().Unix()); err == nil {
		t.Fatalf("must refuse to sign a renewal for a grant pinned to another subject")
	}
}
