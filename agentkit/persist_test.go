// Copyright 2026 J3nna Technologies, LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package agentkit

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/J3nnaAI/mesh/jip"
)

// TestBundleRoundTrip confirms the persisted credential bundle preserves every field a restart needs, and
// is written with 0600 perms (it holds the leaf private key — a secret).
func TestBundleRoundTrip(t *testing.T) {
	_, leafPriv, _ := ed25519.GenerateKey(nil)
	rootPub, _, _ := ed25519.GenerateKey(nil)
	m := &secureMaterials{
		grant:       &jip.Grant{ID: "g-1", Subject: "node-1", Tier: 1},
		root:        rootPub,
		leafPriv:    leafPriv,
		leafCertDER: []byte("leaf-der"),
		interDER:    []byte("inter-der"),
		rootCertDER: []byte("root-der"),
	}
	path := filepath.Join(t.TempDir(), "agent.creds")
	if err := saveBundle(path, m); err != nil {
		t.Fatalf("saveBundle: %v", err)
	}
	if fi, err := os.Stat(path); err != nil {
		t.Fatalf("stat: %v", err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Fatalf("credential bundle must be 0600 (it holds the leaf key), got %o", fi.Mode().Perm())
	}

	got, err := loadBundle(path)
	if err != nil {
		t.Fatalf("loadBundle: %v", err)
	}
	if got.grant.ID != "g-1" || got.grant.Subject != "node-1" {
		t.Fatalf("grant not preserved: %+v", got.grant)
	}
	if !bytes.Equal(got.leafPriv, leafPriv) || !bytes.Equal(got.root, rootPub) {
		t.Fatalf("keys not preserved")
	}
	if !bytes.Equal(got.leafCertDER, m.leafCertDER) || !bytes.Equal(got.interDER, m.interDER) || !bytes.Equal(got.rootCertDER, m.rootCertDER) {
		t.Fatalf("cert DERs not preserved")
	}
}

// TestLoadBundleRejectsIncomplete fails closed on a missing or malformed bundle (so LoadOrReEnrollSecure
// falls back to a fresh operator-approved enrollment rather than trusting junk).
func TestLoadBundleRejectsIncomplete(t *testing.T) {
	if _, err := loadBundle(filepath.Join(t.TempDir(), "nope.creds")); err == nil {
		t.Fatal("a missing bundle must error")
	}
	// Present but incomplete: a grant with no leaf material is not usable.
	path := filepath.Join(t.TempDir(), "partial.creds")
	if err := os.WriteFile(path, []byte(`{"grant":{"id":"g"}}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := loadBundle(path); err == nil {
		t.Fatal("an incomplete bundle (no leaf key/cert) must error")
	}
}
