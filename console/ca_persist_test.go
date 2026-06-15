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
	"path/filepath"
	"testing"
	"time"

	"github.com/J3nnaAI/mesh/jip"
)

// The persisted CA is STABLE across restarts: reloading yields the same root anchor, and leaves issued
// before AND after a reload both verify to it. (A regenerated root would re-anchor the whole mesh.)
func TestMeshCA_PersistsStableAnchor(t *testing.T) {
	_, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	caPath := filepath.Join(t.TempDir(), "console-ca.json")

	ca1, err := loadOrInitMeshCA(rootPriv, caPath, 10*time.Hour)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	lp1, _, _ := ed25519.GenerateKey(rand.Reader)
	leaf1, _ := ca1.IssueNodeLeaf("node-A", "g1", lp1, time.Hour)

	ca2, err := loadOrInitMeshCA(rootPriv, caPath, 10*time.Hour) // "restart"
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if string(ca1.RootCertDER()) != string(ca2.RootCertDER()) {
		t.Fatal("reload must yield the SAME root cert (stable anchor)")
	}
	// A leaf from BEFORE the reload and one issued AFTER both verify to the reloaded anchor (UUID-pinned).
	lp2, _, _ := ed25519.GenerateKey(rand.Reader)
	leaf2, _ := ca2.IssueNodeLeaf("node-B", "g2", lp2, time.Hour)
	pool, _ := AuthorityPoolFromRoot(ca2.RootCertDER())

	if id, err := jip.VerifyPeerLeaf([][]byte{leaf1.Raw, ca2.Intermediate().Raw}, pool, "node-A"); err != nil || id != "node-A" {
		t.Fatalf("pre-reload leaf must verify: id=%q err=%v", id, err)
	}
	if id, err := jip.VerifyPeerLeaf([][]byte{leaf2.Raw, ca2.Intermediate().Raw}, pool, "node-B"); err != nil || id != "node-B" {
		t.Fatalf("post-reload leaf must verify: id=%q err=%v", id, err)
	}
}