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

// The console's mesh TLS CA (ADR §G4). The authority is already the mesh's root of trust for GRANTS (an
// ed25519 root key, served as a pubkey at /authority). For identity-bound TLS the same root of trust gets a
// second representation: an x509 ROOT CERT over that same key, anchoring a two-tier PKI (offline root →
// online issuing intermediate → node leaves). One trust anchor, two uses: ed25519 pubkey verifies grants,
// the root cert verifies TLS chains. The online intermediate carries its OWN key so it is rotatable under
// the (in prod, HSM-custodied) root without re-distributing the anchor.
//
// NOTE: issuance is wired into the enrollment-approval path + hardened (PoP / UUID uniqueness / OOB binding)
// in the deliberate G4 pass; this file is the CA construction + a leaf-issuance entry the handler will call.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/J3nnaAI/mesh/jip"
)

// meshCA is the console's TLS issuer: a jip.IssuingCA (two-tier) plus the root cert peers anchor on.
type meshCA struct {
	*jip.IssuingCA
	rootCert *x509.Certificate
}

// newMeshCA builds the two-tier CA over the authority's existing ed25519 ROOT key (so grant-signing and the
// TLS root share one trust anchor) and a SEPARATE online intermediate key. caTTL bounds the CA certs; leaf
// TTL is chosen per-issuance. In production rootPriv lives behind an HSM KeyStore — here it is the in-memory
// authority key.
func newMeshCA(rootPriv, interPriv ed25519.PrivateKey, caTTL time.Duration) (*meshCA, error) {
	rootKS := jip.NewMemKeyStore(rootPriv)
	root, err := jip.NewRootCA(rootKS, "j3nna-mesh-root", caTTL)
	if err != nil {
		return nil, err
	}
	interKS := jip.NewMemKeyStore(interPriv)
	inter, err := jip.NewIntermediateCA(root, rootKS, interKS, "j3nna-mesh-issuing", caTTL)
	if err != nil {
		return nil, err
	}
	return &meshCA{IssuingCA: jip.NewIssuingCA(root, inter, interKS), rootCert: root}, nil
}

// RootCertDER is the DER the console serves at /authority so an enrolling agent can build the trust pool it
// verifies every peer against (the TLS counterpart of the root pubkey it already serves for grants).
func (c *meshCA) RootCertDER() []byte { return c.rootCert.Raw }

// AuthorityPoolFromRoot rebuilds the verification pool from served root DER — the agent side of the anchor.
func AuthorityPoolFromRoot(rootDER []byte) (*x509.CertPool, error) {
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	p.AddCert(root)
	return p, nil
}

// caBlob persists the CA so the root cert + issuing intermediate are STABLE across console restarts (a
// regenerated root cert would re-anchor every peer). The root KEY itself lives in the authority's own store
// (HSM in prod); only the root CERT, the intermediate cert, and the intermediate key are persisted here.
type caBlob struct {
	RootCertDER  []byte `json:"root_cert_der"`
	InterCertDER []byte `json:"inter_cert_der"`
	InterKeyB64  string `json:"inter_key_b64"`
}

// loadOrInitMeshCA loads the persisted CA (stable anchor) or, on first run, builds it over the authority's
// root key and persists it 0600. Same trust anchor as grants (the root key), second representation for TLS.
func loadOrInitMeshCA(rootPriv ed25519.PrivateKey, caPath string, caTTL time.Duration) (*meshCA, error) {
	if data, err := os.ReadFile(caPath); err == nil {
		var b caBlob
		if json.Unmarshal(data, &b) == nil && len(b.RootCertDER) > 0 {
			root, e1 := x509.ParseCertificate(b.RootCertDER)
			inter, e2 := x509.ParseCertificate(b.InterCertDER)
			ik, e3 := base64.StdEncoding.DecodeString(b.InterKeyB64)
			if e1 == nil && e2 == nil && e3 == nil && len(ik) == ed25519.PrivateKeySize {
				ca := jip.NewIssuingCA(root, inter, jip.NewMemKeyStore(ed25519.PrivateKey(ik)))
				return &meshCA{IssuingCA: ca, rootCert: root}, nil
			}
		}
	}
	_, interPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ca, err := newMeshCA(rootPriv, interPriv, caTTL)
	if err != nil {
		return nil, err
	}
	blob, _ := json.Marshal(caBlob{
		RootCertDER:  ca.RootCertDER(),
		InterCertDER: ca.Intermediate().Raw,
		InterKeyB64:  base64.StdEncoding.EncodeToString(interPriv),
	})
	if e := os.MkdirAll(filepath.Dir(caPath), 0o700); e == nil {
		_ = os.WriteFile(caPath, blob, 0o600)
	}
	return ca, nil
}
