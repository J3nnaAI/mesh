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
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// The console's mesh CA (ADR §G4 + decision #1). A two-tier PKI: an OFFLINE root (HSM / split custody) signs
// exactly one online issuing intermediate; the intermediate signs node leaves at enrollment. Compromise of
// the hot intermediate is recoverable by rotating it under the still-safe root. Peers anchor trust on the
// ROOT only (distributed at enrollment); a node serves [leaf, intermediate] so peers can build the chain.

// KeyStore custodies a CA signing key. The dev store (NewMemKeyStore) holds the key in memory; the PROD path
// is hardware-backed (HSM) — implementations live in this package so a CA key is never extractable through
// the public API (hence the unexported signer()).
type KeyStore interface {
	Public() ed25519.PublicKey
	signer() ed25519.PrivateKey
}

type memKeyStore struct{ priv ed25519.PrivateKey }

// NewMemKeyStore wraps an in-memory ed25519 key. DEV ONLY — production custody is an HSM-backed KeyStore.
func NewMemKeyStore(priv ed25519.PrivateKey) KeyStore        { return memKeyStore{priv} }
func (m memKeyStore) Public() ed25519.PublicKey              { return m.priv.Public().(ed25519.PublicKey) }
func (m memKeyStore) signer() ed25519.PrivateKey             { return m.priv }

func caSerial() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128)) }

// NewRootCA mints the OFFLINE root — path length 1, so it signs exactly one tier of issuing intermediate and
// NEVER node leaves directly. Its key belongs in an HSM / split custody.
func NewRootCA(ks KeyStore, commonName string, ttl time.Duration) (*x509.Certificate, error) {
	sn, err := caSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ks.Public(), ks.signer())
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// NewIntermediateCA mints the ONLINE issuing intermediate, signed by the root. It issues node leaves only
// (MaxPathLenZero).
func NewIntermediateCA(root *x509.Certificate, rootKS, interKS KeyStore, commonName string, ttl time.Duration) (*x509.Certificate, error) {
	sn, err := caSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, interKS.Public(), rootKS.signer())
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// IssuanceRecord is one entry in the issuance transparency log.
type IssuanceRecord struct {
	NodeID   UUID
	GrantID  string
	Serial   string
	IssuedAt time.Time
	NotAfter time.Time
}

// IssuingCA is the console's online issuer: the intermediate + its key (via KeyStore), issuing identity-bound
// node leaves and recording every issuance (transparency, so mis-issuance is detectable).
type IssuingCA struct {
	root         *x509.Certificate
	intermediate *x509.Certificate
	ks           KeyStore
	mu           sync.Mutex
	issued       []IssuanceRecord
}

func NewIssuingCA(root, intermediate *x509.Certificate, interKS KeyStore) *IssuingCA {
	return &IssuingCA{root: root, intermediate: intermediate, ks: interKS}
}

// AuthorityPool is the trust anchor peers verify presented leaves against — the ROOT only.
func (c *IssuingCA) AuthorityPool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.root)
	return p
}

// Intermediate is served by a node alongside its leaf so a peer can build the chain to the root.
func (c *IssuingCA) Intermediate() *x509.Certificate { return c.intermediate }

// IssueNodeLeaf issues a node's identity-bound leaf (UUID + grant URI-SANs) bound to grantID, and logs it.
func (c *IssuingCA) IssueNodeLeaf(nodeID UUID, grantID string, leafPub ed25519.PublicKey, ttl time.Duration) (*x509.Certificate, error) {
	if nodeID == "" {
		return nil, errors.New("issue: empty node id")
	}
	leaf, err := IssueLeafCert(c.intermediate, c.ks.signer(), nodeID, grantID, leafPub, ttl)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.issued = append(c.issued, IssuanceRecord{
		NodeID: nodeID, GrantID: grantID, Serial: fmt.Sprintf("%x", leaf.SerialNumber),
		IssuedAt: time.Now(), NotAfter: leaf.NotAfter,
	})
	c.mu.Unlock()
	return leaf, nil
}

// Issuances returns a copy of the transparency log.
func (c *IssuingCA) Issuances() []IssuanceRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]IssuanceRecord(nil), c.issued...)
}