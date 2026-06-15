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
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Identity-bound TLS (ADR §G1). A node's TLS leaf is signed by the mesh authority/issuing key and carries
// the node's mesh UUID as a `urn:j3nna:node:<uuid>` URI-SAN. Verification chains ONLY to the authority pool
// (never the system trust store) and asserts leaf-UUID == the intended target — IP-SANs carry zero trust.

var (
	// ErrCertChain — the presented leaf does not chain to OUR authority (a system-trusted but non-authority
	// cert lands here too: that is the point).
	ErrCertChain = errors.New("jip: leaf does not chain to the mesh authority")
	// ErrCertIdentity — the leaf's node UUID is missing or != the intended target node.
	ErrCertIdentity = errors.New("jip: leaf UUID does not match the target node")
	// ErrCertUsage — the leaf is a CA or lacks serverAuth (not a valid end-entity).
	ErrCertUsage = errors.New("jip: leaf is not a serverAuth end-entity")
	// ErrCertRevoked — the grant the leaf is bound to is in the CRL (per-handshake revocation).
	ErrCertRevoked = errors.New("jip: leaf's grant is revoked")
)

const (
	uriNodePrefix  = "j3nna:node:"  // urn:j3nna:node:<uuid>  — the durable identity (verified)
	uriGrantPrefix = "j3nna:grant:" // urn:j3nna:grant:<id>   — the grant the leaf is bound to (CRL check)
)

func nodeURI(id UUID) *url.URL  { return &url.URL{Scheme: "urn", Opaque: uriNodePrefix + string(id)} }
func grantURI(id string) *url.URL { return &url.URL{Scheme: "urn", Opaque: uriGrantPrefix + id} }

func opaqueAfter(u *url.URL, prefix string) (string, bool) {
	if u != nil && u.Scheme == "urn" && strings.HasPrefix(u.Opaque, prefix) {
		return strings.TrimPrefix(u.Opaque, prefix), true
	}
	return "", false
}

// uuidFromCert extracts the mesh node UUID from a leaf's URI-SANs.
func uuidFromCert(c *x509.Certificate) (UUID, bool) {
	for _, u := range c.URIs {
		if v, ok := opaqueAfter(u, uriNodePrefix); ok {
			return UUID(v), true
		}
	}
	return "", false
}

// grantIDFromCert extracts the grant id the leaf is bound to (for the per-handshake CRL check), if any.
func grantIDFromCert(c *x509.Certificate) (string, bool) {
	for _, u := range c.URIs {
		if v, ok := opaqueAfter(u, uriGrantPrefix); ok {
			return v, true
		}
	}
	return "", false
}

// SelfSignedCA mints a self-signed ed25519 CA cert — the offline root or online issuing intermediate. The
// console owns these; exposed here so issuance + verification share one definition. (ADR §G4 / decision #1.)
func SelfSignedCA(key ed25519.PrivateKey, commonName string, ttl time.Duration) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true, // issues leaves only — no further intermediates
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// IssueLeafCert signs an identity-bound TLS leaf for nodeID, bound to grantID, with leafPub as the leaf key.
// The leaf is long-lived (ttl) and DECOUPLED from the 5-min grant — revocation is the per-handshake CRL
// check on the embedded grant id (ADR §G1 lifecycle). The console calls this at enrollment.
func IssueLeafCert(issuer *x509.Certificate, issuerKey ed25519.PrivateKey, nodeID UUID, grantID string, leafPub ed25519.PublicKey, ttl time.Duration) (*x509.Certificate, error) {
	if nodeID == "" {
		return nil, errors.New("issue: empty node id")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	uris := []*url.URL{nodeURI(nodeID)}
	if grantID != "" {
		uris = append(uris, grantURI(grantID))
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "j3nna-node:" + string(nodeID)},
		URIs:                  uris,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, leafPub, issuerKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// VerifyPeerLeaf is the custom verification at the heart of the MITM-proof claim (ADR §G1). It:
//  1. parses the presented leaf (+ any intermediates),
//  2. verifies the chain to `authority` ONLY — never the system trust pool — requiring serverAuth EKU,
//  3. asserts the leaf is an end-entity (not a CA),
//  4. extracts the mesh UUID from the urn:j3nna:node URI-SAN and, when `expected` is non-empty, asserts it
//     equals the node we intended to reach.
//
// IP/DNS SAN matching and ServerName are deliberately NOT used: identity is the UUID, IPs are routing hints.
func VerifyPeerLeaf(rawCerts [][]byte, authority *x509.CertPool, expected UUID) (UUID, error) {
	if len(rawCerts) == 0 {
		return "", fmt.Errorf("%w: no cert presented", ErrCertChain)
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return "", fmt.Errorf("%w: parse: %v", ErrCertChain, err)
	}
	inter := x509.NewCertPool()
	for _, b := range rawCerts[1:] {
		if c, e := x509.ParseCertificate(b); e == nil {
			inter.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         authority, // ONLY our authority — a system-trusted non-authority cert fails here
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return "", fmt.Errorf("%w: %v", ErrCertChain, err)
	}
	if leaf.IsCA {
		return "", fmt.Errorf("%w: leaf is a CA", ErrCertUsage)
	}
	id, ok := uuidFromCert(leaf)
	if !ok {
		return "", fmt.Errorf("%w: no node URI-SAN", ErrCertIdentity)
	}
	if expected != "" && id != expected {
		return "", fmt.Errorf("%w: cert=%s want=%s", ErrCertIdentity, id, expected)
	}
	return id, nil
}

// revocationChecker reports whether a grant id is revoked (the node's CRL view). Satisfied by *revocationSet.
type revocationChecker interface{ revoked(grantID string) bool }

// secureClientTLS builds the TLS config for DIALING a secure peer: our own verification (UUID-pinned to the
// authority), never the system pool / ServerName, plus a per-handshake grant-CRL check. (ADR §G1, test 5/6.)
func secureClientTLS(authority *x509.CertPool, expected UUID, crl revocationChecker) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // we do our OWN verification in VerifyPeerCertificate — NOT the system pool
		MinVersion:         tls.VersionTLS13,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if _, err := VerifyPeerLeaf(raw, authority, expected); err != nil {
				return err
			}
			if crl != nil && len(raw) > 0 {
				if leaf, e := x509.ParseCertificate(raw[0]); e == nil {
					if gid, ok := grantIDFromCert(leaf); ok && crl.revoked(gid) {
						return fmt.Errorf("%w: grant=%s", ErrCertRevoked, gid)
					}
				}
			}
			return nil
		},
	}
}

// secureServerTLS builds the TLS config for SERVING with an identity-bound leaf. chain carries the issuing
// intermediates (leaf→root order, excluding the root) the server must PRESENT so a verifying peer can build
// the chain to the authority root — required for the two-tier console CA (a leaf alone won't chain).
func secureServerTLS(leaf *x509.Certificate, leafKey ed25519.PrivateKey, chain ...[]byte) *tls.Config {
	certs := append([][]byte{leaf.Raw}, chain...)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: certs, PrivateKey: leafKey, Leaf: leaf}},
	}
}

// secureDialClient returns an http.Client that reaches a SPECIFIC peer over identity-bound TLS, pinning the
// peer's UUID to the mesh authority (and applying the per-handshake grant-CRL check). It is the shared
// secure-dial primitive for all mirrored clients (jip / agentkit / persona) so the verification never
// diverges between them. timeout 0 == no timeout.
func secureDialClient(authority *x509.CertPool, peerID UUID, crl revocationChecker, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		TLSClientConfig:   secureClientTLS(authority, peerID, crl),
		ForceAttemptHTTP2: true,
	}}
}

// funcCRL adapts a predicate to the internal revocationChecker.
type funcCRL func(string) bool

func (f funcCRL) revoked(id string) bool { return f != nil && f(id) }

// SecureDialClient is the EXPORTED shared secure-dial primitive (ADR §G1): jip, agentkit, and the persona
// client all build their dialer through this ONE function so the identity-pinned verification never diverges
// between the three mirrored clients. `revoked` may be nil. The returned client reaches peerID over
// identity-bound TLS pinned to that UUID, chaining only to `authority`.
func SecureDialClient(authority *x509.CertPool, peerID UUID, revoked func(grantID string) bool, timeout time.Duration) *http.Client {
	return secureDialClient(authority, peerID, funcCRL(revoked), timeout)
}

// SecureClientTLSConfig is the EXPORTED per-peer TLS config (for hosts that own their own http.Client).
func SecureClientTLSConfig(authority *x509.CertPool, peerID UUID, revoked func(grantID string) bool) *tls.Config {
	return secureClientTLS(authority, peerID, funcCRL(revoked))
}

// SecureServerTLSConfig is the EXPORTED server TLS config for serving an identity-bound leaf. Pass the
// issuing intermediates (leaf→root order, excluding root) so peers can chain to the authority.
func SecureServerTLSConfig(leaf *x509.Certificate, leafKey ed25519.PrivateKey, chain ...[]byte) *tls.Config {
	return secureServerTLS(leaf, leafKey, chain...)
}

// secureRegistryClient is jip's OWN secure dialer for the gossip / room mesh paths: every TLS dial resolves
// the target address to the gossiped peer's UUID (registry; endpoints are signed, G2) and pins the handshake
// to that identity via the shared verifier. An unrecognised address is refused (ErrUnknownPeer) — fail closed.
// pins maps a host:port to a pre-known UUID for identity-pinned SEEDS — a peer not yet in the registry that
// we nonetheless know the identity of (so the bootstrap dial is verified). nil/empty when there are none.
func secureRegistryClient(reg *Registry, authority *x509.CertPool, crl revocationChecker, timeout time.Duration, pins map[string]UUID) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			id, ok := registryUUIDForAddr(reg, addr)
			if !ok {
				id, ok = pins[hostPortOf(addr)] // pinned-seed fallback for cold bootstrap
			}
			if !ok {
				return nil, ErrUnknownPeer
			}
			return (&tls.Dialer{Config: secureClientTLS(authority, id, crl)}).DialContext(ctx, network, addr)
		},
	}}
}