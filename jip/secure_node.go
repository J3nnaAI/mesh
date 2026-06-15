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
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"time"
)

// SecureOptions carries a node's identity-bound TLS material — the leaf cert (UUID URI-SAN, signed by the
// authority/issuing CA), its key, and the authority pool that is the ONLY trust anchor for verifying peers.
// The console issues these at enrollment; an agent author never builds them. Presence of this on Options is
// what makes a node secure (ADR §G3).
type SecureOptions struct {
	Leaf      *x509.Certificate
	LeafKey   ed25519.PrivateKey
	Authority *x509.CertPool
	// Intermediates are the issuing CA certs between the leaf and the root (leaf→root order, excluding the
	// root). A node PRESENTS these alongside its leaf so a peer can build the chain to the authority — required
	// under the two-tier console CA. Empty for the single-tier dev path (leaf chains straight to root).
	Intermediates []*x509.Certificate
}

type secureMaterial struct {
	leaf      *x509.Certificate
	leafKey   ed25519.PrivateKey
	authority *x509.CertPool
	chain     [][]byte // intermediates to present (DER), leaf→root order
	latch     *secureLatch
}

func secureFromOptions(o *SecureOptions) *secureMaterial {
	if o == nil || o.Leaf == nil || o.LeafKey == nil || o.Authority == nil {
		return nil
	}
	chain := make([][]byte, 0, len(o.Intermediates))
	for _, c := range o.Intermediates {
		if c != nil {
			chain = append(chain, c.Raw)
		}
	}
	return &secureMaterial{leaf: o.Leaf, leafKey: o.LeafKey, authority: o.Authority, chain: chain, latch: newSecureLatch(nil)}
}

// Secure reports whether this node serves identity-bound TLS.
func (n *Node) Secure() bool { return n.sec != nil }

// ListenAndServeTLS is the ONE-CALL secure lifecycle (ADR §0.6 — the whole point of "zero security code in
// an agent"): bind the listener, resolve and advertise ALL routable IPs over https (never 0.0.0.0/loopback),
// serve identity-bound TLS, and drive gossip — with NO transport or security code in the caller. An agent's
// main() is jip.New + RegisterTool + ListenAndServeTLS, nothing more.
//
// addr is the bind address; "" defaults to "0.0.0.0:0" (the OS picks a free port — never collides; deploy
// pins one via env). It fails loud (ErrNoRoutableIP) rather than advertise an unreachable endpoint, and
// refuses to run without an enrollment-issued cert.
func (n *Node) ListenAndServeTLS(ctx context.Context, addr string) error {
	if n.sec == nil {
		return errors.New("ListenAndServeTLS: node has no identity-bound cert — enroll for a secure node")
	}
	if addr == "" {
		addr = "0.0.0.0:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	eps, err := RoutableEndpoints(ln.Addr().String(), "https")
	if err != nil {
		_ = ln.Close()
		return err // fail loud: never advertise an unreachable / loopback endpoint
	}
	// Publish the resolved secure posture and re-sign presence so gossip carries the real https endpoints.
	n.self.Secure = true
	n.self.Endpoints = eps
	n.self.Endpoint = eps[0]
	if rec, e := n.self.signedPresence(time.Now()); e == nil {
		_ = n.reg.upsert(rec)
	}
	mux := http.NewServeMux()
	n.RegisterHandlers(mux)
	go func() { _ = n.Run(ctx) }()
	srv := &http.Server{Handler: mux, TLSConfig: secureServerTLS(n.sec.leaf, n.sec.leafKey, n.sec.chain...)}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	return srv.ServeTLS(ln, "", "") // cert + key come from TLSConfig
}