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

package agentkit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/J3nnaAI/mesh/jip"
)

// Secure-by-default mesh dialing (ADR §G1, agentkit side). agentkit reaches many peers through one shared
// http.Client, but identity-bound TLS must pin ONE UUID per handshake. The bridge: at TLS-dial time resolve
// the target address to the UUID of the gossiped peer that advertises it (its endpoint set is SIGNED — G2 —
// so the address→UUID map is authority-grade, not a hint), then pin the handshake to that UUID through the
// SHARED jip verifier (jip.SecureClientTLSConfig) so jip, agentkit, and the persona client never diverge.
// An address no gossiped peer claims is REFUSED — fail closed, never silently MITM-able.

// ErrUnknownPeer — a secure dial could not map the target address to a known mesh UUID, so identity cannot
// be pinned and the dial is refused.
var ErrUnknownPeer = errors.New("agentkit: secure dial to an unrecognised address — no gossiped peer pins this endpoint")

// hostPort normalises a URL or a bare host:port to host:port for matching a dial target against advertised
// endpoints (so "https://10.0.0.2:8471" and the dial addr "10.0.0.2:8471" compare equal).
func hostPort(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			h, p := u.Hostname(), u.Port()
			if p == "" {
				if u.Scheme == "https" {
					p = "443"
				} else {
					p = "80"
				}
			}
			return net.JoinHostPort(h, p)
		}
	}
	return raw
}

// peerUUIDForAddr resolves a dial address to the UUID of the gossiped peer advertising it.
func peerUUIDForAddr(node *jip.Node, addr string) (jip.UUID, bool) {
	want := hostPort(addr)
	for _, r := range node.Peers() {
		p := r.Payload
		eps := p.Endpoints
		if len(eps) == 0 && p.Endpoint != "" {
			eps = []string{p.Endpoint}
		}
		for _, e := range eps {
			if hostPort(e) == want {
				return p.ID, true
			}
		}
	}
	return "", false
}

// secureMeshClientTransport is agentkit's secure dialer: every TLS dial resolves the target to a gossiped
// peer UUID and pins the handshake to that identity via the shared jip verifier. An unrecognised address is
// refused (ErrUnknownPeer) — fail closed. revoked may be nil.
func secureMeshClientTransport(node *jip.Node, authority *x509.CertPool, revoked func(grantID string) bool) *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			id, ok := peerUUIDForAddr(node, addr)
			if !ok {
				return nil, ErrUnknownPeer
			}
			cfg := jip.SecureClientTLSConfig(authority, id, revoked)
			return (&tls.Dialer{Config: cfg}).DialContext(ctx, network, addr)
		},
	}
}
