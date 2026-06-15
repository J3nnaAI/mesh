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
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// ErrNoRoutableIP signals a secure node found no externally-routable address to advertise. It MUST fail
// loud rather than gossip an unreachable / loopback / 0.0.0.0 endpoint (ADR §G2 — gossip carries real IPs).
var ErrNoRoutableIP = errors.New("jip: no routable IP to advertise")

// RoutableEndpoints resolves the externally-reachable URLs to advertise for a node bound to boundAddr (the
// listener's Addr().String(), e.g. "0.0.0.0:8451" or "100.95.204.77:8451"). The FOUNDATION owns advertise —
// an agent never computes its own advertise URL.
//
// Rules (ADR §G2 + the secure-by-default mandate):
//   - The port comes from boundAddr.
//   - If the bound host is unspecified (0.0.0.0 / ::), advertise EVERY global-unicast, non-loopback,
//     non-link-local interface IP — gossip carries the real reachable IPs, never 0.0.0.0.
//   - If the bound host is a concrete routable IP, advertise just that one.
//   - Loopback and link-local NEVER appear in the advertised set, so a NAT/proxy can't normalize a remote
//     peer onto a loopback address and obtain unverified transport.
//   - scheme is "https" for a secure node; "http" is the dev/loopback path only.
func RoutableEndpoints(boundAddr, scheme string) ([]string, error) {
	host, port, err := net.SplitHostPort(boundAddr)
	if err != nil {
		return nil, fmt.Errorf("routable: bad bound addr %q: %w", boundAddr, err)
	}
	if scheme == "" {
		scheme = "https"
	}
	mk := func(ip string) string {
		if strings.Contains(ip, ":") { // bracket IPv6 literals
			ip = "[" + ip + "]"
		}
		return scheme + "://" + ip + ":" + port
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
		// A concrete bound host: advertise exactly it — unless it's non-routable.
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return nil, fmt.Errorf("%w: bound to non-routable %s", ErrNoRoutableIP, host)
		}
		return []string{mk(ip.String())}, nil
	}
	// Unspecified bind (0.0.0.0 / ::) or a hostname → enumerate routable interface IPs.
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("routable: interfaces: %w", err)
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || !ip.IsGlobalUnicast() {
			continue
		}
		s := ip.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, mk(s))
	}
	sort.Strings(out) // deterministic order (callers try in order; stable input to the signed payload)
	if len(out) == 0 {
		return nil, ErrNoRoutableIP
	}
	return out, nil
}

// schemeOf returns an endpoint URL's scheme ("" if unparseable).
func schemeOf(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme)
}

// isPlaintextEndpoint reports whether an endpoint is plaintext http (anything not https).
func isPlaintextEndpoint(endpoint string) bool { return schemeOf(endpoint) != "https" }

// secureLatch is the durable, monotonic, identity-pinned record of which peer UUIDs have EVER been observed
// secure=true. Once latched, the node MUST refuse to dial that UUID over plaintext — a signed http:// record
// from a latched id is an attack, not a legitimate downgrade (ADR §G2). Monotonic: it never un-latches.
type secureLatch struct {
	mu      sync.RWMutex
	secure  map[UUID]bool
	persist func(map[UUID]bool) // optional durable sink (file/db); nil in tests / pure-memory
}

func newSecureLatch(persist func(map[UUID]bool)) *secureLatch {
	return &secureLatch{secure: map[UUID]bool{}, persist: persist}
}

// observe records that id was seen secure=true. No-op for secure=false (monotonic — never downgrades).
func (l *secureLatch) observe(id UUID, secure bool) {
	if !secure || id == "" {
		return
	}
	l.mu.Lock()
	if l.secure[id] {
		l.mu.Unlock()
		return
	}
	l.secure[id] = true
	var snap map[UUID]bool
	if l.persist != nil {
		snap = make(map[UUID]bool, len(l.secure))
		for k, v := range l.secure {
			snap[k] = v
		}
	}
	l.mu.Unlock()
	if snap != nil {
		l.persist(snap)
	}
}

// latched reports whether id has ever been observed secure (so plaintext to it must be refused).
func (l *secureLatch) latched(id UUID) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.secure[id]
}

// load seeds the latch from durable state at startup (monotonic union).
func (l *secureLatch) load(state map[UUID]bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, v := range state {
		if v {
			l.secure[k] = true
		}
	}
}

// dialDecision is the outcome of chooseDial: which endpoint to reach a peer at, and whether identity-bound
// TLS (pinned to the peer's UUID) is required. Empty endpoint + error == do not dial.
type dialDecision struct {
	endpoint string
	secure   bool
}

// ErrRefusePlaintext — a secure or latched peer is only reachable over TLS; plaintext is refused (a signed
// http:// record from a latched id is an attack, not a downgrade we honor). ADR §G2.
var ErrRefusePlaintext = errors.New("jip: refusing plaintext to a secure/latched peer")

// chooseDial decides how (or whether) to reach a peer from its gossiped posture + this node's state. It is
// the downgrade gate: it first updates the monotonic latch from the (signed) secure flag, then forbids any
// plaintext endpoint when the peer is — or has EVER been — secure, or when this node is secure. Endpoints are
// tried in their signed order; https is always preferred.
func chooseDial(peer PresencePayload, latch *secureLatch, selfSecure bool) (dialDecision, error) {
	if latch != nil {
		latch.observe(peer.ID, peer.Secure) // monotonic: a signed secure=true latches this id forever
	}
	latched := latch != nil && latch.latched(peer.ID)
	mustSecure := peer.Secure || latched || selfSecure

	eps := peer.Endpoints
	if len(eps) == 0 && peer.Endpoint != "" {
		eps = []string{peer.Endpoint}
	}
	for _, ep := range eps {
		if isPlaintextEndpoint(ep) {
			if mustSecure {
				continue // never plaintext to a secure/latched peer — keep looking for an https endpoint
			}
			return dialDecision{endpoint: ep, secure: false}, nil
		}
		return dialDecision{endpoint: ep, secure: true}, nil
	}
	if mustSecure {
		return dialDecision{}, fmt.Errorf("%w: id=%s (latched=%v peerSecure=%v selfSecure=%v)",
			ErrRefusePlaintext, peer.ID, latched, peer.Secure, selfSecure)
	}
	return dialDecision{}, fmt.Errorf("jip: no dialable endpoint for %s", peer.ID)
}

// ErrUnknownPeer — a secure dial could not map the target address to a known mesh UUID (no gossiped peer
// advertises it), so identity cannot be pinned and the dial is refused. Fail closed — never MITM-able.
var ErrUnknownPeer = errors.New("jip: secure dial to an unrecognised address — no gossiped peer pins this endpoint")

// hostPortOf normalises a URL or bare host:port to host:port, for matching a dial target against the SIGNED
// advertised endpoint set (so "https://10.0.0.2:8451" and the dial addr "10.0.0.2:8451" compare equal).
func hostPortOf(raw string) string {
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

// registryUUIDForAddr resolves a dial address to the UUID of the gossiped peer advertising it. The endpoint
// set is signed (G2), so the address→UUID map is authority-grade, not a hint.
func registryUUIDForAddr(reg *Registry, addr string) (UUID, bool) {
	want := hostPortOf(addr)
	for _, rec := range reg.snapshot() {
		p := rec.Payload
		eps := p.Endpoints
		if len(eps) == 0 && p.Endpoint != "" {
			eps = []string{p.Endpoint}
		}
		for _, e := range eps {
			if hostPortOf(e) == want {
				return p.ID, true
			}
		}
	}
	return "", false
}

// splitSeedPin parses an identity-pinned seed "url#uuid" → (url, uuid, true); a plain seed → (seed, "", false).
// A secure node bootstraps from an UNKNOWN seed by pinning the UUID it expects there, so the very first dial
// is identity-verified (you must know WHO you bootstrap from — a bare URL is MITM-able on first contact).
func splitSeedPin(seed string) (string, UUID, bool) {
	if i := strings.LastIndex(seed, "#"); i >= 0 {
		if u := strings.TrimSpace(seed[i+1:]); u != "" {
			return seed[:i], UUID(u), true
		}
	}
	return seed, "", false
}