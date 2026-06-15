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
	"errors"
	"testing"

	"github.com/J3nnaAI/mesh/jip"
)

func TestHostPort_Normalises(t *testing.T) {
	cases := map[string]string{
		"https://10.0.0.2:8471":  "10.0.0.2:8471",
		"http://127.0.0.1:8480":  "127.0.0.1:8480",
		"10.0.0.2:8471":          "10.0.0.2:8471",
		"https://example.host":   "example.host:443",
		"http://example.host":    "example.host:80",
	}
	for in, want := range cases {
		if got := hostPort(in); got != want {
			t.Errorf("hostPort(%q) = %q, want %q", in, got, want)
		}
	}
}

// Fail-closed default: a node that knows no peer advertising the address cannot pin → refuses.
func TestSecureDial_FailsClosedOnUnknownAddr(t *testing.T) {
	n, err := jip.New(jip.Options{Caps: []string{"x"}})
	if err != nil {
		t.Fatalf("jip.New: %v", err)
	}
	if _, ok := peerUUIDForAddr(n, "203.0.113.9:9999"); ok {
		t.Fatal("an address no peer advertises must NOT resolve to a UUID")
	}
	tr := secureMeshClientTransport(n, nil, nil)
	_, derr := tr.DialTLSContext(context.Background(), "tcp", "203.0.113.9:9999")
	if !errors.Is(derr, ErrUnknownPeer) {
		t.Fatalf("secure dial to an unknown address must fail closed with ErrUnknownPeer, got %v", derr)
	}
}