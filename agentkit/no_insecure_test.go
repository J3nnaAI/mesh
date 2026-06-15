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
	"reflect"
	"testing"
)

// ADR §G3 / §7 row 2: agentkit.Options must expose NO insecure-TLS toggle (secure is the only verified path).
func TestOptions_NoInsecureToggle(t *testing.T) {
	if _, ok := reflect.TypeOf(Options{}).FieldByName("InsecureTLS"); ok {
		t.Fatal("agentkit.Options must have NO InsecureTLS field")
	}
}