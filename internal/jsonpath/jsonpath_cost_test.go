// Copyright 2024-2026 Netcracker Technology Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build unix && complexity

package jsonpath

import (
	"runtime"
	"strconv"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
)

// [*] and a slice stop before they copy the members of a value that an
// earlier step selected 4096 times, not after.
func TestSelect_StopsBeforeCopyingARepeatedValue(t *testing.T) {
	tests := []struct {
		name, leaf, last string
	}{
		{"[*] over a list", "[" + joined("1", 10000) + "]", "[*]"},
		{"a slice of a list", "[" + joined("1", 10000) + "]", "[0:]"},
		{"[*] over an object", "{" + memberList(10000) + "}", "[*]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, err := jsonvalue.Decode([]byte(inLists(tt.leaf, 12)))
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			p, err := Compile(twice12 + tt.last)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			r := p.Select(root)
			runtime.ReadMemStats(&after)
			const maxAlloc = 64 << 20
			if alloc := after.TotalAlloc - before.TotalAlloc; r.Kind != KindTooLarge || alloc > maxAlloc {
				t.Errorf("Select of twelve [0,0] then %s = %s after allocating %d bytes, want %s within %d bytes",
					tt.last, r.Kind, alloc, KindTooLarge, maxAlloc)
			}
		})
	}
}

// memberList returns the members "m0":1 to "m<n-1>":1 of an object.
func memberList(n int) string {
	members := make([]string, n)
	for i := range members {
		members[i] = `"m` + strconv.Itoa(i) + `":1`
	}
	return strings.Join(members, ",")
}
