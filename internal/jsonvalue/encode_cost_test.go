//go:build unix && complexity

// Copyright 2024-2026 Netcracker Technology Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package jsonvalue

import (
	"runtime"
	"strings"
	"testing"
)

// A value far past the limit costs what the limit allows, not what the value
// holds: the writer stops at the limit.
func TestEncodeLimitStopsWritingAtTheLimit(t *testing.T) {
	long := strings.Repeat("a", 1<<20)
	list := make([]Value, 1000)
	for i := range list {
		list[i] = "abcdefgh"
	}
	for _, tc := range []struct {
		name string
		v    Value
	}{
		{"a text of 1 MiB", long},
		{"a text of 1 MiB of escapes", strings.Repeat("\n", 1<<20)},
		{"a number of 1 MiB", Number(strings.Repeat("1", 1<<20))},
		{"a list of 1000 texts", list},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const runs = 10
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for range runs {
				if got, ok := EncodeLimit(tc.v, 100); ok {
					t.Fatalf("EncodeLimit(v, 100) = %q, true, want no JSON and false", got)
				}
			}
			runtime.ReadMemStats(&after)
			// the text of 100 bytes and its growth take under 1 KiB a call
			if got := (after.TotalAlloc - before.TotalAlloc) / runs; got > 4<<10 {
				t.Errorf("EncodeLimit(v, 100) allocates %d bytes, want at most %d", got, 4<<10)
			}
		})
	}
}
