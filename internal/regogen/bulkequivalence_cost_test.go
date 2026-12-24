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

package regogen

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// The bytes that the text of the type adds are those a request with a long type
// allocates past the same request with a short one.
func TestTheTextOfATypeIsReadOnceForTheOperationsOfAnEntry(t *testing.T) {
	const operations, size = 1000, 60000
	known := loadKnownFailures(t, "bulk-equivalence")
	m := equivalenceModule(t, equivalenceSet("s", "true", "ALLOW", "resource.a CONTAINS resourceType"))
	ops := make([]string, operations)
	for i := range ops {
		ops[i] = fmt.Sprintf("op%d", i)
	}
	allocated := func(act func()) int {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		act()
		runtime.ReadMemStats(&after)
		return int(after.TotalAlloc - before.TotalAlloc)
	}
	// costs are the bytes allocated to check the operations and to build their
	// inputs, for one entry of the type typ
	costs := func(typ string) (check, build int) {
		entry := equivalenceEntry(t, `{"a": ["x"]}`, ops...)
		entry.Type = NewKey(typ)
		entries := []Entry{entry}
		var items []*PreparedItem
		check = allocated(func() {
			var err error
			if _, items, err = PrepareBulk(m.ForEntries(entries), Request{}, entries); err != nil {
				t.Fatalf("PrepareBulk: %v", err)
			}
		})
		build = allocated(func() {
			for i, item := range items {
				in, err := item.Input()
				if err != nil {
					t.Fatalf("Input of %s: %v", ops[i], err)
				}
				in.Value()
			}
		})
		return check, build
	}
	costs("7") // the first run also fills the caches of the package
	shortCheck, shortBuild := costs("7")
	longCheck, longBuild := costs(strings.Repeat("T", size))
	// a hundred times the text, against a copy per operation
	const limit = 100 * size
	for _, tc := range []struct {
		name string
		got  int
	}{{"checking the operations", longCheck - shortCheck}, {"building their inputs", longBuild - shortBuild}} {
		t.Run(tc.name, func(t *testing.T) {
			failure := ""
			if tc.got > limit {
				failure = fmt.Sprintf("a type of %d bytes adds %d bytes over %d operations, want at most %d", size, tc.got, operations, limit)
			}
			known.report(t, "type cost/"+tc.name, failure)
		})
	}
	known.checkListed(t, "type cost/")
}
