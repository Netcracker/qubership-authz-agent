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

package policyir

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// deepExport returns a policySets document of one top-level set over a chain
// of depth-1 nested sets, each with a policySetId of 200 characters, and the
// policies in the innermost set.
func deepExport(depth int, policies string) []byte {
	id := func(i int) string { return fmt.Sprintf("%0200d", i) }
	var b strings.Builder
	b.WriteString(`{"policySets": [`)
	for i := 1; i <= depth; i++ {
		fmt.Fprintf(&b, `{"tenantId": "t", "policySetId": %q, "policySets": [`, id(i))
	}
	b.WriteString(`], "policies": [` + policies + `]}`)
	b.WriteString(strings.Repeat(`]}`, depth-1))
	b.WriteString(`]}`)
	return []byte(b.String())
}

// repeated returns n copies of the JSON value format, separated by commas,
// with %d in each replaced by its index.
func repeated(n int, format string) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(format, i)
	}
	return strings.Join(parts, ", ")
}

// loadCost loads doc and renders the text of every warning and dropped
// element of tenant t, as /health lists them. It returns that text's length
// and the bytes of heap that the export, its tree, and the text keep.
func loadCost(t *testing.T, doc []byte) (kept uint64, text int) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	e, err := FromRegular(doc, []byte(`{"pips": []}`))
	if err != nil {
		t.Fatal(err)
	}
	tree, ok := e.Trees["t"]
	if !ok {
		t.Fatalf("no tree of t: failed %v", e.Failed)
	}
	var lines []string
	for _, w := range tree.Warnings() {
		lines = append(lines, w.String())
	}
	for _, d := range e.Dropped["t"] {
		lines = append(lines, d.String())
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(e)
	for _, l := range lines {
		text += len(l)
	}
	return after.HeapAlloc - before.HeapAlloc, text
}

// The text of the warnings and the isolation notes of a load, and the heap
// the load keeps, stay within a few times the size of the export however deep
// its sets nest: a note names a node by the top-level set and the innermost
// set above it, not by every set between them.
func TestFromRegularKeepsTextWithinAFewTimesTheExportForADeepChain(t *testing.T) {
	const depth, n = 500, 10000
	for _, tc := range []struct {
		name   string
		policy string
	}{
		{"rules without an effect", `{"policyId": "p", "rules": [` +
			repeated(n, `{"ruleId": "r%d", "tenantId": "t", "target": "true"}`) + `]}`},
		{"policies with a blank target", repeated(n, `{"policyId": "p%d", "tenantId": "t", "target": " ", "rules": []}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := deepExport(depth, tc.policy)
			kept, text := loadCost(t, doc)
			if limit := 10 * len(doc); text > limit {
				t.Errorf("the warnings and dropped elements hold %d bytes of text, want at most %d, ten times the %d-byte export",
					text, limit, len(doc))
			}
			if limit := uint64(20 * len(doc)); kept > limit {
				t.Errorf("the load keeps %d bytes of heap, want at most %d, twenty times the %d-byte export",
					kept, limit, len(doc))
			}
		})
	}
}
