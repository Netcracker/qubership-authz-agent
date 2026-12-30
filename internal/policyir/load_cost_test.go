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
// element of tenant t, as /health lists them. It returns how many they are,
// that text's length, and the bytes of heap that the export, its tree, and
// the text keep.
func loadCost(t *testing.T, doc []byte) (kept uint64, notes, text int) {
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
	asWritten := func(a Algorithm) Algorithm { return a }
	for _, w := range append(tree.Warnings(), tree.EmptyListWarnings(asWritten, func(e Effect) Effect { return e },
		func(string) bool { return false })...) {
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
	return after.HeapAlloc - before.HeapAlloc, len(lines), text
}

// A load keeps at most maxNoteBytes of text for each noted node, and no more
// notes than the export has noted nodes, for IDs of 20000 bytes, for unknown
// keys, and for sets nested 8 and 500 deep. The heap the load keeps stays
// within thirty times the size of these exports, each of which carries at
// least 20 bytes per noted node.
func TestFromRegularKeepsBoundedTextPerNotedNode(t *testing.T) {
	const depth, n = 500, 10000
	longID := strings.Repeat("a", 20000)
	top := func(id, policies string) []byte {
		return []byte(fmt.Sprintf(`{"policySets": [{"tenantId": "t", "policySetId": %q, "policies": [%s]}]}`, id, policies))
	}
	for _, tc := range []struct {
		name string
		doc  []byte
		// nodes counts the noted nodes of doc.
		nodes int
	}{
		{"rules without an effect 500 sets deep", deepExport(depth, `{"policyId": "p", "rules": [`+
			repeated(n, `{"ruleId": "r%d", "tenantId": "t", "target": "true"}`)+`]}`), n},
		{"policies with a blank target 500 sets deep",
			deepExport(depth, repeated(n, `{"policyId": "p%d", "tenantId": "t", "target": " ", "rules": []}`)), n},
		{"rules with an unknown key 500 sets deep", deepExport(depth, `{"policyId": "p", "rules": [`+
			repeated(n, `{"ruleId": "r%d", "tenantId": "t", "target": "true", "effect": "ALLOW", "x": 0}`)+`]}`), n},
		{"rules without an effect 8 sets deep", deepExport(MaxSetDepth, `{"policyId": "p", "rules": [`+
			repeated(n, `{"ruleId": "r%d", "tenantId": "t", "target": "true"}`)+`]}`), n},
		{"DENY rules without a predicate 8 sets deep", deepExport(MaxSetDepth, `{"policyId": "p",
			"combiningAlgorithm": "PERMIT_UNLESS_DENY", "rules": [`+
			repeated(n, `{"ruleId": "r%d", "tenantId": "t", "target": "true", "effect": "DENY", "condition": "resource.a == 'x'"}`)+`]}`), n},
		{"ALLOW rules beside a DENY rule in another dialect 8 sets deep", deepExport(MaxSetDepth, `{"policyId": "p",
			"combiningAlgorithm": "DENY_OVERRIDES", "rules": [`+
			repeated(n-1, `{"ruleId": "r%d", "tenantId": "t", "target": "true", "effect": "ALLOW", "rsqlPredicate": "a==1"}`)+
			`, {"ruleId": "d", "tenantId": "t", "target": "true", "effect": "DENY", "sqlPredicate": "a = 1"}]}`), n},
		{"DENY rules beside an ALLOW rule in another dialect 8 sets deep", deepExport(MaxSetDepth, `{"policyId": "p",
			"combiningAlgorithm": "DENY_OVERRIDES", "rules": [`+
			repeated(n-1, `{"ruleId": "r%d", "tenantId": "t", "target": "true", "effect": "DENY", "rsqlPredicate": "a==1"}`)+
			`, {"ruleId": "a", "tenantId": "t", "target": "true", "effect": "ALLOW", "sqlPredicate": "a = 1"}]}`), n},
		{"rules with an unknown key 8 sets deep", deepExport(MaxSetDepth, `{"policyId": "p", "rules": [`+
			repeated(n, `{"ruleId": "r%d", "tenantId": "t", "target": "true", "effect": "ALLOW", "x": 0}`)+`]}`), n},
		{"a policy with 10000 unknown keys 500 sets deep", deepExport(depth, `{"policyId": "p", `+
			repeated(n, `"x%d": 0`)+`}`), n},
		{"a set ID of 20000 bytes over policies whose rule has no effect",
			top(longID, repeated(2000, `{"policyId": "p%d", "rules": [{"ruleId": "r"}]}`)), 2000},
		{"a set ID of 20000 bytes over policies with a blank target",
			top(longID, repeated(2000, `{"policyId": "p%d", "target": " ", "rules": [{"ruleId": "r"}]}`)), 2000},
		{"a policy ID of 20000 bytes over rules without an effect",
			top("s", fmt.Sprintf(`{"policyId": %q, "rules": [%s]}`, longID, repeated(2000, `{"ruleId": "r%d"}`))), 2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kept, notes, text := loadCost(t, tc.doc)
			if notes > tc.nodes {
				t.Errorf("%d warnings and dropped elements, want at most %d, one per noted node", notes, tc.nodes)
			}
			if limit := notes * maxNoteBytes; text > limit {
				t.Errorf("%d warnings and dropped elements hold %d bytes of text, want at most %d", notes, text, limit)
			}
			if limit := uint64(30 * len(tc.doc)); kept > limit {
				t.Errorf("the load keeps %d bytes of heap, want at most %d, thirty times the %d-byte export",
					kept, limit, len(tc.doc))
			}
		})
	}
}
