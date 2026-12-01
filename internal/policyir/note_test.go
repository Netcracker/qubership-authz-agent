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

package policyir

import (
	"fmt"
	"strings"
	"testing"
)

// maxNoteBytes bounds the text of one warning or one dropped element of a
// load. Such a text names the top-level set, at most seven nested sets above
// the set at depth 8, a policy, and a rule, and gives a reason that quotes at
// most two texts of the export. Each label quotes at most [maxQuoted] bytes of
// an ID, written as up to four characters a byte, so a label is under 300
// bytes and a text under 4 KiB, whatever the IDs, keys, or conditions of the
// export.
const maxNoteBytes = 4096

// longText is 20000 bytes U+0001, each of which [strconv.Quote] writes as
// four characters, as JSON string content.
var longText = strings.Repeat(`\u0001`, 20000)

// longID returns a JSON string of longText followed by suffix: IDs from
// longID differ only past what a label quotes of them.
func longID(suffix string) string { return `"` + longText + suffix + `"` }

// Every kind of warning and dropped element names its node in text of at most
// maxNoteBytes, and the texts of two nodes differ, for a node at any depth up
// to 8 under IDs of 20000 bytes that differ only past what a label quotes of
// them. The two nodes are alike but for the top-level set at depth 1, and
// but for the nested set at depth 2 below that. Nothing at or below a set at
// depth 9 is noted: such a set refuses the tenant.
func TestFromRegularNotesEachNodeInBoundedTextThatNamesItAlone(t *testing.T) {
	t.Parallel()

	rule := func(fields string) string {
		return `"policies": [{"policyId": ` + longID("p") + `, "rules": [{"ruleId": ` + longID("r") + fields + `}]}]`
	}
	kinds := []struct {
		name string
		// set holds the members of the set at the depth under test, after
		// its policySetId.
		set string
	}{
		{"a rule without an effect", rule(``)},
		{"a comparison over subject.isM2M", rule(`, "effect": "ALLOW", "condition": "subject.isM2M == '` + longText + `'"`)},
		{"a rule with a blank condition", rule(`, "effect": "ALLOW", "condition": " "`)},
		{"a rule with a pattern regexp refuses", rule(`, "effect": "ALLOW", "condition": "resource.uri MATCH ` +
			strings.Repeat("a", 20000) + `)"`)},
		{"a rule with an operand that names no subject attribute", rule(`, "effect": "ALLOW", "condition": "subject.` +
			strings.Repeat("x", 20000) + `-y == 'v'"`)},
		{"a policy with a blank target", `"policies": [{"policyId": ` + longID("p") + `, "target": " "}]`},
		{"a set with a blank combiningAlgorithm", `"combiningAlgorithm": " "`},
		{"a set whose target a pattern regexp refuses", `"target": "resource.uri MATCH ` + strings.Repeat("a", 20000) + `)"`},
		{"an unknown key of a set", longID("k") + `: 0`},
		{"an unknown key of a policy", `"policies": [{"policyId": ` + longID("p") + `, ` + longID("k") + `: 0}]`},
		{"an unknown key of a rule", rule(`, "effect": "ALLOW", ` + longID("k") + `: 0`)},
	}
	// chain returns the set with the ID id at depth from, over nested sets
	// down to the set at depth, which holds members.
	var chain func(id string, from, depth int, members string) string
	chain = func(id string, from, depth int, members string) string {
		if from == depth {
			return `{"policySetId": ` + id + `, "tenantId": "t", ` + members + `}`
		}
		return `{"policySetId": ` + id + `, "tenantId": "t", "policySets": [` +
			chain(longID(fmt.Sprintf("n%d", from+1)), from+1, depth, members) + `]}`
	}
	for _, k := range kinds {
		for depth := 1; depth <= MaxSetDepth+1; depth++ {
			t.Run(fmt.Sprintf("%s at depth %d", k.name, depth), func(t *testing.T) {
				t.Parallel()
				var sets string
				if depth == 1 {
					sets = chain(longID("1"), 1, 1, k.set) + ", " + chain(longID("2"), 1, 1, k.set)
				} else {
					sets = `{"policySetId": ` + longID("top") + `, "tenantId": "t", "policySets": [` +
						chain(longID("1"), 2, depth, k.set) + ", " + chain(longID("2"), 2, depth, k.set) + `]}`
				}
				e := fromRegular(t, `[`+sets+`]`, `[]`)
				tr := tree(t, e, "t")
				var lines []string
				for _, w := range tr.Warnings() {
					lines = append(lines, w.String())
				}
				lines = append(lines, droppedOf(e, "t")...)
				want := 2
				if depth > MaxSetDepth {
					want = 0
					if len(tr.Unsupported()) == 0 {
						t.Errorf("Unsupported() is empty for a set at depth %d", depth)
					}
				}
				if len(lines) != want {
					t.Fatalf("got %d warnings and dropped elements, want %d: %.300q", len(lines), want, lines)
				}
				total := 0
				seen := map[string]bool{}
				for _, l := range lines {
					total += len(l)
					if len(l) > maxNoteBytes {
						t.Errorf("a text of %d bytes, want at most %d: %.300q…", len(l), maxNoteBytes, l)
					}
					if seen[l] {
						t.Errorf("two nodes share the text %.300q…", l)
					}
					seen[l] = true
				}
				if total > want*maxNoteBytes {
					t.Errorf("%d texts hold %d bytes, want at most %d", len(lines), total, want*maxNoteBytes)
				}
			})
		}
	}
}
