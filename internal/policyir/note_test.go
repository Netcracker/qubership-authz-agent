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
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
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

// A cut never splits a rune: Clip ends at the start of the rune that
// straddles byte 64, and Excerpt keeps whole runes on both sides of its gap.
func TestACutEndsAtARuneBoundary(t *testing.T) {
	t.Parallel()
	a := func(n int) string { return strings.Repeat("a", n) }
	for _, tc := range []struct {
		name, in, want string
	}{
		{"64 bytes", a(64), a(64)},
		{"65 bytes", a(65), a(64) + "…"},
		{"a two-byte rune at byte 63", a(63) + "é" + "tail", a(63) + "…"},
		{"a four-byte rune at byte 61", a(61) + "😀" + "tail", a(61) + "…"},
		{"a four-byte rune at byte 60", a(60) + "😀" + "tail", a(60) + "😀" + "…"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Clip(tc.in); got.String() != tc.want {
				t.Errorf("Clip(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
	for _, n := range []int{maxExcerpt, maxExcerpt + 1} {
		in := a(n)
		got := Excerpt(in).String()
		if cut := n > maxExcerpt; cut != (got != in) || len(got) > maxExcerpt {
			t.Errorf("Excerpt of %d bytes = %q (%d bytes), want it cut: %t, and at most %d bytes",
				n, got, len(got), cut, maxExcerpt)
		}
	}
	in := strings.Repeat("é", 1000)
	got := Excerpt(in).String()
	if !utf8.ValidString(got) || len(got) > maxExcerpt || !strings.HasPrefix(got, "éé") ||
		!strings.HasSuffix(got, "éé") || !strings.Contains(got, " … ") {
		t.Errorf("Excerpt of 1000 runes é = %q (%d bytes), want valid UTF-8 of at most %d bytes, "+
			"its start and end, and \" … \" between them", got, len(got), maxExcerpt)
	}
}

// Textf cuts each argument by its kind before it formats them, and Join and
// Textf cut what they build to MaxText bytes whatever their arguments hold.
func TestTextfAndJoinCutTheirArguments(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 20000)
	got := Textf("%s|%s|%s|%d|%v", long, Quote(long), errors.New(long), 20000, true)
	want := strings.Repeat("x", 64) + `…|"` + strings.Repeat("x", 64) + `"…|` +
		Excerpt(long).String() + "|20000|true"
	if got.String() != want {
		t.Errorf("Textf(long string, Quote(long), error(long), 20000, true) = %q, want %q", got, want)
	}
	other := Textf("%s|%v", stringer{long}, []string{long})
	if want := Excerpt(long).String() + "|" + Excerpt(fmt.Sprint([]string{long})).String(); other.String() != want {
		t.Errorf("Textf(Stringer of long, []string{long}) = %q, want %q", other, want)
	}
	if s := Textf("%s", namedString(long)); s.String() != Clip(long).String() {
		t.Errorf("Textf of a string type with a String method = %q, want it cut as Clip cuts it", s)
	}
	for _, n := range []int{MaxText, MaxText + 1} {
		j := Join("", Text{strings.Repeat("x", n)})
		if cut := n > MaxText; cut != (len(j.String()) != n) || len(j.String()) > MaxText {
			t.Errorf("Join of %d bytes holds %d bytes, want it cut: %t, and at most %d bytes", n, len(j.String()), cut, MaxText)
		}
	}
	parts := make([]Text, 10000)
	for i := range parts {
		parts[i] = Clip(long)
	}
	joined := Join(" > ", parts[:10]...)
	if got := Textf("reason: %s", joined).String(); got != "reason: "+joined.String() {
		t.Errorf("Textf shortened a Text of %d bytes to %q", len(joined.String()), got)
	}
	if j := Join(" > ", parts...); len(j.String()) > MaxText {
		t.Errorf("Join of 10000 clipped parts holds %d bytes, want at most %d", len(j.String()), MaxText)
	}
	if tf := Textf(strings.Repeat("%s", 1000), make([]any, 1000)...); len(tf.String()) > MaxText {
		t.Errorf("Textf of 1000 arguments holds %d bytes, want at most %d", len(tf.String()), MaxText)
	}
}

// stringer is a value of another kind than string whose String method gives
// its text.
type stringer struct{ s string }

func (s stringer) String() string { return s.s }

// namedString is a string type with a String method.
type namedString string

func (s namedString) String() string { return string(s) }
