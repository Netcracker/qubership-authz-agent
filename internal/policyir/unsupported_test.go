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
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTreeUnsupportedIsEmptyForAValidTree(t *testing.T) {
	t.Parallel()

	p := validParts()
	tree, err := NewTree(p.simplified, p.sets, p.pips)
	if err != nil {
		t.Fatal(err)
	}
	if got := tree.Unsupported(); len(got) != 0 {
		t.Errorf("Unsupported() = %v, want none", got)
	}
}

// An iterate counts as nested under any iterating ancestor, not only under its
// parent, so s4 below s3, which does not iterate, is reported too.
func TestTreeUnsupportedListsEveryForm(t *testing.T) {
	t.Parallel()

	p := validParts()
	p.simplified[0].Policies[0].Condition = one(PlaceSimplified,
		Compare{Op: OpEQ, Left: Unsupported{Form: FormJSONPath, Text: "resource.a[:]"}, Right: String{Value: "x"}})
	p.rule().Condition = one(PlaceRuleCondition,
		readOp, Unsupported{Form: FormSyntax, Text: "resource.a  == 1"})
	p.sets[0].Policies[0].Target = one(PlacePolicyTarget,
		Compare{Op: OpEQ, Left: Resource{Path: ".a"}, Right: Unsupported{Form: FormJSONPath, Text: "resource.b[:]"}})
	p.sets[0].Sets = append(p.sets[0].Sets,
		&PolicySet{ID: "s3", Sets: []*PolicySet{{ID: "s4", Iterate: &Iterate{Var: "w", Algorithm: AlgorithmDenyOverrides}}}})
	p.pips[0].Unsupported = "query, body"
	tree, err := NewTree(p.simplified, p.sets, p.pips)
	if err != nil {
		t.Fatal(err)
	}

	want := []Finding{
		{Where: `pip "subject.region"`, Form: FormPIPExtension, Text: "query, body"},
		{Where: `simplified "d"/"c"/"uri" > policy "sp1" > condition`, Form: FormJSONPath, Text: "resource.a[:]"},
		{Where: `set "s1" > policy "p1" > target`, Form: FormJSONPath, Text: "resource.b[:]"},
		{Where: `set "s1" > policy "p1" > rule "r1" > condition`, Form: FormSyntax, Text: "resource.a  == 1"},
		{Where: `set "s1" > set "s3" > set "s4"`, Form: FormNestedIterate, Text: "iterate var w"},
	}
	if got := tree.Unsupported(); !slices.Equal(got, want) {
		t.Errorf("Unsupported() =\n%v\nwant\n%v", got, want)
	}
}

// Findings in two sibling sets that share an ID name each set by its position.
func TestTreeUnsupportedTellsApartSiblingsThatShareAnID(t *testing.T) {
	t.Parallel()

	target := func(text string) *Condition {
		return &Condition{Place: PlaceSetTarget, Disjuncts: [][]Atom{{Unsupported{Form: FormSyntax, Text: text}}}}
	}
	tree, err := NewTree(nil, []*PolicySet{{ID: "s", Target: target("a")}, {ID: "s", Target: target("b")}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	want := []Finding{
		{Where: `set "s" #0 > target`, Form: FormSyntax, Text: "a"},
		{Where: `set "s" #1 > target`, Form: FormSyntax, Text: "b"},
	}
	if got := tree.Unsupported(); !slices.Equal(got, want) {
		t.Errorf("Unsupported() =\n%v\nwant\n%v", got, want)
	}
}

func TestTreeVisitUnsupportedStopsEarlyAndTruncatesLabels(t *testing.T) {
	t.Parallel()

	longDomain := strings.Repeat("\u0434", 200) // 400 UTF-8 bytes
	longComp := strings.Repeat("\u0446", 200)
	longRes := strings.Repeat("\u0440", 200)
	longSetID := strings.Repeat("\u044f", 200)
	longPolicyID := strings.Repeat("\u043f", 200)
	longRuleID := strings.Repeat("\u043a", 200)

	p := validParts()
	p.simplified[0].Domain = longDomain
	p.simplified[0].Component = longComp
	p.simplified[0].ResourceType = longRes
	p.simplified[0].Policies[0].ID = longPolicyID
	p.simplified[0].Policies[0].Condition = one(PlaceSimplified,
		Compare{
			Op:    OpEQ,
			Left:  Unsupported{Form: FormJSONPath, Text: "resource.a[:]"},
			Right: Unsupported{Form: FormJSONPath, Text: "resource.b[:]"},
		})
	p.sets[0].ID = longSetID
	p.sets[0].Policies[0].ID = longPolicyID
	p.sets[0].Policies[0].Rules[0].ID = longRuleID
	p.sets[0].Policies[0].Rules[0].Condition = one(PlaceRuleCondition, Unsupported{Form: FormSyntax, Text: "bad"})
	p.sets[0].Sets = append(p.sets[0].Sets,
		&PolicySet{ID: "nested", Iterate: &Iterate{Var: "w", Algorithm: AlgorithmDenyOverrides}})

	tree, err := NewTree(p.simplified, p.sets, p.pips)
	if err != nil {
		t.Fatal(err)
	}

	var all []Finding
	tree.VisitUnsupported(32, func(f Finding) bool {
		all = append(all, f)
		return true
	})
	if len(all) != 4 {
		t.Fatalf("VisitUnsupported(32, all) returned %d findings (%+v), want 4", len(all), all)
	}
	for i, f := range all {
		if !utf8.ValidString(f.Where) {
			t.Errorf("finding[%d].Where is not valid UTF-8: %q", i, f.Where)
		}
		if len(f.Where) > 256 {
			t.Errorf("finding[%d].Where len = %d (%q), want truncated labels", i, len(f.Where), f.Where)
		}
	}
	if all[0].Text != "resource.a[:]" || all[1].Text != "resource.b[:]" {
		t.Errorf("Compare sides = %q, %q, want resource.a[:], resource.b[:]", all[0].Text, all[1].Text)
	}
	if all[3].Form != FormNestedIterate {
		t.Errorf("all[3].Form = %q, want %q", all[3].Form, FormNestedIterate)
	}

	var stopped []Finding
	tree.VisitUnsupported(32, func(f Finding) bool {
		stopped = append(stopped, f)
		return len(stopped) < 2
	})
	if len(stopped) != 2 {
		t.Errorf("VisitUnsupported(stop at 2) returned %d findings, want 2", len(stopped))
	}
}

func TestTreeVisitUnsupportedTruncatesLabels(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		id        string
		maxBytes  int
		wantWhere string
	}{
		{
			name:      "zero limit leaves label unchanged",
			id:        "abcdefghij",
			maxBytes:  0,
			wantWhere: `set "abcdefghij" > target`,
		},
		{
			name:      "negative limit leaves label unchanged",
			id:        "abcdefghij",
			maxBytes:  -1,
			wantWhere: `set "abcdefghij" > target`,
		},
		{
			name:      "label shorter than limit is unchanged",
			id:        "ab",
			maxBytes:  6,
			wantWhere: `set "ab" > target`,
		},
		{
			name:      "label equal to limit is unchanged",
			id:        "abcdef",
			maxBytes:  6,
			wantWhere: `set "abcdef" > target`,
		},
		{
			name:      "label longer than limit above ellipsis length ends with ellipsis",
			id:        "abcdefghij",
			maxBytes:  6,
			wantWhere: `set "abc..." > target`,
		},
		{
			name:      "multibyte label truncated above ellipsis length stays on rune boundary",
			id:        "\u0434\u0434\u0434\u0434",
			maxBytes:  6,
			wantWhere: "set \"\u0434...\" > target",
		},
		{
			name:      "limit equal to ellipsis length drops ellipsis",
			id:        "abcdef",
			maxBytes:  3,
			wantWhere: `set "abc" > target`,
		},
		{
			name:      "multibyte label at ellipsis length stays on rune boundary",
			id:        "\u0434\u0434",
			maxBytes:  3,
			wantWhere: "set \"\u0434\" > target",
		},
		{
			name:      "limit below ellipsis length truncates without ellipsis",
			id:        "abcdef",
			maxBytes:  2,
			wantWhere: `set "ab" > target`,
		},
		{
			name:      "multibyte rune wider than limit truncates to empty",
			id:        "\u0434\u0434",
			maxBytes:  1,
			wantWhere: `set "" > target`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tree, err := NewTree(nil, []*PolicySet{{
				ID:     tc.id,
				Target: one(PlaceSetTarget, Unsupported{Form: FormSyntax, Text: "x"}),
			}}, nil)
			if err != nil {
				t.Fatalf("NewTree(id=%q): %v", tc.id, err)
			}
			var got []Finding
			tree.VisitUnsupported(tc.maxBytes, func(f Finding) bool {
				got = append(got, f)
				return true
			})
			if len(got) != 1 {
				t.Fatalf("VisitUnsupported(%d) returned %d findings (%v), want 1", tc.maxBytes, len(got), got)
			}
			if got[0].Where != tc.wantWhere {
				t.Errorf("VisitUnsupported(%d) Where = %q, want %q", tc.maxBytes, got[0].Where, tc.wantWhere)
			}
		})
	}
}

func TestTreeVisitUnsupportedContinuesAfterNestedIterate(t *testing.T) {
	t.Parallel()

	tree, err := NewTree(nil, []*PolicySet{{
		ID:      "outer",
		Iterate: &Iterate{Var: "v", Algorithm: AlgorithmPermitOverrides},
		Sets: []*PolicySet{
			{
				ID:      "inner",
				Iterate: &Iterate{Var: "w", Algorithm: AlgorithmDenyOverrides},
				Target:  one(PlaceSetTarget, Unsupported{Form: FormSyntax, Text: "inner target"}),
			},
			{
				ID:     "after",
				Target: one(PlaceSetTarget, Unsupported{Form: FormSyntax, Text: "after target"}),
			},
		},
	}}, nil)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}

	want := []Finding{
		{Where: `set "outer" > set "inner"`, Form: FormNestedIterate, Text: "iterate var w"},
		{Where: `set "outer" > set "inner" > target`, Form: FormSyntax, Text: "inner target"},
		{Where: `set "outer" > set "after" > target`, Form: FormSyntax, Text: "after target"},
	}
	if got := tree.Unsupported(); !slices.Equal(got, want) {
		t.Errorf("Unsupported() =\n%v\nwant\n%v", got, want)
	}
}

func TestTreeVisitUnsupportedStopsWhenVisitReturnsFalse(t *testing.T) {
	t.Parallel()

	p := validParts()
	p.pips[0].Unsupported = "ext"
	p.simplified[0].Policies[0].Condition = one(PlaceSimplified,
		Compare{Op: OpEQ, Left: Unsupported{Form: FormJSONPath, Text: "simp.a"}, Right: String{Value: "x"}})
	p.sets[0].Target = one(PlaceSetTarget, Unsupported{Form: FormSyntax, Text: "set target"})
	p.sets[0].Policies[0].Target = one(PlacePolicyTarget, Unsupported{Form: FormSyntax, Text: "policy target"})
	p.rule().Target = one(PlaceRuleTarget, Unsupported{Form: FormSyntax, Text: "rule target"})
	p.rule().Condition = one(PlaceRuleCondition, Unsupported{Form: FormSyntax, Text: "rule cond"})
	p.sets[0].Sets = []*PolicySet{
		{
			ID:      "nested",
			Iterate: &Iterate{Var: "w", Algorithm: AlgorithmDenyOverrides},
			Target:  one(PlaceSetTarget, Unsupported{Form: FormSyntax, Text: "nested target"}),
		},
	}
	p.sets = append(p.sets, &PolicySet{
		ID:     "second",
		Target: one(PlaceSetTarget, Unsupported{Form: FormSyntax, Text: "second target"}),
	})

	tree, err := NewTree(p.simplified, p.sets, p.pips)
	if err != nil {
		t.Fatalf("NewTree: %v", err)
	}
	wantAll := []Finding{
		{Where: `pip "subject.region"`, Form: FormPIPExtension, Text: "ext"},
		{Where: `simplified "d"/"c"/"uri" > policy "sp1" > condition`, Form: FormJSONPath, Text: "simp.a"},
		{Where: `set "s1" > target`, Form: FormSyntax, Text: "set target"},
		{Where: `set "s1" > policy "p1" > target`, Form: FormSyntax, Text: "policy target"},
		{Where: `set "s1" > policy "p1" > rule "r1" > target`, Form: FormSyntax, Text: "rule target"},
		{Where: `set "s1" > policy "p1" > rule "r1" > condition`, Form: FormSyntax, Text: "rule cond"},
		{Where: `set "s1" > set "nested"`, Form: FormNestedIterate, Text: "iterate var w"},
		{Where: `set "s1" > set "nested" > target`, Form: FormSyntax, Text: "nested target"},
		{Where: `set "second" > target`, Form: FormSyntax, Text: "second target"},
	}

	for stopAt := 1; stopAt < len(wantAll); stopAt++ {
		var got []Finding
		tree.VisitUnsupported(0, func(f Finding) bool {
			got = append(got, f)
			return len(got) < stopAt
		})
		want := wantAll[:stopAt]
		if !slices.Equal(got, want) {
			t.Errorf("VisitUnsupported(stop after %q) =\n%v\nwant\n%v", wantAll[stopAt-1].Where, got, want)
		}
	}
}
