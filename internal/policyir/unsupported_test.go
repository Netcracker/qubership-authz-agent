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
	"slices"
	"strings"
	"testing"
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
		Compare{Op: OpEQ, Left: Unsupported{Form: FormJSONPath, Text: "resource.a[0:2:1]"}, Right: String{Value: "x"}})
	p.rule().Condition = one(PlaceRuleCondition,
		readOp, Unsupported{Form: FormSyntax, Text: "resource.a  == 1"})
	p.sets[0].Policies[0].Target = one(PlacePolicyTarget,
		Compare{Op: OpEQ, Left: Resource{Path: ".a"}, Right: Unsupported{Form: FormJSONPath, Text: "resource.b[0:2:1]"}})
	p.rule().Target = one(PlaceRuleTarget, Unsupported{Form: FormSyntax, Text: "resource.b  == 1"})
	p.sets[0].Sets = append(p.sets[0].Sets,
		&PolicySet{ID: "s3", Sets: []*PolicySet{{ID: "s4", Iterate: &Iterate{Var: "w", Algorithm: AlgorithmDenyOverrides}}}})
	p.pips[0].Unsupported = "query, body"
	tree, err := NewTree(p.simplified, p.sets, p.pips)
	if err != nil {
		t.Fatal(err)
	}

	want := []Finding{
		{Where: Text{`pip "subject.region"`}, Form: FormPIPExtension, Text: Text{"query, body"}},
		{Where: Text{`simplified "d"/"c"/"uri" > policy "sp1" > condition`}, Form: FormJSONPath, Text: Text{"resource.a[0:2:1]"}},
		{Where: Text{`set "s1" > policy "p1" > target`}, Form: FormJSONPath, Text: Text{"resource.b[0:2:1]"}},
		{Where: Text{`set "s1" > policy "p1" > rule "r1" > target`}, Form: FormSyntax, Text: Text{"resource.b  == 1"}},
		{Where: Text{`set "s1" > policy "p1" > rule "r1" > condition`}, Form: FormSyntax, Text: Text{"resource.a  == 1"}},
		{Where: Text{`set "s1" > set "s3" > set "s4"`}, Form: FormNestedIterate, Text: Text{"iterate var w"}},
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
		{Where: Text{`set "s" #0 > target`}, Form: FormSyntax, Text: Text{"a"}},
		{Where: Text{`set "s" #1 > target`}, Form: FormSyntax, Text: Text{"b"}},
	}
	if got := tree.Unsupported(); !slices.Equal(got, want) {
		t.Errorf("Unsupported() =\n%v\nwant\n%v", got, want)
	}
}

// A chain of sets is refused once a set nests deeper than 8 levels, with one
// finding at the set at depth 9, however deep the chain goes on; a chain 8
// deep is not.
func TestTreeUnsupportedRefusesASetDeeperThanEightLevels(t *testing.T) {
	t.Parallel()

	// chain returns a set holding n-1 sets nested one in another, with the
	// IDs <id>1 to <id><n>, and the Where of the finding for its set at
	// depth 9.
	chain := func(id string, n int) (*PolicySet, string) {
		top := &PolicySet{ID: id + "1"}
		for s, i := top, 2; i <= n; i++ {
			c := &PolicySet{ID: fmt.Sprintf("%s%d", id, i)}
			s.Sets, s = []*PolicySet{c}, c
		}
		where := make([]string, 9)
		for i := range where {
			where[i] = fmt.Sprintf(`set "%s%d"`, id, i+1)
		}
		return top, strings.Join(where, " > ")
	}
	const past = "a set at depth 9, deeper than 8"
	for _, tc := range []struct {
		name   string
		depths []int
		want   func(wheres []string) []Finding
	}{
		{"a chain 8 deep", []int{8}, func([]string) []Finding { return nil }},
		{"a chain 9 deep", []int{9}, func(w []string) []Finding {
			return []Finding{{Where: Text{w[0]}, Form: FormNestedSets, Text: Text{past}}}
		}},
		{"a chain 11 deep", []int{11}, func(w []string) []Finding {
			return []Finding{{Where: Text{w[0]}, Form: FormNestedSets, Text: Text{past}}}
		}},
		{"chains 9, 8, and 10 deep", []int{9, 8, 10},
			func(w []string) []Finding {
				return []Finding{{Where: Text{w[0]}, Form: FormNestedSets, Text: Text{past}}, {Where: Text{w[2]}, Form: FormNestedSets, Text: Text{past}}}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sets []*PolicySet
			var wheres []string
			for i, n := range tc.depths {
				s, where := chain(fmt.Sprintf("c%d_", i), n)
				sets, wheres = append(sets, s), append(wheres, where)
			}
			tree, err := NewTree(nil, sets, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := tree.Unsupported(), tc.want(wheres); !slices.Equal(got, want) {
				t.Errorf("Unsupported() =\n%v\nwant\n%v", got, want)
			}
		})
	}
}

// EachPredicates visits the rules of a set at depth 8 and nothing inside a set
// at depth 9, the first depth that refuses the tenant, as Unsupported does.
func TestEachPredicatesStopsBelowTheDepthThatRefusesTheTenant(t *testing.T) {
	t.Parallel()
	var top []*PolicySet
	for _, n := range []int{8, 9} {
		var parent *PolicySet
		for d := 1; d <= n; d++ {
			s := &PolicySet{ID: fmt.Sprintf("c%d_%d", n, d),
				Policies: []*Policy{{ID: "p", Rules: []*Rule{{ID: "r"}}}}}
			if parent == nil {
				top = append(top, s)
			} else {
				parent.Sets = []*PolicySet{s}
			}
			parent = s
		}
	}
	tree, err := NewTree(nil, top, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	tree.EachPredicates(func(at PredicateSite, _ Predicates) { got = append(got, at.Set) })
	var want []string
	for _, n := range []int{8, 9} {
		for d := 1; d <= min(n, MaxSetDepth); d++ {
			want = append(want, fmt.Sprintf("c%d_%d", n, d))
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("EachPredicates visits the rules of the sets\n%v\nwant\n%v", got, want)
	}
}

// Every comparison with subject.isM2M draws a warning, on either side and in
// any condition; the bare atom subject.isM2M and a comparison with another
// subject attribute draw none.
func TestTreeWarningsNameEveryComparisonWithSubjectIsM2M(t *testing.T) {
	t.Parallel()

	m2m := Subject{Attr: SubjectIsM2M}
	p := validParts()
	p.simplified[0].Policies[0].Condition = one(PlaceSimplified,
		Compare{Op: OpEQ, Left: m2m, Right: String{Value: "yes"}})
	p.rule().Condition = one(PlaceRuleCondition, readOp, IsM2M{},
		Compare{Op: OpEQ, Left: Subject{Attr: SubjectName}, Right: String{Value: "x"}})
	p.sets[0].Policies[0].Target = one(PlacePolicyTarget,
		Compare{Op: OpNE, Left: Resource{Path: ".a"}, Right: m2m})
	tree, err := NewTree(p.simplified, p.sets, p.pips)
	if err != nil {
		t.Fatal(err)
	}

	const tail = " reads subject.isM2M as absent whatever the token; the condition subject.isM2M alone tests whether the token is M2M"
	want := []string{
		`simplified "d"/"c"/"uri" > policy "sp1" > condition: subject.isM2M EQ "yes"` + tail,
		`set "s1" > policy "p1" > target: resource.a NE subject.isM2M` + tail,
	}
	var got []string
	for _, w := range tree.Warnings() {
		got = append(got, w.String())
	}
	if !slices.Equal(got, want) {
		t.Errorf("Warnings() =\n%v\nwant\n%v", got, want)
	}
}

// A warning names every set above its node down to depth 8; a node inside a
// set at depth 9, which refuses the tenant, draws no warning.
func TestTreeWarningsNameEverySetAboveANodeAndNothingPastTheDepthLimit(t *testing.T) {
	t.Parallel()

	// chain returns a set holding depth-1 sets nested one in another, with
	// the IDs s1 to s<depth>, and a rule with no effect in the innermost set.
	chain := func(depth int) *PolicySet {
		top := &PolicySet{ID: "s1"}
		s := top
		for i := 2; i <= depth; i++ {
			c := &PolicySet{ID: fmt.Sprintf("s%d", i)}
			s.Sets, s = []*PolicySet{c}, c
		}
		s.Policies = []*Policy{{ID: "p", Rules: []*Rule{{ID: "r"}}}}
		return top
	}
	for _, tc := range []struct {
		name  string
		depth int
		want  []string
	}{
		{"three sets", 3, []string{`set "s1" > set "s2" > set "s3" > policy "p" > rule "r"`}},
		{"eight sets", 8, []string{`set "s1" > set "s2" > set "s3" > set "s4" > set "s5" > set "s6" > set "s7" > ` +
			`set "s8" > policy "p" > rule "r"`}},
		{"nine sets", 9, nil},
		{"500 sets", 500, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tree, err := NewTree(nil, []*PolicySet{chain(tc.depth)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, w := range tree.Warnings() {
				if w.Where != w.Identity().Where {
					t.Errorf("warning %v: identity %q differs from Where without positions", w, w.Identity().Where)
				}
				got = append(got, w.Where.String())
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("Warnings() name %q, want %q", got, tc.want)
			}
		})
	}
}

// A warning's identity names its node without the positions of the siblings
// that share an ID: rules with no effect in policies of two IDs have two
// identities, and in two policies of one ID they have one.
func TestTreeWarningIdentityNamesTheNodeWithoutPositions(t *testing.T) {
	t.Parallel()

	identities := func(t *testing.T, first, second string) []Warning {
		t.Helper()
		policy := func(id string) *Policy { return &Policy{ID: id, Rules: []*Rule{{ID: "r"}}} }
		tree, err := NewTree(nil, []*PolicySet{{ID: "s", Policies: []*Policy{policy(first), policy(second)}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out []Warning
		for _, w := range tree.Warnings() {
			out = append(out, w.Identity())
		}
		return out
	}
	t.Run("policies of two IDs", func(t *testing.T) {
		t.Parallel()
		got := identities(t, "p1", "p2")
		want := []string{`set "s" > policy "p1" > rule "r"`, `set "s" > policy "p2" > rule "r"`}
		if len(got) != 2 || got[0].Where.String() != want[0] || got[1].Where.String() != want[1] {
			t.Errorf("identities of the warnings = %v, want the paths %q", got, want)
		}
	})
	t.Run("two policies of one ID", func(t *testing.T) {
		t.Parallel()
		got := identities(t, "p", "p")
		if len(got) != 2 || got[0] != got[1] || got[0].Where.String() != `set "s" > policy "p" > rule "r"` {
			t.Errorf("identities of the warnings = %v, want two equal ones with the path %q", got,
				`set "s" > policy "p" > rule "r"`)
		}
	})
}
