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
	"testing"
)

// resourceAt compares an attribute of the resource with a literal at place,
// and nameAt an attribute of the subject.
func resourceAt(place Place) *Condition {
	return one(place, Compare{Op: OpEQ, Left: Resource{Path: ".a"}, Right: String{Value: "x"}})
}

func nameAt(place Place) *Condition {
	return one(place, Compare{Op: OpEQ, Left: Subject{Attr: SubjectName}, Right: String{Value: "x"}})
}

func rsql(text string) Predicates {
	return Predicates{Text: map[Dialect]PredicateTemplate{DialectRSQL: NewPredicateTemplate(text)}}
}

// emptyListWarnings returns the nodes that EmptyListWarnings names in the tree
// of sets, read as loadWarnings reads it.
func emptyListWarnings(t *testing.T, absent Algorithm, sets ...*PolicySet) []string {
	t.Helper()
	var got []string
	for _, w := range loadWarnings(t, absent, sets...) {
		got = append(got, w.Where.String())
	}
	return got
}

// loadWarnings returns EmptyListWarnings of the tree of sets, where a node
// without an algorithm has absent, the effect USE_FILTER_CONDITION counts as
// DENY, and the PIP subject.sends sends the resource.
func loadWarnings(t *testing.T, absent Algorithm, sets ...*PolicySet) []Warning {
	t.Helper()
	tree, err := NewTree(nil, sets, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := tree.EmptyListWarnings(func(a Algorithm) Algorithm {
		if a == AlgorithmAbsent {
			return absent
		}
		return a
	}, func(e Effect) Effect {
		if e == EffectUseFilterCondition {
			return EffectDeny
		}
		return e
	}, func(pip string) bool { return pip == "subject.sends" })
	for _, w := range got {
		if w.Kind != WarnEmptiesList {
			t.Errorf("warning %v has the kind %s, want %s", w, w.Kind, WarnEmptiesList)
		}
	}
	return got
}

// Each rule stands in a DENY_OVERRIDES policy beside a rule that allows every
// row.
func TestEmptyListWarningsNamesADenyRuleThatDependsOnTheResource(t *testing.T) {
	t.Parallel()
	condition := resourceAt(PlaceRuleCondition)
	for _, tc := range []struct {
		name string
		rule Rule
		want bool
	}{
		{"a condition over the resource", Rule{Effect: EffectDeny, Condition: condition}, true},
		{"a target over the resource", Rule{Effect: EffectDeny, Target: resourceAt(PlaceRuleTarget)}, true},
		{"the resource on the right", Rule{Effect: EffectDeny, Condition: one(PlaceRuleCondition,
			Compare{Op: OpEQ, Left: Subject{Attr: SubjectID}, Right: Resource{Path: ".owner"}})}, true},
		{"the resource in one conjunct of one disjunct", Rule{Effect: EffectDeny, Condition: &Condition{
			Place: PlaceRuleCondition, Disjuncts: [][]Atom{{IsM2M{}}, {IsM2M{}, condition.Disjuncts[0][0]}}}}, true},
		{"a PIP that sends the resource", Rule{Effect: EffectDeny, Condition: one(PlaceRuleCondition,
			Compare{Op: OpEQ, Left: PIPRef{Name: "subject.sends"}, Right: String{Value: "x"}})}, true},
		{"a PIP that does not send the resource", Rule{Effect: EffectDeny, Condition: one(PlaceRuleCondition,
			Compare{Op: OpEQ, Left: PIPRef{Name: "subject.other"}, Right: String{Value: "x"}})}, false},
		{"an effect that counts as DENY", Rule{Effect: EffectUseFilterCondition, Condition: condition}, true},
		{"the effect NOT_APPLICABLE", Rule{Effect: EffectNotApplicable, Condition: condition}, false},
		{"the effect ALLOW", Rule{Effect: EffectAllow, Condition: condition}, false},
		{"a predicate in one dialect", Rule{Effect: EffectDeny, Condition: condition, Predicates: rsql("a==x")}, false},
		{"a customPredicate", Rule{Effect: EffectDeny, Condition: condition,
			Predicates: Predicates{Custom: &CustomPredicate{Predicate: "p"}}}, false},
		{"neither a target nor a condition", Rule{Effect: EffectDeny}, false},
		{"a condition over the subject", Rule{Effect: EffectDeny, Condition: nameAt(PlaceRuleCondition)}, false},
		{"a target over the resource type and the operation", Rule{Effect: EffectDeny, Target: one(PlaceRuleTarget, readOp,
			Compare{Op: OpEQ, Left: ResourceType{}, Right: String{Value: "doc"}})}, false},
		{"subject allowed in the condition", Rule{Effect: EffectDeny,
			Condition: one(PlaceRuleCondition, IsM2M{}, Access{Operation: "READ"})}, true},
		{"subject denied in the target", Rule{Effect: EffectDeny,
			Target: one(PlaceRuleTarget, Access{Denied: true, Operation: "READ"})}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := tc.rule
			r.ID = "r"
			got := emptyListWarnings(t, AlgorithmAbsent, &PolicySet{ID: "s", Algorithm: AlgorithmPermitOverrides,
				Policies: []*Policy{{ID: "p", Algorithm: AlgorithmDenyOverrides,
					Rules: []*Rule{{ID: "allow", Effect: EffectAllow}, &r}}}})
			var want []string
			if tc.want {
				want = []string{`set "s" > policy "p" > rule "r"`}
			}
			if !slices.Equal(got, want) {
				t.Errorf("EmptyListWarnings names %q, want %q", got, want)
			}
		})
	}
}

// Each node beside the DENY rule stands with it under a DENY_OVERRIDES set.
func TestEmptyListWarningsNamesARuleBesideANodeThatCanListRows(t *testing.T) {
	t.Parallel()
	either := func(place Place, name Atom) *Condition {
		return &Condition{Place: place, Disjuncts: [][]Atom{resourceAt(place).Disjuncts[0], {name}}}
	}
	name := nameAt(PlaceRuleCondition).Disjuncts[0][0]
	for _, tc := range []struct {
		name   string
		policy Policy
		want   bool
	}{
		{"an ALLOW rule", Policy{Rules: []*Rule{{Effect: EffectAllow}}}, true},
		{"an ALLOW rule, then one over the resource",
			Policy{Rules: []*Rule{{Effect: EffectAllow}, {Effect: EffectAllow, Condition: resourceAt(PlaceRuleCondition)}}}, true},
		{"an ALLOW rule over the resource with a predicate",
			Policy{Rules: []*Rule{{Effect: EffectAllow, Condition: resourceAt(PlaceRuleCondition), Predicates: rsql("a==x")}}}, true},
		{"an ALLOW rule over the subject",
			Policy{Rules: []*Rule{{Effect: EffectAllow, Condition: nameAt(PlaceRuleCondition)}}}, true},
		{"an ALLOW rule over the resource or the subject",
			Policy{Rules: []*Rule{{Effect: EffectAllow, Condition: either(PlaceRuleCondition, name)}}}, true},
		{"an ALLOW rule over the resource or subject allowed",
			Policy{Rules: []*Rule{{Effect: EffectAllow, Condition: either(PlaceRuleCondition, Access{Operation: "READ"})}}}, true},
		{"an ALLOW rule over the resource or TRUE",
			Policy{Rules: []*Rule{{Effect: EffectAllow, Condition: either(PlaceRuleCondition, Const{Value: true})}}}, true},
		{"an ALLOW rule over the resource or FALSE",
			Policy{Rules: []*Rule{{Effect: EffectAllow, Condition: either(PlaceRuleCondition, Const{})}}}, false},
		{"an ALLOW rule over the resource",
			Policy{Rules: []*Rule{{Effect: EffectAllow, Condition: resourceAt(PlaceRuleCondition)}}}, false},
		{"an ALLOW rule with a predicate and a target over the resource",
			Policy{Rules: []*Rule{{Effect: EffectAllow, Target: resourceAt(PlaceRuleTarget), Predicates: rsql("a==x")}}}, false},
		{"an ALLOW rule in a policy with a target over the resource",
			Policy{Target: resourceAt(PlacePolicyTarget), Rules: []*Rule{{Effect: EffectAllow}}}, false},
		{"an ALLOW rule in a policy with a target over the resource or the subject",
			Policy{Target: either(PlacePolicyTarget, name), Rules: []*Rule{{Effect: EffectAllow}}}, true},
		{"a DENY rule", Policy{Rules: []*Rule{{Effect: EffectDeny}}}, false},
		{"a PERMIT_UNLESS_DENY policy", Policy{Algorithm: AlgorithmPermitUnlessDeny}, true},
		{"a PERMIT_UNLESS_DENY policy with a target over the resource",
			Policy{Algorithm: AlgorithmPermitUnlessDeny, Target: resourceAt(PlacePolicyTarget)}, false},
		{"an isolated PERMIT_UNLESS_DENY policy", Policy{Algorithm: AlgorithmPermitUnlessDeny, Isolated: "blank"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			beside := tc.policy
			beside.ID = "beside"
			got := emptyListWarnings(t, AlgorithmDenyUnlessPermit, &PolicySet{ID: "s", Algorithm: AlgorithmDenyOverrides,
				Policies: []*Policy{&beside, {ID: "p", Algorithm: AlgorithmDenyOverrides,
					Rules: []*Rule{{ID: "r", Effect: EffectDeny, Condition: resourceAt(PlaceRuleCondition)}}}}})
			var want []string
			if tc.want {
				want = []string{`set "s" > policy "p" > rule "r"`}
			}
			if !slices.Equal(got, want) {
				t.Errorf("EmptyListWarnings names %q, want %q", got, want)
			}
		})
	}
}

// Every tree holds the DENY rule r of policy p on an attribute of the resource.
func TestEmptyListWarningsReadsTheAlgorithmsAboveTheRule(t *testing.T) {
	t.Parallel()
	deny := []*Rule{{ID: "r", Effect: EffectDeny, Condition: resourceAt(PlaceRuleCondition)}}
	allow := &Policy{ID: "allow", Algorithm: AlgorithmDenyUnlessPermit, Rules: []*Rule{{ID: "a", Effect: EffectAllow}}}
	inPolicy := func(a Algorithm, target *Condition) []*Policy {
		return []*Policy{{ID: "p", Algorithm: a, Target: target, Rules: deny}}
	}
	// top is a set over nested sets and the policy allow.
	top := func(a Algorithm, nested ...*PolicySet) *PolicySet {
		return &PolicySet{ID: "s", Algorithm: a, Policies: []*Policy{allow}, Sets: nested}
	}
	overResource := resourceAt(PlaceSetTarget)
	const inNested = `set "s" > set "n" > policy "p" > rule "r"`
	for _, tc := range []struct {
		name string
		set  *PolicySet
		want []string
	}{
		{"a PERMIT_UNLESS_DENY policy", &PolicySet{ID: "s", Algorithm: AlgorithmDenyUnlessPermit,
			Policies: inPolicy(AlgorithmPermitUnlessDeny, nil)}, []string{`set "s" > policy "p" > rule "r"`}},
		{"a PERMIT_UNLESS_DENY policy with a target over the resource", &PolicySet{ID: "s", Algorithm: AlgorithmDenyUnlessPermit,
			Policies: inPolicy(AlgorithmPermitUnlessDeny, resourceAt(PlacePolicyTarget))}, nil},
		{"a PERMIT_UNLESS_DENY set whose own target can read the resource, over DENY_UNLESS_PERMIT",
			&PolicySet{ID: "s", Algorithm: AlgorithmPermitUnlessDeny,
				Target:   &Condition{Place: PlaceSetTarget, Disjuncts: [][]Atom{overResource.Disjuncts[0], {IsM2M{}}}},
				Policies: inPolicy(AlgorithmDenyUnlessPermit, nil)}, nil},
		{"a DENY_OVERRIDES set over no node that can list rows", &PolicySet{ID: "s", Algorithm: AlgorithmDenyOverrides,
			Policies: inPolicy(AlgorithmDenyOverrides, nil)}, nil},
		{"PERMIT_OVERRIDES at every level", top(AlgorithmPermitOverrides,
			&PolicySet{ID: "n", Algorithm: AlgorithmPermitOverrides, Policies: inPolicy(AlgorithmPermitOverrides, nil)}), nil},
		{"PERMIT_OVERRIDES below DENY_OVERRIDES", top(AlgorithmDenyOverrides,
			&PolicySet{ID: "n", Algorithm: AlgorithmPermitOverrides, Policies: inPolicy(AlgorithmPermitOverrides, nil)}), []string{inNested}},
		{"a DENY_UNLESS_PERMIT policy", top(AlgorithmDenyOverrides,
			&PolicySet{ID: "n", Algorithm: AlgorithmDenyOverrides, Policies: inPolicy(AlgorithmDenyUnlessPermit, nil)}), nil},
		{"a DENY_UNLESS_PERMIT policy with a target over the resource", top(AlgorithmDenyOverrides,
			&PolicySet{ID: "n", Algorithm: AlgorithmDenyOverrides,
				Policies: inPolicy(AlgorithmDenyUnlessPermit, resourceAt(PlacePolicyTarget))}), []string{inNested}},
		{"a DENY_UNLESS_PERMIT policy in a set with a target over the resource", top(AlgorithmDenyOverrides,
			&PolicySet{ID: "n", Algorithm: AlgorithmDenyOverrides, Target: overResource,
				Policies: inPolicy(AlgorithmDenyUnlessPermit, nil)}), []string{inNested}},
		{"a DENY_UNLESS_PERMIT set over a policy with a target over the resource", top(AlgorithmDenyOverrides,
			&PolicySet{ID: "n", Algorithm: AlgorithmDenyUnlessPermit,
				Policies: inPolicy(AlgorithmDenyOverrides, resourceAt(PlacePolicyTarget))}), nil},
		{"a DENY_UNLESS_PERMIT set over DENY_OVERRIDES and a node that can list rows", top(AlgorithmDenyOverrides,
			&PolicySet{ID: "n", Algorithm: AlgorithmDenyUnlessPermit, Sets: []*PolicySet{
				top(AlgorithmDenyOverrides, &PolicySet{ID: "n2", Policies: inPolicy(AlgorithmDenyOverrides, nil)})}}),
			[]string{`set "s" > set "n" > set "s" > set "n2" > policy "p" > rule "r"`}},
		{"no algorithm, which is DENY_OVERRIDES here", top(AlgorithmAbsent,
			&PolicySet{ID: "n", Policies: inPolicy(AlgorithmAbsent, nil)}), []string{inNested}},
		{"an iterate with PERMIT_UNLESS_DENY over DENY_OVERRIDES", &PolicySet{ID: "s", Algorithm: AlgorithmDenyOverrides,
			Iterate: &Iterate{Var: "v", Algorithm: AlgorithmPermitUnlessDeny}, Policies: inPolicy(AlgorithmDenyOverrides, nil)},
			[]string{`set "s" > policy "p" > rule "r"`}},
		{"an iterate with DENY_UNLESS_PERMIT between DENY_OVERRIDES and DENY_OVERRIDES", top(AlgorithmDenyOverrides,
			&PolicySet{ID: "n", Algorithm: AlgorithmDenyOverrides, Iterate: &Iterate{Var: "v", Algorithm: AlgorithmDenyUnlessPermit},
				Policies: inPolicy(AlgorithmDenyOverrides, nil)}), nil},
		{"an iterate with DENY_UNLESS_PERMIT in a set with a target over the resource", top(AlgorithmDenyOverrides,
			&PolicySet{ID: "n", Algorithm: AlgorithmDenyOverrides, Target: overResource,
				Iterate:  &Iterate{Var: "v", Algorithm: AlgorithmDenyUnlessPermit},
				Policies: inPolicy(AlgorithmDenyOverrides, nil)}), []string{inNested}},
		{"an iterate that lists rows beside the rule", &PolicySet{ID: "s", Algorithm: AlgorithmDenyOverrides,
			Policies: inPolicy(AlgorithmDenyOverrides, nil),
			Sets:     []*PolicySet{{ID: "n", Iterate: &Iterate{Var: "v", Algorithm: AlgorithmPermitUnlessDeny}}}},
			[]string{`set "s" > policy "p" > rule "r"`}},
		{"an iterate with DENY_OVERRIDES over a DENY_UNLESS_PERMIT set", top(AlgorithmDenyOverrides,
			&PolicySet{ID: "n", Algorithm: AlgorithmDenyUnlessPermit, Iterate: &Iterate{Var: "v", Algorithm: AlgorithmDenyOverrides},
				Policies: append([]*Policy{allow}, inPolicy(AlgorithmDenyOverrides, nil)...)}), nil},
		{"the second of two nested sets", top(AlgorithmDenyOverrides, &PolicySet{ID: "n1", Algorithm: AlgorithmDenyUnlessPermit},
			&PolicySet{ID: "n", Algorithm: AlgorithmDenyOverrides, Policies: inPolicy(AlgorithmDenyOverrides, nil)}),
			[]string{inNested}},
		{"an ALLOW rule in a nested set with a target over the resource", &PolicySet{ID: "s", Algorithm: AlgorithmDenyOverrides,
			Policies: inPolicy(AlgorithmDenyOverrides, nil),
			Sets:     []*PolicySet{{ID: "n", Target: overResource, Policies: []*Policy{allow}}}}, nil},
		{"a set the agent does not evaluate beside the rule", &PolicySet{ID: "s", Algorithm: AlgorithmDenyOverrides,
			Policies: inPolicy(AlgorithmDenyOverrides, nil),
			Sets: []*PolicySet{{ID: "n1", Algorithm: AlgorithmPermitUnlessDeny, Isolated: "blank"},
				{ID: "n2", Algorithm: AlgorithmPermitUnlessDeny, AlwaysFails: "cycle"}}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := emptyListWarnings(t, AlgorithmDenyOverrides, tc.set); !slices.Equal(got, tc.want) {
				t.Errorf("EmptyListWarnings names %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEmptyListWarningsNamesNothingPastTheDepthLimit(t *testing.T) {
	t.Parallel()
	emptied := func() []*Policy {
		return []*Policy{{ID: "p", Algorithm: AlgorithmPermitUnlessDeny,
			Rules: []*Rule{{ID: "r", Effect: EffectDeny, Condition: resourceAt(PlaceRuleCondition)}}}}
	}
	s := &PolicySet{ID: "n", Policies: emptied(), Iterate: &Iterate{Var: "v", Algorithm: AlgorithmPermitUnlessDeny}}
	for range 8 {
		s = &PolicySet{ID: "n", Policies: emptied(), Sets: []*PolicySet{s}}
	}
	if got := emptyListWarnings(t, AlgorithmPermitOverrides, s); len(got) != 8 {
		t.Errorf("EmptyListWarnings names %d rules, one in each of 9 nested sets: %q; want 8", len(got), got)
	}
}

// In each tree the DENY rule r of policy p has an rsqlPredicate alone.
func TestEmptyListWarningsNamesADenyRuleThatLacksADialectOfAnAllowRule(t *testing.T) {
	t.Parallel()
	in := func(dialects ...Dialect) Predicates {
		p := Predicates{Text: map[Dialect]PredicateTemplate{}}
		for _, d := range dialects {
			if d == DialectCustom {
				p.Custom = &CustomPredicate{Predicate: "p"}
				continue
			}
			p.Text[d] = NewPredicateTemplate("a")
		}
		return p
	}
	deny := &Rule{ID: "r", Effect: EffectDeny, Predicates: in(DialectRSQL)}
	allow := func(dialects ...Dialect) *Rule {
		return &Rule{ID: "a", Effect: EffectAllow, Predicates: in(dialects...)}
	}
	policy := func(id string, a Algorithm, rules ...*Rule) *Policy {
		return &Policy{ID: id, Algorithm: a, Rules: rules}
	}
	set := func(id string, a Algorithm, policies []*Policy, sets ...*PolicySet) *PolicySet {
		return &PolicySet{ID: id, Algorithm: a, Policies: policies, Sets: sets}
	}
	const (
		do, po, dup, pud = AlgorithmDenyOverrides, AlgorithmPermitOverrides, AlgorithmDenyUnlessPermit, AlgorithmPermitUnlessDeny
	)
	alone := func(p *Policy) *PolicySet { return set("s", dup, []*Policy{p}) }
	// beside is a DENY_OVERRIDES set over a policy that lists rows in SQL and p.
	beside := func(p *Policy) *PolicySet {
		return set("s", do, []*Policy{policy("q", dup, allow(DialectSQL)), p})
	}
	// under is a DENY_OVERRIDES set over a policy that lists rows in SQL and a
	// DENY_UNLESS_PERMIT set over policies.
	under := func(policies ...*Policy) *PolicySet {
		return set("s", do, []*Policy{policy("q", dup, allow(DialectSQL))}, set("n", dup, policies))
	}
	overResource := policy("p", do, deny)
	overResource.Target = resourceAt(PlacePolicyTarget)
	denyOverResource, allowOverResource := *deny, *allow(DialectSQL)
	denyOverResource.Target, allowOverResource.Target = resourceAt(PlaceRuleTarget), resourceAt(PlaceRuleTarget)
	allowWhere := *allow(DialectSQL)
	allowWhere.Condition = resourceAt(PlaceRuleCondition)
	inPasses := func(a Algorithm, s *PolicySet) *PolicySet {
		s.Iterate = &Iterate{Var: "v", Algorithm: a}
		return s
	}
	const inSet, sqlOfPolicy, sqlOfQ = `set "s" > policy "p" > rule "r"`,
		`sqlPredicate of set "s" > policy "p" > rule "a"`, `sqlPredicate of set "s" > policy "q" > rule "a"`
	const inNested = `set "s" > set "n" > policy "p" > rule "r"`
	for _, tc := range []struct {
		name        string
		set         *PolicySet
		rule, lacks string
	}{
		{"an ALLOW rule of the same policy", alone(policy("p", do, allow(DialectRSQL, DialectSQL), deny)), inSet, sqlOfPolicy},
		{"an ALLOW rule whose condition reads the resource", alone(policy("p", do, &allowWhere, deny)), inSet, sqlOfPolicy},
		{"an ALLOW rule whose target reads the resource", alone(policy("p", do, &allowOverResource, deny)), "", ""},
		{"an ALLOW rule after one whose target reads the resource",
			alone(policy("p", do, deny, &allowOverResource, allow(DialectSQL))), inSet, sqlOfPolicy + " #2"},
		{"two ALLOW rules of one ID", alone(policy("p", do, allow(DialectRSQL), allow(DialectSQL), deny)), inSet, sqlOfPolicy + " #1"},
		{"an ALLOW rule with each dialect", alone(policy("p", do, allow(append(Dialects(), DialectCustom)...), deny)), inSet,
			`sqlPredicate, mongodbPredicate, predicate, customPredicate of set "s" > policy "p" > rule "a"`},
		{"an ALLOW rule without another dialect", alone(policy("p", do, allow(DialectRSQL), deny)), "", ""},
		{"a DENY rule whose target reads the resource", alone(policy("p", do, allow(DialectSQL), &denyOverResource)), inSet, sqlOfPolicy},
		{"PERMIT_UNLESS_DENY", alone(policy("p", pud, allow(DialectSQL), deny)), inSet, sqlOfPolicy},
		{"PERMIT_OVERRIDES", alone(policy("p", po, allow(DialectSQL), deny)), "", ""},
		{"DENY_UNLESS_PERMIT", alone(policy("p", dup, allow(DialectSQL), deny)), "", ""},
		{"an ALLOW rule of another policy", beside(policy("p", do, deny)), inSet, sqlOfQ},
		{"ALLOW rules of the same PERMIT_OVERRIDES policy and of two others",
			set("s", do, []*Policy{policy("p", po, allow(DialectSQL), deny), policy("q", dup, allow(DialectSQL)),
				policy("z", dup, allow(DialectSQL))}), inSet, sqlOfQ},
		{"an ALLOW rule of another policy, and a policy target over the resource", beside(overResource), "", ""},
		{"an ALLOW rule of another policy, and a DENY_UNLESS_PERMIT policy", beside(policy("p", dup, allow(DialectRSQL), deny)), "", ""},
		{"a DENY_UNLESS_PERMIT set over DENY_OVERRIDES without an ALLOW rule", under(policy("p", do, deny)), "", ""},
		{"a DENY_UNLESS_PERMIT set over DENY_OVERRIDES with an ALLOW rule",
			under(policy("p", do, allow(DialectRSQL), deny)), inNested, sqlOfQ},
		{"a DENY_UNLESS_PERMIT set over PERMIT_OVERRIDES with an ALLOW rule",
			under(policy("p", po, allow(DialectRSQL), deny)), "", ""},
		{"a DENY_UNLESS_PERMIT set over PERMIT_UNLESS_DENY", under(policy("p", pud, deny)), inNested, sqlOfQ},
		{"an ALLOW rule of another pass of a DENY_OVERRIDES iterate",
			inPasses(do, set("s", po, []*Policy{policy("p", po, allow(DialectSQL), deny)})), inSet, sqlOfPolicy},
		{"an ALLOW rule of another pass of a DENY_UNLESS_PERMIT iterate",
			inPasses(dup, set("s", po, []*Policy{policy("p", po, allow(DialectSQL), deny)})), "", ""},
		{"a DENY_UNLESS_PERMIT set over a DENY_OVERRIDES iterate with an ALLOW rule",
			set("s", do, []*Policy{policy("q", dup, allow(DialectSQL))}, set("n", dup, nil,
				inPasses(do, set("m", po, []*Policy{policy("p", po, allow(DialectRSQL), deny)})))),
			`set "s" > set "n" > set "m" > policy "p" > rule "r"`, sqlOfQ},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var rule, lacks string
			got := loadWarnings(t, AlgorithmAbsent, tc.set)
			for _, w := range got {
				rule, lacks = w.Where.String(), w.Lacks.String()+" of "+w.Rival.String()
			}
			if len(got) > 1 || rule != tc.rule || lacks != tc.lacks {
				t.Errorf("EmptyListWarnings = %v, want the rule %q without %q", got, tc.rule, tc.lacks)
			}
		})
	}
}
