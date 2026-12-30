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

package regogen

import (
	"testing"

	"authz-agent/internal/policyir"
)

func TestEmptyListWarningsReadsAlgorithmsAndEffectsFromTheTable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		algorithm policyir.Algorithm
		effect    policyir.Effect
		want      int
	}{
		{"USE_FILTER_CONDITION counts as DENY", policyir.AlgorithmDenyOverrides, policyir.EffectUseFilterCondition, 1},
		{"NOT_APPLICABLE denies nothing", policyir.AlgorithmDenyOverrides, policyir.EffectNotApplicable, 0},
		{"no effect denies nothing", policyir.AlgorithmDenyOverrides, policyir.EffectAbsent, 0},
		{"no algorithm is DENY_UNLESS_PERMIT", policyir.AlgorithmAbsent, policyir.EffectDeny, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			overResource := &policyir.Condition{Place: policyir.PlaceRuleCondition, Disjuncts: [][]policyir.Atom{{
				policyir.Compare{Op: policyir.OpEQ, Left: policyir.Resource{Path: ".a"}, Right: policyir.String{Value: "x"}}}}}
			tree, err := policyir.NewTree(nil, []*policyir.PolicySet{{ID: "s", Algorithm: policyir.AlgorithmDenyOverrides,
				Policies: []*policyir.Policy{{ID: "p", Algorithm: tc.algorithm, Rules: []*policyir.Rule{
					{ID: "allow", Effect: policyir.EffectAllow},
					{ID: "deny", Effect: tc.effect, Condition: overResource},
				}}}}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := EmptyListWarnings(tree, table(t)); len(got) != tc.want {
				t.Errorf("EmptyListWarnings = %v, want %d warnings", got, tc.want)
			}
		})
	}
}

// subject.p is a PIP whose call sends an attribute of the resource, and
// subject.g one whose call sends none. The policies of each row stand in a
// DENY_OVERRIDES set.
func TestEmptyListWarningsReadsAPIPThatSendsTheResourceAsTheResource(t *testing.T) {
	t.Parallel()
	deny := func(target, condition string) string { return inappRule("r", target, condition, "DENY") }
	allow := func(target, condition string) string { return inappRule("a", target, condition, "ALLOW") }
	allRows := inappPolicy("allow", "true", inappPO, allow("true", "true"))
	overResource := inappPolicy("p", "true", inappDO, deny("true", "resource.a == 'x'"))
	for _, tc := range []struct {
		name     string
		policies []string
		want     int
	}{
		{"the condition of the DENY rule",
			[]string{allRows, inappPolicy("p", "true", inappDO, deny("true", "subject.p == 'v'"))}, 1},
		{"the target of the DENY rule",
			[]string{allRows, inappPolicy("p", "true", inappDO, deny("subject.p == 'v'", "true"))}, 1},
		{"the right side of a comparison",
			[]string{allRows, inappPolicy("p", "true", inappDO, deny("true", "subject.id IN subject.p"))}, 1},
		{"a DENY rule over a PIP that does not send the resource",
			[]string{allRows, inappPolicy("p", "true", inappDO, deny("true", "subject.g == 'v'"))}, 0},
		{"the target of a DENY_UNLESS_PERMIT policy above the DENY rule",
			[]string{allRows, inappPolicy("p", "subject.p == 'v'", inappDUP, deny("true", "resource.a == 'x'"))}, 1},
		{"the target of such a policy over a PIP that does not send the resource",
			[]string{allRows, inappPolicy("p", "subject.g == 'v'", inappDUP, deny("true", "resource.a == 'x'"))}, 0},
		{"the condition of the only ALLOW rule",
			[]string{inappPolicy("allow", "true", inappPO, allow("true", "subject.p == 'v'")), overResource}, 0},
		{"the condition of the only ALLOW rule, which has a predicate",
			[]string{inappPolicy("allow", "true", inappPO, withRSQL(allow("true", "subject.p == 'v'"), "a==x")), overResource}, 1},
		{"the target of the only ALLOW rule",
			[]string{inappPolicy("allow", "true", inappPO, withRSQL(allow("subject.p == 'v'", "true"), "a==x")), overResource}, 0},
		{"the target of the only PERMIT_UNLESS_DENY policy",
			[]string{inappPolicy("allow", "subject.p == 'v'", inappPUD), overResource}, 0},
		{"the only ALLOW rule over a PIP that does not send the resource",
			[]string{inappPolicy("allow", "true", inappPO, allow("true", "subject.g == 'v'")), overResource}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tree := specLoad(t, []string{inappSet("s", "true", inappDO, tc.policies...)}, uncalledPIPList)
			if got := EmptyListWarnings(tree, table(t)); len(got) != tc.want {
				t.Errorf("EmptyListWarnings = %v, want %d warnings", got, tc.want)
			}
		})
	}
}

// A comparison with subject.p stands in the only DENY rule, beside an ALLOW
// rule for every row.
func TestEmptyListWarningsReadsTheDeclarationOfAPIP(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, pip string
		want      int
	}{
		{"a FILTERED PIP that sends an attribute of the resource inside an object",
			`"pipType": "FILTERED", "url": "http://p", "requestAttributes": {"q": {"id": "${resource.owner.id}"}, "user": "${subject.id}"}`, 1},
		{"the resource type", `"pipType": "GENERAL", "url": "http://p", "requestAttributes": {"type": "${resourceType}"}`, 0},
		{"a GET", `"pipType": "GENERAL", "url": "http://p", "httpMethod": "GET", "requestAttributes": {"id": "${resource.id}"}`, 0},
		{"a TOKEN PIP", `"pipType": "TOKEN", "claim": "c", "url": "http://p", "requestAttributes": {"id": "${resource.id}"}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tree := specLoad(t, []string{inappSet("s", "true", inappDO, inappPolicy("p", "true", inappDO,
				inappRule("a", "true", "true", "ALLOW"), inappRule("r", "true", "subject.p == 'v'", "DENY")))},
				`{"tenantId": "t1", "name": "subject.p", `+tc.pip+`}`)
			if got := EmptyListWarnings(tree, table(t)); len(got) != tc.want {
				t.Errorf("EmptyListWarnings = %v, want %d warnings", got, tc.want)
			}
		})
	}
}
