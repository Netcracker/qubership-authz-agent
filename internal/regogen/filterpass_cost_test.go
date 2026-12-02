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
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// filterOf generates the module of check/filter for the policy sets sets of
// tenant t1 and returns a function that builds the request for the given
// number of passes and, as checkGrowth measures, its act: the evaluation of
// the module, the reading of its statuses, and [Module.Filter].
func filterOf(t *testing.T, sets string) func(passes int) func() {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+sets+`]}`), []byte(`{"pips": []}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	m, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	pq := prepareFilter(t, m)
	return func(passes int) func() {
		sc := &Scope{}
		for i := range passes {
			sc.Passes = append(sc.Passes, map[string]Resolved{})
			sc.grants = append(sc.grants, map[string][]jsonvalue.Value{"k": {fmt.Sprintf("v%d", i)}})
		}
		req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Scope: sc,
			Values: map[string]Resolved{keySubjID: {State: "VALUE", Value: "u"}}}
		in, err := Project(m, req)
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		return func() {
			rs, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
			if err != nil {
				t.Fatalf("Eval: %v", err)
			}
			st, err := ReadStatuses(rs[0].Expressions[0].Value)
			if err != nil {
				t.Fatalf("ReadStatuses: %v", err)
			}
			if _, err := m.Filter(context.Background(), st, &req); err != nil {
				t.Fatalf("Filter: %v", err)
			}
		}
	}
}

// docSet is a set of resource type doc with algorithm alg, the fields of
// fields, and the policies policies.
func docSet(id, alg, fields string, policies []string) string {
	return fmt.Sprintf(`{"policySetId": %q, "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": %q, "tenantId": "t1", %s "policies": [%s]}`, id, alg, fields, strings.Join(policies, ","))
}

// onePolicy is policy id with algorithm alg and the rules rules.
func onePolicy(id, alg string, rules ...string) string {
	return fmt.Sprintf(`{"policyId": %q, "target": "true", "combiningAlgorithm": %q, "tenantId": "t1", "rules": [%s]}`,
		id, alg, strings.Join(rules, ","))
}

// The groups of the answer are united once each, so a filter over an iterate
// whose rule writes its predicate in every pass costs in proportion to the
// passes, whether the passes allow the rows of the predicate or deny them.
func TestAFilterThatWritesAPredicateInEveryPassCostsInProportionToThePasses(t *testing.T) {
	for _, tc := range []struct{ effect, alg string }{
		{"ALLOW", "DENY_UNLESS_PERMIT"},
		{"DENY", "PERMIT_UNLESS_DENY"},
	} {
		t.Run(tc.effect, func(t *testing.T) {
			rule := fmt.Sprintf(`{"ruleId": "r", "target": "true", "effect": %q, "tenantId": "t1",
				"rsqlPredicate": "c==${subject.permissionScope.k}"}`, tc.effect)
			filter := filterOf(t, docSet("s", tc.alg,
				fmt.Sprintf(`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": %q},`, tc.alg),
				[]string{onePolicy("p", tc.alg, rule)}))
			checkGrowth(t, 2048, 3, requestBudget, true, filter)
		})
	}
}

// A set unites the allowed rows of its policies once each, as the root does
// those of its sets, so both cost in proportion to the policies or sets
// whose rules write a predicate.
func TestAFilterOverManyPoliciesOrSetsThatWritePredicatesCostsInProportionToThem(t *testing.T) {
	allow := func(j int) string {
		return onePolicy(fmt.Sprintf("p%d", j), "DENY_UNLESS_PERMIT", fmt.Sprintf(
			`{"ruleId": "r%d", "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "c==%d"}`, j, j))
	}
	t.Run("policies of one set", func(t *testing.T) {
		checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
			var policies []string
			for j := range n {
				policies = append(policies, allow(j))
			}
			return filterOf(t, docSet("s", "DENY_UNLESS_PERMIT", "", policies))(0)
		})
	})
	t.Run("sets", func(t *testing.T) {
		checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
			var sets []string
			for j := range n {
				sets = append(sets, docSet(fmt.Sprintf("s%d", j), "DENY_UNLESS_PERMIT", "", []string{allow(j)}))
			}
			return filterOf(t, strings.Join(sets, ","))(0)
		})
	})
}

// A target or a condition under an iterate that reads nothing of the pass has
// the same status in every pass, so the module answers it once and the filter
// evaluates a node that reads no pass once: n rules over n passes cost in
// proportion to n, not to the n² pairs of a rule and a pass.
func TestAnIterateWhoseRulesReadNoPassCostsInProportionToItsRulesAndPasses(t *testing.T) {
	checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
		var rules []string
		for j := range n {
			rules = append(rules, fmt.Sprintf(`{"ruleId": "r%d", "target": "subject.id == 'u'", "effect": "ALLOW",
				"tenantId": "t1", "condition": "subject.id != 'x%d'"}`, j, j))
		}
		return filterOf(t, docSet("s", "DENY_UNLESS_PERMIT",
			`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},`,
			[]string{onePolicy("p", "DENY_UNLESS_PERMIT", rules...)}))(n)
	})
}
