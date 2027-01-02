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
	"slices"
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
	return actOf(filterAnswerOf(t, sets, false))
}

// goFilterOf is filterOf whose act is [Module.Filter] alone, on statuses the
// module answered before the act.
func goFilterOf(t *testing.T, sets string) func(passes int) func() {
	return actOf(filterAnswerOf(t, sets, true))
}

// actOf is answer whose act drops the answer.
func actOf(answer func(passes int) func() FilterAnswer) func(passes int) func() {
	return func(passes int) func() {
		act := answer(passes)
		return func() { act() }
	}
}

// filterAnswerOf is filterOf, or goFilterOf where goOnly is set, whose act
// returns the answer.
func filterAnswerOf(t *testing.T, sets string, goOnly bool) func(passes int) func() FilterAnswer {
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
	return func(passes int) func() FilterAnswer {
		sc := &Scope{}
		for i := range passes {
			sc.Passes = append(sc.Passes, map[string]Resolved{
				`["subj","permissionScope.k"]`: resolved(t, "VALUE", fmt.Sprintf(`"v%d"`, i))})
			sc.grants = append(sc.grants, map[string][]jsonvalue.Value{"k": {fmt.Sprintf("v%d", i)}})
		}
		req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Scope: sc,
			Values: map[string]Resolved{keySubjID: {State: "VALUE", Value: "u"}}}
		in, err := Project(m, req)
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		statuses := func() *Statuses {
			rs, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
			if err != nil {
				t.Fatalf("Eval: %v", err)
			}
			st, err := ReadStatuses(rs[0].Expressions[0].Value)
			if err != nil {
				t.Fatalf("ReadStatuses: %v", err)
			}
			return st
		}
		var answered *Statuses
		if goOnly {
			answered = statuses()
		}
		return func() FilterAnswer {
			st := answered
			if st == nil {
				st = statuses()
			}
			a, err := m.Filter(context.Background(), st, &req)
			if err != nil {
				t.Fatalf("Filter: %v", err)
			}
			return a
		}
	}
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

// Under an iterate, the rules of a policy or the policies of a set that read
// no pass give the same rows and vetoes in every pass, so the filter reads
// them once even where a sibling reads the pass: n of them over n passes
// cost in proportion to n in [Module.Filter], which the test measures alone.
// A condition over subject.id is evaluated; one over subject.h, which no
// source of the table answers, fails, and the filter collects its veto.
func TestSiblingsThatReadNoPassCostInProportionToThemAndThePasses(t *testing.T) {
	readsPass := `{"ruleId": "k", "target": "subject.id == 'u'", "effect": "ALLOW", "tenantId": "t1",
		"condition": "subject.permissionScope.k == 'v0'"}`
	iterate := `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},`
	for _, attr := range []string{"id", "h"} {
		fixed := func(j int) string {
			return fmt.Sprintf(`{"ruleId": "r%d", "target": "subject.id == 'u'", "effect": "DENY", "tenantId": "t1",
				"condition": "subject.%s == 'x%d'"}`, j, attr, j)
		}
		t.Run("rules of one policy over subject."+attr, func(t *testing.T) {
			checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
				rules := []string{readsPass}
				for j := range n {
					rules = append(rules, fixed(j))
				}
				return goFilterOf(t, docSet("s", "DENY_UNLESS_PERMIT", iterate,
					[]string{onePolicy("p", "PERMIT_OVERRIDES", rules...)}))(n)
			})
		})
		t.Run("policies of one set over subject."+attr, func(t *testing.T) {
			checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
				policies := []string{onePolicy("pk", "PERMIT_OVERRIDES", readsPass)}
				for j := range n {
					policies = append(policies, onePolicy(fmt.Sprintf("p%d", j), "PERMIT_OVERRIDES", fixed(j)))
				}
				return goFilterOf(t, docSet("s", "PERMIT_OVERRIDES", iterate, policies))(n)
			})
		})
	}
}

// The reason of a filter that no dialect can write names the rules that lack a
// predicate. Under an iterate, the search for them reads the rules or the
// policies that read no pass once, as the filter does: n of them over n passes
// cost in proportion to n.
func TestTheReasonOfAFilterWithoutADialectCostsInProportionToTheRulesAndPasses(t *testing.T) {
	mixed := []string{
		`{"ruleId": "allow", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "a==${subject.permissionScope.k}"}`,
		`{"ruleId": "deny", "effect": "DENY", "tenantId": "t1", "sqlPredicate": "b = 1"}`}
	fixed := func(j int) string {
		return fmt.Sprintf(`{"ruleId": "r%d", "effect": "DENY", "tenantId": "t1", "condition": "subject.id == 'x%d'"}`, j, j)
	}
	for _, tc := range []struct {
		name     string
		policies func(n int) []string
	}{
		{"rules of one policy", func(n int) []string {
			rules := slices.Clone(mixed)
			for j := range n {
				rules = append(rules, fixed(j))
			}
			return []string{onePolicy("p", "DENY_OVERRIDES", rules...)}
		}},
		{"policies of one set", func(n int) []string {
			policies := []string{onePolicy("p", "DENY_OVERRIDES", mixed...)}
			for j := range n {
				policies = append(policies, onePolicy(fmt.Sprintf("p%d", j), "DENY_OVERRIDES", fixed(j)))
			}
			return policies
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
				act := filterAnswerOf(t, docSet("s", "DENY_OVERRIDES",
					`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"},`,
					tc.policies(n)), true)(n)
				return func() {
					const want = `rule "deny" has no rsqlPredicate`
					if a := act(); !strings.Contains(a.Reason, want) {
						t.Fatalf("Filter = %s with the reason %q, want one that holds %q", a.Result, a.Reason, want)
					}
				}
			})
		})
	}
}

// A rule whose condition is false writes no predicate, but the filter still
// reads the sources of its predicate. Where the predicate reads nothing of
// the pass, it reads them once for all the passes: a predicate of n
// placeholders over n passes costs in proportion to n.
func TestAPredicateThatReadsNoPassIsReadOnceForAllThePasses(t *testing.T) {
	checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
		var parts []string
		for j := range n {
			parts = append(parts, fmt.Sprintf("c%d==${subject.id}", j))
		}
		rule := fmt.Sprintf(`{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1",
			"condition": "subject.id == 'x'", "rsqlPredicate": %q}`, strings.Join(parts, ";"))
		return goFilterOf(t, docSet("s", "DENY_UNLESS_PERMIT",
			`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},`,
			[]string{onePolicy("p", "DENY_UNLESS_PERMIT", rule)}))(n)
	})
}

// Rule IDs are unique within a policy only, so the customPredicates of n
// policies can share the key of their rule; each gets its own path of the
// key at a cost that does not grow with the paths taken before it.
func TestCustomPredicatesUnderOneKeyCostInProportionToThem(t *testing.T) {
	checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
		var policies []string
		for j := range n {
			policies = append(policies, onePolicy(fmt.Sprintf("p%d", j), "DENY_UNLESS_PERMIT", fmt.Sprintf(
				`{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1",
				"customPredicate": {"predicate": "owner", "params": {"x%d": true}}}`, j)))
		}
		return goFilterOf(t, docSet("s", "DENY_UNLESS_PERMIT", "", policies))(0)
	})
}
