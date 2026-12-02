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
	"fmt"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// A request that no rule decides costs allow and maybe linearly in the rules
// its targets admit, whatever the rules' conditions read: a resource
// attribute, a subject attribute, whose groups the subject satisfies one per
// rule, both, or a subject attribute beside two GENERAL PIPs whose answers
// match no rule. Every condition is three-valued, so maybe reads where each
// ALLOW rule is not false. allow reads where each DENY rule under
// DENY_OVERRIDES is not false, once the policy all has permitted the request;
// that policy permits every request. The subject holds the role rx alone,
// which no rule names, so no rule's condition holds or fails on it.
func TestRequestCostIsLinearInTheThreeValuedRulesItsTargetsAdmit(t *testing.T) {
	table(t)
	conds := []struct {
		name string
		cond func(i int) string
	}{
		{"resource", func(i int) string { return fmt.Sprintf("resource.a == 'v%d'", i) }},
		{"subject", func(i int) string { return fmt.Sprintf("subject.roles CONTAINS 'r%d'", i) }},
		{"resource and subject", func(i int) string {
			return fmt.Sprintf("resource.a == 'v%d' AND subject.roles CONTAINS 'r%d'", i, i)
		}},
		{"two PIPs and subject", func(i int) string {
			return fmt.Sprintf("subject.g == 'x' AND subject.h == 'y' AND subject.roles CONTAINS 'r%d'", i)
		}},
	}
	for _, c := range conds {
		for _, e := range []struct{ effect, algorithm string }{{"ALLOW", "DENY_UNLESS_PERMIT"}, {"DENY", "DENY_OVERRIDES"}} {
			t.Run(e.effect+" rules over "+c.name, func(t *testing.T) {
				checkRuleCostGrowth(t, ruleSets(e.effect, e.algorithm, false, c.cond))
			})
		}
	}
	t.Run("simplified policies over the subject's roles", func(t *testing.T) {
		checkRuleCostGrowth(t, ruleSets("ALLOW", "DENY_UNLESS_PERMIT", true,
			func(i int) string { return fmt.Sprintf("resource.a == 'v%d'", i) }))
	})
}

// checkRuleCostGrowth runs checkGrowth over the cost of one request of the
// subject with the role rx alone and the answer "q" of the GENERAL PIPs
// subject.g and subject.h, for a resource whose attribute a matches no rule,
// under the policies sets(n) of n rules.
func checkRuleCostGrowth(t *testing.T, sets func(n int) string) {
	t.Helper()
	checkGrowth(t, 2048, 3, requestBudget, true, func(n int) func() {
		exp, err := policyir.FromRegular([]byte(sets(n)), []byte(`{"pips": [
			{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
			{"tenantId": "t1", "name": "subject.h", "pipType": "GENERAL", "url": "http://h"}]}`))
		if err != nil {
			t.Fatalf("FromRegular: %v", err)
		}
		tree, ok := exp.Trees["t1"]
		if !ok {
			t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
		}
		m, err := Generate(tree, table(t), agentOptions())
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		allow, maybe := prepareModule(t, m)
		b, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"a": "zz"}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		req := Request{Body: b, Values: map[string]Resolved{`["subj","roles"]`: resolved(t, "VALUE", `["rx"]`),
			`["pip","subject.g"]`: resolved(t, "VALUE", `"q"`), `["pip","subject.h"]`: resolved(t, "VALUE", `"q"`)}}
		m.Resolve(b, req.Values)
		return func() {
			evalRequest(t, m, allow, maybe, req)
		}
	})
}

// ruleSets returns the policy sets of n rules of effect, each the only rule
// of its policy under algorithm, in one set of resource type doc, and each
// with the condition cond(i); after DENY rules, a policy that permits every
// request.
// simplified writes the policies as simplified ones whose rule i targets the
// role ri.
func ruleSets(effect, algorithm string, simplified bool, cond func(i int) string) func(n int) string {
	return func(n int) string {
		kind := ""
		if simplified {
			kind = `"type": "SIMPLIFIED", `
		}
		ps := make([]string, n, n+1)
		all := `{"policyId": "all", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "t1", "rules": [{"ruleId": "all", "target": "operation == 'read'", "effect": "ALLOW",
			"tenantId": "t1"}]}`
		for i := range n {
			target := "operation == 'read'"
			if simplified {
				target = fmt.Sprintf("subject.roles CONTAINS ANY 'r%d'", i)
			}
			ps[i] = fmt.Sprintf(`{"policyId": "p%d", "target": "operation == 'read'", "combiningAlgorithm": %q,
				"tenantId": "t1", "rules": [{"ruleId": "r%d", "target": %q, "condition": %q, "effect": %q,
				"tenantId": "t1"}]}`, i, algorithm, i, target, cond(i), effect)
		}
		if effect == "DENY" {
			ps = append(ps, all)
		}
		return fmt.Sprintf(`{"policySets": [{"policySetId": "s0", "name": "s0", "status": "ACTIVE", %s
			"target": "resourceType == 'doc'", "combiningAlgorithm": %q, "tenantId": "t1",
			"policies": [%s]}]}`, kind, algorithm, strings.Join(ps, ","))
	}
}
