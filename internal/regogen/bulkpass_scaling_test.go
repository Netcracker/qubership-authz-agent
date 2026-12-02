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

	"authz-agent/internal/policyir"
)

// A bulk request whose items read nothing of an iterate's passes but the
// passes costs its items plus the passes: the items share whether some pass
// satisfies the set below the iterate. The items and the passes grow
// together, so evaluating the passes in every item would grow with the
// square. No pass satisfies the condition, so every item reads every pass,
// as a denied item does, in allow and in maybe.
func TestBulkCostOfAnIterateIsLinearInTheItemsAndThePasses(t *testing.T) {
	for _, cond := range []string{"subject.permissionScope.domain == 'zz'",
		"subject.permissionScope.domain CONTAINS ANY 'zz', 'yy' AND subject.roles CONTAINS 'rx'"} {
		t.Run(cond, func(t *testing.T) {
			m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", cond), table(t), agentOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			allow, maybe := prepareModule(t, m)
			q := prepareSharedPasses(t, m)
			if q == nil {
				t.Fatalf("the items of a bulk request share no pass of %s", cond)
			}
			checkGrowth(t, 512, 3, requestBudget, true, func(n int) func() {
				shared := Request{Scope: &Scope{}, Values: map[string]Resolved{`["subj","roles"]`: resolved(t, "VALUE", `["rx"]`)}}
				for i := range n {
					shared.Scope.Passes = append(shared.Scope.Passes, map[string]Resolved{
						`["subj","permissionScope.domain"]`: resolved(t, "VALUE", fmt.Sprintf(`["p%d"]`, i))})
				}
				bodies := make([]Body, n)
				for i := range bodies {
					b, err := ReadBody([]byte(fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"a": "v%d"}}`, i)))
					if err != nil {
						t.Fatalf("ReadBody: %v", err)
					}
					bodies[i] = b
				}
				return func() {
					bulk, err := NewBulk(m, shared)
					if err != nil {
						t.Fatalf("NewBulk: %v", err)
					}
					if err := bulk.SharePasses(q); err != nil {
						t.Fatalf("SharePasses: %v", err)
					}
					for _, b := range bodies {
						in := bulkItem(t, bulk, b)
						for _, pq := range []rego.PreparedEvalQuery{allow, maybe} {
							rs, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
							if err != nil {
								t.Fatalf("Eval: %v", err)
							}
							if rs.Allowed() {
								t.Fatalf("an item of %d passes, none of which satisfies %s, is allowed", n, cond)
							}
						}
					}
				}
			})
		})
	}
}

// A bulk request decides a rule over the passes its items share only where
// an item reads it, so its cost does not grow with the iterates of sets that
// admit none of its items. The sets and the passes grow together: deciding
// every such rule ahead of the items would grow with their product.
func TestBulkCostOfIteratesNoItemReachesIsLinearInTheSetsAndThePasses(t *testing.T) {
	table(t)
	checkGrowth(t, 256, 3, requestBudget, true, func(n int) func() {
		sets := make([]string, n)
		for i := range sets {
			sets[i] = fmt.Sprintf(`{"policySetId": "s%[1]d", "status": "ACTIVE", "target": "resourceType == 't%[1]d'",
				"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
				"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
				"policies": [{"policyId": "p%[1]d", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
					"tenantId": "t1", "rules": [{"ruleId": "r%[1]d", "target": "true",
						"condition": "subject.permissionScope.domain CONTAINS 'd%[1]d'", "effect": "ALLOW",
						"tenantId": "t1"}]}]}`, i)
		}
		exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",")+`]}`),
			[]byte(`{"pips": []}`))
		if err != nil {
			t.Fatalf("FromRegular: %v", err)
		}
		m, err := Generate(exp.Trees["t1"], table(t), agentOptions())
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		allow, maybe := prepareModule(t, m)
		q := prepareSharedPasses(t, m)
		shared := Request{Scope: &Scope{}}
		for i := range n {
			shared.Scope.Passes = append(shared.Scope.Passes, map[string]Resolved{
				`["subj","permissionScope.domain"]`: resolved(t, "VALUE", fmt.Sprintf(`["p%d"]`, i))})
		}
		bodies := make([]Body, 8)
		for i := range bodies {
			b, err := ReadBody([]byte(fmt.Sprintf(`{"operation": "read", "type": "other", "resource": {"a": "v%d"}}`, i)))
			if err != nil {
				t.Fatalf("ReadBody: %v", err)
			}
			bodies[i] = b
		}
		return func() {
			bulk, err := NewBulk(m, shared)
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			if err := bulk.SharePasses(q); err != nil {
				t.Fatalf("SharePasses: %v", err)
			}
			for _, b := range bodies {
				in := bulkItem(t, bulk, b)
				for _, pq := range []rego.PreparedEvalQuery{allow, maybe} {
					if _, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value())); err != nil {
						t.Fatalf("Eval: %v", err)
					}
				}
			}
		}
	})
}
