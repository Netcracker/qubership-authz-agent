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

// A bulk request whose items read a target that compares two subject lists
// beside subject allowed over a decision that may be unknown costs its items
// plus the lists: the comparison is a subject group, decided once for the
// request. The items and the permissions grow together and the lists are
// disjoint, so reading the comparison in every item would walk the
// permissions once per item and grow with the square.
func TestBulkCostOfATargetOverAnUnknownDecisionIsLinearInTheItemsAndTheLists(t *testing.T) {
	table(t)
	unevaluated := railSet("it", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	write := railSet("w", "resourceType == 'doc' AND operation == 'write'", "DENY_UNLESS_PERMIT", "", nil,
		unevaluated)
	read := railSet("r", "subject.permissions CONTAINS ANY subject.roles AND subject allowed 'write' on resource",
		"DENY_UNLESS_PERMIT", "", []string{railPolicy("rp", railReadOnly, "")})
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+write+",\n"+read+`]}`), []byte(`{"pips": []}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	m, err := Generate(exp.Trees["t1"], table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	allow, maybe := prepareModule(t, m)
	checkGrowth(t, 512, 3, requestBudget, true, func(n int) func() {
		perms := make([]string, n)
		for i := range perms {
			perms[i] = fmt.Sprintf(`"p%d"`, i)
		}
		shared := Request{Values: map[string]Resolved{
			`["subj","roles"]`:       resolved(t, "VALUE", `["rx"]`),
			`["subj","permissions"]`: resolved(t, "VALUE", "["+strings.Join(perms, ", ")+"]"),
		}}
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
			for _, b := range bodies {
				in := bulkItem(t, bulk, b)
				for _, pq := range []rego.PreparedEvalQuery{allow, maybe} {
					rs, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
					if err != nil {
						t.Fatalf("Eval: %v", err)
					}
					if rs.Allowed() {
						t.Fatalf("an item whose permissions share no role is allowed")
					}
				}
			}
		}
	})
}

// A decision over a target that reads a failed PIP in the passes of an
// iterate costs the passes: whether the target is unknown in two passes ends
// at the second one, and where only the first pass is unknown, the search for
// a second one reads each pass once. Reading every pair of passes after the
// first would grow with the square.
func TestCostOfATargetUnknownInManyPassesIsLinearInThePasses(t *testing.T) {
	for _, c := range []struct {
		name  string
		every bool // every pass is unknown, not only the first
	}{{"every pass unknown", true}, {"only the first pass unknown", false}} {
		t.Run(c.name, func(t *testing.T) { costOfATargetUnknownInPasses(t, c.every) })
	}
}

func costOfATargetUnknownInPasses(t *testing.T, every bool) {
	table(t)
	policy := `{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
		"rules": [{"ruleId": "d", "effect": "DENY", "condition": "subject.permissionScope.domain == 'a'", "tenantId": "t1"},
		{"ruleId": "a", "effect": "ALLOW", "condition": "subject.permissionScope.domain == 'b'", "tenantId": "t1"}]}`
	inner := railSet("inner", "subject.permissionScope.domain == 'a' AND subject.g == 'x' OR "+
		"subject.permissionScope.domain == 'b' AND subject.g == 'y'", "DENY_OVERRIDES", "", []string{policy})
	read := railSet("w", railReadOnly, "DENY_OVERRIDES",
		`{"foreach": "subject.permissionScope", "combiningAlgorithm": "PERMIT_OVERRIDES"}`, nil,
		railSet("s", "true", "DENY_UNLESS_PERMIT", "", nil, inner))
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+read+`]}`),
		[]byte(`{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"}]}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	m, err := Generate(exp.Trees["t1"], table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.Contains(m.DecisionText, "_twice") {
		t.Fatalf("the decision module reads no rule of a target unknown in two passes")
	}
	allow, maybe := prepareModule(t, m)
	checkGrowth(t, 4096, 3, requestBudget, true, func(n int) func() {
		b, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"a": "v"}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		req := Request{Body: b, Values: map[string]Resolved{}, Scope: &Scope{}}
		m.Resolve(b, req.Values)
		req.Values[`["subj","g"]`] = resolved(t, "ERROR", "")
		for i := range n {
			// a pass in domain c reads no failed value
			domain := `"a"`
			if !every && i > 0 {
				domain = `"c"`
			}
			req.Scope.Passes = append(req.Scope.Passes, map[string]Resolved{
				`["subj","permissionScope.domain"]`: resolved(t, "VALUE", domain)})
		}
		in, err := Project(m, req)
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		return func() {
			ctx, v := in.Context(context.Background()), in.Value()
			if rs, err := allow.Eval(ctx, rego.EvalParsedInput(v)); err != nil || rs.Allowed() {
				t.Fatalf("allow over %d passes = %v, %v; want false", n, rs.Allowed(), err)
			}
			// one unknown pass is the denial of ADR-0099 R10; two or more
			// are unknown
			want := every && n > 1
			if rs, err := maybe.Eval(ctx, rego.EvalParsedInput(v)); err != nil || rs.Allowed() != want {
				t.Fatalf("maybe over %d passes = %v, %v; want %v", n, rs.Allowed(), err, want)
			}
		}
	})
}
