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
	"regexp"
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
	m := failedInPassesModule(t,
		`{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"}]}`)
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

// A bulk request whose items read a target unknown in the passes of an
// iterate, where the target reads nothing that differs between the items,
// costs its items plus its passes: the bulk request searches the passes for
// one and for two passes where the target is unknown once, and its items read
// the answers. The items and the passes grow together, and only the first
// pass is unknown, so a search in every item would walk the passes once per
// item and grow with the square.
func TestBulkCostOfATargetUnknownInPassesIsLinearInTheItemsAndThePasses(t *testing.T) {
	m := failedInPassesModule(t, `{"pips": []}`)
	if !strings.Contains(m.DecisionText, "_twice") {
		t.Fatalf("the decision module reads no rule of a target unknown in two passes")
	}
	bulkCostOfATargetUnknownInPasses(t, m)
}

// A bulk request decides once for its items whether a node under a target
// unknown in the passes of an iterate may deny in one of them, where the
// node's DENY rules read nothing that differs between the items, also where
// an ALLOW rule beside them reads the resource: whether the node may deny
// reads the ALLOW rule only under an algorithm that lets a permit take the
// denial away, and under DENY_OVERRIDES it does not. No pass meets the DENY
// rule's condition, so the search walks every pass, and a search in every
// item would grow with the square. The test reads that search alone: the
// bounds of the iterate read the ALLOW rule in each pass, so the items walk
// the passes for them whatever the search costs.
func TestBulkCostOfADenialUnderATargetUnknownInPassesIgnoresAnAllowRuleThatReadsTheResource(t *testing.T) {
	m := passesModuleAllowing(t, `{"pips": []}`, "subject.permissionScope.domain == 'q'",
		"subject.permissionScope.domain == 'b' AND resource.a == 'v'")
	deny := regexp.MustCompile(`(?m)^(\S+_failed_0_deny) if`).FindStringSubmatch(m.DecisionText)
	if deny == nil {
		t.Fatalf("the decision module has no rule of a pass where a node under a failed target can deny")
	}
	search := prepare(t, "data."+agentOptions().Package+"_decision."+deny[1], m.DecisionText)
	shares := prepareSharedPasses(t, m)
	checkGrowth(t, 512, 3, requestBudget, true, func(n int) func() {
		shared := sharedRequestUnknownInTheFirstPass(t, n)
		bodies := itemBodies(t, n)
		return func() {
			bulk, err := NewBulk(m, shared)
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			if err := bulk.SharePasses(shares); err != nil {
				t.Fatalf("SharePasses: %v", err)
			}
			for _, b := range bodies {
				in := bulkItem(t, bulk, b)
				rs, err := search.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
				if err != nil || rs.Allowed() {
					t.Fatalf("%s of an item = %v, %v; want false", deny[1], rs.Allowed(), err)
				}
			}
		}
	})
}

func bulkCostOfATargetUnknownInPasses(t *testing.T, m *Module) {
	allow, maybe := prepareModule(t, m)
	shares := prepareSharedPasses(t, m)
	checkGrowth(t, 512, 3, requestBudget, true, func(n int) func() {
		shared := sharedRequestUnknownInTheFirstPass(t, n)
		bodies := itemBodies(t, n)
		return func() {
			bulk, err := NewBulk(m, shared)
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			if err := bulk.SharePasses(shares); err != nil {
				t.Fatalf("SharePasses: %v", err)
			}
			for _, b := range bodies {
				in := bulkItem(t, bulk, b)
				ctx, v := in.Context(context.Background()), in.Value()
				if rs, err := allow.Eval(ctx, rego.EvalParsedInput(v)); err != nil || rs.Allowed() {
					t.Fatalf("allow of an item = %v, %v; want false", rs.Allowed(), err)
				}
				// one unknown pass is the denial of ADR-0099 R10
				if rs, err := maybe.Eval(ctx, rego.EvalParsedInput(v)); err != nil || rs.Allowed() {
					t.Fatalf("maybe of an item = %v, %v; want false", rs.Allowed(), err)
				}
			}
		}
	})
}

// sharedRequestUnknownInTheFirstPass is the shared part of a bulk request
// whose subject.g failed, over n passes of which the first is in domain a and
// the rest in domain c, which reads no failed value.
func sharedRequestUnknownInTheFirstPass(t *testing.T, n int) Request {
	t.Helper()
	shared := Request{Values: map[string]Resolved{`["subj","g"]`: resolved(t, "ERROR", "")}, Scope: &Scope{}}
	for i := range n {
		domain := `"c"`
		if i == 0 {
			domain = `"a"`
		}
		shared.Scope.Passes = append(shared.Scope.Passes, map[string]Resolved{
			`["subj","permissionScope.domain"]`: resolved(t, "VALUE", domain)})
	}
	return shared
}

// itemBodies are the bodies of n reads of a doc whose resource.a is v0, v1,
// and on.
func itemBodies(t *testing.T, n int) []Body {
	t.Helper()
	bodies := make([]Body, n)
	for i := range bodies {
		b, err := ReadBody([]byte(fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"a": "v%d"}}`, i)))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		bodies[i] = b
	}
	return bodies
}
