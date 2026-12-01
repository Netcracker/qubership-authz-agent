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
	"net/http"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/regobuiltins"
)

// A list comparison whose one side is a list the items of a bulk share costs
// the bulk its items plus the list, whatever it is compared with and
// whichever operator compares it: no item walks the shared list. Every
// comparison is false for every item, so each item evaluates both the true
// rail, in allow, and the false rail, in maybe, as a denied item does. A
// TOKEN claim reads as a list of the subject does, so only
// TestNoModuleWalksAListTheItemsOfABulkShare checks it.
func TestBulkCostOfAComparisonWithASharedListIsLinear(t *testing.T) {
	for _, elem := range []string{`"%s"`, `["%s"]`} {
		for _, op := range []string{"==", "IS SUBSET", "CONTAINS", "CONTAINS ANY", "IN"} {
			for _, src := range sharedListSources {
				if src.name == "subject.t" {
					continue
				}
				for _, cond := range sharedListConditions(op, src) {
					t.Run(elem+"/"+cond, func(t *testing.T) { checkSharedListGrowth(t, cond, elem, src.name) })
				}
			}
		}
	}
}

// checkSharedListGrowth runs checkGrowth over a bulk of n items under the
// condition cond, where the list shared holds the n+1 elements elem of
// g0..gn and every other list holds elements of x0 and x1.
func checkSharedListGrowth(t *testing.T, cond, elem, shared string) {
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, listOperandPIPs), table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate(%s): %v", cond, err)
	}
	allow, maybe := prepareModule(t, m)
	list := func(prefix string, n int) string {
		elems := make([]string, n)
		for i := range elems {
			elems[i] = fmt.Sprintf(elem, fmt.Sprintf("%s%d", prefix, i))
		}
		return "[" + strings.Join(elems, ", ") + "]"
	}
	one, two := list("x", 1), list("x", 2)
	checkGrowth(t, 512, 3, requestBudget, true, func(n int) func() {
		values := map[string]Resolved{}
		answers := &hostAnswers{answers: map[string]fixedAnswer{"r": {http.StatusOK, two}}, hits: map[string]int{}}
		for _, name := range []string{"subject.roles", "subject.permissions", "subject.t", "subject.u", "subject.g", "subject.h"} {
			v := one
			if name == shared {
				v = list("g", n+1)
			}
			short := strings.TrimPrefix(name, "subject.")
			values[`["subj","`+short+`"]`] = resolved(t, "VALUE", v)
			answers.answers[short] = fixedAnswer{http.StatusOK, v}
		}
		bodies := make([]Body, n)
		for i := range bodies {
			b, err := ReadBody([]byte(fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"id": "%d", "a": %s}}`,
				i, two)))
			if err != nil {
				t.Fatalf("ReadBody: %v", err)
			}
			bodies[i] = b
		}
		h := &regobuiltins.HTTP{Client: &http.Client{Transport: answers}, Token: func() (string, error) { return "own", nil }}
		ctx := regobuiltins.WithCalls(h.Context(context.Background()))
		return func() {
			bulk, err := NewBulk(m, Request{Values: values})
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			for i, b := range bodies {
				in := bulkItem(t, bulk, b)
				rs, err := allow.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
				if err != nil {
					t.Fatalf("allow: %v", err)
				}
				if rs.Allowed() {
					t.Fatalf("allow of item %d at size %d = true, want false", i, n)
				}
				if _, err := maybe.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value())); err != nil {
					t.Fatalf("maybe: %v", err)
				}
			}
		}
	})
}

// A bulk request builds the request of a PIP whose call reads only the
// subject once, so its items cost the bulk linearly in the items and in the
// subject's roles that the request carries.
func TestBulkCostOfASharedPIPRequestIsLinearInTheItemsAndTheRoles(t *testing.T) {
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g CONTAINS 'zzz'",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes": {"roles": "${subject.roles}"}}`),
		table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	pq, _ := prepareModule(t, m)
	checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
		roles := make([]string, n)
		for i := range roles {
			roles[i] = fmt.Sprintf(`"role-%06d"`, i)
		}
		shared := Request{Values: map[string]Resolved{`["subj","roles"]`: resolved(t, "VALUE", "["+strings.Join(roles, ",")+"]")}}
		bodies := make([]Body, n)
		for i := range bodies {
			bodies[i], _ = ReadBody([]byte(fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"id": "%d"}}`, i)))
		}
		answers := &hostAnswers{answers: map[string]fixedAnswer{"g": {http.StatusOK, `["a"]`}}, hits: map[string]int{}}
		h := &regobuiltins.HTTP{Client: &http.Client{Transport: answers}, Token: func() (string, error) { return "own", nil }}
		return func() {
			ctx := regobuiltins.WithCalls(h.Context(context.Background()))
			bulk, err := NewBulk(m, shared)
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			for _, b := range bodies {
				in := bulkItem(t, bulk, b)
				if _, err := pq.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value())); err != nil {
					t.Fatalf("Eval: %v", err)
				}
			}
		}
	})
}
