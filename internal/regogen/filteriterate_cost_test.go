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
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
)

// Inside an iterate, a rule whose condition is false gives no rows, so the
// filter checks the sources of its predicate in each pass and writes none of
// them, and it reads subject.id, which no pass changes, once: doubling both
// the passes and the length of subject.id doubles the work. Writing the
// predicate in every pass made it four times the work.
func TestADiscardedPredicateInAnIterateCostsInProportionToThePassesAndTheValues(t *testing.T) {
	tree, err := predicateTree(t, "ALLOW", map[string]string{"rsqlPredicate": "c==${subject.id}",
		"condition": "subject.id == 'nobody'"}, "", true)
	if err != nil {
		t.Fatalf("predicateTree: %v", err)
	}
	m, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	pq := prepareFilter(t, m)
	filter := func(passes, idLen int) func() {
		sc := &Scope{}
		for range passes {
			sc.Passes = append(sc.Passes, map[string]Resolved{})
			sc.grants = append(sc.grants, map[string][]jsonvalue.Value{"k": {"v"}})
		}
		req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Scope: sc,
			Values: map[string]Resolved{keySubjID: {State: "VALUE", Value: strings.Repeat("x", idLen)}}}
		in, err := Project(m, req)
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		rs, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		st, err := ReadStatuses(rs[0].Expressions[0].Value)
		if err != nil {
			t.Fatalf("ReadStatuses: %v", err)
		}
		return func() {
			fa, err := m.Filter(context.Background(), st, &req)
			if err != nil {
				t.Fatalf("Filter: %v", err)
			}
			if fa.Result != FilterDeny {
				t.Fatalf("check/filter(read) = %s, want %s", fa.Result, FilterDeny)
			}
		}
	}
	small, large := measureInTurns(filter(400, 4000), filter(800, 8000), 3)
	t.Logf("400 passes, an id of 4000 bytes: %d bytes; 800 and 8000: %d bytes", small.bytes, large.bytes)
	if float64(large.bytes) > 3*float64(small.bytes) {
		t.Errorf("doubling the passes and the id allocates %d bytes after %d, more than three times as many: "+
			"the work grows with their product", large.bytes, small.bytes)
	}
}
