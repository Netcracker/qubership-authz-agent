// Copyright 2024-2026 Netcracker Technology Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package regogen

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/regobuiltins"
)

// The records of the passes of the permission scope count against the memory
// of the answers of the decision request once, as a record of a PIP answer
// does. Where the rest of that memory holds them all, the passes are read;
// where it is one byte short, the scope fails, counts one refusal under
// too_big_record, and gives back what it counted of the passes before it.
// A last pass over the element limit fails the scope with too_big_value and
// gives back the passes before it too. The items of a bulk request read the
// passes the request counted once.
func TestTheRecordsOfTheScopePassesCountOnceAgainstTheMemoryOfTheRequest(t *testing.T) {
	threePasses := func(last int) refusedValueOf {
		return func(item func(list string) string) string {
			return passesOf(item, 2000, 2000, last)
		}
	}
	for _, tc := range []struct {
		name      string
		last      int
		short     int
		bulk      bool
		wantFails string
	}{
		{"the rest holds every pass", 2000, 0, false, ""},
		{"the rest is one byte short", 2000, 1, false, regobuiltins.RefusedTooBigRecord},
		{"the rest holds every pass once, for two items of a bulk request", 2000, 0, true, ""},
		{"the rest is one byte short, for two items of a bulk request", 2000, 1, true, regobuiltins.RefusedTooBigRecord},
		{"the last pass is over the element limit", maxValueElements + 1, 0, false, regobuiltins.RefusedTooBigValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipLog := regobuiltins.NewPIPLog(nil)
			m, req, ctx := scopeRequest(t, threePasses(tc.last), &regobuiltins.HTTP{Token: own, Log: pipLog})
			if len(req.Scope.Passes) != 3 {
				t.Fatalf("the scope has %d passes, want 3", len(req.Scope.Passes))
			}
			probe := *req.Scope
			probe.charge, probe.release = nil, nil
			projected := req
			projected.Scope = &probe
			if tc.wantFails == regobuiltins.RefusedTooBigValue {
				probe.Passes = probe.Passes[:2]
			}
			input, err := Project(m, projected)
			if err != nil {
				t.Fatal(err)
			}
			cost := 0
			passes := input.Value().(ast.Object).Get(strTerm(memberScopePasses)).Value.(*ast.Array)
			passes.Foreach(func(p *ast.Term) { cost += 64 + termCost(p) })
			budgetTest(t, m, req, ctx, pipLog, cost, tc.short, tc.bulk, tc.wantFails)
		})
	}
}

// passesOf is the values of the key domain in one policy of the permission
// scope per count, each a list of that many distinct ids, as item makes an
// element of a list.
func passesOf(item func(list string) string, counts ...int) string {
	lists := make([]string, len(counts))
	for p, n := range counts {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf(`"p%d-%d"`, p, i)
		}
		lists[p] = "[" + item("["+strings.Join(ids, ",")+"]") + "]"
	}
	// scopeRequest wraps the value in one pass; more policies make more
	// passes
	return strings.Join(lists, `}]}, {"scopeItems": [{"key": "domain", "values": `)
}

// budgetTest projects req for m under ctx, as one item or as two items of a
// bulk request, with cost - short bytes left of the memory of the request,
// cost being what the records of the passes take, and checks that the scope
// fails with the refusal reason, or is read where reason is empty.
func budgetTest(t *testing.T, m *Module, req Request, ctx context.Context, pipLog *regobuiltins.PIPLog,
	cost, short int, bulk bool, reason string) {
	t.Helper()
	// the limit of internal/regobuiltins.maxRequestDecoded
	const limit = 128 << 20
	wantFails := reason != ""
	// the answer of the scope is charged already; leave cost - short bytes
	// of the rest
	used := 0
	for regobuiltins.Charge(ctx, 1<<20) {
		used += 1 << 20
	}
	for regobuiltins.Charge(ctx, 1) {
		used++
	}
	regobuiltins.Uncharge(ctx, cost-short)
	var in *Input
	if bulk {
		req.Body = Body{}
		b, err := NewBulk(m, req)
		if err != nil {
			t.Fatalf("NewBulk: %v", err)
		}
		for _, body := range []string{`{"a": ["z"]}`, `{"a": ["y"]}`} {
			if in, err = b.Item(Body{Operation: "read", ResourceType: "doc", HasResource: true,
				Resource: mustDecode(t, body)}); err != nil {
				t.Fatalf("Item: %v", err)
			}
			in.Context(ctx)
		}
	} else {
		var err error
		if in, err = Project(m, req); err != nil {
			t.Fatalf("Project: %v", err)
		}
		in.Context(ctx)
	}
	failed := slices.Contains(in.FailedSources(), ScopePIP)
	if in.ScopeFailed != wantFails || failed != wantFails || (len(in.Passes) == 0) != wantFails {
		t.Fatalf("ScopeFailed = %t, %s among the failed sources = %t, %d passes; want the scope failed = %t "+
			"with %d bytes for %d of passes", in.ScopeFailed, ScopePIP, failed, len(in.Passes), wantFails,
			cost-short, cost)
	}
	for _, r := range []string{regobuiltins.RefusedTooBigRecord, regobuiltins.RefusedTooBigValue} {
		want := 0.0
		if r == reason {
			want = 1
		}
		if got := refusedCount(t, pipLog, "t1", ScopePIP, r); got != want {
			t.Errorf("authz_agent_pip_answers_refused_total{pip=%q, reason=%q} = %v, want %v", ScopePIP, r, got, want)
		}
	}
	// what is left: nothing where the passes took the rest, the rest where
	// the scope failed and gave its passes back
	left := 0
	if wantFails {
		left = cost - short
	}
	if !regobuiltins.Charge(ctx, left) || regobuiltins.Charge(ctx, 1) {
		t.Errorf("the request has other than %d bytes left after the passes (limit %d, %d used before)",
			left, limit, used)
	}
}

func TestScopePassesKeepOnlyTheMapsAComparisonReads(t *testing.T) {
	m, req, _ := scopeRequest(t, nil, &regobuiltins.HTTP{Token: own})
	in, err := Project(m, req)
	if err != nil {
		t.Fatal(err)
	}
	pass := in.Value().(ast.Object).Get(strTerm(memberScopePasses)).Value.(*ast.Array).Elem(0)
	keys := []string{}
	pass.Value.(ast.Object).Foreach(func(k, v *ast.Term) { keys = append(keys, string(k.Value.(ast.String))) })
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"class", "element_index", "element_keys", "state"}) {
		t.Errorf("fields of scope pass = %q, want only the maps read by CONTAINS ANY", keys)
	}
}
