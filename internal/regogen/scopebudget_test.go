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
	"authz-agent/internal/regogen/spectables"
)

// The records of the passes of the permission scope count against the memory
// of the answers of the decision request once, as a record of a PIP answer
// does, and each gives back what ReadScope reserved for the values it was
// built from. Where the rest of that memory holds them all, the passes are read;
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
			var log warnings
			pipLog := regobuiltins.NewPIPLog(&log)
			m, req, ctx := scopeRequest(t, threePasses(tc.last), &regobuiltins.HTTP{Token: own, Log: pipLog})
			if len(req.Scope.Passes) != 3 {
				t.Fatalf("the scope has %d passes, want 3", len(req.Scope.Passes))
			}
			probe := *req.Scope
			probe.charge, probe.release, probe.passCost = nil, nil, 0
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
			for _, l := range input.records.lists.all {
				if l.pass != "" {
					cost += l.cost() + len(l.pass)
				}
			}
			// each pass after the first is built from the memory the pass
			// before it gave back
			need := cost - (passes.Len()-1)*req.Scope.passCost
			// read, the input returns the map of the last pass; failed,
			// the scope returns all that ReadScope reserved
			left := req.Scope.passCost
			if tc.wantFails != "" {
				left = need - tc.short + 3*req.Scope.passCost
			}
			budgetTest(t, m, req, ctx, pipLog, need, tc.short, tc.bulk, tc.wantFails, left)
			const cause = "the derived record would take the estimated memory"
			if got := strings.Contains(strings.Join(log, "\n"), cause); got != (tc.wantFails == regobuiltins.RefusedTooBigRecord) {
				t.Errorf("warnings = %q; one says %q = %t", log, cause, got)
			}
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
// bulk request, with need - short bytes left of the memory of the request,
// need being what the records of the passes take, and checks that the scope
// fails with the refusal reason, or is read where reason is empty, and that
// left bytes of the memory are free afterwards.
func budgetTest(t *testing.T, m *Module, req Request, ctx context.Context, pipLog *regobuiltins.PIPLog,
	need, short int, bulk bool, reason string, left int) {
	t.Helper()
	wantFails := reason != ""
	// the answer of the scope is charged already; leave cost - short bytes
	// of the rest
	used := drain(ctx)
	regobuiltins.Uncharge(ctx, need-short)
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
			need-short, need)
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
	if got := drain(ctx); got != left {
		t.Errorf("%d bytes are left after the passes, want %d (%d charged before)", got, left, used)
	}
}

// drain charges what is left of the memory of the decision request of ctx,
// and returns how much that was.
func drain(ctx context.Context) int {
	n := 0
	for step := 1 << 20; step > 0; step /= 2 {
		for regobuiltins.Charge(ctx, step) {
			n += step
		}
	}
	return n
}

// ReadScope reserves the grants of the passes for the module of
// GenerateFilter alone, whose placeholders read them: for one pass with one
// key of one ID, a grant map of 256 bytes and 64, 64, and 16 bytes for the
// key, its list, and the ID.
func TestReadScope_ReservesTheGrantsForTheFilterAlone(t *testing.T) {
	h := &regobuiltins.HTTP{Token: own}
	m, req, _ := scopeRequest(t, nil, h)
	tree := iterateTree(t, "DENY_UNLESS_PERMIT", "resource.a CONTAINS ANY subject.permissionScope.domain")
	scope, ok := m.pips(ScopePIP)
	if !ok {
		t.Fatalf("the module of scopeRequest declares no %s", ScopePIP)
	}
	tree.PIPs = append(tree.PIPs, scope)
	filter, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	held := func(m *Module) (int, Resolved) {
		total := drain(requestContext(h))
		ctx := requestContext(h)
		s := m.ReadScope(ctx, &req)
		return total - drain(ctx), s.key(0, "domain")
	}

	decision, unread := held(m)
	withGrants, kept := held(filter)

	if got := withGrants - decision; got != 256+64+64+16 {
		t.Errorf("ReadScope holds %d bytes more for the filter than for a decision, want %d", got, 256+64+64+16)
	}
	if kept.State != spectables.StateValue || unread.State != spectables.StateError {
		t.Errorf("the key domain of pass 0 = %s for the filter and %s for a decision, want VALUE and ERROR",
			kept.State, unread.State)
	}
}

// ReadScope reserves the maps of the passes before it builds them. Where the
// memory of the decision request is one byte short of the answer and those
// maps, the scope fails with one refusal under too_big_record.
func TestReadScope_FailsWhereTheMapsOfThePassesDoNotFit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		short   int
		failed  bool
		refused float64
	}{
		{"the memory holds the maps", 0, false, 0},
		{"the memory is one byte short", 1, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipLog := regobuiltins.NewPIPLog(nil)
			h := &regobuiltins.HTTP{Token: own, Log: pipLog}
			m, req, ctx := scopeRequest(t, nil, h)
			total := drain(requestContext(h))
			need := total - drain(ctx)
			ctx = requestContext(h)
			regobuiltins.Charge(ctx, total-need+tc.short)
			if s := m.ReadScope(ctx, &req); s.Failed != tc.failed {
				t.Errorf("ReadScope failed = %t, want %t, with %d bytes free for %d", s.Failed, tc.failed, need-tc.short, need)
			}
			got := refusedCount(t, pipLog, "t1", ScopePIP, regobuiltins.RefusedTooBigRecord)
			if got != tc.refused {
				t.Errorf("authz_agent_pip_answers_refused_total{pip=%q, reason=%q} = %v, want %v",
					ScopePIP, regobuiltins.RefusedTooBigRecord, got, tc.refused)
			}
		})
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
	if !slices.Equal(keys, []string{"class", "list", "state"}) {
		t.Errorf("fields of scope pass = %q, want only the maps read by CONTAINS ANY", keys)
	}
}
