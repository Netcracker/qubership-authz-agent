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

package regogen

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// This file compares the items of a bulk request with the request of each item
// alone, and counts the records the items build. The comparison over the
// routes, with the calls to the sources, is the file of the same name in
// components/authz-agent/internal/snapshot.

// subject.spellings has the default of 16 spellings of one number, which its
// record for IS SUBSET cannot index.
const equivalencePIPs = `{"tenantId": "t1", "name": "subject.f", "pipType": "FILTERED", "url": "http://pip/f",
		"httpMethod": "POST", "requestAttributes": {"whole": "${resource}"}},
	{"tenantId": "t1", "name": "subject.header", "pipType": "HEADER", "header": "X-H"},
	{"tenantId": "t1", "name": "subject.spellings", "pipType": "HEADER", "header": "X-S", 
		"defaultValue": "0e0,0e1,0e2,0e3,0e4,0e5,0e6,0e7,0e8,0e9,0e10,0e11,0e12,0e13,0e14,0e15"}`

// equivalenceModule generates the module of tenant t1 over sets and
// [equivalencePIPs].
func equivalenceModule(t *testing.T, sets ...string) *Module {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",")+`]}`), []byte(`{"pips": [`+equivalencePIPs+`]}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	if exp.Trees["t1"] == nil {
		t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	m, err := Generate(exp.Trees["t1"], table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	return m
}

// equivalenceSet is a policy set of the target target whose one rule has
// effect under condition.
func equivalenceSet(id, target, effect, condition string) string {
	algorithm := "DENY_UNLESS_PERMIT"
	if effect == "DENY" {
		algorithm = "PERMIT_UNLESS_DENY"
	}
	return fmt.Sprintf(`{"policySetId": %q, "status": "ACTIVE", "tenantId": "t1", "target": %q,
		"combiningAlgorithm": %[3]q, "policies": [{"policyId": "p%[1]s", "target": "true", "tenantId": "t1",
		"combiningAlgorithm": %[3]q, "rules": [{"ruleId": "r%[1]s", "target": "true", "tenantId": "t1",
		"effect": %[4]q, "condition": %[5]q}]}]}`, id, target, algorithm, effect, condition)
}

// equivalenceBodies are the bodies of the operations ops of one entry of a
// bulk request, whose resource is the JSON text resource, or absent where it
// is empty.
func equivalenceBodies(t *testing.T, resource string, ops ...string) []Body {
	t.Helper()
	entry := 0
	b := Body{ResourceType: "doc", BulkItem: &entry}
	if resource != "" {
		b.Resource, b.HasResource = mustDecode(t, resource), true
	}
	bodies := make([]Body, len(ops))
	for i, op := range ops {
		bodies[i] = b
		bodies[i].Operation = op
	}
	return bodies
}

// decideInOrder decides bodies as the items of one bulk request of m, whose
// inputs it builds in the order given.
func decideInOrder(t *testing.T, m *Module, bodies []Body, order []int) []any {
	t.Helper()
	_, items, err := PrepareBulk(m.ForBodies(bodies), Request{}, bodies)
	if err != nil {
		t.Fatalf("PrepareBulk: %v", err)
	}
	out := make([]any, len(bodies))
	for _, i := range order {
		in, err := items[i].Input()
		if err != nil {
			t.Fatalf("Input of %s: %v", bodies[i].Operation, err)
		}
		out[i] = evalInput(t, m, in, "decision")
	}
	return out
}

// decideAlone decides body as a request of its own.
func decideAlone(t *testing.T, m *Module, body Body) any {
	t.Helper()
	view := m.ForBodies([]Body{body})
	req := Request{Body: body, Values: map[string]Resolved{}}
	view.Resolve(body, req.Values)
	in, err := Project(view, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	return evalInput(t, m, in, "decision")
}

// Several workers build the inputs of a bulk request in an order of their own,
// which the test replaces by each order of three operations.
func TestTheItemsOfABulkRequestDecideAlikeInAnyOrderAndBesideAPolicyThatCannotApply(t *testing.T) {
	known := loadKnownFailures(t, "bulk-equivalence")
	const doc = "resourceType == 'doc'"
	for _, tc := range []struct {
		name, condition, resource string
		beside                    string
	}{
		{"a path compared with a literal", "resource.a == 'x'", `{"a": "x"}`,
			equivalenceSet("o", "resourceType == 'user'", "ALLOW", "resource.a IS SUBSET resource.b")},
		{"a path compared with null", "resource.a IS NOT NULL", `{"a": ["x"]}`,
			equivalenceSet("o", "resourceType == 'user'", "ALLOW", "resource.a IS SUBSET resource.b")},
		{"the whole resource", "resource IS NOT NULL", `["x"]`,
			equivalenceSet("o", "resourceType == 'user'", "ALLOW", "resource IS SUBSET resource.b")},
		{"a path read lazily", "resource.a[0] CONTAINS 'x'", `{"a": [["x", "y"]]}`,
			equivalenceSet("o", "operation == 'other'", "ALLOW", "resource.a[0] IS SUBSET resource.b[0]")},
		{"the operation", "operation != 'x'", `{"a": "x"}`,
			equivalenceSet("o", "resourceType == 'user'", "ALLOW", "resource.a CONTAINS operation")},
		{"a path whose text ends another path, compared with a literal",
			"resource['x'] CONTAINS 'a' AND resource.resource['x'] IS NOT NULL", `{"resource": {"x": ["a", "b"]}}`,
			equivalenceSet("o", "operation == 'other'", "ALLOW", "resource.resource['x'] CONTAINS 'b'")},
		{"a path whose text ends another path, compared with an attribute",
			"resource['x'] == resource.y AND resource.resource['x'] IS NOT NULL",
			`{"resource": {"x": ["a", "b"]}, "y": ["a", "b"]}`,
			equivalenceSet("o", "operation == 'other'", "ALLOW", "resource.resource['x'] == resource.z")},
	} {
		for _, effect := range []string{"ALLOW", "DENY"} {
			set := equivalenceSet("s", doc, effect, tc.condition)
			lone, beside := equivalenceModule(t, set), equivalenceModule(t, set, tc.beside)
			bodies := equivalenceBodies(t, tc.resource, "read", "write", "list")
			want := make([]any, len(bodies))
			for i, b := range bodies {
				want[i] = decideAlone(t, lone, b)
			}
			for _, arm := range []struct {
				name string
				m    *Module
			}{{"alone", lone}, {"beside a policy that cannot apply", beside}} {
				name := effect + " on " + tc.name + ", " + arm.name
				t.Run(name, func(t *testing.T) {
					var failures []string
					for i, b := range bodies {
						if got := decideAlone(t, arm.m, b); got != want[i] {
							failures = append(failures, fmt.Sprintf("the request of %s alone decides %v, want %v", b.Operation, got, want[i]))
						}
					}
					for _, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
						if got := decideInOrder(t, arm.m, bodies, order); !slices.Equal(got, want) {
							failures = append(failures, fmt.Sprintf("the inputs built in the order %v decide %v, want %v", order, got, want))
						}
					}
					failure := ""
					if len(failures) > 0 {
						failure = fmt.Sprintf("condition %s on %s: %s", tc.condition, tc.resource, strings.Join(failures, "; "))
					}
					known.report(t, "order/"+name, failure)
				})
			}
		}
	}
	known.checkListed(t, "order/")
}

// prepareInputs builds the inputs of bodies, the items of one bulk request of
// m whose header X-H is x and which sends no header X-S.
func prepareInputs(t *testing.T, m *Module, bodies []Body) []*Input {
	t.Helper()
	req := Request{Tenant: "t1", Headers: map[string]string{"x-h": "x"}}
	SubjectOf(claimsOf(t, serviceClaims), false, DefaultSubjectRules).Apply(&req)
	m.ResolveSubject(&req)
	_, items, err := PrepareBulk(m.ForBodies(bodies), req, bodies)
	if err != nil {
		t.Fatalf("PrepareBulk: %v", err)
	}
	inputs := make([]*Input, len(items))
	for i, item := range items {
		if inputs[i], err = item.Input(); err != nil {
			t.Fatalf("Input of %s: %v", bodies[i].Operation, err)
		}
	}
	return inputs
}

// buildsOf returns how often the inputs built the record of each operand and
// the request of each PIP: the number of different terms, by address, that
// they hold for it in the field where that number is largest. The terms of
// some fields, such as state, are constants of the package.
func buildsOf(t *testing.T, m *Module, inputs []*Input) map[string]int {
	t.Helper()
	keys := map[string]string{}
	for _, r := range m.Refs {
		keys[r.ID] = r.Key
	}
	type member struct{ operand, field string }
	terms := map[member]map[*ast.Term]bool{}
	for _, in := range inputs {
		o := in.Value().(ast.Object)
		for _, f := range append(slices.Clone(recordFields), memberPIPRequests) {
			byID := o.Get(strTerm(f))
			if byID == nil {
				continue
			}
			byID.Value.(ast.Object).Foreach(func(id, v *ast.Term) {
				key := keys[string(id.Value.(ast.String))]
				if key == "" {
					t.Fatalf("%s holds the operand %v, which the module does not read", f, id)
				}
				if terms[member{key, f}] == nil {
					terms[member{key, f}] = map[*ast.Term]bool{}
				}
				terms[member{key, f}][v] = true
			})
		}
	}
	builds := map[string]int{}
	for m, set := range terms {
		builds[m.operand] = max(builds[m.operand], len(set))
	}
	return builds
}

func TestTheOperationsOfOneEntryBuildEachRecordOnce(t *testing.T) {
	known := loadKnownFailures(t, "bulk-equivalence")
	every := equivalenceSet("s", "true", "ALLOW", "resource IS NOT NULL AND resource.a == subject.f")
	const whole, a, f, typ = `["res",""]`, `["res",".a"]`, `["subj","f"]`, `["resourceType"]`
	for _, tc := range []struct {
		name, resource string
		sets           []string
		operands       []string
	}{
		{"an object", `{"a": ["x"]}`, []string{every}, []string{whole, a, f}},
		{"a list", `["x"]`, []string{every}, []string{whole, a, f}},
		{"an empty list", `[]`, []string{every}, []string{whole, a, f}},
		{"a string", `"x"`, []string{every}, []string{whole, a, f}},
		{"a number", `5`, []string{every}, []string{whole, a, f}},
		{"a null", `null`, []string{every}, []string{whole, a, f}},
		{"no resource", "", []string{every}, []string{a, f}},
		{"an object of which one operation reads one attribute more", `{"a": ["x"], "b": "x"}`,
			[]string{every, equivalenceSet("w", "operation == 'write'", "ALLOW", "resource.b == 'x'")}, []string{whole, a, f}},
		{"the resource type", `{"a": ["x"]}`,
			[]string{equivalenceSet("s", "true", "ALLOW", "resource.a CONTAINS resourceType")}, []string{typ, a}},
		{"a header beside a value one operation refuses", `{"a": ["x"]}`,
			[]string{equivalenceSet("s", "true", "ALLOW", "subject.header CONTAINS resource.a"),
				equivalenceSet("w", "operation == 'write'", "ALLOW", "subject.spellings IS SUBSET resource.a"),
				equivalenceSet("o", "operation != 'write'", "ALLOW", "subject.spellings CONTAINS resource.a")},
			[]string{`["subj","header"]`, a}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := equivalenceModule(t, tc.sets...)
			got := buildsOf(t, m, prepareInputs(t, m, equivalenceBodies(t, tc.resource, "read", "write", "list", "delete")))
			var failures []string
			for _, key := range tc.operands {
				if got[key] != 1 {
					failures = append(failures, fmt.Sprintf("%s %d times", key, got[key]))
				}
			}
			failure := ""
			if len(failures) > 0 {
				failure = fmt.Sprintf("4 operations of the resource %q build %s, want each once", tc.resource, strings.Join(failures, ", "))
			}
			known.report(t, "records/"+tc.name, failure)
		})
	}
	known.checkListed(t, "records/")
}

// The left of IS SUBSET, which only the operation write reads, refuses
// subject.spellings, so read and list read the subject of a projection of their
// own.
func TestTheOperationsThatDoNotReadARefusedValueShareTheRecordsAndThePassesOfTheirProjection(t *testing.T) {
	m := equivalenceModule(t, equivalenceSet("s", "true", "ALLOW", "subject.header CONTAINS resource.a"),
		equivalenceSet("w", "operation == 'write'", "ALLOW", "subject.spellings IS SUBSET resource.a"),
		equivalenceSet("o", "operation != 'write'", "ALLOW", "subject.spellings CONTAINS resource.a"))
	in := prepareInputs(t, m, equivalenceBodies(t, `{"a": ["x"]}`, "read", "write", "list"))
	read, write, list := in[0], in[1], in[2]
	if len(read.failed) != 0 || !slices.Equal(write.failed, []string{"subject.spellings"}) {
		t.Fatalf("failed sources of read = %q and of write = %q, want none and subject.spellings", read.failed, write.failed)
	}
	builds := buildsOf(t, m, []*Input{read, list})
	for _, key := range []string{`["subj","header"]`, `["subj","spellings"]`} {
		if builds[key] != 1 {
			t.Errorf("read and list build the record of %s %d times, want once", key, builds[key])
		}
	}
	decided := 0
	for _, item := range []*Input{read, list} {
		if _, err := item.bulk.pass(context.Background(), "n0_any_true", func() (bool, error) { decided++; return true, nil }); err != nil {
			t.Fatalf("pass: %v", err)
		}
	}
	if decided != 1 {
		t.Errorf("read and list decide one shared pass %d times, want once", decided)
	}
}

func TestAPathReadLazilyBuildsTheSameRecordBesideAPolicyThatCannotApply(t *testing.T) {
	set := equivalenceSet("s", "operation == 'read'", "ALLOW", "resource.a[0] CONTAINS 'x'")
	other := equivalenceSet("o", "operation == 'write'", "ALLOW", "resource.a[0] IS SUBSET resource.b[0]")
	body := equivalenceBodies(t, `{"a": [["x", "y"]], "b": [["x"]]}`, "read")[0]
	recordsOf := func(sets ...string) []string {
		m := equivalenceModule(t, sets...)
		view := m.ForBodies([]Body{body})
		req := Request{Body: body, Values: map[string]Resolved{}}
		view.Resolve(body, req.Values)
		in, err := Project(view, req)
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		if got := evalInput(t, m, in, "decision"); got != "permit" {
			t.Fatalf("decision = %v, want permit", got)
		}
		var out []string
		for k := range in.paths.m {
			out = append(out, fmt.Sprintf("%s with the fields %b", k.path, k.read))
		}
		slices.Sort(out)
		return out
	}
	alone, beside := recordsOf(set), recordsOf(set, other)
	if len(alone) != 1 {
		t.Fatalf("the request alone keeps the path records %q, want one", alone)
	}
	if !slices.Equal(beside, alone) {
		t.Errorf("path records beside a policy that cannot apply = %q, want %q", beside, alone)
	}
}

// A request keeps the text of an answer in its cache of calls whether the
// record of the answer fits or not.
func TestARecordThatDoesNotFitIsNotKeptByTheRequest(t *testing.T) {
	list := make([]string, 1000)
	for i := range list {
		list[i] = fmt.Sprintf(`"k%06d"`, i)
	}
	const body = `{"operation": "read", "type": "doc", "resource": {"a": "x", "b": "k000001"}}`
	run := func(charged int) (allowed bool, free, recordCost int) {
		b, pq, h := echoBulk(t, "subject.g CONTAINS resource.b", func(string) string { return "[" + strings.Join(list, ",") + "]" })
		ctx := h.Context(regobuiltins.WithCalls(context.Background()))
		if !regobuiltins.Charge(ctx, charged) {
			t.Fatalf("Charge(%d) refused", charged)
		}
		allowed = evalBulkItem(t, pq, b, ctx, body)
		for _, get := range b.records.answers {
			a, err := get()
			if err != nil {
				t.Fatalf("record of the answer: %v", err)
			}
			recordCost += termCost(a.term)
			if n := a.term.Value.(ast.Object).Get(strTerm(fieldList)); n != nil {
				i, _ := n.Value.(ast.Number).Int()
				recordCost += b.records.lists.get(i).cost()
			}
		}
		return allowed, drain(ctx), recordCost
	}

	allowed, free, cost := run(0)
	refusedAllowed, refusedFree, refusedCost := run(free + 1)

	if !allowed || refusedAllowed {
		t.Errorf("allow = %t with room for the record and %t one byte short, want true and false", allowed, refusedAllowed)
	}
	if refusedFree != cost-1 {
		t.Errorf("%d bytes are free after the refused record, want %d, the room it did not fit in", refusedFree, cost-1)
	}
	if empty := termCost(record(&Ref{}, Resolved{State: spectables.StateError}).term(nil)); refusedCost != empty {
		t.Errorf("the request keeps a record of %d bytes for the refused one of %d, want the empty record of %d", refusedCost, cost, empty)
	}
}
