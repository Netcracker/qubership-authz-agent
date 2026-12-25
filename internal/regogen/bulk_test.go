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
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"weak"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// bulkCondition reads the subject in a group, resource paths read before the
// query and lazily, null, and the operation.
const bulkCondition = "subject.type == 'SERVICE' AND resource.a == 'x' OR resource.l[0] == 'x' OR null == 'x' " +
	"OR operation == 'WRITE'"

// checkBulk projects each body as an item of one Bulk over shared, one after
// another, so an item that kept a record of the item before it differs from
// its request alone. It checks that the item's input, but for the iterate
// passes the items share, and its allow and decision are those of the
// request alone.
func checkBulk(t *testing.T, m *Module, shared Request, bodies ...string) {
	t.Helper()
	bulk, err := NewBulk(m, shared)
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	if err := bulk.SharePasses(prepareSharedPasses(t, m)); err != nil {
		t.Fatalf("SharePasses: %v", err)
	}
	for _, body := range bodies {
		b, err := ReadBody([]byte(body))
		if err != nil {
			t.Fatalf("ReadBody(%s): %v", body, err)
		}
		alone := shared
		alone.Body = b
		alone.Values = maps.Clone(shared.Values)
		if alone.Values == nil {
			alone.Values = map[string]Resolved{}
		}
		m.Resolve(b, alone.Values)
		want, err := Project(m, alone)
		if err != nil {
			t.Fatalf("Project(%s): %v", body, err)
		}
		item := bulkItem(t, bulk, b)
		// A mixed bulk shares the subject and the scope even with an item
		// that would not read them on its own.
		expected, err := Project(m, alone)
		if err != nil {
			t.Fatalf("Project(%s): %v", body, err)
		}
		expected.records = item.records
		maps.Copy(expected.Records, bulk.in.Records)
		expected.refs = append(slices.Clone(want.refs), slices.DeleteFunc(slices.Clone(bulk.in.refs), func(r Read) bool {
			return slices.ContainsFunc(want.refs, func(w Read) bool { return w.Ref == r.Ref })
		})...)
		expected.FoldedRoles = bulk.in.FoldedRoles
		expected.Passes, expected.ScopeFailed, expected.SubjectGroups = bulk.in.Passes, bulk.in.ScopeFailed, bulk.in.SubjectGroups
		if got, want := withListTexts(item, withoutSharedPasses(item.Value())), withListTexts(expected, expected.Value()); got.Compare(want) != 0 {
			t.Errorf("Item(%s).Value() =\n%v\nwant\n%v", body, got, want)
		}
		rules := []string{"allow"}
		if m.DecisionText != "" {
			rules = append(rules, "decision")
		}
		for _, rule := range rules {
			if got, want := evalInput(t, m, item, rule), evalInput(t, m, want, rule); got != want {
				t.Errorf("%s of Item(%s) = %v, of the request alone %v", rule, body, got, want)
			}
		}
	}
}

// prepareSharedPasses prepares the query of [Module.SharedPassesQuery] of m,
// as the agent does when it publishes m; nil where m shares no pass.
func prepareSharedPasses(t testing.TB, m *Module) *rego.PreparedEvalQuery {
	t.Helper()
	query, text := m.SharedPassesQuery()
	if query == "" {
		return nil
	}
	q, err := rego.New(append([]func(*rego.Rego){rego.Query(query), rego.Module("shared.rego", text)},
		Builtins()...)...).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("prepare %s: %v", query, err)
	}
	return &q
}

// withoutSharedPasses is the input v of an item of a bulk request without
// the member shared_passes, which the request alone does not have.
func withoutSharedPasses(v ast.Value) ast.Value {
	o, ok := v.(ast.Object)
	if !ok || o.Get(strTerm(memberSharedPasses)) == nil {
		return v
	}
	out := ast.NewObject()
	o.Foreach(func(k, x *ast.Term) {
		if !k.Equal(strTerm(memberSharedPasses)) {
			out.Insert(k, x)
		}
	})
	return out
}

func TestBulkItemIsTheInputOfItsRequestAlone(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", bulkCondition), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	var shared Request
	SubjectOf(SubjectToken{Claims: claimsOf(t, serviceClaims), M2M: true}).Apply(&shared)
	checkBulk(t, m, shared,
		`{"operation": "read", "type": "doc", "resource": {"a": "x", "null": 1}}`,
		`{"operation": "write", "resourceType": "doc"}`,
		`{"operation": "read", "type": "doc", "resource": {"l": ["x"]}}`,
		`{"resource": null}`)
}

func TestBulkItemReadsANetworkPIP(t *testing.T) {
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'x' AND resource.a == 'y'",
		generalPIPs), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	shared := Request{Values: ofUser(map[string]Resolved{`["subj","g"]`: resolved(t, "VALUE", `"x"`)})}
	checkBulk(t, m, shared,
		`{"operation": "read", "type": "doc", "resource": {"a": "y"}}`,
		`{"operation": "read", "type": "doc", "resource": {"a": "z"}}`)
}

// The passes of an iterate are shared, and each item compares them with its
// own resource.
func TestBulkItemIteratesTheSharedScope(t *testing.T) {
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", "subject.permissionScope.domain CONTAINS resource.domain"),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	const domain = `["subj","permissionScope.domain"]`
	shared := Request{Scope: &Scope{Passes: []map[string]Resolved{{domain: resolved(t, "VALUE", `["x"]`)},
		{domain: resolved(t, "VALUE", `["d"]`)}}}}
	checkBulk(t, m, shared,
		`{"operation": "read", "type": "doc", "resource": {"domain": "d"}}`,
		`{"operation": "read", "type": "doc", "resource": {"domain": "y"}}`,
		`{"operation": "read", "type": "doc", "resource": {"domain": "x"}}`)
}

// Where the set below an iterate reads nothing of the item, the items of a
// bulk request share whether some pass gives it an outcome, and each item
// decides as its request alone does, with or without subject groups, for an
// ALLOW or a DENY rule under each algorithm: whether one pass, none, or no
// pass at all holds the domain, where a pass is outside the scope, and where
// the scope failed.
func TestBulkItemsShareThePassesOfAnIterateThatReadsNoPartOfThem(t *testing.T) {
	const domain = `["subj","permissionScope.domain"]`
	pass := func(state, v string) map[string]Resolved { return map[string]Resolved{domain: resolved(t, state, v)} }
	scopes := []struct {
		name  string
		scope Scope
	}{
		{"the second of two passes holds the domain", Scope{Passes: []map[string]Resolved{pass("VALUE", `["x"]`),
			pass("VALUE", `["d"]`)}}},
		{"no pass holds the domain", Scope{Passes: []map[string]Resolved{pass("VALUE", `["x"]`), pass("VALUE", `["y"]`)}}},
		{"no pass at all", Scope{Passes: []map[string]Resolved{}}},
		{"a pass outside the scope", Scope{Passes: []map[string]Resolved{pass("SCOPE_OUTSIDE", `null`)}}},
		{"the scope failed", Scope{Failed: true}},
	}
	decision := DefaultOptions()
	decision.Decision = true
	for _, form := range []struct {
		name string
		opt  Options
	}{{"decision", decision}, {"groups", agentOptions()}} {
		for _, effect := range []string{"ALLOW", "DENY"} {
			for _, alg := range []string{"DENY_UNLESS_PERMIT", "PERMIT_UNLESS_DENY", "DENY_OVERRIDES"} {
				name := form.name + "/" + effect + "/" + alg
				m, err := Generate(iterateTreeOf(t, alg, effect, "subject.permissionScope.domain CONTAINS 'd'", ""),
					table(t), form.opt)
				if err != nil {
					t.Fatalf("Generate: %v", err)
				}
				if m.shared == nil {
					t.Fatalf("%s: the items of a bulk request share no pass of an iterate that reads only its passes",
						name)
				}
				for _, sc := range scopes {
					t.Run(name+"/"+sc.name, func(t *testing.T) {
						checkBulk(t, m, Request{Scope: &sc.scope},
							`{"operation": "read", "type": "doc", "resource": {"domain": "d"}}`,
							`{"operation": "write", "type": "doc", "resource": {"domain": "y"}}`)
					})
				}
			}
		}
	}
}

// A bulk request over a module whose items share passes needs the prepared
// query of those passes, once, and one over a module that shares none needs
// no query.
func TestABulkRequestSharesPassesOnlyWithTheirQuery(t *testing.T) {
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", "subject.permissionScope.domain CONTAINS 'd'"), table(t),
		DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	bulk, err := NewBulk(m, Request{Scope: &Scope{}})
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	if err := bulk.SharePasses(nil); err == nil {
		t.Error("SharePasses with no query of a module whose items share passes succeeded")
	}
	q := prepareSharedPasses(t, m)
	if err := bulk.SharePasses(q); err != nil {
		t.Fatalf("SharePasses: %v", err)
	}
	if err := bulk.SharePasses(q); err == nil {
		t.Error("a second SharePasses succeeded")
	}
	m, err = Generate(iterateTree(t, "DENY_UNLESS_PERMIT", "subject.permissionScope.domain CONTAINS resource.domain"),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if bulk, err = NewBulk(m, Request{Scope: &Scope{}}); err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	if err := bulk.SharePasses(nil); err != nil {
		t.Errorf("SharePasses with no query of a module whose items share no pass: %v", err)
	}
}

// iterateTreeOf is a tenant whose one set iterates over the permission scope
// under algorithm, with one rule of effect whose condition is condition, and
// the PIPs pips, written as for tenantWithSetAndPIPs.
func iterateTreeOf(t *testing.T, algorithm, effect, condition, pips string) *policyir.Tree {
	t.Helper()
	sets := fmt.Sprintf(`{"policySets": [{"policySetId": "s1", "status": "ACTIVE",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": %q},
		"policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": %[1]q,
			"tenantId": "t1", "rules": [{"ruleId": "r1", "target": "true", "condition": %q,
				"effect": %q, "tenantId": "t1"}]}]}]}`, algorithm, condition, effect)
	exp, err := policyir.FromRegular([]byte(sets), []byte(`{"pips": [`+
		strings.ReplaceAll(pips, `{"name"`, `{"tenantId": "t1", "name"`)+`]}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	return tree
}

// Whether the items of a bulk request share passes follows the module's
// text: under a set whose target never holds, an iterate's rule over its
// passes emits no rule, so its module shares no pass, as the module of the
// same text whose condition is false does. The agent reuses the queries of
// a module whose text did not change.
func TestTwoModulesOfOneTextShareTheSamePasses(t *testing.T) {
	queries := map[string]bool{}
	var texts []string
	for _, cond := range []string{"false", "subject.permissionScope.domain CONTAINS 'd'"} {
		sets := fmt.Sprintf(`{"policySets": [{"policySetId": "s1", "status": "ACTIVE", "target": "false",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
			"policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "t1", "rules": [{"ruleId": "r1", "target": "true", "condition": %q,
					"effect": "ALLOW", "tenantId": "t1"}]}]}]}`, cond)
		exp, err := policyir.FromRegular([]byte(sets), []byte(`{"pips": []}`))
		if err != nil {
			t.Fatalf("FromRegular: %v", err)
		}
		m, err := Generate(exp.Trees["t1"], table(t), agentOptions())
		if err != nil {
			t.Fatalf("Generate(%s): %v", cond, err)
		}
		query, _ := m.SharedPassesQuery()
		queries[query] = true
		texts = append(texts, m.Text+m.DecisionText)
	}
	if texts[0] != texts[1] {
		t.Fatal("the modules of the two conditions differ in their text; the test needs one text")
	}
	if len(queries) != 1 {
		t.Errorf("two modules of one text share different passes: queries %v", queries)
	}
}

// A bulk request decides a rule over the passes its items share only where
// an item reads it: items whose resource type no set with an iterate admits
// decide none, and an item one set admits decides that set's rules alone.
func TestABulkRequestDecidesOnlyThePassesItsItemsRead(t *testing.T) {
	sets := make([]string, 4)
	for i := range sets {
		sets[i] = fmt.Sprintf(`{"policySetId": "s%[1]d", "status": "ACTIVE", "target": "resourceType == 't%[1]d'",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
			"policies": [{"policyId": "p%[1]d", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "t1", "rules": [{"ruleId": "r%[1]d", "target": "true",
					"condition": "subject.permissionScope.domain CONTAINS 'd%[1]d'", "effect": "ALLOW",
					"tenantId": "t1"}]}]}`, i)
	}
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",")+`]}`), []byte(`{"pips": []}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	m, err := Generate(exp.Trees["t1"], table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if m.shared == nil || len(m.shared.names) < len(sets) {
		t.Fatalf("the items of a bulk request share the passes %v, want those of %d sets", m.shared, len(sets))
	}
	q := prepareSharedPasses(t, m)
	domain := `["subj","permissionScope.domain"]`
	scope := &Scope{Passes: []map[string]Resolved{{domain: resolved(t, "VALUE", `["x"]`)},
		{domain: resolved(t, "VALUE", `["d0"]`)}}}
	for _, tc := range []struct {
		name, typ string
		// decided is the number of rules over the passes the items decide
		decided func(n int) bool
	}{
		{"no set admits the items", "other", func(n int) bool { return n == 0 }},
		{"one set admits the items", "t0", func(n int) bool { return n > 0 && n < len(m.shared.names) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bulk, err := NewBulk(m, Request{Scope: scope})
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			if err := bulk.SharePasses(q); err != nil {
				t.Fatalf("SharePasses: %v", err)
			}
			for i := range 3 {
				b, err := ReadBody([]byte(fmt.Sprintf(`{"operation": "read", "type": %q, "resource": {"a": "v%d"}}`,
					tc.typ, i)))
				if err != nil {
					t.Fatalf("ReadBody: %v", err)
				}
				in := bulkItem(t, bulk, b)
				evalInput(t, m, in, "allow")
				evalInput(t, m, in, "decision")
			}
			if n := len(bulk.passes); !tc.decided(n) {
				t.Errorf("the items of type %s decided %d of the %d rules over the passes they share", tc.typ, n,
					len(m.shared.names))
			}
		})
	}
}

// The items of a bulk request that run at once decide each rule over the
// passes they share once, and each decides as its request alone does: the
// items whose resource type the set admits read the rule, and the others
// do not.
func TestBulkItemsRunningAtOnceDecideEachSharedPassOnce(t *testing.T) {
	m, err := Generate(iterateTreeOf(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.permissionScope.domain CONTAINS 'd'", ""),
		table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	// the query of the shared passes, which also counts its evaluations by
	// the rule each decides
	var mu sync.Mutex
	decided := map[string]int{}
	count := rego.Function1(&rego.Function{Name: "test.count", Decl: types.NewFunction(types.Args(types.S), types.B)},
		func(_ rego.BuiltinContext, rule *ast.Term) (*ast.Term, error) {
			mu.Lock()
			decided[string(rule.Value.(ast.String))]++
			mu.Unlock()
			return ast.BooleanTerm(true), nil
		})
	query, text := m.SharedPassesQuery()
	q, err := rego.New(append([]func(*rego.Rego){rego.Query("test.count(input." + memberSharedPass + "); " + query),
		rego.Module("shared.rego", text), count}, Builtins()...)...).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("prepare %s: %v", query, err)
	}
	queries := map[string]rego.PreparedEvalQuery{}
	for rule, text := range map[string]string{"allow": m.Text, "decision": m.DecisionText} {
		pkg := DefaultOptions().Package
		if rule == "decision" {
			pkg += "_decision"
		}
		if queries[rule], err = rego.New(append([]func(*rego.Rego){rego.Query("data." + pkg + "." + rule),
			rego.Module("gen.rego", text)}, Builtins()...)...).PrepareForEval(context.Background()); err != nil {
			t.Fatalf("PrepareForEval: %v", err)
		}
	}
	domain := `["subj","permissionScope.domain"]`
	shared := Request{Scope: &Scope{Passes: []map[string]Resolved{{domain: resolved(t, "VALUE", `["x"]`)},
		{domain: resolved(t, "VALUE", `["d"]`)}}}}
	bulk, err := NewBulk(m, shared)
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	if err := bulk.SharePasses(&q); err != nil {
		t.Fatalf("SharePasses: %v", err)
	}
	bodies := make([]Body, 40)
	want := make([]string, len(bodies))
	for i := range bodies {
		typ := "doc"
		if i%4 == 3 {
			typ = "other"
		}
		operation := []string{"read", "write"}[i%2]
		bodies[i] = Body{Operation: operation, ResourceType: typ, HasResource: true,
			Resource: object(t, fmt.Sprintf(`{"a": "v%d"}`, i))}
		alone := shared
		alone.Body = bodies[i]
		alone.Values = map[string]Resolved{}
		m.Resolve(alone.Body, alone.Values)
		in, err := Project(m, alone)
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		want[i] = fmt.Sprint(evalInput(t, m, in, "allow"), evalInput(t, m, in, "decision"))
	}
	// The goroutines report through t.Errorf, which, unlike t.Fatalf, may be
	// called off the test's goroutine.
	got := make([]string, len(bodies))
	var wg sync.WaitGroup
	for i := range bodies {
		wg.Go(func() {
			in, err := bulk.Item(bodies[i])
			if err != nil {
				t.Errorf("Item %d: %v", i, err)
				return
			}
			var answers []any
			for _, rule := range []string{"allow", "decision"} {
				rs, err := queries[rule].Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
				if err != nil {
					t.Errorf("Eval %s of item %d: %v", rule, i, err)
					return
				}
				var v any
				if len(rs) == 1 {
					v = rs[0].Expressions[0].Value
				}
				answers = append(answers, v)
			}
			got[i] = fmt.Sprint(answers...)
		})
	}
	wg.Wait()
	for i := range bodies {
		if got[i] != want[i] {
			t.Errorf("item %d of type %s: allow and decision %s, of the request alone %s", i, bodies[i].ResourceType,
				got[i], want[i])
		}
	}
	if len(decided) == 0 {
		t.Error("the items decided no rule over the passes they share")
	}
	for rule, n := range decided {
		if n != 1 {
			t.Errorf("the items decided %s %d times, want once", rule, n)
		}
	}
}

// The decision a rule asks of another operation, subject allowed 'write' on
// resource, fixes the operation in a copy of the tree, so the items of a
// bulk request share the passes of that copy's iterate, though they differ
// in their own operation; each item decides as its request alone does. So it
// is where the copy compares the operation with a literal, which folds to a
// constant, and where it compares it with a value of the pass.
func TestBulkItemsShareThePassesOfACopyWhoseOperationIsFixed(t *testing.T) {
	for _, c := range []struct{ name, condition string }{
		{"a literal", "operation == 'write'"},
		{"a value of the pass", "operation IN subject.permissionScope.ops"},
	} {
		t.Run(c.name, func(t *testing.T) {
			sets := `{"policySets": [{"policySetId": "it", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "w", "target": "true", "effect": "ALLOW", "tenantId": "t1",
				"condition": "subject.permissionScope.domain CONTAINS 'd' AND ` + c.condition + ` AND subject.roles CONTAINS 'r'"}]}]},
		{"policySetId": "ask", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"policies": [{"policyId": "q", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "a", "target": "operation == 'read'", "effect": "ALLOW", "tenantId": "t1",
				"condition": "subject allowed 'write' on resource"}]}]}]}`
			checkSharedCopy(t, sets)
		})
	}
}

// checkSharedCopy checks [TestBulkItemsShareThePassesOfACopyWhoseOperationIsFixed]
// on the policy sets sets.
func checkSharedCopy(t *testing.T, sets string) {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(sets), []byte(`{"pips": []}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	for _, form := range []struct {
		name string
		opt  Options
	}{{"decision", func() Options { o := DefaultOptions(); o.Decision = true; return o }()}, {"groups", agentOptions()}} {
		m, err := Generate(tree, table(t), form.opt)
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		if m.shared == nil {
			t.Fatalf("%s: the items of a bulk request share no pass of the copy whose operation is write", form.name)
		}
		domain, ops := `["subj","permissionScope.domain"]`, `["subj","permissionScope.ops"]`
		for _, roles := range []string{`["r"]`, `["x"]`} {
			t.Run(form.name+"/roles "+roles, func(t *testing.T) {
				checkBulk(t, m, Request{Scope: &Scope{Passes: []map[string]Resolved{{domain: resolved(t, "VALUE", `["d"]`),
					ops: resolved(t, "VALUE", `["write"]`)}}},
					Values: map[string]Resolved{`["subj","roles"]`: resolved(t, "VALUE", roles)}},
					`{"operation": "read", "type": "doc", "resource": {"a": "x"}}`,
					`{"operation": "write", "type": "doc", "resource": {"a": "x"}}`)
			})
		}
	}
}

// An item whose resource the pass is compared with decides as its request
// alone does.
func TestBulkItemsShareNoPassThatReadsTheItem(t *testing.T) {
	for _, cond := range []string{"subject.permissionScope.domain CONTAINS resource.domain",
		"subject.permissionScope.domain CONTAINS 'd' AND operation == 'read'",
		"subject.permissionScope.domain CONTAINS 'd' AND resourceType == 'doc'"} {
		t.Run(cond, func(t *testing.T) {
			tree := iterateTreeOf(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, generalPIPs)
			m, err := Generate(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if m.shared != nil {
				t.Errorf("the items of a bulk request share the passes %v of %s", m.shared.names, cond)
			}
		})
	}
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", "subject.permissionScope.domain CONTAINS resource.domain"),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	checkBulk(t, m, Request{Scope: &Scope{Passes: []map[string]Resolved{
		{`["subj","permissionScope.domain"]`: resolved(t, "VALUE", `["d"]`)}}}},
		`{"operation": "read", "type": "doc", "resource": {"domain": "d"}}`,
		`{"operation": "read", "type": "doc", "resource": {"domain": "y"}}`)
}

// The items of one Bulk are evaluated at once, as the agent's pool evaluates
// them; run with -race.
func TestBulkItemsEvaluateConcurrently(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", bulkCondition), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	pq, err := rego.New(append([]func(*rego.Rego){rego.Query("data." + DefaultOptions().Package + ".allow"),
		rego.Module("gen.rego", m.Text)}, Builtins()...)...).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("PrepareForEval: %v", err)
	}
	var shared Request
	SubjectOf(SubjectToken{Claims: claimsOf(t, serviceClaims), M2M: true}).Apply(&shared)
	bulk, err := NewBulk(m, shared)
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	// even items allow by resource.a, odd ones by resource.l[0]
	bodies := make([]Body, 40)
	for i := range bodies {
		bodies[i] = Body{Operation: "read", ResourceType: "doc", HasResource: true,
			Resource: object(t, fmt.Sprintf(`{"a": "v%d"}`, i))}
		if i%2 == 0 {
			bodies[i].Resource = object(t, `{"a": "x"}`)
		} else if i%4 == 1 {
			bodies[i].Resource = object(t, `{"l": ["x"]}`)
		}
	}
	// The goroutines report through t.Errorf, which, unlike t.Fatalf, may be
	// called off the test's goroutine; an item that failed is left out of
	// the comparison of the answers.
	got := make([]bool, len(bodies))
	failed := make([]bool, len(bodies))
	var wg sync.WaitGroup
	for i := range bodies {
		wg.Go(func() {
			in, err := bulk.Item(bodies[i])
			if err != nil {
				t.Errorf("Item %d: %v", i, err)
				failed[i] = true
				return
			}
			rs, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
			if err != nil {
				t.Errorf("Eval of item %d: %v", i, err)
				failed[i] = true
				return
			}
			got[i] = len(rs) == 1 && rs[0].Expressions[0].Value == true
		})
	}
	wg.Wait()
	for i, allow := range got {
		if want := i%2 == 0 || i%4 == 1; !failed[i] && allow != want {
			t.Errorf("allow of item %d = %v, want %v", i, allow, want)
		}
	}
}

func object(t testing.TB, text string) *jsonvalue.Object {
	t.Helper()
	return claimsOf(t, text)
}

func TestNewBulkFailsWithoutAValueOfTheSubject(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", bulkCondition), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if _, err := NewBulk(m, Request{}); err == nil {
		t.Errorf("NewBulk without subject.type: no error")
	}
}

// BenchmarkBulk50 is one bulk request of 50 items by a subject with 200
// roles: the shared projection, then each item's projection and allow.
func BenchmarkBulk50(b *testing.B) {
	m, err := Generate(tenantWithSet(b, "DENY_UNLESS_PERMIT", "ALLOW", bulkCondition), table(b), DefaultOptions())
	if err != nil {
		b.Fatalf("Generate: %v", err)
	}
	pq, err := rego.New(append([]func(*rego.Rego){rego.Query("data." + DefaultOptions().Package + ".allow"),
		rego.Module("gen.rego", m.Text)}, Builtins()...)...).PrepareForEval(context.Background())
	if err != nil {
		b.Fatalf("PrepareForEval: %v", err)
	}
	roles := make([]string, 200)
	for i := range roles {
		roles[i] = fmt.Sprintf("%q", fmt.Sprintf("PARITY_ROLE_%d", i))
	}
	claims := claimsOf(b, `{"sub": "u1", "preferred_username": "service-account-c", "scope": "openid profile",
		"realm_access": {"roles": [`+strings.Join(roles, ",")+`]}}`)
	bodies := make([]Body, 50)
	for i := range bodies {
		bodies[i], err = ReadBody([]byte(fmt.Sprintf(`{"operation": "read", "type": "doc",
			"resource": {"a": "v%d", "l": ["v%d", "x"], "id": %d}}`, i, i, i)))
		if err != nil {
			b.Fatalf("ReadBody: %v", err)
		}
	}
	b.ResetTimer()
	for b.Loop() {
		var shared Request
		SubjectOf(SubjectToken{Claims: claims}).Apply(&shared)
		bulk, err := NewBulk(m, shared)
		if err != nil {
			b.Fatalf("NewBulk: %v", err)
		}
		for _, body := range bodies {
			in := bulkItem(b, bulk, body)
			if _, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value())); err != nil {
				b.Fatalf("Eval: %v", err)
			}
		}
	}
}

// TestBulkItemSendsItsOwnPIPRequest: the request of a PIP whose
// requestAttributes read the resource carries each item's resource, as the
// item's request alone does, and keeps ${operation} as written. An operation
// outside the target prepares no call.
func TestBulkItemSendsItsOwnPIPRequest(t *testing.T) {
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'acc-7'",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g",
			"requestAttributes": {"r": "${resource.a}", "op": "${operation}"}}`)
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	shared := Request{Values: ofUser(map[string]Resolved{`["subj","g"]`: resolved(t, "VALUE", `"acc-7"`)})}
	checkBulk(t, m, shared, `{"operation": "read", "resourceType": "doc", "resource": {"a": "r1"}}`,
		`{"operation": "read", "resourceType": "doc", "resource": {"a": "r2"}}`)

	bulk, err := NewBulk(m, shared)
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	var id string
	for _, r := range m.Refs {
		if r.pip != nil {
			id = r.ID
		}
	}
	for _, a := range []string{"r1", "r2"} {
		read, err := ReadBody([]byte(`{"operation": "read", "resourceType": "doc", "resource": {"a": "` + a + `"}}`))
		if err != nil {
			t.Fatal(err)
		}
		// the operations of one bulk/operations item share the decoded resource
		write := read
		write.Operation = "write"
		if got := bulkItem(t, bulk, write).calls; got != nil {
			t.Errorf("PIP requests for write = %v, want none", got)
		}
		for range 2 {
			got := bulkItem(t, bulk, read).calls.Get(strTerm(id)).Get(strTerm("body"))
			if want := ast.MustParseTerm(`{"requestAttributes": {"r": "` + a + `", "op": "${operation}"}}`); got == nil || !got.Equal(want) {
				t.Errorf("body of the PIP request of the item with resource.a %s and operation %s = %v, want %v",
					a, read.Operation, got, want)
			}
		}
	}
}

// BenchmarkJSONPathOverALargeResource is one check whose condition reads two
// jsonPath paths of a resource with 5000 items.
func BenchmarkJSONPathOverALargeResource(b *testing.B) {
	m, err := Generate(tenantWithSet(b, "DENY_UNLESS_PERMIT", "ALLOW",
		"resource.items[0].id == 'x' OR resource.items[1].id == 'y'"), table(b), DefaultOptions())
	if err != nil {
		b.Fatalf("Generate: %v", err)
	}
	pq, err := rego.New(append([]func(*rego.Rego){rego.Query("data." + DefaultOptions().Package + ".allow"),
		rego.Module("gen.rego", m.Text)}, Builtins()...)...).PrepareForEval(context.Background())
	if err != nil {
		b.Fatalf("PrepareForEval: %v", err)
	}
	items := make([]string, 5000)
	for i := range items {
		items[i] = fmt.Sprintf(`{"id": "v%d", "name": "item %d"}`, i, i)
	}
	body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"items": [` +
		strings.Join(items, ",") + `]}}`))
	if err != nil {
		b.Fatalf("ReadBody: %v", err)
	}
	in, err := Project(m, Request{Body: body})
	if err != nil {
		b.Fatalf("Project: %v", err)
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value())); err != nil {
			b.Fatalf("Eval: %v", err)
		}
	}
}

// bulkItem is the [Bulk.Item] of body, which must not fail.
func bulkItem(t testing.TB, b *Bulk, body Body) *Input {
	t.Helper()
	in, err := b.Item(body)
	if err != nil {
		t.Fatalf("Item: %v", err)
	}
	return in
}

// The items of a bulk request share the subject's roles and groups: a
// simplified policy a role grants, and a rule whose subject-only part the
// group index decides, allow each item as they allow its request alone.
func TestBulkItemReadsTheRolesAndGroupsOfTheSharedSubject(t *testing.T) {
	sets := `{"policySets": [
		{"policySetId": "simp", "status": "ACTIVE", "type": "SIMPLIFIED", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"policies": [{"policyId": "p", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "t1", "rules": [{"ruleId": "r", "target": "subject.roles CONTAINS ANY 'r1'",
					"effect": "ALLOW", "tenantId": "t1"}]}]},
		{"policySetId": "reg", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"policies": [{"policyId": "q", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "t1", "rules": [{"ruleId": "w", "target": "operation == 'write'",
					"condition": "subject.type == 'USER' AND resource.a == 'x'", "effect": "ALLOW",
					"tenantId": "t1"}]}]}]}`
	exp, err := policyir.FromRegular([]byte(sets), []byte(`{"pips": []}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	for _, groups := range []bool{false, true} {
		t.Run(fmt.Sprintf("groups %t", groups), func(t *testing.T) {
			o := DefaultOptions()
			o.Groups = groups
			m, err := Generate(exp.Trees["t1"], table(t), o)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			var shared Request
			SubjectOf(SubjectToken{Claims: claimsOf(t, userClaims)}).Apply(&shared)
			bodies := []struct {
				body  string
				allow bool
			}{
				{`{"operation": "read", "type": "doc", "resource": {"a": "y"}}`, true},
				{`{"operation": "write", "type": "doc", "resource": {"a": "x"}}`, true},
				{`{"operation": "write", "type": "doc", "resource": {"a": "y"}}`, false},
				{`{"operation": "read", "type": "other", "resource": {"a": "x"}}`, false},
			}
			bulk, err := NewBulk(m, shared)
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			for _, b := range bodies {
				body, err := ReadBody([]byte(b.body))
				if err != nil {
					t.Fatalf("ReadBody(%s): %v", b.body, err)
				}
				if got := evalInput(t, m, bulkItem(t, bulk, body), "allow"); got != b.allow {
					t.Errorf("allow of Item(%s) = %v, want %v", b.body, got, b.allow)
				}
				checkBulk(t, m, shared, b.body)
			}
		})
	}
}

// The items of a bulk request share the request of a PIP whose call reads no
// part of the item, as one term, and each item builds its own request of a
// PIP whose call reads the item's resource.
func TestTheItemsOfABulkRequestShareTheRequestOfAPIPThatReadsNoPartOfThem(t *testing.T) {
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW",
		"subject.g CONTAINS 'zz' AND subject.r CONTAINS 'zz'", listOperandPIPs), table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	bulk, err := NewBulk(m, Request{Values: ofUser(nil)})
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	var items [2]*Input
	for i := range items {
		b, err := ReadBody([]byte(fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"id": "%d"}}`, i)))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		items[i] = bulkItem(t, bulk, b)
	}
	var shared, own int
	items[0].calls.Foreach(func(k, v *ast.Term) {
		w := items[1].calls.Get(k)
		switch key := k.String(); {
		case strings.Contains(key, "subject.g"):
			shared++
			if w != v {
				t.Errorf("the items hold two requests of %s: %v and %v, want one term", key, v, w)
			}
		case strings.Contains(key, "subject.r"):
			own++
			if w == v || w.Equal(v) {
				t.Errorf("the items share the request of %s: %v, want one per resource", key, v)
			}
		}
	})
	if shared != 1 || own != 1 {
		t.Errorf("the calls of an item hold %d requests of subject.g and %d of subject.r, want 1 of each: %v",
			shared, own, items[0].calls)
	}
}

// The selected value, including a null or absent value, suffices for both
// the single query and every operation that shares the resource.
func TestAPathNeedsNoCopyOfTheResourceInRego(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a[0] == 'x'"), table(t), DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBulk(m, Request{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		doc   string
		allow bool
	}{
		{`{"a":["x"],"unused":[1,2]}`, true}, {`{"a":[null]}`, false}, {`{}`, false}, {`null`, false},
	} {
		t.Run(tc.doc, func(t *testing.T) {
			body, err := ReadBody([]byte(`{"operation":"read","type":"doc","resource":` + tc.doc + `}`))
			if err != nil {
				t.Fatal(err)
			}
			alone, err := Project(m, Request{Body: body})
			if err != nil {
				t.Fatal(err)
			}
			for _, in := range []*Input{alone, bulkItem(t, b, body), bulkItem(t, b, body)} {
				if got := in.Value().(ast.Object).Get(ast.StringTerm("resource")); got != nil {
					t.Error("input carries a copy of the resource")
				}
				if got := evalInput(t, m, in, "allow"); got != tc.allow {
					t.Errorf("allow = %v, want %v", got, tc.allow)
				}
			}
		})
	}
}

func TestABulkItemChecksEachSelectedValueBeforeBuildingRecords(t *testing.T) {
	for _, path := range []string{"resource.a", "resource.a[0]"} {
		t.Run(path, func(t *testing.T) {
			m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", path+" == 'x'"), table(t), DefaultOptions())
			if err != nil {
				t.Fatal(err)
			}
			b, err := NewBulk(m, Request{})
			if err != nil {
				t.Fatal(err)
			}
			body := func(n int) Body {
				var value jsonvalue.Value = make([]jsonvalue.Value, n)
				if path == "resource.a[0]" {
					value = []jsonvalue.Value{value}
				}
				obj := jsonvalue.NewObject()
				obj.Set("a", value)
				return Body{Resource: obj, HasResource: true, ResourceType: "doc", Operation: "read"}
			}
			good, bad := body(10000), body(10001)
			if _, err := b.Item(good); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if _, err := b.Item(bad); !errors.Is(err, errTooManyElements) {
					t.Fatalf("Item error = %v, want the element limit", err)
				}
			}
			if items, err := b.prepare(entriesOf(good, bad)); items != nil || !errors.Is(err, errTooManyElements) {
				t.Fatalf("prepare returned %d items and %v, want no items and the element limit", len(items), err)
			}
		})
	}
}

// Repeated operations share one set of fields. Keeping an unrelated item
// and the batch alive must not retain the resource of completed operations.
func TestOnlyReadersKeepABulkResourceAlive(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a == 'x'"), table(t), DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBulk(m, Request{})
	if err != nil {
		t.Fatal(err)
	}
	first := Body{Resource: mustDecode(t, `{"a":["x","y"]}`), HasResource: true, ResourceType: "doc", Operation: "read"}
	second := first
	second.Resource = mustDecode(t, `{"a":["z"]}`)
	entries := entriesOf(first, second)
	entries[0].Ops = append(entries[0].Ops, NewKey("write"))
	items, err := b.prepare(entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(items[0].view.records) != 0 || len(items[2].view.records) != 0 {
		t.Fatal("preparation built a record")
	}
	a, err := items[0].Input()
	if err != nil {
		t.Fatal(err)
	}
	other, err := items[1].Input()
	if err != nil {
		t.Fatal(err)
	}
	if a.view != other.view {
		t.Fatal("the operations of one entry read two views of its resource")
	}
	if len(items[2].view.records) != 0 {
		t.Fatal("an unrelated record is already live")
	}
	w := weak.Make(a.view)
	items[0], items[1] = nil, nil
	runtime.GC()
	runtime.GC()
	if w.Value() != nil {
		t.Error("finished operations still have a live view")
	}
	runtime.KeepAlive(items)
	runtime.KeepAlive(b)
}
