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
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// bulkCondition reads the subject in a group, resource paths read before the
// query and lazily, null, and the operation.
const bulkCondition = "subject.type == 'SERVICE' AND resource.a == 'x' OR resource.l[0] == 'x' OR null == 'x' " +
	"OR operation == 'WRITE'"

// checkBulk projects each body as an item of one Bulk over shared, one after
// another, so an item that kept a record of the item before it differs from
// its request alone. It checks that the item's input and allow are those of
// the request alone.
func checkBulk(t *testing.T, m *Module, shared Request, bodies ...string) {
	t.Helper()
	bulk, err := NewBulk(m, shared)
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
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
		if got, want := item.Value(), want.Value(); got.Compare(want) != 0 {
			t.Errorf("Item(%s).Value() =\n%v\nwant\n%v", body, got, want)
		}
		if got, want := evalInput(t, m, item, "allow"), evalInput(t, m, want, "allow"); got != want {
			t.Errorf("allow of Item(%s) = %v, of the request alone %v", body, got, want)
		}
	}
}

func TestBulkItemIsTheInputOfItsRequestAlone(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", bulkCondition), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	var shared Request
	SubjectOf(claimsOf(t, serviceClaims), false, DefaultSubjectRules).Apply(&shared)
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
	shared := Request{Values: map[string]Resolved{`["subj","g"]`: resolved(t, "VALUE", `"x"`)}}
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
	SubjectOf(claimsOf(t, serviceClaims), false, DefaultSubjectRules).Apply(&shared)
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
		SubjectOf(claims, false, DefaultSubjectRules).Apply(&shared)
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
// item's request alone does, and keeps ${operation} as written, whatever
// the item's operation.
func TestBulkItemSendsItsOwnPIPRequest(t *testing.T) {
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'acc-7'",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g",
			"requestAttributes": {"r": "${resource.a}", "op": "${operation}"}}`)
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	shared := Request{Values: map[string]Resolved{`["subj","g"]`: resolved(t, "VALUE", `"acc-7"`)}}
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
		for _, b := range []Body{read, write} {
			got := bulkItem(t, bulk, b).calls.Get(strTerm(id)).Get(strTerm("body"))
			if want := ast.MustParseTerm(`{"requestAttributes": {"r": "` + a + `", "op": "${operation}"}}`); got == nil || !got.Equal(want) {
				t.Errorf("body of the PIP request of the item with resource.a %s and operation %s = %v, want %v",
					a, b.Operation, got, want)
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

// An item of a bulk request with a value too big to compare fails, as the
// request alone does, whether the module reads the value before evaluation
// or at a path during it.
func TestABulkItemWithAnIndexTooBigToLookUpFails(t *testing.T) {
	for _, tc := range []struct{ condition, a, wrap string }{
		{"resource.a CONTAINS ANY resource.b", `[["z"]]`, "%s"},
		// the path comes second, so evaluation does not reach it
		{"resource.x == '1' OR resource.a[0] CONTAINS ANY resource.b[0]", `[[["z"]]]`, "[%s]"},
	} {
		tree := tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", tc.condition)
		m, err := Generate(tree, table(t), DefaultOptions())
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		bulk, err := NewBulk(m, Request{Values: map[string]Resolved{}})
		if err != nil {
			t.Fatalf("NewBulk: %v", err)
		}
		for _, n := range []int{15, 16} {
			elems := make([]string, n)
			for i := range elems {
				elems[i] = fmt.Sprintf(`["1", "2", "3", "0e%d"]`, i)
			}
			b, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"x": "1", "a": ` + tc.a +
				`, "b": ` + fmt.Sprintf(tc.wrap, "["+strings.Join(elems, ",")+"]") + `}}`))
			if err != nil {
				t.Fatalf("ReadBody: %v", err)
			}
			if _, err := bulk.Item(b); errors.Is(err, errIndexTooBig) != (n > 15) {
				t.Errorf("Item of %d lists of four texts under %s: err = %v, want errIndexTooBig %v", n,
					tc.condition, err, n > 15)
			}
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
			SubjectOf(claimsOf(t, userClaims), false, DefaultSubjectRules).Apply(&shared)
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
	bulk, err := NewBulk(m, Request{})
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
