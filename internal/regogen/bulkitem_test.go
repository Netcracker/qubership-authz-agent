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
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
)

// itemTree draws targets that read a source or a pass before the comparison of
// the type or the operation that rules the target out, and after it.
type itemTree struct {
	*childTree
	pass bool
}

func (d *itemTree) key() string {
	return d.pick("operation == 'read'", "operation == 'write'", "operation != 'ask'", "operation IN 'write', 'ask'",
		"operation MATCH r*", "resourceType == 'doc'", "resourceType != 'doc'")
}

func (d *itemTree) other() string {
	if d.pass && d.IntN(2) == 0 {
		return d.pick("subject.permissionScope.k CONTAINS 'v1'", "subject.permissionScope.k IS SUBSET subject.h",
			"subject.permissionScope.k CONTAINS ANY subject.g")
	}
	return d.pick("subject.g CONTAINS 'x'", "subject.h CONTAINS 'x'", "subject.h IS SUBSET subject.g", "subject.f CONTAINS 'x'",
		"subject.bad == 'y'", "subject.missing == 'y'", "subject.entitledResources.of('doc').as('owner') CONTAINS 'r1'",
		"subject.tok == 't'", "subject.hdr == 'hh'", "subject.map CONTAINS 'p1'", "subject.roles CONTAINS 'r1'", "resource.a[0] == 'x'")
}

func (d *itemTree) target() string {
	switch d.IntN(7) {
	case 0, 1:
		return "true"
	case 2:
		return d.other() + " AND " + d.key()
	case 3:
		return d.other() + " AND " + d.other() + " AND " + d.key()
	case 4:
		return d.key() + " AND " + d.other() + " OR " + d.other() + " AND " + d.key()
	case 5:
		return d.other() + " OR " + d.key()
	}
	return d.key()
}

func (d *itemTree) policy() string {
	var rules []string
	for range 1 + d.IntN(2) {
		condition := d.pick("true", "true", "true", "false", d.other())
		rules = append(rules, inappRule(d.id(), d.target(), condition, d.pick("ALLOW", "DENY")))
	}
	return inappPolicy(d.id(), d.target(), d.algorithm(), rules...)
}

func (d *itemTree) set(iterate bool) string {
	d.pass = iterate
	s := inappSet(d.id(), d.target(), d.algorithm(), d.policy(), d.policy())
	if iterate {
		s = inappIterate(s)
	}
	if d.IntN(3) == 0 {
		s = inappNested(s, inappSet(d.id(), d.target(), d.algorithm(), d.policy()))
	}
	d.pass = false
	return s
}

func (d *itemTree) sets() []string {
	return []string{d.set(true), d.set(true), d.set(false),
		inappSet(d.id(), "operation == 'ask'", inappDO, inappPolicy(d.id(), "true", inappDO,
			inappRule(d.id(), "true", d.pick("subject denied 'read' on resource", "subject allowed 'write' on resource"), "ALLOW")))}
}

func TestAnItemOfABulkRequestIsDecidedAsARequestOfItsOwn(t *testing.T) {
	const trees, workers = 64, 8
	seed := rand.Uint64()
	t.Logf("seed %d", seed)
	for w := range workers {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			t.Parallel()
			for i := w; i < trees; i += workers {
				d := &itemTree{childTree: &childTree{Rand: rand.New(rand.NewPCG(seed, uint64(i)))}}
				sets := d.sets()
				if diff := compareItems(t, inappLoad(t, sets), nil); diff != "" {
					t.Errorf("seed %d, tree %d: %s\n%s", seed, i, diff, strings.Join(sets, "\n"))
				}
			}
		})
	}
}

// Only the policy for doc reads the operation, so a request for cat alone
// carries no more of the operation than its key.
func TestAnItemForAnotherTypeIsDecidedAsAloneBesideAnUnknownTargetInAnIterate(t *testing.T) {
	m := inappLoad(t, []string{
		inappIterate(inappSet("s1", "subject.bad == 'y'", inappDUP,
			inappPolicy("p1", "subject.bad == 'y' OR operation MATCH r*", inappPO,
				inappRule("r1", "subject.permissionScope.k CONTAINS ANY subject.g AND resourceType == 'doc'", "true", "DENY")))),
		inappSet("s2", "true", inappDO, inappPolicy("p2", "true", inappDUP, inappRule("r2", "true", "false", "ALLOW")))})
	if diff := compareItems(t, m, nil); diff != "" {
		t.Error(diff)
	}
}

// The targets of p and of the set "denied" are unknown through failed values.
// Two such targets make subject denied unknown, but only where both nodes may
// apply.
func TestSubjectDeniedIsUnknownOnlyWhereAPolicyInAnIterateMayApply(t *testing.T) {
	const noRoles = `{"sub": "u1", "preferred_username": "n"}`
	for _, tc := range []struct {
		name, target, claims, key string
		allowed                   bool
	}{
		{"another type, a target that reads the type", "subject.bad == 'y' OR resourceType MATCH c*", inappClaims, "resourceType == 'doc'", true},
		{"another type, a target over missing roles", "subject.roles IS EMPTY", noRoles, "resourceType == 'doc'", true},
		{"the type, a target over missing roles", "subject.roles IS EMPTY", noRoles, "resourceType == 'cat'", false},
		{"another type", "subject.missing == 'y'", inappClaims, "resourceType == 'zzz'", true},
		{"the type", "subject.missing == 'y'", inappClaims, "resourceType == 'cat'", false},
		{"another operation", "subject.missing == 'y'", inappClaims, "operation == 'write'", true},
		{"the operation", "subject.missing == 'y'", inappClaims, "operation == 'read'", false},
		{"another subject", "subject.missing == 'y'", inappClaims, "subject.id == 'other'", true},
		{"the subject", "subject.missing == 'y'", inappClaims, "subject.id == 'u1'", false},
		{"two other types", "subject.missing == 'y'", inappClaims, "resourceType == 'zzz' AND subject.permissionScope.k CONTAINS ANY subject.g OR resourceType == 'yyy'", true},
		{"the type in the second alternative of a target", "subject.missing == 'y' AND resourceType == 'zzz' OR subject.missing == 'y' AND resourceType == 'cat'",
			inappClaims, "resourceType == 'cat'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := inappLoad(t, []string{
				inappSet("denied", "subject.bad == 'y'", inappDUP,
					inappPolicy("dp", "true", inappDUP, inappRule("dr", "true", "false", "ALLOW"))),
				inappSet("ask", "operation == 'ask'", inappDO, inappPolicy("ap", "true", inappDO,
					inappRule("ar", "true", "subject denied 'read' on resource", "ALLOW"))),
				inappIterate(inappSet("s", "true", inappDO, inappPolicy("p", tc.target, inappPO,
					inappRule("r", tc.key+" AND subject.permissionScope.k CONTAINS ANY subject.g", "true", "ALLOW"))))})
			cat := inappItem(t, "ask", "{}")
			cat.ResourceType = "cat"
			// the item for doc makes the bulk request read what p reads
			r := inappRequest{claims: tc.claims, scope: `[{"id": "x"}]`, items: []Body{cat, inappItem(t, "ask", "{}")}}
			for _, mode := range []string{inappCheck, inappBulk, inappFilter} {
				got := m.answer(t, mode, r).answers[0]
				if allowed := got == "allow" || strings.HasPrefix(got, "{Result:ALLOW "); allowed != tc.allowed {
					t.Errorf("%s of ask on cat = %s, want allowed %v", mode, got, tc.allowed)
				}
			}
		})
	}
}

func TestCheckCallsNoPIPOfAPolicyThatNoPassReaches(t *testing.T) {
	m := inappLoad(t, []string{
		inappSet("ask", "operation == 'ask'", inappDO, inappPolicy("ap", "true", inappDO,
			inappRule("ar", "true", "subject denied 'read' on resource", "ALLOW"))),
		inappIterate(inappSet("s", "true", inappDO, inappPolicy("p", "subject.bad == 'z' AND subject.permissionScope.k CONTAINS 'v1'", inappDUP,
			inappRule("r", "subject.bad == 'z'", "false", "ALLOW"))))})
	got := m.answer(t, inappCheck, inappRequest{claims: inappClaims, scope: `[{"id": "x"}]`, items: []Body{inappItem(t, "ask", "{}")}})
	if n := got.calls["/bad"]; n != 0 {
		t.Errorf("%d calls of subject.bad, want 0: every pass lacks k; all calls: %v", n, got.calls)
	}
}

// compareItems returns the first item that the bulk requests to m decide
// otherwise than a request for it alone, or for which they hold other calls,
// and "" for none. It counts the bulk requests that fail in failed, and a nil
// failed admits no failure.
func compareItems(t *testing.T, m *inappModule, failed *int) string {
	t.Helper()
	r := inappRequest{claims: inappClaims, answer: `["x", "p1"]`, mayFail: failed != nil,
		entitled: `{"entitlements": [{"resourceType": "doc", "references": [{"name": "owner", "resources": [{"resourceId": "r1"}]}]}]}`}
	const resource = `{"id": "i1", "a": ["x"]}`
	for _, op := range []string{"ask", "read", "write"} {
		r.items = append(r.items, inappItem(t, op, resource))
	}
	other := inappItem(t, "read", resource)
	other.ResourceType = "cat"
	alone := map[string]inappSeen{}
	name := func(b Body) string { return fmt.Sprintf("%s of %s", b.Operation, b.ResourceType) }
	for _, item := range append(slices.Clone(r.items), other) {
		one := r
		one.items = []Body{item}
		alone[name(item)] = m.answer(t, inappCheck, one)
	}
	for _, mode := range []string{inappBulk, inappOperations} {
		if mode == inappBulk {
			r.items = append(r.items, other)
		} else {
			r.items = slices.DeleteFunc(r.items, func(b Body) bool { return b.ResourceType == "cat" })
		}
		for range r.items {
			got := m.answer(t, mode, r)
			answered := len(r.items)
			if k := slices.IndexFunc(got.answers, func(a string) bool { return strings.HasPrefix(a, "error: ") }); k >= 0 && failed != nil {
				answered = k
				*failed++
			}
			for k, item := range r.items[:answered] {
				want := alone[name(item)]
				if got.answers[k] != want.answers[0] {
					return fmt.Sprintf("%s, item %d, %s = %s, alone = %s", mode, k, name(item), got.answers[k], want.answers[0])
				}
				if g, w := callsOf(got.prepared[k]), callsOf(want.prepared[0]); !slices.Equal(g, w) {
					return fmt.Sprintf("%s, item %d, %s holds the calls %q, alone %q", mode, k, name(item), g, w)
				}
			}
			r.items = append(r.items[1:], r.items[0])
		}
	}
	return ""
}

// callsOf returns the members of an [inappInput] that hold the calls, with
// what each holds.
func callsOf(input map[string]string) []string {
	var out []string
	for member, v := range input {
		if strings.HasPrefix(member, memberPIPRequests) {
			out = append(out, member+": "+v)
		}
	}
	slices.Sort(out)
	return out
}

// The item for read comes first and asks for the search of the passes of s1,
// though the target of s1 excludes its operation, so it decides the search
// before the item for ask does.
func TestAnItemReadsTheSharedSearchOfPassesOverItsOwnSources(t *testing.T) {
	const target = "operation == 'ask' AND subject.bad == 'y' OR subject.id == 'u1' AND operation == 'ask'"
	for _, tc := range []struct {
		name string
		sets []string
	}{
		{"another item does not read the source", []string{
			inappIterate(inappSet("s1", target, inappDO,
				inappPolicy("p1", "true", inappDO, inappRule("r1", "subject.bad == 'y'", "true", "DENY"))))}},
		{"another item reads another field of the source", []string{
			inappIterate(inappSet("s1", target, inappDO,
				inappPolicy("p1", "true", inappDO, inappRule("r1", "subject.h CONTAINS 'q'", "true", "DENY"),
					inappRule("r2", "subject.bad == 'y'", "true", "DENY")))),
			inappSet("s2", "operation == 'read'", inappDO,
				inappPolicy("p2", "true", inappDO, inappRule("r3", "true", "subject.h == 'x' OR subject.bad == 'y'", "DENY")))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := inappLoad(t, tc.sets)
			for _, mode := range []string{inappBulk, inappOperations} {
				got := m.answer(t, mode, inappRequest{claims: inappClaims,
					items: []Body{inappItem(t, "read", "{}"), inappItem(t, "ask", "{}")}}).answers
				if want := "unknown, sources []"; got[1] != want {
					t.Errorf("%s of read and ask: ask = %q, want %q, since subject.bad fails", mode, got[1], want)
				}
			}
		})
	}
}

// The 16 elements of subject.g equal one another as numbers, so the agent
// refuses the list where IS SUBSET compares it with many values, which only the
// item for read does. No text of a rule names that mark of a read.
func TestASharedSearchOfPassesIsUnknownOnlyForTheItemWhoseListIsRefused(t *testing.T) {
	m := inappLoad(t, []string{
		inappIterate(inappSet("s1", "true", inappDO, inappPolicy("p1", "true", inappDO,
			inappRule("r1", "true", "subject.permissionScope.k CONTAINS ANY subject.g", "ALLOW")))),
		inappSet("s2", "operation == 'read' AND subject.g IS SUBSET resource.a", inappDO, inappPolicy("p2", "true", inappDO,
			inappRule("r2", "true", "true", "ALLOW")))})
	want := map[string]string{"read": "unknown, sources []", "write": "allow"}
	for _, mode := range []string{inappBulk, inappOperations} {
		for _, operations := range [][]string{{"read", "write"}, {"write", "read"}} {
			r := inappRequest{claims: inappClaims, scope: `[{"id": "0e1"}]`,
				answer: `["0e0", "0e1", "0e2", "0e3", "0e4", "0e5", "0e6", "0e7", "0e8", "0e9", "0e10", "0e11", "0e12", "0e13", "0e14", "0e15"]`}
			for _, operation := range operations {
				r.items = append(r.items, inappItem(t, operation, `{"a": ["0"]}`))
			}
			for i, got := range m.answer(t, mode, r).answers[:len(operations)] {
				if got != want[operations[i]] {
					t.Errorf("%s of %q: %s = %q, want %q", mode, operations, operations[i], got, want[operations[i]])
				}
			}
		}
	}
}

func TestItemsShareASearchOfPassesThatReadsNothingInWhichTheyDiffer(t *testing.T) {
	const pips = `{"pips": [
		{"tenantId": "t1", "name": "subject.own", "pipType": "GENERAL", "url": "http://s/own", "requestAttributes": {"r": "${resource.b}"}},
		{"tenantId": "t1", "name": "subject.byType", "pipType": "GENERAL", "httpMethod": "GET", "url": "http://s/type"},
		{"tenantId": "t1", "name": "subject.byOperation", "pipType": "GENERAL", "httpMethod": "GET", "url": "http://s/operation"},
		{"tenantId": "t1", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://s"}]}`
	const literal = "subject.permissionScope.k CONTAINS 'q'"
	for _, tc := range []struct{ name, search, ofCat, ofAsk string }{
		{"an attribute of the subject", literal, "subject.roles CONTAINS 'zz'", "subject.roles CONTAINS 'yy'"},
		{"an attribute of the resource", literal, "resource.b == 'zz'", "resource.c == 'zz'"},
		{"a source called with an attribute of the resource", literal, "resource.b == 'zz' AND subject.own CONTAINS 'zz'",
			"resource.c == 'zz' AND subject.own CONTAINS 'yy'"},
		{"a source for the type and one for the operation", literal, "subject.byType CONTAINS 'zz'", "subject.byOperation CONTAINS 'zz'"},
		{"fields of the source that the search reads", "subject.permissionScope.k CONTAINS ANY subject.byType",
			"subject.byType == 'zz'", "subject.byType MATCH z/* OR subject.byType IS EMPTY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := inappLoadWith(t, pips, []string{
				inappIterate(inappSet("s1", "true", inappPO, inappPolicy("p1", "true", inappPO,
					inappRule("r1", "true", tc.search, "ALLOW")))),
				inappSet("s2", "resourceType == 'cat'", inappPO, inappPolicy("p2", "true", inappPO,
					inappRule("r2", "true", tc.ofCat, "ALLOW"))),
				inappSet("s3", "operation == 'ask'", inappPO, inappPolicy("p3", "true", inappPO,
					inappRule("r3", "true", tc.ofAsk, "ALLOW")))})
			bulk, err := NewBulk(m.check, Request{Claims: claimsOf(t, inappClaims),
				Values: ofUser(map[string]Resolved{`["subj","roles"]`: resolved(t, "VALUE", `["r1"]`)}),
				Scope:  &Scope{Passes: []map[string]Resolved{{`["subj","permissionScope.k"]`: resolved(t, "VALUE", `["v1"]`)}}}})
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			if err := bulk.SharePasses(m.sharedQuery(t)); err != nil {
				t.Fatalf("SharePasses: %v", err)
			}
			for _, resourceType := range []string{"doc", "cat"} {
				for _, operation := range []string{"read", "ask"} {
					body := inappItem(t, operation, `{"b": "b1"}`)
					body.ResourceType = resourceType
					evalInput(t, m.check, bulkItem(t, bulk, body), "allow")
				}
			}
			if n := len(bulk.passes); n != 1 {
				t.Errorf("read and ask of doc and of cat decided %d searches of the passes of s1, want 1: %q", n, slices.Collect(maps.Keys(bulk.passes)))
			}
		})
	}
}

// itemTrees generates policy sets with [itemTree] and calls check with the sets
// of each tree, over a fixed seed and over one that each run draws anew. check
// returns how often its tree shows the case that the text shown describes. Few
// trees show it, so at least one tree of the fixed seed must, and the trees of
// the other seed need not. If a change of the generator leaves the fixed seed
// without such a tree, choose another seed.
func itemTrees(t *testing.T, shown string, check func(t *testing.T, tree string, sets []string) int) {
	t.Helper()
	const workers = 8
	for _, r := range []struct {
		seed  uint64
		trees int
		fixed bool
	}{{10, 20, true}, {rand.Uint64(), 64, false}} {
		t.Run(fmt.Sprintf("seed %d", r.seed), func(t *testing.T) {
			var n atomic.Int64
			t.Cleanup(func() {
				if r.fixed && n.Load() == 0 {
					t.Errorf("%s: 0 in the %d trees of seed %d, want at least 1", shown, r.trees, r.seed)
				}
			})
			for w := range workers {
				t.Run(fmt.Sprint(w), func(t *testing.T) {
					t.Parallel()
					for i := w; i < r.trees; i += workers {
						d := &itemTree{childTree: &childTree{Rand: rand.New(rand.NewPCG(r.seed, uint64(i)))}}
						n.Add(int64(check(t, fmt.Sprintf("seed %d, tree %d", r.seed, i), d.sets())))
					}
				})
			}
		})
	}
}

func TestASharedSearchOfPassesListsTheFieldsOfTheSourcesItsRulesRead(t *testing.T) {
	itemTrees(t, "sources that a shared search reads through another rule", func(t *testing.T, tree string, sets []string) int {
		m := inappLoad(t, sets).check
		if m.shared == nil {
			return 0
		}
		nested := 0
		rules, sources, fields := readsOfModule(t, m.shared.text)
		for _, name := range m.shared.names {
			want := map[string]bool{}
			seen := map[string]bool{name: true}
			for todo := []string{name}; len(todo) > 0; todo = todo[1:] {
				for _, field := range fields[todo[0]] {
					want[field] = true
				}
				if id := sources[todo[0]]; id != "" {
					want[id] = true
					if !slices.Contains(rules[name], todo[0]) {
						nested++
					}
				}
				for _, next := range rules[todo[0]] {
					if !seen[next] {
						seen[next] = true
						todo = append(todo, next)
					}
				}
			}
			var got []string
			for _, r := range m.shared.reads[name] {
				got = append(got, r.ID)
				for _, f := range recordFields {
					if f != fieldSubsetLeft && r.read&fieldBit(f) != 0 {
						got = append(got, r.ID+"."+f)
					}
				}
				if r.read&fieldsKnown == 0 || r.read&fieldBit(fieldSubsetLeft) == 0 {
					t.Errorf("%s: the list of %s has %s without the marks every source has", tree, name, r.ID)
				}
			}
			slices.Sort(got)
			if want := slices.Sorted(maps.Keys(want)); !slices.Equal(got, want) {
				t.Errorf("%s: the list of %s = %q, want %q\n%s", tree, name, got, want, strings.Join(sets, "\n"))
			}
		}
		return nested
	})
}

func TestASharedSearchOfPassesFailsOnASourceMissingFromItsList(t *testing.T) {
	itemTrees(t, "bulk requests that fail on a source missing from a list", func(t *testing.T, tree string, sets []string) int {
		m := inappLoad(t, sets)
		if m.check.shared == nil {
			return 0
		}
		rules, sources, _ := readsOfModule(t, m.check.shared.text)
		for name, list := range m.check.shared.reads {
			m.check.shared.reads[name] = slices.DeleteFunc(list, func(r Read) bool {
				return !slices.ContainsFunc(rules[name], func(rule string) bool { return sources[rule] == r.ID })
			})
		}
		failed := 0
		if diff := compareItems(t, m, &failed); diff != "" {
			t.Errorf("%s, the lists without what a rule reads through another: %s\n%s", tree, diff, strings.Join(sets, "\n"))
		}
		return failed
	})
}

// readsOfModule returns, for each rule of the module text, the rules it names,
// the id of the source whose record it builds, "" for none, and the fields it
// reads of the records it binds, each after the id of the source and a dot.
// "*" stands for a record that the rule reads in any other way.
func readsOfModule(t *testing.T, text string) (rules map[string][]string, sources map[string]string, fields map[string][]string) {
	t.Helper()
	mod, err := ast.ParseModule("shared.rego", text)
	if err != nil {
		t.Fatalf("ParseModule: %v\n%s", err, text)
	}
	rules, sources, fields = map[string][]string{}, map[string]string{}, map[string][]string{}
	for _, r := range mod.Rules {
		rules[r.Head.Ref()[0].String()] = nil
	}
	for _, r := range mod.Rules {
		name := r.Head.Ref()[0].String()
		ast.WalkTerms(r, func(x *ast.Term) bool {
			switch v := x.Value.(type) {
			case ast.Var:
				if _, ok := rules[string(v)]; ok && string(v) != name {
					rules[name] = append(rules[name], string(v))
				}
			case ast.Call:
				if f := v[0].String(); f == PIPRecordDecl.Name || f == EntRecordDecl.Name {
					sources[name] = string(v[3].Value.(ast.String))
				}
			}
			return false
		})
	}
	for _, r := range mod.Rules {
		name := r.Head.Ref()[0].String()
		bound := map[ast.Var]string{}
		ast.WalkExprs(r, func(x *ast.Expr) bool {
			if x.IsAssignment() {
				if id := sources[x.Operand(1).String()]; id != "" {
					bound[x.Operand(0).Value.(ast.Var)] = id
				}
			}
			return false
		})
		// a use of the variable that is not the head of a reference to a field
		uses := map[ast.Var]int{}
		ast.WalkTerms(r, func(x *ast.Term) bool {
			switch v := x.Value.(type) {
			case ast.Var:
				uses[v]++
			case ast.Ref:
				if id := bound[headOf(v)]; id != "" {
					if field, ok := v[1].Value.(ast.String); ok {
						uses[headOf(v)]--
						fields[name] = append(fields[name], id+"."+string(field))
					}
				}
			}
			return false
		})
		for v, id := range bound {
			if uses[v] != 1 { // the assignment that binds it
				fields[name] = append(fields[name], id+".*")
			}
		}
	}
	return rules, sources, fields
}

func headOf(r ast.Ref) ast.Var {
	v, _ := r[0].Value.(ast.Var)
	return v
}

// The memory that a request may use for the values of its sources holds each
// value once, also where a rule over the passes reads fewer fields of it than
// the item.
func TestABulkItemUsesTheMemoryOfItsCheck(t *testing.T) {
	const sources = 20
	values := make([]string, 9900)
	for i := range values {
		values[i] = fmt.Sprintf("%q", fmt.Sprintf("value-%06d", i))
	}
	pips := strings.TrimSuffix(inappPIPs, "]}")
	var passes, matches []string
	for i := range sources {
		pips += fmt.Sprintf(`, {"tenantId": "t1", "name": "subject.w%d", "pipType": "GENERAL", "httpMethod": "GET",
			"url": "http://s/own/%d"}`, i, i)
		passes = append(passes, fmt.Sprintf("subject.permissionScope.k CONTAINS ANY subject.w%d", i))
		matches = append(matches, fmt.Sprintf("subject.w%d MATCH q*", i))
	}
	set := func(id, condition string) string {
		return inappSet("s"+id, "operation == 'read'", inappDUP,
			inappPolicy("p"+id, "true", inappDUP, inappRule("r"+id, "true", condition, "ALLOW")))
	}
	m := inappLoadWith(t, pips+"]}", []string{
		inappIterate(set("1", strings.Join(passes, " OR ")+" OR subject.permissionScope.k CONTAINS 'none'")),
		set("2", strings.Join(matches, " OR ")),
		set("3", fmt.Sprintf("subject.w%d CONTAINS 'value-000001'", sources-1)),
	})
	request := inappRequest{claims: inappClaims, answer: "[" + strings.Join(values, ",") + "]",
		items: []Body{inappItem(t, "read", `{"a": ["x"]}`)}}
	check, bulk := m.answer(t, inappCheck, request), m.answer(t, inappBulk, request)
	if !slices.Equal(bulk.answers, check.answers) || bulk.budget != check.budget {
		t.Errorf("bulk answers %q with %d bytes left, check %q with %d", bulk.answers, bulk.budget, check.answers, check.budget)
	}
}
