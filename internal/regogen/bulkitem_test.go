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
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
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
				if diff := compareItems(t, sets); diff != "" {
					t.Errorf("seed %d, tree %d: %s\n%s", seed, i, diff, strings.Join(sets, "\n"))
				}
			}
		})
	}
}

// compareItems returns the first item that the bulk requests over sets decide
// otherwise than a request for it alone, or for which they hold other calls,
// and "" for none.
func compareItems(t *testing.T, sets []string) string {
	t.Helper()
	m := inappLoad(t, sets)
	r := inappRequest{claims: inappClaims, answer: `["x", "p1"]`,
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
			for k, item := range r.items {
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

func TestItemsShareAPassWhereOnlyTheOperandsOfTheItemDiffer(t *testing.T) {
	const pips = `{"pips": [
		{"tenantId": "t1", "name": "subject.own", "pipType": "GENERAL", "url": "http://s/own", "requestAttributes": {"r": "${resource.b}"}},
		{"tenantId": "t1", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://s"}]}`
	for _, condition := range []string{"subject.roles CONTAINS 'zz'", "resource.b == 'zz'", "resource.b == 'zz' AND subject.own CONTAINS 'zz'"} {
		t.Run(condition, func(t *testing.T) {
			m := inappLoadWith(t, pips, []string{
				inappIterate(inappSet("s1", "true", inappPO, inappPolicy("p1", "true", inappPO,
					inappRule("r1", "true", "subject.permissionScope.k CONTAINS 'q'", "ALLOW")))),
				inappSet("s2", "resourceType == 'cat'", inappPO, inappPolicy("p2", "true", inappPO,
					inappRule("r2", "true", condition, "ALLOW")))})
			bulk, err := NewBulk(m.check, Request{Claims: claimsOf(t, inappClaims),
				Values: map[string]Resolved{`["subj","roles"]`: resolved(t, "VALUE", `["r1"]`)},
				Scope:  &Scope{Passes: []map[string]Resolved{{`["subj","permissionScope.k"]`: resolved(t, "VALUE", `["v1"]`)}}}})
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			if err := bulk.SharePasses(m.shared); err != nil {
				t.Fatalf("SharePasses: %v", err)
			}
			for _, resourceType := range []string{"doc", "cat"} {
				body := inappItem(t, "read", `{"b": "b1"}`)
				body.ResourceType = resourceType
				evalInput(t, m.check, bulkItem(t, bulk, body), "allow")
			}
			if n := len(bulk.passes); n != 1 {
				t.Errorf("an item of doc and one of cat decided %d searches of the passes of s1, want 1", n)
			}
		})
	}
}
