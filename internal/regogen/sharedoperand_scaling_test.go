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
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/regobuiltins"
)

// A list comparison whose one side is a list the items of a bulk share costs
// the bulk its items plus the list, whatever it is compared with and whichever
// operator compares it. The modules of the cases call each kind of
// compareKinds, as such and negated, with the growing list on either side; the
// test fails on a combination no module calls. A growing list on the right of
// == or != makes both false by its length, before the call. The cases over resource.a or a literal compare the
// growing list with a value of the item or of the module, and the module of
// some case, or of a condition in textOnly, looks each row of lookups up in an
// index of the growing list; the test fails naming a row no module does. Each
// item evaluates the true rail, in allow, and the false rail, in maybe. The
// source of a list decides no cost here:
// TestNoModuleWalksAListTheItemsOfABulkShare checks every source by the text
// of its module.
func TestBulkCostOfAComparisonWithASharedListIsLinear(t *testing.T) {
	// The growing list holds g0..gn. Every other list holds x0, or x0 and x1
	// where other is 2, so a comparison of two lists holds exactly where it
	// is negated. resource.a holds gn, the element a walk of the growing list
	// meets last, so a comparison with it holds; where resourceList is set,
	// it holds x0 and x1 instead. elem writes an element as a string, or as a
	// list of one string.
	cases := []struct {
		cond, shared, elem string
		other              int
		// resourceList makes resource.a the list of x0 and x1 rather than the
		// last element of the growing list.
		resourceList, allowed bool
	}{
		{"subject.g CONTAINS ANY subject.h", "subject.g", `"%s"`, 1, false, false},
		{"subject.g NOT CONTAINS ANY subject.h", "subject.g", `"%s"`, 1, false, true},
		{"subject.h CONTAINS ANY subject.g", "subject.g", `"%s"`, 1, false, false},
		{"subject.h NOT CONTAINS ANY subject.g", "subject.g", `"%s"`, 1, false, true},
		{"subject.g CONTAINS ANY subject.h", "subject.g", `["%s"]`, 1, false, false},
		{"subject.g NOT CONTAINS ANY subject.h", "subject.g", `["%s"]`, 1, false, true},
		{"subject.h CONTAINS ANY subject.g", "subject.g", `["%s"]`, 1, false, false},
		{"subject.h NOT CONTAINS ANY subject.g", "subject.g", `["%s"]`, 1, false, true},
		{"subject.g IS SUBSET subject.h", "subject.g", `"%s"`, 2, false, false},
		{"subject.g IS NOT SUBSET subject.h", "subject.g", `"%s"`, 2, false, true},
		{"subject.g IS SUBSET 'zz', 'yy'", "subject.g", `"%s"`, 1, false, false},
		{"subject.h IS SUBSET subject.g", "subject.g", `"%s"`, 1, false, false},
		{"subject.h IS NOT SUBSET subject.g", "subject.g", `"%s"`, 1, false, true},
		{"subject.roles == subject.permissions", "subject.roles", `"%s"`, 1, false, false},
		{"subject.roles != subject.permissions", "subject.roles", `"%s"`, 1, false, true},
		{"subject.permissions == subject.roles", "subject.roles", `"%s"`, 1, false, false},
		{"subject.permissions != subject.roles", "subject.roles", `"%s"`, 1, false, false},
		{"subject.g CONTAINS resource.a", "subject.g", `"%s"`, 1, false, true},
		{"resource.a IN subject.g", "subject.g", `"%s"`, 1, false, true},
		{"resource.a IN subject.g", "subject.g", `"%s"`, 1, true, false},
		{"subject.g IS SUBSET resource.a", "subject.g", `"%s"`, 1, true, false},
		{"resource.a IS SUBSET subject.g", "subject.g", `"%s"`, 1, false, true},
		{"'zz' IS SUBSET subject.g", "subject.g", `"%s"`, 1, false, false},
	}
	// textOnly are the conditions whose lookups into the growing list run
	// only where it holds one element, so no bulk measures them; their
	// modules count toward the lookups alone.
	textOnly := []string{"subject.g CONTAINS 'zz'", "subject.g CONTAINS '1.0'"}
	looked := map[lookupPair]bool{}
	lookUp := func(cond, shared string) *Module {
		m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, listOperandPIPs), table(t),
			agentOptions())
		if err != nil {
			t.Fatalf("Generate(%s): %v", cond, err)
		}
		for p, sites := range moduleLookups(m.Text + "\n" + m.DecisionText) {
			for _, site := range sites {
				if readsList(site.index, shared) {
					looked[p] = true
				}
			}
		}
		return m
	}
	for _, cond := range textOnly {
		lookUp(cond, "subject.g")
	}
	ran := map[comparePath]bool{}
	done := 0
	for _, c := range cases {
		m := lookUp(c.cond, c.shared)
		name := fmt.Sprintf("%s/%s/other of %d", c.elem, c.cond, c.other)
		if c.resourceList {
			name += "/resource list"
		}
		t.Run(name, func(t *testing.T) {
			checkSharedListGrowth(t, m, c.shared, c.elem, c.other, c.resourceList, c.allowed)
			maps.Copy(ran, comparisonsWith(m.Text+"\n"+m.DecisionText, c.shared))
			done++
		})
	}
	if done < len(cases) {
		return // a case failed or -run left it out, so the coverage is unknown
	}
	for _, kind := range slices.Sorted(maps.Keys(compareKinds)) {
		for _, negated := range []bool{false, true} {
			for _, right := range []bool{false, true} {
				if p := (comparePath{kind, negated, right}); !ran[p] {
					t.Errorf("%s is called by the module of no case", p)
				}
			}
		}
	}
	rows := tableLookups(t)
	for _, p := range slices.SortedFunc(maps.Keys(rows), func(a, b lookupPair) int {
		return strings.Compare(rows[a], rows[b])
	}) {
		if !looked[p] {
			t.Errorf("no case looks up %q in an index of the growing list", rows[p])
		}
	}
}

// readsList reports whether the reference ref, as moduleLookups returns it,
// reads a field of the list name: p_<var>.<field> for a PIP, whose var is
// name with dots replaced, or <field>["<name>"] for the subject and a claim,
// whose key moduleLookups passes through referenceName.
func readsList(ref, name string) bool {
	return strings.HasPrefix(ref, "p_"+strings.ReplaceAll(name, ".", "_")+".") ||
		strings.HasSuffix(ref, `["`+referenceName(name)+`"]`)
}

// comparePath is a way a module compares a list the items of a bulk share: the
// kind of nc.list.compare, whether the call is negated, and whether the list is
// on its right.
type comparePath struct {
	kind           string
	negated, right bool
}

func (p comparePath) String() string {
	s := fmt.Sprintf("kind %q", p.kind)
	if p.negated {
		s += " negated"
	}
	if p.right {
		return s + " with the growing list on the right"
	}
	return s + " with the growing list on the left"
}

// comparisonsWith returns the ways the calls of nc.list.compare in text compare
// the list name.
func comparisonsWith(text, name string) map[comparePath]bool {
	call := regexp.MustCompile(regexp.QuoteMeta(ListCompareDecl.Name) +
		`\("(\w+)", (` + fieldRefPattern + `|\[.*?\]), (` + fieldRefPattern + `|\[.*?\])\)( == false)?`)
	out := map[comparePath]bool{}
	for _, m := range call.FindAllStringSubmatch(text, -1) {
		for i, side := range []string{m[2], m[5]} {
			if readsList(maskStrings(side), name) {
				out[comparePath{m[1], m[8] != "", i == 1}] = true
			}
		}
	}
	return out
}

// checkSharedListGrowth runs checkGrowth over a bulk of n items under the
// module m, where the list shared holds the n+1 elements elem of g0..gn, the
// resource attribute a the elements elem of x0 and x1 where resourceList
// holds, else the scalar gn, and every other list the elements elem of the
// first other of x0 and x1. allowed is the answer allow must give for every
// item.
func checkSharedListGrowth(t *testing.T, m *Module, shared, elem string, other int, resourceList, allowed bool) {
	allow, maybe := prepareModule(t, m)
	list := func(prefix string, n int) string {
		elems := make([]string, n)
		for i := range elems {
			elems[i] = fmt.Sprintf(elem, fmt.Sprintf("%s%d", prefix, i))
		}
		return "[" + strings.Join(elems, ", ") + "]"
	}
	rest := list("x", other)
	checkGrowth(t, 512, 3, requestBudget, true, func(n int) func() {
		values := map[string]Resolved{}
		answers := &hostAnswers{answers: map[string]fixedAnswer{"r": {http.StatusOK, rest}}, hits: map[string]int{}}
		for _, name := range []string{"subject.roles", "subject.permissions", "subject.t", "subject.u", "subject.g", "subject.h"} {
			v := rest
			if name == shared {
				v = list("g", n+1)
			}
			short := strings.TrimPrefix(name, "subject.")
			values[`["subj","`+short+`"]`] = resolved(t, "VALUE", v)
			answers.answers[short] = fixedAnswer{http.StatusOK, v}
		}
		a := fmt.Sprintf("%q", fmt.Sprintf("g%d", n))
		if resourceList {
			a = list("x", 2)
		}
		bodies := make([]Body, n)
		for i := range bodies {
			b, err := ReadBody([]byte(fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"id": "%d", "a": %s}}`,
				i, a)))
			if err != nil {
				t.Fatalf("ReadBody: %v", err)
			}
			bodies[i] = b
		}
		h := &regobuiltins.HTTP{Transport: answers, Token: func() (string, error) { return "own", nil }}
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
				if rs.Allowed() != allowed {
					t.Fatalf("allow of item %d at size %d = %t, want %t", i, n, rs.Allowed(), allowed)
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
		h := &regobuiltins.HTTP{Transport: answers, Token: func() (string, error) { return "own", nil }}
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
