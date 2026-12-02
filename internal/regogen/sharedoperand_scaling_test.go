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
// the bulk its items plus the list, whatever it is compared with and
// whichever operator compares it: no item walks the shared list. Two shared
// lists are compared by nc.list.compare, and the cases run each kind of
// compareKinds, as such and negated, with the growing list both walked and
// looked up, but for the kinds walkedOnly exempts from the lookup; the test
// fails on a combination no case runs. A call counts where the bulk decided
// it, not where the module merely holds it: a call guarded by a length of at
// most one never runs on a list that grows. The cases over resource.a or a
// literal compare the growing list with a value the item looks up in the
// shared list's index, and the module of some case, or of a condition in
// textOnly, looks each row of lookups up in an index of the growing list; the
// test fails naming a row no module does. A lookup counts where the module
// text holds it, since an item's lookup leaves no trace in the bulk. Each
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
	// list of one string, which takes the deep walk.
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
		{"subject.g CONTAINS resource.a", "subject.g", `"%s"`, 1, false, true},
		{"resource.a IN subject.g", "subject.g", `"%s"`, 1, false, true},
		{"resource.a IN subject.g", "subject.g", `"%s"`, 1, true, false},
		{"subject.g IS SUBSET resource.a", "subject.g", `"%s"`, 1, true, false},
		{"resource.a IS SUBSET subject.g", "subject.g", `"%s"`, 1, false, true},
		{"'zz' IS SUBSET subject.g", "subject.g", `"%s"`, 1, false, false},
	}
	// textOnly are the conditions whose lookups into the growing list run
	// only where it holds one element, so no bulk measures them; their
	// modules count toward the lookups alone. A literal is looked up in an
	// element_index by its shape or by its deeps only under SINGLE_ODD.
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
			negated := comparePolarities(t, m.Text+"\n"+m.DecisionText)
			for p := range checkSharedListGrowth(t, m, c.shared, c.elem, c.other, c.resourceList, c.allowed) {
				neg, ok := negated[p.kind]
				if !ok {
					t.Fatalf("the bulk ran %s of kind %q, and no call of it in the module text was recognized",
						ListCompareDecl.Name, p.kind)
				}
				p.negated = neg
				ran[p] = true
			}
			done++
		})
	}
	if done < len(cases) {
		return // a case failed or -run left it out, so the coverage is unknown
	}
	for _, kind := range slices.Sorted(maps.Keys(compareKinds)) {
		for _, negated := range []bool{false, true} {
			for _, walked := range []bool{true, false} {
				if _, ok := walkedOnly[kind]; ok && !walked {
					continue
				}
				if p := (comparePath{kind, negated, walked}); !ran[p] {
					t.Errorf("%s is run by no case", p)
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

// walkedOnly holds the kinds no case runs looking up a list that grows, and
// why.
var walkedOnly = map[string]string{
	compareEq: "A module decides == of two lists only where its right side holds at most one element. " +
		"The second call looks the left side up, and it runs only where the first one holds, that is, " +
		"where every element of the left side equals that one element. The left side's index then grows " +
		"only with distinct spellings of one value, such as \"1.0\" and \"1.00\", and their bytes grow " +
		"faster than their number.",
}

// comparePath is a way the generator compares two lists the items of a bulk
// share: the kind of nc.list.compare, whether the call is negated, and
// whether the growing list is the field the call walks or the one it looks
// up.
type comparePath struct {
	kind            string
	negated, walked bool
}

func (p comparePath) String() string {
	s := fmt.Sprintf("kind %q", p.kind)
	if p.negated {
		s += " negated"
	}
	if p.walked {
		return s + " walking the growing list"
	}
	return s + " looking up the growing list"
}

// comparePolarities returns whether each kind of nc.list.compare that text
// calls is negated, as regoCompare and regoNotCompare write it. It fails the
// test on a kind compareKinds does not hold, and on a kind called both ways,
// since the bulk does not tell which of the two ran.
func comparePolarities(t *testing.T, text string) map[string]bool {
	t.Helper()
	call := regoCompare("KIND", "X", "Y")
	negation := strings.TrimPrefix(regoNotCompare("KIND", "X", "Y"), call)
	prefix := call[:strings.Index(call, `"KIND"`)]
	re := regexp.MustCompile(`(?m)` + regexp.QuoteMeta(prefix) + `"(\w+)", [^\n]*?\)(` + regexp.QuoteMeta(negation) + `)?$`)
	out := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		kind, negated := m[1], m[2] != ""
		if _, ok := compareKinds[kind]; !ok {
			t.Errorf("a module calls %s of kind %q, which compareKinds does not hold", ListCompareDecl.Name, kind)
		}
		if was, ok := out[kind]; ok && was != negated {
			t.Fatalf("the module calls %s of kind %q both as such and negated", ListCompareDecl.Name, kind)
		}
		out[kind] = negated
	}
	return out
}

// checkSharedListGrowth runs checkGrowth over a bulk of n items under the
// module m, where the list shared holds the n+1 elements elem of g0..gn, the
// resource attribute a the elements elem of x0 and x1 where resourceList
// holds, else the scalar gn, and every other list the elements elem of the
// first other of x0 and x1. allowed is the answer allow must give for every
// item. It returns the calls of nc.list.compare the bulk of the largest n
// decided, by kind and by whether they walked a field whose text is longer
// than n bytes or looked one up; negated is left false.
func checkSharedListGrowth(t *testing.T, m *Module, shared, elem string, other int, resourceList, allowed bool,
) map[comparePath]bool {
	allow, maybe := prepareModule(t, m)
	list := func(prefix string, n int) string {
		elems := make([]string, n)
		for i := range elems {
			elems[i] = fmt.Sprintf(elem, fmt.Sprintf("%s%d", prefix, i))
		}
		return "[" + strings.Join(elems, ", ") + "]"
	}
	rest := list("x", other)
	var last *Bulk
	var lastN int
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
		h := &regobuiltins.HTTP{Client: &http.Client{Transport: answers}, Token: func() (string, error) { return "own", nil }}
		ctx := regobuiltins.WithCalls(h.Context(context.Background()))
		return func() {
			bulk, err := NewBulk(m, Request{Values: values})
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			if n >= lastN {
				last, lastN = bulk, n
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
	ran := map[comparePath]bool{}
	if last == nil {
		return ran
	}
	for k := range last.compared {
		if len(k.x.String()) > lastN {
			ran[comparePath{kind: k.kind, walked: true}] = true
		}
		if len(k.y.String()) > lastN {
			ran[comparePath{kind: k.kind}] = true
		}
	}
	return ran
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
