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
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
)

// subsetIDLists are lists whose elements equal one another in every way
// IS SUBSET and == tell apart: by text ignoring case, a number by its value
// against a numeric string, a list or an object against its structure text,
// two spellings of one number, duplicates, null, objects, and a list of more
// numeric strings than the index keeps every subset of.
var subsetIDLists = []string{
	`[]`,
	`["a"]`,
	`["A", "b"]`,
	`["a", "a"]`,
	`[5]`,
	`["5.0"]`,
	`["5.00", 5]`,
	`[1e1, "10"]`,
	`[true, "TRUE"]`,
	`[null]`,
	`[null, "a"]`,
	`[[1]]`,
	`["[1]"]`,
	`[[1.0], "x"]`,
	`[{"k": "v"}]`,
	`["{k=v}"]`,
	`[{"k": "V"}, "a"]`,
	`[["a", "b"], "[a, b]"]`,
	`[["1", "2", "3", "4"]]`,
	`[["1.0", "2", "3", "4"], [1, 2, 3, 4]]`,
	`[["1.0", 2, 3, 4]]`,
}

// A list shared by the items of a bulk on the left of IS SUBSET and == is
// compared through the index of its elements, and a second resource list in
// its place through a walk of its elements; both answer alike for every pair
// of lists.
func TestTheIndexOfASharedListAnswersAsTheWalkOfIt(t *testing.T) {
	pips := `{"name": "subject.t", "pipType": "TOKEN", "claim": "t"}`
	for _, tc := range []struct{ indexed, walked string }{
		{"subject.t IS SUBSET resource.a", "resource.b IS SUBSET resource.a"},
		{"subject.t == resource.a", "resource.b == resource.a"},
	} {
		t.Run(tc.indexed, func(t *testing.T) {
			indexed := tenantWithSetAndPIPs(t, "PERMIT_UNLESS_DENY", "DENY", tc.indexed, pips)
			walked := tenantWithSetAndPIPs(t, "PERMIT_UNLESS_DENY", "DENY", tc.walked, pips)
			for _, shared := range subsetIDLists {
				for _, item := range subsetIDLists {
					want := decideValues(t, walked, DefaultOptions(), map[string]Resolved{
						`["res",".b"]`: resolved(t, "VALUE", shared), keyA: resolved(t, "VALUE", item)})
					got := decideValues(t, indexed, DefaultOptions(), map[string]Resolved{
						`["subj","t"]`: resolved(t, "VALUE", shared), keyA: resolved(t, "VALUE", item)})
					if got != want {
						t.Errorf("allow(%s) with subject.t = %s, resource.a = %s is %v through the index, %v through the walk",
							tc.indexed, shared, item, got, want)
					}
				}
			}
		})
	}
}

// Strings that spell one number differently are filed under one shape with
// an id each, and a lookup of the number reads the group and every id: the
// index of maxLookup such strings is too big, and of one fewer is not. A list
// nested in an element adds no id to the shape of the number, since it
// compares exactly.
func TestTheIndexOfASharedListCountsTheSpellingsOfOneNumber(t *testing.T) {
	spellings := func(n int) []jsonvalue.Value {
		l := []jsonvalue.Value{"1"}
		for i := range n - 1 {
			l = append(l, "1."+strings.Repeat("0", i+1))
		}
		// a list of the number adds no id to its shape
		return append(l, []jsonvalue.Value{"1", "1.0"})
	}
	for _, tc := range []struct {
		n    int
		want bool
	}{{maxLookup - 1, false}, {maxLookup, true}} {
		if got := subsetIDs(spellings(tc.n), inputNumberValue).tooBig(); got != tc.want {
			t.Errorf("subsetIDs of %d spellings of 1: tooBig() = %v, want %v", tc.n, got, tc.want)
		}
		// the number 1 written as a number in place of one string
		mixed := append(spellings(tc.n-1), jsonvalue.Number("1"))
		if got := subsetIDs(mixed, inputNumberValue).tooBig(); got != tc.want {
			t.Errorf("subsetIDs of %d spellings of 1, one of them the number 1: tooBig() = %v, want %v",
				tc.n, got, tc.want)
		}
	}
}

// Two strings of a number that differ only in case, such as "0e1" and
// "0E1", fold to one text and share an id, so 16 strings of 8 such pairs are
// 8 spellings, below the limit, where 16 strings of other texts are over it.
func TestTheIndexOfASharedListCountsSpellingsIgnoringCase(t *testing.T) {
	pairs := make([]jsonvalue.Value, 0, maxLookup)
	for i := range maxLookup / 2 {
		pairs = append(pairs, fmt.Sprintf("0e%d", i), fmt.Sprintf("0E%d", i))
	}
	if subsetIDs(pairs, inputNumberValue).tooBig() {
		t.Errorf("subsetIDs of %d strings of 0 that differ in pairs only in case: tooBig() = true, want false", len(pairs))
	}
	distinct := make([]jsonvalue.Value, 0, maxLookup)
	for i := range maxLookup {
		distinct = append(distinct, fmt.Sprintf("0e%d", i))
	}
	if !subsetIDs(distinct, inputNumberValue).tooBig() {
		t.Errorf("subsetIDs of %d strings of 0 of other texts: tooBig() = false, want true", len(distinct))
	}
}

// Lists that differ only in the case of their strings share a folded
// structure text and have no number among them, so their ids are bare: the
// index of maxLookup such lists is too big, and of one fewer is not, as for
// spellings of one number.
func TestTheIndexOfASharedListCountsListsThatDifferInCase(t *testing.T) {
	lists := func(n int) []jsonvalue.Value {
		var l []jsonvalue.Value
		for i := range n {
			s := []byte("aaaa")
			for j := range s {
				if i>>j&1 == 1 {
					s[j] = 'A'
				}
			}
			l = append(l, []jsonvalue.Value{string(s)})
		}
		return l
	}
	for _, tc := range []struct {
		n    int
		want bool
	}{{maxLookup - 1, false}, {maxLookup, true}} {
		if got := subsetIDs(lists(tc.n), inputNumberValue).tooBig(); got != tc.want {
			t.Errorf("subsetIDs of %d lists that differ in case: tooBig() = %v, want %v", tc.n, got, tc.want)
		}
	}
}

// Lists that differ and share a structure text are filed under one entry of
// that text with a number each, and a lookup of the text reads its group and
// every number: the index of maxLookup such lists is too big, and of one
// fewer is not.
func TestTheIndexOfASharedListCountsTheNumbersAnAliasReturns(t *testing.T) {
	lists := structureTextPartitions()
	for _, tc := range []struct {
		n    int
		want bool
	}{{maxLookup - 1, false}, {maxLookup, true}} {
		if got := subsetIDs(lists[:tc.n], inputNumberValue).tooBig(); got != tc.want {
			t.Errorf("subsetIDs of %d lists sharing a structure text: tooBig() = %v, want %v", tc.n, got, tc.want)
		}
	}
}

// structureTextPartitions returns the 16 lists of strings whose structure
// text is [a, b, c, d, e]: the partitions of "a,b,c,d,e" into parts, joined
// within a part with ", ".
func structureTextPartitions() []jsonvalue.Value {
	parts := []string{"a", "b", "c", "d", "e"}
	var lists []jsonvalue.Value
	for mask := range 1 << (len(parts) - 1) {
		var l []jsonvalue.Value
		cur := parts[0]
		for j := 1; j < len(parts); j++ {
			if mask>>(j-1)&1 == 1 {
				cur += ", " + parts[j]
			} else {
				l = append(l, cur)
				cur = parts[j]
			}
		}
		lists = append(lists, append(l, cur))
	}
	return lists
}

// indexElements are elements of every kind a list comparison tells apart:
// strings in two cases, numbers and numeric strings in several spellings,
// booleans and their texts, lists and objects and their structure texts,
// and null.
var indexElements = []string{
	`"a"`, `"A"`, `"b"`, `1`, `1.0`, `"1"`, `"1.0"`, `"01"`, `10e-1`, `2`, `"2"`,
	`true`, `"TRUE"`, `[1]`, `["1"]`, `"[1]"`, `["a", "b"]`, `"[a, b]"`,
	`{"k": "v"}`, `{"k": "1.0"}`, `"{k=v}"`, `null`, `["1", "2", "3", "4"]`, `[1, "2.0", 3, "4"]`,
}

// randomLists returns n lists of up to five elements of indexElements,
// drawn by a generator with a fixed seed.
func randomLists(t *testing.T, n int) []jsonvalue.Value {
	t.Helper()
	r := rand.New(rand.NewPCG(205, 4))
	out := make([]jsonvalue.Value, n)
	for i := range out {
		elems := make([]string, r.IntN(6))
		for j := range elems {
			elems[j] = indexElements[r.IntN(len(indexElements))]
		}
		out[i] = decode(t, "["+strings.Join(elems, ", ")+"]")
	}
	return out
}

// For every pair of lists, the three ways the module answers IS SUBSET and
// the left half of == agree: the walk of the left list in its deep_hit over
// the index of the right one; the walk of the right list in deep_ids over the
// idIndex of the left one, which a list shared by the items of a bulk takes;
// and nc.list.compare, which two shared lists take. The walk of CONTAINS ANY
// where a list or an object takes part agrees with nc.list.compare too. A
// pair whose index is too big fails its request, so it is left out.
func TestTheLookupsOfAListComparisonAnswerAsItsWalk(t *testing.T) {
	module := "package p\n\n" +
		"subset_walk if {\n\tcount(input.la) > 0\n\t" + regoDeepAll("input.la", "input.rb") + "\n}\n\n" +
		"subset_ids if {\n\tinput.ids[0] > 0\n\t" + regoIDsFound("input.ra", "input.ids", true) + " == input.ids[0]\n}\n\n" +
		"eq_walk if {\n\t" + regoEqAll("input.lea", "input.ri") + "\n}\n\n" +
		"eq_ids if {\n\t" + regoIDsFound("input.rea", "input.eids", false) + " == input.eids[0]\n}\n\n" +
		"any_walk if {\n\t" + regoDeepAny("input.la", "input.rx") + "\n}\n" +
		deepFunctions + deepIDFunctions
	pq, err := rego.New(rego.Query("x := {k | some k in [\"subset_walk\", \"subset_ids\", \"eq_walk\", \"eq_ids\", \"any_walk\"]; data.p[k]}"),
		rego.Module("p.rego", module)).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("PrepareForEval: %v\n%s", err, module)
	}
	lists := randomLists(t, 60)
	checked := 0
	for _, v := range lists {
		for _, w := range lists {
			la, rb, ra := elementAlts(v, inputNumberValue), elementIndex(w, inputNumberValue, false), elementAlts(w, inputNumberValue)
			ids := subsetIDs(v, inputNumberValue)
			lea, _ := eqElements(v, inputNumberValue)
			rea, ri := eqElements(w, inputNumberValue)
			eids := eqIDs(v, inputNumberValue)
			rx := elementIndex(w, inputNumberValue, true)
			if ids.tooBig() || eids.tooBig() {
				continue
			}
			checked++
			in := ast.NewObject(
				ast.Item(ast.StringTerm("la"), altsTerm(la)), ast.Item(ast.StringTerm("rb"), rb.term()),
				ast.Item(ast.StringTerm("ra"), altsTerm(ra)), ast.Item(ast.StringTerm("ids"), ids.term()),
				ast.Item(ast.StringTerm("lea"), deepsTerm(lea)), ast.Item(ast.StringTerm("ri"), ri.term()),
				ast.Item(ast.StringTerm("rea"), deepsTerm(rea)), ast.Item(ast.StringTerm("eids"), eids.term()),
				ast.Item(ast.StringTerm("rx"), rx.term()))
			rs, err := pq.Eval(context.Background(), rego.EvalParsedInput(in))
			if err != nil {
				t.Fatalf("Eval: %v", err)
			}
			holds := map[string]bool{}
			for _, k := range rs[0].Bindings["x"].([]any) {
				holds[k.(string)] = true
			}
			v, w := jsonvalue.Encode(v), jsonvalue.Encode(w)
			if holds["subset_ids"] != holds["subset_walk"] {
				t.Errorf("%s IS SUBSET %s: %v through the idIndex of the left list, %v through its walk",
					v, w, holds["subset_ids"], holds["subset_walk"])
			}
			compared, err := listCompare(compareSubset, altsTerm(la), rb.term())
			if err != nil {
				t.Fatalf("listCompare(%s, %s): %v", v, w, err)
			}
			if compared != holds["subset_walk"] {
				t.Errorf("%s IS SUBSET %s: %v through nc.list.compare, %v through the walk", v, w, compared,
					holds["subset_walk"])
			}
			if holds["eq_ids"] != holds["eq_walk"] {
				t.Errorf("each element of %s equals one of %s: %v through the idIndex, %v through the walk",
					v, w, holds["eq_ids"], holds["eq_walk"])
			}
			for _, c := range []struct {
				kind, walk string
				x, y       *ast.Term
			}{
				{compareEq, "eq_walk", deepsTerm(lea), ri.term()},
				{compareDeepAny, "any_walk", altsTerm(la), rx.term()},
			} {
				compared, err := listCompare(c.kind, c.x, c.y)
				if err != nil {
					t.Fatalf("listCompare(%s, %s, %s): %v", c.kind, v, w, err)
				}
				if compared != holds[c.walk] {
					t.Errorf("nc.list.compare(%q) over %s and %s = %v, while its walk gives %v", c.kind, v, w, compared, holds[c.walk])
				}
			}
		}
	}
	if checked < len(lists)*len(lists)/2 {
		t.Errorf("checked %d pairs of %d lists, want at least half of the pairs", checked, len(lists))
	}
}

// tooBig reports whether ix has a shape over the bound of a lookup
// ([idIndex.overShape]).
func (ix *idIndex) tooBig() bool {
	_, over := ix.overShape()
	return over
}
