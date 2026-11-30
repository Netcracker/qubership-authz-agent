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
	"testing"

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

// A shared list whose elements have one shape and numeric strings at
// differing positions makes a group per set of positions. The index stops
// adding groups to a shape once a lookup there would read more than
// maxLookup, so building it stays linear in the list, and the request that
// holds the list fails as too big.
func TestTheIndexOfASharedListStopsGrowingAShapePastTheLookupLimit(t *testing.T) {
	const width, n = 14, 2048
	var items []jsonvalue.Value
	for i := range n {
		var e []jsonvalue.Value
		for j := range width {
			if i>>j&1 == 1 {
				e = append(e, "1")
			} else {
				e = append(e, jsonvalue.Number("1"))
			}
		}
		items = append(items, e)
	}
	ix := eqIDs(items, inputNumberValue)
	if !ix.tooBig() {
		t.Fatalf("eqIDs of %d lists with differing numeric-string positions: tooBig() = false, want true", n)
	}
	for shape, gs := range ix.shapes {
		if len(gs) > maxLookup+1 {
			t.Errorf("shape %q holds %d groups, want at most %d", shape, len(gs), maxLookup+1)
		}
	}
}

// Lists that differ and share a structure text are filed under one entry of
// that text with a number each, and a lookup of the text reads its group and
// every number: the index of maxLookup such lists is too big, and of one
// fewer is not.
func TestTheIndexOfASharedListCountsTheNumbersAnAliasReturns(t *testing.T) {
	// the partitions of "a,b,c,d,e": each is a list whose structure text is
	// [a, b, c, d, e] once its parts are joined with ", "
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
	for _, tc := range []struct {
		n    int
		want bool
	}{{maxLookup - 1, false}, {maxLookup, true}} {
		if got := subsetIDs(lists[:tc.n], inputNumberValue).tooBig(); got != tc.want {
			t.Errorf("subsetIDs of %d lists sharing a structure text: tooBig() = %v, want %v", tc.n, got, tc.want)
		}
	}
}
