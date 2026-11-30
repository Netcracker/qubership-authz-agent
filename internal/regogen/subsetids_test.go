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
