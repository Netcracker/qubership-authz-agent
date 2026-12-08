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

package snapshot

import (
	"net/http"
	"testing"
)

// A GENERAL answer whose values repeat one list, such as [["x"], ["x"]], is
// the GENERAL list of that list's values, as any answer of several values
// is: == with the PIP on the left ends the rule rather than compare the
// list's text, while IN reads its elements, and == and CONTAINS with the PIP
// on the right compare a list of one value and end the rule for a longer
// one. The outcomes are the specification's (engine.general_body_state).
func TestAGeneralAnswerThatRepeatsOneListIsAGeneralList(t *testing.T) {
	denied := Result{Reason: ReasonDenied}
	for _, tc := range []struct {
		condition, body string
		want            Result
		// wantFilter is empty where the condition reads the resource, whose
		// filter is not one answer for every row
		wantFilter string
	}{
		{"subject.g == '[x]'", `[["x"], ["x"]]`, Result{Allowed: true}, allow},
		{"subject.g == '[x, y]'", `[["x", "y"], ["x", "y"]]`, Result{Allowed: true}, allow},
		{"'x' IN subject.g", `[["x"], ["x"]]`, denied, deny},
		{"'[x]' == subject.g", `[["x"], ["x"]]`, denied, deny},
		{"'x' IN subject.g", `[[], []]`, Result{Allowed: true}, allow},
		{"resource.a CONTAINS subject.g", `[["y"], ["y"]]`, denied, ""},
		{"resource.a CONTAINS subject.g", `[["z"], ["z"]]`, Result{Allowed: true}, ""},
		{"resource.a NOT CONTAINS subject.g", `[["z"], ["z"]]`, denied, ""},
		{"resource.a NOT CONTAINS subject.g", `["y", "z"]`, Result{Allowed: true}, ""},
	} {
		t.Run(tc.condition+" over "+tc.body, func(t *testing.T) {
			srv, _ := pipServer(t, http.StatusOK, tc.body)
			r := pipRegistry(t)
			load(t, r, generalPIP(srv.URL, ""), denyBesideAllow("DENY_OVERRIDES", tc.condition))
			if got := decide(t, r, readDoc(t, "a", "y", 1)); got[0] != tc.want {
				t.Errorf("Decide(%s, PIP answers %s) = %+v, want %+v", tc.condition, tc.body, got[0], tc.want)
			}
			if got := filterOf(t, r, "a", "read"); tc.wantFilter != "" && got != tc.wantFilter {
				t.Errorf("Filter(%s, PIP answers %s) = %s, want %s", tc.condition, tc.body, got, tc.wantFilter)
			}
		})
	}
}

// A SINGLE_ODD list on the left of CONTAINS, such as [true], is compared
// with a GENERAL list of one value on the right, where a longer list ends the
// rule; a null element of the odd list fails the PIP before the length of
// the right is read. The outcomes are the specification's.
func TestASingleOddListContainsAGeneralListOfOneValue(t *testing.T) {
	denied := Result{Reason: ReasonDenied}
	for _, tc := range []struct {
		condition, h, g string
		want            Result
		wantFilter      string
	}{
		{"subject.h CONTAINS subject.g", `[true]`, `[[true], [true]]`, denied, deny},
		{"subject.h CONTAINS subject.g", `[true]`, `[["x"], ["x"]]`, Result{Allowed: true}, allow},
		{"subject.h NOT CONTAINS subject.g", `[true]`, `[["x"], ["x"]]`, denied, deny},
		{"subject.h NOT CONTAINS subject.g", `[true]`, `["a", "b"]`, Result{Allowed: true}, allow},
		{"subject.h NOT CONTAINS subject.g", `[null]`, `[["x"], ["x"]]`, Result{Reason: ReasonUnknown}, deny},
	} {
		t.Run(tc.condition+" over "+tc.h+" and "+tc.g, func(t *testing.T) {
			g, _ := pipServer(t, http.StatusOK, tc.g)
			h, _ := pipServer(t, http.StatusOK, tc.h)
			r := pipRegistry(t)
			load(t, r, generalPIP(g.URL, "")+`, {"tenantId": "a", "name": "subject.h", "pipType": "GENERAL",
				"url": "`+h.URL+`", "httpMethod": "GET"}`, denyBesideAllow("DENY_OVERRIDES", tc.condition))
			if got := decide(t, r, readDoc(t, "a", "y", 1)); got[0] != tc.want {
				t.Errorf("Decide(%s, h = %s, g = %s) = %+v, want %+v", tc.condition, tc.h, tc.g, got[0], tc.want)
			}
			if got := filterOf(t, r, "a", "read"); got != tc.wantFilter {
				t.Errorf("Filter(%s, h = %s, g = %s) = %s, want %s", tc.condition, tc.h, tc.g, got, tc.wantFilter)
			}
		})
	}
}
