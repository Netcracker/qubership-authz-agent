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
	"fmt"
	"maps"
	"slices"
	"testing"
)

// nullPIPs are the PIPs of [TestANullOperandFailsOnlyByTheTableOfADR0098]
// beside those of operandPIPs, whose HEADER and TOKEN PIPs find nothing for a
// subject without the header and the claim.
const nullPIPs = `,
	{"tenantId": "a", "name": "subject.filterednone", "pipType": "FILTERED", "url": "http://pip/none"},
	{"tenantId": "a", "name": "subject.tokenempties", "pipType": "TOKEN", "claim": "empties"},
	{"tenantId": "a", "name": "subject.empties", "pipType": "GENERAL", "url": "http://pip/empties", "httpMethod": "GET"}`

const (
	claimsNoLists    = `{"sub": "u1", "empties": [[], []]}`
	claimsEmptyScope = `{"sub": "u1", "scope": ""}`
	claimsNullLists  = `{"sub": "u1", "scope": null, "realm_access": {"roles": null}}`
	claimsNullToken  = `{"sub": "u1", "operand": null}`
	claimsNoRoles    = `{"sub": "u1", "realm_access": {"roles": []}}`
)

// Each row holds the outcome of the positive form over a check. The negated
// form is unknown with it, and the reverse of it otherwise; filter is the
// answer of check/filter to the positive form, where it differs from what the
// check gives.
func TestANullOperandFailsOnlyByTheTableOfADR0098(t *testing.T) {
	const row = `{"text": "x", "list": ["x", "5"], "empty": [], "null": null}`
	negated := map[string]string{"IN": "NOT IN", "CONTAINS": "NOT CONTAINS", "CONTAINS ANY": "NOT CONTAINS ANY",
		"IS EMPTY": "IS NOT EMPTY"}
	for _, tc := range []struct{ claims, left, op, right, want, filter string }{
		{claimsNoLists, "resource.null", "CONTAINS", "'x'", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "resource.text", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "resource.empty", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "subject.id", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "subject.wholefive", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "subject.roles", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "resource.null", "F", "T or U"},
		{claimsNoLists, "resource.null", "CONTAINS", "subject.name", "F", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "subject.serviceAccount", "F", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "subject.none", "F", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "subject.filterednone", "F", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "subject.emptylist", "F", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "subject.header", "F", ""},
		{claimsNoLists, "resource.null", "CONTAINS", "subject.token", "F", ""},
		{claimsNoLists, "subject.serviceAccount", "CONTAINS", "subject.id", "U", ""},
		{claimsNoLists, "subject.serviceAccount", "CONTAINS", "subject.none", "F", ""},
		{claimsNoLists, "subject.name", "CONTAINS", "'x'", "F", ""},
		{claimsNoLists, "subject.none", "CONTAINS", "'x'", "F", ""},

		{claimsNoLists, "'x'", "IN", "resource.null", "U", ""},
		{claimsNoLists, "resource.text", "IN", "resource.null", "U", ""},
		{claimsNoLists, "resource.empty", "IN", "resource.null", "U", ""},
		{claimsNoLists, "resource.empty", "IN", "subject.serviceAccount", "U", ""},
		{claimsNoLists, "subject.id", "IN", "resource.null", "U", ""},
		{claimsNoLists, "subject.roles", "IN", "resource.null", "U", ""},
		{claimsNoLists, "resource.null", "IN", "resource.null", "F", "T or U"},
		{claimsNoLists, "subject.name", "IN", "resource.null", "F", ""},
		{claimsNoLists, "subject.serviceAccount", "IN", "resource.null", "F", ""},
		{claimsNoLists, "subject.none", "IN", "resource.null", "F", ""},
		{claimsNoLists, "subject.filterednone", "IN", "resource.null", "F", ""},
		{claimsNoLists, "subject.emptylist", "IN", "resource.null", "F", ""},
		{claimsNoLists, "subject.header", "IN", "resource.null", "F", ""},
		{claimsNoLists, "subject.token", "IN", "resource.null", "F", ""},
		{claimsNoLists, "subject.id", "IN", "subject.serviceAccount", "U", ""},
		{claimsNoLists, "subject.emptylist", "IN", "subject.serviceAccount", "F", ""},
		{claimsNoLists, "resource.text", "IN", "subject.name", "F", ""},
		{claimsNoLists, "resource.text", "IN", "subject.none", "F", ""},

		{claimsNoLists, "resource.null", "CONTAINS ANY", "'x', 'y'", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "resource.list", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "subject.strings", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "subject.name", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "resource.null", "F", "T or U"},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "subject.serviceAccount", "F", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "resource.empty", "F", "T or U"},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "subject.emptylist", "F", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "subject.header", "F", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "subject.token", "F", ""},
		{claimsNullToken, "resource.null", "CONTAINS ANY", "subject.token", "F", ""},
		{claimsNoRoles, "resource.null", "CONTAINS ANY", "subject.roles", "F", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "subject.tokenempties", "F", "T or U"},
		{claimsNoLists, "subject.serviceAccount", "CONTAINS ANY", "subject.strings", "U", ""},
		{claimsNoLists, "subject.serviceAccount", "CONTAINS ANY", "subject.emptylist", "F", ""},

		{claimsNoLists, "resource.list", "CONTAINS ANY", "subject.none", "U", ""},
		{claimsNoLists, "resource.empty", "CONTAINS ANY", "subject.none", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "subject.none", "U", ""},
		{claimsNoLists, "subject.none", "CONTAINS ANY", "subject.none", "U", ""},
		{claimsNoLists, "subject.emptylist", "CONTAINS ANY", "subject.none", "U", ""},
		{claimsNoLists, "subject.emptylist", "CONTAINS ANY", "subject.filterednone", "U", ""},
		{claimsNoLists, "subject.name", "CONTAINS ANY", "subject.none", "U", ""},
		{claimsNoLists, "resource.list", "CONTAINS ANY", "subject.roles", "U", ""},
		{claimsNoLists, "resource.empty", "CONTAINS ANY", "subject.roles", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "subject.roles", "U", ""},
		{claimsNoLists, "subject.emptylist", "CONTAINS ANY", "subject.roles", "U", ""},
		{claimsNoLists, "subject.empties", "CONTAINS ANY", "subject.roles", "U", ""},
		{claimsNoLists, "subject.tokenempties", "CONTAINS ANY", "subject.roles", "U", ""},
		{claimsNoLists, "resource.list", "CONTAINS ANY", "subject.scopes", "U", ""},
		{claimsNoLists, "resource.empty", "CONTAINS ANY", "subject.scopes", "U", ""},
		{claimsNoLists, "resource.null", "CONTAINS ANY", "subject.scopes", "U", ""},
		{claimsEmptyScope, "subject.emptylist", "CONTAINS ANY", "subject.scopes", "U", ""},
		{claimsNullLists, "subject.emptylist", "CONTAINS ANY", "subject.scopes", "U", ""},
		{claimsNullLists, "subject.emptylist", "CONTAINS ANY", "subject.roles", "U", ""},
		{claimsNoRoles, "resource.list", "CONTAINS ANY", "subject.roles", "F", ""},

		{claimsNoLists, "subject.roles", "IS EMPTY", "", "U", ""},
		{claimsNoLists, "subject.scopes", "IS EMPTY", "", "U", ""},
		{claimsEmptyScope, "subject.scopes", "IS EMPTY", "", "U", ""},
		{claimsNullLists, "subject.scopes", "IS EMPTY", "", "U", ""},
		{claimsNullLists, "subject.roles", "IS EMPTY", "", "U", ""},
		{claimsNoRoles, "subject.roles", "IS EMPTY", "", "T", ""},
		{claimsNoLists, "subject.tokenempties", "IS EMPTY", "", "T", ""},
	} {
		not := map[string]string{"T": "F", "F": "T", "U": "U"}[tc.want]
		for _, form := range []struct{ op, want string }{{tc.op, tc.want}, {negated[tc.op], not}} {
			c := comparison{operand{text: tc.left}, form.op, operand{text: tc.right}}
			t.Run(c.String()+" for "+tc.claims, func(t *testing.T) {
				t.Parallel()
				for _, place := range outcomePlaces {
					want := form.want
					if place.filter && want != "F" {
						want = "T or U"
					}
					if place.filter && tc.filter != "" {
						want = tc.filter
					}
					if got := outcomesInSet(t, &bulkSources{answer: answerOfNulls}, subjectOfClaims(t, tc.claims), row, []comparison{c},
						place.inTarget, place.filter, operandPIPs()+nullPIPs, "")[0]; got != want {
						t.Errorf("%s = %s, want %s", place.name, got, want)
					}
				}
			})
		}
	}
}

func answerOfNulls(path, body string) (int, string) {
	if path == "/empties" {
		return 200, `[[], []]`
	}
	return answerOfOperand(path, body)
}

func TestAResourceThatIsNullIsAbsentWithItsAttributes(t *testing.T) {
	// %s is the resource or an attribute of it
	outcomes := map[string][]string{
		"T": {"%s IS NULL"},
		"F": {"%s IS NOT NULL", "%s == 'x'", "%s != 'x'", "%s < 5", "%s IS EMPTY", "%s IS NOT EMPTY", "%s IN 'x', 'y'",
			"%s NOT IN 'x', 'y'", "%s CONTAINS 'x'", "%s NOT CONTAINS 'x'", "%s CONTAINS ANY 'x', 'y'",
			"%s NOT CONTAINS ANY 'x', 'y'", "%s IS SUBSET 'x', 'y'", "%s IS NOT SUBSET 'x', 'y'", "%s MATCH x*",
			"%s NOT MATCH x*", "%s == null", "%s != null", "'x' IN %s", "'x' NOT IN %s", "'x' != %s",
			"subject.strings NOT CONTAINS %s", "subject.strings IS NOT SUBSET %s",
			"%s != subject.failed", "%s NOT IN subject.failed", "subject.failed NOT CONTAINS %s", "subject.failed != %s",
			"subject.strings != %s"},
	}
	var cs []comparison
	var want []string
	for _, outcome := range slices.Sorted(maps.Keys(outcomes)) {
		for _, text := range outcomes[outcome] {
			for _, read := range []string{"resource", "resource.a"} {
				cs = append(cs, comparison{left: operand{text: fmt.Sprintf(text, read)}})
				want = append(want, outcome)
			}
		}
	}
	for _, place := range outcomePlaces[:2] {
		t.Run(place.name, func(t *testing.T) {
			t.Parallel()
			got := operandOutcomes(t, &bulkSources{answer: answerOfOperand}, subjectOfClaims(t, claimsNoLists), `null`, cs, place.inTarget, false)
			for i, c := range cs {
				if got[i] != want[i] {
					t.Errorf("%s over the resource null = %s, want %s", c, got[i], want[i])
				}
			}
		})
	}
}
