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
	"testing"
)

const (
	claimsRoleV      = `{"sub": "u1", "realm_access": {"roles": ["v"]}}`
	claimsEmptyRoles = `{"sub": "u1", "realm_access": {"roles": []}}`
	claimsNullRoles  = `{"sub": "u1", "realm_access": {"roles": null}}`
	claimsNoRoles    = `{"sub": "u1"}`
)

// answerBesideAllow is the answer to a request for a resource whose attribute
// a is value, which can go on with further members of the resource, where an ALLOW rule of condition stands beside an ALLOW rule
// that always holds. Such a policy denies only where condition is a failed
// value (ADR-0098 R11), whether condition would be true or false.
func answerBesideAllow(t *testing.T, mode, condition, value, claims string) string {
	t.Helper()
	m := inappLoad(t, []string{inappSet("s", "true", inappDUP, inappPolicy("p", "true", inappDUP,
		inappRule("all", "true", "true", "ALLOW"), inappRule("r", "true", condition, "ALLOW")))})
	r := inappRequest{claims: claims, items: []Body{inappItem(t, "read", `{"id": "i1", "a": `+value+`}`)}}
	return m.answer(t, mode, r).answers[0]
}

const (
	answerAllow  = "allow"
	answerFailed = "unknown, sources []"
)

func TestANullBesideOtherElementsFailsASearchInAListOfTheResource(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ condition, value, claims, want string }{
		{"resource.a CONTAINS 'v'", `["v", null]`, claimsRoleV, answerFailed},
		{"resource.a CONTAINS 'v'", `[null, "w"]`, claimsRoleV, answerFailed},
		{"resource.a CONTAINS 'v'", `["v", "w"]`, claimsRoleV, answerAllow},
		{"resource.a NOT CONTAINS 'v'", `["v", null]`, claimsRoleV, answerFailed},
		{"resource.a NOT CONTAINS 'v'", `["v", "w"]`, claimsRoleV, answerAllow},
		{"resource.a CONTAINS ANY 'v', 'x'", `["v", null]`, claimsRoleV, answerFailed},
		{"resource.a CONTAINS ANY 'v', 'x'", `["v", "w"]`, claimsRoleV, answerAllow},
		{"resource.a NOT CONTAINS ANY 'v', 'x'", `["v", null]`, claimsRoleV, answerFailed},
		{"resource.a NOT CONTAINS ANY 'v', 'x'", `["v", "w"]`, claimsRoleV, answerAllow},
		{"resource.a CONTAINS ANY subject.roles", `["v", null]`, claimsRoleV, answerFailed},
		{"resource.a CONTAINS ANY resource.b", `["v", null], "b": ["v"]`, claimsRoleV, answerFailed},
		{"resource.a CONTAINS ANY resource.b", `["v", null], "b": ["v", null]`, claimsRoleV, answerAllow},
		{"'v' IN resource.a", `["v", null]`, claimsRoleV, answerFailed},
		{"'v' IN resource.a", `["v", "w"]`, claimsRoleV, answerAllow},
		{"'v' NOT IN resource.a", `["v", null]`, claimsRoleV, answerFailed},
		{"'v' NOT IN resource.a", `["v", "w"]`, claimsRoleV, answerAllow},
		{"resource.a IS SUBSET 'v', 'x'", `["v", null]`, claimsRoleV, answerAllow},
		{"resource.a IS NOT SUBSET 'v', 'x'", `["v", null]`, claimsRoleV, answerAllow},
	} {
		t.Run(fmt.Sprintf("%s, a = %s, claims %s", tc.condition, tc.value, tc.claims), func(t *testing.T) {
			t.Parallel()
			for _, mode := range []string{inappCheck, inappBulk} {
				if got := answerBesideAllow(t, mode, tc.condition, tc.value, tc.claims); got != tc.want {
					t.Errorf("%s = %s, want %s", mode, got, tc.want)
				}
			}
			// only some values of a fail the comparison, so the filter does not deny
			want := "{Result:" + FilterAllow + " Text:map[] Custom:<nil> Reason: Unknown:0}"
			if got := answerBesideAllow(t, inappFilter, tc.condition, tc.value, tc.claims); got != want {
				t.Errorf("filter = %s, want %s", got, want)
			}
		})
	}
}

func TestMissingRolesFailContainsAnyOnItsRightAlone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ condition, value, claims, want string }{
		{"resource.a CONTAINS ANY subject.roles", `["v"]`, claimsNoRoles, answerFailed},
		{"resource.a CONTAINS ANY subject.roles", `["v"]`, claimsNullRoles, answerFailed},
		{"resource.a CONTAINS ANY subject.roles", `["v"]`, claimsEmptyRoles, answerAllow},
		{"resource.a NOT CONTAINS ANY subject.roles", `["v"]`, claimsNoRoles, answerFailed},
		{"resource.a NOT CONTAINS ANY subject.roles", `["v"]`, claimsNullRoles, answerFailed},
		{"resource.a NOT CONTAINS ANY subject.roles", `["v"]`, claimsEmptyRoles, answerAllow},
		{"resource.a IS SUBSET subject.roles", `["v"]`, claimsNoRoles, answerAllow},
		{"resource.a IS NOT SUBSET subject.roles", `["v"]`, claimsNoRoles, answerAllow},
		{"resource.a IN subject.roles", `"v"`, claimsNoRoles, answerAllow},
		{"resource.a NOT IN subject.roles", `"v"`, claimsNoRoles, answerAllow},
	} {
		t.Run(fmt.Sprintf("%s, a = %s, claims %s", tc.condition, tc.value, tc.claims), func(t *testing.T) {
			t.Parallel()
			for _, mode := range []string{inappCheck, inappBulk} {
				if got := answerBesideAllow(t, mode, tc.condition, tc.value, tc.claims); got != tc.want {
					t.Errorf("%s = %s, want %s", mode, got, tc.want)
				}
			}
		})
	}
}
