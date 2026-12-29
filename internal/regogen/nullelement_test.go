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

// outcomeOf is the outcome of condition for a resource whose attribute a is
// value, which can go on with further members of the resource: T, F, or U for
// a failed value. A DENY rule of condition stands beside an ALLOW rule that
// always holds, so the three outcomes give three answers.
func outcomeOf(t *testing.T, mode, condition, value, claims string) string {
	t.Helper()
	m := inappLoad(t, []string{inappSet("s", "true", inappDO, inappPolicy("p", "true", inappDO,
		inappRule("all", "true", "true", "ALLOW"), inappRule("r", "true", condition, "DENY")))})
	r := inappRequest{claims: claims, items: []Body{inappItem(t, "read", `{"id": "i1", "a": `+value+`}`)}}
	answer := m.answer(t, mode, r).answers[0]
	switch answer {
	case "allow":
		return "F"
	case "deny":
		return "T"
	case "unknown, sources []":
		return "U"
	}
	return answer
}

func TestANullInAListEqualsNoElementAndNoText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ condition, value, claims, want string }{
		{"resource.a CONTAINS 'v'", `["v", null]`, claimsRoleV, "T"},
		{"resource.a CONTAINS 'v'", `[null, "w"]`, claimsRoleV, "F"},
		{"resource.a CONTAINS 'null'", `[null, "w"]`, claimsRoleV, "F"},
		{"resource.a CONTAINS 'null'", `[null, "null"]`, claimsRoleV, "T"},
		{"resource.a NOT CONTAINS 'v'", `["v", null]`, claimsRoleV, "F"},
		{"resource.a NOT CONTAINS 'v'", `["w", null]`, claimsRoleV, "T"},
		{"resource.a NOT CONTAINS 'v'", `[null]`, claimsRoleV, "T"},
		{"resource.a CONTAINS ANY 'null', 'x'", `["v", null]`, claimsRoleV, "F"},
		{"resource.a CONTAINS ANY 'v', 'x'", `["v", null]`, claimsRoleV, "T"},
		{"resource.a NOT CONTAINS ANY 'w', 'x'", `["v", null]`, claimsRoleV, "T"},
		{"resource.a CONTAINS ANY subject.roles", `["v", null]`, claimsRoleV, "T"},
		{"resource.a NOT CONTAINS ANY subject.roles", `["w", null]`, claimsRoleV, "T"},
		{"resource.a CONTAINS ANY resource.b", `["v", null], "b": ["v"]`, claimsRoleV, "T"},
		{"resource.a CONTAINS ANY resource.b", `["v", null], "b": ["w", null]`, claimsRoleV, "F"},
		{"resource.a NOT CONTAINS ANY resource.b", `["v", null], "b": ["w", null]`, claimsRoleV, "T"},
		{"resource.a CONTAINS ANY resource.b", `[null], "b": ["null"]`, claimsRoleV, "F"},
		{"resource.a NOT CONTAINS ANY resource.b", `["v", null], "b": []`, claimsRoleV, "T"},
		{"resource.a CONTAINS resource.b", `["v", null], "b": []`, claimsRoleV, "F"},
		{"resource.a NOT CONTAINS resource.b", `["v", null], "b": []`, claimsRoleV, "T"},
		{"resource.a NOT CONTAINS resource.b", `["v", null], "b": null`, claimsRoleV, "T"},
		{"resource.a NOT CONTAINS subject.roles", `["v", null]`, claimsEmptyRoles, "T"},
		{"'v' IN resource.a", `["v", null]`, claimsRoleV, "T"},
		{"'null' IN resource.a", `["v", null]`, claimsRoleV, "F"},
		{"'w' NOT IN resource.a", `["v", null]`, claimsRoleV, "T"},
		{"resource.b IN resource.a", `["v", null], "b": null`, claimsRoleV, "F"},
		{"resource.b NOT IN resource.a", `["v", null], "b": null`, claimsRoleV, "T"},
		{"resource.a IS SUBSET 'v', 'null'", `["v", null]`, claimsRoleV, "F"},
		{"resource.a IS NOT SUBSET 'v', 'null'", `["v", null]`, claimsRoleV, "T"},
		{"resource.a IS SUBSET resource.b", `["v", null], "b": ["v", null]`, claimsRoleV, "F"},
		{"resource.a IS SUBSET resource.b", `["v"], "b": ["v", null]`, claimsRoleV, "T"},
		{"resource.a IS SUBSET resource.b", `[null], "b": [null]`, claimsRoleV, "F"},
		{"resource.a IS NOT SUBSET resource.b", `[null], "b": [null]`, claimsRoleV, "T"},
		{"resource.a == resource.b", `[null], "b": [null]`, claimsRoleV, "T"},
		{"resource.a != resource.b", `[null], "b": [null]`, claimsRoleV, "F"},
		{"resource.a == resource.b", `["v", null], "b": ["v"]`, claimsRoleV, "F"},
		{"resource.a IS EMPTY", `[null]`, claimsRoleV, "F"},
		{"resource.a IS NOT EMPTY", `[null]`, claimsRoleV, "T"},
		{"resource.a NOT CONTAINS null", `["v", null]`, claimsRoleV, "F"},
	} {
		t.Run(fmt.Sprintf("%s, a = %s, claims %s", tc.condition, tc.value, tc.claims), func(t *testing.T) {
			t.Parallel()
			for _, mode := range []string{inappCheck, inappBulk} {
				if got := outcomeOf(t, mode, tc.condition, tc.value, tc.claims); got != tc.want {
					t.Errorf("%s = %s, want %s", mode, got, tc.want)
				}
			}
		})
	}
}

func TestAnOperandThatIsNullAsAWholeFailsALookupBesideAListWithANull(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ condition, value, want string }{
		{"resource.a CONTAINS 'v'", `null`, "U"},
		{"resource.a CONTAINS resource.b", `null, "b": [null]`, "U"},
		{"resource.a CONTAINS ANY resource.b", `null, "b": [null]`, "U"},
		{"resource.a NOT CONTAINS ANY resource.b", `null, "b": [null]`, "U"},
		{"resource.b IN resource.a", `null, "b": [null]`, "U"},
		{"resource.b NOT IN resource.a", `null, "b": "v"`, "U"},
		{"resource.b IN resource.a", `null, "b": []`, "U"},
		{"resource.b NOT IN resource.a", `null, "b": []`, "U"},
		{"resource.a CONTAINS ANY resource.b", `null, "b": []`, "F"},
		{"resource.a NOT CONTAINS ANY resource.b", `null, "b": []`, "T"},
		{"resource.a CONTAINS ANY resource.b", `null, "b": null`, "F"},
		{"resource.a CONTAINS ANY resource.b", `[null], "b": null`, "F"},
		{"resource.a IN resource.b", `null, "b": [null]`, "F"},
	} {
		t.Run(fmt.Sprintf("%s, a = %s", tc.condition, tc.value), func(t *testing.T) {
			t.Parallel()
			for _, mode := range []string{inappCheck, inappBulk} {
				if got := outcomeOf(t, mode, tc.condition, tc.value, claimsRoleV); got != tc.want {
					t.Errorf("%s = %s, want %s", mode, got, tc.want)
				}
			}
		})
	}
}

func TestMissingRolesOrScopesFailContainsAnyOnItsRightAlone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ condition, value, claims, want string }{
		{"resource.a CONTAINS ANY subject.roles", `["v"]`, claimsNoRoles, "U"},
		{"resource.a CONTAINS ANY subject.roles", `["v"]`, claimsNullRoles, "U"},
		{"resource.a CONTAINS ANY subject.roles", `["v"]`, claimsEmptyRoles, "F"},
		{"resource.a NOT CONTAINS ANY subject.roles", `["v"]`, claimsNoRoles, "U"},
		{"resource.a NOT CONTAINS ANY subject.roles", `["v"]`, claimsNullRoles, "U"},
		{"resource.a NOT CONTAINS ANY subject.roles", `["v"]`, claimsEmptyRoles, "T"},
		{"resource.a CONTAINS ANY subject.roles", `[]`, claimsNoRoles, "U"},
		{"resource.a NOT CONTAINS ANY subject.roles", `null`, claimsNoRoles, "U"},
		{"resource.a CONTAINS ANY subject.scopes", `["v"]`, claimsNoRoles, "U"},
		{"resource.a NOT CONTAINS ANY subject.scopes", `[]`, claimsNoRoles, "U"},
		{"resource.a NOT IN subject.scopes", `"v"`, claimsNoRoles, "T"},
		{"resource.a IS SUBSET subject.roles", `["v"]`, claimsNoRoles, "F"},
		{"resource.a IS NOT SUBSET subject.roles", `["v"]`, claimsNoRoles, "T"},
		{"resource.a IN subject.roles", `"v"`, claimsNoRoles, "F"},
		{"resource.a NOT IN subject.roles", `"v"`, claimsNoRoles, "T"},
	} {
		t.Run(fmt.Sprintf("%s, a = %s, claims %s", tc.condition, tc.value, tc.claims), func(t *testing.T) {
			t.Parallel()
			for _, mode := range []string{inappCheck, inappBulk} {
				if got := outcomeOf(t, mode, tc.condition, tc.value, tc.claims); got != tc.want {
					t.Errorf("%s = %s, want %s", mode, got, tc.want)
				}
			}
		})
	}
}

// ADR-0098 lists what a null operand fails, and of the attributes of the
// subject only the service account is there.
func TestANullAttributeOfTheSubjectFailsALookupOnlyWhereItIsTheServiceAccount(t *testing.T) {
	t.Parallel()
	const anonymous = `{"realm_access": {"roles": ["v"]}}`
	for _, tc := range []struct{ condition, want string }{
		{"subject.id IS NULL", "T"},
		{"subject.id CONTAINS 'v'", "F"},
		{"subject.id NOT CONTAINS 'v'", "T"},
		{"subject.id NOT CONTAINS ANY 'v', 'w'", "T"},
		{"resource.a NOT IN subject.id", "T"},
		{"subject.name IS NULL", "T"},
		{"subject.name CONTAINS 'v'", "F"},
		{"subject.name NOT CONTAINS 'v'", "T"},
		{"subject.name NOT CONTAINS ANY 'v', 'w'", "T"},
		{"resource.a NOT IN subject.name", "T"},
		{"subject.serviceAccount IS NULL", "T"},
		{"subject.serviceAccount CONTAINS 'v'", "U"},
		{"subject.serviceAccount NOT CONTAINS 'v'", "U"},
		{"subject.serviceAccount NOT CONTAINS ANY 'v', 'w'", "U"},
		{"resource.a NOT IN subject.serviceAccount", "U"},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			t.Parallel()
			for _, mode := range []string{inappCheck, inappBulk} {
				if got := outcomeOf(t, mode, tc.condition, `"v"`, anonymous); got != tc.want {
					t.Errorf("%s = %s, want %s", mode, got, tc.want)
				}
			}
		})
	}
}
