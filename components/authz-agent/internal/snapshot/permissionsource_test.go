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
	"strings"
	"testing"
)

// Declarations of MAPPING PIPs of tenant a. mappingP1 and mappingP2 declare
// one name with different tables, and otherMapping another name. The user of
// readDoc holds the role R, which each of the tables maps to a permission.
const (
	mappingP1    = `{"tenantId": "a", "name": "subject.m", "pipType": "MAPPING", "customMapping": {"subject.roles": {"R": ["p1"]}}}`
	mappingP2    = `{"tenantId": "a", "name": "subject.m", "pipType": "MAPPING", "customMapping": {"subject.roles": {"R": ["p2"]}}}`
	tokenM       = `{"tenantId": "a", "name": "subject.m", "pipType": "TOKEN", "claim": "m"}`
	twiceTokenT  = `{"tenantId": "a", "name": "subject.t", "pipType": "TOKEN", "claim": "a"}, {"tenantId": "a", "name": "subject.t", "pipType": "TOKEN", "claim": "b"}`
	otherMapping = `{"tenantId": "a", "name": "subject.other", "pipType": "MAPPING", "customMapping": {"subject.roles": {"R": ["p3"]}}}`
)

// allowWhere is a set of tenant a with one ALLOW rule over condition.
func allowWhere(condition string) string { return set("a", condition) }

// denyByTarget is a set of tenant a that allows a doc and holds a policy whose
// DENY rule applies where target holds.
func denyByTarget(target string) string {
	return strings.Replace(denyBesideAllow("DENY_OVERRIDES", ""),
		`"target": "true", "condition": "", "effect": "DENY"`, `"target": "`+target+`", "effect": "DENY"`, 1)
}

// subject.permissions is a failed value where a MAPPING PIP is isolated and
// where the tenant declares none, so a rule that reads it denies whatever its
// effect, on a check, on each item of a bulk request, and on a filter
// (ADR-0098 R11).
func TestPermissionsWithoutAUsableMappingPIPDeny(t *testing.T) {
	allowed := Result{Allowed: true}
	denied := Result{Reason: ReasonDenied}
	for _, pips := range []struct {
		name, pips string
		// failed names the sources of the denial, "" where the
		// declarations give the permission p1 and no other.
		failed string
	}{
		{"one MAPPING PIP", mappingP1, ""},
		{"one MAPPING PIP declared twice identically", mappingP1 + "," + mappingP1, ""},
		{"one MAPPING PIP beside a TOKEN PIP declared twice", mappingP1 + "," + twiceTokenT, ""},
		{"no MAPPING PIP", "", "subject.permissions"},
		{"a MAPPING PIP declared twice", mappingP1 + "," + mappingP2, "subject.m, subject.permissions"},
		{"a name declared as MAPPING and as TOKEN", mappingP1 + "," + tokenM, "subject.m, subject.permissions"},
		{"a name declared as TOKEN and as MAPPING", tokenM + "," + mappingP1, "subject.m, subject.permissions"},
		{"a MAPPING PIP declared twice beside another", mappingP1 + "," + mappingP2 + "," + otherMapping, "subject.m, subject.permissions"},
		{"another beside a MAPPING PIP declared twice", otherMapping + "," + mappingP1 + "," + mappingP2, "subject.m, subject.permissions"},
	} {
		for _, tc := range []struct {
			name, set string
			// withP1 and filterWithP1 are the answers where the subject
			// holds the permission p1.
			withP1       Result
			filterWithP1 string
		}{
			{"a DENY rule under DENY_OVERRIDES", denyBesideAllow("DENY_OVERRIDES", "subject.permissions CONTAINS 'p2'"), allowed, allow},
			{"a DENY rule under PERMIT_OVERRIDES", denyBesideAllow("PERMIT_OVERRIDES", "subject.permissions CONTAINS 'p2'"), allowed, allow},
			{"a DENY rule by its target", denyByTarget("subject.permissions CONTAINS 'p2'"), allowed, allow},
			{"an ALLOW rule over CONTAINS", allowWhere("subject.permissions CONTAINS 'p1'"), allowed, allow},
			{"an ALLOW rule over IS EMPTY", allowWhere("subject.permissions IS EMPTY"), denied, deny},
		} {
			t.Run(pips.name+"/"+tc.name, func(t *testing.T) {
				want, wantFilter := Result{Reason: ReasonUnknown + ": " + pips.failed}, deny
				if pips.failed == "" {
					want, wantFilter = tc.withP1, tc.filterWithP1
				}
				r := pipRegistry(t)
				loadUnchecked(t, r, pips.pips, tc.set)
				one := readDoc(t, "a", "y", 1)
				if got := decide(t, r, one); got[0] != want {
					t.Errorf("check = %+v, want %+v", got[0], want)
				}
				if got := decide(t, r, readDoc(t, "a", "y", 2)); got[0] != want || got[1] != want {
					t.Errorf("bulk = %+v, want %+v for each item", got, want)
				}
				if got := filterOfClaims(t, r, one.Claims, "a", "read"); got != wantFilter {
					t.Errorf("filter = %s, want %s", got, wantFilter)
				}
			})
		}
	}
}

// The health report lists the set that reads subject.permissions and why the
// value fails: the isolated MAPPING PIP by its name, or the missing one.
func TestHealthNamesASetThatReadsPermissionsWithoutAUsableMappingPIP(t *testing.T) {
	const reads = "subject.permissions CONTAINS 'p1'"
	for _, tc := range []struct {
		name, pips string
		pip        string
	}{
		{"no MAPPING PIP", "", "subject.permissions"},
		{"a MAPPING PIP declared twice", mappingP1 + "," + mappingP2, "subject.m"},
		{"a MAPPING PIP declared twice beside another", mappingP1 + "," + mappingP2 + "," + otherMapping, "subject.m"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := pipRegistry(t)
			loadUnchecked(t, r, tc.pips, set("a", reads))
			th, ok := tenantHealth(r, "a")
			if !ok || len(th.Failures) != 1 {
				t.Fatalf("Health().Tenants[a] = %+v (listed %v), want one failure", th, ok)
			}
			if f := th.Failures[0]; f.Set != "s-a" || f.PIP != tc.pip {
				t.Errorf("failure = %+v, want set s-a and pip %s", f, tc.pip)
			}
		})
	}
}
