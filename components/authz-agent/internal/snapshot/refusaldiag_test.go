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
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/refusalcases"
)

// Each kind of refusal of one PIP warns once, whichever comes first, and the
// warning names it however long the names before it are.
func TestEachKindOfRefusedValueWarnsOnce(t *testing.T) {
	long := "subject." + strings.Repeat("a", 90)
	const (
		work    = "its jsonPath selection stopped at the work limit"
		dflt    = "its defaultValue holds a string, a member key, or a number of more than 65536 bytes"
		shallow = `{"sub": "u1"}`
	)
	deep := `{"sub": "u1", "secret": ` + refusalcases.Nested(200) + `}`
	for _, key := range []struct{ name, pip, attribute, mapping, place string }{
		{name: "a PIP", pip: "subject.k", attribute: `"${subject.k}"`, place: "${subject.k} in requestAttributes: "},
		{name: "a PIP with a long name", pip: long, attribute: `"${` + long + `}"`,
			place: "${" + long[:64] + "…} in requestAttributes: "},
		{name: "a mapping key", pip: "subject.k", attribute: `"${subject.permissions}"`, mapping: "subject.k",
			place: "${subject.permissions} in requestAttributes: the mapping key subject.k: "},
		{name: "a mapping key with a long name", pip: long, attribute: `"${subject.permissions}"`, mapping: long,
			place: "${subject.permissions} in requestAttributes: the mapping key " + long[:64] + "…: "},
	} {
		for _, order := range [][]string{{shallow, deep}, {deep, shallow}} {
			first := work
			if order[0] == shallow {
				first = dflt
			}
			t.Run(key.name+", first "+first, func(t *testing.T) {
				var log lockedWarnings
				h := &regobuiltins.HTTP{Transport: &bodies{}, Token: func() (string, error) { return "own", nil },
					Log: regobuiltins.NewPIPLog(&log)}
				r := New(Config{HTTP: h}, tab(t), quiet{})
				pips := fmt.Sprintf(`{"tenantId": "t", "name": %q, "pipType": "TOKEN", "claim": "$..secret", "defaultValue": %q},
					{"tenantId": "t", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
					"requestAttributes": {"p": %s}}`, key.pip, strings.Repeat("x", 70000), key.attribute)
				if key.mapping != "" {
					pips += fmt.Sprintf(`, {"tenantId": "t", "name": "subject.permissions", "pipType": "MAPPING",
						"customMapping": {%q: {"r": ["p1"]}}}`, key.mapping)
				}
				load(t, r, pips, set("t", "subject.g CONTAINS 'y'"))

				for range 2 {
					for _, claims := range order {
						req := readDoc(t, "t", "x", 1)
						req.Claims = mustObject(t, claims).(*jsonvalue.Object)
						decide(t, r, req)
					}
				}

				want := []string{
					`PIP "subject.g" of tenant "t": call not made (` + key.place + work + `), so the PIP fails`,
					`PIP "subject.g" of tenant "t": call not made (` + key.place + dflt + `), so the PIP fails`,
				}
				got := log.all()
				slices.Sort(got)
				slices.Sort(want)
				if !slices.Equal(got, want) {
					t.Errorf("warnings = %q, want %q", got, want)
				}
			})
		}
	}
}

// A policy whose target excludes the request leaves the reason of a denial as
// it is, whatever it reads through a defaultValue that a limit refuses, and
// /health lists that default.
func TestAnInapplicablePolicyOverARefusedDefaultKeepsTheReason(t *testing.T) {
	long := listOf(refusalcases.Numbered(10001))
	general := func(attribute string) string {
		return `, {"tenantId": "t", "name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "POST",
			"requestAttributes": {"p": ` + attribute + `}}`
	}
	for _, tc := range []struct{ name, pips, condition string }{
		{"a condition over a TOKEN PIP", fmt.Sprintf(tokenK, "k", long), "subject.k CONTAINS 'y'"},
		{"a condition over a HEADER PIP", fmt.Sprintf(headerH, long), "subject.h == 'y'"},
		{"a condition over a mapping key", fmt.Sprintf(tokenK, "k", long) + mappingK, "subject.permissions CONTAINS 'p1'"},
		{"requestAttributes over a TOKEN PIP", fmt.Sprintf(tokenK, "k", long) + general(`"${subject.k}"`),
			"subject.g CONTAINS 'y'"},
		{"requestAttributes over a HEADER PIP", fmt.Sprintf(headerH, long) + general(`"${subject.h}"`),
			"subject.g CONTAINS 'y'"},
		{"requestAttributes over a mapping key", fmt.Sprintf(tokenK, "k", long) + mappingK + general(`"${subject.permissions}"`),
			"subject.g CONTAINS 'y'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := refusedRegistry(t, &bodies{})
			// subject.z gets no call, since its url takes a subject.id that
			// the request's sub cannot give
			load(t, r, tc.pips+`, {"tenantId": "t", "name": "subject.z", "pipType": "GENERAL", "url": "http://z/${subject.id}"}`,
				set("t", "subject.z CONTAINS 'y'")+", "+otherTypeSet(tc.condition))
			req := readDoc(t, "t", "x", 1)
			req.Claims = mustObject(t, `{"sub": "a/b"}`).(*jsonvalue.Object)

			got := decide(t, r, req)[0].Reason

			if want := "PIP resolution failed: subject.z"; got != want {
				t.Errorf("reason = %q, want %q", got, want)
			}
			if th, _ := tenantHealth(r, "t"); !strings.Contains(fmt.Sprint(th.Failures), "defaultValue holds more than 10000 elements") {
				t.Errorf("/health lists %v, want the refused default", th.Failures)
			}
		})
	}
}

// Where a second set reads the mapping tables, the count of their faults it
// lists stays out of the reason only when a defaultValue that a limit refuses
// is behind every one of them.
func TestTheCountOfMappingFaultsOfASecondSetKeepsTheReason(t *testing.T) {
	long := listOf(refusalcases.Numbered(10001))
	const blankClaim = `, {"tenantId": "t", "name": "subject.b", "pipType": "TOKEN", "claim": " "}`
	for _, tc := range []struct{ name, table, want string }{
		{"every fault is a refused default", `"subject.k": {"r": ["p1"]}`, "PIP resolution failed: subject.z"},
		{"a fault of another kind is among them", `"subject.k": {"r": ["p1"]}, "subject.b": {"r": ["p2"]}`,
			"PIP resolution failed: subject.m, subject.permissions, subject.z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := refusedRegistry(t, &bodies{})
			second := strings.ReplaceAll(otherTypeSet("subject.permissions CONTAINS 'p1'"), "s-other", "s-second")
			load(t, r, fmt.Sprintf(tokenK, "k", long)+blankClaim+
				`, {"tenantId": "t", "name": "subject.m", "pipType": "MAPPING", "customMapping": {`+tc.table+`}}`+
				`, {"tenantId": "t", "name": "subject.z", "pipType": "GENERAL", "url": "http://z/${subject.id}"}`,
				set("t", "subject.z CONTAINS 'y'")+", "+otherTypeSet("subject.permissions CONTAINS 'p1'")+", "+second)
			req := readDoc(t, "t", "x", 1)
			req.Claims = mustObject(t, `{"sub": "a/b"}`).(*jsonvalue.Object)

			got := decide(t, r, req)[0].Reason

			if got != tc.want {
				t.Errorf("reason = %q, want %q", got, tc.want)
			}
		})
	}
}

// A denial that needs a defaultValue over a limit names the source that
// failed for it.
func TestADenialThatNeedsARefusedDefaultNamesItsSource(t *testing.T) {
	long := listOf(refusalcases.Numbered(10001))
	for _, tc := range []struct{ name, pips, condition, want string }{
		{"a condition over a TOKEN PIP", fmt.Sprintf(tokenK, "k", long), "subject.k CONTAINS 'y'", "subject.k"},
		{"a condition over a HEADER PIP", fmt.Sprintf(headerH, long), "subject.h == 'y'", "subject.h"},
		{"a condition over a mapping key", fmt.Sprintf(tokenK, "k", long) + mappingK, "subject.permissions CONTAINS 'p1'",
			"subject.permissions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := refusedRegistry(t, &bodies{})
			load(t, r, tc.pips, set("t", tc.condition))

			got := decide(t, r, readDoc(t, "t", "x", 1))[0].Reason

			if want := "PIP resolution failed: " + tc.want; got != want {
				t.Errorf("reason = %q, want %q", got, want)
			}
		})
	}
}

// otherTypeSet is [set] of tenant t whose target excludes a request for a doc.
func otherTypeSet(condition string) string {
	return strings.NewReplacer("resourceType == 'doc'", "resourceType == 'other'", "s-t", "s-other").
		Replace(set("t", condition))
}
