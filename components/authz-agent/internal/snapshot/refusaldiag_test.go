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
