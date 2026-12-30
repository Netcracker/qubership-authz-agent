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
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
)

// A record needs at most one distinct value past the limit to give
// sourceRecord the reason for the refusal. Duplicates do not count.
func TestARecordStopsAtTheFirstDistinctElementPastTheLimit(t *testing.T) {
	for _, source := range []string{"general", "entitlements"} {
		for _, tc := range []struct {
			name                  string
			count, distinct, want int
		}{
			{"a late second value", maxValueElements * 4, 2, 2},
			{"at the limit", maxValueElements, maxValueElements, maxValueElements},
			{"past the limit", maxValueElements * 2, maxValueElements * 2, maxValueElements + 1},
		} {
			t.Run(source+"/"+tc.name, func(t *testing.T) {
				var body strings.Builder
				if source == "entitlements" {
					body.WriteString(`{"entitlements":[{"resourceType":"doc","references":[{"name":"owner","resources":`)
				}
				body.WriteByte('[')
				for i := range tc.count {
					if i > 0 {
						body.WriteByte(',')
					}
					n := max(0, i-(tc.count-tc.distinct))
					if source == "entitlements" {
						fmt.Fprintf(&body, `{"resourceId":%d}`, n)
					} else {
						fmt.Fprint(&body, n)
					}
				}
				body.WriteByte(']')
				if source == "entitlements" {
					body.WriteString(`}]}]}`)
				}
				resp := entAnswer(200, body.String())
				var got Resolved
				if source == "entitlements" {
					got = entResolve(rego.BuiltinContext{}, resp, "doc", []string{"owner"})
				} else {
					var err error
					got, err = pipResolve(rego.BuiltinContext{}, resp, "")
					if err != nil {
						t.Fatal(err)
					}
				}
				vals, _ := got.Value.([]jsonvalue.Value)
				if len(vals) != tc.want || vals[len(vals)-1] != jsonvalue.Number(fmt.Sprint(tc.want-1)) {
					t.Fatalf("%d distinct elements stored, want %d ending in %d", len(vals), tc.want, tc.want-1)
				}
				if tc.distinct > maxValueElements {
					if source == "general" {
						filter, err := readPIPResponse(rego.BuiltinContext{}, resp, nil, 0)
						all, _ := filter.Value.([]jsonvalue.Value)
						if err != nil || len(all) != tc.distinct {
							t.Errorf("filter read %d elements, %v, want all %d", len(all), err, tc.distinct)
						}
					}
					var why string
					sourceRecord((&Ref{}).whole(), got, func() {}, func(r refusal) { why = r.reason })
					if why != regobuiltins.RefusedTooBigValue {
						t.Errorf("reason = %q, want too_big_value", why)
					}
				}
			})
		}
	}
}

func TestTheElementLimitCountsTheValuesAJSONPathSelects(t *testing.T) {
	for _, tc := range []struct {
		rows int
		want string
	}{{maxValueElements, ""}, {maxValueElements + 1, regobuiltins.RefusedTooBigValue}} {
		t.Run(fmt.Sprintf("%d rows", tc.rows), func(t *testing.T) {
			rows := make([]string, tc.rows)
			for i := range rows {
				rows[i] = fmt.Sprintf(`{"id": %d}`, i)
			}
			got, err := pipResolve(rego.BuiltinContext{}, entAnswer(200, `{"a": [`+strings.Join(rows, ",")+`]}`), ".a[*].id")
			if err != nil {
				t.Fatal(err)
			}
			var reason string
			sourceRecord((&Ref{}).whole(), got, func() {}, func(r refusal) { reason = r.reason })
			if reason != tc.want {
				t.Errorf("the refusal of $.a[*].id = %q, want %q", reason, tc.want)
			}
		})
	}
}

func TestPIPResolve_AnAnswerThatIsNotAnObjectIsAnError(t *testing.T) {
	got, err := pipResolve(rego.BuiltinContext{}, ast.StringTerm("a"), "")
	if err == nil {
		t.Errorf(`pipResolve("a") = %+v, nil, want an error`, got)
	}
}

func TestDedupe_ReservesSpaceForDistinctValues(t *testing.T) {
	l := make([]jsonvalue.Value, 4*maxValueElements)
	for i := range l {
		l[i] = jsonvalue.Number("1")
	}
	got := dedupe(l)
	if len(got) != 1 || cap(got) >= maxValueElements {
		t.Errorf("one repeated number kept %d values with capacity %d", len(got), cap(got))
	}
}
