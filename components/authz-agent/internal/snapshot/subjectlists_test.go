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
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// loadListsOf loads cs with a subject per element of lists: the roles,
// permissions, and entitlements of the type pair of subject i hold lists[i],
// the elements of a JSON list, and its scopes, which are texts, hold them
// without their quotation marks. The PIP subject.scalar gives the first
// element alone.
func loadListsOf(t *testing.T, lists []string, cs []comparison, inTarget bool) (comparisonSet, []Subject) {
	t.Helper()
	granted, scalars, permissions := map[string]string{}, map[string]string{}, []string{}
	var subjects []Subject
	for i, values := range lists {
		id := "u" + strconv.Itoa(i)
		first, _, _ := strings.Cut(values, ", ")
		granted[id], scalars[id] = grantOf(values), `{"k": `+first+`}`
		permissions = append(permissions, fmt.Sprintf(`%q: [%s]`, id, values))
		scopes := strings.NewReplacer(`"`, "", ",", "").Replace(values)
		subjects = append(subjects, subjectOfClaims(t, fmt.Sprintf(
			`{"sub": %q, "scope": %q, "realm_access": {"roles": [%s]}, "token": ["x", "5"]}`, id, scopes, values)))
	}
	answer := func(path, _ string) (int, string) {
		bodies := scalars
		if strings.HasPrefix(path, "/ent/") {
			bodies = granted
		}
		if body, ok := bodies[path[strings.LastIndex(path, "/")+1:]]; ok {
			return http.StatusOK, body
		}
		return answerOfOperand(path, "")
	}
	return loadComparisons(t, &bulkSources{answer: answer}, cs, inTarget, !inTarget, `
		{"tenantId": "a", "name": "subject.scalar", "pipType": "GENERAL", "url": "http://pip/scalar/${subject.id}", "httpMethod": "GET", "type": "JSON", "jsonPath": "$.k"},
		{"tenantId": "a", "name": "subject.strings", "pipType": "GENERAL", "url": "http://pip/strings", "httpMethod": "GET"},
		{"tenantId": "a", "name": "subject.string", "pipType": "GENERAL", "url": "http://pip/string", "httpMethod": "GET"},
		{"tenantId": "a", "name": "subject.failed", "pipType": "GENERAL", "url": "http://pip/failed", "httpMethod": "GET"},
		{"tenantId": "a", "name": "subject.none", "pipType": "GENERAL", "url": "http://pip/none", "httpMethod": "GET"},
		{"tenantId": "a", "name": "subject.oddobject", "pipType": "GENERAL", "url": "http://pip/oddobject", "httpMethod": "GET"},
		{"tenantId": "a", "name": "subject.token", "pipType": "TOKEN", "claim": "token"},
		{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.id": {`+strings.Join(permissions, ",")+`}}}`, ""), subjects
}

// outcomesOver returns the outcome of each comparison for one subject of
// [loadListsOf], whose lists hold values.
func outcomesOver(t *testing.T, values, row string, cs []comparison, inTarget, filter bool) []string {
	t.Helper()
	set, subjects := loadListsOf(t, []string{values}, cs, inTarget)
	if filter {
		return set.filtered(t, subjects[0])
	}
	return set.checked(t, subjects[0], row)
}

var outcomePlaces = []struct {
	name             string
	inTarget, filter bool
}{{"condition", false, false}, {"target", true, false}, {"filter", false, true}}

// The PIP subject.scalar gives the one value itself, so its comparison gives the
// outcome that the list of the subject has to give.
func TestContainsReadsTheOneValueOfAListOfTheSubjectAsThatValue(t *testing.T) {
	const row = `{"text": "x", "five": 5, "yes": true, "list": ["x", 5, true, "{k=v}"], "others": ["w"], "nulls": ["x", null],
		"onlynull": [null], "null": null, "empty": [], "object": {"k": "v"}, "objects": [{"k": "v"}], "nested": [["x"]], "blank": ""}`
	lefts := []string{"resource.text", "resource.five", "resource.yes", "resource.list", "resource.others", "resource.nulls",
		"resource.onlynull", "resource.null", "resource.empty", "resource.object", "resource.objects", "resource.nested",
		"resource.blank", "resource.absent", "resource", "subject.id", "subject.string", "subject.strings", "subject.failed",
		"subject.none", "subject.oddobject", "subject.token", "subject.nosuch"}
	rights := append([]operand{{text: "subject.scalar"}}, subjectLists...)
	var cs []comparison
	for _, left := range lefts {
		for _, op := range []string{"CONTAINS", "NOT CONTAINS"} {
			for _, right := range rights {
				cs = append(cs, comparison{operand{text: left}, op, right})
			}
		}
	}
	var lists []string
	for _, value := range []string{`"x"`, `"{k=v}"`, `"5"`, `5`, `true`} {
		lists = append(lists, value, value+", "+value)
	}
	for _, inTarget := range []bool{false, true} {
		set, subjects := loadListsOf(t, lists, cs, inTarget)
		for _, place := range outcomePlaces {
			if place.inTarget != inTarget {
				continue
			}
			for i, values := range lists {
				t.Run("["+values+"]/"+place.name, func(t *testing.T) {
					t.Parallel()
					var got []string
					if place.filter {
						got = set.filtered(t, subjects[i])
					} else {
						got = set.checked(t, subjects[i], row)
					}
					for j, c := range cs {
						if !strings.HasPrefix(values, `"`) && slices.Contains(subjectLists[:2], c.right) {
							continue // a role and a scope are texts
						}
						if want := got[j-j%len(rights)]; got[j] != want {
							t.Errorf("%s = %s, want %s as beside the value alone", c, got[j], want)
						}
					}
				})
			}
		}
	}
}

func TestAnObjectContainsTheOneRoleThatIsItsText(t *testing.T) {
	for _, values := range []string{`"{k=v}"`, `"{k=v}", "{k=v}"`} {
		for _, tc := range []struct{ op, want string }{{"CONTAINS", "T"}, {"NOT CONTAINS", "F"}} {
			for _, list := range subjectLists {
				c := comparison{operand{text: "resource.object"}, tc.op, list}
				if got := outcomesOver(t, values, `{"object": {"k": "v"}}`, []comparison{c}, false, false)[0]; got != tc.want {
					t.Errorf("%s with the values [%s] = %s, want %s", c, values, got, tc.want)
				}
			}
		}
	}
}

func TestEqualityReadsAListOfTheSubjectAsAListOnEitherSide(t *testing.T) {
	const row = `{"same": ["x", "5"], "swapped": ["5", "x"], "part": ["x"], "more": ["x", "5", "y"], "empty": [], "null": null, "text": "x"}`
	for _, tc := range []struct{ other, values, want, filter string }{
		{"resource.same", `"x", "5"`, "T", "T or U"},
		{"resource.swapped", `"x", "5"`, "T", "T or U"},
		{"resource.part", `"x", "5"`, "F", "T or U"},
		{"resource.more", `"x", "5"`, "F", "T or U"},
		{"resource.empty", `"x", "5"`, "F", "T or U"},
		{"resource.null", `"x", "5"`, "F", "T or U"},
		{"resource.text", `"x", "5"`, "F", "T or U"},
		{"resource.part", `"x", "x"`, "T", "T or U"},
		{"subject.roles", `"x", "5"`, "T", "T or U"},
		{"subject.permissions", `"x", "5"`, "T", "T or U"},
		{"subject.strings", `"x", "5"`, "F", "F"},
	} {
		for _, list := range subjectLists {
			other := operand{text: tc.other}
			not := map[string]string{"T": "F", "F": "T"}[tc.want]
			if tc.other == "subject.strings" {
				not = "F" // several values of a PIP make both forms false (ADR-0083 R16)
			}
			for _, o := range []struct{ op, want string }{{"==", tc.want}, {"!=", not}} {
				for _, c := range []comparison{{list, o.op, other}, {other, o.op, list}} {
					t.Run(c.String()+" of ["+tc.values+"]", func(t *testing.T) {
						t.Parallel()
						for _, place := range outcomePlaces {
							want := o.want
							if place.filter {
								want = tc.filter
								if strings.HasPrefix(tc.other, "subject.") && o.want == "F" {
									want = "F"
								}
							}
							if got := outcomesOver(t, tc.values, row, []comparison{c}, place.inTarget, place.filter)[0]; got != want {
								t.Errorf("%s = %s, want %s", place.name, got, want)
							}
						}
					})
				}
			}
		}
	}
}

// A number and a boolean are two values, so CONTAINS reads the list as several
// values and is false, whichever of them a source grants first.
func TestANumberAndABooleanAreTwoValuesOfAListOfTheSubject(t *testing.T) {
	for _, tc := range []struct{ id, values string }{{"1", "1, true"}, {"1", "true, 1"}, {"0", "0, false"}, {"0", "false, 0"}} {
		first, second, _ := strings.Cut(tc.values, ", ")
		mapping := func(name, value string) string {
			return fmt.Sprintf(`{"tenantId": "a", "name": "subject.%s", "pipType": "MAPPING", "customMapping": {"subject.id": {%q: [%s]}}}`,
				name, tc.id, value)
		}
		answer := func(string, string) (int, string) { return http.StatusOK, grantOf(tc.values) }
		for _, list := range subjectLists[2:] {
			for _, op := range []string{"CONTAINS", "NOT CONTAINS"} {
				c := comparison{operand{text: "subject.id"}, op, list}
				t.Run(c.String()+" of ["+tc.values+"]", func(t *testing.T) {
					t.Parallel()
					for _, place := range outcomePlaces {
						if got := outcomesInSet(t, &bulkSources{answer: answer}, subjectOfClaims(t, `{"sub": "`+tc.id+`"}`), `{}`,
							[]comparison{c}, place.inTarget, place.filter, mapping("permissions", first)+","+mapping("other", second), "")[0]; got != "F" {
							t.Errorf("%s = %s, want F", place.name, got)
						}
					}
				})
			}
		}
	}
}
