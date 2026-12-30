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
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// equalityRow is the resource of the equality tests. The operands
// resource.empty, resource.empty2, and the jsonPath that selects nothing are empty lists.
const equalityRow = `{"empty": [], "empty2": [], "text": "[]", "list": ["x"], "null": null, "items": [{"k": "v"}]}`

// What an operand of == holds in the equality tests.
const (
	holdsEmpty   = "[]"
	holdsText    = "'[]'"
	holdsList    = "['x']"
	holdsNothing = "no value"
)

// equalityOutcomes holds the outcome of == between two operands by what they
// hold, in either order.
var equalityOutcomes = map[[2]string]string{
	{holdsEmpty, holdsEmpty}: "T", {holdsEmpty, holdsText}: "T", {holdsEmpty, holdsList}: "F", {holdsEmpty, holdsNothing}: "F",
	{holdsText, holdsText}: "T", {holdsText, holdsList}: "F", {holdsText, holdsNothing}: "F",
	{holdsList, holdsList}: "T", {holdsList, holdsNothing}: "F",
	{holdsNothing, holdsNothing}: "F",
}

func TestEqualityTellsAnEmptyListFromNoValueOnEitherSide(t *testing.T) {
	// what the operands hold for every subject
	fixed := map[string]string{
		"resource.empty": holdsEmpty, "resource.empty2": holdsEmpty, "resource.items[?(@.k=='z')].k": holdsEmpty,
		"resource.text": holdsText, "'[]'": holdsText, "resource.list": holdsList,
		"resource.null": holdsNothing, "subject.serviceAccount": holdsNothing, "subject.name": holdsNothing,
		"subject.emptylist": holdsNothing, "subject.filteredempty": holdsNothing, "subject.header": holdsNothing,
		"subject.token": holdsNothing, "subject.none": holdsNothing, "subject.filterednone": holdsNothing,
	}
	// the attributes of the subject: roles, scopes, permissions, entitlements
	subjects := []struct {
		name, claims string
		lists        [4]string
	}{
		{"empty lists", `{"sub": "u1", "token": [], "realm_access": {"roles": []}}`,
			[4]string{holdsEmpty, holdsNothing, holdsEmpty, holdsEmpty}},
		{"lists of one value", `{"sub": "one", "scope": "x", "realm_access": {"roles": ["x"]}}`,
			[4]string{holdsList, holdsList, holdsList, holdsList}},
		{"neither roles nor scopes", `{"sub": "u1"}`,
			[4]string{holdsNothing, holdsNothing, holdsEmpty, holdsEmpty}},
		{"null roles and an empty scope claim", `{"sub": "u1", "scope": "", "realm_access": {"roles": null}}`,
			[4]string{holdsNothing, holdsNothing, holdsEmpty, holdsEmpty}},
	}
	operands := slices.Sorted(maps.Keys(fixed))
	for _, list := range subjectLists {
		operands = append(operands, list.text)
	}
	var cs []comparison
	for _, left := range operands {
		for _, right := range operands {
			if left == "'[]'" && right == "'[]'" {
				continue // a condition compares no two literals
			}
			for _, op := range []string{"==", "!="} {
				cs = append(cs, comparison{operand{text: left}, op, operand{text: right}})
			}
		}
	}
	answer := func(path, body string) (int, string) {
		if strings.HasPrefix(path, "/ent/") {
			if strings.HasSuffix(path, "/one") {
				return http.StatusOK, grantOf(`"x"`)
			}
			return http.StatusOK, grantOf(``)
		}
		return answerOfOperand(path, body)
	}
	pips := strings.Replace(operandPIPs(), `{"u1": ["x", "5"]}`, `{"one": ["x"]}`, 1) + `,
		{"tenantId": "a", "name": "subject.filterednone", "pipType": "FILTERED", "url": "http://pip/none"},
		{"tenantId": "a", "name": "subject.filteredempty", "pipType": "FILTERED", "url": "http://pip/emptylist"}`
	for _, inTarget := range []bool{false, true} {
		set := loadComparisons(t, &bulkSources{answer: answer}, cs, inTarget, !inTarget, pips, "")
		for _, place := range outcomePlaces {
			if place.inTarget != inTarget {
				continue
			}
			for _, tc := range subjects {
				t.Run(tc.name+"/"+place.name, func(t *testing.T) {
					t.Parallel()
					held := maps.Clone(fixed)
					for i, list := range subjectLists {
						held[list.text] = tc.lists[i]
					}
					subject := subjectOfClaims(t, tc.claims)
					var got []string
					if place.filter {
						got = set.filtered(t, subject)
					} else {
						got = set.checked(t, subject, equalityRow)
					}
					for i, c := range cs {
						left, right := held[c.left.text], held[c.right.text]
						want, ok := equalityOutcomes[[2]string{left, right}]
						if !ok {
							want = equalityOutcomes[[2]string{right, left}]
						}
						if c.op == "!=" {
							want = map[string]string{"T": "F", "F": "T"}[want]
						}
						if place.filter {
							row := strings.HasPrefix(c.left.text, "resource.") || strings.HasPrefix(c.right.text, "resource.")
							nothing := strings.HasPrefix(c.left.text, "subject.") && left == holdsNothing ||
								strings.HasPrefix(c.right.text, "subject.") && right == holdsNothing
							if want != "F" || row && !nothing {
								want = "T or U"
							}
						}
						if got[i] != want {
							t.Errorf("%s = %s, want %s", c, got[i], want)
						}
					}
				})
			}
		}
	}
}
