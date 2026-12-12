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
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
)

// A value can hold several shapes over the lookup limit, and the 400 names
// one of them; which one must not follow the order a map yields them in.
func TestLeastOverNamesTheLeastShapeOverTheLimitInAnyOrder(t *testing.T) {
	costs := map[string]int{"a": maxLookup, "b": maxLookup + 1, "c": maxLookup + 5, "d": maxLookup + 1}
	cost := func(shape string) int { return costs[shape] }
	for _, order := range [][]string{{"a", "b", "c", "d"}, {"d", "c", "b", "a"}, {"c", "a", "d", "b"}} {
		got, over := leastOver(slices.Values(order), cost)
		if got != "b" || !over {
			t.Errorf("leastOver(%q) = %q, %t; want %q, true", order, got, over, "b")
		}
	}
	if got, over := leastOver(slices.Values([]string{"a"}), cost); over {
		t.Errorf("leastOver([a]) = %q, true; want no shape over the limit, as a costs exactly %d", got, maxLookup)
	}
}

// The 400 for a value with two shapes over the lookup limit, sixteen strings
// that spell 1 and sixteen that spell 0, names the elements of the least
// shape, the spellings of 0, on every run.
func TestTheErrorOfAValueWithTwoShapesOverTheLimitNamesTheLeastOne(t *testing.T) {
	var elems []string
	for i := range maxLookup {
		elems = append(elems, fmt.Sprintf(`"1.%s"`, strings.Repeat("0", i+1)), fmt.Sprintf(`"0e%d"`, i))
	}
	value := "[" + strings.Join(elems, ", ") + "]"
	m, err := Generate(tenantWithSetAndPIPs(t, "PERMIT_UNLESS_DENY", "DENY", "subject.t IS SUBSET resource.a",
		`{"name": "subject.t", "pipType": "TOKEN", "claim": "t"}`), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	req := Request{Body: Body{Operation: "read", ResourceType: "doc"},
		Values: map[string]Resolved{`["subj","t"]`: resolved(t, "VALUE", value), keyA: resolved(t, "VALUE", `[["z"]]`)}}
	const want = `the value of subject.t, whose elements "0e0", "0e1", "0e2", "0e3", and 12 more compare equal to one value: `
	for range 5 {
		if _, err := Project(m, req); !errors.Is(err, errIndexTooBig) || !strings.HasPrefix(err.Error(), want) {
			t.Fatalf("Project with subject.t = %s:\nerr  = %v\nwant = %s…", value, err, want)
		}
	}
}

// The lookup keys of a list are sets even when the list itself contains
// repeated elements. Null contributes one empty choice to a subset test.
func TestAListOffersEachLookupAlternativeOnce(t *testing.T) {
	for _, tc := range []struct {
		name, list         string
		eq, element, empty int
	}{
		{"one repeated number", "[" + strings.Repeat("1,", 9999) + "1]", 1, 1, 0},
		{"numeric spellings", `[1,1.0,"1","1.0","1"]`, 3, 3, 0},
		{"case differs", `["A","a","a"]`, 2, 1, 0},
		{"null and a nested list", `[null,null,[1],[1]]`, 2, 2, 1},
		{"same object with two structure texts", `[{"a":1,"b":2},{"b":2,"a":1}]`, 1, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := resolved(t, "VALUE", tc.list)
			rec := record(&Ref{}, v)
			empty := 0
			for _, ds := range rec.ElementAlts {
				if len(ds) == 0 {
					empty++
				}
			}
			if len(rec.EqAlts) != tc.eq || len(rec.ElementAlts) != tc.element || empty != tc.empty {
				t.Errorf("record has %d equality keys, %d element choices, %d empty choices, want %d, %d, %d",
					len(rec.EqAlts), len(rec.ElementAlts), empty, tc.eq, tc.element, tc.empty)
			}
			want := len(v.Value.([]jsonvalue.Value))
			if rec.Length == nil {
				t.Fatal("record has no list length")
			}
			if got := *rec.Length; got != want {
				t.Errorf("record length = %d, want %d including duplicates", got, want)
			}
		})
	}
}
