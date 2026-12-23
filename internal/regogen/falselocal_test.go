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
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

	"authz-agent/internal/regogen/spectables"
)

// falseLocalSources are the kinds of operands whose values a call of a source
// returns.
var falseLocalSources = []spectables.Kind{spectables.KindPIPGeneral, spectables.KindPIPFiltered, spectables.KindEntitled,
	spectables.KindSubjPermissionScope}

// falseLocalConditions returns the conditions of inappReads whose left operand is
// of a kind the request answers without a call, by that kind, and those over
// a source.
func falseLocalConditions(t *testing.T) (local map[string][]string, sources []string) {
	t.Helper()
	local = map[string][]string{}
	reads := inappReads(t)
	for _, kind := range spectables.Kinds {
		left := inappOperands[kind]
		if left == "" || kind == spectables.KindSubjPermissionScope {
			// a value of a pass, which only an iterate reads
			continue
		}
		for _, c := range reads {
			switch {
			case c != left && !strings.HasPrefix(c, left+" "):
			case slices.Contains(falseLocalSources, kind):
				sources = append(sources, c)
			default:
				local[string(kind)] = append(local[string(kind)], c)
			}
		}
	}
	return local, sources
}

// falseLocalPlaces are the places of a condition l the request answers and a
// condition s over a source, joined so that a false l settles both.
var falseLocalPlaces = []struct {
	name  string
	build func(l, s string) []string
}{
	{"a rule, l first", func(l, s string) []string { return []string{inappAllow("s1", "true", l+" AND "+s)} }},
	{"a rule, l last", func(l, s string) []string { return []string{inappAllow("s1", "true", s+" AND "+l)} }},
	{"a rule, l in each branch of an OR", func(l, s string) []string {
		return []string{inappAllow("s1", "true", l+" AND "+s+" OR "+s+" AND "+l)}
	}},
	{"a rule that denies", func(l, s string) []string {
		return []string{inappSet("s1", "true", inappDO, inappPolicy("p1", "true", inappPUD, inappRule("r1", "true", s+" AND "+l, "DENY")))}
	}},
	{"the rules of three sets", func(l, s string) []string {
		return inappMany(3, func(id string) string { return inappAllow(id, "true", s+" AND "+l) })
	}},
	{"the target of a policy", func(l, s string) []string {
		return []string{inappSet("s1", "true", inappDO, inappPolicy("p1", s+" AND "+l, inappDUP, inappRule("r1", "true", "true", "ALLOW")))}
	}},
	{"the target of a set", func(l, s string) []string { return []string{inappAllow("s1", s+" AND "+l, "true")} }},
}

// falseLocalKnown lists the places whose sources a false local condition calls
// today, by the request, the query that calls, and the place.
var falseLocalKnown = map[string]string{
	"check | allow | a rule, l first":                   "a clause calls the source before it tests the other condition",
	"check | allow | a rule, l last":                    "a clause calls the source before it tests the other condition",
	"check | allow | a rule, l in each branch of an OR": "a clause calls the source before it tests the other condition",
	"check | allow | a rule that denies":                "a clause tests the failure of the source before the other condition",
	"check | allow | the rules of three sets":           "a clause calls the source before it tests the other condition",
	"check | allow | the target of a policy":            "a clause calls the source before it tests the other condition",
	"check | allow | the target of a set":               "a clause calls the source before it tests the other condition",
	"check | maybe | a rule, l first":                   "a clause tests the failure of the source before the other condition",
	"check | maybe | a rule, l last":                    "a clause tests the failure of the source before the other condition",
	"check | maybe | a rule, l in each branch of an OR": "a clause tests the failure of the source before the other condition",
	"check | maybe | the rules of three sets":           "a clause tests the failure of the source before the other condition",
	"check | maybe | the target of a policy":            "a clause tests the failure of the source before the other condition",
	"check | maybe | the target of a set":               "a clause tests the failure of the source before the other condition",
	"bulk | a rule, l first":                            "an item calls the source as a check does",
	"bulk | a rule, l last":                             "an item calls the source as a check does",
	"bulk | a rule, l in each branch of an OR":          "an item calls the source as a check does",
	"bulk | a rule that denies":                         "an item calls the source as a check does",
	"bulk | the rules of three sets":                    "an item calls the source as a check does",
	"bulk | the target of a policy":                     "an item calls the source as a check does",
	"bulk | the target of a set":                        "an item calls the source as a check does",
}

// falseLocalCalls answers r over sets as a check and as a bulk request, and
// returns the requests that call a source, with the calls.
func falseLocalCalls(t *testing.T, sets []string, r inappRequest) map[string]string {
	t.Helper()
	m := inappLoad(t, sets)
	out := map[string]string{}
	if check := m.answer(t, inappCheck, r); len(check.calls) > 0 {
		query := "maybe"
		if check.inAllow > 0 {
			query = "allow"
		}
		out["check | "+query] = fmt.Sprint(check.calls)
	}
	if bulk := m.answer(t, inappBulk, r); len(bulk.calls) > 0 {
		out["bulk"] = fmt.Sprint(bulk.calls)
	}
	return out
}

// The conditions are drawn with a fixed seed: a local one of each kind of
// operand in each place, and one over a source. Whether the local one is
// false comes from a check of a policy that holds it alone. One that is true
// leaves the decision to the source, so every place has to call it for some
// of those.
func TestAFalseConditionOverTheRequestCallsNoSource(t *testing.T) {
	const rounds, workers = 6, 8
	type example struct {
		place         int
		local, source string
	}
	local, sources := falseLocalConditions(t)
	rnd := rand.New(rand.NewPCG(1, 2))
	var cases []example
	for range rounds {
		for _, kind := range slices.Sorted(mapKeys(local)) {
			for place := range falseLocalPlaces {
				cases = append(cases, example{place, local[kind][rnd.IntN(len(local[kind]))], sources[rnd.IntN(len(sources))]})
			}
		}
	}
	r := inappRequests(t)[1]
	r.items = []Body{r.items[0], r.items[0]}
	var mu sync.Mutex
	found := map[string]inappExample{}
	falses, called := 0, make([]bool, len(falseLocalPlaces))
	t.Run("cases", func(t *testing.T) {
		for w := range workers {
			t.Run(fmt.Sprint(w), func(t *testing.T) {
				t.Parallel()
				for i := w; i < len(cases); i += workers {
					c := cases[i]
					place := falseLocalPlaces[c.place]
					alone := inappLoad(t, []string{inappAllow("s1", "true", c.local)}).answer(t, inappCheck, r).answers[0]
					sets := place.build(c.local, c.source)
					calls := falseLocalCalls(t, sets, r)
					mu.Lock()
					switch alone {
					case "allow":
						called[c.place] = called[c.place] || len(calls) > 0
					case "deny":
						falses++
						for request, detail := range calls {
							key, text := request+" | "+place.name, strings.Join(sets, "\n")
							was, ok := found[key]
							if !ok || len(text) < len(was.policies) || len(text) == len(was.policies) && text < was.policies {
								was.policies, was.change = text, c.local+" is false, calls "+detail
							}
							was.cases++
							found[key] = was
						}
					}
					mu.Unlock()
				}
			})
		}
	})
	t.Logf("%d cases, %d with a false condition", len(cases), falses)
	for i, ok := range called {
		if !ok {
			t.Errorf("%s: no source is called for a true condition either", falseLocalPlaces[i].name)
		}
	}
	seen := map[string][]string{}
	for key, e := range found {
		seen[key] = []string{fmt.Sprintf("%d cases, such as %s", e.cases, e.change), e.policies}
	}
	checkKnown(t, "falseLocalKnown", falseLocalKnown, seen)
}

// falseLocalRowsKnown lists the rows of TestAFalseComparisonCallsNoSource that
// fail today.
var falseLocalRowsKnown = map[string]string{
	"an attribute, last":                             "maybe tests the failure of the source before the attributes",
	"an attribute, first":                            "maybe tests the failure of the source before the attributes",
	"two attributes, last":                           "maybe tests the failure of the source before the attributes",
	"two attributes, first":                          "maybe tests the failure of the source before the attributes",
	"a path, last":                                   "allow calls the source before the path is compared",
	"a path, first":                                  "allow calls the source before the path is compared",
	"a path in each branch of an OR":                 "allow calls the source before the path is compared",
	"a path compared with the source, beside a path": "allow calls the source before the path is compared",
	"a path in the target, the source in the rule":   "allow calls the source before the path is compared",
	"a path in the rules of nine sets":               "allow calls the source before the path is compared",
}

// Each condition is false for the first resource, and for the second one the
// source decides.
func TestAFalseComparisonCallsNoSource(t *testing.T) {
	const no, yes = `{"a": ["n"], "b": "n", "c": "y"}`, `{"a": ["x"], "b": "y", "c": "y"}`
	seen := map[string][]string{}
	for _, tc := range []struct {
		name string
		sets []string
	}{
		{"an attribute, last", []string{inappAllow("s1", "true", "subject.g == 'z' AND resource.b == 'y'")}},
		{"an attribute, first", []string{inappAllow("s1", "true", "resource.b == 'y' AND subject.g == 'z'")}},
		{"two attributes, last", []string{inappAllow("s1", "true", "subject.g == 'z' AND resource.b == resource.c")}},
		{"two attributes, first", []string{inappAllow("s1", "true", "resource.b == resource.c AND subject.g == 'z'")}},
		{"a path, last", []string{inappAllow("s1", "true", "subject.g == 'z' AND resource.a[0] == 'x'")}},
		{"a path, first", []string{inappAllow("s1", "true", "resource.a[0] == 'x' AND subject.g == 'z'")}},
		{"a path in each branch of an OR", []string{inappAllow("s1", "true",
			"subject.g == 'z' AND resource.a[0] == 'x' OR subject.g == 'w' AND resource.a[0] == 'x'")}},
		{"a path compared with the source, beside a path", []string{inappAllow("s1", "true",
			"subject.g != resource.a[0] AND resource.a[0] == 'x'")}},
		{"a path in the target, the source in the rule", []string{inappAllow("s1", "resource.a[0] == 'x'", "subject.g == 'z'")}},
		{"a path in the rules of nine sets", inappMany(9, func(id string) string {
			return inappAllow(id, "true", "subject.g == 'z' AND resource.a[0] == 'x'")
		})},
	} {
		request := func(resource string) inappRequest {
			item := inappItem(t, "read", resource)
			return inappRequest{claims: inappClaims, items: []Body{item, item}}
		}
		if got := falseLocalCalls(t, tc.sets, request(yes)); len(got) != 2 {
			t.Errorf("%s: the requests that call the source for %s = %v, want a check and a bulk", tc.name, yes, got)
		}
		calls := falseLocalCalls(t, tc.sets, request(no))
		for _, k := range slices.Sorted(mapKeys(calls)) {
			seen[tc.name] = append(seen[tc.name], k+": "+calls[k])
		}
	}
	checkKnown(t, "falseLocalRowsKnown", falseLocalRowsKnown, seen)
}
