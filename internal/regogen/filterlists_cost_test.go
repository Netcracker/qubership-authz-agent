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

//go:build unix && complexity

package regogen

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
)

// filterOverPasses is [filterOverGrants] over n passes, in each of which k has a
// value of its own.
func filterOverPasses(t *testing.T, kids string, answers map[string]fixedAnswer, n int) func() {
	grants := make([]map[string][]jsonvalue.Value, n)
	for i := range grants {
		grants[i] = map[string][]jsonvalue.Value{"k": {fmt.Sprintf("v%d", i)}}
	}
	return func() { filterOverGrants(t, kids, answers, grants...) }
}

// The passes of an iterate over a nested set give a rule one key, and telling
// their predicates apart reads each value of a source once: doubling both the
// passes and the values of a PIP doubles the bytes, where reading the values in
// each pass would allocate four times as many.
func TestThePassesOfANestedSetCompareAPredicateWithoutReadingItsValuesAgain(t *testing.T) {
	rule := func(effect, predicate string) string {
		return fmt.Sprintf(`{"ruleId": %q, "target": "true", "effect": %[1]q, "tenantId": "t1", %s}`, effect, predicate)
	}
	policies := func(rules string) string {
		return `"policies": [{"policyId": "p", "target": "true", "tenantId": "t1",
			"combiningAlgorithm": "DENY_OVERRIDES", "rules": [` + rules + `]}]`
	}
	filter := func(kids string, n int) func() {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf(`"%08d-0000-0000-0000-000000000000"`, i)
		}
		return filterOverPasses(t, kids, map[string]fixedAnswer{"p": {http.StatusOK, "[" + strings.Join(ids, ",") + "]"}}, n)
	}
	text := rule("ALLOW", `"rsqlPredicate": "o=in=(${subject.p})"`)
	textAndKey := rule("ALLOW", `"rsqlPredicate": "t==${subject.permissionScope.k};o=in=(${subject.p})"`)
	custom := rule("ALLOW", `"customPredicate": {"predicate": "q", "params": {"k": "subject.permissionScope.k"}}`) + ", " +
		rule("DENY", `"customPredicate": {"predicate": "w", "params": {"k": "subject.p"}}`)
	for _, tc := range []struct{ name, kids string }{
		{"a text over the PIP in a nested set", nestedSet(policies(text))},
		{"a text over the PIP and a scope key in a nested set", nestedSet(policies(textAndKey))},
		{"a custom predicate over the PIP in a nested set", nestedSet(policies(custom))},
		{"a text over the PIP in the iterate itself", policies(text)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// the first run fills the caches of OPA and of the tables
			filter(tc.kids, 1)()
			small, large := measure(filter(tc.kids, 1200), 1, false), measure(filter(tc.kids, 2400), 1, false)
			t.Logf("1200 passes and values: %d bytes; 2400: %d bytes", small.bytes, large.bytes)
			if large.bytes > 3*small.bytes {
				t.Errorf("twice the passes and values allocate %d bytes after %d, more than three times as many",
					large.bytes, small.bytes)
			}
		})
	}
}

// The bound lies between the bytes that reading an element takes, about 344, and
// what reading and sorting it takes, 400 to 430.
func TestAPIPListThatIsNotInTheAnswerIsReadWithoutOrderingIt(t *testing.T) {
	const n, bound = 200_000, 370
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf(`"%06d"`, (i*7919)%n)
	}
	answers := map[string]fixedAnswer{"p": {http.StatusOK, "[" + strings.Join(ids, ",") + "]"}}
	filter := func(rules ...string) func() {
		set := docSet("s", "DENY_UNLESS_PERMIT", "", []string{onePolicy("p", "DENY_UNLESS_PERMIT", rules...)})
		return func() { filterCalls(t, set, pipsAtHosts("p"), "doc", "read", answers) }
	}
	const (
		all  = `{"ruleId": "all", "target": "true", "effect": "ALLOW", "tenantId": "t1"}`
		list = `{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "o=in=(${subject.p})"}`
	)
	filter(all)()
	base := measure(filter(all), 1, false)
	for _, tc := range []struct {
		name  string
		rules []string
	}{
		{"a predicate beside a rule that allows every row", []string{all, list}},
		{"a predicate longer than an answer may be", []string{list}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := measure(filter(tc.rules...), 1, false)
			per := (got.bytes - base.bytes) / n
			t.Logf("%d bytes per element", per)
			if per > bound {
				t.Errorf("the filter allocates %d bytes per element of the list, want at most %d", per, bound)
			}
		})
	}
}

// The bound lies between the bytes that writing a grant takes, about 100, and
// those that reading it again adds, about 180.
func TestEachDialectOfAPassReadsTheListOfAScopeKeyOnce(t *testing.T) {
	const passes, grants, bound = 32, 1200, 180
	filter := func(predicates string) func() {
		scope := &Scope{}
		for range passes {
			ids := make([]jsonvalue.Value, grants)
			for i := range ids {
				ids[i] = fmt.Sprintf("%06d", i)
			}
			scope.Passes = append(scope.Passes, map[string]Resolved{})
			scope.grants = append(scope.grants, map[string][]jsonvalue.Value{"k": ids})
		}
		set := docSet("s", "DENY_UNLESS_PERMIT",
			`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},`,
			[]string{onePolicy("p", "DENY_UNLESS_PERMIT",
				`{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1", `+predicates+`}`)})
		return func() { filterCallsIn(t, set, `{"pips": []}`, "doc", "read", nil, scope) }
	}
	one := `"rsqlPredicate": "o=in=(${subject.permissionScope.k})"`
	four := one + `, "sqlPredicate": "o in (${subject.permissionScope.k})", "mongodbPredicate": "{o: [${subject.permissionScope.k}]}",
		"predicate": "o.in(${subject.permissionScope.k})"`
	filter(four)()
	a, b := measure(filter(one), 1, false), measure(filter(four), 1, false)
	if per := (b.bytes - a.bytes) / (3 * passes * grants); per > bound {
		t.Errorf("each further dialect allocates %d bytes per grant of a pass, want at most %d", per, bound)
	}
}

// The first leaf of each part fits in what remains of the 1 MiB until the second
// one passes it. The bound lies well under the 600 KiB of a leaf and above what
// a part takes without its text.
func TestAFilterCopiesNoValueAfterItsTextPassesOneMiB(t *testing.T) {
	const small, large, bound = 32, 128, 60 << 10
	value := fixedAnswer{http.StatusOK, `["` + strings.Repeat("x", 600<<10) + `"]`}
	answers := map[string]fixedAnswer{"p": value, "q": value}
	policies := func(n int, predicate string) string {
		rules := make([]string, n)
		for i := range rules {
			rules[i] = fmt.Sprintf(`{"ruleId": "r%d", "target": "true", "effect": "ALLOW", "tenantId": "t1", %s}`, i, predicate)
		}
		return `"policies": [` + onePolicy("p", "DENY_OVERRIDES", rules...) + `]`
	}
	parts := []struct {
		name   string
		filter func(predicate string, n int) func()
	}{
		{"passes", func(predicate string, n int) func() { return filterOverPasses(t, policies(1, predicate), answers, n) }},
		{"rules", func(predicate string, n int) func() { return filterOverPasses(t, policies(n, predicate), answers, 1) }},
	}
	for _, field := range []string{"predicate", "mongodbPredicate", "rsqlPredicate", "sqlPredicate"} {
		for _, second := range []string{"p", "q"} {
			predicate := fmt.Sprintf(`"%s": "a: [${subject.p}], b: [${subject.%s}]"`, field, second)
			for _, part := range parts {
				t.Run(fmt.Sprintf("%s over p and %s in many %s", field, second, part.name), func(t *testing.T) {
					part.filter(predicate, 1)()
					a, b := measure(part.filter(predicate, small), 1, false), measure(part.filter(predicate, large), 1, false)
					per := (b.bytes - a.bytes) / (large - small)
					t.Logf("%d bytes for each further one of the %s", per, part.name)
					if per > bound {
						t.Errorf("each further one of the %s allocates %d bytes, want at most %d", part.name, per, bound)
					}
				})
			}
		}
	}
}

func TestTheCustomPredicateOfPassesThatGiveItEqualValuesIsEncodedOnce(t *testing.T) {
	filter := func(n int) func() {
		return filterOverPasses(t, nestedSet(`"policies": [`+onePolicy("p", "DENY_OVERRIDES",
			`{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1",
			"sqlPredicate": "a IN (${subject.permissionScope.k})",
			"customPredicate": {"predicate": "x", "params": {"v": "subject.p"}}}`)+`]`),
			map[string]fixedAnswer{"p": {http.StatusOK, `["` + strings.Repeat("x", n<<10) + `"]`}}, n)
	}
	filter(1)()
	small, large := measure(filter(128), 1, false), measure(filter(256), 1, false)
	t.Logf("128 passes and KiB: %d bytes; 256: %d bytes", small.bytes, large.bytes)
	if large.bytes > 3*small.bytes {
		t.Errorf("twice the passes and the value allocate %d bytes after %d, more than three times as many",
			large.bytes, small.bytes)
	}
}

func TestRSQLMayBeOrAllocatesNothing(t *testing.T) {
	s := "o=out=(" + strings.Repeat(`"x",`, 1000) + `"y");` + strings.Repeat("(a==x;", 1000) + "a==1" + strings.Repeat(")", 1000)
	if allocs := testing.AllocsPerRun(10, func() { _ = rsqlMayBeOr(s) }); allocs != 0 {
		t.Errorf("rsqlMayBeOr over a list and a nest of groups made %v allocations, want none", allocs)
	}
}
