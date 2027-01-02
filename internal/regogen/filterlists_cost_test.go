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
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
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

// The bytes of a read and of a sort depend on the Go version, so the bound
// comes from both measured in the same process.
func TestAPIPListThatIsNotInTheAnswerIsReadWithoutOrderingIt(t *testing.T) {
	const n = 200_000
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf(`"%06d"`, (i*7919)%n)
	}
	answers := map[string]fixedAnswer{"p": {http.StatusOK, "[" + strings.Join(ids, ",") + "]"}}
	setOf := func(rules ...string) string {
		return docSet("s", "DENY_UNLESS_PERMIT", "", []string{onePolicy("p", "DENY_UNLESS_PERMIT", rules...)})
	}
	filter := func(rules ...string) func() {
		return func() { filterCalls(t, setOf(rules...), pipsAtHosts("p"), "doc", "read", answers) }
	}
	const (
		all  = `{"ruleId": "all", "target": "true", "effect": "ALLOW", "tenantId": "t1"}`
		list = `{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "o=in=(${subject.p})"}`
	)
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+setOf(list)+`]}`), []byte(pipsAtHosts("p")))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	m, err := GenerateFilter(exp.Trees["t1"], table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	if len(m.plans) != 1 {
		t.Fatalf("the module plans the calls of %d PIPs, want 1", len(m.plans))
	}
	var vals []jsonvalue.Value
	read := measure(func() {
		h := &regobuiltins.HTTP{Transport: &hostAnswers{answers: answers, hits: map[string]int{}},
			Token: func() (string, error) { return "own", nil }}
		sub := &substituter{m: m, ctx: regobuiltins.WithCalls(h.Context(context.Background())), req: &Request{
			Body:   Body{Operation: "read", ResourceType: "doc"},
			Values: ofUser(map[string]Resolved{`["subj","id"]`: resolved(t, "VALUE", `"u1"`)})}}
		for decl := range m.plans {
			v, err := sub.callGeneral(decl, "")
			if err != nil || v.list == nil || len(v.list.vals) != n {
				t.Fatalf("the answer of the PIP is not read as a list of %d elements: %v, %v", n, v.list == nil, err)
			}
			if !v.list.unsorted {
				t.Fatal("the list of the PIP is ordered as it is read, before a predicate writes it")
			}
			vals = v.list.vals
		}
	}, 1, false)
	sorted := measure(func() { sortedItems(vals) }, 1, false)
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
			t.Logf("bytes per element: filter %d, read %d, sort %d", (got.bytes-base.bytes)/n, read.bytes/n, sorted.bytes/n)
			if got.bytes-base.bytes > read.bytes+sorted.bytes/2 {
				t.Errorf("the filter allocates %d bytes for the list, want at most the %d of reading it and half the %d of sorting it",
					got.bytes-base.bytes, read.bytes, sorted.bytes)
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
	outsideADouble := func(format string, more ...jsonvalue.Value) func(i int) []jsonvalue.Value {
		return func(i int) []jsonvalue.Value {
			return append([]jsonvalue.Value{jsonvalue.Number(fmt.Sprintf(format, 400+i))}, more...)
		}
	}
	const readsKey = `"customPredicate": {"predicate": "x", "params": {"v": "subject.p", "k": "subject.permissionScope.k"}}`
	for _, tc := range []struct {
		name, predicates string
		key              func(i int) []jsonvalue.Value
	}{
		{"a key that only the SQL predicate reads", `"sqlPredicate": "a IN (${subject.permissionScope.k})",
			"customPredicate": {"predicate": "x", "params": {"v": "subject.p"}}`,
			func(i int) []jsonvalue.Value { return []jsonvalue.Value{fmt.Sprintf("v%d", i)} }},
		{"numbers above the range of a double", readsKey, outsideADouble("1e%d")},
		{"numbers below the range of a double", readsKey, outsideADouble("-1e%d")},
		{"a number above the range of a double beside a string", readsKey, outsideADouble("1e%d", "a")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kids := nestedSet(`"policies": [` + onePolicy("p", "DENY_OVERRIDES",
				`{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1", `+tc.predicates+`}`) + `]`)
			filter := func(n int) func() {
				grants := make([]map[string][]jsonvalue.Value, n)
				for i := range grants {
					grants[i] = map[string][]jsonvalue.Value{"k": tc.key(i)}
				}
				answers := map[string]fixedAnswer{"p": {http.StatusOK, `["` + strings.Repeat("x", n<<10) + `"]`}}
				return func() {
					if fa := filterOverGrants(t, kids, answers, grants...); fa.Result != FilterCondition {
						t.Fatalf("filter over %d passes = %s, want %s", n, fa.Result, FilterCondition)
					}
				}
			}
			filter(1)()
			small, large := measure(filter(128), 1, false), measure(filter(256), 1, false)
			t.Logf("128 passes and KiB: %d bytes; 256: %d bytes", small.bytes, large.bytes)
			if large.bytes > 3*small.bytes {
				t.Errorf("twice the passes and the value allocate %d bytes after %d, more than three times as many",
					large.bytes, small.bytes)
			}
		})
	}
}

func TestRSQLMayBeOrAllocatesNothing(t *testing.T) {
	s := "o=out=(" + strings.Repeat(`"x",`, 1000) + `"y");` + strings.Repeat("(a==x;", 1000) + "a==1" + strings.Repeat(")", 1000)
	if allocs := testing.AllocsPerRun(10, func() { _ = rsqlMayBeOr(s) }); allocs != 0 {
		t.Errorf("rsqlMayBeOr over a list and a nest of groups made %v allocations, want none", allocs)
	}
}

// A pass gives each key either no value or a null alone, which the answer both
// writes as an empty list, so no two passes read the same values.
func TestTheCustomPredicateOfPassesWhoseKeysHaveNoValueIsEncodedOnce(t *testing.T) {
	const keys = 8
	params := `"v": "subject.p"`
	for k := range keys {
		params += fmt.Sprintf(`, "k%d": "subject.permissionScope.k%[1]d"`, k)
	}
	kids := nestedSet(`"policies": [` + onePolicy("p", "DENY_OVERRIDES", `{"ruleId": "r", "target": "true", "effect": "ALLOW",
		"tenantId": "t1", "customPredicate": {"predicate": "x", "params": {`+params+`}}}`) + `]`)
	filter := func(n int) func() {
		grants := make([]map[string][]jsonvalue.Value, n)
		for i := range grants {
			grants[i] = map[string][]jsonvalue.Value{}
			for k := range keys {
				grants[i][fmt.Sprintf("k%d", k)] = make([]jsonvalue.Value, i>>k&1)
			}
		}
		answers := map[string]fixedAnswer{"p": {http.StatusOK, `["` + strings.Repeat("x", n<<10) + `"]`}}
		return func() {
			if fa := filterOverGrants(t, kids, answers, grants...); fa.Result != FilterCondition {
				t.Fatalf("filter over %d passes = %s, want %s", n, fa.Result, FilterCondition)
			}
		}
	}
	filter(1)()
	small, large := measure(filter(1<<(keys-1)), 1, false), measure(filter(1<<keys), 1, false)
	if large.bytes > 3*small.bytes {
		t.Errorf("twice the passes and the value allocate %d bytes after %d, more than three times as many",
			large.bytes, small.bytes)
	}
}

func TestFindingTheEntryThatAPassSharesAllocatesNothing(t *testing.T) {
	custom := &policyir.CustomPredicate{Predicate: "x", Params: map[string]policyir.Param{}}
	for name, text := range map[string]string{"on": `true`, "a": `"subject.permissionScope.a"`, "b": `"subject.permissionScope.b"`} {
		p, err := policyir.NewParam(text)
		if err != nil {
			t.Fatalf("NewParam(%s): %v", text, err)
		}
		custom.Params[name] = p
	}
	grant := map[string][]jsonvalue.Value{"a": {"v"}, "b": {"w"}}
	s := &substituter{m: &Module{}, req: &Request{Scope: &Scope{grants: []map[string][]jsonvalue.Value{grant}}}}
	x := s.term(parseTemplate(policyir.Predicates{Custom: custom}), "r", 0)
	c := &customBuilder{
		left: maxFilterBytes, names: pathNames{paths: map[string]string{}},
		data: jsonvalue.NewObject(), paths: map[customEntry]string{},
	}
	if path := c.path(x.term); path != "r" || c.left < 0 {
		t.Fatalf("path of the first pass = %q with %d bytes left, want r", path, c.left)
	}
	if allocs := testing.AllocsPerRun(10, func() { c.path(x.term) }); allocs != 0 {
		t.Errorf("path made %v allocations for an entry that the data holds, want none", allocs)
	}
}
