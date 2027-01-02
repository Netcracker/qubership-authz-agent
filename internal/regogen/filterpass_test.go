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
	"context"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// iterateStatuses answers check/filter for read of doc over an iterate of
// subject.permissionScope whose one ALLOW rule has the condition condition,
// for subject u with the role v1 whose passes give k the values v0, v1, and so
// on, one per pass.
func iterateStatuses(t *testing.T, condition string, passes int) (*Statuses, FilterAnswer) {
	t.Helper()
	return iterateAnswer(t, iteratePolicy("p", "true", fmt.Sprintf(`{"ruleId": "r", "target": "subject.id == 'u'",
		"condition": %q, "effect": "ALLOW", "tenantId": "t1"}`, condition)), passes)
}

// iteratePolicy is policy id of algorithm DENY_UNLESS_PERMIT with the target
// target and the rules rules.
func iteratePolicy(id, target, rules string) string {
	return fmt.Sprintf(`{"policyId": %q, "target": %q, "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"rules": [%s]}`, id, target, rules)
}

// iterateAnswer is iterateStatuses over the policies policies.
func iterateAnswer(t *testing.T, policies string, passes int) (*Statuses, FilterAnswer) {
	t.Helper()
	sets := `{"policySets": [{"policySetId": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
		"policies": [` + policies + `]}]}`
	exp, err := policyir.FromRegular([]byte(sets), []byte(`{"pips": []}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	m, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	sc := &Scope{}
	for i := range passes {
		sc.Passes = append(sc.Passes, map[string]Resolved{
			`["subj","permissionScope.k"]`: resolved(t, "VALUE", fmt.Sprintf(`"v%d"`, i))})
		sc.grants = append(sc.grants, map[string][]jsonvalue.Value{"k": {fmt.Sprintf("v%d", i)}})
	}
	req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Scope: sc,
		Values: map[string]Resolved{keySubjID: {State: "VALUE", Value: "u"},
			`["subj","roles"]`: resolved(t, "VALUE", `["v1"]`)}}
	in, err := Project(m, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	rs, err := prepareFilter(t, m).Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	st, err := ReadStatuses(rs[0].Expressions[0].Value)
	if err != nil {
		t.Fatalf("ReadStatuses: %v", err)
	}
	fa, err := m.Filter(context.Background(), st, &req)
	if err != nil {
		t.Fatalf("Filter: %v", err)
	}
	return st, fa
}

// The module answers a target or a condition under an iterate once per pass
// only where its clauses read the pass; one that reads only the subject has
// the same status in every pass and is answered once. A condition false in
// every pass gets no status.
func TestTheModuleAnswersAStatusPerPassOnlyWhereItReadsThePass(t *testing.T) {
	for _, tt := range []struct {
		condition string
		perPass   bool
		want      string
	}{
		{"subject.id != 'x'", false, FilterAllow},
		{"subject.id == 'x'", false, FilterDeny},
		{"subject.permissionScope.k == 'v1'", true, FilterAllow},
		{"subject.permissionScope.k == 'v9'", false, FilterDeny},
	} {
		t.Run(tt.condition, func(t *testing.T) {
			st, fa := iterateStatuses(t, tt.condition, 3)
			if fa.Result != tt.want {
				t.Errorf("check/filter(read) = %s, want %s", filterText(fa, policyir.DialectRSQL), tt.want)
			}
			if got := len(st.tp)+len(st.nfp) > 0; got != tt.perPass {
				t.Errorf("statuses answered per pass: tp %v, nfp %v; want some: %v", st.tp, st.nfp, tt.perPass)
			}
		})
	}
}

func TestAComparisonOfAListOfThePassWithAListOfTheSubjectHoldsInThePassWithACommonElement(t *testing.T) {
	for _, comparison := range []string{
		"subject.permissionScope.k CONTAINS ANY subject.roles",
		"subject.roles CONTAINS ANY subject.permissionScope.k",
	} {
		for place, policy := range map[string]string{
			"condition": iteratePolicy("p", "true", fmt.Sprintf(`{"ruleId": "r", "target": "true",
				"condition": %q, "effect": "ALLOW", "tenantId": "t1"}`, comparison)),
			"target of the one rule of a DENY_OVERRIDES policy": fmt.Sprintf(`{"policyId": "p",
				"target": "subject.id == 'u'", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "rules": [
				{"ruleId": "r", "target": %q, "effect": "ALLOW", "tenantId": "t1"}]}`, comparison),
		} {
			for passes, want := range map[int]string{1: FilterDeny, 2: FilterAllow} {
				t.Run(fmt.Sprintf("%s/%s/%d passes", comparison, place, passes), func(t *testing.T) {
					if _, fa := iterateAnswer(t, policy, passes); fa.Result != want {
						t.Errorf("check/filter(read) = %s, want %s", filterText(fa, policyir.DialectRSQL), want)
					}
				})
			}
		}
	}
}

// A status under an iterate that reads no pass is answered once for all the
// passes, and not at all for a subject with no pass, so a source it reads,
// such as a PIP call, is not read for such a subject.
func TestTheModuleAnswersNoStatusUnderAnIterateForASubjectWithNoPass(t *testing.T) {
	for _, passes := range []int{0, 3} {
		t.Run(fmt.Sprintf("%d passes", passes), func(t *testing.T) {
			st, _ := iterateStatuses(t, "subject.id != 'x'", passes)
			want := map[string]bool{"set_s.t": true}
			if passes > 0 {
				want = map[string]bool{"set_s.t": true, "set_s_p1.t": true, "set_s_p1_r1.t": true, "set_s_p1_r1.c": true}
			}
			if !maps.Equal(st.t, want) || len(st.nf) > 0 {
				t.Errorf("statuses: t %v, nf %v; want t %v, nf empty", st.t, st.nf, want)
			}
		})
	}
}

// A predicate that no source renders denies the filter in every pass where
// no target above it is unknown (ADR-0099 R6). Below an unknown target of its
// policy, the rule gets the rows of R9 in every pass, and an ALLOW rule gets
// none, so a sibling policy that allows every row decides the answer. The
// rule reads the pass in its condition and its predicate does not, so every
// pass after the first takes the error the first pass rendered.
func TestAnUnwritablePredicateUnderAnIterateIsDecidedAlikeInEveryPass(t *testing.T) {
	allowAll := iteratePolicy("a", "true", `{"ruleId": "a", "target": "true", "effect": "ALLOW", "tenantId": "t1"}`)
	bad := func(target string) string {
		return iteratePolicy("q", target, `{"ruleId": "bad", "target": "true",
			"condition": "subject.permissionScope.k != 'zz'", "effect": "ALLOW", "tenantId": "t1",
			"rsqlPredicate": "b==${nosuch}"}`)
	}
	for _, tt := range []struct {
		name, policies, want string
	}{
		{"no unknown target", allowAll + "," + bad("true"), FilterDeny},
		{"an unknown target of the policy", allowAll + "," + bad("resource.d == 'y'"), FilterAllow},
		{"an unknown target of the policy, the sibling after it", bad("resource.d == 'y'") + "," + allowAll,
			FilterAllow},
	} {
		for _, passes := range []int{1, 2, 3} {
			t.Run(fmt.Sprintf("%s, %d passes", tt.name, passes), func(t *testing.T) {
				if _, fa := iterateAnswer(t, tt.policies, passes); fa.Result != tt.want {
					t.Errorf("check/filter(read) = %s, want %s", filterText(fa, policyir.DialectRSQL), tt.want)
				}
			})
		}
	}
}

// A customPredicate parameter that names a permission scope key reads the
// pass, so under an iterate each pass writes the predicate with the value
// its own pass gives, and no pass reuses the value of another.
func TestACustomPredicateParameterOverAScopeKeyIsReadInEachPass(t *testing.T) {
	_, fa := iterateAnswer(t, iteratePolicy("p", "true", `{"ruleId": "r", "target": "true", "effect": "ALLOW",
		"tenantId": "t1", "customPredicate": {"predicate": "owner", "params": {"o": "subject.permissionScope.k"}}}`), 2)
	const want = `{"logic":{"op":"OR","apply":[{"path":"s_0_r"},{"path":"s_1_r"}]},` +
		`"data":{"s_0_r":{"predicate":"owner","params":{"o":["v0"]}},` +
		`"s_1_r":{"predicate":"owner","params":{"o":["v1"]}}}}`
	if fa.Result != FilterCondition || customText(fa) != want {
		t.Errorf("check/filter(read) over passes k=v0, k=v1 = %s %s, want %s %s",
			fa.Result, customText(fa), FilterCondition, want)
	}
}

// filterOverGrants filters doc for read by a set that holds kids and iterates
// over the permission scope: grants give the values of its keys in each pass,
// and answers those of the GENERAL PIPs.
func filterOverGrants(t *testing.T, kids string, answers map[string]fixedAnswer, grants ...map[string][]jsonvalue.Value) FilterAnswer {
	t.Helper()
	set := `{"policySetId": "s", "status": "ACTIVE", "tenantId": "t1", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_OVERRIDES",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}, ` + kids + `}`
	scope := &Scope{Passes: make([]map[string]Resolved, len(grants)), grants: grants}
	fa, _ := filterCallsIn(t, set, pipsAtHosts(sortedKeys(answers)...), "doc", "read", answers, scope)
	return fa
}

// nestedSet is a set that holds policies.
func nestedSet(policies string) string {
	return `"policySets": [{"policySetId": "n", "status": "ACTIVE", "tenantId": "t1", "target": "true",
		"combiningAlgorithm": "DENY_OVERRIDES", ` + policies + `}]`
}

func TestThePassesThatGiveACustomPredicateEqualValuesShareItsEntry(t *testing.T) {
	kids := nestedSet(`"policies": [` + onePolicy("p", "DENY_OVERRIDES", `{"ruleId": "r", "target": "true", "effect": "ALLOW",
		"tenantId": "t1", "sqlPredicate": "a IN (${subject.permissionScope.j})",
		"customPredicate": {"predicate": "x", "params": {"v": "subject.permissionScope.k"}}}`) + `]`)
	pass := func(j, k string) map[string][]jsonvalue.Value {
		return map[string][]jsonvalue.Value{"j": {j}, "k": {k}}
	}
	got := filterOverGrants(t, kids, nil, pass("j0", "k0"), pass("j1", "k1"), pass("j2", "k0"))
	const want = `{"logic":{"op":"OR","apply":[{"path":"r"},{"path":"r#2"},{"path":"r"}]},"data":{` +
		`"r":{"predicate":"x","params":{"v":["k0"]}},"r#2":{"predicate":"x","params":{"v":["k1"]}}}}`
	if text := customText(got); got.Result != FilterCondition || text != want {
		t.Errorf("filter = %s %s, want %s %s", got.Result, text, FilterCondition, want)
	}
}

func TestACustomParameterOverASourceWithoutValuesIsAnEmptyArray(t *testing.T) {
	for _, source := range []string{"subject.p", "subject.permissionScope.k"} {
		t.Run(source, func(t *testing.T) {
			kids := `"policies": [` + onePolicy("p", "DENY_OVERRIDES", `{"ruleId": "r", "target": "true", "effect": "ALLOW",
				"tenantId": "t1", "customPredicate": {"predicate": "x", "params": {"v": "`+source+`"}}}`) + `]`
			got := filterOverGrants(t, kids, map[string]fixedAnswer{"p": {http.StatusOK, `[]`}},
				map[string][]jsonvalue.Value{"k": {}})
			const want = `{"logic":{"path":"s_0_r"},"data":{"s_0_r":{"predicate":"x","params":{"v":[]}}}}`
			if text := customText(got); got.Result != FilterCondition || text != want {
				t.Errorf("filter = %s %s, want %s %s", got.Result, text, FilterCondition, want)
			}
		})
	}
}

func TestAPassWithoutTheScopeKeyOfAPredicateDeniesAFilterThatDoesNotWriteIt(t *testing.T) {
	kids := `"policies": [` + onePolicy("p", "DENY_UNLESS_PERMIT",
		`{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1", "sqlPredicate": "a IN (${subject.permissionScope.k})"}`,
		`{"ruleId": "all", "target": "true", "effect": "ALLOW", "tenantId": "t1"}`) + `]`
	for _, tc := range []struct {
		name   string
		second map[string][]jsonvalue.Value
		want   string
	}{
		{"no key", map[string][]jsonvalue.Value{}, FilterDeny},
		{"a key without values", map[string][]jsonvalue.Value{"k": {}}, FilterAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := filterOverGrants(t, kids, nil, map[string][]jsonvalue.Value{"k": {"v"}}, tc.second)
			if got.Result != tc.want {
				t.Errorf("filter whose second pass has %s = %s, want %s", tc.name, got.Result, tc.want)
			}
		})
	}
}

func TestThePassesWhoseParametersTheAnswerWritesAlikeShareTheEntryOfACustomPredicate(t *testing.T) {
	kids := nestedSet(`"policies": [` + onePolicy("p", "DENY_OVERRIDES", `{"ruleId": "r", "target": "true", "effect": "ALLOW",
		"tenantId": "t1", "customPredicate": {"predicate": "x", "params":
		{"j": "subject.permissionScope.j", "k": "subject.permissionScope.k"}}}`) + `]`)
	pass := func(j, k jsonvalue.Value) map[string][]jsonvalue.Value {
		return map[string][]jsonvalue.Value{"j": {j}, "k": {k}}
	}
	integer := "1" + strings.Repeat("0", 400)
	for _, tc := range []struct {
		name          string
		first, second map[string][]jsonvalue.Value
		path          string // of the second pass
		data          string
	}{
		{"numbers above the range of a double", pass("a", jsonvalue.Number("1e400")), pass("a", jsonvalue.Number("1e401")), "r",
			`"r":{"predicate":"x","params":{"j":["a"],"k":["Infinity"]}}`},
		{"a number above the range of a double and the text Infinity", pass("a", jsonvalue.Number("1e400")), pass("a", "Infinity"), "r",
			`"r":{"predicate":"x","params":{"j":["a"],"k":["Infinity"]}}`},
		{"a number above the range of a double and one below", pass("a", jsonvalue.Number("1e400")), pass("a", jsonvalue.Number("-1e400")), "r#2",
			`"r":{"predicate":"x","params":{"j":["a"],"k":["Infinity"]}},` +
				`"r#2":{"predicate":"x","params":{"j":["a"],"k":["-Infinity"]}}`},
		{"a number above the range of a double and an integer as large", pass("a", jsonvalue.Number("1e400")), pass("a", jsonvalue.Number(integer)), "r#2",
			`"r":{"predicate":"x","params":{"j":["a"],"k":["Infinity"]}},` +
				`"r#2":{"predicate":"x","params":{"j":["a"],"k":[` + integer + `]}}`},
		{"no value and a null alone", map[string][]jsonvalue.Value{"j": {"a"}, "k": {}}, pass("a", nil), "r",
			`"r":{"predicate":"x","params":{"j":["a"],"k":[]}}`},
		{"two spellings of one number", pass("a", jsonvalue.Number("1.0")), pass("a", jsonvalue.Number("1.00")), "r#2",
			`"r":{"predicate":"x","params":{"j":["a"],"k":[1.0]}},` +
				`"r#2":{"predicate":"x","params":{"j":["a"],"k":[1.00]}}`},
		{"the values of two keys exchanged", pass("a", "b"), pass("b", "a"), "r#2",
			`"r":{"predicate":"x","params":{"j":["a"],"k":["b"]}},` +
				`"r#2":{"predicate":"x","params":{"j":["b"],"k":["a"]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := filterOverGrants(t, kids, nil, tc.first, tc.second)
			want := `{"logic":{"op":"OR","apply":[{"path":"r"},{"path":"` + tc.path + `"}]},"data":{` + tc.data + `}}`
			if text := customText(got); got.Result != FilterCondition || text != want {
				t.Errorf("filter = %s %s, want %s %s", got.Result, text, FilterCondition, want)
			}
		})
	}
}

func TestACustomPredicateParameterHoldsTheAnswerOfAPIP(t *testing.T) {
	kids := nestedSet(`"policies": [` + onePolicy("p", "DENY_OVERRIDES", `{"ruleId": "r", "target": "true", "effect": "ALLOW",
		"tenantId": "t1", "customPredicate": {"predicate": "x", "params": {"v": "subject.p"}}}`) + `]`)
	for _, tc := range []struct{ name, body, want string }{
		{"a list, ordered by text", `["c", "a", "b"]`, `["a","b","c"]`},
		{"a number as the whole body, whose placeholder stays", `5`, `"subject.p"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := filterOverGrants(t, kids, map[string]fixedAnswer{"p": {http.StatusOK, tc.body}}, nil)
			want := `{"logic":{"path":"r"},"data":{"r":{"predicate":"x","params":{"v":` + tc.want + `}}}}`
			if text := customText(got); got.Result != FilterCondition || text != want {
				t.Errorf("filter with the PIP body %s = %s %s, want %s %s", tc.body, got.Result, text, FilterCondition, want)
			}
		})
	}
}

func TestACustomPredicateParameterLeavesTheValuesOfThePermissionScopeAsTheyWere(t *testing.T) {
	kids := nestedSet(`"policies": [` + onePolicy("p", "DENY_OVERRIDES", `{"ruleId": "r", "target": "true", "effect": "ALLOW",
		"tenantId": "t1", "customPredicate": {"predicate": "x", "params": {"k": "subject.permissionScope.k"}}}`) + `]`)
	grant := map[string][]jsonvalue.Value{"k": {jsonvalue.Number("1e400"), jsonvalue.Number("-1e400")}}
	got := filterOverGrants(t, kids, nil, grant)
	const want = `{"logic":{"path":"r"},"data":{"r":{"predicate":"x","params":{"k":["Infinity","-Infinity"]}}}}`
	if text := customText(got); got.Result != FilterCondition || text != want {
		t.Errorf("filter = %s %s, want %s %s", got.Result, text, FilterCondition, want)
	}
	if want := []jsonvalue.Value{jsonvalue.Number("1e400"), jsonvalue.Number("-1e400")}; !reflect.DeepEqual(grant["k"], want) {
		t.Errorf("the grant holds %v after the filter, want %v", grant["k"], want)
	}
}

func TestAnEntryOfACustomPredicateCountsOnceAgainstOneMiBForThePassesThatShareIt(t *testing.T) {
	kids := nestedSet(`"policies": [` + onePolicy("p", "DENY_OVERRIDES", `{"ruleId": "r", "target": "true", "effect": "ALLOW",
		"tenantId": "t1", "customPredicate": {"predicate": "x", "params": {"v": "subject.p", "k": "subject.permissionScope.k"}}}`) + `]`)
	value := strings.Repeat("x", 600<<10)
	answers := map[string]fixedAnswer{"p": {http.StatusOK, `["` + value + `"]`}}
	for _, tc := range []struct {
		name, second, result string
		overLimit            bool
		custom               string
	}{
		{"two entries of 600 KiB", "-1e400", FilterDeny, true, "none"},
		{"one entry of 600 KiB", "1e401", FilterCondition, false, `{"logic":{"op":"OR","apply":[{"path":"r"},{"path":"r"}]},` +
			`"data":{"r":{"predicate":"x","params":{"k":["Infinity"],"v":["` + value + `"]}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := filterOverGrants(t, kids, answers, map[string][]jsonvalue.Value{"k": {jsonvalue.Number("1e400")}},
				map[string][]jsonvalue.Value{"k": {jsonvalue.Number(tc.second)}})
			if text := customText(got); got.Result != tc.result || got.OverLimit() != tc.overLimit || text != tc.custom {
				t.Errorf("filter over k=1e400 and k=%s = %s (reason %q) %.120q of %d bytes, want %s (over the limit: %t) %.120q of %d bytes",
					tc.second, got.Result, got.Reason, text, len(text), tc.result, tc.overLimit, tc.custom, len(tc.custom))
			}
		})
	}
}
