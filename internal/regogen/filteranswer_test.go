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

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

const tooLong = 1<<20 + 1

// docSet is a set of resource type doc with algorithm alg, the fields of
// fields, and the policies policies.
func docSet(id, alg, fields string, policies []string) string {
	return fmt.Sprintf(`{"policySetId": %q, "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": %q, "tenantId": "t1", %s "policies": [%s]}`, id, alg, fields, strings.Join(policies, ","))
}

// onePolicy is policy id with algorithm alg and the rules rules.
func onePolicy(id, alg string, rules ...string) string {
	return fmt.Sprintf(`{"policyId": %q, "target": "true", "combiningAlgorithm": %q, "tenantId": "t1", "rules": [%s]}`,
		id, alg, strings.Join(rules, ","))
}

func TestTheFilterMeasuresOnlyThePredicatesOfItsAnswer(t *testing.T) {
	regular := func(alg, rules string) string {
		return fmt.Sprintf(`{"policySetId": "s", "status": "ACTIVE", "tenantId": "t1", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [{"policyId": "p", "target": "true", "tenantId": "t1",
			"combiningAlgorithm": %q, "rules": [%s]}]}`, alg, rules)
	}
	simplified := func(condition string) string {
		return fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "type": "SIMPLIFIED", "tenantId": "t1",
			"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [
			{"policyId": "p", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "r", "target": "subject.roles CONTAINS ANY 'R'", "condition": %q, "effect": "ALLOW",
			"tenantId": "t1", "rsqlPredicate": "o==${subject.p}"}]},
			{"policyId": "q", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "r2", "target": "subject.roles CONTAINS ANY 'R'", "condition": "true", "effect": "ALLOW",
			"tenantId": "t1", "rsqlPredicate": "a==1"}]}]}`, condition)
	}
	const (
		small  = `{"ruleId": "small", "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "a==1"}`
		all    = `{"ruleId": "all", "target": "true", "effect": "ALLOW", "tenantId": "t1"}`
		large  = `{"ruleId": "large", "target": "true", "effect": "ALLOW", "tenantId": "t1", "condition": %q, "rsqlPredicate": "o==${subject.p}"}`
		custom = `{"ruleId": "custom", "target": "true", "effect": "ALLOW", "tenantId": "t1", "condition": %q,
			"customPredicate": {"predicate": "c", "params": {"o": "subject.p"}}}`
		denied = `{"ruleId": "base", "target": "true", "effect": "ALLOW", "tenantId": "t1", "sqlPredicate": "a = 1"},
			{"ruleId": "deny", "target": "true", "effect": "DENY", "tenantId": "t1", "sqlPredicate": "b = 1", "rsqlPredicate": %q}`
	)
	for _, tc := range []struct{ name, set, want string }{
		{"a rule whose condition holds", regular("DENY_UNLESS_PERMIT", small+","+fmt.Sprintf(large, "subject.id == 'u1'")), FilterDeny},
		{"a rule whose condition is false", regular("DENY_UNLESS_PERMIT", small+","+fmt.Sprintf(large, "subject.id == 'x'")), FilterCondition},
		{"a rule beside one that allows every row", regular("DENY_UNLESS_PERMIT", fmt.Sprintf(large, "subject.id == 'u1'")+","+all), FilterAllow},
		{"a custom predicate whose condition holds", regular("DENY_UNLESS_PERMIT", small+","+fmt.Sprintf(custom, "subject.id == 'u1'")), FilterDeny},
		{"a custom predicate whose condition is false", regular("DENY_UNLESS_PERMIT", small+","+fmt.Sprintf(custom, "subject.id == 'x'")), FilterCondition},
		{"a simplified policy whose condition holds", simplified("subject.id == 'u1'"), FilterDeny},
		{"a simplified policy whose condition is false", simplified("subject.id == 'x'"), FilterCondition},
		{"a DENY rule whose RSQL has no negation", docSet("s", "DENY_UNLESS_PERMIT", "", []string{
			onePolicy("p", "DENY_OVERRIDES", fmt.Sprintf(denied, "o=like=${subject.p}")), onePolicy("q", "DENY_UNLESS_PERMIT", small)}),
			FilterCondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answers := map[string]fixedAnswer{"p": {200, `["` + strings.Repeat("x", tooLong) + `"]`}}
			got, calls := filterCalls(t, tc.set, pipsAtHosts("p"), "doc", "read", answers)
			if got.Result != tc.want || calls["p"] != 1 {
				t.Errorf("filter with %d bytes from p = %s, %d calls of p, want %s, one call", tooLong, got.Result, calls["p"], tc.want)
			}
		})
	}
}

// Each y holds 60000 bytes, so 18 of them pass the limit of the JSON.
func TestTheDataOfACustomConditionHoldsOnlyThePredicatesOfItsLogic(t *testing.T) {
	id := strings.Repeat("u", 60000)
	set := func(denyCustom string) string {
		var ys []string
		for i := range 18 {
			ys = append(ys, fmt.Sprintf(`{"ruleId": "y%d", "target": "true", "effect": "ALLOW", "tenantId": "t1",
				"customPredicate": {"predicate": "y", "params": {"v": "subject.id"}}}`, i))
		}
		return `{"policySetId": "s", "status": "ACTIVE", "tenantId": "t1", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [
			{"policyId": "p1", "target": "true", "tenantId": "t1", "combiningAlgorithm": "DENY_OVERRIDES", "rules": [` +
			strings.Join(ys, ",") + `, {"ruleId": "z", "target": "true", "effect": "DENY", "tenantId": "t1", "sqlPredicate": "z = 1"` + denyCustom + `}]},
			{"policyId": "p2", "target": "true", "tenantId": "t1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "rules": [
			{"ruleId": "x", "target": "true", "effect": "ALLOW", "tenantId": "t1", "sqlPredicate": "x = 1",
				"customPredicate": {"predicate": "x", "params": {}}}]}]}`
	}
	for _, tc := range []struct{ name, set, want, custom string }{
		{"a denied branch without a custom predicate", set(""), FilterCondition,
			`{"logic":{"path":"x"},"data":{"x":{"predicate":"x","params":{}}}}`},
		{"a denied branch with a custom predicate", set(`, "customPredicate": {"predicate": "z", "params": {}}`), FilterDeny, "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := filterOfRead(t, tc.set, map[string]Resolved{specKey("subj", "id"): {State: "VALUE", Value: id}})
			if text := customText(got); got.Result != tc.want || text != tc.custom {
				t.Errorf("filter = %s, custom of %d bytes %.200s, want %s, %s", got.Result, len(text), text, tc.want, tc.custom)
			}
		})
	}
}

func TestAFilterCallsTheSourcesOfAPredicateInOneOrderUpToTheFirstFailure(t *testing.T) {
	for _, tc := range []struct{ name, predicate string }{
		{"the parameters of a custom predicate", `"customPredicate": {"predicate": "c", "params": {"a": "subject.p", "b": "subject.q"}}`},
		{"the dialects", `"predicate": "a.eq(${subject.p})", "sqlPredicate": "a = ${subject.q}"`},
	} {
		for _, condition := range []string{"subject.id == 'u1'", "subject.id == 'x'"} {
			t.Run(tc.name+" where "+condition, func(t *testing.T) {
				set := fmt.Sprintf(`{"policySetId": "s", "status": "ACTIVE", "tenantId": "t1", "target": "resourceType == 'doc'",
					"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [{"policyId": "p", "target": "true", "tenantId": "t1",
					"combiningAlgorithm": "DENY_UNLESS_PERMIT", "rules": [{"ruleId": "r", "target": "true", "effect": "ALLOW",
					"tenantId": "t1", "condition": %q, %s}]}]}`, condition, tc.predicate)
				answers := map[string]fixedAnswer{"p": {500, ""}, "q": {500, ""}}
				for range 20 {
					got, calls := filterCalls(t, set, pipsAtHosts("p", "q"), "doc", "read", answers)
					if got.Result != FilterDeny || calls["p"] != 1 || calls["q"] != 0 {
						t.Fatalf("filter over two failed sources = %s, calls %v, want DENY after one call of p", got.Result, calls)
					}
				}
			})
		}
	}
}

func TestALeafIsItsPredicateAsWrittenAndItsRule(t *testing.T) {
	predicates := func() policyir.Predicates {
		return policyir.Predicates{Text: templatesOf(map[policyir.Dialect]string{policyir.DialectRSQL: "a==1"})}
	}
	sub := &substituter{req: &Request{}, m: &Module{}}
	x := sub.term(templates{}.of(predicates()), "r", -1)
	for _, tc := range []struct {
		name string
		y    *fexpr
		same bool
	}{
		{"one text and rule in another table", sub.term(templates{}.of(predicates()), "r", -1), true},
		{"another rule", sub.term(templates{}.of(predicates()), "q", -1), false},
	} {
		if got := x.key() == tc.y.key(); got != tc.same {
			t.Errorf("%s has the key of the leaf: %t, want %t", tc.name, got, tc.same)
		}
	}
}

func TestAnItemThatAnAnswerRepeatsInsideARepeatedListIsWrittenOnce(t *testing.T) {
	set := `{"policySetId": "s", "status": "ACTIVE", "tenantId": "t1", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [{"policyId": "p", "target": "true", "tenantId": "t1",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "rules": [{"ruleId": "r", "target": "true", "effect": "ALLOW",
		"tenantId": "t1", "rsqlPredicate": "o=in=(${subject.p})",
		"customPredicate": {"predicate": "c", "params": {"o": "subject.p"}}}]}]}`
	got, _ := filterCalls(t, set, pipsAtHosts("p"), "doc", "read",
		map[string]fixedAnswer{"p": {200, `[["b","a","b"],["b","a","b"]]`}})
	const wantText, wantCustom = `o=in=("a", "b")`, `["a","b"]`
	if text := got.Text[policyir.DialectRSQL]; text != wantText {
		t.Errorf("RSQL = %s, want %s", text, wantText)
	}
	entry, _ := got.Custom.Get("data")
	if text := jsonvalue.Encode(entry); !strings.Contains(text, wantCustom) {
		t.Errorf("data of the custom condition = %s, want the list %s", text, wantCustom)
	}
}

func TestAFilterWritesThePredicateOfEachRuleAndPassWhereTheTextsAreEqual(t *testing.T) {
	const rule = `{"ruleId": %q, "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": %q}`
	rules := func(id1, p1, id2, p2 string) string {
		return onePolicy("p", "DENY_UNLESS_PERMIT", fmt.Sprintf(rule, id1, p1), fmt.Sprintf(rule, id2, p2))
	}
	policies := func(id1, p1, id2, p2 string) string {
		return onePolicy("p1", "DENY_UNLESS_PERMIT", fmt.Sprintf(rule, id1, p1)) + "," +
			onePolicy("p2", "DENY_UNLESS_PERMIT", fmt.Sprintf(rule, id2, p2))
	}
	const iterate = `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},`
	for _, tc := range []struct{ name, fields, policies, want string }{
		{"one text in two rules", "", rules("r1", "q==3", "r2", "q==3"), "q==3,q==3"},
		{"two texts that become one", "", rules("r1", "q==${resourceType}", "r2", "q==doc"), "q==doc,q==doc"},
		{"two texts of one ruleId that become one", "", rules("r", "q==${resourceType}", "r", "q==doc"), "q==doc,q==doc"},
		{"one text in two policies", "", policies("r1", "q==3", "r2", "q==3"), "(q==3),(q==3)"},
		{"two texts of one ruleId in two policies", "", policies("r", "q==${resourceType}", "r", "q==doc"), "(q==doc),(q==doc)"},
		{"one text in two passes", iterate, onePolicy("p", "DENY_UNLESS_PERMIT", fmt.Sprintf(rule, "r", "q=in=${subject.permissionScope.k}")),
			`(q=in="y"),(q=in="y")`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pass := map[string][]jsonvalue.Value{"k": {"y"}}
			values := map[string]Resolved{`["subj","permissionScope.k"]`: resolved(t, "VALUE", `"y"`)}
			scope := &Scope{Passes: []map[string]Resolved{values, values}, grants: []map[string][]jsonvalue.Value{pass, pass}}
			got, _ := filterCallsIn(t, docSet("s", "DENY_UNLESS_PERMIT", tc.fields, []string{tc.policies}), `{"pips": [{"tenantId": "t1", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://s"}]}`,
				"doc", "read", nil, scope)
			if text := got.Text[policyir.DialectRSQL]; text != tc.want {
				t.Errorf("filter = %s %s, want %s; the legacy service writes the predicate of each rule and pass", got.Result, text, tc.want)
			}
		})
	}
}
