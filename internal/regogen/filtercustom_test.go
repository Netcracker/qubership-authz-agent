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
	"testing"
)

// The logic of customFilterCondition combines the customPredicates as the
// filter combines their rules: two ALLOW rules of a DENY_UNLESS_PERMIT
// policy under OR, a DENY rule of a DENY_OVERRIDES set under AND NOT. An AND
// one of whose parts has no customPredicate has no logic, and an OR keeps the
// parts that have one.
func TestCustomFilterConditionCombinesTheCustomPredicatesAsTheirRules(t *testing.T) {
	rule := func(id, effect, predicate string) string {
		return `{"ruleId": "` + id + `", "target": "true", "effect": "` + effect + `", "tenantId": "t1", ` + predicate + `}`
	}
	custom := func(name string) string {
		return `"customPredicate": {"predicate": "` + name + `", "params": {}}`
	}
	policy := func(id, alg string, rules ...string) string {
		out := `{"policyId": "` + id + `", "target": "true", "combiningAlgorithm": "` + alg + `", "tenantId": "t1", "rules": [`
		for i, r := range rules {
			if i > 0 {
				out += ", "
			}
			out += r
		}
		return out + `]}`
	}
	set := func(policies string) string {
		return `{"policySetId": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "policies": [` + policies + `]}`
	}
	// data is the data of customFilterCondition for pairs of a rule and
	// the name of its customPredicate
	data := func(pairs ...string) string {
		out := `"data":{`
		for i := 0; i < len(pairs); i += 2 {
			if i > 0 {
				out += ","
			}
			out += `"` + pairs[i] + `":{"predicate":"` + pairs[i+1] + `","params":{}}`
		}
		return out + `}`
	}
	for _, tc := range []struct{ name, sets, want string }{
		{"two ALLOW rules and a DENY rule",
			set(policy("a", "DENY_UNLESS_PERMIT", rule("a1", "ALLOW", custom("x")), rule("a2", "ALLOW", custom("y"))) +
				", " + policy("d", "DENY_OVERRIDES", rule("d1", "DENY", custom("z")))),
			`{"logic":{"op":"AND","apply":[{"op":"OR","apply":[{"path":"a1"},{"path":"a2"}]},` +
				`{"op":"NOT","apply":[{"path":"d1"}]}]},` + data("a1", "x", "a2", "y", "d1", "z") + `}`},
		{"an AND one of whose parts has only an rsqlPredicate",
			set(policy("a", "DENY_UNLESS_PERMIT", rule("a1", "ALLOW", custom("x"))) +
				", " + policy("d", "DENY_OVERRIDES", rule("d1", "DENY", `"rsqlPredicate": "b==1"`))), `none`},
		{"an OR one of whose parts has only an rsqlPredicate",
			set(policy("a", "DENY_UNLESS_PERMIT", rule("a1", "ALLOW", custom("x")),
				rule("a2", "ALLOW", `"rsqlPredicate": "b==1"`))), `{"logic":{"path":"a1"},` + data("a1", "x") + `}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := customText(filterOfRead(t, tc.sets, nil)); got != tc.want {
				t.Errorf("customFilterCondition = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestACustomPredicateKeepsItsLiteralParametersBesideAValueOfTheSubject(t *testing.T) {
	got, _ := filterCalls(t, docSet("s", "DENY_OVERRIDES", "", []string{onePolicy("p", "DENY_OVERRIDES",
		`{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1", "customPredicate": {"predicate": "x",
		"params": {"off": false, "on": true, "user": "subject.id", "word": "resource"}}}`)}), `{"pips": []}`, "doc", "read", nil)
	const want = `{"logic":{"path":"r"},"data":{"r":{"predicate":"x",` +
		`"params":{"off":false,"on":true,"user":"u1","word":"resource"}}}}`
	if text := customText(got); got.Result != FilterCondition || text != want {
		t.Errorf("filter = %s %s, want %s %s", got.Result, text, FilterCondition, want)
	}
}
