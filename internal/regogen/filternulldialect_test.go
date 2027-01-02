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
	"testing"

	"authz-agent/internal/jsonvalue"
)

// The reason names a rule without a predicate in the dialect only where one
// there would help to give the filter a text.
func TestAFilterIsDENYWhereADialectOfARuleHasNoText(t *testing.T) {
	const (
		set      = "DENY_UNLESS_PERMIT"
		allow    = `{"ruleId": "allow", "effect": "ALLOW", "tenantId": "t1", `
		deny     = `{"ruleId": "deny", "effect": "DENY", "tenantId": "t1", `
		rsql     = `"rsqlPredicate": "a==1"}`
		sql      = `"sqlPredicate": "a = 1"}`
		both     = `"rsqlPredicate": "a==1", "sqlPredicate": "a = 1"}`
		custom   = `"rsqlPredicate": "a==1", "customPredicate": {"predicate": "c", "params": {}}}`
		like     = `"rsqlPredicate": "a=like=1", "sqlPredicate": "a = 1"}`
		noSQL    = `the filter cannot be written in sqlFilterCondition`
		denyRule = `: the DENY rule set "s" > policy "p" > rule "deny" has no `
		denySQL  = noSQL + denyRule + `sqlPredicate`
		allowSQL = noSQL + `: the ALLOW rule set "s" > policy "p" > rule "allow" has no sqlPredicate`
	)
	overResource := deny + `"condition": "resource.x == 'v'"}`
	policies := func(ps ...string) []string { return ps }
	for _, tc := range []struct {
		name, alg      string
		policies       []string
		result, reason string
	}{
		{"a DENY rule without the dialect", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+both, deny+rsql)), FilterDeny, denySQL},
		{"a DENY rule with both dialects", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+both, deny+both)), FilterCondition, ""},
		{"a dialect of the DENY rule alone", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, deny+both)), FilterDeny, allowSQL},
		{"a dialect of a DENY rule whose rows PERMIT_OVERRIDES leaves without effect", set,
			policies(onePolicy("p", "PERMIT_OVERRIDES", allow+rsql, deny+both)), FilterDeny, allowSQL},
		{"a dialect of a DENY rule whose rows DENY_UNLESS_PERMIT leaves without effect", set,
			policies(onePolicy("p", "DENY_UNLESS_PERMIT", allow+rsql, deny+both)), FilterDeny, allowSQL},
		{"a dialect of a DENY rule whose condition reads the resource", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, deny+`"condition": "resource.x == 'v'", `+both)), FilterDeny, allowSQL},
		{"a dialect of a DENY rule whose target reads the resource", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, deny+`"target": "resource.x == 'v'", `+both)), FilterDeny, allowSQL},
		{"a dialect of a DENY rule in a policy whose target reads the resource", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql),
				`{"policyId": "q", "target": "resource.x == 'v'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
					"rules": [`+deny+both+`]}`), FilterCondition, ""},
		{"a dialect of a DENY rule whose condition is false", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, deny+`"condition": "subject.id == 'x'", `+both)), FilterCondition, ""},
		{"a dialect of a DENY rule whose target is false", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, deny+`"target": "subject.id == 'x'", `+both)), FilterCondition, ""},
		{"a dialect of a DENY rule beside a policy that allows every row", set,
			policies(onePolicy("p", "DENY_UNLESS_PERMIT", allow+`"target": "true"}`), onePolicy("q", "DENY_OVERRIDES", deny+both)),
			FilterAllow, ""},
		{"a dialect that DENY rules alone declare beside an ALLOW rule without a predicate", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+`"target": "true"}`, deny+sql)), FilterCondition, ""},
		{"a DENY rule without a customPredicate", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+custom, deny+rsql)), FilterDeny,
			`the filter cannot be written in customFilterCondition` + denyRule + `customPredicate`},
		{"a predicate without a negation", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+both, deny+like)), FilterDeny,
			`the filter cannot be written in rsqlFilterCondition`},
		{"a predicate without a negation beside a DENY rule without the dialect", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+both, deny+like, deny+sql)), FilterDeny,
			`the filter cannot be written in rsqlFilterCondition`},
		{"an ALLOW predicate without a negation", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+like, deny+sql)), FilterDeny,
			`the filter cannot be written in rsqlFilterCondition` + denyRule + `rsqlPredicate`},
		{"no dialect in common", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+sql, deny+rsql)), FilterDeny,
			`the filter cannot be written in rsqlFilterCondition, sqlFilterCondition: ` +
				`the ALLOW rule set "s" > policy "p" > rule "allow" has no rsqlPredicate; ` +
				`the DENY rule set "s" > policy "p" > rule "deny" has no sqlPredicate`},
		{"a DENY rule beside a policy that denies no row", "DENY_OVERRIDES",
			policies(onePolicy("p", "DENY_OVERRIDES", deny+rsql), onePolicy("q", "DENY_OVERRIDES", allow+both),
				onePolicy("r", "DENY_OVERRIDES", deny+both)), FilterDeny, denySQL},
		{"PERMIT_UNLESS_DENY", set,
			policies(onePolicy("p", "PERMIT_UNLESS_DENY", allow+sql, deny+rsql)), FilterDeny, denySQL},
		{"PERMIT_OVERRIDES", set,
			policies(onePolicy("p", "PERMIT_OVERRIDES", allow+both, deny+rsql)), FilterCondition, ""},
		{"an ALLOW rule for every row beside it", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+sql, allow+`"target": "true"}`, deny+rsql)), FilterDeny, denySQL},
		{"an ALLOW rule whose condition is false", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, allow+`"condition": "subject.id == 'x'", `+sql, deny+rsql)),
			FilterCondition, ""},
		{"an ALLOW rule whose target is false", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, allow+`"target": "subject.id == 'x'", `+sql, deny+rsql)),
			FilterCondition, ""},
		{"an ALLOW rule whose target reads the resource", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, allow+`"target": "resource.x == 'v'", `+sql, deny+rsql)),
			FilterCondition, ""},
		{"an ALLOW rule in a policy whose target reads the resource", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, deny+rsql),
				`{"policyId": "q", "target": "resource.x == 'v'", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
					"rules": [`+allow+sql+`]}`), FilterCondition, ""},
		{"a DENY rule over the resource without a predicate", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+sql, overResource), onePolicy("q", "DENY_OVERRIDES", allow+rsql)),
			FilterDeny, denySQL},
		{"a DENY rule without a predicate whose target reads the resource", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+sql, deny+`"target": "resource.x == 'v'"}`), onePolicy("q", "DENY_OVERRIDES", allow+rsql)),
			FilterDeny, denySQL},
		{"a dialect that another policy fills", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+both, deny+rsql), onePolicy("q", "DENY_OVERRIDES", allow+sql)),
			FilterCondition, ""},
		{"a DENY_UNLESS_PERMIT policy whose ALLOW rule lacks the dialect", "DENY_OVERRIDES",
			policies(onePolicy("p", "DENY_OVERRIDES", allow+both), onePolicy("q", "DENY_UNLESS_PERMIT", allow+rsql)),
			FilterDeny, noSQL + `: the ALLOW rule set "s" > policy "q" > rule "allow" has no sqlPredicate`},
		{"an ALLOW rule without the dialect beside a DENY rule without it", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, deny+rsql), onePolicy("q", "DENY_OVERRIDES", deny+both)),
			FilterDeny, allowSQL + `; the DENY rule set "s" > policy "p" > rule "deny" has no sqlPredicate`},
		{"an ALLOW rule over the resource without a predicate", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+`"condition": "resource.x == 'v'"}`),
				onePolicy("q", "DENY_OVERRIDES", allow+rsql, deny+both)), FilterDeny, allowSQL},
		{"a DENY rule for every row", set,
			policies(onePolicy("p", "DENY_OVERRIDES", allow+both, deny+`"target": "true"}`), onePolicy("q", "PERMIT_UNLESS_DENY", deny+like)),
			FilterDeny, `the filter cannot be written in rsqlFilterCondition`},
		{"a policy that cannot deny and whose target reads the resource", "DENY_OVERRIDES",
			policies(onePolicy("p", "DENY_OVERRIDES", allow+rsql, deny+both),
				`{"policyId": "q", "target": "resource.x == 'v'", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
					"rules": [`+allow+sql+`]}`), FilterDeny, allowSQL},
		{"two DENY rules without a common dialect and no ALLOW rule", set,
			policies(onePolicy("p", "PERMIT_UNLESS_DENY", deny+rsql, `{"ruleId": "other", "effect": "DENY", "tenantId": "t1", `+sql)),
			FilterDeny, `the filter cannot be written in rsqlFilterCondition, sqlFilterCondition: ` +
				`the DENY rule set "s" > policy "p" > rule "other" has no rsqlPredicate; ` +
				`the DENY rule set "s" > policy "p" > rule "deny" has no sqlPredicate`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := filterCalls(t, docSet("s", tc.alg, "", tc.policies), `{"pips": []}`, "doc", "read", nil)
			if got.Result != tc.result || got.Reason != tc.reason {
				t.Errorf("filter = %s, reason %q, want %s, reason %q", got.Result, got.Reason, tc.result, tc.reason)
			}
			if got.Result == FilterDeny && (len(got.Text) > 0 || got.Custom != nil) {
				t.Errorf("filter = DENY with the texts %v and custom %v, want none", got.Text, got.Custom)
			}
		})
	}
}

func TestTheReasonOfAFilterWithoutADialectNamesNoRuleBesideAPolicyThatMayDenyAnyRow(t *testing.T) {
	const (
		allow = `{"ruleId": "allow", "effect": "ALLOW", "tenantId": "t1", "sqlPredicate": "a = 1"}`
		like  = `{"ruleId": "like", "effect": "DENY", "tenantId": "t1", "rsqlPredicate": "a=like=1", "sqlPredicate": "a = 1"}`
	)
	for _, tc := range []struct{ name, target, reason string }{
		{"a target over the resource", "resource.x == 'v'", `the filter cannot be written in rsqlFilterCondition`},
		{"a target that fails", "subject.id == 'x'", `the filter cannot be written in rsqlFilterCondition: ` +
			`the ALLOW rule set "s" > policy "p" > rule "allow" has no rsqlPredicate`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sets := docSet("s", "DENY_OVERRIDES", "", []string{onePolicy("p", "DENY_OVERRIDES", allow),
				fmt.Sprintf(`{"policyId": "q", "target": %q, "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": []}`, tc.target)}) +
				"," + docSet("t", "DENY_OVERRIDES", "", []string{onePolicy("p", "PERMIT_UNLESS_DENY", like)})
			if got, _ := filterCalls(t, sets, `{"pips": []}`, "doc", "read", nil); got.Reason != tc.reason {
				t.Errorf("filter = %s, reason %q, want DENY, reason %q", got.Result, got.Reason, tc.reason)
			}
		})
	}
}

// A policy set with an iterate combines its passes, so the rule that lacks the
// dialect does so in each of them, and the reason names it once.
func TestTheReasonOfAFilterWithoutADialectNamesARuleInsideAnIterateOnce(t *testing.T) {
	set := docSet("s", "DENY_OVERRIDES", `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"},`,
		[]string{onePolicy("p", "DENY_OVERRIDES",
			`{"ruleId": "allow", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "a==${subject.permissionScope.k}"}`,
			`{"ruleId": "deny", "effect": "DENY", "tenantId": "t1", "sqlPredicate": "b = 1"}`)})
	scope := &Scope{Passes: make([]map[string]Resolved, 2), grants: []map[string][]jsonvalue.Value{{"k": {"x"}}, {"k": {"y"}}}}
	got, _ := filterCallsIn(t, set, `{"pips": []}`, "doc", "read", nil, scope)
	want := `the filter cannot be written in rsqlFilterCondition, sqlFilterCondition: ` +
		`the DENY rule set "s" > policy "p" > rule "deny" has no rsqlPredicate; ` +
		`the ALLOW rule set "s" > policy "p" > rule "allow" has no sqlPredicate`
	if got.Reason != want {
		t.Errorf("filter = %s, reason %q, want DENY, reason %q", got.Result, got.Reason, want)
	}
}
