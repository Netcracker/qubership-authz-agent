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
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
)

// lacksRSQL ends the warning of a DENY rule without an rsqlPredicate beside
// the ALLOW rule of listSet.
const lacksRSQL = `: the DENY rule lacks rsqlPredicate, and the rule set "s" > policy "p" > rule "allow" ` +
	`has such a predicate, so the list of a client that reads one of these dialects can lack rows because of the DENY rule, ` +
	`and check/filter can answer DENY to the clients of every dialect if nothing else leaves rows in such a dialect`

// lacksSQL is the warning of the ALLOW rule of listSet beside a DENY rule with
// an sqlPredicate.
const lacksSQL = `policies: tenant a: set "s" > policy "p" > rule "allow": the ALLOW rule lacks sqlPredicate, ` +
	`which the DENY rule set "s" > policy "q" > rule "deny" has, ` +
	`so check/filter can answer DENY to the clients of every dialect because of the ALLOW rule`

// emptiesList ends the warning of a DENY rule without a predicate.
const emptiesList = `: the DENY rule depends on the resource and has no predicate, ` +
	`so check/filter can answer DENY because of the DENY rule, whatever dialect the client reads`

// calculationResult is the result of r for a filter of resourceType in tenant
// a by the user u1, who holds the role R.
func calculationResult(t *testing.T, r *Registry, resourceType string) string {
	t.Helper()
	return calculationResultOf(t, r, `{"sub": "u1", "realm_access": {"roles": ["R"]}}`, resourceType)
}

// calculationResultOf is calculationResult for the subject of the claims.
func calculationResultOf(t *testing.T, r *Registry, subject, resourceType string) string {
	t.Helper()
	claims := mustObject(t, subject).(*jsonvalue.Object)
	op := "read"
	a, err := r.Filter(t.Context(), FilterRequest{Subject: Subject{Tenant: "a", Claims: claims},
		ResourceType: resourceType, Operation: &op})
	if err != nil {
		t.Fatalf("Filter(%s, read): %v", resourceType, err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var answer struct{ CalculationResult string }
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatal(err)
	}
	return answer.CalculationResult
}

// listSet is a set of tenant a on doc with algorithm: a policy lists the rows
// c==1 for the role R, and another holds rule.
func listSet(algorithm, rule string) string {
	return fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": %q,
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "a",
			"rules": [{"ruleId": "allow", "target": "subject.roles CONTAINS 'R'", "effect": "ALLOW", "tenantId": "a",
				"rsqlPredicate": "c==1"}]},
			{"policyId": "q", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a", "rules": [%s]}]}`,
		algorithm, rule)
}

func TestALoadWarnsOfARuleThatEmptiesTheList(t *testing.T) {
	t.Parallel()
	const warning = `policies: tenant a: set "s" > policy "q" > rule "deny"` + emptiesList
	const denies = `{"ruleId": "deny", "effect": "DENY", "tenantId": "a", `
	for _, tc := range []struct {
		name, algorithm, rule, want string
		warnings                    []string
	}{
		{"a condition over the resource under DENY_OVERRIDES", "DENY_OVERRIDES",
			denies + `"condition": "resource.a == 'x'"}`, "DENY", []string{warning}},
		{"a condition over the resource under PERMIT_UNLESS_DENY", "PERMIT_UNLESS_DENY",
			denies + `"condition": "resource.a == 'x'"}`, "DENY", []string{warning}},
		{"a target over the resource", "DENY_OVERRIDES",
			denies + `"target": "resource.a == 'x'"}`, "DENY", []string{warning}},
		{"a decision on another operation, which denies by the resource", "DENY_OVERRIDES",
			denies + `"condition": "subject allowed 'write' on resource"},
				{"ruleId": "write", "effect": "DENY", "tenantId": "a", "target": "operation == 'write'",
					"condition": "resource.a == 'x'", "rsqlPredicate": "a==x"}`, "DENY", []string{warning}},
		{"the null literal, which reads the member null of the resource", "DENY_OVERRIDES",
			denies + `"condition": "subject.name != null"}`, "DENY", []string{warning}},
		{"a predicate in a dialect that the list does not use", "DENY_OVERRIDES",
			denies + `"condition": "resource.a == 'x'", "sqlPredicate": "a = 'x'"}`, "DENY",
			[]string{lacksSQL, `policies: tenant a: set "s" > policy "q" > rule "deny"` + lacksRSQL}},
		{"a predicate in the dialect of the list and in another one", "DENY_OVERRIDES",
			denies + `"condition": "resource.a == 'x'", "rsqlPredicate": "a==x", "sqlPredicate": "a = 'x'"}`, "DENY", []string{lacksSQL}},
		{"a predicate in another dialect under DENY_UNLESS_PERMIT", "DENY_UNLESS_PERMIT",
			denies + `"condition": "resource.a == 'x'", "rsqlPredicate": "a==x", "sqlPredicate": "a = 'x'"}`, "DENY", []string{lacksSQL}},
		{"a predicate", "DENY_OVERRIDES",
			denies + `"condition": "resource.a == 'x'", "rsqlPredicate": "a==x"}`, "USE_FILTER_CONDITION", nil},
		{"a predicate beside a target over the resource", "DENY_OVERRIDES",
			denies + `"target": "resource.b == 'y'", "condition": "resource.a == 'x'", "rsqlPredicate": "a==x"}`,
			"USE_FILTER_CONDITION", nil},
		{"a condition over the operation", "DENY_OVERRIDES",
			denies + `"condition": "operation == 'write'"}`, "USE_FILTER_CONDITION", nil},
		{"PERMIT_OVERRIDES", "PERMIT_OVERRIDES",
			denies + `"condition": "resource.a == 'x'"}`, "USE_FILTER_CONDITION", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := &warnings{}
			r := New(Config{}, tab(t), w)
			load(t, r, ``, listSet(tc.algorithm, tc.rule))
			if got := calculationResult(t, r, "doc"); got != tc.want {
				t.Errorf("Filter(doc, read) for the role R = %s, want %s", got, tc.want)
			}
			if !slices.Equal(w.lines, tc.warnings) {
				t.Errorf("warnings of the load = %q, want %q", w.lines, tc.warnings)
			}
		})
	}
}

func TestALaterLoadWarnsOnlyOfTheNewRulesThatEmptyTheList(t *testing.T) {
	t.Parallel()
	rule := func(id string) string {
		return `{"ruleId": "` + id + `", "effect": "DENY", "tenantId": "a", "condition": "resource.a == 'x'"}`
	}
	w := &warnings{}
	r := New(Config{}, tab(t), w)
	for _, step := range []struct {
		name string
		sets []string
		want []string
	}{
		{"the first load", []string{listSet("DENY_OVERRIDES", rule("r1"))},
			[]string{`policies: tenant a: set "s" > policy "q" > rule "r1"` + emptiesList}},
		{"another tenant added", []string{listSet("DENY_OVERRIDES", rule("r1")), set("b", "true")}, nil},
		{"a rule added before the first", []string{listSet("DENY_OVERRIDES", rule("r0")+","+rule("r1"))},
			[]string{`policies: tenant a: set "s" > policy "q" > rule "r0"` + emptiesList}},
	} {
		w.lines = nil
		load(t, r, ``, step.sets...)
		if !slices.Equal(w.lines, step.want) {
			t.Errorf("warnings of %s = %q, want %q", step.name, w.lines, step.want)
		}
	}
	th, _ := tenantHealth(r, "a")
	want := []string{`set "s" > policy "q" > rule "r0"` + emptiesList, `set "s" > policy "q" > rule "r1"` + emptiesList}
	if !slices.Equal(th.Warnings, want) {
		t.Errorf("warnings of tenant a in Health = %q, want %q", th.Warnings, want)
	}
}

func TestALaterLoadDoesNotWarnAgainWhereOnlyTheCauseOfAnEmptyListChanged(t *testing.T) {
	t.Parallel()
	list := func(allowID, allowed, denied string) string {
		return strings.NewReplacer(`"ruleId": "allow"`, `"ruleId": "`+allowID+`"`, `"rsqlPredicate": "c==1"`, allowed).Replace(
			listSet("DENY_OVERRIDES", `{"ruleId": "deny", "effect": "DENY", "tenantId": "a", "condition": "resource.a == 'x'"`+denied+`}`))
	}
	const sql, both = `, "sqlPredicate": "a = 'x'"`, `, "sqlPredicate": "a = 'x'", "rsqlPredicate": "a==x"`
	const rsql = `"rsqlPredicate": "c==1"`
	const listed = rsql + `, "sqlPredicate": "c = 1"`
	const custom = `, "customPredicate": {"predicate": "c", "params": {}}`
	w := &warnings{}
	r := New(Config{}, tab(t), w)
	for _, step := range []struct {
		name, set string
		lines     int
	}{
		{"the first load", list("allow", listed, sql), 1},
		{"another ID of the ALLOW rule", list("list", listed, sql), 0},
		{"another dialect of the ALLOW rule", list("list", listed+custom, sql), 0},
		{"a DENY rule without a predicate", list("list", listed+custom, ""), 0},
		{"a DENY rule with each dialect", list("allow", listed, both), 0},
		{"a DENY rule that lacks a dialect again", list("allow", listed, sql), 1},
		{"an ALLOW rule that lacks a dialect of the DENY rule", list("allow", rsql, both), 1},
		{"another dialect of the DENY rule", list("allow", rsql, both+custom), 0},
	} {
		w.lines = nil
		load(t, r, ``, step.set)
		if len(w.lines) != step.lines {
			t.Errorf("warnings of the load with %s = %q, want %d", step.name, w.lines, step.lines)
		}
	}
}

func TestTheWarningOfARuleThatEmptiesTheListEscapesAndCutsItsID(t *testing.T) {
	t.Parallel()
	w := &warnings{}
	load(t, New(Config{}, tab(t), w), ``, listSet("DENY_OVERRIDES",
		`{"ruleId": "r\n`+strings.Repeat("x", 100)+`", "effect": "DENY", "tenantId": "a", "condition": "resource.a == 'x'"}`))
	want := []string{`policies: tenant a: set "s" > policy "q" > rule "r\n` + strings.Repeat("x", 62) + `"…` + emptiesList}
	if !slices.Equal(w.lines, want) {
		t.Errorf("warnings of the load = %q, want %q", w.lines, want)
	}
}

// listShape is a top-level set over a nested set over a policy that holds a
// DENY rule on resource.a without a predicate, and an ALLOW rule at one of the
// three levels. An empty iterate is a nested set without one. With dialects, the
// ALLOW rule has a predicate in RSQL and SQL, and the DENY rule one in RSQL.
type listShape struct {
	root, iterate, nested, policy string
	nestedTarget, policyTarget    string
	allowAt                       string
	dialects                      bool
}

func (s listShape) String() string {
	return fmt.Sprintf("top set %s > nested set %s (iterate %q, target %s) > policy %s (target %s), ALLOW rule in the %s, dialects %t",
		s.root, s.nested, s.iterate, s.nestedTarget, s.policy, s.policyTarget, s.allowAt, s.dialects)
}

// set returns the set of s for a resource type, with the DENY rule where deny
// is set.
func (s listShape) set(resourceType string, deny bool) string {
	var allowed, denied string
	if s.dialects {
		allowed, denied = `, "rsqlPredicate": "c==1", "sqlPredicate": "c = 1"`, `, "rsqlPredicate": "a==x"`
	}
	allow := `{"ruleId": "allow", "target": "true", "effect": "ALLOW", "tenantId": "a"` + allowed + `}`
	allowPolicy := func(level string) string {
		if s.allowAt != level {
			return ""
		}
		return `{"policyId": "ally", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "a",
			"rules": [` + allow + `]}`
	}
	var rules []string
	if s.allowAt == "policy" {
		rules = append(rules, allow)
	}
	if deny {
		rules = append(rules, `{"ruleId": "deny", "target": "true", "condition": "resource.a == 'x'", "effect": "DENY", "tenantId": "a"`+denied+`}`)
	}
	policies := []string{fmt.Sprintf(`{"policyId": "p", "target": %q, "combiningAlgorithm": %q, "tenantId": "a", "rules": [%s]}`,
		s.policyTarget, s.policy, strings.Join(rules, ","))}
	if ally := allowPolicy("nested set"); ally != "" {
		policies = append(policies, ally)
	}
	iterate := ""
	if s.iterate != "" {
		iterate = fmt.Sprintf(`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": %q},`, s.iterate)
	}
	return fmt.Sprintf(`{"policySetId": %[1]q, "name": %[1]q, "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == '%[1]s'", "combiningAlgorithm": %[2]q, "policies": [%[3]s],
		"policySets": [{"policySetId": "n-%[1]s", "name": "n", "status": "ACTIVE", "tenantId": "a", "target": %[4]q,
			"combiningAlgorithm": %[5]q, %[6]s "policies": [%[7]s]}]}`,
		resourceType, s.root, allowPolicy("top set"), s.nestedTarget, s.nested, iterate, strings.Join(policies, ","))
}

// Where the filter lists rows without the DENY rule and answers DENY with it,
// the load warns of the rule. The converse does not hold: ADR-0099 R15 lets the
// load name a rule that leaves the answer as it is.
func TestEveryDenyRuleThatTurnsAListIntoDenyIsWarnedOf(t *testing.T) {
	t.Parallel()
	algorithms := []string{"DENY_OVERRIDES", "PERMIT_OVERRIDES", "DENY_UNLESS_PERMIT", "PERMIT_UNLESS_DENY"}
	const overResource = "resource.b == 'x'"
	var sets, iterates, dialects []listShape
	for _, root := range algorithms {
		for _, nested := range algorithms {
			for _, policy := range algorithms {
				for _, targets := range [][2]string{{"true", "true"}, {overResource, "true"}, {"true", overResource}} {
					for _, allowAt := range []string{"top set", "policy"} {
						sets = append(sets, listShape{root: root, nested: nested, policy: policy,
							nestedTarget: targets[0], policyTarget: targets[1], allowAt: allowAt})
					}
				}
			}
			for _, iterate := range algorithms {
				for _, allowAt := range []string{"top set", "nested set"} {
					iterates = append(iterates, listShape{root: root, iterate: iterate, nested: nested, policy: "DENY_OVERRIDES",
						nestedTarget: "true", policyTarget: "true", allowAt: allowAt})
				}
			}
		}
	}
	for _, s := range slices.Concat(sets, iterates) {
		if s.nestedTarget == "true" && s.policyTarget == "true" {
			s.dialects = true
			dialects = append(dialects, s)
		}
	}
	for _, tc := range []struct {
		name   string
		shapes []listShape
	}{{"nested sets", sets}, {"nested sets with iterate", iterates}, {"rules in two dialects", dialects}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			scope, _ := countingServer(t, "/api/v1/permission-scope/user/u1/policies",
				`{"permissionScope": [{"policies": [{"scopeItems": [{"key": "domain", "values": [{"id": "y"}]}]}]}]}`)
			var sets []string
			for i, s := range tc.shapes {
				sets = append(sets, s.set(fmt.Sprintf("with-%d", i), true), s.set(fmt.Sprintf("without-%d", i), false))
			}
			r := pipRegistry(t)
			load(t, r, `{"tenantId": "a", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "`+
				scope.URL+`"}`, sets...)
			th, _ := tenantHealth(r, "a")
			emptied := 0
			for i, s := range tc.shapes {
				with, without := fmt.Sprintf("with-%d", i), fmt.Sprintf("without-%d", i)
				if calculationResult(t, r, with) != "DENY" || calculationResult(t, r, without) == "DENY" {
					continue
				}
				emptied++
				if !slices.ContainsFunc(th.Warnings, func(w string) bool { return strings.HasPrefix(w, `set "`+with+`" `) }) {
					t.Errorf("the DENY rule empties the list and draws no warning: %s", s)
				}
			}
			if emptied == 0 {
				t.Error("no DENY rule of the shapes empties the list")
			}
		})
	}
}
