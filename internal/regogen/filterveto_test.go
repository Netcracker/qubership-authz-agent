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
	"authz-agent/internal/regogen/spectables"
)

// filterOfRead answers check/filter for a read of doc over the policy sets
// sets of tenant t1 by a subject in role R, whose GENERAL PIPs subject.g and subject.h resolve to
// values.
func filterOfRead(t *testing.T, sets string, values map[string]Resolved) FilterAnswer {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+sets+`]}`), []byte(`{"pips": [
		{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
		{"tenantId": "t1", "name": "subject.h", "pipType": "GENERAL", "url": "http://h"}]}`))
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
	req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Values: ofUser(values), Roles: []jsonvalue.Value{"R"}}
	return evalFilter(t, m, prepareFilter(t, m), req)
}

// A leaf the filter cannot read row by row, such as subject allowed over a
// decision that read a failed source, is unknown on every row where the
// check reads it as unknown, so it neither drops the veto of a failed
// comparison beside it nor lets its rule keep the predicate.
func TestALeafUnknownOnEveryRowKeepsTheFilterWithinTheCheck(t *testing.T) {
	const (
		allowAll = `{"policySetId": "s1", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1", "policies": [{"policyId": "p1",
			"target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
			"rules": [{"ruleId": "r1", "target": "true", "effect": "ALLOW", "tenantId": "t1"}]}]}`
		// the write decision denies the resource whole where subject.g failed
		writeOverG = `{"policySetId": "s3", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "policies": [{"policyId": "p3",
			"target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
			"rules": [{"ruleId": "r5", "target": "operation == 'write'", "condition": "subject.g == 'x'",
			"effect": "DENY", "tenantId": "t1"}]}]}`
		readRule = `{"policySetId": "s2", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "policies": [{"policyId": "p2",
			"target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
			"rules": [{"ruleId": "r4", "target": "%s", "condition": "%s", "effect": "%s", "tenantId": "t1"}]}]}`
		writeAllowedUnlessG = `{"policySetId": "w", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
			"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "w1", "target": "operation == 'write'", "effect": "ALLOW", "tenantId": "t1"},
			{"ruleId": "w2", "target": "operation == 'write'", "condition": "subject.g == 'x'", "effect": "ALLOW",
			"tenantId": "t1"}]}]}`
		readIfWritable = `{"policySetId": "r", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
			"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "r1", "target": "operation == 'read'",
			"condition": "%s", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "b==\"z\""}]}]}`
		// a DENY rule with a predicate beside an ALLOW rule over every row
		readBeside = `{"policySetId": "r", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "policies": [{"policyId": "p",
			"target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
			"rules": [{"ruleId": "r0", "target": "operation == 'read'", "effect": "ALLOW", "tenantId": "t1"},
			{"ruleId": "r1", "target": "%s", "condition": "%s", "effect": "DENY", "tenantId": "t1",
			"rsqlPredicate": "b==\"z\""}]}]}`
		simplifiedIfWritable = `{"policySetId": "r", "status": "ACTIVE", "type": "SIMPLIFIED",
			"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"policies": [{"policyId": "q", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "t1", "rules": [{"ruleId": "r", "target": "subject.roles CONTAINS ANY 'R'",
			"condition": "%s", "effect": "ALLOW", "tenantId": "t1",
			"rsqlPredicate": "a==\"y\""}]}]}`
	)
	readRuleOf := func(target, condition, effect string) string {
		return fmt.Sprintf(readRule, target, condition, effect)
	}
	failed := map[string]Resolved{`["subj","g"]`: resolved(t, "ERROR", ""), `["subj","h"]`: resolved(t, "ERROR", "")}
	answered := map[string]Resolved{`["subj","g"]`: resolved(t, "VALUE", `"x"`),
		`["subj","h"]`: resolved(t, "VALUE", `"x"`)}
	tests := []struct {
		name   string
		sets   string
		values map[string]Resolved
		want   string
		// bound says why the filter answers DENY where the check allows
		// some rows
		bound string
	}{
		{"an ALLOW rule over subject allowed beside a failed comparison, sources failed",
			allowAll + "," + writeOverG + "," + readRuleOf("operation == 'read'",
				"subject allowed 'write' on resource AND resource.a == subject.h", "ALLOW"), failed, FilterDeny, ""},
		{"a failed rule of another operation, sources failed", allowAll + "," + writeOverG, failed, FilterAllow, ""},
		{"an ALLOW rule over subject allowed beside a failed comparison, sources answered",
			allowAll + "," + writeOverG + "," + readRuleOf("operation == 'read'",
				"subject allowed 'write' on resource AND resource.a == subject.h", "ALLOW"), answered, FilterAllow, ""},
		{"the failed comparison before subject allowed, sources failed",
			allowAll + "," + writeOverG + "," + readRuleOf("operation == 'read'",
				"resource.a == subject.h AND subject allowed 'write' on resource", "ALLOW"), failed, FilterDeny, ""},
		{"a DENY rule over subject allowed beside a failed comparison, sources failed",
			allowAll + "," + writeOverG + "," + readRuleOf("operation == 'read'",
				"subject allowed 'write' on resource AND resource.a == subject.h", "DENY"), failed, FilterDeny, ""},
		{"subject allowed over a decision that reads the same rule, sources failed",
			allowAll + "," + readRuleOf("true", "subject allowed 'write' on resource AND resource.a == subject.h",
				"ALLOW"), failed, FilterDeny, ""},
		{"subject allowed over a decision that reads the same rule, sources answered",
			allowAll + "," + readRuleOf("true", "subject allowed 'write' on resource AND resource.a == subject.h",
				"ALLOW"), answered, FilterAllow, ""},
		{"a predicate under subject allowed over a failed decision, sources failed",
			writeAllowedUnlessG + "," + fmt.Sprintf(readIfWritable, "subject allowed 'write' on resource"), failed, FilterDeny, ""},
		{"a predicate under subject allowed over a failed decision, sources answered",
			writeAllowedUnlessG + "," + fmt.Sprintf(readIfWritable, "subject allowed 'write' on resource"), answered, FilterCondition, ""},
		{"a simplified predicate under subject allowed over a failed decision, sources failed",
			writeAllowedUnlessG + "," + fmt.Sprintf(simplifiedIfWritable, "subject allowed 'write' on resource"), failed, FilterDeny, ""},
		{"a simplified predicate under subject allowed over a failed decision, sources answered",
			writeAllowedUnlessG + "," + fmt.Sprintf(simplifiedIfWritable, "subject allowed 'write' on resource"), answered, FilterCondition, ""},
		{"a simplified predicate under subject allowed OR a leaf over the resource, sources failed",
			writeAllowedUnlessG + "," + fmt.Sprintf(simplifiedIfWritable, "subject allowed 'write' on resource OR resource.b == 'z'"),
			failed, FilterDeny, "; the check allows the rows with a = 'y' and b = 'z', which the filter does not write apart from the condition"},
		{"a simplified predicate under subject allowed OR a leaf over the resource, sources answered",
			writeAllowedUnlessG + "," + fmt.Sprintf(simplifiedIfWritable, "subject allowed 'write' on resource OR resource.b == 'z'"),
			answered, FilterCondition, ""},
		{"a predicate under subject allowed OR a leaf over the resource, sources failed",
			writeAllowedUnlessG + "," + fmt.Sprintf(readIfWritable,
				"subject allowed 'write' on resource OR resource.a == 'y'"), failed, FilterDeny,
			"; the check allows the rows with a = 'y', which the filter does not write apart from the predicate"},
		{"a predicate under subject allowed OR a leaf over the resource, sources answered",
			writeAllowedUnlessG + "," + fmt.Sprintf(readIfWritable,
				"subject allowed 'write' on resource OR resource.a == 'y'"), answered, FilterCondition, ""},
		{"a DENY predicate under subject allowed AND a leaf over the resource, sources failed",
			writeAllowedUnlessG + "," + fmt.Sprintf(readBeside, "operation == 'read'", "subject allowed 'write' on resource AND resource.a == 'y'"),
			failed, FilterDeny, "; the check allows the rows with a other than 'y', which the filter does not write apart from the predicate"},
		{"a DENY predicate under subject allowed and a target over the resource, sources failed",
			writeAllowedUnlessG + "," + fmt.Sprintf(readBeside, "resource.c == 'q'", "subject allowed 'write' on resource"),
			failed, FilterDeny, "; the check allows the rows with c other than 'q', which the filter does not write apart from the predicate"},
		{"a DENY predicate under subject allowed AND a leaf over the resource, sources answered",
			writeAllowedUnlessG + "," + fmt.Sprintf(readBeside, "operation == 'read'", "subject allowed 'write' on resource AND resource.a == 'y'"),
			answered, FilterCondition, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := filterOfRead(t, tt.sets, tt.values); got.Result != tt.want {
				t.Errorf("check/filter(read) = %s %v, want %s%s", got.Result, got.Text, tt.want, tt.bound)
			}
		})
	}
}

// Kleene's OR is true where one operand is true, whatever the other holds,
// so an operand that reads a failed source and the resource vetoes no row
// beside an operand that holds on every row, in either order; beside one
// that is false, it vetoes every row. A sibling rule allows every row, so
// only the veto makes the answer DENY.
func TestAnOROperandThatHoldsKeepsAFailedOperandFromVetoing(t *testing.T) {
	const sets = `{"policySetId": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
		"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"rules": [{"ruleId": "a", "target": "true", "effect": "ALLOW", "tenantId": "t1"},
		{"ruleId": "r", "target": "true", "condition": "%s", "effect": "ALLOW", "tenantId": "t1"}]}]}`
	failed := map[string]Resolved{`["subj","h"]`: resolved(t, "ERROR", ""),
		`["subj","roles"]`: resolved(t, "VALUE", `["R"]`)}
	for _, tt := range []struct{ condition, want string }{
		{"subject.roles CONTAINS 'R' OR subject.h == 'x' AND resource.a == 'y'", FilterAllow},
		{"subject.h == 'x' AND resource.a == 'y' OR subject.roles CONTAINS 'R'", FilterAllow},
		{"subject.roles CONTAINS 'Q' OR subject.h == 'x' AND resource.a == 'y'", FilterDeny},
	} {
		t.Run(tt.condition, func(t *testing.T) {
			if got := filterOfRead(t, fmt.Sprintf(sets, tt.condition), failed); got.Result != tt.want {
				t.Errorf("check/filter(read) for roles [R], subject.h failed = %s %v, want %s",
					got.Result, got.Text, tt.want)
			}
		})
	}
}

// Two isolated policies of one set each fail under their own target in
// check/filter: the read is denied where the policy whose target holds fails
// under DENY_OVERRIDES, whichever of the two comes first, and the policy
// beside them permits where neither target holds.
func TestTwoIsolatedPoliciesFailUnderTheirOwnTargetsInTheFilter(t *testing.T) {
	const set = `{"policySetId": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "policies": [%s, %s,
		{"policyId": "p3", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		 "rules": [{"ruleId": "r3", "target": "true", "effect": "ALLOW", "tenantId": "t1"}]}]}`
	// isolated is a policy under target whose MATCH pattern does not compile
	isolated := func(id, target string) string {
		return fmt.Sprintf(`{"policyId": %q, "target": %q,
			"combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1", "rules": [{"ruleId": "r%s",
			"target": "true", "effect": "ALLOW", "tenantId": "t1", "condition": "resource.p MATCH a)|(b"}]}`,
			id, target, id)
	}
	const onG, onH = "subject.g == 'x'", "subject.h == 'x'"
	gHolds := map[string]Resolved{`["subj","g"]`: resolved(t, "VALUE", `"x"`), `["subj","h"]`: resolved(t, "VALUE", `"y"`)}
	neither := map[string]Resolved{`["subj","g"]`: resolved(t, "VALUE", `"y"`), `["subj","h"]`: resolved(t, "VALUE", `"y"`)}
	for _, tc := range []struct {
		name          string
		first, second string
		values        map[string]Resolved
		want          string
	}{
		{"the first target holds", onG, onH, gHolds, FilterDeny},
		{"the second target holds", onH, onG, gHolds, FilterDeny},
		{"neither target holds", onG, onH, neither, FilterAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sets := fmt.Sprintf(set, isolated("p1", tc.first), isolated("p2", tc.second))
			if got := filterOfRead(t, sets, tc.values); got.Result != tc.want {
				t.Errorf("filter of read = %+v, want %s", got, tc.want)
			}
		})
	}
}

// The two policies compare the permissions by other fields of their record,
// and a request prepares only the fields its own policies read.
func TestTheFilterFindsAFailedListThatAPolicyOfAnotherTypeComparesToo(t *testing.T) {
	const sets = `{"policySetId": "s1", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p1", "target": "true",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r1", "target": "true",
			"condition": "resource.a IN subject.permissions", "effect": "ALLOW", "tenantId": "t1",
			"rsqlPredicate": "a==x"}]}]},
		{"policySetId": "s2", "status": "ACTIVE", "target": "resourceType == 'note'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p2", "target": "true",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r2", "target": "true",
			"condition": "subject.permissions CONTAINS 'x'", "effect": "ALLOW", "tenantId": "t1",
			"rsqlPredicate": "a==x"}]}]}`
	for _, tc := range []struct {
		name        string
		permissions Resolved
		want        string
	}{
		{"permissions that failed", Resolved{State: spectables.StateError}, FilterDeny},
		{"permissions that resolved", resolved(t, "VALUE", `["x", "y"]`), FilterCondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa := filterOfRead(t, sets, map[string]Resolved{keySubjPermissions: tc.permissions})
			if fa.Result != tc.want {
				t.Errorf("check/filter(read) = %s, want %s", filterText(fa, policyir.DialectRSQL), tc.want)
			}
		})
	}
}

func TestTheFilterOverAPathThatEndsInADotAnswersAsTheCheck(t *testing.T) {
	for _, tc := range []struct{ condition, check, want string }{
		{"resource.a. == 'x'", "unknown", FilterDeny},
		{"resource.a. == resource.b", "unknown", FilterDeny},
		{"resource.a. MATCH x*", "unknown", FilterDeny},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			set := inappSet("s1", "true", inappDO, inappPolicy("p1", "true", inappPUD, inappRule("r1", "true", tc.condition, "ALLOW")))
			check := inappLoad(t, []string{set}).answer(t, inappCheck,
				inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"a": "x", "b": "y"}`)}}).answers[0]
			if !strings.HasPrefix(check, tc.check) {
				t.Errorf("check/resource(read) = %s, want %s", check, tc.check)
			}
			if fa := filterOfRead(t, set, nil); fa.Result != tc.want {
				t.Errorf("check/filter(read) = %s, want %s", filterText(fa, policyir.DialectRSQL), tc.want)
			}
		})
	}
}
