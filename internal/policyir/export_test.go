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

package policyir

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// fromRegular reads an export of the given policy sets and PIPs, each a JSON
// array, and fails the test when the documents are refused.
func fromRegular(t *testing.T, sets, pips string) *Export {
	t.Helper()
	e, err := FromRegular([]byte(`{"policySets": `+sets+`}`), []byte(`{"pips": `+pips+`}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	return e
}

// tree returns the tree of tenant, and fails the test when there is none.
func tree(t *testing.T, e *Export, tenant string) *Tree {
	t.Helper()
	tr, ok := e.Trees[tenant]
	if !ok {
		t.Fatalf("no tree of tenant %q; trees %v, failed %v, orphans %v",
			tenant, slices.Sorted(maps.Keys(e.Trees)), e.Failed, e.Orphans)
	}
	return tr
}

// The export documents in testdata are the ones the legacy service serves for
// two tenants. The expected dumps were checked against those documents: a
// SIMPLIFIED set of two policies, regular sets with a DENY rule, iterate, a
// nested set, every predicate dialect and a customPredicate, and every PIP
// type.
func TestFromRegularReadsTheExportOfTwoTenants(t *testing.T) {
	t.Parallel()

	sets, err := os.ReadFile("testdata/export-policy-sets.json")
	if err != nil {
		t.Fatal(err)
	}
	pips, err := os.ReadFile("testdata/export-pips.json")
	if err != nil {
		t.Fatal(err)
	}
	e, err := FromRegular(sets, pips)
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	if len(e.Failed) != 0 || len(e.Orphans) != 0 || len(e.Dropped) != 0 {
		t.Errorf("FromRegular: failed %v, orphans %v, dropped %v, want none", e.Failed, e.Orphans, e.Dropped)
	}
	for _, tenant := range []string{"default", "parity-mt-b"} {
		want, err := os.ReadFile("testdata/export-" + tenant + ".dump")
		if err != nil {
			t.Fatal(err)
		}
		if got := tree(t, e, tenant).Dump(); got != string(want) {
			t.Errorf("Dump() of tenant %q =\n%s\nwant\n%s", tenant, got, want)
		}
	}
	if got := slices.Sorted(maps.Keys(e.Trees)); !slices.Equal(got, []string{"default", "parity-mt-b"}) {
		t.Errorf("tenants = %v, want [default parity-mt-b]", got)
	}
}

// The names of a generated module are told apart by the characters of an ID, so
// two texts that differ in a byte outside UTF-8 must not stay two texts.
func TestEveryTextOfATreeIsValidUTF8(t *testing.T) {
	const export = `[{"policySetId": "sX", "name": "sX", "status": "ACTIVE", "target": "resourceType == 'X'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "pX", "name": "pX",
			"target": "operation == 'X'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [
			{"ruleId": "rX", "name": "rX", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "a==X",
				"condition": "subject allowed 'X' on resource AND resource.a IN 'X', 'z'"}]}]}]`
	for name, invalid := range map[string]string{"a byte": "\x80", "another byte": "\xff", "a cut character": "\xd0",
		"a surrogate in UTF-8": "\xed\xa0\x80", "an escaped surrogate": `\ud800`} {
		t.Run(name, func(t *testing.T) {
			e := fromRegular(t, strings.ReplaceAll(export, "X", invalid), `[]`)
			replaced := 0
			var walk func(path string, v reflect.Value)
			walk = func(path string, v reflect.Value) {
				switch v.Kind() {
				case reflect.String:
					if !utf8.ValidString(v.String()) {
						t.Errorf("%s = %q, want valid UTF-8", path, v.String())
					}
					if strings.Contains(v.String(), "\ufffd") {
						replaced++
					}
				case reflect.Pointer, reflect.Interface:
					if !v.IsNil() {
						walk(path, v.Elem())
					}
				case reflect.Struct:
					for i := range v.NumField() {
						walk(path+"."+v.Type().Field(i).Name, v.Field(i))
					}
				case reflect.Slice:
					for i := range v.Len() {
						walk(fmt.Sprintf("%s[%d]", path, i), v.Index(i))
					}
				case reflect.Map:
					for _, k := range v.MapKeys() {
						walk(path+" key", k)
						walk(fmt.Sprintf("%s[%q]", path, k), v.MapIndex(k))
					}
				}
			}
			walk("tree", reflect.ValueOf(tree(t, e, "t1")))
			// the ID and the name of the set, of the policy, and of the rule, the
			// type, the two operations, the element of the list, and the predicate
			if replaced < 11 {
				t.Errorf("%d texts hold U+FFFD, want at least 11", replaced)
			}
		})
	}
}

// A set the API for regular policy sets stores comes as type DEFAULT, with no
// type, or with a type the agent does not know; each is read with its DENY
// rules.
func TestFromRegularReadsRegularSetsWithDenyRules(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[
		{"type": "DEFAULT", "tenantId": "t", "policySetId": "s1", "status": "ACTIVE",
		 "combiningAlgorithm": "DENY_OVERRIDES", "target": "resourceType == 'R'",
		 "policies": [{"policyId": "p1", "target": "subject.roles CONTAINS 'A'",
		  "rules": [{"ruleId": "r1", "effect": "DENY", "condition": "true", "target": "operation == 'DELETE'"}]}]},
		{"tenantId": "t", "policySetId": "s2", "combiningAlgorithm": "PERMIT_UNLESS_DENY",
		 "policies": [{"policyId": "p2", "rules": [{"ruleId": "r2", "effect": "DENY"}]}]},
		{"type": "OTHER", "tenantId": "t", "policySetId": "s3"}]`, `[]`)

	want := `set "s1" name="" domain="" algorithm=DENY_OVERRIDES
  target[set_target]: resourceType EQ "R"
  policy "p1" name="" algorithm=absent
    target[policy_target]: subject.roles CONTAINS "A"
    rule "r1" name="" effect=DENY
      target[rule_target]: operation EQ "DELETE"
      condition[rule_condition]: TRUE
set "s2" name="" domain="" algorithm=PERMIT_UNLESS_DENY
  policy "p2" name="" algorithm=absent
    rule "r2" name="" effect=DENY
set "s3" name="" domain="" algorithm=absent
`
	if got := tree(t, e, "t").Dump(); got != want {
		t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
	}
}

// simplifiedSet is a set in the shape the PAP writes for the simplified
// policies of one resource type, with policies the JSON of its policies.
func simplifiedSet(tenant, resourceType, policies string) string {
	return simplifiedSetWithTarget(tenant, "resourceType == '"+resourceType+"'", policies)
}

// simplifiedSetWithTarget is [simplifiedSet] with the set target target.
func simplifiedSetWithTarget(tenant, target, policies string) string {
	return `{"type": "SIMPLIFIED", "tenantId": "` + tenant + `", "domain": "D", "component": "C",
		"status": "ACTIVE", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "policySetId": "s",
		"target": "` + target + `", "policySets": [], "policies": ` + policies + `}`
}

// A simplified policy of operation ALL keeps its condition and its predicates.
// The set target resourceType == 'ALL' gives a group of the resource type
// named ALL, as written.
func TestFromRegularKeepsTheConditionOfOperationAll(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[`+simplifiedSet("t", "ALL", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true",
		"rules": [{"ruleId": "r1", "effect": "ALLOW", "condition": "resource.a == 'y'", "rsqlPredicate": "all==1",
		 "ruleType": "APPLICABLE_FOR_FRONTEND",
		 "target": "subject.roles CONTAINS ANY 'ROLE_A','ROLE_B'"}]}]`)+`]`, `[]`)

	want := `simplified "s" name="" domain="D" component="C" resourceType="ALL"
  policy "r1" operation="ALL" roles=["ROLE_A", "ROLE_B"] frontend
    condition[simplified]: resource.a EQ "y"
    predicate rsql "all==1"
`
	if got := tree(t, e, "t").Dump(); got != want {
		t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
	}
}

// A rule target written by SimplifiedRuleTarget is read back as a simplified
// policy of the same roles, for one role and for several.
func TestFromRegularReadsTheRuleTargetSimplifiedRuleTargetWrites(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		roles []string
		want  string
	}{
		{"one role", []string{"ROLE_A"}, `["ROLE_A"]`},
		{"two roles", []string{"ROLE_A", "ROLE_B"}, `["ROLE_A", "ROLE_B"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[`+simplifiedSet("t", "R", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"target": "true", "rules": [{"ruleId": "r1", "effect": "ALLOW",
				"target": "`+SimplifiedRuleTarget(tc.roles)+`"}]}]`)+`]`, `[]`)

			want := `simplified "s" name="" domain="D" component="C" resourceType="R"
  policy "r1" operation="ALL" roles=` + tc.want + `
`
			if got := tree(t, e, "t").Dump(); got != want {
				t.Errorf("SimplifiedRuleTarget(%q) = %q; Dump() =\n%s\nwant\n%s",
					tc.roles, SimplifiedRuleTarget(tc.roles), got, want)
			}
		})
	}
}

// Only a SIMPLIFIED set in the exact shape the PAP writes is read back as
// simplified policies; a set uploaded through the API for regular sets and
// marked SIMPLIFIED is evaluated as the set it is.
func TestFromRegularReadsASimplifiedSetOfAnotherShapeAsARegularSet(t *testing.T) {
	t.Parallel()

	const readPolicy = `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'READ'",
		"rules": [{"effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`
	cases := []struct {
		name      string
		setTarget string
		policies  string
	}{
		{"a set target spelled with EQUALS", "resourceType EQUALS 'R'", readPolicy},
		{"a policy target of operation ALL", "", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "operation == 'ALL'", "rules": [{"effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`},
		{"a policy target spelled with EQUALS", "", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "operation EQUALS 'READ'", "rules": [{"effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`},
		{"roles joined with a comma and a space", "", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "operation == 'READ'", "rules": [{"effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A', 'B'"}]}]`},
		{"roles in the policy target", "", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "subject.roles CONTAINS ANY 'A'", "rules": [{"effect": "ALLOW", "target": "true"}]}]`},
		{"a DENY rule", "", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true",
			"rules": [{"effect": "DENY", "target": "subject.roles CONTAINS ANY 'A'"}]}]`},
		{"another policy algorithm", "", `[{"combiningAlgorithm": "DENY_OVERRIDES", "target": "true",
			"rules": [{"effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`},
		{"a policy target of two operations", "", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "operation == 'READ' OR operation == 'LIST'",
			"rules": [{"effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`},
		{"a rule with the querydsl field of a regular rule", "", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"effect": "ALLOW", "predicate": "q", "target": "subject.roles CONTAINS ANY 'A'"}]}]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			setTarget := tc.setTarget
			if setTarget == "" {
				setTarget = "resourceType == 'R'"
			}
			tr := tree(t, fromRegular(t, `[`+simplifiedSetWithTarget("t", setTarget, tc.policies)+`]`, `[]`), "t")
			if len(tr.Simplified) != 0 || len(tr.Sets) != 1 {
				t.Errorf("simplified groups %d, sets %d, want 0 and 1; dump:\n%s", len(tr.Simplified), len(tr.Sets), tr.Dump())
			}
		})
	}
}

// resourceTypeAllSet is a set of type SIMPLIFIED of resourceType ALL, as the
// PAP writes it with the set target true, of component and with policies the
// JSON of its policies.
func resourceTypeAllSet(component, policies string) string {
	return `{"type": "SIMPLIFIED", "tenantId": "t", "domain": "D", "component": "` + component + `",
		"status": "ACTIVE", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "policySetId": "s",
		"target": "true", "policySets": [], "policies": ` + policies + `}`
}

// globalPolicyWith is the set of a policy of component, resourceType, and
// operation ALL whose rule also has the JSON members fields.
func globalPolicyWith(fields string) string {
	return resourceTypeAllSet("ALL", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true",
		"rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'", `+fields+`}]}]`)
}

// A global policy, of component, resourceType, and operation ALL with no
// predicate and a condition that is absent or true, is read as the regular
// set it is written as, and so is a set of type DEFAULT.
func TestFromRegularReadsAGlobalPolicyAsARegularSet(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, set string }{
		{"a global policy", resourceTypeAllSet("ALL", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`)},
		{"a global policy with no policy target", resourceTypeAllSet("ALL", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`)},
		{"a global policy with the condition true", globalPolicyWith(`"condition": "true"`)},
		{"a global policy with the condition true in upper case and spaces", globalPolicyWith(`"condition": " TRUE "`)},
		{"a global policy with the condition null", globalPolicyWith(`"condition": null`)},
		{"a set of type DEFAULT with the target true", strings.Replace(resourceTypeAllSet("C", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "operation == 'READ'", "rules": [{"ruleId": "r1", "effect": "ALLOW", "condition": "resource.a == 'y'"}]}]`),
			`"type": "SIMPLIFIED"`, `"type": "DEFAULT"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[`+tc.set+`]`, `[]`)

			tr := tree(t, e, "t")
			if len(tr.Simplified) != 0 || len(tr.Sets) != 1 {
				t.Errorf("simplified groups %d, sets %d, want 0 and 1; dump:\n%s", len(tr.Simplified), len(tr.Sets), tr.Dump())
			}
			if got := droppedOf(e, "t"); len(got) != 0 {
				t.Errorf("Dropped[t] = %q, want none", got)
			}
		})
	}
}

// Blank text in a policy or a rule isolates that policy, and blank text in a
// field of the set isolates the set, whatever shape the set has (ADR-0100 R13).
func TestFromRegularIsolatesTheNodeOfASimplifiedSetThatHoldsBlankText(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, set, dropped string }{
		{"a global policy with a blank policy target", resourceTypeAllSet("ALL", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": " ", "rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`),
			`policy set 0 "s": policy "p": isolated: the target is blank`},
		{"a global policy with a blank policy combiningAlgorithm", resourceTypeAllSet("ALL", `[{"policyId": "p", "combiningAlgorithm": "",
			"target": "true", "rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`),
			`policy set 0 "s": policy "p": isolated: the combiningAlgorithm is blank`},
		{"a global policy with a blank rule condition", resourceTypeAllSet("ALL", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'", "condition": " "}]}]`),
			`policy set 0 "s": policy "p": isolated: rule "r1": the condition is blank`},
		{"a global policy with a blank rule target", resourceTypeAllSet("ALL", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"ruleId": "r1", "effect": "ALLOW", "target": ""}]}]`),
			`policy set 0 "s": policy "p": isolated: rule "r1": the target is blank`},
		{"a global policy with a blank rule effect", resourceTypeAllSet("ALL", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"ruleId": "r1", "effect": " ", "target": "subject.roles CONTAINS ANY 'A'"}]}]`),
			`policy set 0 "s": policy "p": isolated: rule "r1": the effect is blank`},
		{"a policy of resourceType ALL with a condition in a set with a blank status", strings.Replace(
			globalPolicyWith(`"condition": "resource.a == 'y'"`), `"status": "ACTIVE"`, `"status": " "`, 1),
			`policy set 0 "s": isolated: the status is blank`},
		{"a policy of resourceType ALL and another component with a blank rule target", resourceTypeAllSet("C", `[{"policyId": "p",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true", "rules": [{"ruleId": "r1", "effect": "ALLOW", "target": " "}]}]`),
			`policy set 0 "s": policy "p": isolated: rule "r1": the target is blank`},
		{"a policy of resourceType ALL with a pattern that does not compile before a blank rule target", resourceTypeAllSet("ALL", `[
			{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'", "condition": "resource.a MATCH a)|(b"},
				{"ruleId": "r2", "effect": "ALLOW", "target": " "}]}]`),
			`policy set 0 "s": policy "p": isolated: rule "r1": ` + refusedPattern},
		{"a set of another shape, with the target true, an iterate, a condition, and a blank status", strings.Replace(
			globalPolicyWith(`"condition": "resource.a == 'y'"`), `"status": "ACTIVE"`,
			`"status": " ", "iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, 1),
			`policy set 0 "s": isolated: the status is blank`},
		{"the second of two policies of one resource type", simplifiedSet("t", "R", `[
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'READ'",
				"rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]},
			{"policyId": "p2", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": " ",
				"rules": [{"ruleId": "r2", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`),
			`policy set 0 "s": policy "p2": isolated: the target is blank`},
		{"a policy that holds no rule", simplifiedSet("t", "R", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": " ", "rules": []}]`),
			`policy set 0 "s": policy "p": isolated: the target is blank`},
		{"a pattern that does not compile beside a blank rule target", simplifiedSet("t", "R", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": " "},
				{"ruleId": "r2", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'", "condition": "resource.a MATCH a)|(b"}]}]`),
			`policy set 0 "s": policy "p": isolated: rule "r1": the target is blank`},
		{"a resource type with an empty name", simplifiedSet("t", "", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": " ", "rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`),
			`policy set 0 "s": policy "p": isolated: the target is blank`},
		{"a set of another shape, with a DENY rule", simplifiedSet("t", "R", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"ruleId": "r1", "effect": "DENY", "target": " "}]}]`),
			`policy set 0 "s": policy "p": isolated: rule "r1": the target is blank`},
		{"a set of another shape, with the target true and a DENY rule", resourceTypeAllSet("ALL", `[{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"ruleId": "r1", "effect": "DENY", "target": " "}]}]`),
			`policy set 0 "s": policy "p": isolated: rule "r1": the target is blank`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[`+tc.set+`]`, `[]`)

			tr := tree(t, e, "t")
			if len(tr.Simplified) != 0 || len(tr.Sets) != 1 {
				t.Errorf("simplified groups %d, sets %d, want 0 and 1; dump:\n%s", len(tr.Simplified), len(tr.Sets), tr.Dump())
			}
			if got := droppedOf(e, "t"); !slices.Equal(got, []string{tc.dropped}) {
				t.Errorf("Dropped[t] = %q, want [%q]", got, tc.dropped)
			}
		})
	}
}

// The type of a set does not decide how it is evaluated: a set with the target
// true holds policies of any component, operation, condition, and predicate.
func TestFromRegularReadsASimplifiedSetWithTheTargetTrueAsASetOfAnyOtherType(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, set string }{
		{"another component", resourceTypeAllSet("C", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`)},
		{"an operation in the policy target", resourceTypeAllSet("ALL", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "operation == 'READ'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]`)},
		{"an operation in the rule target", resourceTypeAllSet("ALL", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "subject.roles CONTAINS 'A'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "operation == 'READ'"}]}]`)},
		{"a condition", globalPolicyWith(`"condition": "resource.a == 'y'"`)},
		{"the condition false", globalPolicyWith(`"condition": "false"`)},
		{"an rsql predicate", globalPolicyWith(`"rsqlPredicate": "a==1"`)},
		{"a custom predicate", globalPolicyWith(`"customPredicate": {"predicate": "p", "params": {}}`)},
		{"an m2m target", strings.Replace(globalPolicyWith(`"condition": "resource.a == 'y'"`),
			"subject.roles CONTAINS ANY 'A'", "subject.isM2M", 1)},
		{"an absent effect", resourceTypeAllSet("ALL", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true",
			"rules": [{"ruleId": "r1", "target": "subject.roles CONTAINS ANY 'A'", "condition": "resource.a == 'y'"}]}]`)},
		{"a condition beside a policy with a blank target", resourceTypeAllSet("ALL", `[
			{"policyId": "p0", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": " ",
				"rules": [{"ruleId": "r0", "effect": "DENY", "target": "subject.roles CONTAINS ANY 'A'"}]},
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true",
				"rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'",
				"condition": "resource.a == 'y'"}]}]`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[`+tc.set+`]`, `[]`)
			other := fromRegular(t, `[`+strings.Replace(tc.set, `"type": "SIMPLIFIED"`, `"type": "DEFAULT"`, 1)+`]`, `[]`)

			if got, want := tree(t, e, "t").Dump(), tree(t, other, "t").Dump(); got != want {
				t.Errorf("dump of the set of type SIMPLIFIED:\n%s\nwant that of the type DEFAULT:\n%s", got, want)
			}
		})
	}
}

// Each tenant gets its own tree, keyed by the tenant ID exactly as written:
// two spellings of one name are two tenants, and a PIP name declared in both
// keeps the declaration of each.
func TestFromRegularKeepsTenantsApart(t *testing.T) {
	t.Parallel()

	tenants := []string{"parity-p50i-072", "PARITY-P50I-072", " parity-p50i-072"}
	var sets, pips []string
	for _, id := range tenants {
		sets = append(sets, simplifiedSet(id, "R_"+strings.TrimSpace(id), `[]`))
		pips = append(pips, `{"name": "subject.region", "pipType": "TOKEN", "claim": "claim of `+id+`", "tenantId": "`+id+`"}`)
	}
	e := fromRegular(t, "["+strings.Join(sets, ",")+"]", "["+strings.Join(pips, ",")+"]")

	if got := slices.Sorted(maps.Keys(e.Trees)); !slices.Equal(got, slices.Sorted(slices.Values(tenants))) {
		t.Fatalf("tenants = %q, want %q", got, tenants)
	}
	for _, id := range tenants {
		tr := e.Trees[id]
		if len(tr.Simplified) != 1 || tr.Simplified[0].ResourceType != "R_"+strings.TrimSpace(id) {
			t.Errorf("tenant %q: simplified groups %v, want only the one of resource type R_%s", id, tr.Simplified, strings.TrimSpace(id))
		}
		if p, ok := tr.PIP("subject.region"); !ok || p.Claim != "claim of "+id {
			t.Errorf("tenant %q: PIP subject.region = %+v, want the claim of that tenant", id, p)
		}
	}
}

func TestFromRegularReadsTheMappingPIP(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[]`, `[{"name": "subject.permissions", "pipType": "MAPPING", "tenantId": "t",
		"customMapping": {"subject.roles": {"ROLE_A": ["custom"]}},
		"productMapping": {"subject.roles": {"ROLE_A": ["product"]}}}]`)

	p, ok := tree(t, e, "t").PIP("subject.permissions")
	if !ok {
		t.Fatal(`PIP("subject.permissions"): none`)
	}
	if p.Type != PIPMapping || p.CustomMapping != `{"subject.roles":{"ROLE_A":["custom"]}}` ||
		p.ProductMapping != `{"subject.roles":{"ROLE_A":["product"]}}` {
		t.Errorf("PIP = %+v, want MAPPING with both mappings", p)
	}
}

// An empty customMapping is kept as written: it does not fall back to
// productMapping.
func TestFromRegularKeepsAnEmptyCustomMapping(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[]`, `[{"name": "subject.permissions", "pipType": "MAPPING", "tenantId": "t",
		"customMapping": {}, "productMapping": {"subject.roles": {"ROLE_A": ["product"]}}}]`)

	if p, _ := tree(t, e, "t").PIP("subject.permissions"); p == nil || p.CustomMapping != "{}" {
		t.Errorf("PIP = %+v, want customMapping {}", p)
	}
}

func TestFromRegularReadsPIPFields(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		pip  string
		want string
	}{
		{"no pipType is GENERAL", `{"name": "subject.x", "url": "http://u"}`, `pip "subject.x" type=GENERAL url="http://u"`},
		{"headers as a string", `{"name": "subject.x", "pipType": "GENERAL", "headers": "X-A, X-B"}`,
			`pip "subject.x" type=GENERAL headers="X-A, X-B"`},
		{"headers as a list", `{"name": "subject.x", "pipType": "GENERAL", "headers": ["X-A", "X-B"]}`,
			`pip "subject.x" type=GENERAL headers="X-A,X-B"`},
		{"a null field is absent", `{"name": "subject.x", "pipType": "TOKEN", "claim": "c", "defaultValue": null}`,
			`pip "subject.x" type=TOKEN claim="c"`},
		{"a number default", `{"name": "subject.x", "pipType": "TOKEN", "claim": "c", "defaultValue": 5}`,
			`pip "subject.x" type=TOKEN claim="c" defaultValue=5`},
		{"a default with characters JSON may escape", `{"name": "subject.x", "pipType": "TOKEN", "claim": "c",
			"defaultValue": "<a&b> \u00e9"}`, `pip "subject.x" type=TOKEN claim="c" defaultValue="<a&b> \u00e9"`},
		{"fields of the agent's extension", `{"name": "subject.x", "pipType": "GENERAL", "timeoutSeconds": 3,
			"headers": {"X-A": "v"}, "query": {"q": "1"}}`,
			`pip "subject.x" type=GENERAL unsupported="headers object, query, timeoutSeconds"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pip := strings.Replace(tc.pip, "{", `{"tenantId": "t", `, 1)
			if got := strings.TrimSuffix(tree(t, fromRegular(t, `[]`, "["+pip+"]"), "t").Dump(), "\n"); got != tc.want {
				t.Errorf("Dump() = %s, want %s", got, tc.want)
			}
		})
	}
}

// The export can list a declaration that another tenant's customization added
// under this tenant's tenantId, and nothing in it tells that declaration from
// the tenant's own. A name the tenant declares more than once is therefore one
// isolated declaration, and the tenant keeps its tree and its other
// declarations.
func TestFromRegularIsolatesAPIPNameDeclaredMoreThanOnce(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[]`, `[
		{"name": "subject.x", "pipType": "TOKEN", "claim": "first", "domain": "D1", "tenantId": "t"},
		{"name": "subject.y", "pipType": "TOKEN", "claim": "c", "tenantId": "t"},
		{"name": "subject.x", "pipType": "HEADER", "header": "second", "domain": "D2", "tenantId": "t"},
		{"name": "subject.x", "pipType": "HEADER", "header": "second", "domain": "D2", "tenantId": "t"}]`)

	want := `pip "subject.x" isolated="declared 3 times" types=[TOKEN HEADER]` + "\n" + `pip "subject.y" type=TOKEN claim="c"` + "\n"
	if got := tree(t, e, "t").Dump(); got != want {
		t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
	}
	wantDropped := []string{`pip "subject.x": isolated: declared 3 times`}
	if got := droppedOf(e, "t"); !slices.Equal(got, wantDropped) {
		t.Errorf("Dropped[t] = %q, want %q", got, wantDropped)
	}
}

func TestFromRegularReadsThePIPDeclaredAfterARepeatedName(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[]`, `[
		{"name": "subject.x", "pipType": "TOKEN", "claim": "c", "tenantId": "t"},
		{"name": "subject.x", "pipType": "TOKEN", "claim": "c", "tenantId": "t"},
		{"name": "subject.y", "pipType": "TOKEN", "claim": "d", "tenantId": "t"}]`)

	want := `pip "subject.x" type=TOKEN claim="c"` + "\n" + `pip "subject.y" type=TOKEN claim="d"` + "\n"
	if got := tree(t, e, "t").Dump(); got != want {
		t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
	}
}

func TestFromRegularReadsThePIPsOfATenantAfterDeclarationsItCannotUse(t *testing.T) {
	t.Parallel()

	e, err := FromRegular([]byte(`{"policySets": []}`), []byte(`{"pips": [
		{"name": "subject.none", "pipType": "TOKEN", "claim": "c"},
		{"name": "subject.first", "pipType": "FOO", "tenantId": "bad"},
		{"name": "subject.second", "pipType": "BAR", "tenantId": "bad"},
		{"name": "subject.x", "pipType": "TOKEN", "claim": "c", "tenantId": "t"}]}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}

	if len(e.Orphans) != 1 || e.Orphans[0].ID != "subject.none" {
		t.Errorf("Orphans = %v, want subject.none alone", e.Orphans)
	}
	if err := e.Failed["bad"]; err == nil || !strings.Contains(err.Error(), "subject.first") {
		t.Errorf("Failed[bad] = %v, want the error of the first declaration, subject.first", err)
	}
	want := `pip "subject.x" type=TOKEN claim="c"` + "\n"
	if got := e.Trees["t"]; got == nil || got.Dump() != want {
		t.Errorf("Trees[t] = %v, want the tree\n%s(failed: %v)", got, want, e.Failed)
	}
}

func TestFromRegularReadsOnceAPIPNameDeclaredMoreThanOnceIdentically(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[]`, `[
		{"name": "subject.x", "pipType": "TOKEN", "claim": "c", "domain": "D1", "tenantId": "t"},
		{"name": "subject.x", "pipType": "TOKEN", "claim": "c", "domain": "D1", "tenantId": "t"}]`)

	want := `pip "subject.x" type=TOKEN claim="c" domain="D1"` + "\n"
	if got := tree(t, e, "t").Dump(); got != want {
		t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
	}
	wantDropped := []string{`pip "subject.x": declared 2 times identically, read once`}
	if got := droppedOf(e, "t"); !slices.Equal(got, wantDropped) {
		t.Errorf("Dropped[t] = %q, want %q", got, wantDropped)
	}
}

// Two declarations of one name are read once only when each field holds the
// same value, and a field that holds JSON text holds the same JSON value as the
// generator reads it: the members of an object in document order, the text of
// a number, a string with its escapes read, and the last of repeated members.
// Each pair is read in both orders, since the declaration read once is the
// first one.
func TestFromRegularReadsThePIPsOfANameOnceOnlyWhenTheyAreEqual(t *testing.T) {
	t.Parallel()

	mapping := func(roles string) string {
		return `{"name": "subject.x", "pipType": "MAPPING", "tenantId": "t",
			"productMapping": {"subject.roles": ` + roles + `}}`
	}
	attributes := func(a string) string {
		return `{"name": "subject.x", "pipType": "MAPPING", "tenantId": "t", "requestAttributes": {"a": ` + a + `}}`
	}
	custom := func(roles string) string {
		return `{"name": "subject.x", "pipType": "MAPPING", "tenantId": "t",
			"customMapping": {"subject.roles": ` + roles + `}}`
	}
	defaultValue := func(v string) string {
		return `{"name": "subject.x", "pipType": "TOKEN", "claim": "c", "tenantId": "t", "defaultValue": ` + v + `}`
	}
	const identical = `pip "subject.x": declared 2 times identically, read once`
	const isolated = `pip "subject.x": isolated: declared 2 times`
	cases := []struct {
		name, first, second, wantDropped string
	}{
		{"mapping members in another order", mapping(`{"ROLE_A": ["p"], "ROLE_B": ["q"]}`),
			mapping(`{"ROLE_B": ["q"], "ROLE_A": ["p"]}`), isolated},
		{"a mapping value that differs", mapping(`{"ROLE_A": ["p"], "ROLE_B": ["q"]}`),
			mapping(`{"ROLE_B": ["q"], "ROLE_A": ["r"]}`), isolated},
		{"custom mapping members in another order", custom(`{"ROLE_A": ["p"], "ROLE_B": ["q"]}`),
			custom(`{"ROLE_B": ["q"], "ROLE_A": ["p"]}`), isolated},
		{"request attributes written alike but for white space", attributes(`{"x": 1, "y": 2}`),
			attributes(`{"x":1,"y":2}`), identical},
		{"request attribute members in another order", attributes(`{"x": 1, "y": 2}`), attributes(`{"y": 2, "x": 1}`),
			isolated},
		{"a request attribute with an escape and without", attributes(`"\u0024{subject.id}"`),
			attributes(`"${subject.id}"`), identical},
		{"a request attribute that differs", attributes(`{"x": 1, "y": 2}`), attributes(`{"x": 1, "y": 3}`), isolated},
		{"a request attribute only one declares", `{"name": "subject.x", "pipType": "MAPPING", "tenantId": "t",
			"requestAttributes": {"a": 1}}`, `{"name": "subject.x", "pipType": "MAPPING", "tenantId": "t",
			"requestAttributes": {"a": 1, "b": 2}}`, isolated},
		{"empty request attributes and none", `{"name": "subject.x", "pipType": "MAPPING", "tenantId": "t"}`,
			`{"name": "subject.x", "pipType": "MAPPING", "tenantId": "t", "requestAttributes": {}}`, isolated},
		{"default values written alike but for white space", defaultValue(`{"a": "1", "b": "2"}`),
			defaultValue(`{"a":"1","b":"2"}`), identical},
		{"default value members in another order", defaultValue(`{"a": "1", "b": "2"}`),
			defaultValue(`{"b": "2", "a": "1"}`), isolated},
		{"nested default value members in another order", defaultValue(`[{"o": {"a": 1, "b": 2}}]`),
			defaultValue(`[{"o": {"b": 2, "a": 1}}]`), isolated},
		{"default values 1 and 1.0", defaultValue(`1`), defaultValue(`1.0`), isolated},
		{"a default value with an escape and without", defaultValue(`"\u0041"`), defaultValue(`"A"`), identical},
		{"a default value with a repeated member and without", defaultValue(`{"a": 1, "a": 2}`),
			defaultValue(`{"a": 2}`), identical},
		{"no pipType and GENERAL", `{"name": "subject.x", "url": "http://pip", "tenantId": "t"}`,
			`{"name": "subject.x", "pipType": "GENERAL", "url": "http://pip", "tenantId": "t"}`, identical},
		{"an empty pipType and GENERAL", `{"name": "subject.x", "pipType": "", "url": "http://pip", "tenantId": "t"}`,
			`{"name": "subject.x", "pipType": "GENERAL", "url": "http://pip", "tenantId": "t"}`, identical},
		{"a null pipType and GENERAL", `{"name": "subject.x", "pipType": null, "url": "http://pip", "tenantId": "t"}`,
			`{"name": "subject.x", "pipType": "GENERAL", "url": "http://pip", "tenantId": "t"}`, identical},
		{"nested default values 1 and 1.0", defaultValue(`{"n": [1]}`), defaultValue(`{"n": [1.0]}`), isolated},
	}
	for _, tc := range cases {
		for _, order := range []struct{ name, pips string }{
			{"in the order written", `[` + tc.first + `, ` + tc.second + `]`},
			{"in the reverse order", `[` + tc.second + `, ` + tc.first + `]`},
		} {
			t.Run(tc.name+" "+order.name, func(t *testing.T) {
				t.Parallel()
				e := fromRegular(t, `[]`, order.pips)
				if got := droppedOf(e, "t"); !slices.Equal(got, []string{tc.wantDropped}) {
					t.Errorf("Dropped[t] = %q, want [%q]", got, tc.wantDropped)
				}
			})
		}
	}
}

// Texts that are not one JSON value compare as text: two such texts are the
// same value only where they are the same text, and such a text never equals
// a JSON value.
func TestSameJSONComparesTextsThatAreNotJSONAsText(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"{x", "{y", false},
		{"{x", "{x", true},
		{"", "", true},
		{"", "null", false},
		{"{x", `{"x": 1}`, false},
	} {
		if got := sameJSON(c.a, c.b); got != c.want {
			t.Errorf("sameJSON(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// Two top-level sets of one policySetId read as identical when they list the
// same unknown keys in any order, since no decision reads them, and stay
// isolated when a custom predicate's parameter, in the set or in a set it
// holds, holds another decoded JSON value: the members of an object in
// document order and the text of a number count, white space and escapes do
// not.
func TestFromRegularReadsTheSetsOfAPolicySetIdOnceOnlyWhenTheyAreEqual(t *testing.T) {
	t.Parallel()

	const identical = `policy set 1 "s": identical to the first top-level set of this policySetId, read once`
	const isolated = `policy set 0 "s": isolated: the tenant has 2 top-level sets with this policySetId`
	set := func(rest string) string {
		return `{"tenantId": "t", "policySetId": "s", "target": "resourceType == 'R'"` + rest + `}`
	}
	custom := func(param string) string {
		return `, "policies": [{"rules": [{"effect": "ALLOW",
			"customPredicate": {"predicate": "own", "params": {"p": ` + param + `}}}]}]`
	}
	nested := func(rest string) string {
		return `, "policySets": [{"policySetId": "n"` + rest + `}]`
	}
	cases := []struct {
		name, first, second, want string
	}{
		{"unknown keys in another order", set(`, "PARITY_x": 1, "PARITY_y": 2`), set(`, "PARITY_y": 2, "PARITY_x": 1`), identical},
		{"parameters written alike but for white space", set(custom(`{"x": 1, "y": 2}`)), set(custom(`{"x":1,"y":2}`)),
			identical},
		{"a parameter's members in another order", set(custom(`{"x": 1, "y": 2}`)), set(custom(`{"y": 2, "x": 1}`)), isolated},
		{"a parameter that differs", set(custom(`{"x": 1, "y": 2}`)), set(custom(`{"y": 2, "x": 3}`)), isolated},
		{"parameters 1 and 1.0", set(custom(`1`)), set(custom(`1.0`)), isolated},
		{"a parameter with an escape and without", set(custom(`"\u0041"`)), set(custom(`"A"`)), identical},
		{"a parameter of a nested set with an escape and without", set(nested(custom(`"\u0041"`))), set(nested(custom(`"A"`))),
			identical},
		{"a parameter two sets deep with an escape and without", set(nested(nested(custom(`"\u0041"`)))),
			set(nested(nested(custom(`"A"`)))), identical},
		{"a parameter of a nested set that differs", set(nested(custom(`"A"`))), set(nested(custom(`"B"`))), isolated},
		{"empty parameters and none", set(`, "policies": [{"rules": [{"effect": "ALLOW", "customPredicate": {"predicate": "own"}}]}]`),
			set(`, "policies": [{"rules": [{"effect": "ALLOW", "customPredicate": {"predicate": "own", "params": {}}}]}]`),
			identical},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[`+tc.first+`, `+tc.second+`]`, `[]`)
			if got := droppedOf(e, "t"); !slices.Contains(got, tc.want) {
				t.Errorf("Dropped[t] = %q, want it to hold %q", got, tc.want)
			}
		})
	}
}

// The export can show a tenant's set holding a policy of another tenant, which
// the legacy service moved there while it served an earlier export. Such a set
// is isolated with its target, and the tenant keeps its other sets. A policy
// of the set's own tenant and a rule with an empty tenantId leave a set as it
// is.
func TestFromRegularIsolatesASetWithAnElementOfAnotherTenant(t *testing.T) {
	t.Parallel()

	const control = `{"tenantId": "t", "policySetId": "ok",
		"policies": [{"policyId": "p", "tenantId": "t", "rules": [{"ruleId": "r", "tenantId": "", "effect": "ALLOW"}]}]}`
	const controlDump = "set \"ok\" name=\"\" domain=\"\" algorithm=absent\n" +
		"  policy \"p\" name=\"\" algorithm=absent\n" +
		"    rule \"r\" name=\"\" effect=ALLOW\n"
	cases := []struct {
		name       string
		set        string
		wantDomain string
		wantReason string
	}{
		{"a policy of another tenant", `{"tenantId": "t", "policySetId": "s", "target": "resourceType == 'R'",
			"policies": [{"policyId": "p", "tenantId": "u"}]}`, "", `policy "p" has tenantId "u"`},
		{"a rule of another tenant", `{"tenantId": "t", "policySetId": "s", "target": "resourceType == 'R'",
			"policies": [{"policyId": "p", "rules": [{"ruleId": "r", "tenantId": "u", "effect": "ALLOW"}]}]}`, "",
			`rule "r" has tenantId "u"`},
		{"a nested set of another tenant", `{"tenantId": "t", "policySetId": "s", "target": "resourceType == 'R'",
			"policySets": [{"policySetId": "n", "tenantId": "u"}]}`, "", `policy set "n" has tenantId "u"`},
		{"a policy of another tenant in a nested set", `{"tenantId": "t", "policySetId": "s",
			"target": "resourceType == 'R'", "policySets": [{"policySetId": "n", "tenantId": "t",
			"policies": [{"policyId": "p", "tenantId": "u"}]}]}`, "", `policy "p" has tenantId "u"`},
		{"a rule of another tenant in the simplified shape", simplifiedSet("t", "R", `[{"combiningAlgorithm":
			"DENY_UNLESS_PERMIT", "target": "true", "rules": [{"tenantId": "u", "ruleId": "r", "effect": "ALLOW",
			"target": "subject.roles CONTAINS ANY 'A'"}]}]`), "D", `rule "r" has tenantId "u"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, "["+tc.set+","+control+"]", `[]`)
			want := fmt.Sprintf("set \"s\" name=\"\" domain=%q algorithm=absent\n  isolated: %q\n"+
				"  target[set_target]: resourceType EQ \"R\"\n", tc.wantDomain, tc.wantReason) + controlDump
			if got := tree(t, e, "t").Dump(); got != want {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
			}
			wantDropped := []string{`policy set 0 "s": isolated: ` + tc.wantReason}
			if got := droppedOf(e, "t"); !slices.Equal(got, wantDropped) {
				t.Errorf("Dropped[t] = %q, want %q", got, wantDropped)
			}
		})
	}
}

// The export can show a tenant a set of another tenant under the tenant's own
// tenantId and with the policySetId of the tenant's own set, and nothing in it
// tells the two apart. A top-level set that applies is isolated when the tenant
// has another top-level set of its policySetId that applies, unless every such
// set is identical to the first, which is then read alone; a set whose status
// drops it is not read and isolates nothing. Identical means equal in every
// field and in the unknown keys, with the spaces around a text cut. A set of
// the same policySetId in another tenant is read as usual.
func TestFromRegularIsolatesTheSetsOfAPolicySetIdATenantHasTwice(t *testing.T) {
	t.Parallel()

	const reason = "the tenant has 2 top-level sets with this policySetId"
	const reason3 = "the tenant has 3 top-level sets with this policySetId"
	const other = `{"tenantId": "u", "policySetId": "s", "target": "resourceType == 'R'"}`
	cases := []struct {
		name        string
		secondSet   string
		wantDump    string
		wantDropped []string
	}{
		{"two sets that apply", `{"tenantId": "t", "policySetId": "s", "target": "resourceType == 'R2'"}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  isolated: \"" + reason + "\"\n" +
				"  target[set_target]: resourceType EQ \"R1\"\n" +
				"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  isolated: \"" + reason + "\"\n" +
				"  target[set_target]: resourceType EQ \"R2\"\n",
			[]string{`policy set 0 "s": isolated: ` + reason, `policy set 1 "s": isolated: ` + reason}},
		{"a set that applies and an inactive one", `{"tenantId": "t", "policySetId": "s", "status": "INACTIVE",
			"target": "resourceType == 'R2'"}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  target[set_target]: resourceType EQ \"R1\"\n",
			[]string{`policy set 1 "s": status INACTIVE`}},
		{"two identical sets", `{"tenantId": "t", "policySetId": "s", "status": "ACTIVE",
			"target": "resourceType == 'R1'"}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  target[set_target]: resourceType EQ \"R1\"\n",
			[]string{`policy set 1 "s": identical to the first top-level set of this policySetId, read once`}},
		{"two sets that differ in the spaces around the target", `{"tenantId": "t", "policySetId": "s",
			"status": "ACTIVE", "target": "  resourceType == 'R1' "}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  target[set_target]: resourceType EQ \"R1\"\n",
			[]string{`policy set 1 "s": identical to the first top-level set of this policySetId, read once`}},
		{"two sets that differ in an unknown key", `{"tenantId": "t", "policySetId": "s", "status": "ACTIVE",
			"target": "resourceType == 'R1'", "PARITY_extra": 1}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  isolated: \"" + reason + "\"\n" +
				"  target[set_target]: resourceType EQ \"R1\"\n" +
				"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  isolated: \"" + reason + "\"\n" +
				"  target[set_target]: resourceType EQ \"R1\"\n",
			[]string{`policy set 0 "s": isolated: ` + reason, `policy set 1 "s": isolated: ` + reason}},
		{"two identical sets and an inactive one that differs", `{"tenantId": "t", "policySetId": "s",
			"status": "ACTIVE", "target": "resourceType == 'R1'"}, {"tenantId": "t", "policySetId": "s",
			"status": "INACTIVE", "target": "resourceType == 'R2'"}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  target[set_target]: resourceType EQ \"R1\"\n",
			[]string{`policy set 1 "s": identical to the first top-level set of this policySetId, read once`,
				`policy set 2 "s": status INACTIVE`}},
		{"two identical sets and a third that differs", `{"tenantId": "t", "policySetId": "s", "status": "ACTIVE",
			"target": "resourceType == 'R1'"}, {"tenantId": "t", "policySetId": "s", "target": "resourceType == 'R2'"}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  isolated: \"" + reason3 + "\"\n" +
				"  target[set_target]: resourceType EQ \"R1\"\n" +
				"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  isolated: \"" + reason3 + "\"\n" +
				"  target[set_target]: resourceType EQ \"R1\"\n" +
				"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  isolated: \"" + reason3 + "\"\n" +
				"  target[set_target]: resourceType EQ \"R2\"\n",
			[]string{`policy set 0 "s": isolated: ` + reason3, `policy set 1 "s": isolated: ` + reason3,
				`policy set 2 "s": isolated: ` + reason3}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "status": "ACTIVE",
				"target": "resourceType == 'R1'"}, `+tc.secondSet+`, `+other+`]`, `[]`)
			if got := tree(t, e, "t").Dump(); got != tc.wantDump {
				t.Errorf("Dump() of t =\n%s\nwant\n%s", got, tc.wantDump)
			}
			if got := droppedOf(e, "t"); !slices.Equal(got, tc.wantDropped) {
				t.Errorf("Dropped[t] = %q, want %q", got, tc.wantDropped)
			}
			wantOther := "set \"s\" name=\"\" domain=\"\" algorithm=absent\n  target[set_target]: resourceType EQ \"R\"\n"
			if got := tree(t, e, "u").Dump(); got != wantOther {
				t.Errorf("Dump() of u =\n%s\nwant\n%s", got, wantOther)
			}
		})
	}
}

// refusedPattern is the reason FromRegular gives for the MATCH pattern a)|(b,
// which package regexp does not compile: the parenthesis closes before one
// opens.
const refusedPattern = "MATCH pattern \"a)|(b\" is not a valid regular expression: " +
	"error parsing regexp: unexpected ): `a)|(b`"

// A MATCH or NOT MATCH pattern that package regexp does not compile isolates
// the policy that holds it, in its target or in a rule, after any other atom
// of the condition: the policy keeps no rules, and gets the target true when
// its own target holds the pattern. The set keeps its other policy, whose
// pattern a|b compiles.
func TestFromRegularIsolatesAPolicyWithAPatternRegexpRefuses(t *testing.T) {
	t.Parallel()

	const control = `{"policyId": "p2", "rules": [{"ruleId": "r2", "effect": "ALLOW",
		"condition": "resource.uri MATCH a|b"}]}`
	const controlDump = "  policy \"p2\" name=\"\" algorithm=absent\n" +
		"    rule \"r2\" name=\"\" effect=ALLOW\n" +
		"      condition[rule_condition]: resource.uri MATCH pattern(\"a|b\")\n"
	// isolated is the note of a pattern in rule r1, policyIsolated of one in
	// the policy target.
	ruleNote := `rule "r1": ` + refusedPattern
	isolated := fmt.Sprintf("    isolated: %q\n", ruleNote)
	policyIsolated := fmt.Sprintf("    isolated: %q\n", refusedPattern)
	cases := []struct {
		name, policy, wantDump, note string
	}{
		{"a rule condition", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "condition": "resource.uri MATCH a)|(b"}]}`,
			"  policy \"p1\" name=\"\" algorithm=absent\n" + isolated +
				"    target[policy_target]: resourceType EQ \"R\"\n", ruleNote},
		{"a rule target under NOT MATCH", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "resource.uri NOT MATCH a)|(b"}]}`,
			"  policy \"p1\" name=\"\" algorithm=absent\n" + isolated +
				"    target[policy_target]: resourceType EQ \"R\"\n", ruleNote},
		{"a rule condition after a comparison", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "condition": "resource.b == 'x' AND resource.uri MATCH a)|(b"}]}`,
			"  policy \"p1\" name=\"\" algorithm=absent\n" + isolated +
				"    target[policy_target]: resourceType EQ \"R\"\n", ruleNote},
		{"a rule condition after subject.isM2M", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "condition": "subject.isM2M AND resource.uri MATCH a)|(b"}]}`,
			"  policy \"p1\" name=\"\" algorithm=absent\n" + isolated +
				"    target[policy_target]: resourceType EQ \"R\"\n", ruleNote},
		{"a rule condition after a pattern that compiles", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "condition": "resource.v MATCH a|b AND resource.uri MATCH a)|(b"}]}`,
			"  policy \"p1\" name=\"\" algorithm=absent\n" + isolated +
				"    target[policy_target]: resourceType EQ \"R\"\n", ruleNote},
		{"the second disjunct of a rule condition", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "condition": "resource.b == 'x' OR resource.uri MATCH a)|(b"}]}`,
			"  policy \"p1\" name=\"\" algorithm=absent\n" + isolated +
				"    target[policy_target]: resourceType EQ \"R\"\n", ruleNote},
		{"the policy target", `{"policyId": "p1", "name": "N1", "combiningAlgorithm": "PERMIT_UNLESS_DENY",
			"target": "resource.uri MATCH a)|(b", "rules": [{"ruleId": "r1", "effect": "ALLOW"}]}`,
			"  policy \"p1\" name=\"N1\" algorithm=absent\n" + policyIsolated +
				"    target[policy_target]: TRUE\n", refusedPattern},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "policies": [`+tc.policy+`, `+control+`]}]`, `[]`)
			want := "set \"s\" name=\"\" domain=\"\" algorithm=absent\n" + tc.wantDump + controlDump
			if got := tree(t, e, "t").Dump(); got != want {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
			}
			wantDropped := []string{`policy set 0 "s": policy "p1": isolated: ` + tc.note}
			if got := droppedOf(e, "t"); !slices.Equal(got, wantDropped) {
				t.Errorf("Dropped[t] = %q, want %q", got, wantDropped)
			}
		})
	}
}

// An operand written subject.<name> reads the subject, never the resource, so
// one whose name is no subject attribute, permission scope key, or PIP name
// isolates the policy that holds it, on either side of a comparison and after
// any other atom of the condition. A MATCH pattern written so is text and
// isolates nothing. The reason quotes the operand and the resource path to
// write instead.
func TestFromRegularIsolatesAPolicyWithASubjectOperandThatNamesNoSubjectAttribute(t *testing.T) {
	t.Parallel()

	const control = `{"policyId": "p2", "rules": [{"ruleId": "r2", "effect": "ALLOW", "condition":
		"subject.roles CONTAINS 'admin' AND subject.permissionScope.k == 'v' AND subject.foo == 'x' AND resource.subject.l[0] == 'admin' AND resource.v MATCH subject.x-y"}]}`
	const controlDump = "  policy \"p2\" name=\"\" algorithm=absent\n" +
		"    rule \"r2\" name=\"\" effect=ALLOW\n" +
		"      condition[rule_condition]: subject.roles CONTAINS \"admin\" AND subject.permissionScope[\"k\"] EQ \"v\" AND " +
		"pip(\"subject.foo\") EQ \"x\" AND resource.subject.l[0] EQ \"admin\" AND resource.v MATCH pattern(\"subject.x-y\")\n"
	cases := []struct {
		name, condition, operand string
	}{
		{"an index", "subject.roles[0] == 'admin'", "subject.roles[0]"},
		{"a hyphen", "subject.x-y == 'v'", "subject.x-y"},
		{"a segment that starts with a digit", "subject.1x == 'v'", "subject.1x"},
		{"a trailing dot", "subject.a. == 'v'", "subject.a."},
		{"the right operand", "resource.v == subject.l[0]", "subject.l[0]"},
		{"an operand after a comparison", "resource.b == 'x' AND subject.x-y == 'v'", "subject.x-y"},
		{"an operand after subject.isM2M", "subject.isM2M AND subject.x-y == 'v'", "subject.x-y"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := `{"policyId": "p1", "target": "resourceType == 'R'",
				"rules": [{"ruleId": "r1", "effect": "ALLOW", "condition": "` + tc.condition + `"}]}`
			e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "policies": [`+policy+`, `+control+`]}]`, `[]`)
			why := "operand " + tc.operand + " names no subject attribute, subject.permissionScope.<key>, or PIP; " +
				"write resource." + tc.operand + " to read the resource, or test a subject attribute by its name, " +
				"such as subject.roles CONTAINS 'admin'"
			want := "set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  policy \"p1\" name=\"\" algorithm=absent\n" + fmt.Sprintf("    isolated: %q\n", `rule "r1": `+why) +
				"    target[policy_target]: resourceType EQ \"R\"\n" + controlDump
			if got := tree(t, e, "t").Dump(); got != want {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
			}
			wantDropped := []string{`policy set 0 "s": policy "p1": isolated: rule "r1": ` + why}
			if got := droppedOf(e, "t"); !slices.Equal(got, wantDropped) {
				t.Errorf("Dropped[t] = %q, want %q", got, wantDropped)
			}
		})
	}
}

// subject.permissionScope names nothing of the subject without a key, in every
// place a condition stands and inside an iterate too, whether or not the tenant
// declares a PIP of that name (ADR-0100 R16).
func TestFromRegularIsolatesTheNodeThatReadsThePermissionScopeWithoutAKey(t *testing.T) {
	t.Parallel()

	const why = "operand subject.permissionScope names nothing of the subject without a key; " +
		"write subject.permissionScope.<key>, such as subject.permissionScope.region CONTAINS resource.region"
	for _, tc := range []struct{ name, set, dropped string }{
		{"the condition of a rule", `{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "p",
			"rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "subject.permissionScope IS EMPTY"}]}]}`,
			`policy set 0 "s": policy "p": isolated: rule "r": ` + why},
		{"the right operand", `{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "p",
			"rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "resource.a IN subject.permissionScope"}]}]}`,
			`policy set 0 "s": policy "p": isolated: rule "r": ` + why},
		{"the target of a policy", `{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "p",
			"target": "subject.permissionScope IS NOT NULL", "rules": [{"ruleId": "r", "effect": "ALLOW"}]}]}`,
			`policy set 0 "s": policy "p": isolated: ` + why},
		{"the target of a set", `{"tenantId": "t", "policySetId": "s", "target": "subject.permissionScope IS NOT NULL"}`,
			`policy set 0 "s": isolated: ` + why},
		{"a condition inside an iterate", `{"tenantId": "t", "policySetId": "s",
			"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}, "policies": [{"policyId": "p",
			"rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "subject.permissionScope IS NULL"}]}]}`,
			`policy set 0 "s": policy "p": isolated: rule "r": ` + why},
		{"the condition of a simplified policy", simplifiedSet("t", "R", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"ruleId": "r", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'",
			"condition": "subject.permissionScope == 'x'"}]}]`), `policy set 0 "s": policy "": isolated: rule "r": ` + why},
		{"the condition of a simplified policy of resourceType ALL", globalPolicyWith(`"condition": "subject.permissionScope == 'x'"`),
			`policy set 0 "s": policy "p": isolated: rule "r1": ` + why},
		{"an operand with FILTERED", `{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "p",
			"rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "resource.a IN subject.permissionScope FILTERED 'READ'"}]}]}`,
			`policy set 0 "s": policy "p": isolated: rule "r": ` +
				strings.Replace(why, "subject.permissionScope", "subject.permissionScope FILTERED 'READ'", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, "["+tc.set+"]", `[{"tenantId": "t", "name": "subject.permissionScope",
				"pipType": "PERMISSION_SCOPE", "url": "http://scope"}]`)

			tr := tree(t, e, "t")
			if got := droppedOf(e, "t"); !slices.Equal(got, []string{tc.dropped}) {
				t.Errorf("Dropped[t] = %q, want [%q]; dump:\n%s", got, tc.dropped, tr.Dump())
			}
		})
	}
}

func TestFromRegularIsolatesTheNodeThatReadsAPermissionScopePIPByItsName(t *testing.T) {
	t.Parallel()

	const scope = `{"tenantId": "t", "name": "subject.grants", "pipType": "PERMISSION_SCOPE", "url": "http://scope"}`
	const why = "operand subject.grants names a PERMISSION_SCOPE PIP, which gives no value by its name; " +
		"write subject.permissionScope.<key> inside a set with iterate, such as subject.permissionScope.region CONTAINS resource.region"
	rule := func(condition string) string {
		return `{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "p",
			"rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "` + condition + `"}]}]}`
	}
	for _, tc := range []struct {
		name, set, pips string
		dropped         []string
	}{
		{"the condition of a rule", rule("resource.a == 'x' OR subject.grants == 'v'"), scope,
			[]string{`policy set 0 "s": policy "p": isolated: rule "r": ` + why}},
		{"the right operand", rule("resource.a IN subject.grants"), scope,
			[]string{`policy set 0 "s": policy "p": isolated: rule "r": ` + why}},
		{"the target of a rule", `{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "p",
			"rules": [{"ruleId": "r", "effect": "ALLOW", "target": "subject.grants IS NOT NULL"}]}]}`, scope,
			[]string{`policy set 0 "s": policy "p": isolated: rule "r": ` + why}},
		{"the target of a policy", `{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "p",
			"target": "subject.grants IS NOT NULL", "rules": [{"ruleId": "r", "effect": "ALLOW"}]}]}`, scope,
			[]string{`policy set 0 "s": policy "p": isolated: ` + why}},
		{"the target of a set", `{"tenantId": "t", "policySetId": "s", "target": "subject.grants IS NOT NULL"}`, scope,
			[]string{`policy set 0 "s": isolated: ` + why}},
		{"a condition inside an iterate", `{"tenantId": "t", "policySetId": "s",
			"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}, "policies": [{"policyId": "p",
			"rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "subject.grants IS NULL"}]}]}`, scope,
			[]string{`policy set 0 "s": policy "p": isolated: rule "r": ` + why}},
		{"the condition of a simplified policy", simplifiedSet("t", "R", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"ruleId": "r", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'",
			"condition": "subject.grants == 'x'"}]}]`), scope, []string{`policy set 0 "s": policy "": isolated: rule "r": ` + why}},
		{"an operand with FILTERED", rule("resource.a IN subject.grants FILTERED 'READ'"),
			strings.Replace(scope, "subject.grants", "subject.grants.filtered", 1),
			[]string{`policy set 0 "s": policy "p": isolated: rule "r": ` +
				strings.Replace(why, "subject.grants", "subject.grants.filtered", 1)}},
		{"a PIP declared twice identically", rule("subject.grants == 'v'"), scope + ", " + scope, []string{
			`policy set 0 "s": policy "p": isolated: rule "r": ` + why, `pip "subject.grants": declared 2 times identically, read once`}},
		{"a PIP declared twice differently", rule("subject.grants == 'v'"),
			scope + ", " + strings.Replace(scope, "http://scope", "http://other", 1), []string{`pip "subject.grants": isolated: declared 2 times`}},
		{"a PIP of another tenant", rule("subject.grants == 'v'"), strings.Replace(scope, `"t"`, `"t2"`, 1), nil},
		{"a key of the permission scope whose PIP has the name of the operand", rule("subject.permissionScope.grants == 'v'"),
			strings.Replace(scope, "subject.grants", "subject.permissionScope.grants", 1), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, "["+tc.set+"]", "["+tc.pips+"]")

			tr := tree(t, e, "t")
			if got := droppedOf(e, "t"); !slices.Equal(got, tc.dropped) {
				t.Errorf("Dropped[t] = %q, want %q; dump:\n%s", got, tc.dropped, tr.Dump())
			}
		})
	}
}

// The target true of an isolated set or policy makes its unknown decision reach
// every request.
func TestFromRegularMakesTheTargetOfAnIsolatedNodeTrueWhereItReadsAPermissionScopePIP(t *testing.T) {
	t.Parallel()

	const target = `"target": "resourceType == 'R' AND subject.grants == 'v'"`
	for _, tc := range []struct{ name, set, want string }{
		{"a set", `{"tenantId": "t", "policySetId": "s", ` + target + `}`, "  target[set_target]: TRUE\n"},
		{"a set that holds a policy of another tenant", `{"tenantId": "t", "policySetId": "s", ` + target + `,
			"policies": [{"policyId": "p", "tenantId": "t2"}]}`, "  target[set_target]: TRUE\n"},
		{"a policy", `{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "p", ` + target + `}]}`,
			"    target[policy_target]: TRUE\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := tree(t, fromRegular(t, "["+tc.set+"]", `[{"tenantId": "t", "name": "subject.grants",
				"pipType": "PERMISSION_SCOPE", "url": "http://scope"}]`), "t").Dump()

			if !strings.Contains(got, tc.want) {
				t.Errorf("Dump() =\n%s\nwant the line %q", got, tc.want)
			}
		})
	}
}

// A pattern that package regexp does not compile isolates a set whose target
// holds it, top-level or nested, with the target true, and only the policy
// whose condition holds it in a set of simplified policies. The tenant keeps
// its other set, whose pattern /api/*/items compiles.
func TestFromRegularIsolatesASetWithAPatternRegexpRefuses(t *testing.T) {
	t.Parallel()

	const control = `{"tenantId": "t", "policySetId": "ok", "policies": [{"policyId": "p",
		"rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "resource.uri MATCH /api/*/items"}]}]}`
	const controlDump = "set \"ok\" name=\"\" domain=\"\" algorithm=absent\n" +
		"  policy \"p\" name=\"\" algorithm=absent\n" +
		"    rule \"r\" name=\"\" effect=ALLOW\n" +
		"      condition[rule_condition]: resource.uri MATCH pattern(\"/api/*/items\")\n"
	cases := []struct {
		name, set, wantDump, wantDropped string
	}{
		{"a top-level set target", `{"tenantId": "t", "policySetId": "s", "target": "resource.uri MATCH a)|(b",
			"policies": [{"policyId": "p1"}]}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				fmt.Sprintf("  isolated: %q\n", refusedPattern) +
				"  target[set_target]: TRUE\n",
			`policy set 0 "s": isolated: ` + refusedPattern},
		{"a nested set target", `{"tenantId": "t", "policySetId": "s", "target": "resourceType == 'R'",
			"policySets": [{"policySetId": "m", "policySets": [{"policySetId": "n", "target": "resource.uri MATCH a)|(b"}]}]}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  target[set_target]: resourceType EQ \"R\"\n" +
				"  set \"m\" name=\"\" domain=\"\" algorithm=absent\n" +
				"    set \"n\" name=\"\" domain=\"\" algorithm=absent\n" +
				fmt.Sprintf("      isolated: %q\n", refusedPattern) +
				"      target[set_target]: TRUE\n",
			`policy set 0 "s": policy set "m": policy set "n": isolated: ` + refusedPattern},
		{"a condition of a simplified set", strings.Replace(simplifiedSet("t", "R", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"ruleId": "r", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'",
			"condition": "resource.uri MATCH a)|(b"}]}]`), `"domain": "D",`, `"domain": "D", "name": "N", "externalId": "X",`, 1),
			"set \"s\" name=\"N\" domain=\"D\" algorithm=DENY_UNLESS_PERMIT externalId=\"X\"\n" +
				"  target[set_target]: resourceType EQ \"R\"\n" +
				"  policy \"\" name=\"\" algorithm=absent\n" +
				fmt.Sprintf("    isolated: %q\n", `rule "r": `+refusedPattern) +
				"    target[policy_target]: TRUE\n",
			`policy set 0 "s": policy "": isolated: rule "r": ` + refusedPattern},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, "["+tc.set+", "+control+"]", `[]`)
			if got, want := tree(t, e, "t").Dump(), tc.wantDump+controlDump; got != want {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
			}
			if got := droppedOf(e, "t"); !slices.Equal(got, []string{tc.wantDropped}) {
				t.Errorf("Dropped[t] = %q, want [%q]", got, tc.wantDropped)
			}
		})
	}
}

// A target, a condition, a combiningAlgorithm, or an effect that the cut
// leaves empty isolates the policy that holds it, whether it was empty or
// white space as written. The set keeps its other policy, which omits its
// algorithm.
func TestFromRegularIsolatesAPolicyWithBlankText(t *testing.T) {
	t.Parallel()

	const control = `{"policyId": "p2", "rules": [{"ruleId": "r2", "effect": "ALLOW", "condition": "resource.a == 'x'"}]}`
	const controlDump = "  policy \"p2\" name=\"\" algorithm=absent\n" +
		"    rule \"r2\" name=\"\" effect=ALLOW\n" +
		"      condition[rule_condition]: resource.a EQ \"x\"\n"
	const keptTarget = "    target[policy_target]: resourceType EQ \"R\"\n"
	cases := []struct {
		name, policy, why, wantTarget string
	}{
		{"a rule condition of spaces", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "condition": "   "}]}`,
			`rule "r1": the condition is blank`, keptTarget},
		{"an empty rule condition", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "condition": ""}]}`,
			`rule "r1": the condition is blank`, keptTarget},
		{"a rule target of a tab", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "target": "\t"}]}`,
			`rule "r1": the target is blank`, keptTarget},
		{"a blank rule condition after a rule that reads", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r0", "effect": "ALLOW", "condition": "resource.a == 'x'"},
				{"ruleId": "r1", "effect": "ALLOW", "condition": " "}]}`,
			`rule "r1": the condition is blank`, keptTarget},
		{"a blank rule effect after a rule with an effect", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r0", "effect": "ALLOW"}, {"ruleId": "r1", "effect": " "}]}`,
			`rule "r1": the effect is blank`, keptTarget},
		{"a blank rule condition in the second of two rules of one ID", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r", "effect": "ALLOW"}, {"ruleId": "r", "effect": "ALLOW", "condition": " "}]}`,
			`rule "r" #1: the condition is blank`, keptTarget},
		{"a policy target of spaces", `{"policyId": "p1", "target": "  ",
			"rules": [{"ruleId": "r1", "effect": "ALLOW"}]}`,
			"the target is blank", "    target[policy_target]: TRUE\n"},
		{"a rule effect of spaces", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": "  "}]}`,
			`rule "r1": the effect is blank`, keptTarget},
		{"an empty rule effect", `{"policyId": "p1", "target": "resourceType == 'R'",
			"rules": [{"ruleId": "r1", "effect": ""}]}`,
			`rule "r1": the effect is blank`, keptTarget},
		{"a policy combiningAlgorithm of spaces", `{"policyId": "p1", "target": "resourceType == 'R'",
			"combiningAlgorithm": " \t ", "rules": [{"ruleId": "r1", "effect": "DENY"}]}`,
			"the combiningAlgorithm is blank", keptTarget},
		{"an empty policy combiningAlgorithm", `{"policyId": "p1", "target": "resourceType == 'R'",
			"combiningAlgorithm": "", "rules": [{"ruleId": "r1", "effect": "DENY"}]}`,
			"the combiningAlgorithm is blank", keptTarget},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "policies": [`+tc.policy+`, `+control+`]}]`, `[]`)
			want := "set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  policy \"p1\" name=\"\" algorithm=absent\n" + fmt.Sprintf("    isolated: %q\n", tc.why) +
				tc.wantTarget + controlDump
			if got := tree(t, e, "t").Dump(); got != want {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
			}
			wantDropped := []string{`policy set 0 "s": policy "p1": isolated: ` + tc.why}
			if got := droppedOf(e, "t"); !slices.Equal(got, wantDropped) {
				t.Errorf("Dropped[t] = %q, want %q", got, wantDropped)
			}
		})
	}
}

// A set target or a set combiningAlgorithm that the cut leaves empty isolates
// its set, top-level or nested, and a blank condition of a simplified policy
// isolates that policy alone. A blank target becomes true; a set isolated by
// its algorithm keeps its target. The tenant keeps its other set, which omits its algorithm.
func TestFromRegularIsolatesASetWithBlankText(t *testing.T) {
	t.Parallel()

	const control = `{"tenantId": "t", "policySetId": "ok", "policies": [{"policyId": "p",
		"rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "resource.a == 'x'"}]}]}`
	const controlDump = "set \"ok\" name=\"\" domain=\"\" algorithm=absent\n" +
		"  policy \"p\" name=\"\" algorithm=absent\n" +
		"    rule \"r\" name=\"\" effect=ALLOW\n" +
		"      condition[rule_condition]: resource.a EQ \"x\"\n"
	cases := []struct {
		name, set, wantDump, wantDropped string
	}{
		{"a top-level set target of spaces", `{"tenantId": "t", "policySetId": "s", "target": "  ",
			"policies": [{"policyId": "p1", "rules": [{"ruleId": "r1", "effect": "ALLOW"}]}]}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  isolated: \"the target is blank\"\n" +
				"  target[set_target]: TRUE\n",
			`policy set 0 "s": isolated: the target is blank`},
		{"a nested set target of spaces", `{"tenantId": "t", "policySetId": "s", "target": "resourceType == 'R'",
			"policySets": [{"policySetId": "n", "target": " "}]}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  target[set_target]: resourceType EQ \"R\"\n" +
				"  set \"n\" name=\"\" domain=\"\" algorithm=absent\n" +
				"    isolated: \"the target is blank\"\n" +
				"    target[set_target]: TRUE\n",
			`policy set 0 "s": policy set "n": isolated: the target is blank`},
		{"a top-level set combiningAlgorithm of spaces", `{"tenantId": "t", "policySetId": "s",
			"target": "resourceType == 'R'", "combiningAlgorithm": "  ",
			"policies": [{"policyId": "p1", "rules": [{"ruleId": "r1", "effect": "DENY"}]}]}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  isolated: \"the combiningAlgorithm is blank\"\n" +
				"  target[set_target]: resourceType EQ \"R\"\n",
			`policy set 0 "s": isolated: the combiningAlgorithm is blank`},
		{"an empty nested set combiningAlgorithm", `{"tenantId": "t", "policySetId": "s", "target": "resourceType == 'R'",
			"policySets": [{"policySetId": "n", "target": "operation == 'read'", "combiningAlgorithm": ""}]}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  target[set_target]: resourceType EQ \"R\"\n" +
				"  set \"n\" name=\"\" domain=\"\" algorithm=absent\n" +
				"    isolated: \"the combiningAlgorithm is blank\"\n" +
				"    target[set_target]: operation EQ \"read\"\n",
			`policy set 0 "s": policy set "n": isolated: the combiningAlgorithm is blank`},
		{"a condition of spaces of a simplified policy", simplifiedSet("t", "R", `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "rules": [{"ruleId": "r", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'",
			"condition": "   "}]}]`),
			"set \"s\" name=\"\" domain=\"D\" algorithm=DENY_UNLESS_PERMIT\n" +
				"  target[set_target]: resourceType EQ \"R\"\n" +
				"  policy \"\" name=\"\" algorithm=absent\n" +
				"    isolated: \"rule \\\"r\\\": the condition is blank\"\n" +
				"    target[policy_target]: TRUE\n",
			`policy set 0 "s": policy "": isolated: rule "r": the condition is blank`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, "["+tc.set+", "+control+"]", `[]`)
			if got, want := tree(t, e, "t").Dump(), tc.wantDump+controlDump; got != want {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
			}
			if got := droppedOf(e, "t"); !slices.Equal(got, []string{tc.wantDropped}) {
				t.Errorf("Dropped[t] = %q, want [%q]", got, tc.wantDropped)
			}
		})
	}
}

// A set isolated for another reason keeps its target, unless the target
// holds a pattern that package regexp does not compile: then the target is
// true, as for a set that pattern isolates, and the reason stays the first.
func TestFromRegularGivesASetIsolatedForAnotherReasonTheTargetTrueForAPatternRegexpRefuses(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, sets, wantDump string
		wantDropped          []string
	}{
		{"two sets of one policySetId", `[{"tenantId": "t", "policySetId": "s", "target": "resource.uri MATCH a)|(b"},
			{"tenantId": "t", "policySetId": "s", "name": "n", "target": "resource.uri MATCH a)|(b"}]`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  isolated: \"the tenant has 2 top-level sets with this policySetId\"\n" +
				"  target[set_target]: TRUE\n" +
				"set \"s\" name=\"n\" domain=\"\" algorithm=absent\n" +
				"  isolated: \"the tenant has 2 top-level sets with this policySetId\"\n" +
				"  target[set_target]: TRUE\n",
			[]string{`policy set 0 "s": isolated: the tenant has 2 top-level sets with this policySetId`,
				`policy set 1 "s": isolated: the tenant has 2 top-level sets with this policySetId`}},
		{"a policy of another tenant", `[{"tenantId": "t", "policySetId": "s", "target": "resource.uri MATCH a)|(b",
			"policies": [{"policyId": "p", "tenantId": "u"}]}]`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  isolated: \"policy \\\"p\\\" has tenantId \\\"u\\\"\"\n" +
				"  target[set_target]: TRUE\n",
			[]string{`policy set 0 "s": isolated: policy "p" has tenantId "u"`}},
		{"a policy of another tenant under a blank target", `[{"tenantId": "t", "policySetId": "s", "target": " ",
			"policies": [{"policyId": "p", "tenantId": "u"}]}]`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  isolated: \"policy \\\"p\\\" has tenantId \\\"u\\\"\"\n" +
				"  target[set_target]: TRUE\n",
			[]string{`policy set 0 "s": isolated: policy "p" has tenantId "u"`}},
		{"a policy of another tenant under a pattern that compiles", `[{"tenantId": "t", "policySetId": "s",
			"target": "resource.uri MATCH a|b", "policies": [{"policyId": "p", "tenantId": "u"}]}]`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n" +
				"  isolated: \"policy \\\"p\\\" has tenantId \\\"u\\\"\"\n" +
				"  target[set_target]: resource.uri MATCH pattern(\"a|b\")\n",
			[]string{`policy set 0 "s": isolated: policy "p" has tenantId "u"`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, tc.sets, `[]`)
			if got := tree(t, e, "t").Dump(); got != tc.wantDump {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, tc.wantDump)
			}
			if got := droppedOf(e, "t"); !slices.Equal(got, tc.wantDropped) {
				t.Errorf("Dropped[t] = %q, want %q", got, tc.wantDropped)
			}
		})
	}
}

// A top-level set isolated for its policySetId or its tenant is read only to
// its policySetId, name, domain, externalId, and target, so a field of the
// wrong type anywhere else in it, beside those fields or in a policy of
// another tenant, fails nothing. The same field in a set the agent evaluates
// fails the tenant.
func TestFromRegularReadsAnIsolatedSetOnlyToItsOwnFields(t *testing.T) {
	t.Parallel()
	const own = `{"tenantId": "t", "policySetId": "s", "status": "ACTIVE", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"target": "true", "policies": [{"tenantId": "t", "policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"target": "true", "rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "true"}]}]}`
	broken := func(policyTenant string) string {
		return `{"tenantId": "t", "policySetId": "s", "status": "ACTIVE", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "true", "policies": [{"tenantId": "` + policyTenant + `", "policyId": "p",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true",
			"rules": [{"ruleId": "r", "ruleType": 5, "effect": "ALLOW", "condition": "true"}]}]}`
	}
	for _, tc := range []struct {
		name, sets  string
		wantDropped []string
	}{
		{"a second set of the policySetId", "[" + own + ", " + broken("u") + "]",
			[]string{`policy set 0 "s": isolated: the tenant has 2 top-level sets with this policySetId`,
				`policy set 1 "s": isolated: the tenant has 2 top-level sets with this policySetId`}},
		{"a set whose only policy names another tenant", "[" + broken("u") + "]",
			[]string{`policy set 0 "s": isolated: policy "p" has tenantId "u"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, tc.sets, `[]`)
			if len(e.Failed) != 0 {
				t.Errorf("Failed = %v, want none", e.Failed)
			}
			for _, s := range tree(t, e, "t").Sets {
				if s.Isolated == "" {
					t.Errorf("set %q is not isolated", s.ID)
				}
			}
			if got := droppedOf(e, "t"); !slices.Equal(got, tc.wantDropped) {
				t.Errorf("Dropped[t] = %q, want %q", got, tc.wantDropped)
			}
		})
	}
	for _, field := range []string{`"combiningAlgorithm": 5`, `"status": 5`, `"iterate": 5`, `"policies": 5`} {
		t.Run("a second set of the policySetId with "+field, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, "["+own+`, {"tenantId": "t", "policySetId": "s", `+field+`}]`, `[]`)
			if len(e.Failed) != 0 {
				t.Errorf("Failed = %v, want none", e.Failed)
			}
		})
	}
	t.Run("the same field under a set the agent evaluates", func(t *testing.T) {
		t.Parallel()
		e := fromRegular(t, "["+broken("t")+"]", `[]`)
		if _, ok := e.Failed["t"]; !ok {
			t.Errorf("Failed = %v, want a failure of tenant t", e.Failed)
		}
	})
	// The fields the set keeps are read as those of any set: one of the
	// wrong type fails the tenant.
	for _, field := range []string{`"target": 5`, `"name": 5`, `"domain": 5`, `"externalId": 5`} {
		t.Run("a second set of the policySetId with "+field, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, "["+own+`, {"tenantId": "t", "policySetId": "s", `+field+`}]`, `[]`)
			if _, ok := e.Failed["t"]; !ok {
				t.Errorf("Failed = %v, want a failure of tenant t", e.Failed)
			}
		})
	}
}

// A number of any magnitude elsewhere in a set does not hide a policy of
// another tenant beside it: the set is isolated, as without the number.
func TestFromRegularIsolatesASetWithAForeignPolicyBesideANumberPastFloat64(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, policyTenant, wantIsolated string
	}{
		{"a policy of another tenant", "u", `policy "p" has tenantId "u"`},
		{"a policy of the tenant", "t", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "description": 1e1000,
				"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true",
				"policies": [{"tenantId": "`+tc.policyTenant+`", "policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"target": "true", "rules": [{"ruleId": "r", "effect": "ALLOW"}]}]}]`, `[]`)
			if got := tree(t, e, "t").Sets[0].Isolated; got != tc.wantIsolated {
				t.Errorf("Isolated = %q, want %q", got, tc.wantIsolated)
			}
		})
	}
}

// An unknown key of a set or of a PIP declaration is listed with its path
// inside the element, however deep it stands, in the order of the document.
func TestFromRegularListsEveryUnknownKey(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"tenantId": "u", "policySetId": "o"}, {"tenantId": "t", "policySetId": "s",
		"policySets": [{"policies": [{"rules": [{"effect": "ALLOW"}, {"effect": "ALLOW",
		"customPredicate": {"predicate": "own", "extra": 1}}]}]}], "STATUS": "x"}]`,
		`[{"tenantId": "u", "name": "subject.y"}, {"tenantId": "t", "name": "subject.x", "Claim": "c"}]`)

	want := []string{
		`policy set 1 "s": unknown key policySets[0].policies[0].rules[1].customPredicate.extra`,
		`policy set 1 "s": unknown key STATUS`,
		`pip 1 "subject.x": unknown key Claim`,
	}
	if got := droppedOf(e, "t"); !slices.Equal(got, want) {
		t.Errorf("Dropped[t] =\n%q\nwant\n%q", got, want)
	}
}

// A blank status isolates its set, as any blank text field of a node does;
// TestFromRegularIsolatesANodeForEachBlankTextField covers it.
func TestFromRegularAppliesTopLevelStatuses(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		status string
		want   bool
	}{
		{"ACTIVE", `"status": "ACTIVE",`, true},
		{"absent", ``, true},
		{"unknown", `"status": "PUBLISHED",`, true},
		{"INACTIVE", `"status": "INACTIVE",`, false},
		{"DRAFT", `"status": "DRAFT",`, false},
		{"ARCHIVED", `"status": "ARCHIVED",`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", `+tc.status+`
				"policySets": [{"policySetId": "n", "status": "INACTIVE"}]}]`, `[]`)
			tr := tree(t, e, "t")
			if got := len(tr.Sets) == 1; got != tc.want {
				t.Fatalf("top-level set of status %q applies = %t, want %t", tc.status, got, tc.want)
			}
			if tc.want && len(tr.Sets[0].Sets) != 1 {
				t.Errorf("nested INACTIVE set dropped from a set of status %q", tc.status)
			}
			if got := len(droppedOf(e, "t")) == 0; got != tc.want {
				t.Errorf("Dropped[t] = %q for a top-level set of status %q", droppedOf(e, "t"), tc.status)
			}
		})
	}
}

// A top-level set that its status drops is not read, so an element of it that
// cannot be read leaves its tenant a tree.
func TestFromRegularDropsAnInactiveSetBeforeReadingIt(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "status": "INACTIVE", "policies": "x"}]`, `[]`)

	if tr := tree(t, e, "t"); len(tr.Sets) != 0 {
		t.Errorf("sets = %d, want none", len(tr.Sets))
	}
	if got, want := droppedOf(e, "t"), []string{`policy set 0 "s": status INACTIVE`}; !slices.Equal(got, want) {
		t.Errorf("Dropped[t] = %q, want %q", got, want)
	}
}

// A key fills a field only when spelled exactly as the export spells it, as
// the legacy service reads it; a key in another letter case is ignored.
func TestFromRegularMatchesKeysInTheirExactCase(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		set  string
		want string
	}{
		{"a status key in capitals", `{"tenantId": "t", "policySetId": "s", "STATUS": "INACTIVE"}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n"},
		{"a second status key in another case", `{"tenantId": "t", "policySetId": "s", "status": "ACTIVE",
			"Status": "INACTIVE"}`, "set \"s\" name=\"\" domain=\"\" algorithm=absent\n"},
		{"a policies key in another case", `{"tenantId": "t", "policySetId": "s", "Policies": [{"policyId": "p"}]}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n"},
		{"an effect key in another case", `{"tenantId": "t", "policySetId": "s",
			"policies": [{"policyId": "p", "rules": [{"ruleId": "r", "Effect": "DENY"}]}]}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  policy \"p\" name=\"\" algorithm=absent\n" +
				"    rule \"r\" name=\"\" effect=absent\n"},
		{"a policyId key written with an escape", `{"tenantId": "t", "policySetId": "s", "policies": [{"policyI\u0064": "p"}]}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  policy \"p\" name=\"\" algorithm=absent\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tree(t, fromRegular(t, "["+tc.set+"]", `[]`), "t").Dump(); got != tc.want {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// Of a key written twice in one object the last value counts, whole: an object
// value is not merged into the earlier one.
func TestFromRegularReadsTheLastValueOfARepeatedKey(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		set  string
		want string
	}{
		{"an iterate object", `{"tenantId": "t", "policySetId": "s",
			"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"},
			"iterate": {"foreach": "subject.permissionScope"}}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  always fails: \"iterate without a combiningAlgorithm\"\n"},
		{"a policies array", `{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "a"}],
			"policies": [{"policyId": "b"}]}`,
			"set \"s\" name=\"\" domain=\"\" algorithm=absent\n  policy \"b\" name=\"\" algorithm=absent\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tree(t, fromRegular(t, "["+tc.set+"]", `[]`), "t").Dump(); got != tc.want {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// The value of an unknown key is skipped whole, whatever brackets and quotes
// it and the strings around it hold.
func TestFromRegularSkipsTheValueOfAnUnknownKey(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		policy string
		want   string
	}{
		{"nested containers", `{"extra": {"a": [1, {"b": []}], "c": {}}, "policyId": "p"}`,
			"  policy \"p\" name=\"\" algorithm=absent\n"},
		{"a string that ends in an escaped backslash", `{"extra": "a\\", "policyId": "p"}`,
			"  policy \"p\" name=\"\" algorithm=absent\n"},
		{"brackets and an escaped quote inside strings", `{"extra": "]}\"{[", "policyId": "p", "name": "x]}\"{["}`,
			"  policy \"p\" name=\"x]}\\\"{[\" algorithm=absent\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			set := `{"tenantId": "t", "policySetId": "s", "policies": [` + tc.policy + `]}`
			want := "set \"s\" name=\"\" domain=\"\" algorithm=absent\n" + tc.want
			if got := tree(t, fromRegular(t, "["+set+"]", `[]`), "t").Dump(); got != want {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// withoutIndexes drops the array indexes from the field path of a json type
// error, which Go 1.27 writes (policies.0.name) and Go 1.26 does not
// (policies.name).
func withoutIndexes(s string) string {
	return jsonIndexRE.ReplaceAllString(s, "")
}

var jsonIndexRE = regexp.MustCompile(`\.[0-9]+\b`)

// Of two members of one object that cannot be decoded, the error names the one
// whose key sorts first.
func TestFromRegularReportsTheFirstBadKeyInSortedOrder(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": 1, "name": 2}]}]`, `[]`)

	err := e.Failed["t"]
	var ute *json.UnmarshalTypeError
	if err == nil || !strings.HasPrefix(err.Error(), `policy set 0 "s": `) || !errors.As(err, &ute) {
		t.Fatalf(`Failed[t] = %v, want an error for policy set 0 "s" that wraps *json.UnmarshalTypeError`, err)
	}
	last := ute.Field[strings.LastIndexByte(ute.Field, '.')+1:]
	if !strings.HasPrefix(ute.Field, "policies.") || last != "name" || ute.Type != reflect.TypeFor[string]() {
		t.Errorf("Failed[t] = %v (Field = %q, Type = %v), want a string type error for the policy name key", err, ute.Field, ute.Type)
	}
}

// The error of a tenant names every node around the element it could not
// read, outermost first.
func TestFromRegularNamesTheNodesAroundABadElement(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"tenantId": "t", "policySetId": "top", "policySets": [{"policySetId": "mid",
		"policies": [{"policyId": "p", "rules": [{"ruleId": "r", "effect": "PERMIT"}]}]}]}]`, `[]`)

	want := `policy set 0 "top": policy set "mid": policy "p": rule "r": effect "PERMIT" unknown; ` +
		`expected ALLOW, DENY, NOT_APPLICABLE, or USE_FILTER_CONDITION`
	if err := e.Failed["t"]; err == nil || err.Error() != want {
		t.Errorf("Failed[t] = %v, want %s", err, want)
	}
}

// A legacy field that no decision reads is known on the element that carries
// it, and the reader skips it without listing it; on another element the same
// key is unknown.
func TestFromRegularSkipsTheLegacyKeysNoDecisionReads(t *testing.T) {
	t.Parallel()

	sets := map[string]func(key string) string{
		"set": func(key string) string { return `{"tenantId": "t", "policySetId": "s", "` + key + `": "v"}` },
		"policy": func(key string) string {
			return `{"tenantId": "t", "policySetId": "s", "policies": [{"` + key + `": "v"}]}`
		},
		"rule": func(key string) string {
			return `{"tenantId": "t", "policySetId": "s", "policies": [{"rules": [{"effect": "ALLOW", "` + key + `": "v"}]}]}`
		},
	}
	cases := []struct {
		element string
		key     string
		want    string
	}{
		{"set", "description", ""},
		{"set", "deprecated", ""},
		{"set", "uiTarget", ""},
		{"set", "previousStatus", ""},
		{"policy", "description", ""},
		{"policy", "deprecated", ""},
		{"policy", "uiTarget", ""},
		{"policy", "uiCondition", `policy set 0 "s": unknown key policies[0].uiCondition`},
		{"rule", "description", ""},
		{"rule", "deprecated", ""},
		{"rule", "uiTarget", ""},
		{"rule", "uiCondition", ""},
		{"rule", "previousStatus", `policy set 0 "s": unknown key policies[0].rules[0].previousStatus`},
		{"policy", "status", `policy set 0 "s": unknown key policies[0].status`},
		{"rule", "status", `policy set 0 "s": unknown key policies[0].rules[0].status`},
		{"pip", "description", ""},
		{"pip", "deprecated", ""},
		{"pip", "uiTarget", `pip 0 "subject.x": unknown key uiTarget`},
	}
	for _, tc := range cases {
		t.Run(tc.element+" "+tc.key, func(t *testing.T) {
			t.Parallel()
			set, pip := `[]`, `[]`
			if tc.element == "pip" {
				pip = `[{"tenantId": "t", "name": "subject.x", "` + tc.key + `": "v"}]`
			} else {
				set = `[` + sets[tc.element](tc.key) + `]`
			}
			var want []string
			if tc.want != "" {
				want = []string{tc.want}
			}
			if got := droppedOf(fromRegular(t, set, pip), "t"); !slices.Equal(got, want) {
				t.Errorf("Dropped[t] = %q, want %q", got, want)
			}
		})
	}
}

// The export has no field querydslPredicate: a rule keeps its querydsl
// template in predicate. The key is unknown wherever it stands, so it is
// listed in Export.Dropped, and neither a rule nor a simplified policy gets a
// querydsl predicate or a finding from it.
func TestFromRegularListsQuerydslPredicateAsAnUnknownKey(t *testing.T) {
	t.Parallel()

	const rule = `{"ruleId": "r1", "effect": "ALLOW", "querydslPredicate": "q", "target": "subject.roles CONTAINS ANY 'A'"}`
	cases := []struct {
		name     string
		target   string
		wantDump string
	}{
		{"a simplified policy of operation ALL", "true",
			"simplified \"s\" name=\"\" domain=\"D\" component=\"C\" resourceType=\"R\"\n" +
				"  policy \"r1\" operation=\"ALL\" roles=[\"A\"]\n"},
		{"a rule of a regular set", "operation == 'ALL'",
			"set \"s\" name=\"\" domain=\"D\" algorithm=DENY_UNLESS_PERMIT\n" +
				"  target[set_target]: resourceType EQ \"R\"\n" +
				"  policy \"\" name=\"\" algorithm=DENY_UNLESS_PERMIT\n" +
				"    target[policy_target]: operation EQ \"ALL\"\n" +
				"    rule \"r1\" name=\"\" effect=ALLOW\n" +
				"      target[rule_target]: subject.roles CONTAINS_ANY [\"A\"]\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policies := `[{"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "` + tc.target + `", "rules": [` + rule + `]}]`
			e := fromRegular(t, `[`+simplifiedSet("t", "R", policies)+`]`, `[]`)
			tr := tree(t, e, "t")
			if got := tr.Dump(); got != tc.wantDump {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, tc.wantDump)
			}
			if got := tr.Unsupported(); len(got) != 0 {
				t.Errorf("Unsupported() = %v, want none", got)
			}
			want := []string{`policy set 0 "s": unknown key policies[0].rules[0].querydslPredicate`}
			if got := droppedOf(e, "t"); !slices.Equal(got, want) {
				t.Errorf("Dropped[t] = %q, want %q", got, want)
			}
		})
	}
}

// The target of an iterating set is read outside its pass, and its policies
// and nested sets inside it.
func TestFromRegularBindsThePassInsideTheIteratingSet(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "target": "subject.permissionScope.k IS NULL",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "PERMIT_OVERRIDES"},
		"policies": [{"policyId": "p", "target": "subject.permissionScope.k IS NULL"}],
		"policySets": [{"policySetId": "n", "target": "subject.permissionScope.k IS NULL"}]}]`, `[]`)

	want := `set "s" name="" domain="" algorithm=absent
  target[set_target]: subject.permissionScope["k"] IS_NULL
  iterate var="iterate1" algorithm=PERMIT_OVERRIDES
  policy "p" name="" algorithm=absent
    target[policy_target]: pass("iterate1")["k"] IS_NULL
  set "n" name="" domain="" algorithm=absent
    target[set_target]: pass("iterate1")["k"] IS_NULL
`
	if got := tree(t, e, "t").Dump(); got != want {
		t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
	}
}

// The name of a combining algorithm is read with the spaces, tabs, and line
// breaks at either end cut, in a set, a policy, and an iterate alike; a
// no-break space is not cut, and the name stays unknown.
func TestFromRegularCutsTheSpacesAroundAnAlgorithm(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "combiningAlgorithm": "\tDENY_OVERRIDES ",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": " DENY_UNLESS_PERMIT"},
		"policies": [{"policyId": "p", "combiningAlgorithm": "PERMIT_OVERRIDES\n"}],
		"policySets": [{"policySetId": "n", "combiningAlgorithm": " PERMIT_UNLESS_DENY"}]}]`, `[]`)

	want := `set "s" name="" domain="" algorithm=DENY_OVERRIDES
  iterate var="iterate1" algorithm=DENY_UNLESS_PERMIT
  policy "p" name="" algorithm=PERMIT_OVERRIDES
  set "n" name="" domain="" algorithm=PERMIT_UNLESS_DENY
`
	if got := tree(t, e, "t").Dump(); got != want {
		t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
	}
	nbsp := fromRegular(t, `[{"tenantId": "t", "policySetId": "s",
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "\u00a0DENY_UNLESS_PERMIT"}}]`, `[]`)
	if got := tree(t, nbsp, "t").Dump(); !strings.Contains(got, "always fails") {
		t.Errorf("Dump() of an algorithm after a no-break space =\n%s\nwant the set always failing", got)
	}
}

// The status and the type of a set, the effect and the ruleType of a rule,
// and the pipType and the type of a PIP are read with the characters up to
// U+0020 at either end cut, as the policy service cuts every enum field of an
// upload. A status after a no-break space is not cut, and the set applies.
func TestFromRegularCutsTheSpacesAroundEveryEnumField(t *testing.T) {
	t.Parallel()

	inactive := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "status": " INACTIVE\t"},
		{"tenantId": "t", "policySetId": "n", "status": "\u00a0INACTIVE"}]`, `[]`)
	if got, want := droppedOf(inactive, "t"), []string{`policy set 0 "s": status INACTIVE`}; !slices.Equal(got, want) {
		t.Errorf("Dropped[t] = %q, want %q", got, want)
	}

	rules := tree(t, fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "p", "rules": [
		{"ruleId": "d", "effect": " DENY\n"},
		{"ruleId": "f", "effect": "ALLOW", "ruleType": "\rAPPLICABLE_FOR_FRONTEND "}]}]}]`, `[]`), "t")
	want := "set \"s\" name=\"\" domain=\"\" algorithm=absent\n  policy \"p\" name=\"\" algorithm=absent\n" +
		"    rule \"d\" name=\"\" effect=DENY\n    rule \"f\" name=\"\" effect=ALLOW frontend\n"
	if got := rules.Dump(); got != want {
		t.Errorf("Dump() of the rules =\n%s\nwant\n%s", got, want)
	}

	simplified := tree(t, fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "type": " SIMPLIFIED",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "resourceType == 'R'",
		"policies": [{"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'READ'",
			"rules": [{"ruleId": "r", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]}]`, `[]`), "t")
	if got, _, _ := strings.Cut(simplified.Dump(), "\n"); !strings.HasPrefix(got, `simplified "s"`) {
		t.Errorf("first line of Dump() of a set of type \" SIMPLIFIED\" = %s, want a simplified group", got)
	}

	pips := tree(t, fromRegular(t, `[]`, `[{"tenantId": "t", "name": "subject.h", "pipType": "HEADER ", "header": "h"},
		{"tenantId": "t", "name": "subject.g", "pipType": "\tGENERAL", "type": " JSON", "url": "http://pip", "jsonPath": "$.a"}]`), "t")
	for name, want := range map[string][2]string{"subject.h": {"HEADER", ""}, "subject.g": {"GENERAL", "JSON"}} {
		pip, ok := pips.PIP(name)
		if !ok || string(pip.Type) != want[0] || pip.ReturnType != want[1] {
			t.Errorf("PIP(%s) = %+v, %t, want pipType %s and type %q", name, pip, ok, want[0], want[1])
		}
	}

	// A PIP field the cut would leave empty stays as sent: a blank type is
	// kept, and a blank pipType is refused rather than read as GENERAL.
	blankType := tree(t, fromRegular(t, `[]`, `[{"tenantId": "t", "name": "subject.g", "type": " ", "url": "http://pip"}]`), "t")
	if pip, ok := blankType.PIP("subject.g"); !ok || pip.ReturnType != " " {
		t.Errorf("PIP(subject.g) of type \" \" = %+v, %t, want the type kept as \" \"", pip, ok)
	}
	blankPIPType := fromRegular(t, `[]`, `[{"tenantId": "t", "name": "subject.g", "pipType": " ", "url": "http://pip"}]`)
	if err := blankPIPType.Failed["t"]; err == nil || !strings.Contains(err.Error(), `pipType " " unknown`) {
		t.Errorf("Failed[t] of a PIP of pipType \" \" = %v, want pipType \" \" unknown", err)
	}
}

// The target and the condition of a set, a policy, and a rule are read with
// the characters up to U+0020 at either end cut, as the policy service cuts
// them before it parses them: a SIMPLIFIED set with padded expressions is
// read as the same simplified group, and a regular set as the same set.
func TestFromRegularCutsTheSpacesAroundATargetAndACondition(t *testing.T) {
	t.Parallel()

	simplified := func(pad string) string {
		return `[{"tenantId": "t", "policySetId": "s", "type": "SIMPLIFIED", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "` + pad + `resourceType == 'R'` + pad + `",
			"policies": [{"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "` + pad + `operation == 'READ'",
				"rules": [{"ruleId": "r", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'` + pad + `"}]}]}]`
	}
	regular := func(pad string) string {
		return `[{"tenantId": "t", "policySetId": "s", "target": "` + pad + `resourceType == 'R'",
			"policies": [{"policyId": "p", "target": "operation == 'READ'` + pad + `",
				"rules": [{"ruleId": "r", "effect": "ALLOW", "target": "` + pad + `true",
					"condition": "` + pad + `resource.a == 'x'` + pad + `"}]}]}]`
	}
	for name, doc := range map[string]func(string) string{"simplified": simplified, "regular": regular} {
		want := tree(t, fromRegular(t, doc(""), `[]`), "t").Dump()
		if got := tree(t, fromRegular(t, doc(` \t\r\n`), `[]`), "t").Dump(); got != want {
			t.Errorf("Dump() of the %s set with padded expressions =\n%s\nwant\n%s", name, got, want)
		}
	}
	if first, _, _ := strings.Cut(tree(t, fromRegular(t, simplified(" "), `[]`), "t").Dump(), "\n"); !strings.HasPrefix(first, `simplified "s"`) {
		t.Errorf("first line of Dump() of the padded SIMPLIFIED set = %s, want a simplified group", first)
	}
	if first, _, _ := strings.Cut(tree(t, fromRegular(t, simplified("\u00a0"), `[]`), "t").Dump(), "\n"); strings.HasPrefix(first, `simplified "s"`) {
		t.Errorf("first line of Dump() of the SIMPLIFIED set padded with a no-break space = %s, want no simplified group", first)
	}
	blank := func(target string) string {
		return tree(t, fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "target": "`+target+`"}]`, `[]`), "t").Dump()
	}
	if got, want := blank(` \t`), blank(``); got != want {
		t.Errorf("Dump() of a set with a blank target =\n%s\nwant that of an empty target\n%s", got, want)
	}
}

// An iterate the legacy service never evaluates makes its set a permanent
// failure under the set's target.
func TestFromRegularMarksAnIterateLegacyNeverEvaluates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		iterate string
		want    string
	}{
		{"another foreach", `{"foreach": "subject.roles", "combiningAlgorithm": "DENY_OVERRIDES"}`,
			`iterate foreach "subject.roles"`},
		{"no algorithm", `{"foreach": "subject.permissionScope"}`, "iterate without a combiningAlgorithm"},
		{"an unknown algorithm", `{"foreach": "subject.permissionScope", "combiningAlgorithm": "FIRST"}`,
			`iterate combiningAlgorithm "FIRST" unknown; expected DENY_OVERRIDES, PERMIT_OVERRIDES, ` +
				`DENY_UNLESS_PERMIT, or PERMIT_UNLESS_DENY`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "target": "resourceType == 'R'",
				"iterate": `+tc.iterate+`, "policies": [{"policyId": "p"}]}]`, `[]`)
			s := tree(t, e, "t").Sets[0]
			if s.AlwaysFails != tc.want || s.Target == nil || len(s.Policies) != 0 {
				t.Errorf("set = AlwaysFails %q, target %v, %d policies; want AlwaysFails %q, the target, no policies",
					s.AlwaysFails, s.Target, len(s.Policies), tc.want)
			}
		})
	}
}

// Condition text the parser refuses stays in the tree as an Unsupported atom
// of form syntax, which Tree.Unsupported reports.
func TestFromRegularMarksAConditionTheParserRefuses(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"tenantId": "t", "policySetId": "s",
		"policies": [{"policyId": "p", "rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "resource.a=='y'"}]}]}]`, `[]`)

	want := []Finding{{Where: Text{`set "s" > policy "p" > rule "r" > condition`}, Form: FormSyntax, Text: Text{"resource.a=='y'"}}}
	if got := tree(t, e, "t").Unsupported(); !slices.Equal(got, want) {
		t.Errorf("Unsupported() = %v, want %v", got, want)
	}
}

// An element that cannot be read fails its own tenant; the other tenants keep
// their trees, whether their sets come before the bad element or after it.
func TestFromRegularFailsOnlyTheTenantOfABadElement(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		sets    string
		pips    string
		wantErr string
	}{
		{"an unknown set algorithm", `[{"tenantId": "bad", "combiningAlgorithm": "FIRST_APPLICABLE"}]`, `[]`,
			`combiningAlgorithm "FIRST_APPLICABLE" unknown; expected DENY_OVERRIDES, PERMIT_OVERRIDES, ` +
				`DENY_UNLESS_PERMIT, or PERMIT_UNLESS_DENY`},
		{"an unknown effect", `[{"tenantId": "bad", "policies": [{"rules": [{"effect": "PERMIT"}]}]}]`, `[]`,
			`effect "PERMIT" unknown`},
		{"a target that is not a string", `[{"tenantId": "bad", "target": 5}]`, `[]`, "target"},
		{"a status that is not a string", `[{"tenantId": "bad", "status": 5}]`, `[]`, "status"},
		{"a boolean target, which the policy service never exports", `[{"tenantId": "bad", "target": true}]`, `[]`,
			"target"},
		{"a boolean condition", `[{"tenantId": "bad", "policies": [{"rules": [{"condition": false}]}]}]`, `[]`,
			"policies.rules.condition"},
		{"a policy target that is an array", `[{"tenantId": "bad", "policies": [{"target": [true]}]}]`, `[]`,
			"policies.target"},
		{"an unknown pipType", `[]`, `[{"tenantId": "bad", "name": "subject.x", "pipType": "ENTITLEMENT"}]`,
			`pipType "ENTITLEMENT" unknown; expected GENERAL, FILTERED, HEADER, TOKEN, MAPPING, or PERMISSION_SCOPE`},
		{"a PIP name shorter than subject.", `[]`, `[{"tenantId": "bad", "name": "x", "pipType": "TOKEN"}]`,
			"lacks the subject. prefix"},
		{"a PIP with no name", `[]`, `[{"tenantId": "bad", "pipType": "TOKEN"}]`, "no name"},
		{"headers that are a number", `[]`, `[{"tenantId": "bad", "name": "subject.x", "headers": 5}]`,
			"neither a string, a list, nor an object"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			before, after := simplifiedSet("before", "R", `[]`), simplifiedSet("after", "R", `[]`)
			sets := "[" + before + "," + strings.TrimSuffix(strings.TrimPrefix(tc.sets, "["), "]") + "," + after + "]"
			if tc.sets == `[]` {
				sets = "[" + before + "," + after + "]"
			}
			e := fromRegular(t, sets, tc.pips)
			if err := e.Failed["bad"]; err == nil || !strings.Contains(withoutIndexes(err.Error()), tc.wantErr) {
				t.Errorf("Failed[bad] = %v, want an error containing %q", err, tc.wantErr)
			}
			if _, ok := e.Trees["bad"]; ok {
				t.Errorf("tenant bad has a tree")
			}
			for _, tenant := range []string{"before", "after"} {
				if got := len(tree(t, e, tenant).Simplified); got != 1 {
					t.Errorf("tenant %s has %d simplified groups, want its 1", tenant, got)
				}
			}
		})
	}
}

// A tenant that fails has no tree, so nothing is listed as dropped from it.
func TestFromRegularListsNothingDroppedFromAFailedTenant(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"tenantId": "t", "policySetId": "i", "status": "INACTIVE"},
		{"tenantId": "t", "policySetId": "s", "combiningAlgorithm": "FIRST_APPLICABLE"}]`, `[]`)

	if e.Failed["t"] == nil {
		t.Fatalf("Failed[t] = nil, want the error of set s")
	}
	if got, ok := e.Dropped["t"]; ok {
		t.Errorf("Dropped[t] = %v, want no entry", got)
	}
}

func TestFromRegularReportsAnElementWithNoTenant(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"policySetId": "s"}, {"policySetId": "e", "tenantId": ""}, {"policySetId": "c", "TENANTID": "u"}]`,
		`[{"name": "subject.x", "tenantId": 5}]`)

	if len(e.Orphans) != 4 || len(e.Trees) != 0 {
		t.Errorf("orphans %v, trees %v; want four orphans and no tree", e.Orphans, e.Trees)
	}
}

func TestFromRegularListsATopLevelSetWithNoTenantAsAnOrphanOnlyWhereItApplies(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"policySetId": "inactive", "status": "INACTIVE"},
		{"policySetId": "inactive-empty", "tenantId": "", "status": "INACTIVE"},
		{"policySetId": "active", "status": "ACTIVE"}]`, `[]`)

	var got []string
	for _, o := range e.Orphans {
		got = append(got, o.ID)
	}
	if want := []string{"active"}; !slices.Equal(got, want) {
		t.Errorf("orphans %v, want %v", got, want)
	}
}

func TestFromRegularRefusesADocumentWithoutItsArray(t *testing.T) {
	t.Parallel()

	cases := []struct{ name, sets, pips, want string }{
		{"policy sets not JSON", `{`, `{"pips": []}`, "policy sets export: unexpected end of JSON input"},
		{"no policySets array", `{"sets": []}`, `{"pips": []}`, "policy sets export: no policySets array"},
		{"a null policySets", `{"policySets": null}`, `{"pips": []}`, "policy sets export: no policySets array"},
		{"no pips array", `{"policySets": []}`, `{}`, "PIP export: no pips array"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, err := FromRegular([]byte(tc.sets), []byte(tc.pips))
			if err == nil {
				t.Fatalf("FromRegular(%s, %s) = %v, nil; want an error", tc.sets, tc.pips, e)
			}
			if got := err.Error(); got != tc.want {
				t.Errorf("FromRegular(%s, %s) error = %q, want %q", tc.sets, tc.pips, got, tc.want)
			}
		})
	}
}

// A document that does not decode is refused with the decode error in the
// chain, for the policy sets and for the PIPs.
func TestFromRegularWrapsTheDecodeError(t *testing.T) {
	t.Parallel()

	_, err := FromRegular([]byte(`{`), []byte(`{"pips": []}`))
	var se *json.SyntaxError
	if !errors.As(err, &se) {
		t.Errorf("FromRegular({, ...) error = %v, want a *json.SyntaxError in the chain", err)
	}
	_, err = FromRegular([]byte(`{"policySets": []}`), []byte(`[]`))
	var ute *json.UnmarshalTypeError
	if !errors.As(err, &ute) {
		t.Errorf("FromRegular(..., []) error = %v, want a *json.UnmarshalTypeError in the chain", err)
	}
}

// A simplified group keeps the ID, the name, and the externalId of its set.
func TestFromRegularKeepsTheIdentityOfASimplifiedSet(t *testing.T) {
	t.Parallel()

	tr := tree(t, fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "name": "n", "externalId": "e",
		"type": "SIMPLIFIED", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "resourceType == 'R'",
		"policies": [{"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'READ'",
			"rules": [{"ruleId": "r", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}]}]}]`, `[]`), "t")

	want := `simplified "s" name="n" domain="" component="" resourceType="R" externalId="e"`
	if got, _, _ := strings.Cut(tr.Dump(), "\n"); got != want {
		t.Errorf("first line of Dump() = %s, want %s", got, want)
	}
}

// A SIMPLIFIED set that differs from the shape the PAP writes in one key of
// the set, a policy, or a rule is read as a regular set. The unchanged set is
// the control: it is read as a simplified group.
func TestFromRegularReadsASimplifiedSetThatDiffersInOneKeyAsARegularSet(t *testing.T) {
	t.Parallel()

	shaped := func() map[string]any {
		return map[string]any{
			"tenantId": "t", "policySetId": "s", "type": "SIMPLIFIED", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "resourceType == 'R'",
			"policies": []any{map[string]any{
				"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'READ'",
				"rules": []any{map[string]any{"ruleId": "r", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'A'"}},
			}},
		}
	}
	policy := func(s map[string]any) map[string]any { return s["policies"].([]any)[0].(map[string]any) }
	rule := func(s map[string]any) map[string]any { return policy(s)["rules"].([]any)[0].(map[string]any) }
	cases := []struct {
		name           string
		change         func(s map[string]any)
		wantSimplified int
		wantSets       int
	}{
		{"unchanged", func(map[string]any) {}, 1, 0},
		{"the set algorithm DENY_OVERRIDES", func(s map[string]any) { s["combiningAlgorithm"] = "DENY_OVERRIDES" }, 0, 1},
		{"an iterate", func(s map[string]any) {
			s["iterate"] = map[string]any{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}
		}, 0, 1},
		{"a nested set", func(s map[string]any) { s["policySets"] = []any{map[string]any{"policySetId": "n"}} }, 0, 1},
		{"type DEFAULT", func(s map[string]any) { s["type"] = "DEFAULT" }, 0, 1},
		{"no set target", func(s map[string]any) { delete(s, "target") }, 0, 1},
		{"no policy target", func(s map[string]any) { delete(policy(s), "target") }, 0, 1},
		{"no rule target", func(s map[string]any) { delete(rule(s), "target") }, 0, 1},
		{"a customPredicate", func(s map[string]any) { rule(s)["customPredicate"] = map[string]any{"predicate": "own"} }, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			set := shaped()
			tc.change(set)
			doc, err := json.Marshal([]any{set})
			if err != nil {
				t.Fatal(err)
			}
			tr := tree(t, fromRegular(t, string(doc), `[]`), "t")
			if len(tr.Simplified) != tc.wantSimplified || len(tr.Sets) != tc.wantSets {
				t.Errorf("simplified groups %d, sets %d, want %d and %d; dump:\n%s",
					len(tr.Simplified), len(tr.Sets), tc.wantSimplified, tc.wantSets, tr.Dump())
			}
		})
	}
}

// A rule of ruleType APPLICABLE_FOR_FRONTEND in a regular set is a frontend
// rule; the rule of ruleType DEFAULT beside it is the control.
func TestFromRegularMarksAFrontendRuleOfARegularSet(t *testing.T) {
	t.Parallel()

	tr := tree(t, fromRegular(t, `[{"tenantId": "t", "policySetId": "s", "policies": [{"policyId": "p", "rules": [
		{"ruleId": "f", "effect": "ALLOW", "ruleType": "APPLICABLE_FOR_FRONTEND"},
		{"ruleId": "d", "effect": "ALLOW", "ruleType": "DEFAULT"}]}]}]`, `[]`), "t")

	want := "set \"s\" name=\"\" domain=\"\" algorithm=absent\n  policy \"p\" name=\"\" algorithm=absent\n" +
		"    rule \"f\" name=\"\" effect=ALLOW frontend\n    rule \"d\" name=\"\" effect=ALLOW\n"
	if got := tr.Dump(); got != want {
		t.Errorf("Dump() =\n%s\nwant\n%s", got, want)
	}
}

// A tenant whose tree NewTree refuses has no tree, so nothing is listed as
// dropped from it either.
func TestFromRegularListsNothingDroppedFromATenantNewTreeRefuses(t *testing.T) {
	t.Parallel()

	e := fromRegular(t, `[{"tenantId": "t", "policySetId": "i", "status": "INACTIVE"}]`,
		`[{"tenantId": "t", "name": "x", "pipType": "TOKEN"}]`)

	if e.Failed["t"] == nil {
		t.Fatalf("Failed[t] = nil, want the error of the PIP named x")
	}
	if got, ok := e.Dropped["t"]; ok {
		t.Errorf("Dropped[t] = %v, want no entry", got)
	}
}

// droppedOf returns the text of each element that the tree of tenant leaves
// out of e.
func droppedOf(e *Export, tenant string) []string {
	var out []string
	for _, d := range e.Dropped[tenant] {
		out = append(out, d.String())
	}
	return out
}

// The error with which the reader fails a tenant names each node on the way
// to the element it cannot read by an ID cut as [Clip] cuts it, and quotes
// the value it refuses the same way, so its length does not grow with the IDs
// and values of the export.
func TestFromRegularCutsTheIDsAndValuesTheErrorOfATenantQuotes(t *testing.T) {
	t.Parallel()
	long := func(c string) string { return strings.Repeat(c, 1000) }
	cut := func(c string) string { return `"` + strings.Repeat(c, 64) + `"…` }
	e := fromRegular(t, `[{"policySetId": "s", "tenantId": "t", "combiningAlgorithm": "DENY_OVERRIDES",
		"policySets": [{"policySetId": "`+long("n")+`", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [{"policyId": "`+long("p")+`", "combiningAlgorithm": "DENY_OVERRIDES",
		"rules": [{"ruleId": "`+long("r")+`", "effect": "`+long("E")+`"}]}]}]}]`, `[]`)
	want := `policy set 0 "s": policy set ` + cut("n") + `: policy ` + cut("p") + `: rule ` + cut("r") +
		`: effect ` + cut("E") + ` unknown; expected ALLOW, DENY, NOT_APPLICABLE, or USE_FILTER_CONDITION`
	if err, ok := e.Failed["t"]; !ok || err.Error() != want {
		t.Errorf("Failed[t] = %v, want %s", err, want)
	}
	name := `"subject.` + strings.Repeat("x", 56) + `"…`
	for _, tc := range []struct {
		name, sets, pips string
		want             []string
	}{
		{"an unknown combiningAlgorithm",
			`[{"policySetId": "s", "tenantId": "t", "combiningAlgorithm": "` + long("A") + `"}]`, `[]`,
			[]string{`combiningAlgorithm ` + cut("A") + ` unknown`}},
		{"an unknown pipType", `[]`,
			`[{"tenantId": "t", "name": "subject.` + long("x") + `", "pipType": "` + long("T") + `"}]`,
			[]string{name, `pipType ` + cut("T") + ` unknown`}},
		{"headers that are a number", `[]`,
			`[{"tenantId": "t", "name": "subject.` + long("x") + `", "headers": ` + long("9") + `}]`,
			[]string{name, `headers ` + strings.Repeat("9", 64) + `…`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err, ok := fromRegular(t, tc.sets, tc.pips).Failed["t"]
			if !ok {
				t.Fatalf("Failed[t] = none, want %q", tc.want)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Failed[t] = %v, want it to hold %s", err, w)
				}
			}
			if n := len(err.Error()); n > 512 {
				t.Errorf("Failed[t] has %d bytes, want at most 512: %v", n, err)
			}
		})
	}
}

// Nothing inside a set the agent does not evaluate is listed as dropped. A
// policy that a refused pattern isolates and a nested set that a blank
// combiningAlgorithm isolates are listed under a set the agent evaluates.
// [Export.Dropped] lists a set isolated for its blank combiningAlgorithm and
// nothing inside it, and lists nothing for a set whose iterate always fails.
func TestFromRegularNotesNothingInsideASetItDoesNotEvaluate(t *testing.T) {
	t.Parallel()
	const inside = `"policies": [{"policyId": "p", "target": "resource.uri MATCH a)|(b"}],
		"policySets": [{"policySetId": "n", "combiningAlgorithm": " ", "target": "true"}]`
	for _, tc := range []struct {
		name, fields string
		want         []string
	}{
		{"a set the agent evaluates", `"combiningAlgorithm": "DENY_OVERRIDES"`, []string{
			`policy set 0 "outer": policy "p": isolated: MATCH pattern "a)|(b" is not a valid regular expression: ` +
				"error parsing regexp: unexpected ): `a)|(b`",
			`policy set 0 "outer": policy set "n": isolated: the combiningAlgorithm is blank`}},
		{"a set with a blank combiningAlgorithm", `"combiningAlgorithm": " "`,
			[]string{`policy set 0 "outer": isolated: the combiningAlgorithm is blank`}},
		{"a set whose iterate has no combiningAlgorithm", `"combiningAlgorithm": "DENY_OVERRIDES",
			"iterate": {"foreach": "subject.permissionScope"}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[{"policySetId": "outer", "tenantId": "t", "target": "true", `+tc.fields+`, `+
				inside+`}]`, `[]`)
			if got := droppedOf(e, "t"); !slices.Equal(got, tc.want) {
				t.Errorf("Dropped[t] =\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}

// unevaluatedSets are fields of a set for which the agent does not evaluate
// it, and evaluatedSet fields for which it does.
var unevaluatedSets = []struct{ name, fields string }{
	{"a blank combiningAlgorithm", `"combiningAlgorithm": " ", "target": "resourceType == 'doc'"`},
	{"a blank target", `"combiningAlgorithm": "DENY_OVERRIDES", "target": " "`},
	{"a target a pattern regexp refuses", `"combiningAlgorithm": "DENY_OVERRIDES", "target": "resource.uri MATCH a)|(b"`},
	{"a target with an operand that names no subject attribute",
		`"combiningAlgorithm": "DENY_OVERRIDES", "target": "subject.x-y == 'v'"`},
	{"an iterate over subject.x", evaluatedSet + `, "iterate": {"foreach": "subject.x", "combiningAlgorithm": "DENY_OVERRIDES"}`},
	{"an iterate without a combiningAlgorithm", evaluatedSet + `, "iterate": {"foreach": "subject.permissionScope"}`},
	{"an iterate whose combiningAlgorithm is FOO",
		evaluatedSet + `, "iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "FOO"}`},
}

const evaluatedSet = `"combiningAlgorithm": "DENY_OVERRIDES", "target": "resourceType == 'doc'"`

// loadOutcome is why e refuses tenant t1, or "loads".
func loadOutcome(t *testing.T, e *Export) string {
	t.Helper()
	if err, ok := e.Failed["t1"]; ok {
		return "failed: " + err.Error()
	}
	if found := tree(t, e, "t1").Unsupported(); len(found) > 0 {
		return fmt.Sprintf("unsupported: %v", found)
	}
	return "loads"
}

func TestFromRegularRefusesNothingForWhatASetItDoesNotEvaluateHolds(t *testing.T) {
	t.Parallel()

	const iterate = `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`
	// refused is the end of why the tenant is refused where the set that holds
	// members is evaluated.
	contents := []struct{ name, members, refused string }{
		{"a policy whose combiningAlgorithm is FOO", `"policies": [{"policyId": "p", "combiningAlgorithm": "FOO"}]`,
			`policy "p": combiningAlgorithm "FOO" unknown; ` + expected(algorithms)},
		{"a rule whose effect is PERMIT", `"policies": [{"policyId": "p", "rules": [{"ruleId": "r", "effect": "PERMIT"}]}]`,
			`policy "p": rule "r": effect "PERMIT" unknown; ` + expected(effects)},
		{"a condition that does not parse",
			`"policies": [{"policyId": "p", "rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "resource.a =="}]}]`,
			`set "s" > policy "p" > rule "r" > condition syntax resource.a ==}]`},
		{"a nested set whose combiningAlgorithm is FOO", `"policySets": [{"policySetId": "n", "combiningAlgorithm": "FOO"}]`,
			`policy set "n": combiningAlgorithm "FOO" unknown; ` + expected(algorithms)},
		{"an iterate inside an iterate",
			`"policySets": [{"policySetId": "n", ` + iterate + `, "policySets": [{"policySetId": "m", ` + iterate + `}]}]`,
			`set "s" > set "n" > set "m" nested-iterate iterate var iterate2}]`},
	}
	for _, c := range contents {
		// load reads a top-level set with fields that holds c, or an evaluated
		// one that nests such a set.
		load := func(fields string, nested bool) string {
			set := `{"policySetId": "s", "tenantId": "t1", ` + fields + `, ` + c.members + `}`
			if nested {
				set = `{"policySetId": "outer", "tenantId": "t1", ` + evaluatedSet + `, "policySets": [` + set + `]}`
			}
			return loadOutcome(t, fromRegular(t, `[`+set+`]`, `[]`))
		}
		for _, nested := range []bool{false, true} {
			if got := load(evaluatedSet, nested); !strings.HasSuffix(got, c.refused) || strings.Count(got, " nested-iterate ") > 1 {
				t.Errorf("%s in an evaluated set, nested %t: tenant %s, want it refused for %s alone", c.name, nested, got, c.refused)
			}
			for _, u := range unevaluatedSets {
				t.Run(fmt.Sprintf("%s under %s, nested %t", c.name, u.name, nested), func(t *testing.T) {
					t.Parallel()
					if got := load(u.fields, nested); got != "loads" {
						t.Errorf("tenant %s, want it to load", got)
					}
				})
			}
		}
	}
}

func TestFromRegularKeepsNothingButTheTargetOfANodeItDoesNotEvaluate(t *testing.T) {
	t.Parallel()

	const iterate = `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`
	cases := []struct{ name, set, wantDump string }{
		{"a set with an unknown combiningAlgorithm and a blank status",
			`"combiningAlgorithm": "FOO", "target": "resourceType == 'doc'", "policySets": [], "status": " "`,
			`set "s" name="" domain="" algorithm=absent
  isolated: "the status is blank"
  target[set_target]: resourceType EQ "doc"
`},
		{"a set with an unknown combiningAlgorithm and an iterate over subject.x",
			`"combiningAlgorithm": "FOO", "target": "resourceType == 'doc'", "iterate": {"foreach": "subject.x"}`,
			`set "s" name="" domain="" algorithm=absent
  always fails: "iterate foreach \"subject.x\""
  target[set_target]: resourceType EQ "doc"
`},
		{"a set of a simplified policy with a condition and an iterate over subject.x",
			`"type": "SIMPLIFIED", "component": "ALL", "target": "true", "iterate": {"foreach": "subject.x"},
				"policies": [{"policyId": "p", "rules": [{"ruleId": "r", "effect": "ALLOW", "condition": "resource.a == 'y'"}]}]`,
			`set "s" name="" domain="" algorithm=absent
  always fails: "iterate foreach \"subject.x\""
  target[set_target]: TRUE
`},
		{"an iterating set with a blank status inside an iterating set",
			iterate + `, "policySets": [{"policySetId": "n", "status": "", ` + iterate + `}, {"policySetId": "m"}]`,
			`set "s" name="" domain="" algorithm=absent
  iterate var="iterate1" algorithm=DENY_OVERRIDES
  set "n" name="" domain="" algorithm=absent
    isolated: "the status is blank"
  set "m" name="" domain="" algorithm=absent
`},
		{"a policy with an unknown combiningAlgorithm and a blank target",
			`"policies": [{"policyId": "p", "combiningAlgorithm": "FOO", "target": ""}]`,
			`set "s" name="" domain="" algorithm=absent
  policy "p" name="" algorithm=absent
    isolated: "the target is blank"
    target[policy_target]: TRUE
`},
		{"a policy with a blank target and two rules with a blank condition",
			`"policies": [{"policyId": "p", "target": "", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "condition": " "}, {"ruleId": "r2", "effect": "ALLOW", "condition": " "}]}]`,
			`set "s" name="" domain="" algorithm=absent
  policy "p" name="" algorithm=absent
    isolated: "the target is blank"
    target[policy_target]: TRUE
`},
		{"a policy with an unknown effect in the rule before the one with a blank condition",
			`"policies": [{"policyId": "p", "target": "resourceType == 'doc'", "rules": [
				{"ruleId": "r1", "effect": "PERMIT"}, {"ruleId": "r2", "effect": "ALLOW", "condition": " "}]}]`,
			`set "s" name="" domain="" algorithm=absent
  policy "p" name="" algorithm=absent
    isolated: "rule \"r2\": the condition is blank"
    target[policy_target]: resourceType EQ "doc"
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := fromRegular(t, `[{"policySetId": "s", "tenantId": "t1", `+tc.set+`}]`, `[]`)
			if got := loadOutcome(t, e); got != "loads" {
				t.Fatalf("tenant %s, want it to load", got)
			}
			if got := tree(t, e, "t1").Dump(); got != tc.wantDump {
				t.Errorf("Dump() =\n%s\nwant\n%s", got, tc.wantDump)
			}
		})
	}
}

func TestFromRegularCountsTheDepthOfTheSetsUnderASetItDoesNotEvaluate(t *testing.T) {
	t.Parallel()

	// chain returns the sets s1 to s<depth> of tenant t1, each nested in the
	// one before, with the members fields in the set at level.
	chain := func(depth, level int, fields string) string {
		var b strings.Builder
		for i := 1; i <= depth; i++ {
			f := evaluatedSet
			if i == level {
				f = fields
			}
			fmt.Fprintf(&b, `{"policySetId": "s%d", "tenantId": "t1", %s, "policySets": [`, i, f)
		}
		return `[` + b.String() + strings.Repeat(`]}`, depth) + `]`
	}
	const deep = `unsupported: [{set "s1" > set "s2" > set "s3" > set "s4" > set "s5" > set "s6" > set "s7" > set "s8" > set "s9" ` +
		`nested-sets a set at depth 9, deeper than 8}]`
	for _, u := range unevaluatedSets {
		for level := 1; level <= 2; level++ {
			for depth, want := range map[int]string{MaxSetDepth: "loads", MaxSetDepth + 1: deep} {
				t.Run(fmt.Sprintf("%d sets, %s at depth %d", depth, u.name, level), func(t *testing.T) {
					t.Parallel()
					if got := loadOutcome(t, fromRegular(t, chain(depth, level, u.fields), `[]`)); got != want {
						t.Errorf("tenant %s\nwant %s", got, want)
					}
				})
			}
		}
	}
}
