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
	"strconv"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// The rows a DENY_OVERRIDES set denies are the union of those its policies
// deny: every row but c==2 from a DENY_UNLESS_PERMIT policy that allows c==2,
// and b==1 from a policy that denies it, unite to every row but those with
// c==2 and b other than 1, in either order of the policies. Two
// DENY_UNLESS_PERMIT policies that allow the same rows deny every row but
// those, once, where their rules share an ID.
func TestADenyOverridesSetDeniesTheUnionOfTheRowsItsPoliciesDeny(t *testing.T) {
	policy := func(id, rule, alg, effect, predicate string) string {
		return `{"policyId": "` + id + `", "target": "true", "combiningAlgorithm": "` + alg + `", "tenantId": "t1",
			"rules": [{"ruleId": "` + rule + `", "target": "true", "effect": "` + effect + `", "tenantId": "t1",
			"rsqlPredicate": "` + predicate + `"}]}`
	}
	set := func(policies string) string {
		return `{"policySetId": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "policies": [` + policies + `]}`
	}
	allows := policy("a", "r", "DENY_UNLESS_PERMIT", "ALLOW", "c==2")
	denies := policy("d", "rd", "DENY_OVERRIDES", "DENY", "b==1")
	for _, tc := range []struct{ name, sets, want string }{
		{"the policy that allows first", set(allows + ", " + denies), FilterCondition + ` "(c==2);b!=1"`},
		{"the policy that denies first", set(denies + ", " + allows), FilterCondition + ` "(c==2);b!=1"`},
		{"two policies that allow the same rows", set(allows + ", " + policy("b", "r", "DENY_UNLESS_PERMIT", "ALLOW", "c==2")),
			FilterCondition + ` "c==2"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := filterText(filterOfRead(t, tc.sets, nil), policyir.DialectRSQL); got != tc.want {
				t.Errorf("check/filter(read) = %s, want %s", got, tc.want)
			}
		})
	}
}

// The rows a set denies, where one of its policies denies rows the filter
// cannot name, are still none of those a sibling ALLOW rule under
// PERMIT_OVERRIDES keeps out of that denial, less the rows another policy
// denies: a PERMIT_UNLESS_DENY set whose PERMIT_OVERRIDES policy allows a==1
// beside a DENY rule over a failed target, and whose other policy denies
// b==2, allows a==1 and not b==2, in either order of its policies. Where the
// RSQL denial has no negation, the RSQL text loses that group and the SQL
// text keeps it. With a DENY rule over a failed target in each of two such
// policies, the set allows the rows both ALLOW rules allow, and beside a
// policy that denies every row but e==5, the rows of a==1 and e==5. A
// DENY_OVERRIDES set allows the same rows. Without the sibling ALLOW rule no
// row is known allowed, and the filter is DENY; so it is where such a policy
// stands beside one with the sibling ALLOW rule, in either order.
func TestAnUnknownDenialUnitedWithAnotherKeepsTheRowsASiblingAllows(t *testing.T) {
	const unknownBeside = `{"policyId": "pk", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES",
		"tenantId": "t1", "rules": [
		{"ruleId": "ra", "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "a==1",
			"sqlPredicate": "a = 1"},
		{"ruleId": "ru", "target": "subject.g == 'x'", "effect": "DENY", "tenantId": "t1"}]}`
	denies := func(rsql, sql string) string {
		return `{"policyId": "pd", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
			"rules": [{"ruleId": "rd", "target": "true", "effect": "DENY", "tenantId": "t1",
			"rsqlPredicate": "` + rsql + `", "sqlPredicate": "` + sql + `"}]}`
	}
	set := func(alg, policies string) string {
		return `{"policySetId": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "` + alg + `", "tenantId": "t1", "policies": [` + policies + `]}`
	}
	failed := map[string]Resolved{`["subj","g"]`: resolved(t, "ERROR", "")}
	other := strings.NewReplacer(`"pk"`, `"pk2"`, `"ra"`, `"rc"`, `"ru"`, `"rv"`, "a==1", "c==3", "a = 1", "c = 3").
		Replace(unknownBeside)
	// a DENY_UNLESS_PERMIT policy that allows e==5 denies every row but those
	exceptSome := `{"policyId": "pe", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"rules": [{"ruleId": "re", "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "e==5",
		"sqlPredicate": "e = 5"}]}`
	unknownAlone := `{"policyId": "pk", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
		"rules": [{"ruleId": "ru", "target": "subject.g == 'x'", "effect": "DENY", "tenantId": "t1"}]}`
	otherAlone := strings.NewReplacer(`"pk"`, `"pk3"`, `"ru"`, `"rw"`).Replace(unknownAlone)
	cond := func(text string) string { return FilterCondition + " " + strconv.Quote(text) }
	for _, tc := range []struct{ name, sets, rsql, sql string }{
		{"the unknown denial first", set("PERMIT_UNLESS_DENY", unknownBeside+", "+denies("b==2", "b = 2")),
			cond("(a==1);b!=2"), cond("(a = 1) AND NOT (b = 2)")},
		{"the other denial first", set("PERMIT_UNLESS_DENY", denies("b==2", "b = 2")+", "+unknownBeside),
			cond("(a==1);b!=2"), cond("(a = 1) AND NOT (b = 2)")},
		{"a denial with no RSQL negation", set("PERMIT_UNLESS_DENY", unknownBeside+", "+denies("b=like=x", "b = 2")),
			FilterCondition + " without text", cond("(a = 1) AND NOT (b = 2)")},
		{"two unknown denials", set("PERMIT_UNLESS_DENY", unknownBeside+", "+other),
			cond("(a==1);(c==3)"), cond("(a = 1) AND (c = 3)")},
		{"a denial of every row but some", set("PERMIT_UNLESS_DENY", unknownBeside+", "+exceptSome),
			cond("(a==1);(e==5)"), cond("(a = 1) AND (e = 5)")},
		{"a DENY_OVERRIDES set", set("DENY_OVERRIDES", unknownBeside+", "+denies("b==2", "b = 2")),
			cond("(a==1);b!=2"), cond("(a = 1) AND NOT (b = 2)")},
		{"an unknown denial with no sibling that allows", set("PERMIT_UNLESS_DENY", unknownAlone+", "+
			denies("b==2", "b = 2")), FilterDeny, FilterDeny},
		{"an unknown denial with a sibling that allows, then one without", set("PERMIT_UNLESS_DENY",
			unknownBeside+", "+otherAlone), FilterDeny, FilterDeny},
		{"an unknown denial without a sibling that allows, then one with", set("PERMIT_UNLESS_DENY",
			otherAlone+", "+unknownBeside), FilterDeny, FilterDeny},
		{"a DENY_OVERRIDES set of an unknown denial with a sibling that allows, then one without",
			set("DENY_OVERRIDES", unknownBeside+", "+otherAlone), FilterDeny, FilterDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa := filterOfRead(t, tc.sets, failed)
			if got := filterText(fa, policyir.DialectRSQL); got != tc.rsql {
				t.Errorf("check/filter(read) in rsql = %s, want %s", got, tc.rsql)
			}
			if got := filterText(fa, policyir.DialectSQL); got != tc.sql {
				t.Errorf("check/filter(read) in sql = %s, want %s", got, tc.sql)
			}
		})
	}
}
