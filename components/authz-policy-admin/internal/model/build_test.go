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

package model

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestBuildDerivesTheIDsFromTheRecordText checks three records against IDs
// that a script outside this code computed from the derivation text that the
// Build doc comment gives; no running service has confirmed them.
func TestBuildDerivesTheIDsFromTheRecordText(t *testing.T) {
	cases := []struct {
		name, domain, body string
		set, policy, rule  string
	}{
		{"one role", "d", `{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_Viewer"]}`,
			"b16fb252-497f-f0d1-719f-19ad4faea46e", "6fb25249-7ff0-d171-9f19-ad4faea46e08",
			"b252497f-f0d1-719f-19ad-4faea46e083f"},
		{"values as sent but the condition trimmed", "d", `{"component":"c","resourceType":"R",` +
			`"operation":" READ ","roles":["ROLE_M2M","ROLE_admin"],"serviceAccounts":["svc"],` +
			`"allowM2MAccess":false,"condition":"  x == 1 ","rsqlPredicate":"a==1"}`,
			"4d54a8d4-8fbc-55d2-5d90-fd5bc151af1c", "54a8d48f-bc55-d25d-90fd-5bc151af1c13",
			"a8d48fbc-55d2-5d90-fd5b-c151af1c136a"},
		{"no roles and an empty condition", "tenant-domain", `{"component":"c","resourceType":"R",` +
			`"operation":"ALL","serviceAccounts":["admin"],"allowM2MAccess":true,"condition":""}`,
			"6f5a62bb-aa1d-73e3-3c1e-1f4678d34746", "5a62bbaa-1d73-e33c-1e1f-4678d347461e",
			"62bbaa1d-73e3-3c1e-1f46-78d347461eab"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sets := build(t, c.domain, `[`+c.body+`]`)
			got := [3]string{sets[0].PolicySetID, sets[0].Policies[0].PolicyID, sets[0].Policies[0].Rules[0].RuleID}
			if want := [3]string{c.set, c.policy, c.rule}; got != want {
				t.Errorf("IDs of %s in domain %s = %q, want %q", c.body, c.domain, got, want)
			}
		})
	}
}

func TestBuildWritesTheSimplifiedSet(t *testing.T) {
	body := `[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_Viewer"],` +
		`"condition":" x == 1 ","reason":"why","applicableForFrontend":true,"rsqlPredicate":"a==1",` +
		`"predicates":{"mongodbPredicate":"{}"},"mongodbPredicate":"ignored","predicate":"p","sqlPredicate":"a = 1"}]`
	want := `[{"policySetId":"369964f5-af91-cc68-e93f-7b14b33117b4","name":"d_c_R_PolicySet","type":"SIMPLIFIED",` +
		`"domain":"d","component":"c","status":"ACTIVE","target":"resourceType == 'R'",` +
		`"combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"9964f5af-91cc-68e9-3f7b-14b33117b460",` +
		`"name":"d_c_R_READ_Policy","target":"operation == 'READ'","combiningAlgorithm":"DENY_UNLESS_PERMIT",` +
		`"rules":[{"ruleId":"64f5af91-cc68-e93f-7b14-b33117b46050","name":"why","ruleType":"APPLICABLE_FOR_FRONTEND",` +
		`"target":"subject.roles CONTAINS ANY 'ROLE_Viewer'","condition":"x == 1","effect":"ALLOW",` +
		`"rsqlPredicate":"a==1","sqlPredicate":"a = 1","mongodbPredicate":"{}","predicate":"p"}]}]}]`
	if got := mustMarshal(t, build(t, "d", body)); got != want {
		t.Errorf("Build(d, %s) =\n%s\nwant\n%s", body, got, want)
	}
}

func TestBuildWritesTheRuleTypeOfApplicableForFrontend(t *testing.T) {
	body := `[` + rec(`"roles":["a"]`) + `,` + rec(`"roles":["b"],"applicableForFrontend":false`) + `,` +
		rec(`"roles":["c"],"applicableForFrontend":true`) + `]`
	var got []string
	for _, r := range build(t, "d", body)[0].Policies[0].Rules {
		got = append(got, r.RuleType)
	}
	if want := []string{"DEFAULT", "DEFAULT", "APPLICABLE_FOR_FRONTEND"}; !slices.Equal(got, want) {
		t.Errorf("rule types Build writes for %s = %q, want %q", body, got, want)
	}
}

// TestBuildGroupsRecordsBySetAndPolicyTarget lists each built set as its
// name and target, each policy as its name and target, and each rule as its
// target and condition.
func TestBuildGroupsRecordsBySetAndPolicyTarget(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{"an operation with blanks gets its own policy, and the same operation without blanks joins it",
			`[` + rec(`"operation":"READ","roles":["a"]`) + `,` + rec(`"operation":" READ ","roles":["b"]`) + `,` +
				rec(`"operation":"READ","roles":["c"]`) + `]`,
			[]string{"set d_c_R_PolicySet resourceType == 'R'",
				"  policy d_c_R_READ_Policy operation == 'READ'",
				"    rule subject.roles CONTAINS ANY 'a' | true",
				"  policy d_c_R_ READ _Policy operation == 'READ'",
				"    rule subject.roles CONTAINS ANY 'b' | true",
				"    rule subject.roles CONTAINS ANY 'c' | true"}},
		{"ALL is true and never joins a policy with the target true",
			`[` + rec(`"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"]`) + `,` +
				rec(`"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["b"]`) + `]`,
			[]string{"set d_ALL_ALL_PolicySet true",
				"  policy d_ALL_ALL_ALL_Policy true",
				"    rule subject.roles CONTAINS ANY 'a' | true",
				"  policy d_ALL_ALL_ALL_Policy true",
				"    rule subject.roles CONTAINS ANY 'b' | true"}},
		{"lowercase and wildcard spellings compile to concrete targets rather than true",
			`[` + rec(`"resourceType":"all","operation":"all","roles":["a"]`) + `,` +
				rec(`"resourceType":"*","operation":"*","roles":["b"]`) + `]`,
			[]string{"set d_c_all_PolicySet resourceType == 'all'",
				"  policy d_c_all_all_Policy operation == 'all'",
				"    rule subject.roles CONTAINS ANY 'a' | true",
				"set d_c_*_PolicySet resourceType == '*'",
				"  policy d_c_*_*_Policy operation == '*'",
				"    rule subject.roles CONTAINS ANY 'b' | true"}},
		{"ALL with a blank is a value, and ALL joins its policy",
			`[` + rec(`"resourceType":" ALL","operation":" ALL","roles":["a"]`) + `,` +
				rec(`"resourceType":" ALL","operation":"ALL","roles":["b"]`) + `]`,
			[]string{"set d_c_ ALL_PolicySet resourceType == 'ALL'",
				"  policy d_c_ ALL_ ALL_Policy operation == 'ALL'",
				"    rule subject.roles CONTAINS ANY 'a' | true",
				"    rule subject.roles CONTAINS ANY 'b' | true"}},
		{"records of two components get two sets",
			`[` + rec(`"roles":["a"]`) + `,` + rec(`"component":"e","roles":["b"]`) + `]`,
			[]string{"set d_c_R_PolicySet resourceType == 'R'",
				"  policy d_c_R_READ_Policy operation == 'READ'",
				"    rule subject.roles CONTAINS ANY 'a' | true",
				"set d_e_R_PolicySet resourceType == 'R'",
				"  policy d_e_R_READ_Policy operation == 'READ'",
				"    rule subject.roles CONTAINS ANY 'b' | true"}},
		{"records with omitted component share a set and stay separate from a named component",
			`[{"resourceType":"R","operation":"READ","roles":["a"]},` +
				`{"resourceType":"R","operation":"WRITE","roles":["b"]},` +
				rec(`"roles":["c"]`) + `]`,
			[]string{"set d_R_PolicySet resourceType == 'R'",
				"  policy d_R_READ_Policy operation == 'READ'",
				"    rule subject.roles CONTAINS ANY 'a' | true",
				"  policy d_R_WRITE_Policy operation == 'WRITE'",
				"    rule subject.roles CONTAINS ANY 'b' | true",
				"set d_c_R_PolicySet resourceType == 'R'",
				"  policy d_c_R_READ_Policy operation == 'READ'",
				"    rule subject.roles CONTAINS ANY 'c' | true"}},
		{"conditions are stored trimmed and otherwise as sent",
			`[` + rec(`"roles":["a"],"condition":" x GREATER THAN OR EQUAL TO 5 OR y LESS THAN OR EQUAL TO 5\t"`) +
				`,` + rec(`"roles":["b"],"condition":"x == 'a OR b' OR y == 'c OR b'"`) + `,` +
				rec(`"roles":["c"],"condition":"\u0001"`) + `]`,
			[]string{"set d_c_R_PolicySet resourceType == 'R'",
				"  policy d_c_R_READ_Policy operation == 'READ'",
				"    rule subject.roles CONTAINS ANY 'a' | x GREATER THAN OR EQUAL TO 5 OR y LESS THAN OR EQUAL TO 5",
				"    rule subject.roles CONTAINS ANY 'b' | x == 'a OR b' OR y == 'c OR b'",
				"    rule subject.roles CONTAINS ANY 'c' | true"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := outline(build(t, "d", c.body)); !slices.Equal(got, c.want) {
				t.Errorf("Build(d, %s) =\n%s\nwant\n%s", c.body, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
		})
	}
}

func TestBuildWritesTheSubjectInTheStoredForm(t *testing.T) {
	cases := []struct {
		name, members, want string
	}{
		{"one role", `"roles":["ROLE_Viewer"]`, "subject.roles CONTAINS ANY 'ROLE_Viewer'"},
		{"ROLE_M2M among the roles", `"roles":["ROLE_M2M","ROLE_Viewer"]`,
			"subject.isM2M OR subject.roles CONTAINS ANY 'ROLE_Viewer'"},
		{"ROLE_M2M with blanks", `"roles":[" ROLE_M2M\t"]`, "subject.isM2M"},
		{"ROLE_M2M and allowM2MAccess", `"roles":["ROLE_M2M"],"allowM2MAccess":true`, "subject.isM2M"},
		{"trimmed values", `"roles":[" a "],"serviceAccounts":[" s "]`,
			"subject.roles CONTAINS ANY 'a' OR subject.serviceAccount IN 's'"},
		{"a service account role and a service account", `"roles":["ROLE_Viewer","ROLE_admin"],"serviceAccounts":["admin"]`,
			"subject.serviceAccount EQUALS 'admin' OR subject.roles CONTAINS 'ROLE_admin' OR " +
				"subject.roles CONTAINS ANY 'ROLE_Viewer' OR subject.serviceAccount IN 'admin'"},
		{"a role with a trailing no-break space normalized and trimmed", `"roles":["ROLE_svc\u00a0"]`,
			"subject.serviceAccount EQUALS 'svc' OR subject.roles CONTAINS 'ROLE_svc'"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body := `[` + rec(c.members) + `]`
			if got := *build(t, "d", body)[0].Policies[0].Rules[0].Target; got != c.want {
				t.Errorf("rule target of %s = %q, want %q", body, got, c.want)
			}
		})
	}
}

// TestBuildSkipsOnlyARecordWithoutAnIDWhoseIDsRepeat covers which record of
// two with the same derivation text gives a rule.
func TestBuildSkipsOnlyARecordWithoutAnIDWhoseIDsRepeat(t *testing.T) {
	const derived = "b252497f-f0d1-719f-19ad-4faea46e083f" // the rule ID derive gives the first record
	first := `"roles":["ROLE_Viewer"]`
	cases := []struct {
		name, second string
		firstID      string
		want         []string
		third        string
	}{
		{"without ids, another sqlPredicate", `"roles":["ROLE_Viewer"],"sqlPredicate":"x"`, "",
			[]string{"set d_c_R_PolicySet", "  rule " + derived}, ""},
		{"without ids, another component", `"roles":["ROLE_Viewer"],"component":"e"`, "",
			[]string{"set d_c_R_PolicySet", "  rule " + derived}, ""},
		{"with two ids, another sqlPredicate", `"roles":["ROLE_Viewer"],"sqlPredicate":"x","id":"` + id2 + `"`, id1,
			[]string{"set d_c_R_PolicySet", "  rule " + id1, "  rule " + id2}, ""},
		{"without an id after one with another id", `"roles":["ROLE_Viewer"]`, id1,
			[]string{"set d_c_R_PolicySet", "  rule " + id1, "  rule " + derived}, ""},
		{"without an id after one with the derived id", `"roles":["ROLE_Viewer"]`, derived,
			[]string{"set d_c_R_PolicySet", "  rule " + derived}, ""},
		{"with an id after a skipped one", `"roles":["ROLE_Viewer"]`, "",
			[]string{"set d_c_R_PolicySet", "  rule " + derived, "  rule " + id2},
			`"roles":["ROLE_admin"],"id":"` + id2 + `"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			firstMembers := first
			if c.firstID != "" {
				firstMembers += `,"id":"` + c.firstID + `"`
			}
			body := `[` + rec(firstMembers) + `,` + rec(c.second)
			if c.third != "" {
				body += `,` + rec(c.third)
			}
			body += `]`
			if got := ruleIDs(build(t, "d", body)); !slices.Equal(got, c.want) {
				t.Errorf("Build(d, %s) =\n%s\nwant\n%s", body, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
		})
	}
}

func TestBuildRefusesIDsTwoBuiltElementsShare(t *testing.T) {
	const derived = "b252497f-f0d1-719f-19ad-4faea46e083f"
	cases := []struct {
		name, body string
		want       []Error
	}{
		{"two components with ids", `[` + rec(`"roles":["ROLE_Viewer"],"id":"`+id1+`"`) + `,` +
			rec(`"roles":["ROLE_Viewer"],"component":"e","id":"`+id2+`"`) + `]`,
			[]Error{
				{DuplicateElement, "b16fb252-497f-f0d1-719f-19ad4faea46e", 1, "records 0 and 1 build two policy sets with this id"},
				{DuplicateElement, "6fb25249-7ff0-d171-9f19-ad4faea46e08", 1, "records 0 and 1 build two policies with this id"},
			}},
		{"two ALL records of one set with ids", `[` + rec(`"operation":"ALL","roles":["a"],"id":"`+id1+`"`) + `,` +
			rec(`"operation":"ALL","roles":["a"],"id":"`+id2+`"`) + `]`,
			[]Error{{DuplicateElement, "49a5d526-deeb-3fcd-e346-bc5e29edf472", 1, "records 0 and 1 build two policies with this id"}}},
		{"an id equal to the rule ID derived for an earlier record", `[` + rec(`"roles":["ROLE_Viewer"]`) + `,` +
			rec(`"roles":["ROLE_Viewer"],"sqlPredicate":"x","id":"`+derived+`"`) + `]`,
			[]Error{{DuplicateElement, derived, 1, "records 0 and 1 build two rules with this id"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			records, errs := ReadPolicies([]byte(c.body))
			if errs != nil {
				t.Fatalf("ReadPolicies(%s) errors = %+v", c.body, errs)
			}
			sets, errs := Build("d", records)
			if !reflect.DeepEqual(errs, c.want) || sets != nil {
				t.Errorf("Build(d, %s) = %v,\n%+v\nwant nil,\n%+v", c.body, sets, errs, c.want)
			}
		})
	}
}

const (
	id1 = "11111111-1111-1111-1111-111111111111"
	id2 = "22222222-2222-2222-2222-222222222222"
	id3 = "33333333-3333-3333-3333-333333333333"
)

// rec returns a record of component c, resourceType R, and operation READ,
// with members, where a member of members replaces one of these.
func rec(members string) string {
	return `{"component":"c","resourceType":"R","operation":"READ",` + members + `}`
}

// build reads body and builds its sets in domain, and fails the test on an
// error of either.
func build(t *testing.T, domain, body string) []PolicySet {
	t.Helper()
	records, errs := ReadPolicies([]byte(body))
	if errs != nil {
		t.Fatalf("ReadPolicies(%s) errors = %+v", body, errs)
	}
	sets, errs := Build(domain, records)
	if errs != nil {
		t.Fatalf("Build(%s, %s) errors = %+v", domain, body, errs)
	}
	return sets
}

func outline(sets []PolicySet) []string {
	var out []string
	for _, s := range sets {
		out = append(out, fmt.Sprintf("set %s %s", s.Name, *s.Target))
		for _, p := range s.Policies {
			out = append(out, fmt.Sprintf("  policy %s %s", p.Name, *p.Target))
			for _, r := range p.Rules {
				out = append(out, fmt.Sprintf("    rule %s | %s", *r.Target, *r.Condition))
			}
		}
	}
	return out
}

func ruleIDs(sets []PolicySet) []string {
	var out []string
	for _, s := range sets {
		out = append(out, "set "+s.Name)
		for _, p := range s.Policies {
			for _, r := range p.Rules {
				out = append(out, "  rule "+r.RuleID)
			}
		}
	}
	return out
}
