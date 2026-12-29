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
	"runtime"
	"slices"
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/roleform"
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
	t.Run("no roles and an empty condition constructed directly", func(t *testing.T) {
		m2m := true
		emptyCond := ""
		sets, errs := Build("tenant-domain", []Record{{
			Component:       ptr("c"),
			ResourceType:    "R",
			Operation:       "ALL",
			ServiceAccounts: []string{"admin"},
			AllowM2MAccess:  &m2m,
			Condition:       &emptyCond,
		}})
		if len(errs) != 0 || len(sets) != 1 {
			t.Fatalf("Build = (%+v, %+v)", sets, errs)
		}
		got := [3]string{sets[0].PolicySetID, sets[0].Policies[0].PolicyID, sets[0].Policies[0].Rules[0].RuleID}
		want := [3]string{
			"6f5a62bb-aa1d-73e3-3c1e-1f4678d34746",
			"5a62bbaa-1d73-e33c-1e1f-4678d347461e",
			"62bbaa1d-73e3-3c1e-1f46-78d347461eab",
		}
		if got != want {
			t.Errorf("IDs = %q, want %q", got, want)
		}
		if gotCond := sets[0].Policies[0].Rules[0].Condition; gotCond == nil || *gotCond != "" {
			t.Errorf("explicit empty Condition = %v, want pointer to \"\"", gotCond)
		}

		setsNil, errsNil := Build("tenant-domain", []Record{{
			Component:       ptr("c"),
			ResourceType:    "R",
			Operation:       "ALL",
			ServiceAccounts: []string{"admin"},
			AllowM2MAccess:  &m2m,
			Condition:       nil,
		}})
		if len(errsNil) != 0 || len(setsNil) != 1 {
			t.Fatalf("Build(nil condition) = (%+v, %+v)", setsNil, errsNil)
		}
		if gotCond := setsNil[0].Policies[0].Rules[0].Condition; gotCond == nil || *gotCond != "true" {
			t.Errorf("nil Condition = %v, want pointer to \"true\"", gotCond)
		}
	})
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
		`"rsqlPredicate":"a==1","mongodbPredicate":"{}"}]}]}]`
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
		{"conditions are stored trimmed and otherwise as sent",
			`[` + rec(`"roles":["a"],"condition":" x GREATER THAN OR EQUAL TO 5 OR y LESS THAN OR EQUAL TO 5\t"`) +
				`,` + rec(`"roles":["b"],"condition":"x == 'a OR b' OR y == 'c OR b'"`) + `]`,
			[]string{"set d_c_R_PolicySet resourceType == 'R'",
				"  policy d_c_R_READ_Policy operation == 'READ'",
				"    rule subject.roles CONTAINS ANY 'a' | x GREATER THAN OR EQUAL TO 5 OR y LESS THAN OR EQUAL TO 5",
				"    rule subject.roles CONTAINS ANY 'b' | x == 'a OR b' OR y == 'c OR b'"}},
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
		{"a role with a trailing no-break space is kept verbatim", `"roles":["ROLE_svc\u00a0"]`,
			"subject.roles CONTAINS ANY 'ROLE_svc\u00a0'"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body := `[` + rec(c.members) + `]`
			if got := *build(t, "d", body)[0].Policies[0].Rules[0].Target; got != c.want {
				t.Errorf("rule target of %s = %q, want %q", body, got, c.want)
			}
		})
	}

	t.Run("padded operation and resourceType preserve verbatim names while compiling trimmed targets", func(t *testing.T) {
		sets := build(t, "d", `[{"component":"c","resourceType":" ALL ","operation":" READ ","roles":["ROLE_Viewer"]}]`)
		if len(sets) != 1 || sets[0].Name != "d_c_ ALL _PolicySet" || *sets[0].Target != "resourceType == 'ALL'" {
			t.Fatalf("built set = (name=%q, target=%v), want (d_c_ ALL _PolicySet, resourceType == 'ALL')", sets[0].Name, sets[0].Target)
		}
		pol := sets[0].Policies[0]
		if pol.Name != "d_c_ ALL _ READ _Policy" || *pol.Target != "operation == 'READ'" {
			t.Errorf("built policy = (name=%q, target=%v), want (d_c_ ALL _ READ _Policy, operation == 'READ')", pol.Name, pol.Target)
		}
	})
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

func TestBuildAllDomains_MultiDomainAndCrossDomainDuplicates(t *testing.T) {
	body := `{"domainPolicies":[
		{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"],"id":"` + id1 + `"},
		{"domain":"d2","component":"c","resourceType":"R","operation":"WRITE","roles":["ROLE_B"],"id":"` + id2 + `"},
		{"domain":"d1","component":"c","resourceType":"R","operation":"DELETE","roles":["ROLE_C"],"id":"` + id1 + `"},
		{"domain":"d2","component":"c","resourceType":"R","operation":"PATCH","roles":["ROLE_D"],"id":"` + id1 + `"}
	]}`
	upload, errs := ReadAllDomains([]byte(body))
	if len(errs) > 0 {
		t.Fatalf("ReadAllDomains() errs = %+v", errs)
	}
	byDom, domains, dupErrs := BuildAllDomains(upload.DomainPolicies)
	if !reflect.DeepEqual(domains, []string{"d1", "d2"}) {
		t.Errorf("domains = %v, want [d1 d2]", domains)
	}
	if len(byDom["d1"]) != 1 || len(byDom["d2"]) != 1 {
		t.Errorf("byDom sets kept alongside dupErrs = (%d, %d), want (1, 1)", len(byDom["d1"]), len(byDom["d2"]))
	}
	if len(dupErrs) != 2 {
		t.Fatalf("dupErrs = %+v, want 2 (intra-domain + cross-domain)", dupErrs)
	}
	if dupErrs[0].Text != "domainPolicies[0] and domainPolicies[2] build two rules with this id" || dupErrs[0].Record != 2 {
		t.Errorf("dupErrs[0] = %+v", dupErrs[0])
	}
	if dupErrs[1].Text != "domainPolicies[0] and domainPolicies[3] build two rules with this id" || dupErrs[1].Record != 3 {
		t.Errorf("dupErrs[1] = %+v", dupErrs[1])
	}
}

func TestBuildAllDomains_EmptyAndSingleRecordPerDomain(t *testing.T) {
	t.Run("empty input returns nil maps and slices", func(t *testing.T) {
		byDom, domains, dupErrs := BuildAllDomains(nil)
		if byDom != nil || domains != nil || dupErrs != nil {
			t.Errorf("BuildAllDomains(nil) = (%v, %v, %v), want (nil, nil, nil)", byDom, domains, dupErrs)
		}
	})

	t.Run("preserves first-seen domain order when each domain appears once", func(t *testing.T) {
		body := `{"domainPolicies":[
			{"domain":"alpha","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"],"id":"` + id1 + `"},
			{"domain":"beta","component":"c","resourceType":"R","operation":"WRITE","roles":["ROLE_B"],"id":"` + id2 + `"}
		]}`
		upload, errs := ReadAllDomains([]byte(body))
		if len(errs) > 0 {
			t.Fatalf("ReadAllDomains() errs = %+v, want none", errs)
		}
		byDom, domains, dupErrs := BuildAllDomains(upload.DomainPolicies)
		if len(dupErrs) > 0 {
			t.Fatalf("BuildAllDomains() dupErrs = %+v, want none", dupErrs)
		}
		if want := []string{"alpha", "beta"}; !slices.Equal(domains, want) {
			t.Errorf("BuildAllDomains() domains = %v, want %v", domains, want)
		}
		if len(byDom["alpha"]) != 1 || len(byDom["beta"]) != 1 {
			t.Errorf("BuildAllDomains() counts = (%d, %d), want (1, 1)", len(byDom["alpha"]), len(byDom["beta"]))
		}
	})
}

func TestBuild_RoleM2MSkippedAndRoleFormLengthBoundary(t *testing.T) {
	t.Run("ROLE_M2M is omitted from roles list even when raw target does not parse under ADR-0090", func(t *testing.T) {
		comp := "c"
		rec := Record{
			Component:    &comp,
			ResourceType: "R",
			Operation:    "READ",
			Roles:        []string{"ROLE_M2M", "a'b"},
		}
		sets, errs := Build("d", []Record{rec})
		if len(errs) > 0 || len(sets) != 1 {
			t.Fatalf("Build() = (len=%d, errs=%+v), want 1 set", len(sets), errs)
		}
		got := *sets[0].Policies[0].Rules[0].Target
		want := "subject.isM2M OR subject.roles CONTAINS ANY 'a'b'"
		if got != want {
			t.Errorf("rule target = %q, want %q", got, want)
		}
	})

	t.Run("oversized service-account role target preserves stored form, Restore round-trip, and RemovalOnly", func(t *testing.T) {
		const rolePrefix = "ROLE_"
		overRole := rolePrefix + strings.Repeat("a", 66000)
		comp := "c"
		rec := Record{
			Component:    &comp,
			ResourceType: "R",
			Operation:    "READ",
			Roles:        []string{overRole},
		}

		overSets, errs := Build("d", []Record{rec})
		if len(errs) > 0 || len(overSets) != 1 {
			t.Fatalf("Build(over) = (len=%d, errs=%+v), want 1 set", len(overSets), errs)
		}
		wantOver := "subject.serviceAccount EQUALS '" + overRole[len(rolePrefix):] +
			"' OR subject.roles CONTAINS '" + overRole + "'"
		if got := *overSets[0].Policies[0].Rules[0].Target; got != wantOver {
			t.Errorf("Build(over %d chars) target len = %d (prefix %.60q), want rewritten service-account form",
				len(overRole), len(got), got)
		}
		restored, _ := Restore("d", overSets, false)
		if len(restored) != 1 || len(restored[0].Roles) != 1 || restored[0].Roles[0] != overRole {
			t.Fatalf("Restore(oversized service-account set) = %d records, want 1 record preserving %d-char role",
				len(restored), len(overRole))
		}
		rebuilt, errs := Build("d", restored)
		if len(errs) > 0 || !RemovalOnly(overSets, rebuilt) {
			t.Errorf("RemovalOnly(overSets, Build(Restore(overSets))) = false (errs=%+v), want true", errs)
		}
	})

	t.Run("buildOversizedStoredTarget matches roleform.ToStored across edge cases", func(t *testing.T) {
		buildRawAndHeads := func(m2m bool, roles, sas []string) (string, []int) {
			roleCount := 0
			for _, v := range roles {
				if trimBlanks(v) == roleM2M {
					m2m = true
				} else {
					roleCount++
				}
			}
			var sb strings.Builder
			var heads []int
			hasTerm := false
			if m2m {
				sb.WriteString(isM2MTerm)
				hasTerm = true
			}
			if roleCount > 0 {
				if hasTerm {
					heads = append(heads, sb.Len())
					sb.WriteString(" OR ")
				}
				sb.WriteString(rolesAnyTerm)
				heads = append(heads, sb.Len()-len(" CONTAINS ANY "))
				sb.WriteByte('\'')
				wrote := false
				for _, v := range roles {
					tv := trimBlanks(v)
					if tv == roleM2M {
						continue
					}
					if wrote {
						sb.WriteString("','")
					}
					sb.WriteString(tv)
					wrote = true
				}
				sb.WriteByte('\'')
				hasTerm = true
			}
			if len(sas) > 0 {
				if hasTerm {
					if len(heads) == 0 {
						heads = append(heads, sb.Len())
					}
					sb.WriteString(" OR ")
				}
				sb.WriteString(serviceAccountsTerm)
				heads = append(heads, sb.Len()-len(" IN "))
				sb.WriteByte('\'')
				for i, v := range sas {
					if i > 0 {
						sb.WriteString("','")
					}
					sb.WriteString(trimBlanks(v))
				}
				sb.WriteByte('\'')
			}
			return sb.String(), heads
		}

		for _, tc := range []struct {
			name  string
			m2m   bool
			roles []string
			sas   []string
		}{
			{"single SA role", false, []string{"ROLE_svc-1"}, nil},
			{"multiple SA roles with m2m", true, []string{"ROLE_sa_1", "ROLE_sa_2"}, nil},
			{"mixed SA and regular roles", false, []string{"ROLE_sa_1", "ROLE_ADMIN", "ROLE_M2M"}, nil},
			{"duplicate ServiceAccounts matches expanded SA roles", false, []string{"ROLE_sa1", "ROLE_sa2"}, []string{"sa1", "sa2"}},
			{"distinct ServiceAccounts preserved", false, []string{"ROLE_sa1"}, []string{"other-sa"}},
			{"no SA roles", true, []string{"ROLE_ADMIN"}, []string{"sa1"}},
			{"odd embedded quote bails out", false, []string{"ROLE_sa1", "a'b"}, nil},
			{"exposed right bracket in role bails out", false, []string{"ROLE_sa1", "a]b"}, nil},
			{"exposed right bracket in ServiceAccounts bails out", false, []string{"ROLE_sa1"}, []string{"a]b"}},
			{"shielded right bracket after semicolon rewrites", false, []string{"ROLE_sa1", "a;b]c"}, nil},
			{"shielded right bracket after open bracket rewrites", false, []string{"ROLE_sa1", "a[b]c"}, nil},
			{"quoted attribute prefix after semicolon does not false-bail", false, []string{"ROLE_sa1", "foo;subject.roles a]b"}, nil},
			{"newline and CR inside role rewrite", false, []string{"ROLE_sa1", "line1\nline2\r"}, nil},
			{"newline inside ServiceAccounts rewrites", false, []string{"ROLE_sa1"}, []string{"sa\n1"}},
			{"multiple regular roles with comma separator", false, []string{"ROLE_sa1", "ROLE_ADMIN", "ROLE_AUDITOR"}, nil},
			{"multiple ServiceAccounts with quote bailout", false, []string{"ROLE_sa1"}, []string{"sa1", "bad'sa"}},
			{"m2m plus SA role plus regular role plus ServiceAccount", true, []string{"ROLE_sa1", "ROLE_ADMIN"}, []string{"extra-sa"}},
			{"boundary chars in SA role name and non-SA uppercase/empty suffix", false, []string{"ROLE_az09_-", "ROLE_", "ROLE_Bad"}, nil},
			{"all legacy attr punctuation chars before exposed right bracket bail out", false, []string{"ROLE_sa1", "$@,:?*(=)-.~><&|!]x"}, nil},
		} {
			raw, heads := buildRawAndHeads(tc.m2m, tc.roles, tc.sas)
			got := buildOversizedStoredTarget(raw, heads, tc.m2m, tc.roles, tc.sas)
			want := roleform.ToStored(raw)
			if got != want {
				t.Errorf("%s:\n got: %q\nwant: %q", tc.name, got, want)
			}
		}
	})

	t.Run("1 MiB SA role builds with bounded allocated bytes", func(t *testing.T) {
		bigRole := "ROLE_" + strings.Repeat("a", 1<<20)
		comp := "c"
		rec := Record{Component: &comp, ResourceType: "R", Operation: "READ", Roles: []string{bigRole}}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		sets, errs := Build("d", []Record{rec})
		runtime.ReadMemStats(&after)
		if len(errs) > 0 || len(sets) != 1 {
			t.Fatalf("Build(1MiB) = (%d, %+v)", len(sets), errs)
		}
		gotTarget := *sets[0].Policies[0].Rules[0].Target
		if !strings.HasPrefix(gotTarget, "subject.serviceAccount EQUALS '") || !strings.Contains(gotTarget, "' OR subject.roles CONTAINS 'ROLE_") {
			t.Errorf("1 MiB target not in stored SA form: prefix %.80q", gotTarget)
		}
		// Direct construction allocates only ~O(1) copies (~8-12 MiB); invoking full ADR-0090
		// parser tables (dropLineBreaks + attrScanner) on the 2 MiB expanded target allocates > 60 MiB.
		if allocBytes := after.TotalAlloc - before.TotalAlloc; allocBytes > 24<<20 {
			t.Errorf("Build(1MiB SA role) allocated %d bytes (> 24 MiB); oversized target likely invoked full parser", allocBytes)
		}
	})
}

func TestCanonicalPolicySetWithMetadata_NullAndDomainHandling(t *testing.T) {
	const id = "11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct {
		name      string
		raw       string
		hasDomain bool
		domain    string
		want      string
	}{
		{
			name:      "absent domain with SQL NULL stays absent",
			raw:       `{"policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
			hasDomain: false,
			want:      `{"policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
		},
		{
			name:      "empty domain with SQL NULL stays empty",
			raw:       `{"domain":"","policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
			hasDomain: false,
			want:      `{"domain":"","policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
		},
		{
			name:      "JSON null domain with SQL NULL deletes stale domain",
			raw:       `{"domain":null,"policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
			hasDomain: false,
			want:      `{"policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
		},
		{
			name:      "stale string domain with SQL NULL deletes stale domain",
			raw:       `{"domain":"stale","policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
			hasDomain: false,
			want:      `{"policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
		},
		{
			name:      "numeric domain with SQL NULL deletes stale domain",
			raw:       `{"domain":123,"policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
			hasDomain: false,
			want:      `{"policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
		},
		{
			name:      "uppercase matching UUID preserves case and sets SQL domain",
			raw:       `{"policySetId":"` + strings.ToUpper(id) + `","status":"DRAFT","type":"DEFAULT"}`,
			hasDomain: true,
			domain:    "dom1",
			want:      `{"domain":"dom1","policySetId":"` + strings.ToUpper(id) + `","status":"ACTIVE","type":"DEFAULT"}`,
		},
	} {
		got, err := CanonicalPolicySetWithMetadata([]byte(tc.raw), id, "ACTIVE", "DEFAULT", tc.domain, tc.hasDomain)
		if err != nil {
			t.Fatalf("%s: CanonicalPolicySetWithMetadata = %v", tc.name, err)
		}
		if string(got) != tc.want {
			t.Errorf("%s:\n got: %s\nwant: %s", tc.name, got, tc.want)
		}
	}
}
