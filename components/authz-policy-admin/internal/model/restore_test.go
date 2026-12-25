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
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/roleform"
	"authz-agent/internal/acconfig"
)

func TestRestoreGivesTheRecordOfEachRule(t *testing.T) {
	const id4 = "44444444-4444-4444-4444-444444444444"
	body := `[` +
		rec(`"roles":["ROLE_Viewer","ROLE_admin"],"serviceAccounts":["admin"],"condition":" x ","reason":"why",`+
			`"applicableForFrontend":true,"id":"`+id1+`"`) + `,` +
		rec(`"resourceType":"P","operation":" ALL","roles":["ROLE_M2M"],"rsqlPredicate":"a==1",`+
			`"predicates":{"mongodbPredicate":"{}"},"predicate":"p","sqlPredicate":"s","id":"`+id2+`"`) + `,` +
		rec(`"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["ROLE_M2M"],"id":"`+id4+`"`) + `,` +
		rec(`"resourceType":" ALL ","operation":"ALL","serviceAccounts":["s"],"mongodbPredicate":"","condition":"true"`) + `,` +
		rec(`"roles":["ROLE_a","ROLE_b"],"id":"`+id3+`"`) +
		`]`
	want := `[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_admin","ROLE_Viewer"],` +
		`"serviceAccounts":["admin"],"allowM2MAccess":null,"condition":"x","rsqlPredicate":null,"predicates":null,` +
		`"reason":"why","applicableForFrontend":true,"id":"` + id1 + `","predicate":null,"sqlPredicate":null,` +
		`"mongodbPredicate":null},` +
		`{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_a","ROLE_b"],"serviceAccounts":null,` +
		`"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
		`"applicableForFrontend":false,"id":"` + id3 + `","predicate":null,"sqlPredicate":null,"mongodbPredicate":null},` +
		`{"component":"c","resourceType":"P","operation":" ALL","roles":null,"serviceAccounts":null,` +
		`"allowM2MAccess":true,"condition":null,"rsqlPredicate":"a==1","predicates":{"mongodbPredicate":"{}"},` +
		`"reason":null,"applicableForFrontend":false,"id":"` + id2 + `","predicate":"p","sqlPredicate":"s",` +
		`"mongodbPredicate":null},` +
		`{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":null,"serviceAccounts":null,` +
		`"allowM2MAccess":true,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
		`"applicableForFrontend":false,"id":"` + id4 + `","predicate":null,"sqlPredicate":null,"mongodbPredicate":null},` +
		`{"component":"c","resourceType":" ALL","operation":"ALL","roles":null,"serviceAccounts":["s"],` +
		`"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
		`"applicableForFrontend":false,"id":"2c334dcd-6e19-681d-053a-4d2da66b1bf3","predicate":null,` +
		`"sqlPredicate":null,"mongodbPredicate":""}]`
	records, skipped := Restore("d", build(t, "d", body), false)
	if got := mustMarshal(t, records); got != want || skipped != nil {
		t.Errorf("Restore of the sets built from\n%s\n=\n%s, skipped %q\nwant\n%s, none skipped", body, got, skipped, want)
	}
}

// TestRestoreGivesTheSubjectAsTheRecordHadIt covers the subjects whose stored
// target the record could name in more than one way.
func TestRestoreGivesTheSubjectAsTheRecordHadIt(t *testing.T) {
	cases := []struct {
		name            string
		members         string
		roles, accounts []string
	}{
		{"one role of the service account form", `"roles":["ROLE_admin"]`, []string{"ROLE_admin"}, nil},
		{"that role and its service account", `"roles":["ROLE_admin"],"serviceAccounts":["admin"]`,
			[]string{"ROLE_admin"}, []string{"admin"}},
		{"two roles of that form and their service accounts", `"roles":["ROLE_a","ROLE_b"],"serviceAccounts":["a","b"]`,
			[]string{"ROLE_a", "ROLE_b"}, nil},
		{"a role beside the same name with ROLE_", `"roles":["Admin","ROLE_Admin"]`, []string{"Admin", "ROLE_Admin"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sets := build(t, "d", `[`+rec(c.members)+`]`)
			records, skipped := Restore("d", sets, false)
			if len(records) != 1 || skipped != nil {
				t.Fatalf("Restore of the set built from {%s} = %s, skipped %q; want one record", c.members,
					mustMarshal(t, records), skipped)
			}
			if r := records[0]; !slices.Equal(r.Roles, c.roles) || !slices.Equal(r.ServiceAccounts, c.accounts) {
				t.Errorf("subject restored from {%s} = roles %q, serviceAccounts %q; want roles %q, serviceAccounts %q",
					c.members, r.Roles, r.ServiceAccounts, c.roles, c.accounts)
			}
		})
	}
}

// TestRestoreThenBuildKeepsTheStoredRules builds the records that Restore
// returns again, as PUT does with the response of GET, and compares the rules
// of both builds.
func TestRestoreThenBuildKeepsTheStoredRules(t *testing.T) {
	body := `[` +
		rec(`"roles":["ROLE_Viewer","ROLE_admin"],"serviceAccounts":["admin"],"condition":" x "`) + `,` +
		rec(`"roles":["ROLE_a","ROLE_b"],"serviceAccounts":["a","b"],"sqlPredicate":"q"`) + `,` +
		rec(`"roles":["ROLE_M2M"," ROLE_x "],"operation":" READ "`) + `,` +
		rec(`"roles":["ROLE_x","ROLE_y"],"sqlPredicate":"p"`) + `,` +
		rec(`"roles":["ROLE_y","ROLE_x"],"sqlPredicate":"q"`) + `,` +
		rec(`"resourceType":" ALL","operation":" ALL","serviceAccounts":["s"],"mongodbPredicate":""`) + `,` +
		rec(`"operation":"ALL","allowM2MAccess":true,"predicates":{"mongodbPredicate":"{}"}`) + `,` +
		rec(`"component":"ALL","resourceType":"ALL","operation":"ALL","allowM2MAccess":true`) +
		`]`
	stored := build(t, "d", body)
	records, skipped := Restore("d", stored, false)
	if skipped != nil {
		t.Fatalf("Restore skipped %q, want none", skipped)
	}
	rebuilt, errs := Build("d", records)
	if errs != nil {
		t.Fatalf("Build of the restored records errors = %+v", errs)
	}
	if got, want := rules(rebuilt), rules(stored); !slices.Equal(got, want) {
		t.Errorf("rules after GET and PUT =\n%s\nwant the rules before\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestRestoreLeavesOutARuleBuildWouldNotStore changes one key of a set that
// Build wrote and checks that Restore leaves its rule out.
func TestRestoreLeavesOutARuleBuildWouldNotStore(t *testing.T) {
	cases := []struct {
		name   string
		change func(s *PolicySet)
	}{
		{"an effect DENY", func(s *PolicySet) { s.Policies[0].Rules[0].Effect = "DENY" }},
		{"a rule target true", func(s *PolicySet) { s.Policies[0].Rules[0].Target = ptr("true") }},
		{"a customPredicate", func(s *PolicySet) {
			s.Policies[0].Rules[0].CustomPredicate = &CustomPredicate{Predicate: "own"}
		}},
		{"another rule type", func(s *PolicySet) { s.Policies[0].Rules[0].RuleType = "OTHER" }},
		{"no condition", func(s *PolicySet) { s.Policies[0].Rules[0].Condition = nil }},
		{"a rule ID in upper case", func(s *PolicySet) { s.Policies[0].Rules[0].RuleID = "AAAAAAAA-0000-0000-0000-000000000001" }},
		{"a set with iterate", func(s *PolicySet) { s.Iterate = &Iterate{Foreach: "x"} }},
		{"a set with externalId", func(s *PolicySet) { s.ExternalID = ptr("e") }},
		{"another set algorithm", func(s *PolicySet) { s.CombiningAlgorithm = "PERMIT_UNLESS_DENY" }},
		{"another policy algorithm", func(s *PolicySet) { s.Policies[0].CombiningAlgorithm = "PERMIT_UNLESS_DENY" }},
		{"a blank component", func(s *PolicySet) { s.Component = ptr(" ") }},
		{"a component with a tab", func(s *PolicySet) { s.Component = ptr("c\t1") }},
		{"a resourceType with a tab", func(s *PolicySet) { s.Target = ptr("resourceType == 'R\t1'") }},
		{"an operation with a tab", func(s *PolicySet) { s.Policies[0].Target = ptr("operation == 'READ\t1'") }},
		{"a role with a tab", func(s *PolicySet) {
			s.Policies[0].Rules[0].Target = ptr("subject.roles CONTAINS ANY 'ROLE_V\t1'")
		}},
		{"a service account with a tab", func(s *PolicySet) {
			s.Policies[0].Rules[0].Target = ptr("subject.serviceAccount IN 'svc\t1'")
		}},
		{"a condition with a newline", func(s *PolicySet) { s.Policies[0].Rules[0].Condition = ptr("a == 1\nAND b == 2") }},
		{"an rsqlPredicate with a tab", func(s *PolicySet) { s.Policies[0].Rules[0].RSQLPredicate = ptr("a==\t1") }},
		{"a reason with a tab", func(s *PolicySet) { s.Policies[0].Rules[0].Name = ptr("why\tnot") }},
		{"a predicate with a tab", func(s *PolicySet) { s.Policies[0].Rules[0].Predicate = ptr("p\t1") }},
		{"a sqlPredicate with a tab", func(s *PolicySet) { s.Policies[0].Rules[0].SQLPredicate = ptr("s\t1") }},
		{"a mongodbPredicate with a tab", func(s *PolicySet) { s.Policies[0].Rules[0].MongoDBPredicate = ptr("{\t}") }},
		{"a set without target", func(s *PolicySet) { s.Target = nil }},
		{"an empty resourceType", func(s *PolicySet) { s.Target = ptr("resourceType == ''") }},
		{"a policy without target", func(s *PolicySet) { s.Policies[0].Target = nil }},
		{"an empty operation", func(s *PolicySet) { s.Policies[0].Target = ptr("operation == ''") }},
		{"a rule without target", func(s *PolicySet) { s.Policies[0].Rules[0].Target = nil }},
		{"a set target of another form", func(s *PolicySet) { s.Target = ptr("resourceType EQUALS 'R'") }},
		{"a role with OR in quotes", func(s *PolicySet) {
			s.Policies[0].Rules[0].Target = ptr("subject.roles CONTAINS ANY '(a OR b)'")
		}},
		{"a role with an unclosed parenthesis", func(s *PolicySet) {
			s.Policies[0].Rules[0].Target = ptr("subject.roles CONTAINS ANY 'Viewer('")
		}},
		{"a service account pair in another order", func(s *PolicySet) {
			s.Policies[0].Rules[0].Target = ptr("subject.serviceAccount IN 'a','b' OR " +
				"subject.roles CONTAINS ANY 'ROLE_b','ROLE_a'")
		}},
		{"resourceType ALL with non-ALL component", func(s *PolicySet) {
			s.Target = ptr("true")
		}},
		{"resourceType ALL with omitted component", func(s *PolicySet) {
			s.Component = nil
			s.Target = ptr("true")
		}},
		{"component ALL with concrete resourceType", func(s *PolicySet) {
			s.Component = ptr("ALL")
			s.Policies[0].Target = ptr("true")
		}},
		{"component ALL with concrete operation", func(s *PolicySet) {
			s.Component = ptr("ALL")
			s.Target = ptr("true")
		}},
		{"component ALL with condition", func(s *PolicySet) {
			s.Component = ptr("ALL")
			s.Target = ptr("true")
			s.Policies[0].Target = ptr("true")
			s.Policies[0].Rules[0].Condition = ptr("x == 1")
		}},
		{"component ALL with rsqlPredicate", func(s *PolicySet) {
			s.Component = ptr("ALL")
			s.Target = ptr("true")
			s.Policies[0].Target = ptr("true")
			s.Policies[0].Rules[0].RSQLPredicate = ptr("a==1")
		}},
		{"component ALL with mongodbPredicate", func(s *PolicySet) {
			s.Component = ptr("ALL")
			s.Target = ptr("true")
			s.Policies[0].Target = ptr("true")
			s.Policies[0].Rules[0].MongoDBPredicate = ptr("{}")
		}},
		{"component ALL with empty mongodbPredicate", func(s *PolicySet) {
			s.Component = ptr("ALL")
			s.Target = ptr("true")
			s.Policies[0].Target = ptr("true")
			s.Policies[0].Rules[0].MongoDBPredicate = ptr("")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sets := build(t, "d", `[`+rec(`"roles":["ROLE_Viewer"],"id":"`+id1+`"`)+`]`)
			c.change(&sets[0])
			records, skipped := Restore("d", sets, false)
			if want := []string{sets[0].Policies[0].Rules[0].RuleID}; records != nil || !slices.Equal(skipped, want) {
				t.Errorf("Restore of %s = %s, skipped %q; want no record, skipped %q",
					mustMarshal(t, sets), mustMarshal(t, records), skipped, want)
			}
		})
	}
	t.Run("a set without component is restored and round-trips", func(t *testing.T) {
		sets := build(t, "d", `[{"resourceType":"R","operation":"READ","roles":["ROLE_Viewer"],"id":"`+id1+`"}]`)
		if sets[0].Component != nil || sets[0].Name != "d_R_PolicySet" || sets[0].Policies[0].Name != "d_R_READ_Policy" {
			t.Fatalf("Build without component = %+v", sets[0])
		}
		records, skipped := Restore("d", sets, false)
		if len(records) != 1 || skipped != nil || records[0].Component != nil {
			t.Fatalf("Restore without component = %+v, skipped %q; want one record with nil component", records, skipped)
		}
		raw := mustMarshal(t, records)
		if strings.Contains(raw, `"component"`) {
			t.Errorf("restored JSON %s includes component; want it omitted", raw)
		}
		again, errs := ReadPolicies([]byte(raw))
		if errs != nil {
			t.Fatalf("ReadPolicies(%s) = %+v, want no error", raw, errs)
		}
		if _, errs := Build("d", again); errs != nil {
			t.Fatalf("Build after round-trip = %+v, want no error", errs)
		}
	})
	t.Run("the set as built, with an unknown key in the rule", func(t *testing.T) {
		sets := build(t, "d", `[`+rec(`"roles":["ROLE_Viewer"],"id":"`+id1+`"`)+`]`)
		sets[0].Policies[0].Rules[0].Unknown = map[string]json.RawMessage{"x": []byte("1")}
		if records, skipped := Restore("d", sets, false); len(records) != 1 || skipped != nil {
			t.Errorf("Restore of %s = %s, skipped %q; want one record", mustMarshal(t, sets), mustMarshal(t, records), skipped)
		}
	})
}

func TestRestoreReadsEverySimplifiedSetOfTheDomain(t *testing.T) {
	sets := build(t, "d", `[`+rec(`"roles":["a"],"id":"`+id1+`"`)+`]`)
	inner := build(t, "d", `[`+rec(`"roles":["b"],"id":"`+id2+`"`)+`]`)[0]
	inner.Status = "INACTIVE"
	sets[0].Status = "INACTIVE"
	sets[0].PolicySets = []PolicySet{inner}
	other := build(t, "e", `[`+rec(`"roles":["c"]`)+`]`)[0]
	regular := build(t, "d", `[`+rec(`"roles":["d"]`)+`]`)[0]
	regular.Type = "REGULAR"
	sets = append(sets, other, regular)
	records, skipped := Restore("d", sets, false)
	var got []string
	for _, r := range records {
		got = append(got, *r.ID)
	}
	if want := []string{id1, id2}; !slices.Equal(got, want) || skipped != nil {
		t.Errorf("IDs Restore gives for domain d = %q, skipped %q; want %q, none skipped", got, skipped, want)
	}
}

func TestRestoreForTheFrontendGivesOnlyItsRules(t *testing.T) {
	sets := build(t, "d", `[`+rec(`"roles":["b"],"id":"`+id2+`"`)+`,`+
		rec(`"roles":["a"],"applicableForFrontend":true,"id":"`+id1+`"`)+`]`)
	records, skipped := Restore("d", sets, true)
	if len(records) != 1 || *records[0].ID != id1 || skipped != nil {
		t.Errorf("Restore(frontendOnly) = %s, skipped %q; want only the record %s", mustMarshal(t, records), skipped, id1)
	}
}

// TestRestoreThenBuildRefusesRecordsThatConverge covers records that PUT
// accepts and whose derivation texts become one after GET, so that PUT of the
// response builds two elements with one ID.
func TestRestoreThenBuildRefusesRecordsThatConverge(t *testing.T) {
	cases := []struct {
		name, body string
		what       string
	}{
		{"two components", `[` + rec(`"roles":["ROLE_M2M"]`) + `,` + rec(`"component":"e","allowM2MAccess":true`) + `]`,
			"records 0 and 1 build two policy sets with this id"},
		{"two ALL records of one set", `[` + rec(`"operation":"ALL","roles":["ROLE_M2M"]`) + `,` +
			rec(`"operation":"ALL","allowM2MAccess":true`) + `]`,
			"records 0 and 1 build two policies with this id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			records, skipped := Restore("d", build(t, "d", c.body), false)
			if skipped != nil {
				t.Fatalf("Restore skipped %q", skipped)
			}
			_, errs := Build("d", records)
			if len(errs) == 0 || errs[0].Code != DuplicateElement || errs[0].Text != c.what {
				t.Errorf("Build of the records restored from %s errors = %+v, want first a DUPLICATE_ELEMENT %q",
					c.body, errs, c.what)
			}
		})
	}
}

// TestRestoreAndTheAgentReadEveryBuiltSubject builds a rule for each subject
// of a few roles, service accounts, and allowM2MAccess, and checks that
// Restore gives a record that builds the same rule target, and that the agent
// reads from the target in the role form the roles of the record.
func TestRestoreAndTheAgentReadEveryBuiltSubject(t *testing.T) {
	roles := [][]string{nil, {"ROLE_Viewer"}, {"ROLE_admin"}, {"ROLE_M2M"},
		{"ROLE_Viewer", "ROLE_admin", "ROLE_svc-b"}, {"ROLE_a.b", "ROLE_M2M", "ROLE_admin"}, {"ROLE_a", "ROLE_b"}}
	accounts := [][]string{nil, {"admin"}, {"svc-b", "Other"}, {"a", "b"}}
	for _, r := range roles {
		for _, s := range accounts {
			for _, m2m := range []bool{false, true} {
				if r == nil && s == nil && !m2m {
					continue
				}
				comp := "c"
				record := Record{Component: &comp, ResourceType: "R", Operation: "READ", Roles: r,
					ServiceAccounts: s, AllowM2MAccess: &m2m}
				sets, errs := Build("d", []Record{record})
				if errs != nil {
					t.Fatalf("Build of roles %q, service accounts %q, allowM2MAccess %t: %+v", r, s, m2m, errs)
				}
				target := *sets[0].Policies[0].Rules[0].Target
				restored, skipped := Restore("d", sets, false)
				if len(restored) != 1 || skipped != nil {
					t.Errorf("Restore of the target %q = %d records, skipped %q; want one record", target,
						len(restored), skipped)
					continue
				}
				again, errs := Build("d", restored)
				if errs != nil {
					t.Errorf("Build of the record restored from %q errors = %+v", target, errs)
					continue
				}
				if got := *again[0].Policies[0].Rules[0].Target; got != target {
					t.Errorf("target built from the record restored from %q = %q, want the same", target, got)
				}
				roleTarget, err := roleform.ToRoleForm(target)
				if err != nil {
					t.Errorf("roleform.ToRoleForm(%q) unexpected error: %v", target, err)
					continue
				}
				got, warnings := agentRoles(t, roleTarget)
				if want := recordRoles(r, s, m2m); !slices.Equal(got, want) || len(warnings) > 0 {
					t.Errorf("agent roles of the role form of %q = %q (warnings %q), want %q", target, got, warnings, want)
				}
			}
		}
	}
}

func recordRoles(roles, accounts []string, m2m bool) []string {
	want := slices.Clone(roles)
	if m2m {
		want = append(want, "ROLE_M2M")
	}
	for _, s := range accounts {
		want = append(want, "ROLE_"+s)
	}
	slices.Sort(want)
	return slices.Compact(want)
}

// agentRoles returns the sorted roles that acconfig.ConvertPolicySets reads
// from one rule with target.
func agentRoles(t *testing.T, target string) ([]string, []string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"policySets": []any{map[string]any{
		"policySetId": "s", "type": "SIMPLIFIED", "domain": "d", "status": "ACTIVE",
		"target": "resourceType == 'R'",
		"policies": []any{map[string]any{
			"policyId": "p", "target": "operation == 'READ'",
			"rules": []any{map[string]any{"ruleId": "r", "target": target, "effect": "ALLOW"}},
		}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var logger warnings
	policies, _, err := acconfig.ConvertPolicySets(body, &logger)
	if err != nil {
		t.Fatalf("acconfig.ConvertPolicySets: %v", err)
	}
	var got []string
	for _, p := range policies {
		for _, r := range p.Roles {
			got = append(got, fmt.Sprint(r))
		}
	}
	slices.Sort(got)
	return slices.Compact(got), logger
}

type warnings []string

func (w *warnings) Warnf(format string, args ...any) { *w = append(*w, fmt.Sprintf(format, args...)) }

// rules returns each rule of sets as its set target, policy target, rule
// target, condition, and predicates.
func rules(sets []PolicySet) []string {
	var out []string
	for _, s := range sets {
		for _, p := range s.Policies {
			for _, r := range p.Rules {
				out = append(out, fmt.Sprintf("%s | %s | %s | %s | %s", *s.Target, *p.Target, *r.Target,
					*r.Condition, predicatesOf(r)))
			}
		}
	}
	return out
}

func predicatesOf(r Rule) string {
	var out []string
	for _, p := range []*string{r.RSQLPredicate, r.SQLPredicate, r.MongoDBPredicate, r.Predicate} {
		if p == nil {
			out = append(out, "-")
		} else {
			out = append(out, fmt.Sprintf("%q", *p))
		}
	}
	return strings.Join(out, " ")
}

func ptr(s string) *string { return &s }
