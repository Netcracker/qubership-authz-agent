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

package roleform

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/acconfig"
)

const (
	adminPair  = "subject.serviceAccount EQUALS 'admin' OR subject.roles CONTAINS 'ROLE_admin'"
	viewerTerm = "subject.roles CONTAINS ANY 'ROLE_Viewer'"
)

func TestToStored(t *testing.T) {
	tests := []struct {
		name, expr, want string
	}{
		{"M2M role alone", "subject.roles CONTAINS 'ROLE_M2M'", "subject.isM2M"},
		{"M2M role in a list with a user role",
			"subject.roles CONTAINS ANY 'ROLE_M2M','ROLE_Viewer'",
			"subject.isM2M OR " + viewerTerm},
		{"service account role alone", "subject.roles CONTAINS 'ROLE_admin'", adminPair},
		{"service account role before a user role",
			"subject.roles CONTAINS ANY 'ROLE_admin','ROLE_Viewer'", adminPair + " OR " + viewerTerm},
		{"service account role after a user role",
			"subject.roles CONTAINS ANY 'ROLE_Viewer','ROLE_admin'", adminPair + " OR " + viewerTerm},
		{"two service account roles",
			"subject.roles CONTAINS ANY 'ROLE_svc-a','ROLE_b_2'",
			"subject.serviceAccount IN 'svc-a','b_2' OR subject.roles CONTAINS ANY 'ROLE_svc-a','ROLE_b_2'"},
		{"repeated service account role",
			"subject.roles CONTAINS ANY 'ROLE_a','ROLE_a'",
			"subject.serviceAccount IN 'a','a' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_a'"},
		{"M2M, service account, and user roles",
			"subject.roles CONTAINS ANY 'ROLE_Viewer','ROLE_M2M','ROLE_svc'",
			"subject.isM2M OR subject.serviceAccount EQUALS 'svc' OR subject.roles CONTAINS 'ROLE_svc' OR " + viewerTerm},
		{"uppercase, dotted, and bare ROLE_ are user roles",
			"subject.roles CONTAINS ANY 'ROLE_Admin','ROLE_a.b','ROLE_'",
			"subject.roles CONTAINS ANY 'ROLE_Admin','ROLE_a.b','ROLE_'"},
		{"service account role characters",
			"subject.roles CONTAINS ANY 'ROLE_az09_-','ROLE_a`','ROLE_a{','ROLE_a/','ROLE_a:'",
			"subject.serviceAccount EQUALS 'az09_-' OR subject.roles CONTAINS 'ROLE_az09_-' OR " +
				"subject.roles CONTAINS ANY 'ROLE_a`','ROLE_a{','ROLE_a/','ROLE_a:'"},
		{"user roles keep the whitespace at a comma",
			"subject.roles CONTAINS ANY 'ROLE_A', 'ROLE_B'", "subject.roles CONTAINS ANY 'ROLE_A', 'ROLE_B'"},
		{"bare ROLE_ alone", "subject.roles CONTAINS 'ROLE_'", "subject.roles CONTAINS 'ROLE_'"},
		{"empty value in a list",
			"subject.roles CONTAINS ANY '','ROLE_admin'", adminPair + " OR subject.roles CONTAINS ANY ''"},
		{"empty single value", "subject.roles CONTAINS ''", "subject.roles CONTAINS ''"},
		{"two spaces between words",
			"subject.roles  CONTAINS 'ROLE_admin'", "subject.roles  CONTAINS 'ROLE_admin'"},
		{"two spaces before the list",
			"subject.roles CONTAINS ANY  'ROLE_admin'", "subject.roles CONTAINS ANY  'ROLE_admin'"},
		{"U+001F at a comma keeps the term",
			"subject.roles CONTAINS ANY 'ROLE_a'\x1f,'ROLE_b'", "subject.roles CONTAINS ANY 'ROLE_a'\x1f,'ROLE_b'"},
		{"U+00A0 at a comma keeps the term",
			"subject.roles CONTAINS ANY 'ROLE_a' ,'ROLE_b'", "subject.roles CONTAINS ANY 'ROLE_a' ,'ROLE_b'"},
		{"blank U+001F at the end of a term", "subject.roles CONTAINS 'ROLE_M2M'\x1f", "subject.isM2M"},
		{"service account terms stay",
			"subject.serviceAccount EQUALS 'a' OR subject.serviceAccount IN 'a','b' OR subject.serviceAccount == 'c'",
			"subject.serviceAccount EQUALS 'a' OR subject.serviceAccount IN 'a','b' OR subject.serviceAccount == 'c'"},
		{"subject.isM2M stays", "subject.isM2M", "subject.isM2M"},
		{"M2M role after subject.isM2M is a repeat",
			"subject.isM2M OR subject.roles CONTAINS 'ROLE_M2M'", "subject.isM2M"},
		{"a role inside a longer condition stays",
			"subject.roles CONTAINS 'ROLE_admin' AND operation == 'READ'",
			"subject.roles CONTAINS 'ROLE_admin' AND operation == 'READ'"},
		{"blanks around OR are removed",
			"operation == 'READ'   OR   resourceType == 'X'", "operation == 'READ' OR resourceType == 'X'"},
		{"two tabs at a comma",
			"subject.roles CONTAINS ANY 'ROLE_admin'\t\t,\t\t'ROLE_Viewer'", adminPair + " OR " + viewerTerm},
		{"repeated term", "a OR a", "a"},
		{"OR inside parentheses does not split", "(a OR a) OR (a OR a)", "(a OR a)"},
		{"OR inside quotes splits", "name == 'x  OR  y'", "name == 'x OR y'"},
		{"repeated piece of a quoted value is left out",
			"x == 'a OR b' OR y == 'c OR b'", "x == 'a OR b' OR y == 'c"},
		{"repeated piece of a word operator is left out",
			"x GREATER THAN OR EQUAL TO 5 OR y LESS THAN OR EQUAL TO 5", "x GREATER THAN OR EQUAL TO 5 OR y LESS THAN"},
		{"empty term", "a OR  OR b", "a OR b"},
		{"blank expression", " \t ", ""},
		{"built roles and service accounts",
			"subject.roles CONTAINS ANY 'ROLE_Viewer','ROLE_admin' OR subject.serviceAccount IN 'admin'",
			adminPair + " OR " + viewerTerm + " OR subject.serviceAccount IN 'admin'"},
		{"stored form stays",
			"subject.isM2M OR " + adminPair + " OR " + viewerTerm + " OR subject.serviceAccount IN 'x','y'",
			"subject.isM2M OR " + adminPair + " OR " + viewerTerm + " OR subject.serviceAccount IN 'x','y'"},
	}
	for _, ws := range []struct{ name, chars string }{
		{"space", " "}, {"tab", "\t"}, {"line feed", "\n"},
		{"vertical tab", "\v"}, {"form feed", "\f"}, {"carriage return", "\r"},
	} {
		tests = append(tests, struct{ name, expr, want string }{
			"whitespace " + ws.name + " at a comma",
			"subject.roles CONTAINS ANY 'ROLE_admin'" + ws.chars + "," + ws.chars + "'ROLE_Viewer'",
			adminPair + " OR " + viewerTerm,
		})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ToStored(tt.expr)
			if got != tt.want {
				t.Errorf("ToStored(%q) = %q, want %q", tt.expr, got, tt.want)
			}
			if again := ToStored(got); again != got {
				t.Errorf("ToStored(%q) = %q, want it unchanged", got, again)
			}
		})
	}
}

// ToStored can change its own result where a term ends in " OR" after its
// blanks are removed: the join puts " OR " after the term, the second call
// splits there, and here the piece it splits off matches the M2M role form.
func TestToStoredSplitsAgainAfterATermThatEndsInOR(t *testing.T) {
	const expr = "subject.roles CONTAINS 'ROLE_M2M' OR\t OR b"
	first := ToStored(expr)
	if want := "subject.roles CONTAINS 'ROLE_M2M' OR OR b"; first != want {
		t.Errorf("ToStored(%q) = %q, want %q", expr, first, want)
	}
	if got, want := ToStored(first), "subject.isM2M OR OR b"; got != want {
		t.Errorf("ToStored(%q) = %q, want %q", first, got, want)
	}
}

func TestToRoleForm(t *testing.T) {
	tests := []struct {
		name, expr, want string
	}{
		{"subject.isM2M removes the M2M role",
			"subject.isM2M OR subject.roles CONTAINS 'ROLE_M2M'", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"blank U+001F at the end of a term", "subject.isM2M\x1f", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"EQUALS with tabs", "subject.serviceAccount\tEQUALS\t'svc'", "subject.roles CONTAINS 'ROLE_svc'"},
		{"IN with tabs and no spaces at commas",
			"subject.serviceAccount IN\t'a',\t'b','c'", "subject.roles CONTAINS ANY 'ROLE_a','ROLE_b','ROLE_c'"},
		{"EQUALS with no whitespace before the value",
			"subject.serviceAccount EQUALS'svc'", "subject.serviceAccount EQUALS'svc'"},
		{"EQUALS with an empty value", "subject.serviceAccount EQUALS ''", "subject.serviceAccount EQUALS ''"},
		{"IN names an empty value",
			"subject.serviceAccount IN '','a' OR subject.roles CONTAINS 'ROLE_'",
			"subject.roles CONTAINS ANY 'ROLE_','ROLE_a'"},
		{"IN with runs of whitespace",
			"subject.serviceAccount IN\t\t'a' ,  'b'", "subject.roles CONTAINS ANY 'ROLE_a','ROLE_b'"},
		{"removed role leaves one user role",
			"subject.serviceAccount EQUALS 'admin' OR subject.roles CONTAINS ANY 'ROLE_admin','ROLE_Viewer'",
			"subject.roles CONTAINS 'ROLE_admin' OR subject.roles CONTAINS 'ROLE_Viewer'"},
		{"removed M2M role leaves two user roles",
			"subject.isM2M OR subject.roles CONTAINS ANY 'ROLE_M2M','ROLE_a','ROLE_b'",
			"subject.roles CONTAINS 'ROLE_M2M' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_b'"},
		{"removed roles leave none",
			"subject.serviceAccount IN 'a','b' OR subject.roles CONTAINS ANY 'ROLE_b', 'ROLE_a'",
			"subject.roles CONTAINS ANY 'ROLE_a','ROLE_b'"},
		{"removed role is left out where it stands",
			"subject.roles CONTAINS 'ROLE_svc' OR x OR subject.serviceAccount EQUALS 'svc'",
			"x OR subject.roles CONTAINS 'ROLE_svc'"},
		{"user role stays", "subject.roles CONTAINS 'ROLE_Viewer' OR subject.isM2M",
			"subject.roles CONTAINS 'ROLE_Viewer' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"M2M role without subject.isM2M stays",
			"subject.roles CONTAINS ANY 'ROLE_M2M','ROLE_a' OR subject.roles CONTAINS 'ROLE_M2M'",
			"subject.roles CONTAINS ANY 'ROLE_M2M','ROLE_a' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"malformed list stays", "subject.roles CONTAINS ANY 'ROLE_a' 'ROLE_b' OR subject.isM2M",
			"subject.roles CONTAINS ANY 'ROLE_a' 'ROLE_b' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"repeats are counted",
			"subject.serviceAccount EQUALS 'a' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_x','ROLE_a','ROLE_x'",
			"subject.roles CONTAINS 'ROLE_a' OR subject.roles CONTAINS ANY 'ROLE_x','ROLE_x'"},
		{"list with nothing covered keeps its whitespace",
			"subject.roles CONTAINS ANY 'ROLE_x' ,\t'ROLE_y'", "subject.roles CONTAINS ANY 'ROLE_x' ,\t'ROLE_y'"},
		{"stored roles and service accounts",
			adminPair + " OR " + viewerTerm + " OR subject.serviceAccount IN 'admin'",
			"subject.roles CONTAINS 'ROLE_admin' OR " + viewerTerm + " OR subject.roles CONTAINS ANY 'ROLE_admin'"},
		{"OR after an unbalanced parenthesis does not split",
			"x == '(a' OR subject.isM2M", "x == '(a' OR subject.isM2M"},
		{"OR inside quotes splits", "x == 'a  OR  b' OR subject.isM2M",
			"x == 'a OR b' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"OR inside GREATER THAN OR EQUAL TO splits",
			"n GREATER THAN OR EQUAL TO 1 OR EQUAL TO 1", "n GREATER THAN OR EQUAL TO 1"},
		{"repeated term", "a OR a", "a"},
		{"empty term", "a OR  OR b", "a OR b"},
		{"blank expression", " \t ", ""},
		{"NOT EQUALS", "subject.serviceAccount NOT EQUALS 'svc'", "subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"!=", "subject.serviceAccount != 'svc'", "subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"NOT EQUALS with the value on the left",
			"'svc' NOT EQUALS subject.serviceAccount", "subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"!= with the value on the left", "'svc' != subject.serviceAccount", "subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"NOT IN", "subject.serviceAccount NOT IN 'a', 'b'", "subject.roles NOT CONTAINS ANY 'ROLE_a','ROLE_b'"},
		{"NOT IN with a tab at a comma",
			"subject.serviceAccount NOT IN 'a',\t'b'", "subject.serviceAccount NOT IN 'a',\t'b'"},
		{"!= an empty value", "subject.serviceAccount != ''", "subject.roles NOT CONTAINS 'ROLE_'"},
		{"!= after two spaces stays", "subject.serviceAccount  != 's'", "subject.serviceAccount  != 's'"},
		{"!= after a tab stays", "subject.serviceAccount\t!= 's'", "subject.serviceAccount\t!= 's'"},
		{"NOT IN with two spaces at a comma",
			"subject.serviceAccount NOT IN 'a',  'b'", "subject.roles NOT CONTAINS ANY 'ROLE_a','ROLE_b'"},
		{"negation between ANDs keeps its blanks",
			"a AND  subject.serviceAccount != 'svc'  AND b", "a AND  subject.roles NOT CONTAINS 'ROLE_svc'  AND b"},
		{"OR inside the negated value", "subject.serviceAccount != 'a OR b'", "subject.roles NOT CONTAINS 'ROLE_a OR b'"},
		{"AND inside square brackets does not split",
			"x IN [1 AND subject.serviceAccount != 'svc'", "x IN [1 AND subject.serviceAccount != 'svc'"},
		{"quote inside square brackets does not open a value",
			"x IN [1, 'a] AND subject.serviceAccount != 'svc'", "x IN [1, 'a] AND subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"square bracket depth stays at zero",
			"x] AND subject.serviceAccount != 'svc'", "x] AND subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"quote at the start of the text opens a value",
			"'a AND b' != subject.serviceAccount", "subject.roles NOT CONTAINS 'ROLE_a AND b'"},
		{"quote after a separator opens a value",
			"x OR 'a AND b' != subject.serviceAccount", "x OR subject.roles NOT CONTAINS 'ROLE_a AND b'"},
		{"quote after a parenthesis opens a value",
			"f(' AND subject.serviceAccount != 'svc' AND ')", "f(' AND subject.serviceAccount != 'svc' AND ')"},
		{"quote after a comma opens a value",
			"f(x,' AND subject.serviceAccount != 'svc' AND ')", "f(x,' AND subject.serviceAccount != 'svc' AND ')"},
		{"quote after a letter does not open a value",
			"name == O'Brien AND subject.serviceAccount != 'svc'",
			"name == O'Brien AND subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"rewritten negation equal to another term stays",
			"subject.roles NOT CONTAINS 'ROLE_s' OR subject.serviceAccount != 's'",
			"subject.roles NOT CONTAINS 'ROLE_s' OR subject.roles NOT CONTAINS 'ROLE_s'"},
		{"subject.isM2M under AND stays",
			"subject.isM2M AND subject.roles CONTAINS 'ROLE_x'", "subject.isM2M AND subject.roles CONTAINS 'ROLE_x'"},
		{"== on a service account stays", "subject.serviceAccount == 's'", "subject.serviceAccount == 's'"},
		{"subject.isM2M == true stays", "subject.isM2M == true", "subject.isM2M == true"},
		{"NOT MATCH stays", "subject.serviceAccount NOT MATCH 's.*'", "subject.serviceAccount NOT MATCH 's.*'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ToRoleForm(tt.expr); got != tt.want {
				t.Errorf("ToRoleForm(%q) = %q, want %q", tt.expr, got, tt.want)
			}
		})
	}
}

// The agent reads the target of a v3 rule only as a role expression. The role
// form of every target that the write route builds and stores gives the agent
// the roles of the record: its roles, ROLE_M2M for allowM2MAccess, and ROLE_<s>
// for each service account.
func TestToRoleFormOfStoredTargetGivesTheAgentTheRecordRoles(t *testing.T) {
	roles := [][]string{nil, {"ROLE_Viewer"}, {"ROLE_admin"}, {"ROLE_M2M"},
		{"ROLE_Viewer", "ROLE_admin", "ROLE_svc-b"}, {"ROLE_a.b", "ROLE_M2M", "ROLE_admin"}}
	accounts := [][]string{nil, {"admin"}, {"svc-b", "Other"}}
	for _, r := range roles {
		for _, s := range accounts {
			for _, m2m := range []bool{false, true} {
				built := builtTarget(r, s, m2m)
				if built == "" {
					continue
				}
				target := ToRoleForm(ToStored(built))
				got, warnings := agentRoles(t, target)
				want := recordRoles(r, s, m2m)
				if !slices.Equal(got, want) || len(warnings) > 0 {
					t.Errorf("agent roles of ToRoleForm(ToStored(%q)) = %q = %q (warnings %q), want %q",
						built, target, got, warnings, want)
				}
			}
		}
	}
}

// builtTarget returns the rule target that the write route builds for a
// record: subject.isM2M, the roles other than ROLE_M2M, then the service
// accounts.
func builtTarget(roles, accounts []string, m2m bool) string {
	var terms []string
	var others []string
	for _, r := range roles {
		if r == "ROLE_M2M" {
			m2m = true
		} else {
			others = append(others, r)
		}
	}
	if m2m {
		terms = append(terms, "subject.isM2M")
	}
	if len(others) > 0 {
		terms = append(terms, "subject.roles CONTAINS ANY '"+strings.Join(others, "','")+"'")
	}
	if len(accounts) > 0 {
		terms = append(terms, "subject.serviceAccount IN '"+strings.Join(accounts, "','")+"'")
	}
	return strings.Join(terms, " OR ")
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
