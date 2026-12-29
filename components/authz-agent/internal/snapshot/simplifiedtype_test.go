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
	"fmt"
	"net/http"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen"
)

// typedSet is the set s-a of tenant a over the resource type doc, or over
// every type where target is true, of the type typ and with the JSON of its
// policies. It leaves its status out.
func typedSet(typ, target, policies string) string {
	return `{"tenantId": "a", "policySetId": "s-a", "type": "` + typ + `", "target": "` + target + `",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [` + policies + `]}`
}

// loadSet loads the PIPs pips and the set set into r and fails the test where
// the tenant is rejected.
func loadSet(t *testing.T, r *Registry, pips, set string) {
	t.Helper()
	if sum := loadUnchecked(t, r, pips, set); sum.Rejected != 0 {
		t.Fatalf("Load = %+v, want no tenant rejected", sum)
	}
}

const targetDoc = "resourceType == 'doc'"

// The type SIMPLIFIED of a set changes no decision, reason, filter, or call of
// a PIP (ADR-0102 R5).
func TestTheTypeOfASetDoesNotDecideItsAnswers(t *testing.T) {
	good, goodCalls := pipServer(t, http.StatusOK, `["x"]`)
	failed, failedCalls := pipServer(t, http.StatusInternalServerError, `no`)
	pips := fmt.Sprintf(`{"tenantId": "a", "name": "subject.g", "url": %q, "httpMethod": "GET"},
		{"tenantId": "a", "name": "subject.h", "url": %q, "httpMethod": "GET"}`, good.URL, failed.URL)

	var claims []*jsonvalue.Object
	for _, c := range []string{
		`{"sub": "u1", "realm_access": {"roles": ["R", "S"]}}`, `{"sub": "u1", "realm_access": {"roles": ["r"]}}`,
		`{"sub": "u1", "realm_access": {"roles": ["other"]}}`, `{"sub": "u1", "realm_access": {"roles": []}}`,
		`{"sub": "u1", "realm_access": {"roles": null}}`, `{"sub": "u1"}`, `{"sub": "u1", "realm_access": {"roles": [1, true]}}`,
		`{"sub": "u1", "level": "m2m"}`,
	} {
		claims = append(claims, mustObject(t, c).(*jsonvalue.Object))
	}

	for _, tc := range []struct{ name, target, policies string }{
		{"conditions and predicates over sources", targetDoc, `
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'read'", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'R'",
					"condition": "resource.a == 'y' AND subject.g == 'x'", "rsqlPredicate": "c==${subject.g}"},
				{"ruleId": "r2", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'S','1'",
					"condition": "subject.id == 'u1' OR subject.h == 'x'", "sqlPredicate": "o IN (${subject.roles})"}]},
			{"policyId": "p2", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'write'", "rules": [
				{"ruleId": "r3", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'R','true'",
					"condition": "subject.h == 'x'"}]},
			{"policyId": "p3", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true", "rules": [
				{"ruleId": "r4", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'other'"}]}`},
		{"a predicate over a failed source", targetDoc, `
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'read'", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'R'", "rsqlPredicate": "c==${subject.h}"},
				{"ruleId": "r2", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'S','other'"}]}`},
		{"a role with a comma", targetDoc, `
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'x,R','q'"},
				{"ruleId": "r2", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'x,other'"}]}`},
		{"a target on isM2M", targetDoc, `
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'read'", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "subject.isM2M", "rsqlPredicate": "c==${subject.id}"}]}`},
		{"a target on isM2M or the roles", targetDoc, `
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'read'", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "subject.isM2M OR subject.roles CONTAINS ANY 'R','1'"}]}`},
		{"no effect", targetDoc, `
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true", "rules": [
				{"ruleId": "r1", "target": "subject.roles CONTAINS ANY 'R'"}]}`},
		{"no algorithm", targetDoc, `
			{"policyId": "p1", "target": "true", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'R'"}]}`},
		{"a DENY rule and roles in the policy target", targetDoc, `
			{"policyId": "p1", "combiningAlgorithm": "DENY_OVERRIDES", "target": "subject.roles CONTAINS ANY 'R','1'", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "operation == 'read'"},
				{"ruleId": "r2", "effect": "DENY", "target": "operation == 'read'", "condition": "resource.a == 'n'"}]}`},
		{"a condition and a predicate under the target true", "true", `
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == 'read'", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'R'",
					"condition": "resource.a == 'y'", "rsqlPredicate": "c==1"},
				{"ruleId": "r2", "effect": "ALLOW", "target": "subject.isM2M"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answers := func(typ string) []string {
				r := pipRegistry(t)
				loadSet(t, r, pips, typedSet(typ, tc.target, tc.policies))
				var out []string
				add := func(act string, answer func() string) {
					g, f := goodCalls.Load(), failedCalls.Load()
					a := answer()
					out = append(out, fmt.Sprintf("%s: %s; calls of g %d, of h %d", act, a, goodCalls.Load()-g, failedCalls.Load()-f))
				}
				for _, c := range claims {
					of := " for " + string(jsonvalue.Encode(c))
					for _, a := range []string{"y", "n"} {
						req := readDoc(t, "a", a, 1)
						req.Claims = c
						add("check of a = "+a+of, func() string { return fmt.Sprintf("%+v", namedSources(decide(t, r, req))) })
					}
					bulk := readDoc(t, "a", "y", 2)
					bulk.Claims = c
					bulk.Entries = append(bulk.Entries, readEntry(t, `{"a": "n"}`), readEntry(t, `{}`))
					bulk.Entries[1].Ops = []*regogen.Key{regogen.NewKey("write")}
					add("bulk"+of, func() string { return fmt.Sprintf("%+v", namedSources(decide(t, r, bulk))) })
					for _, op := range []string{"read", "write"} {
						add("filter of "+op+of, func() string { return filterOfClaims(t, r, c, "a", op) })
					}
				}
				return out
			}

			got, want := answers("SIMPLIFIED"), answers("DEFAULT")

			for i := range want {
				if got[i] != want[i] {
					t.Errorf("type SIMPLIFIED: %s\nwant as of DEFAULT: %s", got[i], want[i])
				}
			}
		})
	}
}

func TestASimplifiedPolicyMatchesARoleAsContainsAnyDoes(t *testing.T) {
	for _, tc := range []struct {
		name, roles, target string
		want                bool
	}{
		{"a string in another case", `["r"]`, "'R'", true},
		{"a number", `[1]`, "'1'", true},
		{"a number in another form", `[1.0]`, "'1'", true},
		{"a string of a number in another form", `["1.0"]`, "'1'", false},
		{"a boolean", `[true]`, "'true'", true},
		{"a part of a role with a comma among several", `["B"]`, "'A,B','C'", true},
		{"a part of the only role, with a comma", `["B"]`, "'A,B'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := pipRegistry(t)
			loadSet(t, r, ``, typedSet("SIMPLIFIED", targetDoc, `{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"target": "true", "rules": [{"ruleId": "r", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY `+tc.target+`"}]}`))
			req := readDoc(t, "a", "y", 1)
			req.Claims = mustObject(t, `{"sub": "u1", "realm_access": {"roles": `+tc.roles+`}}`).(*jsonvalue.Object)

			if got := decide(t, r, req)[0].Allowed; got != tc.want {
				t.Errorf("check with roles %s and the target %s: allowed = %v, want %v", tc.roles, tc.target, got, tc.want)
			}
		})
	}
}

// Legacy leaves such a set out of a bulk check and counts it on the other
// routes; the agent counts it on all of them (ADR-0102 R5).
func TestANestedDraftSetCountsOnEveryRouteWhateverTheTypeOfItsSet(t *testing.T) {
	for _, typ := range []string{"SIMPLIFIED", "DEFAULT"} {
		t.Run(typ, func(t *testing.T) {
			r := pipRegistry(t)
			loadSet(t, r, ``, `{"tenantId": "a", "policySetId": "s-a", "type": "`+typ+`", "status": "ACTIVE",
				"target": "`+targetDoc+`", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "policySets": [
					{"policySetId": "n", "type": "`+typ+`", "status": "DRAFT", "target": "operation == 'read'",
						"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [
							{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "rules": [{"ruleId": "r", "effect": "ALLOW"}]}]}]}`)

			for op, want := range map[string]struct {
				allowed bool
				filter  string
			}{"read": {true, "ALLOW"}, "write": {false, "DENY"}} {
				req := readDoc(t, "a", "y", 1)
				req.Entries[0].Ops = []*regogen.Key{regogen.NewKey(op)}
				if got := decide(t, r, req)[0].Allowed; got != want.allowed {
					t.Errorf("check of %s: allowed = %v, want %v", op, got, want.allowed)
				}
				if got := filterOfClaims(t, r, req.Claims, "a", op); !strings.Contains(got, `"calculationResult":"`+want.filter+`"`) {
					t.Errorf("filter of %s = %s, want calculationResult %s", op, got, want.filter)
				}
			}
			bulk := readDoc(t, "a", "y", 2)
			bulk.Entries[1].Ops = []*regogen.Key{regogen.NewKey("write")}
			if got := decide(t, r, bulk); !got[0].Allowed || got[1].Allowed {
				t.Errorf("bulk of read and write = %+v, want the first allowed and the second denied", got)
			}
		})
	}
}
