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
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
)

// Text that isolates a policy leaves the other policies of its set in force
// on a check, on each item of a bulk request, and on a filter (ADR-0100 R10,
// ADR-0100 R13, ADR-0100 R16).
func TestAnIsolatedPolicyLeavesTheOtherPoliciesOfASimplifiedSetInForce(t *testing.T) {
	// The first policy allows the role R, and the second one, which differs
	// between the rows, names the role S.
	set := func(target, second string) string {
		return `{"tenantId": "a", "policySetId": "s-a", "type": "SIMPLIFIED", "component": "ALL", "status": "ACTIVE",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "` + target + `", "policies": [
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'R'"}]}, ` + second + `]}`
	}
	const valid = `{"policyId": "p2", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true", "rules": [
		{"ruleId": "r2", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'S'", "condition": "subject.id == 'u1'"}]}`
	with := func(text, by string) string {
		out := strings.Replace(valid, text, by, 1)
		if out == valid {
			t.Fatalf("the policy has no %s", text)
		}
		return out
	}
	for _, s := range []struct{ name, target string }{
		{"resourceType ALL", "true"},
		{"one resource type", "resourceType == 'doc'"},
	} {
		allowed, unknown := Result{Allowed: true}, Result{Reason: ReasonUnknown + ": policy p2"}
		for _, tc := range []struct {
			name, second string
			// want and filter are the answers to a user of the role S.
			want   Result
			filter string
		}{
			{"nothing to isolate", valid, allowed, allow},
			{"a blank policy target", with(`"true"`, `" "`), unknown, deny},
			{"a blank rule target", with(`"subject.roles CONTAINS ANY 'S'"`, `" "`), unknown, deny},
			{"a blank rule effect", with(`"ALLOW"`, `" "`), unknown, deny},
			{"a blank rule condition", with(`"subject.id == 'u1'"`, `" "`), unknown, deny},
			{"a pattern that does not compile", with(`subject.id == 'u1'`, `resource.a MATCH a)|(b`), unknown, deny},
			{"an operand that names nothing of the subject", with(`subject.id == 'u1'`, `subject.x-y == 'v'`), unknown, deny},
		} {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				r := pipRegistry(t)
				loadSet(t, r, "", set(s.target, tc.second))
				for _, of := range []struct {
					role   string
					want   Result
					filter string
				}{{"R", allowed, allow}, {"S", tc.want, tc.filter}} {
					req := readDoc(t, "a", "y", 2)
					req.Claims = mustObject(t, `{"sub": "u1", "realm_access": {"roles": ["`+of.role+`"]}}`).(*jsonvalue.Object)
					if got := decide(t, r, req); got[0] != of.want || got[1] != of.want {
						t.Errorf("bulk for the role %s = %+v, want %+v for each item", of.role, got, of.want)
					}
					if got := filterOfClaims(t, r, req.Claims, "a", "read"); got != of.filter {
						t.Errorf("filter for the role %s = %s, want %s", of.role, got, of.filter)
					}
					req.Entries = req.Entries[:1]
					if got := decide(t, r, req)[0]; got != of.want {
						t.Errorf("check for the role %s = %+v, want %+v", of.role, got, of.want)
					}
				}
			})
		}
	}
}
