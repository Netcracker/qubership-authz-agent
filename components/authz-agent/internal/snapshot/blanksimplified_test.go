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
)

// Blank text in one simplified policy isolates the set that holds it, so a
// request that another policy of the set allows is denied on a check, on each
// item of a bulk request, and on a filter (ADR-0100 R13).
func TestBlankTextInASimplifiedPolicyDeniesWhatItsSetAllows(t *testing.T) {
	// The user of readDoc holds the role R; the first policy of the set
	// allows it, and only the second one differs between the rows.
	set := func(target, second string) string {
		return `{"tenantId": "a", "policySetId": "s-a", "type": "SIMPLIFIED", "component": "ALL", "status": "ACTIVE",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "` + target + `", "policies": [
			{"policyId": "p1", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true", "rules": [
				{"ruleId": "r1", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'R'"}]}, ` + second + `]}`
	}
	const valid = `{"policyId": "p2", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "true", "rules": [
		{"ruleId": "r2", "effect": "ALLOW", "target": "subject.roles CONTAINS ANY 'S'"}]}`
	blank := func(text string) string {
		out := strings.Replace(valid, text, `" "`, 1)
		if out == valid {
			t.Fatalf("the policy has no %s", text)
		}
		return out
	}
	for _, s := range []struct{ name, target string }{
		{"resourceType ALL", "true"},
		{"one resource type", "resourceType == 'doc'"},
	} {
		for _, tc := range []struct {
			name, second string
			want         Result
			filter       string
		}{
			{"no blank text", valid, Result{Allowed: true}, allow},
			{"a policy target", blank(`"true"`), Result{Reason: ReasonUnknown + ": set s-a"}, deny},
			{"a rule target", blank(`"subject.roles CONTAINS ANY 'S'"`), Result{Reason: ReasonUnknown + ": set s-a"}, deny},
			{"a rule effect", blank(`"ALLOW"`), Result{Reason: ReasonUnknown + ": set s-a"}, deny},
		} {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				r := pipRegistry(t)
				loadUnchecked(t, r, "", set(s.target, tc.second))
				one := readDoc(t, "a", "y", 1)
				if got := decide(t, r, one); got[0] != tc.want {
					t.Errorf("check = %+v, want %+v", got[0], tc.want)
				}
				if got := decide(t, r, readDoc(t, "a", "y", 2)); got[0] != tc.want || got[1] != tc.want {
					t.Errorf("bulk = %+v, want %+v for each item", got, tc.want)
				}
				if got := filterOfClaims(t, r, one.Claims, "a", "read"); got != tc.filter {
					t.Errorf("filter = %s, want %s", got, tc.filter)
				}
			})
		}
	}
}
