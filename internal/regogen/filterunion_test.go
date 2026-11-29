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
	"testing"

	"authz-agent/internal/policyir"
)

// The rows a DENY_OVERRIDES set denies are the union of those its policies
// deny: every row but c==2 from a DENY_UNLESS_PERMIT policy that allows c==2,
// and b==1 from a policy that denies it, unite to every row but those with
// c==2 and b other than 1, in either order of the policies. Two
// DENY_UNLESS_PERMIT policies that allow the same rows deny every row but
// those, once.
func TestADenyOverridesSetDeniesTheUnionOfTheRowsItsPoliciesDeny(t *testing.T) {
	policy := func(id, alg, effect, predicate string) string {
		return `{"policyId": "` + id + `", "target": "true", "combiningAlgorithm": "` + alg + `", "tenantId": "t1",
			"rules": [{"ruleId": "r` + id + `", "target": "true", "effect": "` + effect + `", "tenantId": "t1",
			"rsqlPredicate": "` + predicate + `"}]}`
	}
	set := func(policies string) string {
		return `{"policySetId": "s", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "policies": [` + policies + `]}`
	}
	allows := policy("a", "DENY_UNLESS_PERMIT", "ALLOW", "c==2")
	denies := policy("d", "DENY_OVERRIDES", "DENY", "b==1")
	for _, tc := range []struct{ name, sets, want string }{
		{"the policy that allows first", set(allows + ", " + denies), FilterCondition + ` "(c==2);b!=1"`},
		{"the policy that denies first", set(denies + ", " + allows), FilterCondition + ` "(c==2);b!=1"`},
		{"two policies that allow the same rows", set(allows + ", " + policy("b", "DENY_UNLESS_PERMIT", "ALLOW", "c==2")),
			FilterCondition + ` "(c==2);(c==2)"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := filterText(filterOfRead(t, tc.sets, nil), policyir.DialectRSQL); got != tc.want {
				t.Errorf("check/filter(read) = %s, want %s", got, tc.want)
			}
		})
	}
}
