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

func TestEmptyListWarningsReadsAlgorithmsAndEffectsFromTheTable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		algorithm policyir.Algorithm
		effect    policyir.Effect
		want      int
	}{
		{"USE_FILTER_CONDITION counts as DENY", policyir.AlgorithmDenyOverrides, policyir.EffectUseFilterCondition, 1},
		{"NOT_APPLICABLE denies nothing", policyir.AlgorithmDenyOverrides, policyir.EffectNotApplicable, 0},
		{"no effect denies nothing", policyir.AlgorithmDenyOverrides, policyir.EffectAbsent, 0},
		{"no algorithm is DENY_UNLESS_PERMIT", policyir.AlgorithmAbsent, policyir.EffectDeny, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			overResource := &policyir.Condition{Place: policyir.PlaceRuleCondition, Disjuncts: [][]policyir.Atom{{
				policyir.Compare{Op: policyir.OpEQ, Left: policyir.Resource{Path: ".a"}, Right: policyir.String{Value: "x"}}}}}
			tree, err := policyir.NewTree(nil, []*policyir.PolicySet{{ID: "s", Algorithm: policyir.AlgorithmDenyOverrides,
				Policies: []*policyir.Policy{{ID: "p", Algorithm: tc.algorithm, Rules: []*policyir.Rule{
					{ID: "allow", Effect: policyir.EffectAllow},
					{ID: "deny", Effect: tc.effect, Condition: overResource},
				}}}}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := EmptyListWarnings(tree, table(t)); len(got) != tc.want {
				t.Errorf("EmptyListWarnings = %v, want %d warnings", got, tc.want)
			}
		})
	}
}
