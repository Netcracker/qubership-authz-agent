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

package validate

import (
	"fmt"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/model"
)

// BenchmarkValidate10000Policies measures PolicySets on 1000 policy sets
// holding 10 policies each (10000 policies total) with 1000 declared PIPs
// in the tenant.
func BenchmarkValidate10000Policies(b *testing.B) {
	declared := make(map[string]struct{}, 1000)
	for i := range 1000 {
		declared[fmt.Sprintf("subject.pip_%d", i)] = struct{}{}
	}
	sets := make([]model.PolicySet, 1000)
	for i := range sets {
		pols := make([]model.Policy, 10)
		for j := range pols {
			pipName := fmt.Sprintf("subject.pip_%d", (i*10+j)%1000)
			pols[j] = model.Policy{
				PolicyID:           fmt.Sprintf("p-%d-%d", i, j),
				Name:               fmt.Sprintf("pol-%d-%d", i, j),
				CombiningAlgorithm: "DENY_UNLESS_PERMIT",
				Target:             strPtr("operation == 'READ'"),
				Rules: []model.Rule{{
					RuleID:        fmt.Sprintf("r-%d-%d", i, j),
					RuleType:      "DEFAULT",
					Target:        strPtr("subject.roles CONTAINS ANY 'ROLE_ADMIN'"),
					Condition:     strPtr("resource.ownerId == " + pipName),
					Effect:        "ALLOW",
					RSQLPredicate: strPtr("ownerId==${" + pipName + "}"),
				}},
			}
		}
		sets[i] = model.PolicySet{
			PolicySetID:        fmt.Sprintf("s-%d", i),
			Name:               fmt.Sprintf("set-%d", i),
			Status:             "ACTIVE",
			Type:               "REGULAR",
			CombiningAlgorithm: "DENY_UNLESS_PERMIT",
			Target:             strPtr(fmt.Sprintf("resourceType == 'Type%d'", i)),
			Policies:           pols,
		}
	}

	b.ResetTimer()
	for b.Loop() {
		if errs := PolicySets("t1", sets, declared, DefaultLimits); len(errs) != 0 {
			b.Fatalf("PolicySets returned %d errors, want 0: %+v", len(errs), errs[0])
		}
	}
}
