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
	"fmt"
	"net/http"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

func TestCheckFilterAdmitsTheRowsOfEveryPassThatPermitOverridesCombines(t *testing.T) {
	set := func(iterate string) string {
		return fmt.Sprintf(`{"policySetId": "s", "status": "ACTIVE", "tenantId": "t1", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "PERMIT_UNLESS_DENY", "policySets": [{"policySetId": "n", "status": "ACTIVE",
			"tenantId": "t1", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": %q},
			"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "r", "target": "true", "effect": "ALLOW", "tenantId": "t1",
			"rsqlPredicate": "a==${subject.permissionScope.k}"}]}]}]}`, iterate)
	}
	scope := &Scope{}
	for _, k := range []string{"y", "z"} {
		scope.Passes = append(scope.Passes, map[string]Resolved{})
		scope.grants = append(scope.grants, map[string][]jsonvalue.Value{"k": {k}})
	}
	for _, tc := range []struct {
		iterate string
		want    map[string]bool
	}{
		{"PERMIT_OVERRIDES", map[string]bool{"y": true, "z": true, "x": false}},
		{"DENY_OVERRIDES", map[string]bool{"y": false, "z": false, "x": false}},
	} {
		t.Run(tc.iterate, func(t *testing.T) {
			fa, _ := filterCallsIn(t, set(tc.iterate), `{"pips": []}`, "doc", "read",
				map[string]fixedAnswer{"none": {http.StatusOK, "[]"}}, scope)
			if fa.Result != FilterCondition {
				t.Fatalf("check/filter(read) = %s, want %s", fa.Result, FilterCondition)
			}
			text := fa.Text[policyir.DialectRSQL]
			admits, err := compileText(policyir.DialectRSQL, text)
			if err != nil {
				t.Fatalf("compileText(%q): %v", text, err)
			}
			for a, want := range tc.want {
				if got := admits(textRow{"a": a}) == isTrue; got != want {
					t.Errorf("%s admits the row a = %s: %t, want %t", text, a, got, want)
				}
			}
		})
	}
}
