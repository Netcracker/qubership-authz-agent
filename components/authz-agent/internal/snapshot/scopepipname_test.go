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

// A comparison that reads a PERMISSION_SCOPE PIP by its name isolates its
// policy, whose decision is then unknown: it allows nothing by itself, and it
// denies nothing that another set allows.
func TestAPolicyThatReadsAPermissionScopePIPByItsNameIsIsolated(t *testing.T) {
	const pips = `{"tenantId": "a", "name": "subject.grants", "pipType": "PERMISSION_SCOPE", "url": "http://scope"}`
	set := func(id, rule string) string {
		return `{"tenantId": "a", "policySetId": "` + id + `", "target": "` + targetDoc + `",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [{"policyId": "p-` + id + `",
				"combiningAlgorithm": "DENY_UNLESS_PERMIT", "rules": [{"ruleId": "r", "effect": "ALLOW", ` + rule + `}]}]}`
	}
	reads := set("reads", `"condition": "subject.grants == 'v'"`)
	for _, tc := range []struct {
		name   string
		sets   []string
		want   Result
		filter string
	}{
		{"alone", []string{reads}, Result{Reason: ReasonUnknown + ": policy p-reads"}, "DENY"},
		{"beside a set that allows", []string{reads, set("allows", `"condition": "subject.id == 'u1'"`)}, Result{Allowed: true}, "ALLOW"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := pipRegistry(t)
			if sum := loadUnchecked(t, r, pips, tc.sets...); sum.Rejected != 0 {
				t.Fatalf("Load = %+v, want no tenant rejected", sum)
			}
			req := readDoc(t, "a", "y", 2)

			for i, res := range decide(t, r, req) {
				if res != tc.want {
					t.Errorf("bulk item %d = %+v, want %+v", i, res, tc.want)
				}
			}
			req.Entries = req.Entries[:1]
			if res := decide(t, r, req)[0]; res != tc.want {
				t.Errorf("check = %+v, want %+v", res, tc.want)
			}
			if got := filterOfClaims(t, r, req.Claims, "a", "read"); !strings.Contains(got, `"calculationResult":"`+tc.filter+`"`) {
				t.Errorf("filter = %s, want calculationResult %s", got, tc.filter)
			}
		})
	}
}
