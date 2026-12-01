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
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
)

// IS SUBSET and CONTAINS ANY of two GENERAL PIPs that the items of a bulk
// share go through nc.list.compare, and the same comparison with a PIP whose
// call reads the item's resource on the left walks that PIP's list. Both PIPs
// read the same answers, so the two decide alike for every pair of answers:
// lists of every element kind, and the states of a PIP that failed, answered
// null, or answered an empty list.
func TestASharedPairOfPIPListsDecidesAsTheWalk(t *testing.T) {
	const pips = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
		{"name": "subject.h", "pipType": "GENERAL", "url": "http://h"},
		{"name": "subject.r", "pipType": "GENERAL", "url": "http://r", "requestAttributes": {"id": "${resource.id}"}}`
	var answers []Resolved
	for _, l := range randomLists(t, 40) {
		if len(l.([]jsonvalue.Value)) >= 2 {
			answers = append(answers, Resolved{State: "VALUE", Value: l, PIPList: true})
		}
	}
	answers = append(answers, resolved(t, "ERROR", ""), resolved(t, "PIP_NULL", ""), resolved(t, "PIP_EMPTY", ""))
	opt := DefaultOptions()
	opt.Decision = true
	for _, op := range []string{"IS SUBSET", "NOT CONTAINS ANY", "CONTAINS ANY", "IS NOT SUBSET"} {
		t.Run(op, func(t *testing.T) {
			generate := func(left string) *Module {
				m, err := Generate(tenantWithSetAndPIPs(t, "PERMIT_UNLESS_DENY", "DENY", left+" "+op+" subject.h", pips),
					table(t), opt)
				if err != nil {
					t.Fatalf("Generate: %v", err)
				}
				return m
			}
			shared, walked := generate("subject.g"), generate("subject.r")
			if !strings.Contains(shared.Text, ListCompareDecl.Name+"(") || strings.Contains(walked.Text, ListCompareDecl.Name+"(") {
				t.Fatalf("%s calls %s in the module of two shared PIPs: %v, of a PIP per item: %v, want true and false",
					op, ListCompareDecl.Name, strings.Contains(shared.Text, ListCompareDecl.Name+"("),
					strings.Contains(walked.Text, ListCompareDecl.Name+"("))
			}
			for _, l := range answers {
				for _, r := range answers {
					req := func(left string) Request {
						return Request{Body: Body{Operation: "read", ResourceType: "doc"},
							Values: map[string]Resolved{left: l, `["subj","h"]`: r}}
					}
					got := evalRule(t, shared, req(`["subj","g"]`), "decision")
					want := evalRule(t, walked, req(`["subj","r"]`), "decision")
					if got != want {
						t.Errorf("decision(subject.g %s subject.h) with g = %s, h = %s is %v through nc.list.compare, %v through the walk",
							op, resolvedText(l), resolvedText(r), got, want)
					}
				}
			}
		})
	}
}
