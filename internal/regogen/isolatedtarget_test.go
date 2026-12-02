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

	"authz-agent/internal/policyir"
)

// isolatedShapes are the trees of tenant t1 whose one top-level node the
// agent does not evaluate for a reason other than its own target, each with
// target as the target of the node it does not evaluate.
func isolatedShapes(target string) []struct {
	name string
	sets []string
} {
	foreign := strings.Replace(railPolicy("other", "true", ""), `"tenantId": "t1"`, `"tenantId": "t2"`, 1)
	return []struct {
		name string
		sets []string
	}{
		{"two top-level sets of one policySetId", []string{
			railSet("dup", target, "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}),
			railSet("dup", target, "DENY_UNLESS_PERMIT", "", []string{railPolicy("other", "true", "")})}},
		{"a set that holds a policy of another tenant", []string{
			railSet("dup", target, "DENY_UNLESS_PERMIT", "", []string{foreign})}},
		{"a set with a blank combiningAlgorithm", []string{
			railSet("blank", target, " ", "", []string{railAllowPolicy})}},
		{"a set with an iterate over subject.roles", []string{
			railSet("it", target, "DENY_UNLESS_PERMIT",
				`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})}},
		{"a policy isolated by its rule's pattern", []string{
			railSet("s", "true", "DENY_UNLESS_PERMIT", "", []string{railPolicy("bad", target, railBadPattern)})}},
	}
}

// A set or a policy the agent does not evaluate for a reason other than its
// own target, whose target holds a form the agent does not translate, rejects
// no tenant: its target is true, so its decision is an unknown value under
// every target. A neighbour that permits decides the resource as it does
// without the node, in check/resource and in check/filter; with nothing else
// that applies, the resource is denied with the decision unknown, and the
// filter is DENY as on a tree with no node at all.
func TestAnUnevaluatedNodeWithAnUntranslatableTargetRejectsNoTenant(t *testing.T) {
	for _, target := range []string{"resource.a[0:2:1] == 'x'", "resourceType  == 'R'"} {
		for _, iso := range isolatedShapes(target) {
			t.Run(target+", "+iso.name, func(t *testing.T) {
				exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(iso.sets, ",\n")+`]}`),
					[]byte(`{"pips": []}`))
				if err != nil {
					t.Fatal(err)
				}
				tree, ok := exp.Trees["t1"]
				if !ok {
					t.Fatalf("no tree of t1: failed %v", exp.Failed)
				}
				if u := tree.Unsupported(); len(u) != 0 {
					t.Errorf("Unsupported() = %v, want none", u)
				}
				for _, c := range []struct {
					name     string
					sets     []string
					allow    bool
					decision string
					filter   string
				}{
					{"beside a set that permits", append([]string{railAllowSet}, iso.sets...), true, "permit",
						FilterAllow},
					{"alone", iso.sets, false, "unknown", FilterDeny},
				} {
					allow, decision, err := railAnswer(t, c.sets, railAnswered)
					if err != nil {
						t.Fatalf("%s: %v", c.name, err)
					}
					if allow != c.allow || decision != c.decision {
						t.Errorf("%s: allow(read) = %v, decision = %v; want %v, %s", c.name, allow, decision,
							c.allow, c.decision)
					}
					fa, _ := filterCalls(t, strings.Join(c.sets, ",\n"), `{"pips": []}`, "doc", "read", nil)
					if fa.Result != c.filter {
						t.Errorf("%s: filter = %s %v, want %s", c.name, fa.Result, fa.Text, c.filter)
					}
				}
			})
		}
	}
}
