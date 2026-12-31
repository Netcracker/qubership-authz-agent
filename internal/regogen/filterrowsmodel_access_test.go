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
	"maps"
	"slices"
	"testing"
)

// The request that reads the decision for write has a failed subject.g and a
// failed permission scope.
//
// Each [knownDefect] alone changes the decision of one row and leaves the others.
func TestTheRowModelReadsTheDecisionForAnotherOperationByADR0098(t *testing.T) {
	const (
		permits = "permits"
		denies  = "denies"
		unknown = "unknown"
	)
	policy := func(target, alg string, rules ...*genRule) *genPolicy {
		return &genPolicy{id: "p", target: target, alg: alg, rules: rules}
	}
	rule := func(target, effect, cond string) *genRule {
		return &genRule{id: "r", target: target, effect: effect, cond: genAtom(cond)}
	}
	write := func(alg string, policies ...*genPolicy) *genTree {
		return &genTree{sets: []*genSet{{id: "w", target: "operation == 'write'", alg: alg, policies: policies}}}
	}
	allow := policy("true", "DENY_UNLESS_PERMIT", rule("true", "ALLOW", "true"))
	isolated := &genPolicy{id: "iso", target: "true", alg: "DENY_UNLESS_PERMIT", isolated: true,
		rules: []*genRule{rule("true", "ALLOW", "true")}}
	// nested is a decision for write that n decisions, one below the other,
	// settle: the last of them reads no other.
	nested := func(n int) *genTree {
		tr := &genTree{}
		op := "write"
		for i := range n {
			next, cond := fmt.Sprintf("op%d", i), "true"
			if i < n-1 {
				cond = "subject allowed '" + next + "' on resource"
			}
			tr.sets = append(tr.sets, &genSet{id: op, target: "operation == '" + op + "'", alg: "DENY_UNLESS_PERMIT",
				policies: []*genPolicy{policy("true", "DENY_UNLESS_PERMIT", rule("true", "ALLOW", cond))}})
			op = next
		}
		return tr
	}
	iterate := write("DENY_UNLESS_PERMIT", allow)
	iterate.sets[0].iterate = `{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`

	changed := map[knownDefect]map[string]string{
		failedTargetNeverPermits:            {"a failed target decides": denies},
		twoFailedTargetsLeaveADenialUnknown: {"two failed targets of denials beside a denial": unknown},
		allKnownDefects:                     {"a failed target decides": denies, "two failed targets of denials beside a denial": unknown},
	}
	for _, tc := range []struct {
		name, want, rule string
		tree             *genTree
	}{
		{"no rule reads the failed source", permits, "item 4 of the unknown values", write("DENY_UNLESS_PERMIT", allow)},
		{"no policy applies", denies, "item 4 of the unknown values", &genTree{}},
		{"the condition reads the failed source", unknown, "R11", write("DENY_UNLESS_PERMIT",
			policy("true", "DENY_UNLESS_PERMIT", rule("true", "ALLOW", "subject.g == 'x'")))},
		{"a failed condition beside a policy that permits", unknown, "R11", write("DENY_UNLESS_PERMIT", allow,
			policy("true", "DENY_UNLESS_PERMIT", rule("true", "ALLOW", "subject.g == 'x'")))},
		{"a failed condition under a target for read", permits, "R11", write("DENY_UNLESS_PERMIT", allow,
			policy("operation == 'read'", "DENY_UNLESS_PERMIT", rule("true", "ALLOW", "subject.g == 'x'")))},
		{"a failed target decides", unknown, "R2", write("DENY_UNLESS_PERMIT",
			policy("subject.g == 'x'", "DENY_UNLESS_PERMIT", rule("true", "ALLOW", "true")))},
		{"a failed target or the resource decides", unknown, "R2", write("DENY_UNLESS_PERMIT",
			policy("subject.g == 'x' OR resource.d == 'y'", "DENY_UNLESS_PERMIT", rule("true", "ALLOW", "true")))},
		{"a failed target or a decision at level 6 decides", unknown, "R2", write("DENY_UNLESS_PERMIT",
			policy("subject.g == 'x' OR subject allowed 'write' on resource", "DENY_UNLESS_PERMIT",
				rule("true", "ALLOW", "true")))},
		{"a decision at level 6 under a failed target decides", unknown, "R2", write("DENY_UNLESS_PERMIT",
			policy("subject.g == 'x'", "DENY_UNLESS_PERMIT",
				rule("true", "ALLOW", "subject denied 'write' on resource")))},
		{"an isolated policy under a failed target decides", unknown, "R2", write("DENY_UNLESS_PERMIT",
			&genPolicy{id: "iso", target: "subject.g == 'x'", alg: "DENY_UNLESS_PERMIT", isolated: true,
				rules: []*genRule{rule("true", "ALLOW", "true")}})},
		{"a failed target of a denial that a permit overrides", permits, "R2", write("PERMIT_OVERRIDES", allow,
			policy("subject.g == 'x'", "DENY_UNLESS_PERMIT", rule("true", "DENY", "true")))},
		{"a failed target of a denial that overrides", unknown, "R2", write("DENY_OVERRIDES", allow,
			policy("subject.g == 'x'", "DENY_UNLESS_PERMIT", rule("true", "DENY", "true")))},
		{"a failed target of a permit that a denial overrides", denies, "R2", write("DENY_OVERRIDES",
			policy("true", "DENY_OVERRIDES", rule("true", "DENY", "true")),
			policy("subject.g == 'x'", "PERMIT_OVERRIDES", rule("true", "ALLOW", "true")))},
		{"two failed targets of denials beside a denial", denies, "R2", write("DENY_OVERRIDES",
			policy("true", "DENY_OVERRIDES", rule("true", "DENY", "true")),
			policy("subject.g == 'x'", "DENY_OVERRIDES", rule("true", "DENY", "true")),
			policy("subject.g == 'y'", "DENY_OVERRIDES", rule("true", "DENY", "true")))},
		{"two failed targets beside a denial, one above no rule that applies", denies, "R2", write("DENY_OVERRIDES",
			policy("true", "DENY_OVERRIDES", rule("true", "DENY", "true")),
			policy("subject.g == 'x'", "DENY_OVERRIDES", rule("true", "DENY", "true")),
			policy("subject.g == 'y'", "DENY_OVERRIDES", rule("false", "DENY", "true")))},
		{"the resource decides", unknown, "item 3 of the unknown values", write("DENY_UNLESS_PERMIT",
			policy("true", "DENY_UNLESS_PERMIT", rule("true", "ALLOW", "resource.d == 'y'")))},
		{"the resource decides nothing", permits, "R2", write("DENY_UNLESS_PERMIT", allow,
			policy("true", "DENY_UNLESS_PERMIT", rule("true", "ALLOW", "resource.d == 'y'")))},
		{"an isolated policy decides", unknown, "item 7 of the unknown values", write("DENY_OVERRIDES", allow, isolated)},
		{"an isolated policy decides nothing", permits, "R2", write("DENY_UNLESS_PERMIT", allow, isolated)},
		{"an iterate over a failed permission scope", unknown, "R23", iterate},
		{"the last decision is at level 5", permits, "R32", nested(5)},
		{"the last decision is at level 6", unknown, "R32", nested(6)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newDiffSubject(t, "ERROR", "x", "x")
			s.name += " failed scope"
			s.scope = &Scope{Failed: true}
			for _, known := range []knownDefect{0, failedTargetNeverPermits, twoFailedTargetsLeaveADenialUnknown,
				allKnownDefects} {
				decision, by := tc.want, tc.rule+" of ADR-0098"
				if d, ok := changed[known][tc.name]; ok {
					decision, by = d, "the known defect "+knownDefects[known]
				}
				m := &rowModel{t: t, tr: tc.tree, s: s, rows: diffRows, known: known, out: &ruledRows{rules: map[string]bool{}}}
				want := map[string][2]valueSet{permits: {canHold, canFail}, denies: {canFail, canHold},
					unknown: {canBeOther, canBeOther}}[decision]
				for i, op := range []string{"allowed", "denied"} {
					if got := m.access("subject "+op+" 'write' on resource", 1); got != want[i] {
						t.Errorf("with the known defects %v, subject %s 'write' has the values %04b, want %04b: by %s the decision %s (%04b holds, %04b fails, %04b unknown)",
							slices.Sorted(maps.Keys(known.names())), op, got, want[i], by, decision, canHold, canFail, canBeOther)
					}
				}
			}
		})
	}
}
