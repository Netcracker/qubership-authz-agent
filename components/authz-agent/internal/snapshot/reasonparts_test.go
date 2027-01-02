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
	"fmt"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/regogen"
)

// docSet is a top-level set of tenant t, with one rule over condition, whose
// target is target.
func docSet(id, target, condition string) string {
	return strings.NewReplacer("resourceType == 'doc'", target, "s-t", id).Replace(set("t", condition))
}

// A denial names a part the agent cannot evaluate only where the policy that
// reads it may apply to the type and the operation of the item. Policies that
// cannot, whatever their number and names, leave the reason as it is.
func TestTheReasonNamesOnlyThePartsOfPoliciesThatMayApply(t *testing.T) {
	isolated := func(id, target string) string {
		return strings.Replace(docSet(id, target, "subject.id == 'x'"), `"combiningAlgorithm": "DENY_UNLESS_PERMIT",`,
			`"combiningAlgorithm": "",`, 1)
	}
	for _, noise := range []struct {
		name string
		set  func(i int, id string) string
	}{
		{"an undeclared PIP", func(i int, id string) string {
			return docSet(id, "resourceType == 'other'", "subject."+id+" == 'v'")
		}},
		{"an isolated set", func(i int, id string) string { return isolated(id, "resourceType == 'other'") }},
		{"a PIP of another operation", func(i int, id string) string {
			return strings.Replace(docSet(id, "resourceType == 'doc'", "subject."+id+" == 'v'"),
				"operation == 'read'", "operation == 'write'", 1)
		}},
	} {
		for _, n := range []int{0, 1, 40} {
			t.Run(fmt.Sprintf("%d sets with %s", n, noise.name), func(t *testing.T) {
				sets := []string{docSet("s-real", "resourceType == 'doc'", "subject.m_real == 'v'"),
					docSet("s-other-real", "resourceType == 'other'", "subject.m_other == 'v'")}
				for i := range n {
					// the names sort before and after subject.m_real
					prefix := "a"
					if i%2 == 1 {
						prefix = "z"
					}
					sets = append(sets, noise.set(i, fmt.Sprintf("%s%02d", prefix, i)))
				}
				r := refusedRegistry(t, &bodies{})
				if err := loadSnapshots(r, sets...); err != nil {
					t.Fatalf("LoadSnapshots: %v", err)
				}
				single := readDoc(t, "t", "x", 1)
				bulk := readDoc(t, "t", "x", 1)
				bulk.Bulk = true
				other := readEntry(t, `{"a": "x"}`)
				other.Type = regogen.NewKey("other")
				bulk.Entries = append(bulk.Entries, other)

				const real = "PIP resolution failed: subject.m_real"
				if got := decide(t, r, single)[0].Reason; got != real {
					t.Errorf("reason of a single request = %q, want %q", got, real)
				}
				got := decide(t, r, bulk)
				if got[0].Reason != real {
					t.Errorf("reason of the doc item = %q, want %q", got[0].Reason, real)
				}
				if reason := got[1].Reason; !strings.Contains(reason, "subject.m_other") || strings.Contains(reason, "subject.m_real") {
					t.Errorf("reason of the other item = %q, want the parts of its own type", reason)
				}
				th, _ := tenantHealth(r, "t")
				if want := 2 + n; len(th.Failures) != want {
					t.Errorf("/health lists %d failures, want %d", len(th.Failures), want)
				}
				if names := slices.Clone(th.Failures); !strings.Contains(fmt.Sprint(names), "subject.m_other") {
					t.Errorf("/health lists %v, want every part", names)
				}
			})
		}
	}
}

// A simplified policy of another resource type, or of another operation, leaves
// the reason of a denial as it is.
func TestTheReasonNamesOnlyThePartsOfSimplifiedPoliciesThatMayApply(t *testing.T) {
	simplified := func(id, typ, op, condition string) string {
		return fmt.Sprintf(`{"policySetId": %[1]q, "type": "SIMPLIFIED", "tenantId": "t", "domain": "D", "component": "C",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "resourceType == '%[2]s'",
			"policies": [{"policyId": "p", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "target": "operation == '%[3]s'",
				"tenantId": "t", "rules": [{"ruleId": "r-%[1]s", "effect": "ALLOW", "tenantId": "t",
					"target": "subject.roles CONTAINS ANY 'R'", "condition": %[4]q}]}]}`, id, typ, op, condition)
	}
	r := refusedRegistry(t, &bodies{})
	loadSimplified(t, r, "", simplified("s-real", "doc", "read", "subject.m_real == 'v'"),
		simplified("s-write", "doc", "write", "subject.m_write == 'v'"),
		simplified("s-other", "other", "read", "subject.m_other == 'v'"))

	if got, want := decide(t, r, readDoc(t, "t", "x", 1))[0].Reason, "PIP resolution failed: subject.m_real"; got != want {
		t.Errorf("reason = %q, want %q", got, want)
	}
}

func TestTheReasonNamesTheScopeOnlyWhereAnIterateMayApply(t *testing.T) {
	asks := docSet("s-doc", "resourceType == 'doc'", "subject.u == 'v' OR subject allowed 'write' on resource")
	iterate := func(target string) string {
		return strings.Replace(docSet("s-it", target, "subject.id == 'x'"), `"policies":`,
			`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}, "policies":`, 1)
	}
	for _, tc := range []struct{ target, want string }{
		{"resourceType == 'other'", "PIP resolution failed: subject.u"},
		{"resourceType == 'doc'", "PIP resolution failed: subject.permissionScope, subject.u"},
		// the operation that subject allowed asks about
		{"resourceType == 'doc' AND operation == 'write'", "PIP resolution failed: subject.permissionScope, subject.u"},
	} {
		for _, sets := range [][]string{{asks, iterate(tc.target)}, {iterate(tc.target), asks}} {
			r := refusedRegistry(t, &bodies{})
			policySets, pips := documents("", sets...)
			if err := r.LoadSnapshots(t.Context(), policySets, pips); err != nil {
				t.Fatalf("LoadSnapshots: %v", err)
			}
			for items := 1; items <= 2; items++ {
				for i, got := range decide(t, r, readDoc(t, "t", "x", items)) {
					if got.Reason != tc.want {
						t.Errorf("an iterate with the target %s: reason of item %d of %d = %q, want %q", tc.target, i, items, got.Reason, tc.want)
					}
				}
			}
			if th, _ := tenantHealth(r, "t"); !strings.Contains(fmt.Sprint(th.Failures), "subject.permissionScope") {
				t.Errorf("an iterate with the target %s: /health lists %v, want the missing permission scope PIP", tc.target, th.Failures)
			}
		}
	}
}

// A part stays in the reason where the policy that reads it may apply: an
// isolated set or policy, the missing scope of an iterate, a mapping table
// that a second rule of a set reads under another operation, and a policy of
// the operation that subject allowed asks about.
func TestTheReasonNamesThePartOfAPolicyThatMayApply(t *testing.T) {
	doc := docSet("s-doc", "resourceType == 'doc'", "subject.id == 'x'")
	const blankClaim = `{"tenantId": "t", "name": "subject.b", "pipType": "TOKEN", "claim": " "}, ` +
		`{"tenantId": "t", "name": "subject.m", "pipType": "MAPPING", "customMapping": {"subject.b": {"r": ["p1"]}}}`
	twoRules := strings.Replace(docSet("s-m", "resourceType == 'doc'", "subject.permissions CONTAINS 'p1'"),
		`"effect": "ALLOW", "tenantId": "t"}`, `"effect": "ALLOW", "tenantId": "t"},
			{"ruleId": "w", "target": "operation == 'write'", "condition": "subject.permissions CONTAINS 'p2'",
				"effect": "ALLOW", "tenantId": "t"}`, 1)
	allowedToWrite := docSet("s-doc", "resourceType == 'doc'", "subject.u == 'v' OR subject allowed 'write' on resource") + ", " +
		strings.Replace(docSet("s-w", "resourceType == 'doc'", "subject.w == 'v'"),
			"operation == 'read'", "operation == 'write'", 1) + ", " +
		// the copy of the tree that subject allowed translates holds these too
		docSet("s-o", "resourceType == 'other'", "subject.o == 'v'") + ", " +
		strings.Replace(docSet("s-i", "resourceType == 'other'", "subject.id == 'x'"),
			`"combiningAlgorithm": "DENY_UNLESS_PERMIT",`, `"combiningAlgorithm": "",`, 1) + ", " +
		strings.Replace(docSet("s-q", "resourceType == 'other'", "subject.id == 'x'"),
			`"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT"`,
			`"policyId": "q", "target": "true", "combiningAlgorithm": ""`, 1)
	for _, tc := range []struct{ name, pips, set, typ, op, want string }{
		{"an isolated set", "", strings.Replace(doc, `"combiningAlgorithm": "DENY_UNLESS_PERMIT",`,
			`"combiningAlgorithm": "",`, 1), "doc", "read", "set s-doc"},
		{"an isolated policy", "", strings.Replace(doc, `"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT"`,
			`"policyId": "p", "target": "true", "combiningAlgorithm": ""`, 1), "doc", "read", "policy p"},
		{"an iterate without a scope PIP", "", strings.Replace(doc, `"policies":`,
			`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}, "policies":`, 1),
			"doc", "read", "subject.permissionScope"},
		{"an iterate whose target excludes the resource", "",
			strings.Replace(strings.Replace(doc, "resourceType == 'doc'", "resourceType == 'doc' AND resource.a == 'other'", 1),
				`"policies":`, `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}, "policies":`, 1) +
				", " + docSet("s-n", "resourceType == 'doc'", "subject.n == 'v'"),
			"doc", "read", "subject.n, subject.permissionScope"},
		{"the first rule over a mapping table", blankClaim, twoRules, "doc", "read", "subject.m, subject.permissions"},
		{"the second rule over a mapping table", blankClaim, twoRules, "doc", "write", "subject.m, subject.permissions"},
		{"a policy that only subject allowed reaches", "", allowedToWrite, "doc", "read", "subject.u, subject.w"},
		{"a policy of another type beside one that subject allowed reaches", "", allowedToWrite, "other", "read",
			"policy q, set s-i, subject.o"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := refusedRegistry(t, &bodies{})
			sets, pips := documents(tc.pips, tc.set)
			if err := r.LoadSnapshots(t.Context(), sets, pips); err != nil {
				t.Fatalf("LoadSnapshots: %v", err)
			}
			req := readDoc(t, "t", "x", 1)
			req.Entries[0].Type, req.Entries[0].Ops[0] = regogen.NewKey(tc.typ), regogen.NewKey(tc.op)
			bulk := req
			bulk.Bulk = true

			for kind, req := range map[string]Request{"single": req, "bulk": bulk} {
				if got, want := decide(t, r, req)[0].Reason, "PIP resolution failed: "+tc.want; got != want {
					t.Errorf("reason of a %s request = %q, want %q", kind, got, want)
				}
			}
		})
	}
}
