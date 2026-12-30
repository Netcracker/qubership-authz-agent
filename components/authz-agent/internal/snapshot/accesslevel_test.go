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
	"testing"

	"authz-agent/internal/regogen"
)

// operationRule is a set of tenant a whose one rule allows operation on a doc
// where condition holds.
func operationRule(operation, condition string) string {
	return fmt.Sprintf(`{"policySetId": "s-%[1]s", "name": "s-%[1]s", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc' AND operation == '%[1]s'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "p-%[1]s", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "a",
			"rules": [{"ruleId": "r", "target": "true", "condition": %[2]s, "effect": "ALLOW", "tenantId": "a"}]}]}`,
		operation, quote(condition))
}

// chainTo is the sets of a chain of operations: read asks for the decision of
// level1, which asks for level2, up to the operation levelN with N = last,
// whose condition is lastCondition. verb is how the operation before the last
// one asks for it; the others ask with subject allowed.
func chainTo(last int, verb, lastCondition string) []string {
	name := func(level int) string {
		if level == 0 {
			return "read"
		}
		return fmt.Sprintf("level%d", level)
	}
	var sets []string
	for level := range last {
		asks := "allowed"
		if level == last-1 {
			asks = verb
		}
		sets = append(sets, operationRule(name(level), fmt.Sprintf("subject %s '%s' on resource", asks, name(level+1))))
	}
	return append(sets, operationRule(name(last), lastCondition))
}

// sum is the number of the calls.
func sum(calls map[string]int) int {
	n := 0
	for _, c := range calls {
		n += c
	}
	return n
}

func TestADecisionBelowLevelFiveIsUnknown(t *testing.T) {
	const unknown = "PIP resolution failed: operation "
	readsPIP := "subject.g CONTAINS 'y'"
	for _, tc := range []struct {
		name    string
		sets    []string
		allowed bool
		reason  string
		calls   int
	}{
		{"allowed at level 5", chainTo(5, "allowed", "true"), true, "", 0},
		{"allowed at level 6", chainTo(6, "allowed", "true"), false, unknown + "level6", 0},
		{"denied at level 5", chainTo(5, "denied", "operation == 'x'"), true, "", 0},
		{"denied at level 6", chainTo(6, "denied", "operation == 'x'"), false, unknown + "level6", 0},
		{"a PIP read at level 5", chainTo(5, "allowed", readsPIP), true, "", 1},
		{"a PIP read at level 6", chainTo(6, "allowed", readsPIP), false, unknown + "level6", 0},
		{"an operation that asks for itself", []string{operationRule("read", "subject allowed 'read' on resource")},
			false, unknown + "read", 0},
		{"an operation that asks for itself with denied", []string{operationRule("read", "subject denied 'read' on resource")},
			false, unknown + "read", 0},
		{"reading that requires a denied write, and writing an allowed read", []string{
			operationRule("read", "subject denied 'write' on resource"), operationRule("write", "subject allowed 'read' on resource")},
			false, unknown + "read", 0},
		{"a cycle beside an alternative that holds", []string{
			operationRule("read", "subject allowed 'read' on resource OR subject.id == 'u1'")}, true, "", 0},
		{"a cycle beside a comparison that is false", []string{
			operationRule("read", "subject allowed 'read' on resource AND subject.id == 'u2'")}, false, ReasonDenied, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &bulkSources{}
			r := bulkRegistry(t, src, 1, bulkPIPs, tc.sets...)

			check := decideAs(t, r, src, readDoc(t, "a", "x", 1))
			if want := []Result{{Allowed: tc.allowed, Reason: tc.reason}}; !slices.Equal(check.results, want) || sum(check.calls) != tc.calls {
				t.Errorf("Decide(read) = %+v after the calls %v, want %+v after %d", check.results, check.calls, want, tc.calls)
			}

			src.calls = nil
			// a filter that no source keeps from a decision denies without a reason
			reason := tc.reason
			if reason == ReasonDenied {
				reason = ""
			}
			op, want := "read", regogen.FilterDeny
			if tc.allowed {
				want = regogen.FilterAllow
			}
			filter, err := r.Filter(t.Context(), FilterRequest{Subject: readDoc(t, "a", "", 0).Subject, ResourceType: "doc", Operation: &op})
			if err != nil {
				t.Fatalf("Filter(doc, read): %v", err)
			}
			if filter.Result != want || filter.Reason != reason || sum(src.calls) != tc.calls {
				t.Errorf("Filter(doc, read) = %s with the reason %q after the calls %v, want %s with %q after %d",
					filter.Result, filter.Reason, src.calls, want, reason, tc.calls)
			}
		})
	}
}

func TestADecisionBelowLevelFiveLeavesTheOtherAlternativeToTheResource(t *testing.T) {
	src := &bulkSources{}
	r := checkOnlyRegistry(t, src, 1, "", operationRule("read", "subject allowed 'read' on resource OR resource.a == 'y'"))
	for a, want := range map[string]Result{"y": {Allowed: true}, "x": {Reason: "PIP resolution failed: operation read"}} {
		if got := decideAs(t, r, src, readDoc(t, "a", a, 1)).results[0]; got != want {
			t.Errorf("Decide(read) of a resource with a = %q is %+v, want %+v", a, got, want)
		}
	}
}

func TestADecisionBelowLevelFiveStaysUnknownInASetWhoseTargetReadsAFailedPIP(t *testing.T) {
	src := &bulkSources{}
	r := checkOnlyRegistry(t, src, 1, bulkPIPs, operationRule("read", "subject denied 'write' on resource"),
		`{"policySetId": "s-write", "name": "s-write", "status": "ACTIVE", "tenantId": "a",
			"target": "operation == 'write' AND subject.failing CONTAINS 'y'", "combiningAlgorithm": "DENY_OVERRIDES",
			"policies": [{"policyId": "p-write", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "a",
				"rules": [{"ruleId": "r", "target": "true", "condition": "subject allowed 'write' on resource", "effect": "ALLOW",
					"tenantId": "a"}]}]}`)
	want := []Result{{Reason: `PIP resolution failed: operation write, subject.failing; PIP "subject.failing" answered 500; only 200 is read`}}
	if got := decideAs(t, r, src, readDoc(t, "a", "x", 1)).results; !slices.Equal(got, want) {
		t.Errorf("Decide(read) = %+v, want %+v", got, want)
	}
}

func TestASetOfAnotherTypeAddsNoOperationToTheReason(t *testing.T) {
	ofType := func(typ, operation, condition string) string {
		return fmt.Sprintf(`{"policySetId": "s-%[1]s", "name": "s-%[1]s", "status": "ACTIVE", "tenantId": "a",
			"target": %[2]s, "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"policies": [{"policyId": "p-%[1]s", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "a",
				"rules": [{"ruleId": "r", "target": "true", "condition": %[3]s, "effect": "ALLOW", "tenantId": "a"}]}]}`,
			typ, quote("resourceType == '"+typ+"'"+operation), quote(condition))
	}
	const write = "subject allowed 'write' on resource"
	src := &bulkSources{}
	r := checkOnlyRegistry(t, src, 1, bulkPIPs, operationRule("read", write+" AND subject.failing CONTAINS 'y'"),
		ofType("doc", "", "operation == 'read' AND "+write+" OR subject.failing CONTAINS 'y'"),
		ofType("other", " AND operation == 'write'", write))
	want := []Result{{Reason: `PIP resolution failed: subject.failing; PIP "subject.failing" answered 500; only 200 is read`}}
	if got := decideAs(t, r, src, readDoc(t, "a", "x", 1)).results; !slices.Equal(got, want) {
		t.Errorf("Decide(read) = %+v, want %+v", got, want)
	}
}

func TestEachItemOfABulkRequestStartsAtLevelZero(t *testing.T) {
	src := &bulkSources{}
	r := checkOnlyRegistry(t, src, 1, "", chainTo(6, "allowed", "true")...)
	req := readDoc(t, "a", "x", 1)
	req.Bulk = true
	req.Entries[0].Ops = append(req.Entries[0].Ops, regogen.NewKey("level1"), regogen.NewKey("other"))
	got := decideAs(t, r, src, req).results
	want := []Result{{Reason: "PIP resolution failed: operation level6"}, {Allowed: true}, {Reason: ReasonDenied}}
	if !slices.Equal(got, want) {
		t.Errorf("Decide(read, level1, other) = %+v, want %+v", got, want)
	}
}

func TestTheReasonNamesEachUnevaluatedOperationOnceInOrder(t *testing.T) {
	src := &bulkSources{}
	r := checkOnlyRegistry(t, src, 1, "", operationRule("read", "subject allowed 'b' on resource OR subject allowed 'a' on resource"),
		operationRule("a", "subject allowed 'z' on resource"), operationRule("z", "subject allowed 'z' on resource"),
		operationRule("b", "subject allowed 'b' on resource OR subject denied 'z' on resource"))
	want := []Result{{Reason: "PIP resolution failed: operation b, operation z"}}
	if got := decideAs(t, r, src, readDoc(t, "a", "x", 1)).results; !slices.Equal(got, want) {
		t.Errorf("Decide(read) = %+v, want %+v", got, want)
	}
	snap, _ := r.Snapshot("a")
	if got, want := snap.failingParts(), []string{"operation b", "operation z"}; !slices.Equal(got, want) {
		t.Errorf("failingParts = %q, want %q", got, want)
	}
}
