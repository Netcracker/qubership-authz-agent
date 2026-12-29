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

package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/model"
)

func TestCanonicalJSONWithDomainErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"empty", "", "not a JSON object"},
		{"whitespace only", "   \n\t ", "not a JSON object"},
		{"null literal", "null", "is null"},
		{"array", "[]", "not a JSON object"},
		{"malformed object", "{bad}", "invalid character"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := canonicalJSONWithIdentity([]byte(tc.raw), "subject.x", sql.NullString{String: "d", Valid: true})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("canonicalJSONWithIdentity(%q) = (%s, %v), want error containing %q", tc.raw, got, err, tc.want)
			}
		})
	}
}

func TestExportPolicySetBytesForSizingBoundaryAndRecursion(t *testing.T) {
	// Exact 65,536-rune valid expression containing subject.isM2M MUST be rewritten even when skipOversizedRewrite=true.
	exactPrefix := "subject.isM2M OR '"
	exactSuffix := "' == 'b'"
	exactExpr := exactPrefix + strings.Repeat("a", model.MaxExprCharsForSizing-len(exactPrefix)-len(exactSuffix)) + exactSuffix
	// 65,537-rune valid expression MUST skip rewriting when skipOversizedRewrite=true, and MUST rewrite when false.
	overExpr := exactPrefix + strings.Repeat("a", model.MaxExprCharsForSizing-len(exactPrefix)-len(exactSuffix)+1) + exactSuffix

	ps := model.PolicySet{
		PolicySetID: "11111111-1111-4111-8111-111111111111",
		Name:        "Root",
		Type:        "DEFAULT",
		Status:      "ACTIVE",
		Target:      strPtr(exactExpr),
		Policies: []model.Policy{
			{
				PolicyID: "11111111-1111-4111-8111-111111111112",
				Name:     "P1",
				Target:   strPtr("subject.isM2M"),
				Rules: []model.Rule{
					{RuleID: "11111111-1111-4111-8111-111111111113", Target: strPtr("subject.isM2M"), Condition: strPtr(overExpr), Effect: "ALLOW"},
					{RuleID: "11111111-1111-4111-8111-111111111114", Target: nil, Condition: strPtr("subject.isM2M"), Effect: "ALLOW"},
				},
			},
			{
				PolicyID: "11111111-1111-4111-8111-111111111115",
				Name:     "P2",
				Target:   strPtr("subject.isM2M"),
				Rules: []model.Rule{
					{RuleID: "11111111-1111-4111-8111-111111111116", Target: strPtr("subject.isM2M"), Condition: nil, Effect: "DENY"},
				},
			},
		},
		PolicySets: []model.PolicySet{
			{PolicySetID: "11111111-1111-4111-8111-111111111121", Name: "Child1", Target: strPtr("subject.isM2M")},
			{PolicySetID: "11111111-1111-4111-8111-111111111122", Name: "Child2", Target: strPtr("subject.isM2M")},
		},
	}
	canonDoc, err := document(ps)
	if err != nil {
		t.Fatalf("document: %v", err)
	}
	tid := json.RawMessage(`"acme"`)

	// With skipOversizedRewrite=true: overExpr keeps subject.isM2M, exactExpr & all smaller targets/conditions rewrite to ROLE_M2M,
	// every set/policy/rule gets tenantId, and leaf policySets serializes as [].
	skippedBytes, err := exportPolicySetBytesForSizing(canonDoc, tid, true)
	if err != nil {
		t.Fatalf("exportPolicySetBytesForSizing(skip=true): %v", err)
	}
	var gotSkipped map[string]any
	if err := json.Unmarshal(skippedBytes, &gotSkipped); err != nil {
		t.Fatalf("unmarshal skipped: %v", err)
	}
	skippedStr := string(skippedBytes)
	if !strings.Contains(skippedStr, overExpr) {
		t.Errorf("skip=true rewrote >65536-rune expression: len=%d prefix=%.120q, want raw subject.isM2M preserved", len(skippedStr), skippedStr)
	}
	// Exact 65536-rune target on root must have been rewritten to ROLE_M2M.
	if rootTarget, _ := gotSkipped["target"].(string); !strings.Contains(rootTarget, "ROLE_M2M") {
		t.Errorf("skip=true rootTarget prefix=%.120q (len=%d), want substring ROLE_M2M", rootTarget, len(rootTarget))
	}
	// Every object in the tree (root + 2 policies + 3 rules + 2 children = 8 objects) must carry tenantId:"acme".
	if n := strings.Count(skippedStr, `"tenantId":"acme"`); n != 8 {
		t.Errorf("tenantId count = %d, want 8", n)
	}
	// Both leaf children have nil PolicySets normalized to "policySets":[].
	if n := strings.Count(skippedStr, `"policySets":[]`); n != 2 {
		t.Errorf("leaf empty policySets count = %d, want 2", n)
	}
	// All 7 non-oversized expressions (root target, P1 target, R1 target, R2 cond, P2 target, R3 target, Child1 target, Child2 target = 8) rewritten.
	if n := strings.Count(skippedStr, "ROLE_M2M"); n != 8 {
		t.Errorf("ROLE_M2M count with skip=true = %d, want 8", n)
	}

	// With skipOversizedRewrite=false (exportPolicySetBytes): overExpr MUST ALSO be rewritten -> 9 occurrences of ROLE_M2M!
	fullBytes, err := exportPolicySetBytes(canonDoc, tid)
	if err != nil {
		t.Fatalf("exportPolicySetBytes: %v", err)
	}
	if n := strings.Count(string(fullBytes), "ROLE_M2M"); n != 9 {
		t.Errorf("ROLE_M2M count with skip=false = %d, want 9", n)
	}
	// policySetsSizesForSizing(skip=false) must rewrite oversized expressions too (so full v3 size > skipped v3 size because ROLE_M2M is longer than subject.isM2M).
	fullSz, err := policySetsSizesForSizing([][]byte{canonDoc}, tid, false)
	if err != nil {
		t.Fatalf("policySetsSizesForSizing(false): %v", err)
	}
	skipSz, err := policySetsSizesForSizing([][]byte{canonDoc}, tid, true)
	if err != nil {
		t.Fatalf("policySetsSizesForSizing(true): %v", err)
	}
	if fullSz.v3.itemBytes <= skipSz.v3.itemBytes {
		t.Errorf("policySetsSizesForSizing(false) v3 (%d) <= skip=true v3 (%d), want full rewrite larger", fullSz.v3.itemBytes, skipSz.v3.itemBytes)
	}
}

func TestEncodeAllDomainsBoundedBoundaries(t *testing.T) {
	pol1 := model.AllDomainsPolicy{Domain: "d1", ResourceType: "A", Operation: "READ", Roles: []string{"R1"}, ServiceAccounts: []string{}}
	pol2 := model.AllDomainsPolicy{Domain: "d2", ResourceType: "B", Operation: "WRITE", Roles: []string{"R2"}, ServiceAccounts: []string{}}
	pip1 := model.PIP{Name: "subject.p1", PipType: strPtr("TOKEN"), Domain: strPtr("d1"), Claim: strPtr("c1")}
	pip2 := model.PIP{Name: "subject.p2", PipType: strPtr("TOKEN"), Domain: strPtr("d2"), Claim: strPtr("c2")}

	// Empty object: budget=0 unbounded, budget=2 exact fit, budget=1 exceeds.
	if b, err := encodeAllDomainsBounded(nil, nil, 0); err != nil || string(b) != "{}" {
		t.Errorf("empty budget=0 = (%q, %v), want {}", b, err)
	}
	if b, err := encodeAllDomainsBounded(nil, nil, 2); err != nil || string(b) != "{}" {
		t.Errorf("empty budget=2 = (%q, %v), want {}", b, err)
	}
	if _, err := encodeAllDomainsBounded(nil, nil, 1); !errors.Is(err, errExportBudgetExceeded) {
		t.Errorf("empty budget=1 err = %v, want errExportBudgetExceeded", err)
	}

	// Verify exact fit vs exact-1 AND header-level failure across single-item, two-item, and combined shapes.
	for _, tc := range []struct {
		name     string
		policies []model.AllDomainsPolicy
		pips     []model.PIP
	}{
		{"single policy", []model.AllDomainsPolicy{pol1}, nil},
		{"single pip", nil, []model.PIP{pip1}},
		{"policies only", []model.AllDomainsPolicy{pol1, pol2}, nil},
		{"pips only", nil, []model.PIP{pip1, pip2}},
		{"both policies and pips", []model.AllDomainsPolicy{pol1, pol2}, []model.PIP{pip1, pip2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unbounded, err := encodeAllDomainsBounded(tc.policies, tc.pips, 0)
			if err != nil {
				t.Fatalf("unbounded: %v", err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(unbounded, &decoded); err != nil {
				t.Fatalf("unbounded output is invalid JSON %s: %v", unbounded, err)
			}
			if (len(tc.policies) > 0) != (decoded["domainPolicies"] != nil) {
				t.Errorf("domainPolicies presence mismatch in %s", unbounded)
			}
			if (len(tc.pips) > 0) != (decoded["domainPIPs"] != nil) {
				t.Errorf("domainPIPs presence mismatch in %s", unbounded)
			}
			exact := int64(len(unbounded))
			gotExact, err := encodeAllDomainsBounded(tc.policies, tc.pips, exact)
			if err != nil || string(gotExact) != string(unbounded) {
				t.Errorf("exact budget %d = (%q, %v), want exact match", exact, gotExact, err)
			}
			// Exact-1 fails on the last item (testing comma + closing "]}").
			if _, err := encodeAllDomainsBounded(tc.policies, tc.pips, exact-1); !errors.Is(err, errExportBudgetExceeded) {
				t.Errorf("exact-1 (%d) err = %v, want errExportBudgetExceeded", exact-1, err)
			}
			// Tiny budget (5) fails on the section header check before encoding items.
			if _, err := encodeAllDomainsBounded(tc.policies, tc.pips, 5); !errors.Is(err, errExportBudgetExceeded) {
				t.Errorf("tiny budget 5 err = %v, want errExportBudgetExceeded", err)
			}
		})
	}

	// Verify combined header budget failure specifically on the second section header (after policies fit).
	polsOnly, _ := encodeAllDomainsBounded([]model.AllDomainsPolicy{pol1}, nil, 0)
	// Budget allows policies + closing '}' plus a few bytes, but NOT `,"domainPIPs":[]}`.
	if _, err := encodeAllDomainsBounded([]model.AllDomainsPolicy{pol1}, []model.PIP{pip1}, int64(len(polsOnly)+5)); !errors.Is(err, errExportBudgetExceeded) {
		t.Errorf("second section header budget err = %v, want errExportBudgetExceeded", err)
	}
	// Budget allows policies + pips header + pip1, NOT pip2.
	oneEach, _ := encodeAllDomainsBounded([]model.AllDomainsPolicy{pol1}, []model.PIP{pip1}, 0)
	if _, err := encodeAllDomainsBounded([]model.AllDomainsPolicy{pol1}, []model.PIP{pip1, pip2}, int64(len(oneEach))); !errors.Is(err, errExportBudgetExceeded) {
		t.Errorf("second pip budget err = %v, want errExportBudgetExceeded", err)
	}
}

func TestModelStorePureHelpers(t *testing.T) {
	// Default server budgets match 24 MiB constants.
	srv := newServer(t, nil, discardLog{}, "acme")
	if srv.allDomainsRestoreWorkBudget != 24<<20 || srv.allDomainsExportBudget != 24<<20 {
		t.Errorf("default budgets = (%d, %d), want (%d, %d)",
			srv.allDomainsRestoreWorkBudget, srv.allDomainsExportBudget, 24<<20, 24<<20)
	}

	// conflictRefusal.Error formats count.
	cr := &conflictRefusal{errs: []model.Error{{Code: model.DuplicateElement}}}
	if cr.Error() != "1 conflict errors" {
		t.Errorf("conflictRefusal.Error() = %q, want %q", cr.Error(), "1 conflict errors")
	}

	// rawPIPsUsage sums measurement bytes across multiple rows and counts elements.
	u := rawPIPsUsage([]rawPIPRow{
		{name: "a", canonical: []byte(`{"name":"a"}`), size: int64(len(`{"name":"a"}`))},
		{name: "b", canonical: []byte(`{"name":"b","x":1}`), size: int64(len(`{"name":"b","x":1}`))},
	})
	if u.Bytes != int64(len(`{"name":"a"}`)+len(`{"name":"b","x":1}`)) || u.Elements != 2 {
		t.Errorf("rawPIPsUsage = %+v, want {Bytes:%d Elements:2}", u, len(`{"name":"a"}`)+len(`{"name":"b","x":1}`))
	}

	// extractRawPIPType handles valid, null, empty-string, missing, non-string, and non-object JSON (defaulting to GENERAL).
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{`{"pipType":"TOKEN"}`, "TOKEN"},
		{`{"pipType":null}`, "GENERAL"},
		{`{"pipType":""}`, ""},
		{`{"name":"x"}`, "GENERAL"},
		{`{"pipType":123}`, "GENERAL"},
		{`not-json`, "GENERAL"},
		{`null`, "GENERAL"},
	} {
		if got := extractRawPIPType([]byte(tc.raw)); got != tc.want {
			t.Errorf("extractRawPIPType(%s) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	// countPolicySetElementsRaw handles non-object, null, mixed valid/null policies/rules/children, and recursion.
	for _, tc := range []struct {
		name string
		raw  string
		want int
	}{
		{"invalid json", `{bad`, 1},
		{"null", `null`, 1},
		{"empty object", `{}`, 1},
		{"corrupt policies scalar", `{"policies":1,"policySets":"bad"}`, 1},
		{"two policies with rules and nulls plus two nested sets", `{
			"policies": [
				null,
				{"rules": [null, {"ruleId":"r1"}, {"ruleId":"r2"}]},
				{"rules": [{"ruleId":"r3"}]}
			],
			"policySets": [
				null,
				{"policies": [{"rules": [{"ruleId":"r4"}]}]},
				{"policySets": [{}]}
			]
		}`, 1 + 2 + 3 + (1 + 1 + 1) + (1 + 1)},
	} {
		if got := countPolicySetElementsRaw([]byte(tc.raw)); got != tc.want {
			t.Errorf("countPolicySetElementsRaw(%s) = %d, want %d", tc.name, got, tc.want)
		}
	}

	// resolveStoredRoot applies all four authoritative SQL metadata columns (id,
	// status, type, domain) while preserving case-insensitive UUID casing.
	rWithJSON := resolveStoredRoot(&storedSet{
		id:     "11111111-1111-4111-8111-111111111111",
		status: "DRAFT",
		typ:    "SIMPLIFIED",
		domain: sql.NullString{String: "sqlDom", Valid: true},
		set: model.PolicySet{
			PolicySetID: "11111111-1111-4111-8111-111111111111",
			Status:      "ACTIVE",
			Type:        "DEFAULT",
			Domain:      strPtr("jsonDom"),
		},
	})
	if rWithJSON.Status != "DRAFT" || rWithJSON.Type != "SIMPLIFIED" || model.PolicySetDomain(&rWithJSON) != "sqlDom" {
		t.Errorf("resolveStoredRoot = (status=%q type=%q domain=%q), want (DRAFT SIMPLIFIED sqlDom)",
			rWithJSON.Status, rWithJSON.Type, model.PolicySetDomain(&rWithJSON))
	}
	rUpperUUID := resolveStoredRoot(&storedSet{
		id:     "aaaaaaaa-1111-4111-8111-111111111111",
		status: "ACTIVE",
		typ:    "DEFAULT",
		set:    model.PolicySet{PolicySetID: "AAAAAAAA-1111-4111-8111-111111111111"},
	})
	if rUpperUUID.PolicySetID != "AAAAAAAA-1111-4111-8111-111111111111" {
		t.Errorf("resolveStoredRoot altered matching uppercase UUID: got %q", rUpperUUID.PolicySetID)
	}
	rMismatchedID := resolveStoredRoot(&storedSet{
		id:     "aaaaaaaa-1111-4111-8111-111111111111",
		status: "ACTIVE",
		typ:    "DEFAULT",
		set:    model.PolicySet{PolicySetID: "bbbbbbbb-1111-4111-8111-111111111111"},
	})
	if rMismatchedID.PolicySetID != "aaaaaaaa-1111-4111-8111-111111111111" {
		t.Errorf("resolveStoredRoot kept mismatched JSON id: got %q", rMismatchedID.PolicySetID)
	}
	rNullDomain := resolveStoredRoot(&storedSet{
		id:     "11111111-1111-4111-8111-111111111111",
		status: "ACTIVE",
		typ:    "DEFAULT",
		domain: sql.NullString{String: "ignored", Valid: false},
		set:    model.PolicySet{Domain: strPtr("staleJsonDom")},
	})
	if rNullDomain.Domain != nil {
		t.Errorf("resolveStoredRoot kept stale JSON domain when SQL domain is NULL: got %v, want nil", rNullDomain.Domain)
	}
}
