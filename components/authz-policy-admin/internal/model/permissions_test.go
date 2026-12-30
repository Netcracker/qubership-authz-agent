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

package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }

func TestCollectPermissions_PatternsDeprecationAndOrdering(t *testing.T) {
	roots := []PolicySet{
		{
			PolicySetID: "11111111-1111-4111-8111-111111111111",
			Name:        "z_set",
			Status:      "ACTIVE",
			Description: strPtr("z desc"),
			Deprecated:  boolPtr(true),
			Target:      strPtr(`'p_in' IN subject.permissions AND 'p_notin' NOT IN subject.permissions`),
			Policies: []Policy{
				{
					PolicyID:    "22222222-2222-4222-8222-222222222222",
					Name:        "\u0131_dotless_i_policy", // U+0131 folds to 'i' under Java CASE_INSENSITIVE_ORDER -> sorts BEFORE "z_set"
					Description: strPtr("dotless desc"),
					Target:      strPtr(`subject.permissions CONTAINS 'p_in' AND subject.permissions NOT CONTAINS 'p, with spaces'`),
					Rules: []Rule{
						{
							RuleID:      "33333333-3333-4333-8333-333333333333",
							Name:        nil, // nullsLast -> sorts AFTER non-nil names
							Description: nil,
							Target:      strPtr(`subject.permissions CONTAINS ANY 'p_any1', 'p_any2', ''`),
							Condition:   strPtr(`subject.permissions NOT CONTAINS ANY 'p_notany' AND resource.note == 'subject.permissions CONTAINS ''fake''' AND subject.permissions.billing CONTAINS 'p_suffixed' AND subject.permissions_v2 CONTAINS 'p_suffixed2' AND subject.permissions IS SUBSET 'p_subset' AND subject.permissions IS NOT SUBSET 'p_notsubset'`),
							Effect:      "ALLOW",
						},
						// Four rules referencing the same permission p_order in mixed order
						// (nil-named z, named "b_named", nil-named a, empty-named "") verify
						// "" < "b_named" < nil and secondary description sort among nil-named rules.
						{
							RuleID:      "33333333-3333-4333-8333-333333333334",
							Name:        nil,
							Description: strPtr("d_nil_z"),
							Condition:   strPtr(`'p_order' IN subject.permissions`),
							Effect:      "ALLOW",
						},
						{
							RuleID:      "33333333-3333-4333-8333-333333333335",
							Name:        strPtr("b_named"),
							Description: strPtr("d_named"),
							Condition:   strPtr(`'p_order' IN subject.permissions`),
							Effect:      "ALLOW",
						},
						{
							RuleID:      "33333333-3333-4333-8333-333333333336",
							Name:        nil,
							Description: strPtr("d_nil_a"),
							Condition:   strPtr(`'p_order' IN subject.permissions`),
							Effect:      "ALLOW",
						},
						{
							RuleID:      "33333333-3333-4333-8333-333333333337",
							Name:        strPtr(""),
							Description: strPtr("d_empty"),
							Condition:   strPtr(`'p_order' IN subject.permissions`),
							Effect:      "ALLOW",
						},
					},
				},
			},
			PolicySets: []PolicySet{
				{
					PolicySetID: "44444444-4444-4444-8444-444444444444",
					Name:        "nested_set",
					Status:      "ACTIVE",
					// Inherits deprecated=true from parent root!
					Target: strPtr(`'p_only_dep' IN subject.permissions`),
				},
			},
		},
		{
			PolicySetID: "55555555-5555-4555-8555-555555555555",
			Name:        "active_non_dep",
			Status:      "ACTIVE",
			Target:      strPtr(`'p_in' IN subject.permissions`),
		},
	}

	got := CollectPermissions(roots)
	byName := make(map[string]PermissionSummary, len(got))
	for _, s := range got {
		byName[s.Name] = s
	}

	wantNames := []string{"p, with spaces", "p_any1", "p_any2", "p_in", "p_notany", "p_notin", "p_only_dep", "p_order"}
	gotNames := make([]string, len(got))
	for i, s := range got {
		gotNames[i] = s.Name
	}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("permission names = %v, want %v", gotNames, wantNames)
	}

	// p_in referenced by active_non_dep (not deprecated), \u0131_dotless_i_policy (deprecated), z_set (deprecated):
	// AND across refs -> deprecated == false; Java CASE_INSENSITIVE_ORDER: active_non_dep < \u0131_dotless_i_policy < z_set.
	pin := byName["p_in"]
	if pin.Deprecated {
		t.Errorf("p_in.Deprecated = true, want false (AND across refs)")
	}
	wantDescFromName := "active_non_dep\n\u0131_dotless_i_policy\nz_set"
	if pin.DescriptionFromName == nil || *pin.DescriptionFromName != wantDescFromName {
		t.Errorf("p_in.DescriptionFromName = %v, want %q", pin.DescriptionFromName, wantDescFromName)
	}
	wantDesc := "dotless desc\nz desc"
	if pin.Description == nil || *pin.Description != wantDesc {
		t.Errorf("p_in.Description = %v, want %q", pin.Description, wantDesc)
	}

	// p_only_dep inherits deprecated=true from parent PolicySet.
	if !byName["p_only_dep"].Deprecated {
		t.Error("p_only_dep.Deprecated = false, want true (inherited)")
	}
	// p_any1 has nil name and nil description -> JSON null.
	if byName["p_any1"].DescriptionFromName != nil || byName["p_any1"].Description != nil {
		t.Errorf("p_any1 = %+v, want nil DescriptionFromName and Description", byName["p_any1"])
	}
	// p_order verifies empty-named < named < nil-named (and secondary desc sort among nil names).
	pord := byName["p_order"]
	if pord.DescriptionFromName == nil || *pord.DescriptionFromName != "b_named" {
		t.Errorf("p_order.DescriptionFromName = %v, want %q", pord.DescriptionFromName, "b_named")
	}
	wantOrderDesc := "d_empty\nd_named\nd_nil_a\nd_nil_z"
	if pord.Description == nil || *pord.Description != wantOrderDesc {
		t.Errorf("p_order.Description = %v, want %q", pord.Description, wantOrderDesc)
	}
}

func TestCollectPermissions_FallbackQuotesAndBounds(t *testing.T) {
	// Legacy unparseable expression triggering fallback quote-aware scanner:
	// ignores double-quoted strings, single-quoted strings, unclosed quotes, and suffixed PIPs.
	roots := []PolicySet{{
		PolicySetID: "11111111-1111-4111-8111-111111111111",
		Name:        "legacy",
		Status:      "ACTIVE",
		Policies: []Policy{{
			PolicyID: "22222222-2222-4222-8222-222222222222",
			Name:     "p",
			Rules: []Rule{{
				RuleID:    "33333333-3333-4333-8333-333333333333",
				Name:      strPtr("r"),
				Condition: strPtr(`@@@ "subject.permissions CONTAINS 'in_double'" 'p_real' IN subject.permissions subject.permissions.suf CONTAINS 'in_suf' subject.permissions CONTAINS 'p_real2' 'unclosed subject.permissions CONTAINS 'after_unclosed'`),
				Effect:    "ALLOW",
			}},
		}},
	}}
	got := CollectPermissions(roots)
	gotNames := make([]string, len(got))
	for i, s := range got {
		gotNames[i] = s.Name
	}
	if want := []string{"p_real", "p_real2"}; !slices.Equal(gotNames, want) {
		t.Errorf("fallback extracted = %v, want %v", gotNames, want)
	}

	// Exact \n-escape byte-budget boundary and early runningLowerBound abort.
	roots2 := []PolicySet{
		{PolicySetID: "1", Name: "n1", Description: strPtr("d1"), Status: "ACTIVE", Target: strPtr(`'p1' IN subject.permissions`)},
		{PolicySetID: "2", Name: "n2", Description: strPtr("d2"), Status: "ACTIVE", Target: strPtr(`'p1' IN subject.permissions`)},
	}
	full, exceeded, err := CollectPermissionsBounded(roots2, 0)
	if err != nil || exceeded {
		t.Fatalf("CollectPermissionsBounded(unbounded) = (%v, %v)", exceeded, err)
	}
	exact, exceeded, err := CollectPermissionsBounded(roots2, int64(len(full)))
	if err != nil || exceeded || string(exact) != string(full) {
		t.Fatalf("CollectPermissionsBounded(exact=%d) = (len=%d, exceeded=%v, err=%v)", len(full), len(exact), exceeded, err)
	}
	over, exceeded, err := CollectPermissionsBounded(roots2, int64(len(full))-1)
	if err != nil || !exceeded || over != nil {
		t.Fatalf("CollectPermissionsBounded(exact-1) = (over=%v, exceeded=%v, err=%v), want (nil, true, nil)", over, exceeded, err)
	}

	// High-cardinality discovery aborts early on runningLowerBound.
	var sb strings.Builder
	sb.WriteString("subject.permissions CONTAINS ANY ")
	for i := range 2000 {
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "'perm_%05d'", i)
	}
	expr := sb.String()
	bigRoots := []PolicySet{{
		PolicySetID: "1", Name: "big", Description: strPtr(strings.Repeat("x", 1024)),
		Status: "ACTIVE", Target: &expr,
	}}
	res, exceeded, err := CollectPermissionsBounded(bigRoots, 4096)
	if err != nil || !exceeded || res != nil {
		t.Fatalf("CollectPermissionsBounded(high-card, 4096) = (len=%d, exceeded=%v, err=%v), want (nil, true, nil)", len(res), exceeded, err)
	}
}

func TestPermissionsByRole_LevelSelectionCorruptionAndBounds(t *testing.T) {
	mp := pipTypeMapping
	tk := pipTypeToken
	pips := []PIP{
		{
			Name:           "subject.permissions",
			PipType:        &mp,
			ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["p2","p1","p1"]}}`),
		},
		{
			Name:           "subject.permissions.billing",
			PipType:        &mp,
			ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["p1","p3"]}}`),
		},
		// TOKEN PIP named subject.permissions_v2 with customMapping must be ignored!
		{
			Name:          "subject.permissions_v2",
			PipType:       &tk,
			CustomMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["ignored"]}}`),
		},
	}

	lvl, err := EffectivePermissionsLevel(pips)
	if err != nil || lvl != PermissionLevelProduct {
		t.Fatalf("EffectivePermissionsLevel = (%q, %v), want (product, nil)", lvl, err)
	}

	// Adding empty {} customMapping switches effective level to custom.
	pipsCustom := slices.Clone(pips)
	pipsCustom[0].CustomMapping = json.RawMessage(`{}`)
	lvl, err = EffectivePermissionsLevel(pipsCustom)
	if err != nil || lvl != PermissionLevelCustom {
		t.Fatalf("EffectivePermissionsLevel(empty custom) = (%q, %v), want (custom, nil)", lvl, err)
	}

	// Corrupt mapping confined to the UNSELECTED level must still return error.
	pipsCorruptUnselected := slices.Clone(pips)
	pipsCorruptUnselected[0].CustomMapping = json.RawMessage(`{"subject.roles":{"ADMIN":[123]}}`)
	if _, _, err := FindAndEncodePermissionsByRoleBounded(pipsCorruptUnselected, "ADMIN", PermissionLevelProduct, 0); err == nil {
		t.Error("FindAndEncodePermissionsByRoleBounded(corrupt unselected customMapping) = nil error, want error")
	}

	// Deduplication within a single PIP ["p1","p1"] and across PIPs + exact byte bound.
	encoded, exceeded, err := FindAndEncodePermissionsByRoleBounded(pips, "ADMIN", PermissionLevelProduct, 0)
	if err != nil || exceeded {
		t.Fatalf("FindAndEncodePermissionsByRoleBounded = (exceeded=%v, err=%v)", exceeded, err)
	}
	var resp PermissionsByRoleResponse
	if err := json.Unmarshal(encoded, &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Level != PermissionLevelProduct || len(resp.Permissions) != 3 {
		t.Fatalf("resp = %+v, want 3 permissions at product", resp)
	}
	if resp.Permissions[0].Permission != "p1" || !slices.Equal(resp.Permissions[0].PIPNames, []string{"subject.permissions", "subject.permissions.billing"}) {
		t.Errorf("resp.Permissions[0] = %+v", resp.Permissions[0])
	}
	// Exact byte bound check.
	if _, ex, err := FindAndEncodePermissionsByRoleBounded(pips, "ADMIN", PermissionLevelProduct, int64(len(encoded))); err != nil || ex {
		t.Errorf("at exact bound: exceeded=%v, err=%v", ex, err)
	}
	if b, ex, err := FindAndEncodePermissionsByRoleBounded(pips, "ADMIN", PermissionLevelProduct, int64(len(encoded))-1); err != nil || !ex || b != nil {
		t.Errorf("at exact-1 bound: (b=%v, exceeded=%v, err=%v), want (nil, true, nil)", b, ex, err)
	}
}

func TestReadAssignPermissions_ValidationAndCaps(t *testing.T) {
	// Valid request with verbatim role and permission containing U+00A0, null level,
	// and deduplicated pipNames.
	req, errs := ReadAssignPermissions([]byte(`{
		"role": "ROLE\u00a0ADMIN",
		"level": null,
		"mapping": [
			{"permission": "perm\u00a0one", "pipNames": ["b", "a", "b"]},
			{"permission": "perm two", "pipNames": []}
		],
		"extra": 123
	}`))
	if len(errs) != 0 {
		t.Fatalf("ReadAssignPermissions valid = %+v", errs)
	}
	if req.Role != "ROLE\u00a0ADMIN" {
		t.Errorf("req.Role = %q, want verbatim U+00A0 preserved", req.Role)
	}
	if req.Level != nil {
		t.Errorf("req.Level = %v, want nil for null", req.Level)
	}
	if req.Mapping[0].Permission != "perm\u00a0one" || !slices.Equal(req.Mapping[0].PIPNames, []string{"a", "b"}) || req.Mapping[0].HasImplicitTarget {
		t.Errorf("req.Mapping[0] = %+v", req.Mapping[0])
	}
	if req.Mapping[1].PIPNames != nil || !req.Mapping[1].HasImplicitTarget {
		t.Errorf("req.Mapping[1] = %+v, want nil pipNames and HasImplicitTarget=true", req.Mapping[1])
	}

	// Empty level "" is refused with FORMAT_INVALID (ADR-0112 R8 / A3).
	_, errs = ReadAssignPermissions([]byte(`{"role":"ADMIN","level":"","mapping":[]}`))
	if len(errs) != 1 || errs[0].Code != FormatInvalid || errs[0].Text != "Provided level '' is incorrect" {
		t.Errorf("empty level = %+v, want FORMAT_INVALID \"Provided level '' is incorrect\"", errs)
	}

	// NBSP and ASCII space remain distinct permissions (C2).
	reqDistinct, errs := ReadAssignPermissions([]byte(`{
		"role": "ADMIN",
		"mapping": [{"permission": "a\u00a0b"}, {"permission": "a b"}]
	}`))
	if len(errs) != 0 || len(reqDistinct.Mapping) != 2 || reqDistinct.Mapping[0].Permission != "a\u00a0b" || reqDistinct.Mapping[1].Permission != "a b" {
		t.Errorf("NBSP vs ASCII space = (%+v, %+v), want 2 distinct verbatim entries", reqDistinct.Mapping, errs)
	}

	// Repeated identical permissions merge explicit targets and preserve HasImplicitTarget (C6).
	reqMerged, errs := ReadAssignPermissions([]byte(`{
		"role": "ADMIN",
		"mapping": [
			{"permission": "p1", "pipNames": ["subject.permissions.b"]},
			{"permission": "p2", "pipNames": ["subject.permissions.a"]},
			{"permission": "p1", "pipNames": ["subject.permissions.a", "subject.permissions.b"]},
			{"permission": "p1"}
		]
	}`))
	if len(errs) != 0 || len(reqMerged.Mapping) != 2 {
		t.Fatalf("merged duplicate permissions = (%+v, %+v), want 2 merged entries", reqMerged.Mapping, errs)
	}
	if reqMerged.Mapping[0].Permission != "p1" || !slices.Equal(reqMerged.Mapping[0].PIPNames, []string{"subject.permissions.a", "subject.permissions.b"}) || !reqMerged.Mapping[0].HasImplicitTarget {
		t.Errorf("merged p1 = %+v, want union [a, b] and HasImplicitTarget=true", reqMerged.Mapping[0])
	}
	if reqMerged.Mapping[1].Permission != "p2" || !slices.Equal(reqMerged.Mapping[1].PIPNames, []string{"subject.permissions.a"}) || reqMerged.Mapping[1].HasImplicitTarget {
		t.Errorf("merged p2 = %+v, want [a] and HasImplicitTarget=false", reqMerged.Mapping[1])
	}

	// Control characters in verbatim role refused.
	for _, badRole := range []string{"R\t1", "R\n1", "R\r1", "R\u00851", " \u00a0 "} {
		body, _ := encode(map[string]any{"role": badRole, "mapping": []any{}})
		_, errs := ReadAssignPermissions(body)
		if len(errs) == 0 || errs[0].Code != FormatInvalid {
			t.Errorf("role %q = %+v, want FORMAT_INVALID", badRole, errs)
		}
	}

	// Exact boundary: 50,000 distinct mapping entries are accepted without LIMIT_EXCEEDED.
	var sb50k strings.Builder
	sb50k.WriteString(`{"role":"R","mapping":[`)
	for i := range maxAssignUploadEntries {
		if i > 0 {
			sb50k.WriteByte(',')
		}
		fmt.Fprintf(&sb50k, `{"permission":"p%05d"}`, i)
	}
	sb50k.WriteString(`]}`)
	if req50k, errs50k := ReadAssignPermissions([]byte(sb50k.String())); len(errs50k) != 0 || len(req50k.Mapping) != maxAssignUploadEntries {
		t.Errorf("%d mapping entries = (len=%d, errs=%+v), want (%d, 0)", maxAssignUploadEntries, len(req50k.Mapping), errs50k, maxAssignUploadEntries)
	}

	// 50,001 entries -> single LIMIT_EXCEEDED.
	var sb strings.Builder
	sb.WriteString(`{"role":"R","mapping":[`)
	for i := range maxAssignUploadEntries + 1 {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{}`)
	}
	sb.WriteString(`]}`)
	_, errs = ReadAssignPermissions([]byte(sb.String()))
	if len(errs) != 1 || errs[0].Code != LimitExceeded {
		t.Errorf("50,001 mapping entries = %+v, want single LIMIT_EXCEEDED", errs)
	}

	// Large invalid pipNames inner array stops at MaxAssignDiagnostics.
	var badPIPs strings.Builder
	badPIPs.WriteString(`{"role":"R","mapping":[{"permission":"p","pipNames":[`)
	for i := range 2000 {
		if i > 0 {
			badPIPs.WriteByte(',')
		}
		badPIPs.WriteString("null")
	}
	badPIPs.WriteString(`]}]}`)
	_, errs = ReadAssignPermissions([]byte(badPIPs.String()))
	if len(errs) != MaxAssignDiagnostics {
		t.Errorf("invalid pipNames error count = %d, want %d", len(errs), MaxAssignDiagnostics)
	}
}

func TestApplyAssignPermissions_SemanticsAndEdgeCases(t *testing.T) {
	mp := pipTypeMapping
	tk := pipTypeToken

	// 1. Empty custom removal on product-only tenant is a true no-op and never
	// creates customMapping or auto-creates subject.permissions.
	prodOnly := []PIP{{
		Name:           "subject.permissions.billing",
		PipType:        &mp,
		ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["p1"]}}`),
	}}
	res, errs, ierr := ApplyAssignPermissions("t1", prodOnly, nil, "UNUSED", PermissionLevelCustom, nil, 0)
	if ierr != nil || len(errs) != 0 || len(res.Changed) != 0 || res.CreatedSubjectPerms {
		t.Fatalf("empty custom removal on product-only = (%+v, %+v, %v), want true no-op", res, errs, ierr)
	}

	// 2. Nonempty explicit-only target to subject.permissions.billing does NOT
	// auto-create subject.permissions.
	res, errs, ierr = ApplyAssignPermissions("t1", prodOnly, nil, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: "p2", PIPNames: []string{"subject.permissions.billing"}},
	}, 0)
	if ierr != nil || len(errs) != 0 || res.CreatedSubjectPerms || len(res.Changed) != 1 || res.Changed[0].Name != "subject.permissions.billing" {
		t.Fatalf("explicit-only billing = (%+v, %+v, %v)", res, errs, ierr)
	}

	// 3. Order-independent no-op on reordered stored ["b", "a"] when assigning ["a", "b"].
	reordered := []PIP{{
		Name:           "subject.permissions",
		PipType:        &mp,
		ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["b","a"]}}`),
	}}
	res, errs, ierr = ApplyAssignPermissions("t1", reordered, nil, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: "a"}, {Permission: "b"},
	}, 0)
	if ierr != nil || len(errs) != 0 || len(res.Changed) != 0 {
		t.Fatalf("order-independent no-op = (%+v, %+v, %v), want no-op", res, errs, ierr)
	}

	// 4. Equal-length distinct permissions ("read" vs "edit") on explicit
	// non-permPIP target detected as real addition.
	nonPerm := []PIP{
		{Name: "custom.map", PipType: &mp, ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["read"]}}`)},
	}
	res, errs, ierr = ApplyAssignPermissions("t1", nonPerm, nil, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: "edit", PIPNames: []string{"custom.map"}},
	}, 0)
	if ierr != nil || len(errs) != 0 || len(res.Changed) != 1 {
		t.Fatalf("equal-length distinct add on non-permPIP = (%+v, %+v, %v), want 1 changed", res, errs, ierr)
	}
	if !strings.Contains(string(res.Changed[0].ProductMapping), `"edit"`) || !strings.Contains(string(res.Changed[0].ProductMapping), `"read"`) {
		t.Errorf("non-permPIP mapping = %s, want both edit and read", string(res.Changed[0].ProductMapping))
	}

	// 5. Stored duplicate ["p1", "p1"] deduplicates fallbackPerms cleanly without
	// inflating projectedDeltaBytes.
	dupStored := []PIP{{
		Name:           "subject.permissions.billing",
		PipType:        &mp,
		ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["p1","p1"]}}`),
	}}
	res, errs, ierr = ApplyAssignPermissions("t1", dupStored, nil, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: "p1"},
	}, 0)
	if ierr != nil || len(errs) != 0 || len(res.Changed) != 0 {
		t.Fatalf("duplicate stored retention = (%+v, %+v, %v), want no-op", res, errs, ierr)
	}

	// 6. Malformed non-permission MAPPING target PIP returns 500 even AFTER 64
	// missing pipNames!
	missing70 := make([]string, 71)
	for i := range 70 {
		missing70[i] = fmt.Sprintf("missing_%03d", i)
	}
	missing70[70] = "z_corrupt_target"
	storedWithCorruptTarget := []PIP{{
		Name:           "z_corrupt_target",
		PipType:        &mp,
		ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":[123]}}`),
	}}
	_, _, ierr = ApplyAssignPermissions("t1", storedWithCorruptTarget, nil, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: "p1", PIPNames: missing70},
	}, 0)
	if ierr == nil {
		t.Error("corrupt target after 70 missing pipNames = nil internalErr, want 500 error")
	}

	// 7. Missing pipNames capped at MaxAssignDiagnostics (64) without erroring on non-corrupt.
	_, errs, ierr = ApplyAssignPermissions("t1", nil, nil, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: "p1", PIPNames: missing70[:70]},
	}, 0)
	if ierr != nil || len(errs) != MaxAssignDiagnostics {
		t.Fatalf("70 missing pipNames = (%d errs, ierr=%v), want (%d, nil)", len(errs), ierr, MaxAssignDiagnostics)
	}

	// 8. Corrupt subject.permissions in corruptByName returns 500, never auto-creates.
	_, _, ierr = ApplyAssignPermissions("t1", nil, map[string]error{"subject.permissions": errors.New("bad json")}, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: "p1"},
	}, 0)
	if ierr == nil {
		t.Error("corrupt subject.permissions = nil internalErr, want error")
	}

	// 9. Exact AfterTenantV3Bytes & AfterTenantV3Count parity against BuildTenantV3PIPs
	// (including 128-byte tenant, non-MAPPING sibling, and corrupt unrelated non-perm MAPPING PIP).
	longTenant := strings.Repeat("t", 128)
	storedMixed := []PIP{
		{Name: "subject.claim", PipType: &tk, Claim: strPtr("sub")},
		{Name: "subject.permissions.billing", PipType: &mp, ProductMapping: json.RawMessage(`{"subject.roles":{"R1":["p1"]},"other.attr":{"k":["v"]}}`), CustomMapping: json.RawMessage(`{"subject.roles":{"R1":["c1"]}}`)},
		{Name: "unrelated.bad_map", PipType: &mp, ProductMapping: json.RawMessage(`{"bad":123}`)},
	}
	for _, level := range []string{PermissionLevelProduct, PermissionLevelCustom} {
		res, errs, ierr := ApplyAssignPermissions(longTenant, storedMixed, nil, "R2", level, []AssignPermissionMapping{
			{Permission: "p_new"},
		}, 0)
		if ierr != nil || len(errs) != 0 || !res.CreatedSubjectPerms {
			t.Fatalf("level=%s assign = (%+v, %+v, %v)", level, res, errs, ierr)
		}
		// Build post-assign TenantPIPInput slice and compare against BuildTenantV3PIPs.
		byName := map[string]PIP{}
		for _, p := range storedMixed {
			byName[p.Name] = p
		}
		for _, p := range res.Changed {
			byName[p.Name] = p
		}
		var rows []TenantPIPInput
		for _, p := range byName {
			raw, _ := encode(p)
			rows = append(rows, TenantPIPInput{Name: p.Name, Raw: raw})
		}
		items, _, err := BuildTenantV3PIPs(longTenant, rows, true)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs: %v", err)
		}
		var wantBytes int64
		for _, it := range items {
			wantBytes += int64(len(it))
		}
		if res.AfterTenantV3Bytes != wantBytes || res.AfterTenantV3Count != int64(len(items)) {
			t.Errorf("level=%s AfterTenantV3 = (%d, %d), want (%d, %d)",
				level, res.AfterTenantV3Bytes, res.AfterTenantV3Count, wantBytes, len(items))
		}
	}

	// 10. Multi-PIP fan-out preflight aborts before allocating oversized per-PIP mappings.
	bigPerm1 := strings.Repeat("x", 64<<10) + "1"
	bigPerm2 := strings.Repeat("x", 64<<10) + "2"
	fanTargets := make([]PIP, 200)
	fanNames := make([]string, 200)
	for i := range 200 {
		n := fmt.Sprintf("subject.permissions.d%03d", i)
		fanNames[i] = n
		fanTargets[i] = PIP{Name: n, PipType: &mp}
	}
	res, errs, ierr = ApplyAssignPermissions("t1", fanTargets, nil, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: bigPerm1, PIPNames: fanNames},
		{Permission: bigPerm2, PIPNames: fanNames},
	}, 1<<20)
	if ierr != nil || len(errs) != 0 || !res.BudgetExceeded || res.ProjectedDeltaBytes <= 1<<20 || len(res.Changed) != 200 {
		t.Fatalf("fan-out preflight = (exceeded=%v, delta=%d, changed=%d, errs=%+v, ierr=%v)",
			res.BudgetExceeded, res.ProjectedDeltaBytes, len(res.Changed), errs, ierr)
	}
}

func TestReadAndApplyAssignPermissions_BoundedDiagnosticsAndRecordPrefix(t *testing.T) {
	// 1. Oversized permission (2 MiB) + 64 null pipNames -> Element == "", "record 0: " prefix, small JSON total.
	bigPerm := strings.Repeat("p", 2<<20)
	var nulls strings.Builder
	nulls.WriteString(`{"role":"ADMIN","mapping":[{"permission":"`)
	nulls.WriteString(bigPerm)
	nulls.WriteString(`","pipNames":[`)
	for i := range 64 {
		if i > 0 {
			nulls.WriteByte(',')
		}
		nulls.WriteString("null")
	}
	nulls.WriteString(`]}]}`)
	_, errs := ReadAssignPermissions([]byte(nulls.String()))
	if len(errs) != MaxAssignDiagnostics {
		t.Fatalf("oversized perm + 64 nulls = %d errs, want %d", len(errs), MaxAssignDiagnostics)
	}
	rawErrs, err := encode(errs)
	if err != nil {
		t.Fatalf("encode errs: %v", err)
	}
	if len(rawErrs) >= 16<<10 {
		t.Errorf("encoded diagnostics len = %d, want < 16 KiB", len(rawErrs))
	}
	for i, e := range errs {
		if e.Element != "" {
			t.Errorf("errs[%d].Element len = %d, want empty for oversized permission", i, len(e.Element))
		}
		if !strings.HasPrefix(e.Text, "record 0: ") {
			t.Errorf("errs[%d].Text = %q, want 'record 0: ' prefix", i, e.Text)
		}
	}

	// 2. Oversized invalid level is not echoed in Text.
	bigLvl := strings.Repeat("L", 1<<20)
	_, lvlErrs := ReadAssignPermissions([]byte(fmt.Sprintf(`{"role":"ADMIN","level":%q,"mapping":[]}`, bigLvl)))
	if len(lvlErrs) != 1 || lvlErrs[0].Text != "Provided level is incorrect" {
		t.Errorf("oversized level errs = %+v, want generic 'Provided level is incorrect'", lvlErrs)
	}

	// 3. 64-rune permission keeps Element without prefix; 65-rune permission drops Element and adds prefix.
	perm64 := strings.Repeat("a", maxIDElement)
	perm65 := strings.Repeat("b", maxIDElement+1)
	bodyBoundary := fmt.Sprintf(`{"role":"ADMIN","mapping":[
		{"permission":%q,"pipNames":[123]},
		{"permission":%q,"pipNames":[123]},
		{"pipNames":[123]},
		{"permission":"   ","pipNames":[" "]}
	]}`, perm64, perm65)
	_, bErrs := ReadAssignPermissions([]byte(bodyBoundary))
	if len(bErrs) != 6 {
		t.Fatalf("boundary errs = %+v (len %d), want 6", bErrs, len(bErrs))
	}
	if bErrs[0].Element != perm64 || strings.HasPrefix(bErrs[0].Text, "record 0:") {
		t.Errorf("64-rune perm err = %+v, want Element=perm64 without record prefix", bErrs[0])
	}
	if bErrs[1].Element != "" || !strings.HasPrefix(bErrs[1].Text, "record 1: ") {
		t.Errorf("65-rune perm err = %+v, want empty Element with 'record 1: ' prefix", bErrs[1])
	}
	// record 2: missing permission + pipNames[0] must be a string (both must carry "record 2: ")
	if bErrs[2].Element != "" || !strings.HasPrefix(bErrs[2].Text, "record 2: ") ||
		bErrs[3].Element != "" || !strings.HasPrefix(bErrs[3].Text, "record 2: ") {
		t.Errorf("record 2 errs = %+v, %+v, want 'record 2: ' prefix on both", bErrs[2], bErrs[3])
	}
	// record 3: blank permission + blank pipNames[0] (both must carry "record 3: ")
	if bErrs[4].Element != "" || !strings.HasPrefix(bErrs[4].Text, "record 3: ") ||
		bErrs[5].Element != "" || !strings.HasPrefix(bErrs[5].Text, "record 3: ") {
		t.Errorf("record 3 errs = %+v, %+v, want 'record 3: ' prefix on both", bErrs[4], bErrs[5])
	}

	// 4. Oversized missing and non-MAPPING pipNames in ApplyAssignPermissions drop Element and echo, sorted by (Element, Text).
	tk := pipTypeToken
	longMissing := strings.Repeat("m", maxPIPName+1)
	longNonMap := strings.Repeat("t", maxPIPName+1)
	stored := []PIP{
		{Name: longNonMap, PipType: &tk, Claim: strPtr("c")},
	}
	_, badErrs, ierr := ApplyAssignPermissions("t1", stored, nil, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: "p1", PIPNames: []string{longMissing, longNonMap, "subject.short_missing"}},
	}, 0)
	if ierr != nil {
		t.Fatalf("ApplyAssignPermissions internal err: %v", ierr)
	}
	if len(badErrs) != 3 {
		t.Fatalf("badErrs = %+v, want 3", badErrs)
	}
	if badErrs[0].Element != "" || badErrs[0].Text != "PIP declaration must have pipType MAPPING" {
		t.Errorf("badErrs[0] = %+v, want generic non-MAPPING error first", badErrs[0])
	}
	if badErrs[1].Element != "" || badErrs[1].Text != "PIP declaration not found" {
		t.Errorf("badErrs[1] = %+v, want generic not-found error second", badErrs[1])
	}
	if badErrs[2].Element != "subject.short_missing" || !strings.Contains(badErrs[2].Text, "subject.short_missing") {
		t.Errorf("badErrs[2] = %+v, want attributed short missing PIP third", badErrs[2])
	}
}

func TestCollectPermissionsBounded_HighCardinalityAndBackfillDedup(t *testing.T) {
	// 1. Non-adjacent duplicates repeating index 0 and index 3 AFTER promoting past 8 distinct entries.
	// Note: rules are sorted by (name, description) case-insensitively; use identical rule name so
	// description sorting determines order, and repeat early descriptions via a second rule name
	// that sorts later, producing non-adjacent duplicates across the 8-entry promotion threshold!
	var rules []Rule
	for i := range 12 {
		rules = append(rules, Rule{
			Name:        strPtr(fmt.Sprintf("A_%02d", i)),
			Description: strPtr(fmt.Sprintf("D_%02d", i)),
			Condition:   strPtr("'shared.perm' IN subject.permissions"),
		})
	}
	// Repeat D_00 and D_03 under later names (non-adjacent after backfill threshold 8) and repeat A_00 / A_03.
	rules = append(rules,
		Rule{Name: strPtr("A_00"), Description: strPtr("D_99"), Condition: strPtr("'shared.perm' IN subject.permissions")},
		Rule{Name: strPtr("A_03"), Description: strPtr("D_98"), Condition: strPtr("'shared.perm' IN subject.permissions")},
		Rule{Name: strPtr("Z_dup0"), Description: strPtr("D_00"), Condition: strPtr("'shared.perm' IN subject.permissions")},
		Rule{Name: strPtr("Z_dup3"), Description: strPtr("D_03"), Condition: strPtr("'shared.perm' IN subject.permissions")},
	)
	roots := []PolicySet{{
		Status:   "ACTIVE",
		Policies: []Policy{{Rules: rules}},
	}}
	got := CollectPermissions(roots)
	if len(got) != 1 || got[0].Name != "shared.perm" {
		t.Fatalf("CollectPermissions = %+v, want 1 entry", got)
	}
	gotNames := strings.Split(*got[0].DescriptionFromName, "\n")
	wantNames := []string{"A_00", "A_01", "A_02", "A_03", "A_04", "A_05", "A_06", "A_07", "A_08", "A_09", "A_10", "A_11", "Z_dup0", "Z_dup3"}
	if !slices.Equal(gotNames, wantNames) {
		t.Errorf("DescriptionFromName = %v, want %v", gotNames, wantNames)
	}
	gotDescs := strings.Split(*got[0].Description, "\n")
	wantDescs := []string{"D_00", "D_99", "D_01", "D_02", "D_03", "D_98", "D_04", "D_05", "D_06", "D_07", "D_08", "D_09", "D_10", "D_11"}
	if !slices.Equal(gotDescs, wantDescs) {
		t.Errorf("Description = %v, want %v", gotDescs, wantDescs)
	}

	// 2. High-cardinality: 5,000 rules with distinct names/descriptions referencing 10 shared permissions.
	bigRules := make([]Rule, 5000)
	cond := "subject.permissions CONTAINS ANY 'p0','p1','p2','p3','p4','p5','p6','p7','p8','p9'"
	for i := range 5000 {
		n := fmt.Sprintf("rn_%04d", i)
		d := fmt.Sprintf("rd_%04d", i)
		bigRules[i] = Rule{Name: &n, Description: &d, Condition: &cond}
	}
	raw, exceeded, err := CollectPermissionsBounded([]PolicySet{{
		Status:   "ACTIVE",
		Policies: []Policy{{Rules: bigRules}},
	}}, 0)
	if err != nil || exceeded || len(raw) == 0 {
		t.Fatalf("CollectPermissionsBounded(5000 rules) = (len=%d, exceeded=%v, err=%v)", len(raw), exceeded, err)
	}
}

func TestApplyAssignPermissions_StreamingV3ParityAndDeltaLowerBound(t *testing.T) {
	mp := pipTypeMapping

	// 1. 1 MiB absent role across 500 populated MAPPING PIPs completes without hashing role 500 times,
	// and streaming v3 calculation matches BuildTenantV3PIPs across permPIP replacement, non-permPIP
	// addition, unaffected MAPPING PIP, and [] unassignment.
	bigRole := strings.Repeat("R", 1<<20)
	pips500 := make([]PIP, 500)
	names500 := make([]string, 500)
	for i := range 500 {
		n := fmt.Sprintf("subject.permissions.d%03d", i)
		names500[i] = n
		pips500[i] = PIP{
			Name:           n,
			PipType:        &mp,
			ProductMapping: json.RawMessage(`{"subject.roles":{"OTHER":["p0"]}}`),
		}
	}
	resBig, errsBig, ierrBig := ApplyAssignPermissions("t1", pips500, nil, bigRole, PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: "p1", PIPNames: names500},
	}, 10<<20)
	if ierrBig != nil || len(errsBig) != 0 || !resBig.BudgetExceeded {
		t.Fatalf("1 MiB role x 500 PIPs = (exceeded=%v, errs=%+v, ierr=%v)", resBig.BudgetExceeded, errsBig, ierrBig)
	}

	// Exact v3 parity across permPIP replacement (including empty inner object),
	// non-permPIP addition, unaffected PIP, and [] unassignment.
	mixed := []PIP{
		{Name: "subject.permissions.a", PipType: &mp, ProductMapping: json.RawMessage(`{"subject.empty":{},"subject.roles":{"R1":["old_a","keep"],"R2":["r2_a"]}}`)},
		{Name: "subject.custom.nonperm", PipType: &mp, ProductMapping: json.RawMessage(`{"subject.roles":{"R1":["existing_np"]}}`)},
		{Name: "subject.unaffected", PipType: &mp, ProductMapping: json.RawMessage(`{"subject.roles":{"R1":["from_unaff"]}}`)},
	}
	for _, tc := range []struct {
		name    string
		mapping []AssignPermissionMapping
	}{
		{
			name: "replace permPIP and add to non-permPIP",
			mapping: []AssignPermissionMapping{
				{Permission: "keep", PIPNames: []string{"subject.permissions.a"}},
				{Permission: "added_np", PIPNames: []string{"subject.custom.nonperm"}},
			},
		},
		{
			name:    "unassign all on permPIP",
			mapping: []AssignPermissionMapping{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, errs, ierr := ApplyAssignPermissions("t1", mixed, nil, "R1", PermissionLevelProduct, tc.mapping, 0)
			if ierr != nil || len(errs) != 0 {
				t.Fatalf("ApplyAssignPermissions = (%+v, %v)", errs, ierr)
			}
			byName := map[string]PIP{}
			for _, p := range mixed {
				byName[p.Name] = p
			}
			for _, p := range res.Changed {
				byName[p.Name] = p
			}
			var rows []TenantPIPInput
			for _, p := range byName {
				raw, _ := encode(p)
				rows = append(rows, TenantPIPInput{Name: p.Name, Raw: raw})
			}
			items, _, err := BuildTenantV3PIPs("t1", rows, true)
			if err != nil {
				t.Fatalf("BuildTenantV3PIPs: %v", err)
			}
			var wantBytes int64
			for _, it := range items {
				wantBytes += int64(len(it))
			}
			if res.AfterTenantV3Bytes != wantBytes || res.AfterTenantV3Count != int64(len(items)) {
				t.Errorf("AfterTenantV3 = (%d, %d), want (%d, %d)",
					res.AfterTenantV3Bytes, res.AfterTenantV3Count, wantBytes, len(items))
			}
		})
	}

	// 2. Mapping re-encode budget abort returns true actualDelta (never cumulativeEncoded,
	// never overcounting null mappings or duplicate-compacted slices on later unencoded non-permission PIPs).
	dupItem := strings.Repeat("d", 500)
	dupJSON := fmt.Sprintf(`{"subject.roles":{"R1":[%q,%q,%q,%q,%q]}}`, dupItem, dupItem, dupItem, dupItem, dupItem)
	existingA := fmt.Sprintf(`{"subject.roles":{"OTHER":[%q]}}`, strings.Repeat("o", 4000))
	pipsDelta := []PIP{
		// Sorts first and trips mapping re-encode cumulativeEncoded > 4500 (existing ~4030 + added ~600 = ~4630),
		// while its true delta is only ~600 bytes.
		{Name: "subject.permissions.aaa", PipType: &mp, ProductMapping: json.RawMessage(existingA)},
		// Explicit null productMapping (4 bytes).
		{Name: "subject.permissions.mmm", PipType: &mp, ProductMapping: json.RawMessage(`null`)},
		// Non-permission PIP sorting AFTER aaa with 5 duplicates of 500-byte entry (~2515 bytes -> compacted ~502 bytes).
		{Name: "subject.zzz", PipType: &mp, ProductMapping: json.RawMessage(dupJSON)},
	}
	resFull, errsFull, ierrFull := ApplyAssignPermissions("t1", pipsDelta, nil, "R1", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: strings.Repeat("n", 600), PIPNames: []string{"subject.permissions.aaa"}},
		{Permission: "tiny", PIPNames: []string{"subject.permissions.mmm", "subject.zzz"}},
	}, 0)
	if ierrFull != nil || len(errsFull) != 0 || resFull.BudgetExceeded {
		t.Fatalf("unbounded baseline = (%+v, %+v, %v)", resFull, errsFull, ierrFull)
	}
	// Compute exact true stored delta across the 3 changed PIPs.
	var exactDelta int64
	oldMapByName := map[string]int64{
		"subject.permissions.aaa": int64(len(existingA)),
		"subject.permissions.mmm": int64(len("null")),
		"subject.zzz":             int64(len(dupJSON)),
	}
	for _, p := range resFull.Changed {
		exactDelta += int64(len(p.ProductMapping)) - oldMapByName[p.Name]
	}
	// Run with maxProjectedBytes = 4500 so aaa trips mapping re-encode abort while mmm and zzz remain unencoded.
	resReenc, errsReenc, ierrReenc := ApplyAssignPermissions("t1", pipsDelta, nil, "R1", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: strings.Repeat("n", 600), PIPNames: []string{"subject.permissions.aaa"}},
		{Permission: "tiny", PIPNames: []string{"subject.permissions.mmm", "subject.zzz"}},
	}, 4500)
	if ierrReenc != nil || len(errsReenc) != 0 || !resReenc.BudgetExceeded {
		t.Fatalf("mapping re-encode budget abort = (exceeded=%v, delta=%d, errs=%+v, ierr=%v)",
			resReenc.BudgetExceeded, resReenc.ProjectedDeltaBytes, errsReenc, ierrReenc)
	}
	if resReenc.ProjectedDeltaBytes > exactDelta {
		t.Errorf("mapping re-encode ProjectedDeltaBytes = %d > exactDelta %d (must be a true lower bound without overcounting existing bytes or duplicates)",
			resReenc.ProjectedDeltaBytes, exactDelta)
	}

	// Preflight budget abort with duplicate-compacted non-permission PIP: adding 5,000 bytes to aaa
	// while zzz compacts 5x500-byte duplicates -> exactDelta ~= 3,000; maxProjectedBytes = 2,500
	// trips preflight abort and ProjectedDeltaBytes must stay <= exactDelta.
	bigAdd := strings.Repeat("q", 5000)
	resPreflightBase, errsPreflightBase, ierrPreflightBase := ApplyAssignPermissions("t1", pipsDelta, nil, "R1", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: bigAdd, PIPNames: []string{"subject.permissions.aaa"}},
		{Permission: "tiny", PIPNames: []string{"subject.permissions.mmm", "subject.zzz"}},
	}, 0)
	if ierrPreflightBase != nil || len(errsPreflightBase) != 0 || resPreflightBase.BudgetExceeded {
		t.Fatalf("preflight baseline = (%+v, %+v, %v)", resPreflightBase, errsPreflightBase, ierrPreflightBase)
	}
	var exactPreflightDelta int64
	for _, p := range resPreflightBase.Changed {
		exactPreflightDelta += int64(len(p.ProductMapping)) - oldMapByName[p.Name]
	}
	resPreflight, errsPreflight, ierrPreflight := ApplyAssignPermissions("t1", pipsDelta, nil, "R1", PermissionLevelProduct, []AssignPermissionMapping{
		{Permission: bigAdd, PIPNames: []string{"subject.permissions.aaa"}},
		{Permission: "tiny", PIPNames: []string{"subject.permissions.mmm", "subject.zzz"}},
	}, 2500)
	if ierrPreflight != nil || len(errsPreflight) != 0 || !resPreflight.BudgetExceeded {
		t.Fatalf("preflight budget abort = (exceeded=%v, delta=%d, errs=%+v, ierr=%v)",
			resPreflight.BudgetExceeded, resPreflight.ProjectedDeltaBytes, errsPreflight, ierrPreflight)
	}
	if resPreflight.ProjectedDeltaBytes > exactPreflightDelta {
		t.Errorf("preflight ProjectedDeltaBytes = %d > exactPreflightDelta %d (duplicate compaction must be subtracted during preflight delta computation)",
			resPreflight.ProjectedDeltaBytes, exactPreflightDelta)
	}
}

func TestApplyAssignPermissions_ExactWrapperDelta(t *testing.T) {
	mp := "MAPPING"
	for _, level := range []string{PermissionLevelProduct, PermissionLevelCustom} {
		t.Run(level, func(t *testing.T) {
			makePIP := func(raw json.RawMessage) PIP {
				p := PIP{Name: "subject.permissions.wrap", PipType: &mp}
				if level == PermissionLevelProduct {
					p.ProductMapping = raw
				} else {
					p.CustomMapping = raw
				}
				return p
			}
			cases := []struct {
				name       string
				stored     []PIP
				mapping    []AssignPermissionMapping
				autoCreate bool
			}{
				{
					name:    "absent mapping",
					stored:  []PIP{makePIP(nil)},
					mapping: []AssignPermissionMapping{{Permission: "perm.value", PIPNames: []string{"subject.permissions.wrap"}}},
				},
				{
					name:    "explicit null mapping",
					stored:  []PIP{makePIP(json.RawMessage(`null`))},
					mapping: []AssignPermissionMapping{{Permission: "perm.value", PIPNames: []string{"subject.permissions.wrap"}}},
				},
				{
					name:    "empty object mapping",
					stored:  []PIP{makePIP(json.RawMessage(`{}`))},
					mapping: []AssignPermissionMapping{{Permission: "perm.value", PIPNames: []string{"subject.permissions.wrap"}}},
				},
				{
					name:    "outer non-empty without subject.roles",
					stored:  []PIP{makePIP(json.RawMessage(`{"subject.id":{"u":["v"]}}`))},
					mapping: []AssignPermissionMapping{{Permission: "perm.value", PIPNames: []string{"subject.permissions.wrap"}}},
				},
				{
					name:    "empty subject.roles object",
					stored:  []PIP{makePIP(json.RawMessage(`{"subject.roles":{}}`))},
					mapping: []AssignPermissionMapping{{Permission: "perm.value", PIPNames: []string{"subject.permissions.wrap"}}},
				},
				{
					name:    "non-empty subject.roles without target role",
					stored:  []PIP{makePIP(json.RawMessage(`{"subject.roles":{"OTHER":["x"]}}`))},
					mapping: []AssignPermissionMapping{{Permission: "perm.value", PIPNames: []string{"subject.permissions.wrap"}}},
				},
				{
					name:       "auto-create subject.permissions",
					stored:     nil,
					mapping:    []AssignPermissionMapping{{Permission: "perm.value"}},
					autoCreate: true,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					resFull, errsFull, ierrFull := ApplyAssignPermissions("t1", tc.stored, nil, "ROLE_ADMIN", level, tc.mapping, 0)
					if ierrFull != nil || len(errsFull) != 0 || resFull.BudgetExceeded || len(resFull.Changed) != 1 {
						t.Fatalf("unbounded = (%+v, %+v, %v)", resFull, errsFull, ierrFull)
					}
					newRaw, err := encode(resFull.Changed[0])
					if err != nil {
						t.Fatalf("encode new: %v", err)
					}
					var oldLen int64
					if !tc.autoCreate {
						oldRaw, err := encode(tc.stored[0])
						if err != nil {
							t.Fatalf("encode old: %v", err)
						}
						oldLen = int64(len(oldRaw))
					}
					exactDelta := int64(len(newRaw)) - oldLen
					if exactDelta <= 0 {
						t.Fatalf("expected positive exactDelta, got %d", exactDelta)
					}

					// Trigger preflight budget abort at exactDelta-1: ProjectedDeltaBytes must match exactDelta to the byte.
					resAbort, errsAbort, ierrAbort := ApplyAssignPermissions("t1", tc.stored, nil, "ROLE_ADMIN", level, tc.mapping, exactDelta-1)
					if ierrAbort != nil || len(errsAbort) != 0 || !resAbort.BudgetExceeded {
						t.Fatalf("preflight budget abort at exactDelta-1 (%d) = (exceeded=%v, errs=%+v, ierr=%v)",
							exactDelta-1, resAbort.BudgetExceeded, errsAbort, ierrAbort)
					}
					if resAbort.ProjectedDeltaBytes != exactDelta {
						t.Errorf("ProjectedDeltaBytes = %d, want exact %d (diff=%d)",
							resAbort.ProjectedDeltaBytes, exactDelta, resAbort.ProjectedDeltaBytes-exactDelta)
					}
				})
			}
		})
	}
}

func TestCollectPermissions_BackslashLiteralParity(t *testing.T) {
	// Primary policyir parser reads raw single-quoted literals without unescaping.
	// Legacy fallback keeps literal backslashes (\\) verbatim while respecting
	// escaped apostrophes (\') in unparseable expressions per design section 2.4 A.
	validExpr := `'perm\\one' IN subject.permissions AND 'perm\one' IN subject.permissions AND 'perm\\' IN subject.permissions AND 'perm\' IN subject.permissions AND 'perm\\\' IN subject.permissions`
	fallbackBackslashExpr := `BAD_SYNTAX( AND 'perm\\one' IN subject.permissions AND 'perm\one' IN subject.permissions AND 'perm\\' IN subject.permissions`
	doubleQuotedFallback := `BAD_SYNTAX( AND "ignored \"'fake' IN subject.permissions\"" == "x" AND 'real' IN subject.permissions`

	makePS := func(cond string) PolicySet {
		return PolicySet{
			PolicySetID:        "11111111-1111-4111-8111-111111111111",
			Name:               "ps",
			Status:             "ACTIVE",
			CombiningAlgorithm: "DENY_OVERRIDES",
			Target:             strPtr("resource.type == 'Order'"),
			Policies: []Policy{{
				PolicyID:           "22222222-2222-4222-8222-222222222222",
				Name:               "p",
				CombiningAlgorithm: "DENY_OVERRIDES",
				Rules: []Rule{{
					RuleID:    "33333333-3333-4333-8333-333333333333",
					Name:      strPtr("r"),
					Effect:    "ALLOW",
					Condition: strPtr(cond),
				}},
			}},
		}
	}

	names := func(entries []PermissionSummary) []string {
		out := make([]string, len(entries))
		for i, e := range entries {
			out[i] = e.Name
		}
		return out
	}

	gotValid := names(CollectPermissions([]PolicySet{makePS(validExpr)}))
	wantValid := []string{
		`perm\`,
		`perm\\`,
		`perm\\\`,
		`perm\\one`,
		`perm\one`,
	}
	slices.Sort(wantValid)
	if !slices.Equal(gotValid, wantValid) {
		t.Errorf("primary CollectPermissions = %q, want %q", gotValid, wantValid)
	}

	gotFallbackBS := names(CollectPermissions([]PolicySet{makePS(fallbackBackslashExpr)}))
	wantFallbackBS := []string{
		`perm\\`,
		`perm\\one`,
		`perm\one`,
	}
	slices.Sort(wantFallbackBS)
	if !slices.Equal(gotFallbackBS, wantFallbackBS) {
		t.Errorf("fallback backslash preservation = %q, want %q", gotFallbackBS, wantFallbackBS)
	}

	// Embedded escaped apostrophes in legacy unparseable expressions plus negative controls.
	for _, tc := range []struct {
		name string
		expr string
		want []string
	}{
		{
			name: "owner escaped apostrophe before valid clause",
			expr: `@@@ 'owner\'s note' AND 'read' IN subject.permissions`,
			want: []string{"read"},
		},
		{
			name: "even count of escaped apostrophes before space",
			expr: `@@@ 'foo\' bar' AND 'read' IN subject.permissions AND 'baz\' qux'`,
			want: []string{"read"},
		},
		{
			name: "trailing escaped apostrophe inside literal",
			expr: `@@@ 'trailing \'' AND 'read' IN subject.permissions`,
			want: []string{"read"},
		},
		{
			name: "odd triple backslash before apostrophe",
			expr: `@@@ 'perm\\\'s' AND 'read' IN subject.permissions`,
			want: []string{"read"},
		},
		{
			name: "escaped apostrophe inside permission literal itself",
			expr: `@@@ 'it\'s' IN subject.permissions AND 'after' IN subject.permissions`,
			want: []string{"after", "it's"},
		},
		{
			name: "truly unclosed single quote drops trailing clause",
			expr: `@@@ 'unclosed AND 'read' IN subject.permissions`,
			want: []string{},
		},
		{
			name: "double-quoted escaped quote skip",
			expr: doubleQuotedFallback,
			want: []string{"real"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := names(CollectPermissions([]PolicySet{makePS(tc.expr)}))
			if !slices.Equal(got, tc.want) {
				t.Errorf("CollectPermissions(%s) = %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}

func TestFindAndEncodePermissionsByRoleBounded_StreamingEarlyAbort(t *testing.T) {
	mp := pipTypeMapping
	const nPerms = 100000
	var sb strings.Builder
	sb.WriteString(`{"subject.roles":{"ADMIN":[`)
	for i := range nPerms {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `"p%05d"`, i)
	}
	sb.WriteString(`]}}`)
	pips := []PIP{{
		Name:           "subject.permissions",
		PipType:        &mp,
		ProductMapping: json.RawMessage(sb.String()),
	}}

	raw, exceeded, err := FindAndEncodePermissionsByRoleBounded(pips, "ADMIN", PermissionLevelProduct, 4096)
	if err != nil || !exceeded || raw != nil {
		t.Fatalf("high-cardinality bounded read = (rawLen=%d, exceeded=%v, err=%v), want (nil, true, nil)", len(raw), exceeded, err)
	}

	// Streaming must abort after ~70 permissions instead of decoding and buffering all 100,000.
	allocs := testing.AllocsPerRun(5, func() {
		rawRun, excRun, errRun := FindAndEncodePermissionsByRoleBounded(pips, "ADMIN", PermissionLevelProduct, 4096)
		if errRun != nil || !excRun || rawRun != nil {
			t.Fatalf("alloc run = (rawLen=%d, exceeded=%v, err=%v)", len(rawRun), excRun, errRun)
		}
	})
	if allocs > 5000 {
		t.Errorf("streaming early abort performed %.0f allocs for 100,000-permission PIP (want <= 5000)", allocs)
	}

	// Omitted level ("") resolves effective level without pre-decoding arrays, both for
	// product-only AND custom-active PIP carrying a 100,000-entry inactive productMapping.
	allocsEmptyProd := testing.AllocsPerRun(5, func() {
		rawRun, excRun, errRun := FindAndEncodePermissionsByRoleBounded(pips, "ADMIN", "", 4096)
		if errRun != nil || !excRun || rawRun != nil {
			t.Fatalf("empty-level product run = (rawLen=%d, exceeded=%v, err=%v)", len(rawRun), excRun, errRun)
		}
	})
	if allocsEmptyProd > 5000 {
		t.Errorf("empty-level product early abort performed %.0f allocs (want <= 5000)", allocsEmptyProd)
	}

	pipsBoth100k := []PIP{{
		Name:           "subject.permissions",
		PipType:        &mp,
		ProductMapping: json.RawMessage(sb.String()),
		CustomMapping:  json.RawMessage(sb.String()),
	}}
	allocsEmptyCust := testing.AllocsPerRun(5, func() {
		rawRun, excRun, errRun := FindAndEncodePermissionsByRoleBounded(pipsBoth100k, "ADMIN", "", 4096)
		if errRun != nil || !excRun || rawRun != nil {
			t.Fatalf("empty-level custom run = (rawLen=%d, exceeded=%v, err=%v)", len(rawRun), excRun, errRun)
		}
	})
	if allocsEmptyCust > 5000 {
		t.Errorf("empty-level custom early abort (with 100k inactive productMapping) performed %.0f allocs (want <= 5000)", allocsEmptyCust)
	}

	// Malformed mappings still return errors under level == "" (non-object customMapping,
	// malformed customMapping object, and malformed inactive productMapping on in-budget read).
	for _, tc := range []struct {
		name string
		pip  PIP
	}{
		{"non-object customMapping", PIP{Name: "subject.permissions", PipType: &mp, CustomMapping: json.RawMessage(`123`)}},
		{"malformed customMapping object", PIP{Name: "subject.permissions", PipType: &mp, CustomMapping: json.RawMessage(`{"bad":1}`)}},
		{"malformed inactive productMapping on in-budget custom read", PIP{Name: "subject.permissions", PipType: &mp, ProductMapping: json.RawMessage(`{"bad":1}`), CustomMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["p1"]}}`)}},
	} {
		if _, _, err := FindAndEncodePermissionsByRoleBounded([]PIP{tc.pip}, "ADMIN", "", 4096); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}

	// Exact 27-byte envelope causes exact-minus-1 budget to stop immediately at the
	// decisive 3rd permission BEFORE decoding a 50,000-element duplicate tail.
	var dupTail strings.Builder
	dupTail.WriteString(`{"subject.roles":{"ADMIN":["p1","p2","p3"`)
	for range 50000 {
		dupTail.WriteString(`,"p3"`)
	}
	dupTail.WriteString(`]}}`)
	pipsDupTail := []PIP{{
		Name:           "subject.permissions",
		PipType:        &mp,
		ProductMapping: json.RawMessage(dupTail.String()),
	}}
	fullRaw, fullExc, fullErr := FindAndEncodePermissionsByRoleBounded(pipsDupTail, "ADMIN", PermissionLevelProduct, 0)
	if fullErr != nil || fullExc {
		t.Fatalf("dup-tail unbounded = (exc=%v, err=%v)", fullExc, fullErr)
	}
	exactRaw, exactExc, exactErr := FindAndEncodePermissionsByRoleBounded(pipsDupTail, "ADMIN", PermissionLevelProduct, int64(len(fullRaw)))
	if exactErr != nil || exactExc || string(exactRaw) != string(fullRaw) {
		t.Fatalf("dup-tail exact budget (%d) = (len=%d, exc=%v, err=%v)", len(fullRaw), len(exactRaw), exactExc, exactErr)
	}
	allocsMinus1 := testing.AllocsPerRun(5, func() {
		r, exc, err := FindAndEncodePermissionsByRoleBounded(pipsDupTail, "ADMIN", PermissionLevelProduct, int64(len(fullRaw))-1)
		if err != nil || !exc || r != nil {
			t.Fatalf("dup-tail exact-1 = (len=%d, exc=%v, err=%v), want (nil, true, nil)", len(r), exc, err)
		}
	})
	if allocsMinus1 > 2000 {
		t.Errorf("exact-1 budget with 50,000 duplicate tail performed %.0f allocs (want <= 2000; envelope baseLen off by one?)", allocsMinus1)
	}
}

func TestReadAssignPermissionsWithBudget_ZeroCopyEarlyExitAndOversizedLevel(t *testing.T) {
	hugeLevel := strings.Repeat("L", 1<<20)
	var mapping10k strings.Builder
	mapping10k.WriteByte('[')
	for i := range 10000 {
		if i > 0 {
			mapping10k.WriteByte(',')
		}
		fmt.Fprintf(&mapping10k, `{"permission":"perm_%05d"}`, i)
	}
	mapping10k.WriteByte(']')

	// 1. Invalid role exhausting maxErrs=1 skips decoding 1 MiB level and 10,000-entry mapping.
	badRoleBody := []byte(fmt.Sprintf(`{"role":"","level":%q,"mapping":%s}`, hugeLevel, mapping10k.String()))
	_, badRoleErrs := ReadAssignPermissionsWithBudget(badRoleBody, 1)
	if len(badRoleErrs) != 1 || badRoleErrs[0].Text != "role is blank" {
		t.Fatalf("badRole maxErrs=1 errs = %+v, want [role is blank]", badRoleErrs)
	}
	badRoleBench := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			_, _ = ReadAssignPermissionsWithBudget(badRoleBody, 1)
		}
	})
	if badRoleBench.AllocedBytesPerOp() >= 64*1024 {
		t.Errorf("ReadAssignPermissionsWithBudget(badRole, maxErrs=1) allocated %d B/op, want < 64 KiB/op", badRoleBench.AllocedBytesPerOp())
	}

	// 2. Valid role + 1 MiB invalid level + 10,000-entry mapping (maxErrs=1) rejects level without
	// echoing or allocating the 1 MiB string or preallocating mapping/seenPerms.
	badLevelBody := []byte(fmt.Sprintf(`{"role":"ROLE_A","level":%q,"mapping":%s}`, hugeLevel, mapping10k.String()))
	_, badLevelErrs := ReadAssignPermissionsWithBudget(badLevelBody, 1)
	if len(badLevelErrs) != 1 || badLevelErrs[0].Text != "Provided level is incorrect" {
		t.Fatalf("badLevel maxErrs=1 errs = %+v, want [Provided level is incorrect]", badLevelErrs)
	}
	badLevelBench := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			_, _ = ReadAssignPermissionsWithBudget(badLevelBody, 1)
		}
	})
	if badLevelBench.AllocedBytesPerOp() >= 64*1024 {
		t.Errorf("ReadAssignPermissionsWithBudget(badLevel, maxErrs=1) allocated %d B/op, want < 64 KiB/op", badLevelBench.AllocedBytesPerOp())
	}

	// 3. 64-rune \uXXXX-escaped invalid level (386 raw bytes <= maxRawEchoedStringBytes = 770) still echoes.
	esc64Level := strings.Repeat(`\u0042`, maxIDElement)
	esc64Body := []byte(`{"role":"ROLE_A","level":"` + esc64Level + `","mapping":[]}`)
	_, esc64Errs := ReadAssignPermissionsWithBudget(esc64Body, MaxAssignDiagnostics)
	wantB64 := "Provided level '" + strings.Repeat("B", maxIDElement) + "' is incorrect"
	if len(esc64Errs) != 1 || esc64Errs[0].Text != wantB64 {
		t.Errorf("64-rune escaped invalid level errs = %+v, want [%q]", esc64Errs, wantB64)
	}
}

func TestApplyAssignPermissions_ParityBareCreateMergedSizingAndDuplicateUnion(t *testing.T) {
	mp := pipTypeMapping
	tk := pipTypeToken

	checkV3Parity := func(t *testing.T, label, tenant string, stored []PIP, role, level string, mapping []AssignPermissionMapping) AssignResult {
		t.Helper()
		res, errs, ierr := ApplyAssignPermissions(tenant, stored, nil, role, level, mapping, 0)
		if ierr != nil || len(errs) != 0 {
			t.Fatalf("%s: ApplyAssignPermissions = (errs=%+v, ierr=%v)", label, errs, ierr)
		}
		if len(res.Changed) == 0 {
			return res
		}
		byName := make(map[string]PIP, len(stored)+len(res.Changed))
		for _, p := range stored {
			byName[p.Name] = p
		}
		for _, p := range res.Changed {
			byName[p.Name] = p
		}
		rows := make([]TenantPIPInput, 0, len(byName))
		for _, p := range byName {
			raw, err := encode(p)
			if err != nil {
				t.Fatalf("%s: encode(%s): %v", label, p.Name, err)
			}
			dom := ""
			hasDom := p.Domain != nil && *p.Domain != ""
			if hasDom {
				dom = *p.Domain
			}
			rows = append(rows, TenantPIPInput{Name: p.Name, Domain: dom, HasDomain: hasDom, Raw: raw})
		}
		items, _, err := BuildTenantV3PIPs(tenant, rows, false)
		if err != nil {
			t.Fatalf("%s: BuildTenantV3PIPs: %v", label, err)
		}
		var wantBytes int64
		for _, it := range items {
			wantBytes += int64(len(it))
		}
		if res.AfterTenantV3Bytes != wantBytes || res.AfterTenantV3Count != int64(len(items)) {
			t.Errorf("%s: AfterTenantV3=(%d bytes, %d count), want (%d bytes, %d count)",
				label, res.AfterTenantV3Bytes, res.AfterTenantV3Count, wantBytes, len(items))
		}
		return res
	}

	t.Run("AfterTenantV3Bytes matches BuildTenantV3PIPs across lone, bare, legacy non-perm, and merged shapes", func(t *testing.T) {
		domBilling := "billing"
		// 1. Lone domain-scoped subject.permissions with cacheable: false.
		checkV3Parity(t, "lone domain cacheable=false", "acme", []PIP{{
			Name:           "subject.permissions",
			PipType:        &mp,
			Type:           ptr("UUID"),
			Domain:         &domBilling,
			Cacheable:      json.RawMessage("false"),
			ProductMapping: json.RawMessage(`{}`),
		}}, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{{Permission: "p1"}})

		// 1b. Lone domain-scoped subject.permissions with empty productMapping:{} assigned at custom level
		// retains productMapping:{} in v3 sizing and output.
		checkV3Parity(t, "lone domain empty productMapping custom-level assign", "acme", []PIP{{
			Name:           "subject.permissions",
			PipType:        &mp,
			Type:           ptr("UUID"),
			Domain:         &domBilling,
			Cacheable:      json.RawMessage("false"),
			ProductMapping: json.RawMessage(`{}`),
		}}, "ADMIN", PermissionLevelCustom, []AssignPermissionMapping{{Permission: "p1"}})

		// 2. Empty mapping on empty tenant creates bare subject.permissions with neither mapping field.
		resBare := checkV3Parity(t, "empty mapping bare create", "acme", nil, "ADMIN", PermissionLevelProduct, nil)
		if !resBare.CreatedSubjectPerms || len(resBare.Changed) != 1 || resBare.Changed[0].Name != "subject.permissions" ||
			len(resBare.Changed[0].ProductMapping) != 0 || len(resBare.Changed[0].CustomMapping) != 0 {
			t.Fatalf("empty mapping bare create = %+v, want bare subject.permissions", resBare)
		}
		// Identical retry on tenant now holding bare subject.permissions is a no-op.
		resRetry, errsRetry, ierrRetry := ApplyAssignPermissions("acme", resBare.Changed, nil, "ADMIN", PermissionLevelProduct, nil, 0)
		if ierrRetry != nil || len(errsRetry) != 0 || len(resRetry.Changed) != 0 {
			t.Errorf("retry after bare create = (%+v, %+v, %v), want no-op", resRetry, errsRetry, ierrRetry)
		}

		// 3. Real assignment alongside legacy subject.custom.nonperm MAPPING declaration.
		checkV3Parity(t, "assign alongside legacy non-perm MAPPING", "acme", []PIP{{
			Name:           "subject.custom.nonperm",
			PipType:        &mp,
			Type:           ptr("UUID"),
			Cacheable:      json.RawMessage("true"),
			ProductMapping: json.RawMessage(`{"subject.roles":{"LEGACY":["lp1"]}}`),
		}}, "ADMIN", PermissionLevelCustom, []AssignPermissionMapping{{Permission: "p1"}})

		// 4. Merged subject.permissions.* with only customMapping (emits productMapping:{}).
		checkV3Parity(t, "suffixed custom-only", "acme", []PIP{{
			Name:      "subject.permissions.m",
			PipType:   &mp,
			Type:      ptr("UUID"),
			Domain:    &domBilling,
			Cacheable: json.RawMessage("false"),
		}}, "ADMIN", PermissionLevelCustom, []AssignPermissionMapping{{Permission: "p1", PIPNames: []string{"subject.permissions.m"}}})
	})

	t.Run("empty mapping guards with legacy non-perm MAPPING and non-MAPPING subject.permissions", func(t *testing.T) {
		// Legacy subject.custom.nonperm MAPPING prevents bare creation (no-op).
		res, errs, ierr := ApplyAssignPermissions("acme", []PIP{{
			Name:           "subject.custom.nonperm",
			PipType:        &mp,
			ProductMapping: json.RawMessage(`{"subject.roles":{"R":["lp1"]}}`),
		}}, nil, "ADMIN", PermissionLevelProduct, nil, 0)
		if ierr != nil || len(errs) != 0 || len(res.Changed) != 0 || res.CreatedSubjectPerms {
			t.Errorf("empty mapping with legacy non-perm MAPPING = (%+v, %+v, %v), want no-op", res, errs, ierr)
		}

		// Corrupt subject.permissions with empty mapping and totalMappingPIPs == 0 returns internal error.
		for _, lvl := range []string{PermissionLevelProduct, PermissionLevelCustom} {
			_, _, ierrCorrupt := ApplyAssignPermissions("acme", nil, map[string]error{
				"subject.permissions": errors.New("corrupt stored row"),
			}, "ADMIN", lvl, nil, 0)
			if ierrCorrupt == nil {
				t.Errorf("empty mapping with corrupt subject.permissions (level=%s) = nil error, want internal error", lvl)
			}
		}

		// Non-MAPPING subject.permissions alone (totalMappingPIPs == 0) refuses with FORMAT_INVALID.
		_, errs, ierr = ApplyAssignPermissions("acme", []PIP{{
			Name:    "subject.permissions",
			PipType: &tk,
			Claim:   ptr("p"),
		}}, nil, "ADMIN", PermissionLevelProduct, nil, 0)
		if ierr != nil || len(errs) != 1 || errs[0].Code != FormatInvalid || errs[0].Element != "subject.permissions" {
			t.Errorf("empty mapping with non-MAPPING subject.permissions alone = (%+v, %v), want FORMAT_INVALID on subject.permissions", errs, ierr)
		}

		// Non-MAPPING subject.permissions alongside MAPPING subject.permissions.billing (totalMappingPIPs > 0) clears the role.
		res, errs, ierr = ApplyAssignPermissions("acme", []PIP{
			{Name: "subject.permissions", PipType: &tk, Claim: ptr("p")},
			{Name: "subject.permissions.billing", PipType: &mp, ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["p1"]}}`)},
		}, nil, "ADMIN", PermissionLevelProduct, nil, 0)
		if ierr != nil || len(errs) != 0 || len(res.Changed) != 1 || res.Changed[0].Name != "subject.permissions.billing" {
			t.Errorf("empty mapping with mixed TOKEN + MAPPING = (%+v, %+v, %v), want billing cleared", res, errs, ierr)
		}
	})

	t.Run("duplicate permission union merges explicit and fallback targets, stays idempotent, and keeps deterministic diagnostics", func(t *testing.T) {
		stored := []PIP{
			{Name: "subject.permissions.a", PipType: &mp, ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["p1"]}}`)},
			{Name: "subject.permissions.b", PipType: &mp, ProductMapping: json.RawMessage(`{"subject.roles":{"OTHER":["p2"]}}`)},
			{Name: "subject.permissions.c", PipType: &mp, ProductMapping: json.RawMessage(`{"subject.roles":{"OTHER":["p3"]}}`)},
		}
		// Interleaved duplicate entries: p1 hits explicit b AND implicit fallback (a, where ADMIN already holds p1);
		// p2 hits explicit b and explicit c (overlapping explicit + disjoint explicit).
		// subject.permissions.a already holds ADMIN:["p1"], so only b and c change (2 changed), while a keeps p1!
		rawBody := []byte(`{
			"role": "ADMIN",
			"level": "product",
			"mapping": [
				{"permission": "p1", "pipNames": ["subject.permissions.b"]},
				{"permission": "p2", "pipNames": ["subject.permissions.b"]},
				{"permission": "p1"},
				{"permission": "p2", "pipNames": ["subject.permissions.c", "subject.permissions.b"]},
				{"permission": "p1", "pipNames": ["subject.permissions.b"]}
			]
		}`)
		req, readErrs := ReadAssignPermissions(rawBody)
		if len(readErrs) != 0 {
			t.Fatalf("ReadAssignPermissions(union) errs = %+v", readErrs)
		}
		res, errs, ierr := ApplyAssignPermissions("t1", stored, nil, req.Role, *req.Level, req.Mapping, 0)
		if ierr != nil || len(errs) != 0 || len(res.Changed) != 2 {
			t.Fatalf("ApplyAssignPermissions(union) = (changed=%d, errs=%+v, ierr=%v), want 2 changed (a retained unchanged, b+c updated)", len(res.Changed), errs, ierr)
		}
		gotByName := make(map[string]string, len(res.Changed))
		for _, p := range res.Changed {
			gotByName[p.Name] = string(p.ProductMapping)
		}
		if _, changedA := gotByName["subject.permissions.a"]; changedA {
			t.Errorf("pip a unexpectedly changed: %s", gotByName["subject.permissions.a"])
		}
		if !strings.Contains(gotByName["subject.permissions.b"], `"ADMIN":["p1","p2"]`) {
			t.Errorf("pip b = %s, want ADMIN:[p1,p2]", gotByName["subject.permissions.b"])
		}
		if !strings.Contains(gotByName["subject.permissions.c"], `"ADMIN":["p2"]`) {
			t.Errorf("pip c = %s, want ADMIN:[p2]", gotByName["subject.permissions.c"])
		}
		// Idempotent retry on updated state (a + updated b + updated c) is a no-op.
		afterState := append([]PIP{stored[0]}, res.Changed...)
		retryRes, retryErrs, retryIErr := ApplyAssignPermissions("t1", afterState, nil, req.Role, *req.Level, req.Mapping, 0)
		if retryIErr != nil || len(retryErrs) != 0 || len(retryRes.Changed) != 0 {
			t.Errorf("retry after union = (%+v, %+v, %v), want no-op", retryRes, retryErrs, retryIErr)
		}

		// Duplicate permission with explicit target + omitted pipNames auto-creates subject.permissions
		// when no stored permission PIP holds that permission yet.
		rawAutoCreate := []byte(`{
			"role": "ADMIN",
			"level": "product",
			"mapping": [
				{"permission": "p_brand_new", "pipNames": ["subject.permissions.a"]},
				{"permission": "p_brand_new"}
			]
		}`)
		reqAuto, readAutoErrs := ReadAssignPermissions(rawAutoCreate)
		if len(readAutoErrs) != 0 {
			t.Fatalf("ReadAssignPermissions(auto-create union) errs = %+v", readAutoErrs)
		}
		resAuto, errsAuto, ierrAuto := ApplyAssignPermissions("t1", []PIP{stored[0]}, nil, reqAuto.Role, *reqAuto.Level, reqAuto.Mapping, 0)
		if ierrAuto != nil || len(errsAuto) != 0 || !resAuto.CreatedSubjectPerms || len(resAuto.Changed) != 2 {
			t.Fatalf("ApplyAssignPermissions(auto-create union) = (created=%t changed=%d errs=%+v ierr=%v), want created=true changed=2",
				resAuto.CreatedSubjectPerms, len(resAuto.Changed), errsAuto, ierrAuto)
		}
		autoByName := make(map[string]string, len(resAuto.Changed))
		for _, p := range resAuto.Changed {
			autoByName[p.Name] = string(p.ProductMapping)
		}
		if !strings.Contains(autoByName["subject.permissions.a"], `"ADMIN":["p_brand_new"]`) {
			t.Errorf("auto-create union pip a = %s, want ADMIN:[p_brand_new]", autoByName["subject.permissions.a"])
		}
		if !strings.Contains(autoByName["subject.permissions"], `"ADMIN":["p_brand_new"]`) {
			t.Errorf("auto-create union subject.permissions = %s, want ADMIN:[p_brand_new]", autoByName["subject.permissions"])
		}

		// Deterministic MaxAssignDiagnostics across >64 bad PIPs regardless of input permission order.
		var badEntriesA, badEntriesB []AssignPermissionMapping
		for i := range 70 {
			badEntriesA = append(badEntriesA, AssignPermissionMapping{
				Permission: fmt.Sprintf("perm_%03d", i),
				PIPNames:   []string{fmt.Sprintf("missing_%03d", i)},
			})
		}
		for i := 69; i >= 0; i-- {
			badEntriesB = append(badEntriesB, badEntriesA[i])
		}
		_, errsA, ierrA := ApplyAssignPermissions("t1", nil, nil, "ADMIN", PermissionLevelProduct, badEntriesA, 0)
		_, errsB, ierrB := ApplyAssignPermissions("t1", nil, nil, "ADMIN", PermissionLevelProduct, badEntriesB, 0)
		if ierrA != nil || ierrB != nil || len(errsA) != MaxAssignDiagnostics || !reflect.DeepEqual(errsA, errsB) {
			t.Errorf("deterministic diagnostics failed: ierrA=%v ierrB=%v lenA=%d lenB=%d wantLen=%d equal=%t\nerrsA=%+v\nerrsB=%+v",
				ierrA, ierrB, len(errsA), len(errsB), MaxAssignDiagnostics, reflect.DeepEqual(errsA, errsB), errsA, errsB)
		}
	})

	t.Run("ApplyAssignPermissions tracks measurement bytes separately from Go JSON buffer escaping", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			s    string
		}{
			{"line separator", "p\u2028q"},
			{"paragraph separator", "p\u2029q"},
			{"backspace and formfeed", "p\b\fq"},
			{"literal escaped backslash u2028", `p\\u2028q`},
		} {
			enc, err := encode(tc.s)
			if err != nil {
				t.Fatalf("encode(%s): %v", tc.name, err)
			}
			want, err := MeasurementBytes(enc)
			if err != nil {
				t.Fatalf("MeasurementBytes(%s): %v", tc.name, err)
			}
			if got := measurementStringLen(tc.s); got != want {
				t.Errorf("measurementStringLen(%s) = %d, want %d", tc.name, got, want)
			}
			if got := measurementLenOfEncodedJSON(enc); got != want {
				t.Errorf("measurementLenOfEncodedJSON(%s) = %d, want %d", tc.name, got, want)
			}
		}

		// Fan a U+2028 permission across 3 suffixed MAPPING PIPs where Go-encoded sum exceeds maxProjectedBytes
		// (~16,500 bytes > 12,000) while RFC 8259 measurement sum fits (~8,400 bytes <= 12,000).
		stored := []PIP{
			{Name: "subject.permissions.a", PipType: &mp},
			{Name: "subject.permissions.b", PipType: &mp},
			{Name: "subject.permissions.c", PipType: &mp},
		}
		for _, sep := range []string{"\u2028", "\u2029"} {
			perm := "p" + strings.Repeat(sep, 900)
			res, errs, ierr := ApplyAssignPermissions("acme", stored, nil, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{{
				Permission: perm,
				PIPNames:   []string{"subject.permissions.a", "subject.permissions.b", "subject.permissions.c"},
			}}, 12000)
			if ierr != nil || len(errs) != 0 || res.BudgetExceeded || len(res.Changed) != 3 {
				t.Errorf("ApplyAssignPermissions(sep=%q, cap=12000) = (changed=%d budget=%t errs=%+v ierr=%v), want 3 changed without budget abort",
					sep, len(res.Changed), res.BudgetExceeded, errs, ierr)
			}
		}
	})

	t.Run("invalid level reports Record=-1 and lone null cacheable / empty domain v3 sizing matches BuildTenantV3PIPs", func(t *testing.T) {
		_, errs := ReadAssignPermissions([]byte(`{"role":"ADMIN","level":"BAD","mapping":[]}`))
		if len(errs) != 1 || errs[0].Record != -1 || errs[0].Text != "Provided level 'BAD' is incorrect" {
			t.Errorf("ReadAssignPermissions(BAD level) = %+v, want Record=-1 and BAD text", errs)
		}
		_, emptyErrs := ReadAssignPermissions([]byte(`{"role":"ADMIN","level":"","mapping":[]}`))
		if len(emptyErrs) != 1 || emptyErrs[0].Record != -1 || emptyErrs[0].Text != "Provided level '' is incorrect" {
			t.Errorf("ReadAssignPermissions(empty level) = %+v, want Record=-1 and empty level text", emptyErrs)
		}
		_, longErrs := ReadAssignPermissions([]byte(`{"role":"ADMIN","level":"` + strings.Repeat("X", 65) + `","mapping":[]}`))
		if len(longErrs) != 1 || longErrs[0].Record != -1 || longErrs[0].Text != "Provided level is incorrect" {
			t.Errorf("ReadAssignPermissions(long level) = %+v, want Record=-1 and bounded level text", longErrs)
		}

		mp := "MAPPING"
		emptyDom := ""
		lone := PIP{
			Name:           "subject.permissions",
			PipType:        &mp,
			Domain:         &emptyDom,
			Cacheable:      json.RawMessage("null"),
			ProductMapping: json.RawMessage(`{}`),
		}
		gen := PIP{Name: "subject.g", PipType: ptr("GENERAL"), URL: ptr("http://svc/g")}
		genCanon, err := encode(gen)
		if err != nil {
			t.Fatalf("encode(gen): %v", err)
		}
		loneCanon, err := encode(lone)
		if err != nil {
			t.Fatalf("encode(lone): %v", err)
		}
		gotBytes, gotCount, err := computePostAssignTenantV3PIPsSize("acme", []PIP{lone, gen}, "ADMIN", PermissionLevelProduct, nil, nil, false, false, nil)
		if err != nil {
			t.Fatalf("computePostAssignTenantV3PIPsSize: %v", err)
		}
		items, _, err := BuildTenantV3PIPs("acme", []TenantPIPInput{
			{Name: gen.Name, Raw: genCanon},
			{Name: lone.Name, Raw: loneCanon},
		}, false)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs: %v", err)
		}
		var wantBytes int64
		for _, it := range items {
			wantBytes += int64(len(it))
		}
		if gotBytes != wantBytes || gotCount != int64(len(items)) {
			t.Errorf("computePostAssignTenantV3PIPsSize = (%d, %d), want (%d, %d) matching BuildTenantV3PIPs",
				gotBytes, gotCount, wantBytes, len(items))
		}
	})

	t.Run("AfterTenantV3Bytes matches BuildTenantV3PIPs with partially malformed and bare multi-declaration MAPPING PIPs", func(t *testing.T) {
		mp := "MAPPING"
		checkParity := func(t *testing.T, stored []PIP, role, level string, mappings []AssignPermissionMapping) {
			t.Helper()
			res, errs, ierr := ApplyAssignPermissions("acme", stored, nil, role, level, mappings, 0)
			if ierr != nil || len(errs) != 0 {
				t.Fatalf("ApplyAssignPermissions = (errs=%+v, ierr=%v), want clean", errs, ierr)
			}
			byName := make(map[string]PIP, len(stored)+len(res.Changed))
			for _, p := range stored {
				byName[p.Name] = p
			}
			for _, p := range res.Changed {
				byName[p.Name] = p
			}
			rows := make([]TenantPIPInput, 0, len(byName))
			for _, p := range byName {
				raw, err := encode(p)
				if err != nil {
					t.Fatalf("encode(%s): %v", p.Name, err)
				}
				rows = append(rows, TenantPIPInput{Name: p.Name, Raw: raw})
			}
			items, _, err := BuildTenantV3PIPs("acme", rows, false)
			if err != nil {
				t.Fatalf("BuildTenantV3PIPs: %v", err)
			}
			var wantBytes int64
			for _, it := range items {
				wantBytes += int64(len(it))
			}
			if res.AfterTenantV3Bytes != wantBytes || res.AfterTenantV3Count != int64(len(items)) {
				t.Errorf("AfterTenantV3 = (%d, %d), want (%d, %d) matching BuildTenantV3PIPs (items=%s)",
					res.AfterTenantV3Bytes, res.AfterTenantV3Count, wantBytes, len(items), items)
			}
		}

		t.Run("untouched legacy MAPPING with valid productMapping and malformed customMapping", func(t *testing.T) {
			stored := []PIP{
				{
					Name:           "subject.custom.nonperm",
					PipType:        &mp,
					ProductMapping: json.RawMessage(`{"subject.roles":{"LEGACY":["p.legacy.only"]}}`),
					CustomMapping:  json.RawMessage(`123`),
				},
			}
			checkParity(t, stored, "ADMIN", PermissionLevelProduct, []AssignPermissionMapping{
				{Permission: "p.new", PIPNames: []string{"subject.permissions"}},
			})
		})

		t.Run("untouched legacy MAPPING with malformed productMapping and valid customMapping", func(t *testing.T) {
			stored := []PIP{
				{
					Name:           "subject.custom.nonperm",
					PipType:        &mp,
					ProductMapping: json.RawMessage(`"bad"`),
					CustomMapping:  json.RawMessage(`{"subject.roles":{"LEGACY":["c.legacy.only"]}}`),
				},
			}
			checkParity(t, stored, "ADMIN", PermissionLevelCustom, []AssignPermissionMapping{
				{Permission: "c.new", PIPNames: []string{"subject.permissions"}},
			})
		})

		t.Run("bare untouched legacy MAPPING alongside cleared permission PIP matches BuildTenantV3PIPs", func(t *testing.T) {
			stored := []PIP{
				{Name: "subject.custom.bare", PipType: &mp},
				{
					Name:           "subject.permissions.a",
					PipType:        &mp,
					ProductMapping: json.RawMessage(`{"subject.roles":{"ADMIN":["p.old"]}}`),
				},
			}
			checkParity(t, stored, "ADMIN", PermissionLevelProduct, nil)
		})

		t.Run("computePostAssignTenantV3PIPsSize matches BuildTenantV3PIPs on bare multi-declaration, affected malformed sibling, and lone control", func(t *testing.T) {
			checkDirect := func(t *testing.T, stored []PIP, post []PIP, role, level string, permTable []string, affected map[string]*assignAffectedPIP) {
				t.Helper()
				gotBytes, gotCount, err := computePostAssignTenantV3PIPsSize("acme", stored, role, level, permTable, affected, false, false, nil)
				if err != nil {
					t.Fatalf("computePostAssignTenantV3PIPsSize: %v", err)
				}
				rows := make([]TenantPIPInput, 0, len(post))
				for _, p := range post {
					raw, err := encode(p)
					if err != nil {
						t.Fatalf("encode(%s): %v", p.Name, err)
					}
					rows = append(rows, TenantPIPInput{Name: p.Name, Raw: raw})
				}
				items, _, err := BuildTenantV3PIPs("acme", rows, false)
				if err != nil {
					t.Fatalf("BuildTenantV3PIPs: %v", err)
				}
				var wantBytes int64
				for _, it := range items {
					wantBytes += int64(len(it))
				}
				if gotBytes != wantBytes || gotCount != int64(len(items)) {
					t.Errorf("computePostAssignTenantV3PIPsSize = (%d, %d), want (%d, %d) matching BuildTenantV3PIPs (items=%s)",
						gotBytes, gotCount, wantBytes, len(items), items)
				}
			}

			// Bare multi-declaration MAPPING PIPs (both maps absent) emit merged empty productMapping:{}.
			bareA := PIP{Name: "subject.permissions.a", PipType: &mp}
			bareB := PIP{Name: "subject.permissions.b", PipType: &mp}
			checkDirect(t, []PIP{bareA, bareB}, []PIP{bareA, bareB}, "ADMIN", PermissionLevelProduct, nil, nil)

			// Affected suffixed MAPPING with malformed untouched customMapping on product assign is discarded.
			billingProd := PIP{
				Name:           "subject.permissions.billing",
				PipType:        &mp,
				ProductMapping: json.RawMessage(`{"subject.roles":{"OTHER":["p.old"]}}`),
				CustomMapping:  json.RawMessage(`123`),
			}
			ordersProd := PIP{
				Name:           "subject.permissions.orders",
				PipType:        &mp,
				ProductMapping: json.RawMessage(`{"subject.roles":{"OTHER":["p.ok"]}}`),
			}
			billingProdAfter := billingProd
			billingProdAfter.ProductMapping = json.RawMessage(`{"subject.roles":{"ADMIN":["p.new"],"OTHER":["p.old"]}}`)
			checkDirect(t, []PIP{billingProd, ordersProd}, []PIP{billingProdAfter, ordersProd},
				"ADMIN", PermissionLevelProduct, []string{"p.new"},
				map[string]*assignAffectedPIP{
					billingProd.Name: {name: billingProd.Name, pip: &billingProd, isPerm: true, desired: []int32{0}},
				})

			// Affected suffixed MAPPING with malformed untouched productMapping on custom assign is discarded.
			billingCust := PIP{
				Name:           "subject.permissions.billing",
				PipType:        &mp,
				ProductMapping: json.RawMessage(`123`),
				CustomMapping:  json.RawMessage(`{"subject.roles":{"OTHER":["c.old"]}}`),
			}
			ordersCust := PIP{
				Name:          "subject.permissions.orders",
				PipType:       &mp,
				CustomMapping: json.RawMessage(`{"subject.roles":{"OTHER":["c.ok"]}}`),
			}
			billingCustAfter := billingCust
			billingCustAfter.CustomMapping = json.RawMessage(`{"subject.roles":{"ADMIN":["c.new"],"OTHER":["c.old"]}}`)
			checkDirect(t, []PIP{billingCust, ordersCust}, []PIP{billingCustAfter, ordersCust},
				"ADMIN", PermissionLevelCustom, []string{"c.new"},
				map[string]*assignAffectedPIP{
					billingCust.Name: {name: billingCust.Name, pip: &billingCust, isPerm: true, desired: []int32{0}},
				})

			// Lone subject.permissions control retains valid productMapping when customMapping is malformed.
			lone := PIP{
				Name:           "subject.permissions",
				PipType:        &mp,
				ProductMapping: json.RawMessage(`{"subject.roles":{"OTHER":["p.keep"]}}`),
				CustomMapping:  json.RawMessage(`123`),
			}
			loneAfter := lone
			loneAfter.ProductMapping = json.RawMessage(`{"subject.roles":{"ADMIN":["p.new"],"OTHER":["p.keep"]}}`)
			checkDirect(t, []PIP{lone}, []PIP{loneAfter},
				"ADMIN", PermissionLevelProduct, []string{"p.new"},
				map[string]*assignAffectedPIP{
					lone.Name: {name: lone.Name, pip: &lone, isPerm: true, desired: []int32{0}},
				})

			tokType := "TOKEN"
			nonMapping := PIP{Name: "subject.tok", PipType: &tokType}

			// All-malformed multi-declaration emits no merged subject.permissions entry.
			malformedA := PIP{Name: "subject.permissions.a", PipType: &mp, ProductMapping: json.RawMessage(`123`)}
			malformedB := PIP{Name: "subject.permissions.b", PipType: &mp, CustomMapping: json.RawMessage(`123`)}
			checkDirect(t, []PIP{malformedA, malformedB}, []PIP{malformedA, malformedB}, "ADMIN", PermissionLevelProduct, nil, nil)

			// Malformed unaffected MAPPING followed by a non-MAPPING PIP still counts the trailing PIP.
			checkDirect(t, []PIP{malformedA, nonMapping}, []PIP{malformedA, nonMapping}, "ADMIN", PermissionLevelProduct, nil, nil)

			// Lone unaffected subject.permissions with both product and custom mappings plus trailing non-MAPPING PIP.
			loneBoth := PIP{
				Name:           "subject.permissions",
				PipType:        &mp,
				ProductMapping: json.RawMessage(`{"subject.roles":{"OTHER":["p.keep"]}}`),
				CustomMapping:  json.RawMessage(`{"subject.roles":{"OTHER":["c.keep"]}}`),
			}
			checkDirect(t, []PIP{loneBoth, nonMapping}, []PIP{loneBoth, nonMapping}, "ADMIN", PermissionLevelProduct, nil, nil)

			// Lone affected subject.permissions preserves the opposite mapping level in both directions.
			loneCustAfter := loneBoth
			loneCustAfter.CustomMapping = json.RawMessage(`{"subject.roles":{"ADMIN":["c.new"],"OTHER":["c.keep"]}}`)
			checkDirect(t, []PIP{loneBoth, nonMapping}, []PIP{loneCustAfter, nonMapping},
				"ADMIN", PermissionLevelCustom, []string{"c.new"},
				map[string]*assignAffectedPIP{
					loneBoth.Name: {name: loneBoth.Name, pip: &loneBoth, isPerm: true, desired: []int32{0}},
				})
			loneProdAfter := loneBoth
			loneProdAfter.ProductMapping = json.RawMessage(`{"subject.roles":{"ADMIN":["p.new"],"OTHER":["p.keep"]}}`)
			checkDirect(t, []PIP{loneBoth}, []PIP{loneProdAfter},
				"ADMIN", PermissionLevelProduct, []string{"p.new"},
				map[string]*assignAffectedPIP{
					loneBoth.Name: {name: loneBoth.Name, pip: &loneBoth, isPerm: true, desired: []int32{0}},
				})

			// Suffixed MAPPING affected at custom preserves valid productMapping, and affected at product preserves valid customMapping.
			suffixedBoth := PIP{
				Name:           "subject.permissions.billing",
				PipType:        &mp,
				ProductMapping: json.RawMessage(`{"subject.roles":{"OTHER":["p.keep"]}}`),
				CustomMapping:  json.RawMessage(`{"subject.roles":{"OTHER":["c.keep"]}}`),
			}
			suffixedCustAfter := suffixedBoth
			suffixedCustAfter.CustomMapping = json.RawMessage(`{"subject.roles":{"ADMIN":["c.new"],"OTHER":["c.keep"]}}`)
			checkDirect(t, []PIP{suffixedBoth}, []PIP{suffixedCustAfter},
				"ADMIN", PermissionLevelCustom, []string{"c.new"},
				map[string]*assignAffectedPIP{
					suffixedBoth.Name: {name: suffixedBoth.Name, pip: &suffixedBoth, isPerm: true, desired: []int32{0}},
				})
			suffixedProdAfter := suffixedBoth
			suffixedProdAfter.ProductMapping = json.RawMessage(`{"subject.roles":{"ADMIN":["p.new"],"OTHER":["p.keep"]}}`)
			checkDirect(t, []PIP{suffixedBoth}, []PIP{suffixedProdAfter},
				"ADMIN", PermissionLevelProduct, []string{"p.new"},
				map[string]*assignAffectedPIP{
					suffixedBoth.Name: {name: suffixedBoth.Name, pip: &suffixedBoth, isPerm: true, desired: []int32{0}},
				})
		})
	})
}
