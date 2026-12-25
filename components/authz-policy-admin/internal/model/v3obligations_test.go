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
	"fmt"
	"slices"
	"strings"
	"testing"
)

func mustEncodeObs(t *testing.T, obs []Obligation) []byte {
	t.Helper()
	raw, err := encode(obs)
	if err != nil {
		t.Fatalf("encode obligations: %v", err)
	}
	return raw
}

func assertV3Parity(t *testing.T, tenant string, docs [][]byte, tolerant bool, unionCacheCap int64) (items [][]byte, itemBytes, itemCount int64) {
	t.Helper()
	var mBytes, mCount int64
	var exceeded bool
	var err error
	if unionCacheCap > 0 {
		mBytes, mCount, exceeded, err = measureTenantV3ObligationsWithCacheCap(tenant, docs, tolerant, nil, unionCacheCap)
	} else {
		mBytes, mCount, exceeded, err = MeasureTenantV3Obligations(tenant, docs, tolerant, nil)
	}
	if err != nil || exceeded {
		t.Fatalf("MeasureTenantV3Obligations = (%d, %d, exceeded=%v, err=%v)", mBytes, mCount, exceeded, err)
	}
	if unionCacheCap > 0 {
		items, itemBytes, itemCount, exceeded, err = buildTenantV3ObligationsWithCacheCap(tenant, docs, tolerant, 0, unionCacheCap)
	} else {
		items, itemBytes, itemCount, exceeded, err = BuildTenantV3Obligations(tenant, docs, tolerant, 0)
	}
	if err != nil || exceeded {
		t.Fatalf("BuildTenantV3Obligations = (%d items, %d, %d, exceeded=%v, err=%v)", len(items), itemBytes, itemCount, exceeded, err)
	}
	var actualBytes int64
	for _, it := range items {
		actualBytes += int64(len(it))
	}
	if mBytes != actualBytes || mCount != int64(len(items)) || itemBytes != actualBytes || itemCount != int64(len(items)) {
		t.Fatalf("parity mismatch: measure=(%d,%d), build=(%d,%d), actual=(%d,%d)",
			mBytes, mCount, itemBytes, itemCount, actualBytes, len(items))
	}
	return items, itemBytes, itemCount
}

func TestV3Obligations_FixedTemplateAndSemantics(t *testing.T) {
	emptyRaw, err := encode(V3RoleObligation{
		ResourceType: "",
		Read:         V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: []string{}}},
		Write:        V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: []string{}}},
		TenantID:     "",
		Role:         "",
	})
	if err != nil {
		t.Fatalf("encode empty V3RoleObligation: %v", err)
	}
	wantEmpty := v3OblFixedTemplateBytes + 2 + 5 + 5 + 2 + 2
	if int64(len(emptyRaw)) != wantEmpty {
		t.Fatalf("empty V3RoleObligation len = %d, want %d (%s)", len(emptyRaw), wantEmpty, string(emptyRaw))
	}

	// Wildcard-only tenant emits synthetic "all" item.
	wildOnlyDoc := mustEncodeObs(t, []Obligation{{
		ID:                   "11111111-1111-4111-8111-111111111111",
		Domain:               "d1",
		Component:            "c",
		ResourceType:         "ALL",
		Roles:                []string{"B_ROLE", "A_ROLE"},
		FieldPolicyOperation: "READ",
		FieldPolicyType:      "WHITELIST",
		Fields:               []string{"z", "a"},
	}})
	items, _, _ := assertV3Parity(t, "t1", [][]byte{wildOnlyDoc}, false, 0)
	if len(items) != 2 {
		t.Fatalf("wildcard-only items = %d, want 2", len(items))
	}
	var first V3RoleObligation
	if err := json.Unmarshal(items[0], &first); err != nil {
		t.Fatalf("unmarshal first: %v", err)
	}
	if first.Role != "A_ROLE" || first.ResourceType != "all" || first.Read.Whitelist.FullAccess || !slices.Equal(first.Read.Whitelist.Fields, []string{"a", "z"}) || first.Write.Whitelist.FullAccess || len(first.Write.Whitelist.Fields) != 0 {
		t.Errorf("first wildcard-only item = %+v", first)
	}

	// Concrete RT folding picks lexicographically smallest spelling ("Order" < "order"),
	// ALL expands to READ+WRITE, FULL_ACCESS dominates WHITELIST and clears fields,
	// wildcard "all" merges into every concrete RT.
	doc1 := mustEncodeObs(t, []Obligation{
		{
			ID: "11111111-1111-4111-8111-111111111111", Domain: "d1", Component: "c",
			ResourceType: "order", Roles: []string{"R1"},
			FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"b", "a"},
		},
		{
			ID: "22222222-2222-4222-8222-222222222222", Domain: "d1", Component: "c",
			ResourceType: "Order", Roles: []string{"R1"},
			FieldPolicyOperation: "ALL", FieldPolicyType: "WHITELIST", Fields: []string{"c", "a"},
		},
		{
			ID: "33333333-3333-4333-8333-333333333333", Domain: "d1", Component: "c",
			ResourceType: "Invoice", Roles: []string{"R2"},
			FieldPolicyOperation: "WRITE", FieldPolicyType: "FULL_ACCESS", Fields: []string{},
		},
	})
	doc2 := mustEncodeObs(t, []Obligation{
		{
			ID: "44444444-4444-4444-8444-444444444444", Domain: "d2", Component: "c",
			ResourceType: "all", Roles: []string{"R1", "R2"},
			FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{},
		},
	})
	items, _, _ = assertV3Parity(t, "tenant-x", [][]byte{doc1, doc2}, false, 0)
	if len(items) != 6 {
		t.Fatalf("merged items = %d, want 6 (2 roles x (2 concrete RTs + all))", len(items))
	}
	var decoded []V3RoleObligation
	for _, it := range items {
		var v V3RoleObligation
		if err := json.Unmarshal(it, &v); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		decoded = append(decoded, v)
	}
	// UTF-8 byte order: (R1, Invoice), (R1, Order), (R1, all), (R2, Invoice), (R2, Order), (R2, all).
	if decoded[0].Role != "R1" || decoded[0].ResourceType != "Invoice" || !decoded[0].Read.Whitelist.FullAccess || len(decoded[0].Read.Whitelist.Fields) != 0 {
		t.Errorf("decoded[0] = %+v, want R1 Invoice Read FullAccess with empty fields", decoded[0])
	}
	if decoded[1].Role != "R1" || decoded[1].ResourceType != "Order" || !decoded[1].Read.Whitelist.FullAccess || len(decoded[1].Read.Whitelist.Fields) != 0 || !slices.Equal(decoded[1].Write.Whitelist.Fields, []string{"a", "c"}) {
		t.Errorf("decoded[1] = %+v, want R1 Order Read FullAccess and Write [a c]", decoded[1])
	}
	if decoded[2].Role != "R1" || decoded[2].ResourceType != "all" || !decoded[2].Read.Whitelist.FullAccess || len(decoded[2].Write.Whitelist.Fields) != 0 {
		t.Errorf("decoded[2] = %+v, want R1 all Read FullAccess and empty Write", decoded[2])
	}
	if decoded[3].Role != "R2" || decoded[3].ResourceType != "Invoice" || !decoded[3].Read.Whitelist.FullAccess || !decoded[3].Write.Whitelist.FullAccess {
		t.Errorf("decoded[3] = %+v, want R2 Invoice Read+Write FullAccess", decoded[3])
	}
	if decoded[4].Role != "R2" || decoded[4].ResourceType != "Order" || !decoded[4].Read.Whitelist.FullAccess || decoded[4].Write.Whitelist.FullAccess {
		t.Errorf("decoded[4] = %+v, want R2 Order Read+Write FullAccess", decoded[4])
	}
	if decoded[5].Role != "R2" || decoded[5].ResourceType != "all" || !decoded[5].Read.Whitelist.FullAccess || decoded[5].Write.Whitelist.FullAccess {
		t.Errorf("decoded[5] = %+v, want R2 all Read+Write FullAccess", decoded[5])
	}
	// Verify "all" sorts strictly in UTF-8 byte order between uppercase concrete RTs and lowercase concrete RTs > "all".
	doc3 := mustEncodeObs(t, []Obligation{{
		ID: "55555555-5555-4555-8555-555555555555", Domain: "d3", Component: "c",
		ResourceType: "zebra", Roles: []string{"R1"},
		FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"z"},
	}})
	itemsWithZebra, _, _ := assertV3Parity(t, "tenant-x", [][]byte{doc1, doc2, doc3}, false, 0)
	var r1RTs []string
	for _, it := range itemsWithZebra {
		var v V3RoleObligation
		if err := json.Unmarshal(it, &v); err != nil {
			t.Fatalf("unmarshal zebra: %v", err)
		}
		if v.Role == "R1" {
			r1RTs = append(r1RTs, v.ResourceType)
		}
	}
	if !slices.Equal(r1RTs, []string{"Invoice", "Order", "all", "zebra"}) {
		t.Errorf("R1 resourceType order = %v, want [Invoice Order all zebra]", r1RTs)
	}
}

func TestV3Obligations_WildcardAllAtStartOfOrder(t *testing.T) {
	// Every concrete resourceType sorts after "all" in UTF-8 byte order (allPos == 0).
	// R_OVR overrides rank-0 concrete RT "billing"; R_WILD has only wildcard obligations.
	doc := mustEncodeObs(t, []Obligation{
		{
			ID: "10000000-0000-4000-8000-000000000001", Domain: "d1", Component: "c",
			ResourceType: "all", Roles: []string{"R_OVR", "R_WILD"},
			FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"common"},
		},
		{
			ID: "10000000-0000-4000-8000-000000000002", Domain: "d1", Component: "c",
			ResourceType: "billing", Roles: []string{"R_OVR"},
			FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"bill"},
		},
		{
			ID: "10000000-0000-4000-8000-000000000003", Domain: "d1", Component: "c",
			ResourceType: "zebra", Roles: []string{"R_ZEBRA"},
			FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"z"},
		},
	})
	items, _, _ := assertV3Parity(t, "tenant-all-first", [][]byte{doc}, false, 0)
	if len(items) != 7 {
		t.Fatalf("items count = %d, want 7 (R_OVR: 3, R_WILD: 3, R_ZEBRA: 1)", len(items))
	}
	var ovrRTs, wildRTs []string
	var ovrBillingFields []string
	for _, raw := range items {
		var v V3RoleObligation
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		switch v.Role {
		case "R_OVR":
			ovrRTs = append(ovrRTs, v.ResourceType)
			if v.ResourceType == "billing" {
				ovrBillingFields = v.Read.Whitelist.Fields
			}
		case "R_WILD":
			wildRTs = append(wildRTs, v.ResourceType)
		}
	}
	wantOrder := []string{"all", "billing", "zebra"}
	if !slices.Equal(ovrRTs, wantOrder) {
		t.Errorf("R_OVR resourceType order = %v, want %v", ovrRTs, wantOrder)
	}
	if !slices.Equal(wildRTs, wantOrder) {
		t.Errorf("R_WILD resourceType order = %v, want %v", wildRTs, wantOrder)
	}
	if !slices.Equal(ovrBillingFields, []string{"bill", "common"}) {
		t.Errorf("R_OVR billing read fields = %v, want [bill common]", ovrBillingFields)
	}
}

func TestV3Obligations_TolerantVsStrictOnMixedValidity(t *testing.T) {
	mixed := []byte(`[
		{"resourceType":"Order","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["a","b"]},
		{"resourceType":"Order","roles":[],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["c"]},
		"bad-element",
		{"resourceType":"Invoice","roles":["R2"],"fieldPolicyOperation":"BAD_OP","fieldPolicyType":"FULL_ACCESS"},
		{"resourceType":"Invoice","roles":["R2"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"WHITELIST","fields":["x"]}
	]`)
	notArray := []byte(`{"not":"an array"}`)

	if _, _, _, err := MeasureTenantV3Obligations("t", [][]byte{mixed}, false, nil); err == nil {
		t.Error("strict MeasureTenantV3Obligations on mixed validity = nil error, want error")
	}
	if _, _, _, _, err := BuildTenantV3Obligations("t", [][]byte{mixed}, false, 0); err == nil {
		t.Error("strict BuildTenantV3Obligations on mixed validity = nil error, want error")
	}

	items, _, _ := assertV3Parity(t, "t", [][]byte{mixed, notArray}, true, 0)
	if len(items) != 2 {
		t.Fatalf("tolerant mixed items = %d, want 2 valid items", len(items))
	}
}

func TestV3Obligations_HeavySetScenariosAndNonAliasing(t *testing.T) {
	// Construct 3 overlapping heavy sets H0, H1, H2 (each > 200 fields, reused
	// across enough roles to exceed heavyWeightThreshold = 65536).
	makeFields := func(prefix string, start, count int) []string {
		out := make([]string, count)
		for i := range count {
			out[i] = fmt.Sprintf("%s_%04d", prefix, start+i)
		}
		return out
	}
	sharedAll := makeFields("sh", 0, 120)
	h0 := append(slices.Clone(sharedAll[:80]), makeFields("u0", 0, 140)...)
	h1 := append(slices.Clone(sharedAll[40:120]), makeFields("u1", 0, 140)...)
	h2 := append(slices.Clone(sharedAll[20:100]), makeFields("u2", 0, 140)...)
	// Light set overlapping unique h0, sharedAll, and disjoint fields.
	lightWild := append([]string{"u0_0000", "u0_0001", "sh_0050", "sh_0090"}, makeFields("lw", 0, 10)...)
	lightConc1 := []string{"u0_0000", "u1_0000", "sh_0050", "sh_0110", "lw_0000", "c_only_1"}
	lightConc2 := []string{"u2_0000", "sh_0050", "c_only_1", "c_only_2"}

	// 320 roles guarantees each 220-field set has weight 220 * 320 = 70,400 >= 65536.
	roles := make([]string, 320)
	for i := range roles {
		roles[i] = fmt.Sprintf("R_%04d", i)
	}

	obs := []Obligation{
		// Wildcard READ: H0 + H1 + lightWild; Wildcard WRITE: H1 + H2 + lightWild.
		{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: h0},
		{ID: "2", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "ALL", FieldPolicyType: "WHITELIST", Fields: h1},
		{ID: "3", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: h2},
		{ID: "4", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "ALL", FieldPolicyType: "WHITELIST", Fields: lightWild},
		// Concrete exceptions alternating [H0,H1,H2] and light combinations on R_0000 and R_0001.
		{ID: "5", Domain: "d", Component: "c", ResourceType: "RT_A", Roles: []string{"R_0000", "R_0001"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: h2},
		{ID: "6", Domain: "d", Component: "c", ResourceType: "RT_A", Roles: []string{"R_0000"}, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: h0},
		{ID: "7", Domain: "d", Component: "c", ResourceType: "RT_B", Roles: []string{"R_0000"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: lightConc1},
		{ID: "8", Domain: "d", Component: "c", ResourceType: "RT_B", Roles: []string{"R_0000"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: lightConc2},
		{ID: "9", Domain: "d", Component: "c", ResourceType: "RT_C", Roles: []string{"R_0001"}, FieldPolicyOperation: "ALL", FieldPolicyType: "WHITELIST", Fields: lightConc1},
	}
	doc := mustEncodeObs(t, obs)

	// Run with normal cache cap AND with saturated unionBitsCache (cap = 1 byte)
	// to prove non-aliasing across roleWildReadScratch, roleWildWriteScratch,
	// and itemScratchBits.
	assertV3Parity(t, "tenant-h", [][]byte{doc}, false, 0)
	_, exactBytes, _ := assertV3Parity(t, "tenant-h", [][]byte{doc}, false, 1)

	// Exact R13 boundary check: maxBytes == exactBytes succeeds, maxBytes == exactBytes - 1 exceeds.
	_, gotBytes, _, exceeded, err := BuildTenantV3Obligations("tenant-h", [][]byte{doc}, false, exactBytes)
	if err != nil || exceeded || gotBytes != exactBytes {
		t.Fatalf("BuildTenantV3Obligations(exactBytes) = (%d, exceeded=%v, err=%v), want (%d, false, nil)", gotBytes, exceeded, err, exactBytes)
	}
	items, _, _, exceeded, err := BuildTenantV3Obligations("tenant-h", [][]byte{doc}, false, exactBytes-1)
	if err != nil || !exceeded || items != nil {
		t.Fatalf("BuildTenantV3Obligations(exactBytes-1) = (len=%d, exceeded=%v, err=%v), want (nil, true, nil)", len(items), exceeded, err)
	}
}

func TestV3Obligations_ColdHeavyCacheMissAndSingletonWildLight(t *testing.T) {
	// Cold heavySlotLenCache miss on wildcard-only heavy union (k == 0), plus
	// singleton wildLight with 0 and 1 concrete exception.
	fieldsA := make([]string, 250)
	fieldsB := make([]string, 250)
	for i := range 250 {
		fieldsA[i] = fmt.Sprintf("f_%04d", i)
		fieldsB[i] = fmt.Sprintf("f_%04d", i+100)
	}
	roles := make([]string, 300)
	for i := range roles {
		roles[i] = fmt.Sprintf("role_%04d", i)
	}
	obs := []Obligation{
		{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fieldsA},
		{ID: "2", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fieldsB},
		{ID: "3", Domain: "d", Component: "c", ResourceType: "all", Roles: roles[:2], FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"w1", "w2"}},
		{ID: "4", Domain: "d", Component: "c", ResourceType: "Order", Roles: []string{"role_0001"}, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"w2", "w3"}},
	}
	assertV3Parity(t, "t", [][]byte{mustEncodeObs(t, obs)}, false, 0)
}

func TestV3Obligations_ScaleAndBounds(t *testing.T) {
	t.Run("early role cardinality bound aborts without OOM", func(t *testing.T) {
		// 200,000 roles in 1 obligation -> > 24 MiB even with 1 minimal item per role.
		roles := make([]string, 200000)
		for i := range roles {
			roles[i] = fmt.Sprintf("r%06d", i)
		}
		doc := mustEncodeObs(t, []Obligation{{
			ID: "1", Domain: "d", Component: "c", ResourceType: "Order",
			Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{},
		}})
		_, _, exceeded, err := MeasureTenantV3Obligations("t", [][]byte{doc}, true, func(b, _ int64) bool {
			return b > 24<<20
		})
		if err != nil || !exceeded {
			t.Fatalf("MeasureTenantV3Obligations(200k roles) = (exceeded=%v, err=%v), want (true, nil)", exceeded, err)
		}
		items, _, _, exceeded, err := BuildTenantV3Obligations("t", [][]byte{doc}, true, 24<<20)
		if err != nil || !exceeded || items != nil {
			t.Fatalf("BuildTenantV3Obligations(200k roles) = (len=%d, exceeded=%v, err=%v), want (nil, true, nil)", len(items), exceeded, err)
		}
	})

	t.Run("large uninterned single-role field set stays map-free", func(t *testing.T) {
		fields := make([]string, 100000)
		for i := range fields {
			fields[i] = fmt.Sprintf("f%06d", i)
		}
		doc := mustEncodeObs(t, []Obligation{{
			ID: "1", Domain: "d", Component: "c", ResourceType: "Order",
			Roles: []string{"ONLY_ROLE"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fields,
		}})
		assertV3Parity(t, "t", [][]byte{doc}, false, 0)
	})

	t.Run("R17 wildcard expansion O(1) per role and BuildTenantV3Obligations abort", func(t *testing.T) {
		// 5,000 wildcard roles x 2,000 concrete RTs = 10,000,000 items (~1.5 GiB).
		// MeasureTenantV3Obligations(..., nil) finishes quickly via O(1) arithmetic;
		// BuildTenantV3Obligations(..., 24 MiB) aborts safely with items == nil.
		roles := make([]string, 5000)
		for i := range roles {
			roles[i] = fmt.Sprintf("r%04d", i)
		}
		obs := make([]Obligation, 0, 2001)
		obs = append(obs, Obligation{
			ID: "w", Domain: "d", Component: "c", ResourceType: "all",
			Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"id", "name"},
		})
		for i := range 2000 {
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("c%d", i), Domain: "d", Component: "c", ResourceType: fmt.Sprintf("RT_%04d", i),
				Roles: []string{"r_extra"}, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{},
			})
		}
		doc := mustEncodeObs(t, obs)
		b, c, exceeded, err := MeasureTenantV3Obligations("t", [][]byte{doc}, true, nil)
		if err != nil || exceeded {
			t.Fatalf("MeasureTenantV3Obligations(R17) = (%d, %d, %v, %v)", b, c, exceeded, err)
		}
		wantCount := int64(5000*(2000+1) + 2000)
		if c != wantCount || b < 1<<30 {
			t.Fatalf("R17 measure = (%d bytes, %d items), want >= 1 GiB and %d items", b, c, wantCount)
		}
		items, _, _, bExceeded, err := BuildTenantV3Obligations("t", [][]byte{doc}, true, 24<<20)
		if err != nil || !bExceeded || items != nil {
			t.Fatalf("BuildTenantV3Obligations(R17, 24 MiB) = (len=%d, exceeded=%v, err=%v), want (nil, true, nil)", len(items), bExceeded, err)
		}
	})

	t.Run("50000 roles sharing heavy wildcards and singleton light set", func(t *testing.T) {
		roles := make([]string, 50000)
		for i := range roles {
			roles[i] = fmt.Sprintf("role_%05d", i)
		}
		f1 := make([]string, 200)
		f2 := make([]string, 200)
		for i := range 200 {
			f1[i] = fmt.Sprintf("fld_%04d", i)
			f2[i] = fmt.Sprintf("fld_%04d", i+50)
		}
		doc := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: f1},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: f2},
			{ID: "3", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"fld_0100", "extra_light"}},
		})
		b, c, exceeded, err := MeasureTenantV3Obligations("t", [][]byte{doc}, true, nil)
		if err != nil || exceeded || c != 50000 || b <= 0 {
			t.Fatalf("MeasureTenantV3Obligations(50k roles) = (%d, %d, %v, %v)", b, c, exceeded, err)
		}
	})

	t.Run("long common prefix fields shared by 50000 roles", func(t *testing.T) {
		prefix := strings.Repeat("a", 1<<18) // 256 KiB prefix
		fA := prefix + "1"
		fB := prefix + "2"
		roles := make([]string, 50000)
		for i := range roles {
			roles[i] = fmt.Sprintf("r_%05d", i)
		}
		doc := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{fA}},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{fB}},
		})
		b, c, exceeded, err := MeasureTenantV3Obligations("t", [][]byte{doc}, true, nil)
		if err != nil || exceeded || c != 50000 || b <= 0 {
			t.Fatalf("MeasureTenantV3Obligations(long-prefix) = (%d, %d, %v, %v)", b, c, exceeded, err)
		}
	})

	t.Run("masked wildcard skips prepareWildOp across 50000 roles and partial mask keeps parity", func(t *testing.T) {
		roles := make([]string, 50000)
		for i := range roles {
			roles[i] = fmt.Sprintf("mr_%05d", i)
		}
		f1 := make([]string, 150)
		f2 := make([]string, 150)
		for i := range 150 {
			f1[i] = fmt.Sprintf("wf1_%03d", i)
			f2[i] = fmt.Sprintf("wf2_%03d", i)
		}
		// 100% masked: every role has READ FULL_ACCESS on the tenant's sole concrete RT.
		maskedDoc := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: f1},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: f2},
			{ID: "3", Domain: "d", Component: "c", ResourceType: "OnlyRT", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{}},
		})
		b, c, exceeded, err := MeasureTenantV3Obligations("t", [][]byte{maskedDoc}, true, nil)
		if err != nil || exceeded || c != 100000 || b <= 0 {
			t.Fatalf("MeasureTenantV3Obligations(50k masked) = (%d, %d, %v, %v)", b, c, exceeded, err)
		}
		// Exact parity on smaller masked set + partially masked set (2 concrete RTs: RT1 FULL_ACCESS, RT2 WHITELIST).
		smallMasked := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{"R1", "R2"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a", "b"}},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{"R1", "R2"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"b", "c"}},
			{ID: "3", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1", "R2"}, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{}},
		})
		assertV3Parity(t, "t", [][]byte{smallMasked}, false, 0)

		partialMasked := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"w1", "w2"}},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{}},
			{ID: "3", Domain: "d", Component: "c", ResourceType: "RT2", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"c2"}},
		})
		items, _, _ := assertV3Parity(t, "t", [][]byte{partialMasked}, false, 0)
		if len(items) != 3 {
			t.Fatalf("partialMasked items = %d, want 3 (RT1, RT2, all)", len(items))
		}
		var rt2 V3RoleObligation
		if err := json.Unmarshal(items[1], &rt2); err != nil {
			t.Fatalf("unmarshal rt2: %v", err)
		}
		if rt2.Read.Whitelist.FullAccess || !slices.Equal(rt2.Read.Whitelist.Fields, []string{"c2", "w1", "w2"}) {
			t.Errorf("rt2 READ whitelist = %+v, want [c2 w1 w2]", rt2.Read.Whitelist)
		}
	})

	t.Run("many wildcard sets across many concrete RTs stay linear and exact", func(t *testing.T) {
		obs := make([]Obligation, 0, 4000)
		for i := range 2000 {
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("w%d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST",
				Fields: []string{fmt.Sprintf("wf_%04d", i)},
			})
		}
		for i := range 2000 {
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("c%d", i), Domain: "d", Component: "c", ResourceType: fmt.Sprintf("RT_%04d", i),
				Roles: []string{"R1"}, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST",
				Fields: []string{fmt.Sprintf("cf_%04d", i)},
			})
		}
		doc := mustEncodeObs(t, obs)
		b, c, exceeded, err := MeasureTenantV3Obligations("t", [][]byte{doc}, true, nil)
		if err != nil || exceeded || c != 2001 || b <= 0 {
			t.Fatalf("MeasureTenantV3Obligations(2k wild x 2k conc) = (%d, %d, %v, %v)", b, c, exceeded, err)
		}

		// Concrete-only role (len(wildOp) == 0) with 2 distinct concrete sets on 2 RTs
		// must intern BOTH sets (multiSetRefs >= 2) and keep exact parity.
		concOnlyDoc := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a", "b"}},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"b", "c"}},
			{ID: "3", Domain: "d", Component: "c", ResourceType: "RT2", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a", "b"}},
			{ID: "4", Domain: "d", Component: "c", ResourceType: "RT2", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"b", "c"}},
		})
		p, exc, err := buildV3ObligationsPlan("t", [][]byte{concOnlyDoc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err != nil || exc {
			t.Fatalf("buildV3ObligationsPlan(concOnly) = (exc=%v, err=%v)", exc, err)
		}
		for sid, fs := range p.fieldSets {
			if len(fs.fieldIDs) == 0 {
				t.Errorf("concrete-only fieldSet %d was not interned despite multiSetRefs >= 2", sid)
			}
		}
		assertV3Parity(t, "t", [][]byte{concOnlyDoc}, false, 0)

		// Duplicate concrete obligations with same setID on one (role, rt) + subset vs disjoint concrete sets:
		// w1 appears alone on RT1 (subset of wild) and combined once on RT2 (multiSetRefs == 1);
		// c1 appears duplicated on RT2 only (deduped before counting -> multiSetRefs == 1).
		// Neither set may be spuriously interned.
		dupAndSubsetDoc := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"w1"}},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"w1"}},
			{ID: "3", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"w1"}},
			{ID: "4", Domain: "d", Component: "c", ResourceType: "RT2", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"c1"}},
			{ID: "5", Domain: "d", Component: "c", ResourceType: "RT2", Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"c1"}},
		})
		pDup, excDup, errDup := buildV3ObligationsPlan("t", [][]byte{dupAndSubsetDoc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errDup != nil || excDup {
			t.Fatalf("buildV3ObligationsPlan(dupAndSubset) = (exc=%v, err=%v)", excDup, errDup)
		}
		for sid, fs := range pDup.fieldSets {
			if len(fs.fieldIDs) != 0 {
				t.Errorf("dupAndSubset fieldSet %d (%v) was spuriously interned (inflated multiSetRefs)", sid, fs.fields)
			}
		}
		assertV3Parity(t, "t", [][]byte{dupAndSubsetDoc}, false, 0)
	})

	t.Run("streaming roles early abort bounds roleTable and skips malformed atomically", func(t *testing.T) {
		roles := make([]string, 50000)
		for i := range roles {
			roles[i] = fmt.Sprintf("r%05d", i)
		}
		doc := mustEncodeObs(t, []Obligation{{
			ID: "1", Domain: "d", Component: "c", ResourceType: "Order",
			Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{},
		}})
		const bound int64 = 1 << 20
		var stoppedAtRoles int64
		_, exceeded, err := buildV3ObligationsPlan("t", [][]byte{doc}, true, func(itemBytes, itemCount int64) bool {
			if itemBytes > bound {
				stoppedAtRoles = itemCount
				return true
			}
			return false
		}, bound, v3MaxUnionBitsCacheBytes)
		if err != nil || !exceeded {
			t.Fatalf("buildV3ObligationsPlan(50k roles, 1 MiB) = (exceeded=%v, err=%v), want (true, nil)", exceeded, err)
		}
		if stoppedAtRoles <= 0 || stoppedAtRoles >= 20000 {
			t.Errorf("early abort stopped at %d roles, want bounded near 1 MiB / minItemBytes (<< 50000)", stoppedAtRoles)
		}

		// zero-alloc token validation means 200,000 roles vs 50,000 roles at the same 1 MiB
		// bound performs near-identical allocations (no per-role json.Unmarshal on trailing 150k roles).
		roles200k := make([]string, 200000)
		for i := range roles200k {
			roles200k[i] = fmt.Sprintf("r%06d", i)
		}
		doc200k := mustEncodeObs(t, []Obligation{{
			ID: "1", Domain: "d", Component: "c", ResourceType: "Order",
			Roles: roles200k, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{},
		}})
		allocs50k := testing.AllocsPerRun(2, func() {
			_, _, _ = buildV3ObligationsPlan("t", [][]byte{doc}, true, nil, bound, v3MaxUnionBitsCacheBytes)
		})
		allocs200k := testing.AllocsPerRun(2, func() {
			_, _, _ = buildV3ObligationsPlan("t", [][]byte{doc200k}, true, nil, bound, v3MaxUnionBitsCacheBytes)
		})
		if diff := allocs200k - allocs50k; diff > 200 {
			t.Errorf("200k-role vs 50k-role abort allocs grew by %.0f (200k=%.0f vs 50k=%.0f), want near 0",
				diff, allocs200k, allocs50k)
		}

		// Malformed roles array ["R1", "R2", 123] must be skipped atomically without polluting roleTable/events,
		// and duplicate roles ["OK1", "OK1", "OK2"] must deduplicate cleanly.
		mixed := []byte(`[
			{"id":"1","domain":"d","component":"c","resourceType":"Order","roles":["R1","R2",123],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"},
			{"id":"2","domain":"d","component":"c","resourceType":"Order","roles":["OK1","OK1","OK2"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["id"]}
		]`)
		items, _, _ := assertV3Parity(t, "t", [][]byte{mixed}, true, 0)
		if len(items) != 2 {
			t.Fatalf("mixed tolerant items = %d, want 2 (OK1, OK2 only)", len(items))
		}
		for _, raw := range items {
			if strings.Contains(string(raw), `"R1"`) || strings.Contains(string(raw), `"R2"`) {
				t.Errorf("malformed element leaked role into output: %s", string(raw))
			}
		}
	})

	t.Run("masked concrete heavy set excluded from heavy-overlap prep", func(t *testing.T) {
		roles := make([]string, 50000)
		for i := range roles {
			roles[i] = fmt.Sprintf("pm_%05d", i)
		}
		bigWild := make([]string, 20000)
		for i := range bigWild {
			bigWild[i] = fmt.Sprintf("bw_%05d", i)
		}
		// Concrete ALL whitelist on RT1 is paired with a second WRITE whitelist on RT1 so WRITE has
		// combinedLen == 2 -> multiSetRefs == 50,000 and weight 8*50,000 = 400,000 >= 65,536 (genuinely heavy!),
		// while RT1 also has READ FULL_ACCESS and RT2 keeps wildcard READ active. concReadHasHeavy must remain false.
		allFields := []string{"bw_00000", "bw_00001", "bw_00002", "bw_00003", "bw_00004", "bw_00005", "bw_00006", "bw_00007"}
		doc := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: bigWild},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "RT1", Roles: roles, FieldPolicyOperation: "ALL", FieldPolicyType: "WHITELIST", Fields: allFields},
			{ID: "2b", Domain: "d", Component: "c", ResourceType: "RT1", Roles: roles, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"w_pair"}},
			{ID: "3", Domain: "d", Component: "c", ResourceType: "RT1", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{}},
			{ID: "4", Domain: "d", Component: "c", ResourceType: "RT2", Roles: []string{"other"}, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{}},
		})
		pBig, excBig, errBig := buildV3ObligationsPlan("t", [][]byte{doc}, true, nil, 0, v3MaxUnionBitsCacheBytes)
		if errBig != nil || excBig || len(pBig.heavySetIDs) == 0 {
			t.Fatalf("plan = (heavy=%d, exc=%v, err=%v), want >= 1 heavy set", len(pBig.heavySetIDs), excBig, errBig)
		}
		b, c, exceeded, err := pBig.measure(nil)
		if err != nil || exceeded || c != 150001 || b <= 0 {
			t.Fatalf("50k partial-mask = (%d, %d, %v, %v)", b, c, exceeded, err)
		}
		// Exact parity on masked & unmasked (negative control) variants where the wildcard READ set
		// stays LIGHT (1 role -> weight 600 < 65,536) while the concrete ALL set IS HEAVY
		// (200 fields x 500 roles = 100,000 >= 65,536, with paired WRITE set so multiSetRefs >= 2).
		ctrlRoles := roles[:500]
		ctrlAllFields := make([]string, 200)
		for i := range 200 {
			ctrlAllFields[i] = fmt.Sprintf("bw_%05d", i)
		}
		ctrlAllFields[199] = "extra_ctrl"
		smallMasked := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: ctrlRoles[:1], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: bigWild[:300]},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "RT1", Roles: ctrlRoles, FieldPolicyOperation: "ALL", FieldPolicyType: "WHITELIST", Fields: ctrlAllFields},
			{ID: "2b", Domain: "d", Component: "c", ResourceType: "RT1", Roles: ctrlRoles, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"w_pair"}},
			{ID: "3", Domain: "d", Component: "c", ResourceType: "RT1", Roles: ctrlRoles, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{}},
			{ID: "4", Domain: "d", Component: "c", ResourceType: "RT2", Roles: []string{"other"}, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{}},
		})
		pm, _, _ := buildV3ObligationsPlan("t", [][]byte{smallMasked}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if len(pm.heavySetIDs) != 1 || pm.heavyIDBySet[0] != -1 || pm.heavyIDBySet[1] < 0 {
			t.Fatalf("smallMasked heavyIDs = %v, want wildSet light (-1) and allSet heavy (>=0)", pm.heavyIDBySet)
		}
		assertV3Parity(t, "t", [][]byte{smallMasked}, false, 0)

		smallUnmasked := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: ctrlRoles[:1], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: bigWild[:300]},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "RT1", Roles: ctrlRoles, FieldPolicyOperation: "ALL", FieldPolicyType: "WHITELIST", Fields: ctrlAllFields},
			{ID: "2b", Domain: "d", Component: "c", ResourceType: "RT1", Roles: ctrlRoles, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"w_pair"}},
			{ID: "4", Domain: "d", Component: "c", ResourceType: "RT2", Roles: []string{"other"}, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{}},
		})
		pu, _, _ := buildV3ObligationsPlan("t", [][]byte{smallUnmasked}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if len(pu.heavySetIDs) != 1 || pu.heavyIDBySet[0] != -1 || pu.heavyIDBySet[1] < 0 {
			t.Fatalf("smallUnmasked heavyIDs = %v, want wildSet light (-1) and allSet heavy (>=0)", pu.heavyIDBySet)
		}
		assertV3Parity(t, "t", [][]byte{smallUnmasked}, false, 0)
	})

	t.Run("wildcard heavy sets with sparse concrete WRITE exceptions stay O(1)", func(t *testing.T) {
		// 10,000 distinct 8-field wildcard READ heavy sets (each referenced 10,000 times -> weight 80,000 >= 65,536)
		// + 10,000 concrete WRITE-only exceptions for 1 role.
		obs := make([]Obligation, 0, 20000)
		for i := range 10000 {
			flds := make([]string, 8)
			for j := range 8 {
				flds[j] = fmt.Sprintf("h%05d_%d", i, j)
			}
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("w%d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: flds,
			})
		}
		for i := range 10000 {
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("c%d", i), Domain: "d", Component: "c", ResourceType: fmt.Sprintf("RT_%05d", i),
				Roles: []string{"R1"}, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"wf"},
			})
		}
		doc := mustEncodeObs(t, obs)
		b, c, exceeded, err := MeasureTenantV3Obligations("t", [][]byte{doc}, true, nil)
		if err != nil || exceeded || c != 10001 || b <= 0 {
			t.Fatalf("10k x 10k = (%d, %d, %v, %v)", b, c, exceeded, err)
		}

		// Parity checks for concLight > 0 (aliasing wildHeavy) and concHeavyMinusWild > 0 (reusing activeHeavyBuf).
		roles := make([]string, 2000)
		for i := range roles {
			roles[i] = fmt.Sprintf("r_%04d", i)
		}
		fH1 := make([]string, 40)
		fH2 := make([]string, 40)
		for i := range 40 {
			fH1[i] = fmt.Sprintf("hf_%03d", i)
			fH2[i] = fmt.Sprintf("hf_%03d", i+20)
		}
		parityDoc := mustEncodeObs(t, []Obligation{
			{ID: "1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles[:5], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fH1},
			{ID: "2", Domain: "d", Component: "c", ResourceType: "RT1", Roles: roles[:5], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"hf_000", "conc_light_only"}},
			{ID: "3", Domain: "d", Component: "c", ResourceType: "RT2", Roles: roles[:5], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fH2},
			// Boost fH1 and fH2 above heavy threshold on unused roles.
			{ID: "4", Domain: "d", Component: "c", ResourceType: "RT1", Roles: roles[5:], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fH1},
			{ID: "5", Domain: "d", Component: "c", ResourceType: "RT2", Roles: roles[5:], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fH2},
		})
		assertV3Parity(t, "t", [][]byte{parityDoc}, false, 0)
	})

	t.Run("Venn atom compression, connected components, boundary masks, and >32k LUT", func(t *testing.T) {
		const nRoles = 16384
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("r%05d", i)
		}
		// Helper to partition roles by bit k of index.
		bitRoles := func(k int) []string {
			out := make([]string, 0, nRoles/2)
			for i := range nRoles {
				if (i>>uint(k))&1 != 0 {
					out = append(out, roles[i])
				}
			}
			return out
		}

		// Axis 1 (Codex attack): 2 wildcard sets sharing 50,000 fields + 14 disjoint 8-field sets.
		shared50k := make([]string, 50000)
		for i := range shared50k {
			shared50k[i] = fmt.Sprintf("s%05d", i)
		}
		obs1 := make([]Obligation, 0, 16)
		obs1 = append(obs1,
			Obligation{ID: "h0", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(shared50k), "u_h0")},
			Obligation{ID: "h1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(shared50k), "u_h1")},
		)
		for k := range 14 {
			flds := make([]string, 8)
			for j := range 8 {
				flds[j] = fmt.Sprintf("d%02d_%d", k, j)
			}
			obs1 = append(obs1, Obligation{
				ID: fmt.Sprintf("d%d", k), Domain: "d", Component: "c", ResourceType: "all",
				Roles: bitRoles(k), FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: flds,
			})
		}
		doc1 := mustEncodeObs(t, obs1)
		b1, c1, exc1, err1 := MeasureTenantV3Obligations("t", [][]byte{doc1}, true, nil)
		if err1 != nil || exc1 || c1 != nRoles || b1 <= 0 {
			t.Fatalf("Axis 1 (disjoint small heavy) = (%d, %d, %v, %v)", b1, c1, exc1, err1)
		}

		// Axis 2 (multi-component lazy unionBits): 2 large sets + 14 disjoint pairs sharing 1 field each.
		shared20k := shared50k[:20000]
		obs2 := make([]Obligation, 0, 30)
		obs2 = append(obs2,
			Obligation{ID: "h0", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(shared20k), "u0")},
			Obligation{ID: "h1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(shared20k), "u1")},
		)
		for k := range 14 {
			rk := bitRoles(k)
			fA := make([]string, 8)
			fB := make([]string, 8)
			fA[0] = fmt.Sprintf("pair_shared_%02d", k)
			fB[0] = fA[0]
			for j := 1; j < 8; j++ {
				fA[j] = fmt.Sprintf("pa_%02d_%d", k, j)
				fB[j] = fmt.Sprintf("pb_%02d_%d", k, j)
			}
			obs2 = append(obs2,
				Obligation{ID: fmt.Sprintf("pa%d", k), Domain: "d", Component: "c", ResourceType: "all", Roles: rk, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fA},
				Obligation{ID: fmt.Sprintf("pb%d", k), Domain: "d", Component: "c", ResourceType: "all", Roles: rk, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fB},
			)
		}
		doc2 := mustEncodeObs(t, obs2)
		b2, c2, exc2, err2 := MeasureTenantV3Obligations("t", [][]byte{doc2}, true, nil)
		if err2 != nil || exc2 || c2 != nRoles || b2 <= 0 {
			t.Fatalf("Axis 2 (multi-component) = (%d, %d, %v, %v)", b2, c2, exc2, err2)
		}

		// Axis 3 (single-component Venn atom compression): 14 sets each sharing 1 field with H0.
		obs3 := make([]Obligation, 0, 16)
		obs3 = append(obs3,
			Obligation{ID: "h0", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(shared20k), "u0")},
			Obligation{ID: "h1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(shared20k), "u1")},
		)
		for k := range 14 {
			flds := make([]string, 8)
			flds[0] = shared20k[k]
			for j := 1; j < 8; j++ {
				flds[j] = fmt.Sprintf("ov_%02d_%d", k, j)
			}
			obs3 = append(obs3, Obligation{
				ID: fmt.Sprintf("ov%d", k), Domain: "d", Component: "c", ResourceType: "all",
				Roles: bitRoles(k), FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: flds,
			})
		}
		doc3 := mustEncodeObs(t, obs3)
		b3, c3, exc3, err3 := MeasureTenantV3Obligations("t", [][]byte{doc3}, true, nil)
		if err3 != nil || exc3 || c3 != nRoles || b3 <= 0 {
			t.Fatalf("Axis 3 (single-component atom compression) = (%d, %d, %v, %v)", b3, c3, exc3, err3)
		}

		// Exact parity checks for Axes 1-3 regimes (zero-atom heavy sets, multi-component pairs,
		// and single-component atom compression) with smaller role count so Build runs fast.
		pRoles := roles[:64]
		pBitRoles := func(k int) []string {
			out := make([]string, 0, 32)
			for i := range 64 {
				if (i>>uint(k))&1 != 0 {
					out = append(out, pRoles[i])
				}
			}
			return out
		}
		pShared := shared50k[:2200] // 2200 * 32 = 70,400 >= 65,536 (heavy!)
		makeDisjoint := func(prefix string, n int) []string {
			out := make([]string, n)
			for i := range n {
				out[i] = fmt.Sprintf("%s_%04d", prefix, i)
			}
			return out
		}
		pAxis1Doc := mustEncodeObs(t, []Obligation{
			{ID: "h0", Domain: "d", Component: "c", ResourceType: "all", Roles: pRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(pShared), "u0")},
			{ID: "h1", Domain: "d", Component: "c", ResourceType: "all", Roles: pRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(pShared), "u1")},
			{ID: "z0", Domain: "d", Component: "c", ResourceType: "all", Roles: pBitRoles(0), FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: makeDisjoint("z0", 2200)},
			{ID: "z1", Domain: "d", Component: "c", ResourceType: "all", Roles: pBitRoles(1), FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: makeDisjoint("z1", 2200)},
		})
		pa1, _, _ := buildV3ObligationsPlan("t", [][]byte{pAxis1Doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		hasZeroAtom := false
		for _, comp := range pa1.heavyComp {
			if comp == -1 {
				hasZeroAtom = true
			}
		}
		if !hasZeroAtom || pa1.numComps != 1 {
			t.Fatalf("Axis 1 parity plan = (numComps=%d, hasZeroAtom=%v), want (1, true)", pa1.numComps, hasZeroAtom)
		}
		assertV3Parity(t, "t", [][]byte{pAxis1Doc}, false, 0)

		pAxis2Doc := mustEncodeObs(t, []Obligation{
			{ID: "h0", Domain: "d", Component: "c", ResourceType: "all", Roles: pRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(pShared), "u0")},
			{ID: "h1", Domain: "d", Component: "c", ResourceType: "all", Roles: pRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(pShared), "u1")},
			{ID: "p0a", Domain: "d", Component: "c", ResourceType: "all", Roles: pBitRoles(0), FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append([]string{"ps0"}, makeDisjoint("p0a", 2200)...)},
			{ID: "p0b", Domain: "d", Component: "c", ResourceType: "all", Roles: pBitRoles(0), FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append([]string{"ps0"}, makeDisjoint("p0b", 2200)...)},
			{ID: "p1a", Domain: "d", Component: "c", ResourceType: "all", Roles: pBitRoles(1), FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append([]string{"ps1"}, makeDisjoint("p1a", 2200)...)},
			{ID: "p1b", Domain: "d", Component: "c", ResourceType: "all", Roles: pBitRoles(1), FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append([]string{"ps1"}, makeDisjoint("p1b", 2200)...)},
		})
		pa2, _, _ := buildV3ObligationsPlan("t", [][]byte{pAxis2Doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if pa2.numComps != 3 {
			t.Fatalf("Axis 2 parity plan numComps = %d, want 3", pa2.numComps)
		}
		assertV3Parity(t, "t", [][]byte{pAxis2Doc}, false, 0)

		pAxis3Doc := mustEncodeObs(t, []Obligation{
			{ID: "h0", Domain: "d", Component: "c", ResourceType: "all", Roles: pRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(pShared), "u0")},
			{ID: "h1", Domain: "d", Component: "c", ResourceType: "all", Roles: pRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append(slices.Clone(pShared), "u1")},
			{ID: "ov0", Domain: "d", Component: "c", ResourceType: "all", Roles: pBitRoles(0), FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append([]string{pShared[0]}, makeDisjoint("ov0", 2200)...)},
			{ID: "ov1", Domain: "d", Component: "c", ResourceType: "all", Roles: pBitRoles(1), FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: append([]string{pShared[1]}, makeDisjoint("ov1", 2200)...)},
		})
		pa3, _, _ := buildV3ObligationsPlan("t", [][]byte{pAxis3Doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if pa3.numComps != 1 || pa3.numAtoms != 3 {
			t.Fatalf("Axis 3 parity plan = (numComps=%d, atoms=%d), want (1, 3)", pa3.numComps, pa3.numAtoms)
		}
		assertV3Parity(t, "t", [][]byte{pAxis3Doc}, false, 0)

		// Axis 4: multi-word component boundary masking (component 0 spans bits 0..69 across words 0..1;
		// component 1 starts at bit 70 inside word 1) + component 0 alone, component 1 alone, and both
		// + UNMASKED wildLight/concLight overlapping compressed multi-field atoms (sparse, dense, and resetOverlap).
		bmRoles := roles[:1000]
		comp0Sets := make([][]string, 13)
		atomID := 0
		for a := 0; a < 13 && atomID < 70; a++ {
			for b := a + 1; b < 13 && atomID < 70; b++ {
				// Put 2 fields per atom so multi-field atom aggregation is exercised.
				f1 := fmt.Sprintf("a%03d_1", atomID)
				f2 := fmt.Sprintf("a%03d_2", atomID)
				comp0Sets[a] = append(comp0Sets[a], f1, f2)
				comp0Sets[b] = append(comp0Sets[b], f1, f2)
				atomID++
			}
		}
		for a := range comp0Sets {
			for j := range 100 {
				comp0Sets[a] = append(comp0Sets[a], fmt.Sprintf("c0u_%02d_%03d", a, j))
			}
		}
		comp1A := make([]string, 0, 120)
		comp1B := make([]string, 0, 120)
		for j := range 20 {
			f := fmt.Sprintf("c1s_%02d", j)
			comp1A = append(comp1A, f)
			comp1B = append(comp1B, f)
		}
		for j := range 100 {
			comp1A = append(comp1A, fmt.Sprintf("c1ua_%03d", j))
			comp1B = append(comp1B, fmt.Sprintf("c1ub_%03d", j))
		}
		// Partition roles across component subsets while keeping every set >= 65,536 weight:
		// - bmRoles[0..299]: component 0 ONLY (and bmRoles[0..2] hold ONLY comp0Sets[0..1], leaving atoms
		//   between comp0Sets[2..12] and all of comp1 UNMASKED so unmaskedWildLightSharedSlots returns > 0!)
		// - bmRoles[300..599]: component 1 ONLY (c1a + c1b)
		// - bmRoles[600..999]: BOTH component 0 AND component 1 (all 13 comp0Sets + c1a + c1b)
		comp0FullRoles := append(slices.Clone(bmRoles[3:300]), bmRoles[600:]...)
		comp0AllRoles := append(slices.Clone(bmRoles[:300]), bmRoles[600:]...)
		comp1Roles := bmRoles[300:] // 700 roles x 120 fields = 84,000 >= 65,536
		var obs4 []Obligation
		for a := range comp0Sets {
			rList := comp0FullRoles
			if a < 2 {
				rList = comp0AllRoles
			}
			obs4 = append(obs4, Obligation{
				ID: fmt.Sprintf("c0_%d", a), Domain: "d", Component: "c", ResourceType: "all",
				Roles: rList, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: comp0Sets[a],
			})
		}
		obs4 = append(obs4,
			Obligation{ID: "c1a", Domain: "d", Component: "c", ResourceType: "all", Roles: comp1Roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: comp1A},
			Obligation{ID: "c1b", Domain: "d", Component: "c", ResourceType: "all", Roles: comp1Roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: comp1B},
			// Sparse wildLight on bmRoles[0] (only comp0Sets[0..1] active): a000_1 is masked, while
			// a025_1/a025_2 (comp0Sets[2] & [3]) and c1s_00/c1s_01 (comp1) are UNMASKED multi-field atoms!
			Obligation{ID: "wl0", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{bmRoles[0]}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a000_1", "a025_1", "a025_2", "c1s_00", "c1s_01", "wl_disjoint"}},
			// Distinct sparse wildLight on bmRoles[1] exercises resetOverlap() clearing atomOverlap from bmRoles[0].
			Obligation{ID: "wl1", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{bmRoles[1]}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a069_1", "wl1_disjoint"}},
			// Dense wildLight on bmRoles[2] hits >= p.words (2) UNMASKED atoms across both words.
			Obligation{ID: "wl2", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{bmRoles[2]}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a025_1", "a025_2", "a040_1", "a055_1", "a069_1", "c1s_00", "c1s_01"}},
			// Concrete exception adding concLight overlapping both masked and unmasked compressed atoms.
			Obligation{ID: "cl", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{bmRoles[0], bmRoles[2], bmRoles[300]}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a000_1", "a025_1", "c1s_05", "cl_new"}},
		)
		doc4 := mustEncodeObs(t, obs4)
		p4, exc4, err4 := buildV3ObligationsPlan("t", [][]byte{doc4}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err4 != nil || exc4 || p4.numComps < 2 || p4.numAtoms < 71 {
			t.Fatalf("Axis 4 plan = (numComps=%d, atoms=%d, exc=%v, err=%v), want >=2 comps & >=71 atoms",
				p4.numComps, p4.numAtoms, exc4, err4)
		}
		assertV3Parity(t, "t", [][]byte{doc4}, false, 0)

		// Axis 5: > 32,768 uniform-length atoms (36,000 atoms across 16 heavy sets)
		// uses a word-aligned uniform POPCNT run with zero nibble-LUT memory.
		const kHeavy = 16
		const targetAtoms = 36000
		heavyFlds := make([][]string, kHeavy)
		created := 0
		for mask := 3; mask < (1<<kHeavy) && created < targetAtoms; mask++ {
			if mask&(mask-1) == 0 {
				continue // skip popcount == 1
			}
			f := fmt.Sprintf("x%05d", created)
			for b := range kHeavy {
				if (mask>>uint(b))&1 != 0 {
					heavyFlds[b] = append(heavyFlds[b], f)
				}
			}
			created++
		}
		obs5 := make([]Obligation, 0, kHeavy)
		rSmall := roles[:25]
		for b := range kHeavy {
			obs5 = append(obs5, Obligation{
				ID: fmt.Sprintf("a5_%d", b), Domain: "d", Component: "c", ResourceType: "all",
				Roles: rSmall, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: heavyFlds[b],
			})
		}
		doc5 := mustEncodeObs(t, obs5)
		p5, exc5, err5 := buildV3ObligationsPlan("t", [][]byte{doc5}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err5 != nil || exc5 {
			t.Fatalf("Axis 5 plan = (exc=%v, err=%v)", exc5, err5)
		}
		if p5.numAtoms != targetAtoms || len(p5.compUniformRuns[0]) != 1 || len(p5.atomNibbleSum) != 0 {
			t.Fatalf("Axis 5 = (atoms=%d, uniformRuns=%d, lutLen=%d), want (%d, 1, 0)",
				p5.numAtoms, len(p5.compUniformRuns[0]), len(p5.atomNibbleSum), targetAtoms)
		}
		assertV3Parity(t, "t", [][]byte{doc5}, false, 0)
	})

	t.Run("builder skips field-set unions on masked concrete FULL_ACCESS RTs", func(t *testing.T) {
		obs := make([]Obligation, 0, 4000)
		for i := range 2000 {
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("w%d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST",
				Fields: []string{fmt.Sprintf("wf_%04d", i)},
			})
		}
		for i := range 2000 {
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("c%d", i), Domain: "d", Component: "c", ResourceType: fmt.Sprintf("RT_%04d", i),
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "FULL_ACCESS", Fields: []string{},
			})
		}
		doc := mustEncodeObs(t, obs)
		items, _, count := assertV3Parity(t, "t", [][]byte{doc}, false, 0)
		if count != 2001 || len(items) != 2001 {
			t.Fatalf("builder items = (%d, %d), want 2001", len(items), count)
		}
		var first V3RoleObligation
		if err := json.Unmarshal(items[0], &first); err != nil {
			t.Fatalf("unmarshal first item: %v", err)
		}
		if !first.Read.Whitelist.FullAccess || len(first.Read.Whitelist.Fields) != 0 {
			t.Errorf("first item READ = %+v, want fullAccess=true fields=[]", first.Read.Whitelist)
		}
	})
}

func TestV3Obligations_WildcardCacheAndUniformRuns(t *testing.T) {
	t.Run("heavy delta cache, overlapping component delta, per-op scratch, and cross-role reuse", func(t *testing.T) {
		// 1. Disjoint concrete heavy set over 20,000 wildcard READ heavy sets x 20,000 concrete RTs.
		const nWild = 20000
		const nConcRT = 20000
		base18 := make([]string, 18)
		for i := range 18 {
			base18[i] = fmt.Sprintf("f%02d", i)
		}
		conc4 := []string{"c0", "c1", "c2", "c3"}

		var wildSubsets [][]string
		var idx [8]int
		for i := range 8 {
			idx[i] = i
		}
		for len(wildSubsets) < nWild {
			sub := make([]string, 8)
			for i := range 8 {
				sub[i] = base18[idx[i]]
			}
			wildSubsets = append(wildSubsets, sub)
			// Next 8-combination of 18.
			pos := 7
			for pos >= 0 && idx[pos] == 18-8+pos {
				pos--
			}
			if pos < 0 {
				break
			}
			idx[pos]++
			for k := pos + 1; k < 8; k++ {
				idx[k] = idx[k-1] + 1
			}
		}

		obsDisj := make([]Obligation, 0, nWild+nConcRT)
		for i, sub := range wildSubsets {
			obsDisj = append(obsDisj, Obligation{
				ID: fmt.Sprintf("w%d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: sub,
			})
		}
		for i := range nConcRT {
			obsDisj = append(obsDisj, Obligation{
				ID: fmt.Sprintf("c%d", i), Domain: "d", Component: "c", ResourceType: fmt.Sprintf("RT_%05d", i),
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: conc4,
			})
		}
		docDisj := mustEncodeObs(t, obsDisj)
		pDisj, excDisj, errDisj := buildV3ObligationsPlan("t", [][]byte{docDisj}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errDisj != nil || excDisj {
			t.Fatalf("disjoint plan = (exc=%v, err=%v)", excDisj, errDisj)
		}
		if len(pDisj.heavySetIDs) != nWild+1 {
			t.Fatalf("disjoint heavy sets = %d, want %d", len(pDisj.heavySetIDs), nWild+1)
		}
		gotBytes, gotCount, excM, errM := pDisj.measure(nil)
		if errM != nil || excM || gotCount != nConcRT+1 {
			t.Fatalf("disjoint measure = (%d, %d, %v, %v), want count %d", gotBytes, gotCount, excM, errM, nConcRT+1)
		}
		all22 := slices.Concat(conc4, base18)
		slices.Sort(all22)
		sortedBase18 := slices.Clone(base18)
		slices.Sort(sortedBase18)
		var wantDisjBytes int64
		for i := range nConcRT {
			raw, _ := encode(V3RoleObligation{
				ResourceType: fmt.Sprintf("RT_%05d", i),
				Read:         V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: all22}},
				Write:        V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: []string{}}},
				TenantID:     "t",
				Role:         "R1",
			})
			wantDisjBytes += int64(len(raw))
		}
		rawAll, _ := encode(V3RoleObligation{
			ResourceType: "all",
			Read:         V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: sortedBase18}},
			Write:        V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: []string{}}},
			TenantID:     "t",
			Role:         "R1",
		})
		wantDisjBytes += int64(len(rawAll))
		if gotBytes != wantDisjBytes {
			t.Errorf("disjoint bytes = %d, want %d", gotBytes, wantDisjBytes)
		}

		// 2. Overlapping component 0 with len(wildSharedHeavy) > 256 on BOTH READ and WRITE
		// plus wildLight and concLight querying shared atoms simultaneously (exercises
		// computeCompSharedSlotsFromBase and dedicated READ/WRITE itemScratchBits).
		const nOvWild = 300
		const nOvRT = 2000
		ovPool := make([]string, 20)
		for i := range 20 {
			ovPool[i] = fmt.Sprintf("ov%02d", i)
		}
		obsOv := make([]Obligation, 0, nOvWild*2+nOvRT*2+8)
		for i := range nOvWild {
			// Pick 8 fields from ovPool[0..15] so all 300 wildcard sets overlap in component 0.
			rFields := make([]string, 8)
			wFields := make([]string, 8)
			for k := range 8 {
				rFields[k] = ovPool[(i+k)%16]
				wFields[k] = ovPool[(i+k+3)%16]
			}
			// Add 35 unique fields per set so weight = (8+35) * 2001 = 86,043 >= 65,536.
			for u := range 35 {
				rFields = append(rFields, fmt.Sprintf("ru_%03d_%02d", i, u))
				wFields = append(wFields, fmt.Sprintf("wu_%03d_%02d", i, u))
			}
			obsOv = append(obsOv,
				Obligation{ID: fmt.Sprintf("wr%d", i), Domain: "d", Component: "c", ResourceType: "all",
					Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: rFields},
				Obligation{ID: fmt.Sprintf("ww%d", i), Domain: "d", Component: "c", ResourceType: "all",
					Roles: []string{"R1"}, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: wFields},
			)
		}
		// Add 4 concrete overlapping heavy sets (sharing ovPool[0..15] and ovPool[16..19]) across 2,000 RTs.
		concOvR := [][]string{
			append([]string{"ov00", "ov16", "ov17"}, func() []string {
				s := make([]string, 140)
				for k := range s {
					s[k] = fmt.Sprintf("cr0_%03d", k)
				}
				return s
			}()...),
			append([]string{"ov01", "ov17", "ov18"}, func() []string {
				s := make([]string, 140)
				for k := range s {
					s[k] = fmt.Sprintf("cr1_%03d", k)
				}
				return s
			}()...),
		}
		concOvW := [][]string{
			append([]string{"ov02", "ov18", "ov19"}, func() []string {
				s := make([]string, 140)
				for k := range s {
					s[k] = fmt.Sprintf("cw0_%03d", k)
				}
				return s
			}()...),
			append([]string{"ov03", "ov16", "ov19"}, func() []string {
				s := make([]string, 140)
				for k := range s {
					s[k] = fmt.Sprintf("cw1_%03d", k)
				}
				return s
			}()...),
		}
		// Light wildcard sets and light concrete sets overlapping shared atoms in component 0.
		obsOv = append(obsOv,
			Obligation{ID: "wlr", Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"ov00", "ov16", "ov18", "wlr_extra"}},
			Obligation{ID: "wlw", Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{"R1"}, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"ov02", "ov17", "ov19", "wlw_extra"}},
		)
		for i := range nOvRT {
			rt := fmt.Sprintf("ORT_%04d", i)
			obsOv = append(obsOv,
				Obligation{ID: fmt.Sprintf("cr%d", i), Domain: "d", Component: "c", ResourceType: rt,
					Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: concOvR[i%2]},
				Obligation{ID: fmt.Sprintf("cw%d", i), Domain: "d", Component: "c", ResourceType: rt,
					Roles: []string{"R1"}, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: concOvW[(i/2)%2]},
			)
			if i%500 == 0 {
				obsOv = append(obsOv,
					Obligation{ID: fmt.Sprintf("clr%d", i), Domain: "d", Component: "c", ResourceType: rt,
						Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"ov16", "ov19", "clr_new"}},
					Obligation{ID: fmt.Sprintf("clw%d", i), Domain: "d", Component: "c", ResourceType: rt,
						Roles: []string{"R1"}, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"ov17", "ov18", "clw_new"}},
				)
			}
		}
		docOv := mustEncodeObs(t, obsOv)
		pOv, excOv, errOv := buildV3ObligationsPlan("t", [][]byte{docOv}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errOv != nil || excOv || len(pOv.heavySetIDs) < nOvWild*2 {
			t.Fatalf("overlap plan = (heavy=%d, exc=%v, err=%v)", len(pOv.heavySetIDs), excOv, errOv)
		}
		// Because len(wildSharedHeavy) == 300 > v3SmallWildSharedHeavyLimit, resolveFullSharedKey()
		// returns "" and unionBitsCache is bypassed, exercising per-op itemScratchBits directly.
		assertV3Parity(t, "t", [][]byte{docOv}, false, 0)

		// 3. Cross-role concrete-heavy cache reuse for len(wildHeavy) == 0 and len(wildSharedHeavy) == 2 <= 256.
		const nRolesCR = 10000
		crRoles := make([]string, nRolesCR)
		for i := range nRolesCR {
			crRoles[i] = fmt.Sprintf("CR_%05d", i)
		}
		makeSet := func(prefix string, shared []string, uniqueN int) []string {
			out := slices.Clone(shared)
			for i := range uniqueN {
				out = append(out, fmt.Sprintf("%s_%02d", prefix, i))
			}
			return out
		}
		obsCR := []Obligation{
			// Two small wildcard shared heavy sets on roles[5000..9999]; roles[0..4999] have len(wildHeavy) == 0.
			{ID: "wh0", Domain: "d", Component: "c", ResourceType: "all", Roles: crRoles[5000:],
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: makeSet("wh0", []string{"s0", "s1", "s2"}, 20)},
			{ID: "wh1", Domain: "d", Component: "c", ResourceType: "all", Roles: crRoles[5000:],
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: makeSet("wh1", []string{"s1", "s2", "s3"}, 20)},
			// Two shared concrete heavy sets on all 10,000 roles for RT1.
			{ID: "ch0", Domain: "d", Component: "c", ResourceType: "RT1", Roles: crRoles,
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: makeSet("ch0", []string{"s2", "s3", "s4"}, 20)},
			{ID: "ch1", Domain: "d", Component: "c", ResourceType: "RT1", Roles: crRoles,
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: makeSet("ch1", []string{"s3", "s4", "s5"}, 20)},
		}
		docCR := mustEncodeObs(t, obsCR)
		pCR, excCR, errCR := buildV3ObligationsPlan("t", [][]byte{docCR}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errCR != nil || excCR || len(pCR.heavySetIDs) != 4 {
			t.Fatalf("cross-role plan = (heavy=%d, exc=%v, err=%v), want 4", len(pCR.heavySetIDs), excCR, errCR)
		}
		if _, _, excCRM, errCRM := pCR.measure(nil); errCRM != nil || excCRM {
			t.Fatalf("cross-role measure = (exc=%v, err=%v)", excCRM, errCRM)
		}
		if len(pCR.compSharedSlotLenCache) == 0 {
			t.Errorf("cross-role compSharedSlotLenCache was empty, want reuse across 10,000 roles")
		}
		assertV3Parity(t, "t", [][]byte{docCR}, false, 0)
	})

	t.Run("uniform-length POPCNT runs above 262144 atoms and mixed uniform+tail parity", func(t *testing.T) {
		// 1. 120 wildcard sets with 1 short field per triple: C(120, 3) = 280,840 atoms (> 262,144),
		// 0 mixed atoms, 1 uniform run of 4,389 words, across 5,000 distinct balanced 6-set roles.
		const nSets = 120
		const nTriples = nSets * (nSets - 1) * (nSets - 2) / 6 // 280,840
		const nRoles5k = 5000
		perSetCap := (nSets - 1) * (nSets - 2) / 2 // 7,021
		setFields := make([][]string, nSets)
		for i := range nSets {
			setFields[i] = make([]string, 0, perSetCap)
		}
		// Use fixed-width 4-byte ASCII names (4 printable bytes -> 6 bytes JSON -> slotLen 7) for uniform length.
		var nameBuf [4]byte
		tripleIdx := 0
		for a := range nSets {
			for b := a + 1; b < nSets; b++ {
				for c := b + 1; c < nSets; c++ {
					v := tripleIdx
					nameBuf[3] = byte('a' + v%26)
					v /= 26
					nameBuf[2] = byte('a' + v%26)
					v /= 26
					nameBuf[1] = byte('a' + v%26)
					v /= 26
					nameBuf[0] = byte('a' + v%26)
					f := string(nameBuf[:])
					setFields[a] = append(setFields[a], f)
					setFields[b] = append(setFields[b], f)
					setFields[c] = append(setFields[c], f)
					tripleIdx++
				}
			}
		}
		// Assign 5,000 distinct 6-set combinations evenly across the 120 sets.
		setRoles := make([][]string, nSets)
		strides := [6]int{0, 1, 3, 7, 15, 31}
		for r := range nRoles5k {
			roleName := fmt.Sprintf("T%04d", r)
			base := r % nSets
			step := (r / nSets) + 1
			used := [6]int{}
			for k := range 6 {
				s := (base + strides[k]*step + k*19) % nSets
				for {
					dup := false
					for prev := range k {
						if used[prev] == s {
							dup = true
							break
						}
					}
					if !dup {
						break
					}
					s = (s + 1) % nSets
				}
				used[k] = s
				setRoles[s] = append(setRoles[s], roleName)
			}
		}
		obsTrip := make([]Obligation, nSets)
		for i := range nSets {
			obsTrip[i] = Obligation{
				ID: fmt.Sprintf("t%03d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: setRoles[i], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: setFields[i],
			}
		}
		docTrip := mustEncodeObs(t, obsTrip)
		pTrip, excTrip, errTrip := buildV3ObligationsPlan("t", [][]byte{docTrip}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errTrip != nil || excTrip {
			t.Fatalf("280,840-atom plan = (exc=%v, err=%v)", excTrip, errTrip)
		}
		if pTrip.numAtoms != nTriples || pTrip.numComps != 1 || len(pTrip.compUniformRuns[0]) != 1 || len(pTrip.atomNibbleSum) != 0 {
			t.Fatalf("280,840-atom layout = (atoms=%d, comps=%d, runs=%d, lut=%d), want (%d, 1, 1, 0)",
				pTrip.numAtoms, pTrip.numComps, len(pTrip.compUniformRuns[0]), len(pTrip.atomNibbleSum), nTriples)
		}
		gotBytes, gotCount, excM, errM := pTrip.measure(nil)
		if errM != nil || excM || gotCount != nRoles5k {
			t.Fatalf("280,840-atom measure = (%d, %d, %v, %v), want count %d", gotBytes, gotCount, excM, errM, nRoles5k)
		}
		// Exact combinatorial union size of any 6 sets out of 120 in a 3-uniform complete hypergraph:
		// C(120,3) - C(114,3) = 280,840 - 240,616 = 40,224 fields per role, each 4-byte name -> slotLen 7.
		const unionFieldsPerRole = nTriples - (nSets-6)*(nSets-7)*(nSets-8)/6
		const fieldsBytesPerRole = int64(unionFieldsPerRole)*7 - 1
		// Fixed template (136) + "t" (3) + "all" (5) + "T0000" (7) + false (5) + false (5) + fieldsBytesPerRole.
		const wantPerRole = v3OblFixedTemplateBytes + 3 + 5 + 7 + 5 + 5 + fieldsBytesPerRole
		if wantTotal := int64(nRoles5k) * wantPerRole; gotBytes != wantTotal {
			t.Errorf("280,840-atom bytes = %d, want %d", gotBytes, wantTotal)
		}

		// Parity check on a 20-role subset of a smaller triple-overlap fixture with >=64 uniform run.
		const nSubSets = 12
		subFields := make([][]string, nSubSets)
		subIdx := 0
		for a := range nSubSets {
			for b := a + 1; b < nSubSets; b++ {
				for c := b + 1; c < nSubSets; c++ {
					f := fmt.Sprintf("s%03d", subIdx)
					subFields[a] = append(subFields[a], f)
					subFields[b] = append(subFields[b], f)
					subFields[c] = append(subFields[c], f)
					subIdx++
				}
			}
		}
		// Add unique padding so every set becomes heavy with 20 roles (weight >= 65,536).
		subRoles := make([]string, 20)
		for r := range 20 {
			subRoles[r] = fmt.Sprintf("SR%02d", r)
		}
		subSetRoles := make([][]string, nSubSets)
		for r := range 20 {
			for k := range 6 {
				s := (r + k*2) % nSubSets
				subSetRoles[s] = append(subSetRoles[s], subRoles[r])
			}
		}
		obsSub := make([]Obligation, nSubSets)
		for i := range nSubSets {
			for u := range 7000 {
				subFields[i] = append(subFields[i], fmt.Sprintf("su_%02d_%04d", i, u))
			}
			obsSub[i] = Obligation{
				ID: fmt.Sprintf("sub%02d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: subSetRoles[i], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: subFields[i],
			}
		}
		docSub := mustEncodeObs(t, obsSub)
		pSub, excSub, errSub := buildV3ObligationsPlan("t", [][]byte{docSub}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errSub != nil || excSub || pSub.numAtoms != 220 || len(pSub.compUniformRuns[0]) != 1 {
			t.Fatalf("20-role subset plan = (atoms=%d, runs=%d, exc=%v, err=%v), want (220, 1)",
				pSub.numAtoms, len(pSub.compUniformRuns[0]), excSub, errSub)
		}
		assertV3Parity(t, "t", [][]byte{docSub}, false, 0)

		// 2. Single component containing BOTH a >=64-atom uniform run AND mixed-length tail atoms,
		// exercised across k = 1, 2, 3, 4, 5, 6, 7, 8, 9 active heavy sets plus wildLight & concLight.
		const nMixSets = 13
		mixFields := make([][]string, nMixSets)
		// 70 uniform atoms (2 fields of length 6 -> identical slotLen) across pairs of sets 0..12.
		uAtom := 0
		for a := 0; a < nMixSets && uAtom < 70; a++ {
			for b := a + 1; b < nMixSets && uAtom < 70; b++ {
				f1 := fmt.Sprintf("ua%02d_1", uAtom)
				f2 := fmt.Sprintf("ua%02d_2", uAtom)
				mixFields[a] = append(mixFields[a], f1, f2)
				mixFields[b] = append(mixFields[b], f1, f2)
				uAtom++
			}
		}
		// 4 mixed-tail atoms of distinct field counts (1, 3, 5, 7 fields) inside the SAME component 0.
		tailSpecs := []struct {
			sets   []int
			nField int
		}{
			{[]int{0, 1, 2}, 1},
			{[]int{1, 2, 3}, 3},
			{[]int{2, 3, 4}, 5},
			{[]int{0, 4, 5, 6, 7, 8}, 7},
		}
		for ti, ts := range tailSpecs {
			for fi := range ts.nField {
				f := fmt.Sprintf("mt%d_%d", ti, fi)
				for _, s := range ts.sets {
					mixFields[s] = append(mixFields[s], f)
				}
			}
		}
		for s := range nMixSets {
			for u := range 100 {
				mixFields[s] = append(mixFields[s], fmt.Sprintf("mu_%02d_%03d", s, u))
			}
		}
		// 700 roles total: roles 0..8 each hold exactly k = 1..9 sets (k = r+1) to hit every switch branch!
		// Remaining 691 roles hold all 13 sets so every set has weight >= 700 * 100 = 70,000 >= 65,536.
		mixRoles := make([]string, 700)
		for r := range 700 {
			mixRoles[r] = fmt.Sprintf("MR%03d", r)
		}
		mixSetRoles := make([][]string, nMixSets)
		for k := 1; k <= 9; k++ {
			for s := range k {
				mixSetRoles[s] = append(mixSetRoles[s], mixRoles[k-1])
			}
		}
		for s := range nMixSets {
			mixSetRoles[s] = append(mixSetRoles[s], mixRoles[9:]...)
		}
		obsMix := make([]Obligation, 0, nMixSets+4)
		for s := range nMixSets {
			obsMix = append(obsMix, Obligation{
				ID: fmt.Sprintf("ms%02d", s), Domain: "d", Component: "c", ResourceType: "all",
				Roles: mixSetRoles[s], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: mixFields[s],
			})
		}
		// Add wildLight and concLight hitting atoms in BOTH the mixed tail (mt0_0, mt3_0) and uniform run (ua00_1, ua65_1).
		obsMix = append(obsMix,
			Obligation{ID: "mwl", Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{mixRoles[0], mixRoles[1], mixRoles[8]}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST",
				Fields: []string{"ua00_1", "ua65_1", "mt0_0", "mt3_0", "mwl_extra"}},
			Obligation{ID: "mcl", Domain: "d", Component: "c", ResourceType: "RT_MIX",
				Roles: []string{mixRoles[0], mixRoles[4], mixRoles[8]}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST",
				Fields: []string{"ua00_2", "ua65_2", "mt1_0", "mt3_1", "mcl_extra"}},
		)
		docMix := mustEncodeObs(t, obsMix)
		pMix, excMix, errMix := buildV3ObligationsPlan("t", [][]byte{docMix}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errMix != nil || excMix || pMix.numComps != 1 || len(pMix.compUniformRuns[0]) != 1 || len(pMix.mixedAtomSlotLen) != 4 || len(pMix.atomNibbleSum) == 0 {
			t.Fatalf("mixed layout = (comps=%d, runs=%d, mixed=%d, lut=%d, exc=%v, err=%v), want (1, 1, 4, >0)",
				pMix.numComps, len(pMix.compUniformRuns[0]), len(pMix.mixedAtomSlotLen), len(pMix.atomNibbleSum), excMix, errMix)
		}
		assertV3Parity(t, "t", [][]byte{docMix}, false, 0)
	})

	t.Run("build reuses materialized wildcard fields and enforces maxBytes before materialization", func(t *testing.T) {
		const nWild = 10000
		const nRT = 10000
		base18 := make([]string, 18)
		for i := range 18 {
			base18[i] = fmt.Sprintf("f%02d", i)
		}
		var idx [8]int
		for i := range 8 {
			idx[i] = i
		}
		obs := make([]Obligation, 0, nWild+nRT+2)
		for i := range nWild {
			sub := make([]string, 8)
			for k := range 8 {
				sub[k] = base18[idx[k]]
			}
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("w%d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: sub,
			})
			pos := 7
			for pos >= 0 && idx[pos] == 18-8+pos {
				pos--
			}
			if pos < 0 {
				break
			}
			idx[pos]++
			for k := pos + 1; k < 8; k++ {
				idx[k] = idx[k-1] + 1
			}
		}
		for i := range nRT {
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("c%d", i), Domain: "d", Component: "c", ResourceType: fmt.Sprintf("RT_%05d", i),
				Roles: []string{"R1"}, FieldPolicyOperation: "WRITE", FieldPolicyType: "FULL_ACCESS", Fields: []string{},
			})
		}
		// Concrete exception adding overlapping + new READ fields on top of materialized wildcard fields.
		obs = append(obs, Obligation{
			ID: "c_read_add", Domain: "d", Component: "c", ResourceType: "RT_00000",
			Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST",
			Fields: []string{"f00", "f09", "z_extra_1", "a_extra_0"},
		})
		doc := mustEncodeObs(t, obs)

		// 1. maxBytes=200 exceeds minItemBytes (~151) so buildV3ObligationsPlan succeeds
		// and enters p.build(200), where emitItem aborts on the first item (proj ~287 > 200)
		// strictly before materializing wildReadFields (wildMaterializations == 0).
		pAbort, planExc, planErr := buildV3ObligationsPlan("t", [][]byte{doc}, false, nil, 200, v3MaxUnionBitsCacheBytes)
		if planErr != nil || planExc || pAbort == nil {
			t.Fatalf("plan(200) = (p=%v, exc=%v, err=%v), want non-nil plan without early abort", pAbort != nil, planExc, planErr)
		}
		abortItems, abortBytes, abortCount, abortExc, abortErr := pAbort.build(200)
		if abortErr != nil || !abortExc || abortItems != nil || abortBytes != 0 || abortCount != 0 || pAbort.wildMaterializations != 0 {
			t.Fatalf("p.build(200) = (items=%d, bytes=%d, count=%d, exc=%v, err=%v, mats=%d), want (nil, 0, 0, true, nil, 0)",
				len(abortItems), abortBytes, abortCount, abortExc, abortErr, pAbort.wildMaterializations)
		}
		abortItems2, _, _, abortExc2, abortErr2 := BuildTenantV3Obligations("t", [][]byte{doc}, false, 200)
		if abortErr2 != nil || !abortExc2 || abortItems2 != nil {
			t.Fatalf("BuildTenantV3Obligations(200) = (items=%d, exc=%v, err=%v), want (nil, true, nil)", len(abortItems2), abortExc2, abortErr2)
		}

		// 2. Full build on 10,000 wildcard sets x 10,000 concrete RTs materializes wildcard
		// fields exactly ONCE (not 10,000 times) and matches MeasureTenantV3Obligations.
		pFull, fullPlanExc, fullPlanErr := buildV3ObligationsPlan("t", [][]byte{doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if fullPlanErr != nil || fullPlanExc || pFull == nil {
			t.Fatalf("full plan = (exc=%v, err=%v)", fullPlanExc, fullPlanErr)
		}
		items, builtBytes, count, builtExc, builtErr := pFull.build(0)
		if builtErr != nil || builtExc || count != nRT+1 || len(items) != nRT+1 {
			t.Fatalf("p.build(0) = (items=%d, count=%d, exc=%v, err=%v), want %d", len(items), count, builtExc, builtErr, nRT+1)
		}
		if pFull.wildMaterializations != 1 {
			t.Errorf("wildMaterializations = %d, want 1 across %d emitted items", pFull.wildMaterializations, nRT)
		}
		measBytes, measCount, measExc, measErr := MeasureTenantV3Obligations("t", [][]byte{doc}, false, nil)
		if measErr != nil || measExc || measBytes != builtBytes || measCount != count {
			t.Fatalf("measure = (%d, %d, %v, %v), want (%d, %d, false, nil)",
				measBytes, measCount, measExc, measErr, builtBytes, count)
		}
		var item0, item1 V3RoleObligation
		if err := json.Unmarshal(items[0], &item0); err != nil {
			t.Fatalf("unmarshal item0: %v", err)
		}
		if err := json.Unmarshal(items[1], &item1); err != nil {
			t.Fatalf("unmarshal item1: %v", err)
		}
		wantItem0 := slices.Concat([]string{"a_extra_0"}, base18, []string{"z_extra_1"})
		if !slices.Equal(item0.Read.Whitelist.Fields, wantItem0) {
			t.Errorf("RT_00000 READ fields = %v, want %v", item0.Read.Whitelist.Fields, wantItem0)
		}
		if !slices.Equal(item1.Read.Whitelist.Fields, base18) {
			t.Errorf("RT_00001 READ fields = %v, want %v", item1.Read.Whitelist.Fields, base18)
		}

		// 3. Cross-role wildFieldsCache reuse, cached-slice immutability across mergeSortedStrings,
		// and cache-cap fallback parity (unionCacheCap=1).
		obsCross := []Obligation{
			{ID: "xw0", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{"R1", "R2"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: base18[:10]},
			{ID: "xw1", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{"R1", "R2"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: base18[8:]},
			{ID: "xc0", Domain: "d", Component: "c", ResourceType: "RT_A", Roles: []string{"R1"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a_extra_0", "f05", "z_extra_1"}},
		}
		docCross := mustEncodeObs(t, obsCross)
		pCross, _, errCross := buildV3ObligationsPlan("t", [][]byte{docCross}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errCross != nil {
			t.Fatalf("cross-role plan: %v", errCross)
		}
		crossItems, crossBytes, crossCount, _, errCrossB := pCross.build(0)
		if errCrossB != nil || crossCount != 4 || len(crossItems) != 4 {
			t.Fatalf("cross-role build = (items=%d, count=%d, err=%v), want 4", len(crossItems), crossCount, errCrossB)
		}
		if pCross.wildMaterializations != 1 {
			t.Errorf("cross-role wildMaterializations = %d, want 1 (shared across R1 and R2)", pCross.wildMaterializations)
		}
		var r1Item, r2Item V3RoleObligation
		_ = json.Unmarshal(crossItems[0], &r1Item)
		_ = json.Unmarshal(crossItems[2], &r2Item)
		if !slices.Equal(r1Item.Read.Whitelist.Fields, wantItem0) {
			t.Errorf("R1 merged READ fields = %v, want %v", r1Item.Read.Whitelist.Fields, wantItem0)
		}
		if !slices.Equal(r2Item.Read.Whitelist.Fields, base18) {
			t.Errorf("R2 cached READ fields = %v, want unmutated %v", r2Item.Read.Whitelist.Fields, base18)
		}
		// Cache-cap fallback (cap = 1 byte): refuses caching, materializes once per role (2 total), identical output.
		pCap, _, errCap := buildV3ObligationsPlan("t", [][]byte{docCross}, false, nil, 0, 1)
		if errCap != nil {
			t.Fatalf("cache-cap plan: %v", errCap)
		}
		capItems, capBytes, capCount, _, errCapB := pCap.build(0)
		if errCapB != nil || capBytes != crossBytes || capCount != crossCount || pCap.wildMaterializations != 2 {
			t.Fatalf("cache-cap build = (bytes=%d, count=%d, mats=%d, err=%v), want (%d, %d, 2, nil)",
				capBytes, capCount, pCap.wildMaterializations, errCapB, crossBytes, crossCount)
		}
		for i := range crossItems {
			if !slices.Equal(capItems[i], crossItems[i]) {
				t.Errorf("cache-cap item[%d] = %s, want %s", i, capItems[i], crossItems[i])
			}
		}
	})

	t.Run("caches wildcard-only unions consisting entirely of light sets", func(t *testing.T) {
		const nLightSets = 3000
		const nRoles = 255 // 255 fields * 255 roles = 65,025 < 65,536 -> all light!
		pool257 := make([]string, 257)
		for i := range 257 {
			pool257[i] = fmt.Sprintf("l%03d", i)
		}
		lightRoles := make([]string, nRoles)
		for i := range nRoles {
			lightRoles[i] = fmt.Sprintf("LR%03d", i)
		}
		// Generate 3,000 distinct 255-of-257 subsets by omitting distinct pairs (a, b).
		obs := make([]Obligation, 0, nLightSets)
		omA, omB := 0, 1
		for i := range nLightSets {
			sub := make([]string, 0, 255)
			for f := range 257 {
				if f == omA || f == omB {
					continue
				}
				sub = append(sub, pool257[f])
			}
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("ls%04d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: sub,
			})
			omB++
			if omB >= 257 {
				omA++
				omB = omA + 1
			}
		}
		doc := mustEncodeObs(t, obs)
		p, exc, err := buildV3ObligationsPlan("t", [][]byte{doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err != nil || exc {
			t.Fatalf("plan = (exc=%v, err=%v)", exc, err)
		}
		if len(p.heavySetIDs) != 0 {
			t.Fatalf("heavySetIDs = %d, want 0 (purely light)", len(p.heavySetIDs))
		}
		gotBytes, gotCount, excM, errM := p.measure(nil)
		if errM != nil || excM || gotCount != nRoles {
			t.Fatalf("measure = (%d, %d, %v, %v), want count %d", gotBytes, gotCount, excM, errM, nRoles)
		}
		if len(p.wildOnlySlotLenCache) != 1 {
			t.Errorf("wildOnlySlotLenCache len = %d, want 1", len(p.wildOnlySlotLenCache))
		}
		assertV3Parity(t, "t", [][]byte{doc}, false, 0)
	})
}

func TestV3Obligations_OverlapAndLightUnionCaching(t *testing.T) {
	t.Run("reuses wildcard totals on light-only concrete exceptions and adjusts heavy overlaps in O(concHeavy)", func(t *testing.T) {
		// 1. 4,000 disjoint 5-field wildcard heavy sets + 4,000 wildcard singleton light subsets
		// + 16,000 concrete exceptions adding 1 light field each (len(concHeavyMinusWild) == 0).
		const nHeavy = 4000
		const nConc = 16000
		obs := make([]Obligation, 0, nHeavy*2+nConc)
		for i := range nHeavy {
			f0 := fmt.Sprintf("h%04d_0", i)
			obs = append(obs,
				Obligation{
					ID: fmt.Sprintf("wh%d", i), Domain: "d", Component: "c", ResourceType: "all",
					Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST",
					Fields: []string{f0, fmt.Sprintf("h%04d_1", i), fmt.Sprintf("h%04d_2", i), fmt.Sprintf("h%04d_3", i), fmt.Sprintf("h%04d_4", i)},
				},
				Obligation{
					ID: fmt.Sprintf("wl%d", i), Domain: "d", Component: "c", ResourceType: "all",
					Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST",
					Fields: []string{f0},
				},
			)
		}
		for i := range nConc {
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("c%d", i), Domain: "d", Component: "c", ResourceType: fmt.Sprintf("RT_%05d", i),
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST",
				Fields: []string{fmt.Sprintf("x%05d", i)},
			})
		}
		doc := mustEncodeObs(t, obs)
		p, exc, err := buildV3ObligationsPlan("t", [][]byte{doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err != nil || exc {
			t.Fatalf("plan = (exc=%v, err=%v)", exc, err)
		}
		if len(p.heavySetIDs) != nHeavy {
			t.Fatalf("heavy sets = %d, want %d (singletons must stay light)", len(p.heavySetIDs), nHeavy)
		}
		gotBytes, gotCount, excM, errM := p.measure(nil)
		if errM != nil || excM || gotCount != nConc+1 {
			t.Fatalf("measure = (%d, %d, %v, %v), want count %d", gotBytes, gotCount, excM, errM, nConc+1)
		}
		// Exact byte count per concrete item: 20,000 heavy fields (each "h0000_0" = 9 bytes + 1 comma = 10 slots)
		// + 1 concrete field ("x00000" = 8 bytes + 1 comma = 9 slots) -> totalSlots = 200,009 -> fieldsBytes = 200,008.
		// Fixed template (136) + "t" (3) + "R1" (4) + "RT_00000" (10) + false (5) + false (5) + 200,008 = 200,171.
		// Plus one "all" item with "all" (5) and 20,000 heavy fields (fieldsBytes = 199,999).
		const wantPerItem = v3OblFixedTemplateBytes + 3 + 4 + 10 + 5 + 5 + int64(nHeavy*5*10+9-1)
		const wantAllItem = v3OblFixedTemplateBytes + 3 + 4 + 5 + 5 + 5 + int64(nHeavy*5*10-1)
		if wantTotal := int64(nConc)*wantPerItem + wantAllItem; gotBytes != wantTotal {
			t.Errorf("bytes = %d, want %d", gotBytes, wantTotal)
		}
		if p.wildLightUniqueChecks != nHeavy {
			t.Errorf("wildLightUniqueChecks = %d, want %d (must not rescan touchedUniqueH across %d light-only exceptions)",
				p.wildLightUniqueChecks, nHeavy, nConc)
		}

		// 2. Parity for concrete exceptions adding repeated and distinct concHeavyMinusWild sets
		// (both unique-only and shared-atom heavy sets) when len(wildHeavy) == 0 AND len(wildHeavy) > 0,
		// with wildLight overlapping touchedUniqueH and touchedAtoms.
		pRoles := make([]string, 700)
		for i := range pRoles {
			pRoles[i] = fmt.Sprintf("PR%03d", i)
		}
		makeHeavy := func(prefix string, shared []string, nUnique int) []string {
			out := slices.Clone(shared)
			for i := range nUnique {
				out = append(out, fmt.Sprintf("%s_u%03d", prefix, i))
			}
			return out
		}
		hUniqueA := makeHeavy("hua", nil, 100) // zero shared atoms
		hUniqueB := makeHeavy("hub", nil, 100) // zero shared atoms
		hSharedA := makeHeavy("hsa", []string{"s0", "s1"}, 100)
		hSharedB := makeHeavy("hsb", []string{"s1", "s2"}, 100)
		hSharedC := makeHeavy("hsc", []string{"s0", "s2"}, 100)
		obsP := []Obligation{
			// Keep all 5 sets heavy (>= 65,536 weight via 700 roles x 100 fields = 70,000).
			{ID: "huA", Domain: "d", Component: "c", ResourceType: "all", Roles: pRoles[350:], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: hUniqueA},
			{ID: "huB", Domain: "d", Component: "c", ResourceType: "RT_U", Roles: pRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: hUniqueB},
			{ID: "hsA", Domain: "d", Component: "c", ResourceType: "all", Roles: pRoles[350:], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: hSharedA},
			{ID: "hsB", Domain: "d", Component: "c", ResourceType: "RT_S1", Roles: pRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: hSharedB},
			{ID: "hsC", Domain: "d", Component: "c", ResourceType: "RT_S2", Roles: pRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: hSharedC},
			// Wildcard light on roles with len(wildHeavy)==0 (pRoles[0..2]) AND len(wildHeavy)>0 (pRoles[350..352]),
			// overlapping unique fields (hua_u000, hub_u000, hsa_u000, hsb_u000) and shared atoms (s0, s1, s2).
			{ID: "wl_ov", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{pRoles[0], pRoles[1], pRoles[350], pRoles[351]},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST",
				Fields: []string{"hua_u000", "hub_u000", "hsa_u000", "hsb_u000", "s0", "s1", "s2", "wl_only"}},
			// Repeated concHeavyMinusWild on RT_S1_DUP with extra concLight.
			{ID: "hsB_dup", Domain: "d", Component: "c", ResourceType: "RT_S1_DUP", Roles: []string{pRoles[0], pRoles[350]},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: hSharedB},
			{ID: "cl_dup", Domain: "d", Component: "c", ResourceType: "RT_S1_DUP", Roles: []string{pRoles[0], pRoles[350]},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"hub_u000", "s2", "cl_only"}},
		}
		docP := mustEncodeObs(t, obsP)
		assertV3Parity(t, "t", [][]byte{docP}, false, 0)
	})

	t.Run("keeps wildcard READ cache active when concrete exceptions only add WRITE sets", func(t *testing.T) {
		const nLightSets = 3000
		const nRoles = 255
		pool257 := make([]string, 257)
		for i := range 257 {
			pool257[i] = fmt.Sprintf("f%02x", i)
		}
		lightRoles := make([]string, nRoles)
		for i := range nRoles {
			lightRoles[i] = fmt.Sprintf("R%02x", i)
		}
		obs := make([]Obligation, 0, nLightSets+2)
		omA, omB := 0, 1
		for i := range nLightSets {
			sub := make([]string, 0, 255)
			for f := range 257 {
				if f == omA || f == omB {
					continue
				}
				sub = append(sub, pool257[f])
			}
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("r%04d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: sub,
			})
			omB++
			if omB >= 257 {
				omA++
				omB = omA + 1
			}
		}
		// Add a concrete WRITE-only obligation for ALL 255 roles (anyConcNotReadFull == true,
		// anyConcAddsReadSets == false) plus a concrete READ addition on role 0 only.
		obs = append(obs,
			Obligation{
				ID: "cw_all", Domain: "d", Component: "c", ResourceType: "RT1",
				Roles: lightRoles, FieldPolicyOperation: "WRITE", FieldPolicyType: "WHITELIST", Fields: []string{"w1"},
			},
			Obligation{
				ID: "cr_r0", Domain: "d", Component: "c", ResourceType: "RT1",
				Roles: []string{lightRoles[0]}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"r_extra"},
			},
		)
		doc := mustEncodeObs(t, obs)
		p, exc, err := buildV3ObligationsPlan("t", [][]byte{doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err != nil || exc {
			t.Fatalf("plan = (exc=%v, err=%v)", exc, err)
		}
		if len(p.heavySetIDs) != 0 {
			t.Fatalf("heavySetIDs = %d, want 0", len(p.heavySetIDs))
		}
		if _, gotCount, excM, errM := p.measure(nil); errM != nil || excM || gotCount != 2*nRoles {
			t.Fatalf("measure = (count=%d, exc=%v, err=%v), want %d", gotCount, excM, errM, 2*nRoles)
		}
		if len(p.wildOnlySlotLenCache) != 1 || p.wildOnlyCacheHits != nRoles-1 {
			t.Errorf("wildOnlySlotLenCache=(len=%d, hits=%d), want (1, %d) (roles 1..254 must hit wildcard READ cache despite concrete WRITE)",
				len(p.wildOnlySlotLenCache), p.wildOnlyCacheHits, nRoles-1)
		}
		assertV3Parity(t, "t", [][]byte{doc}, false, 0)
	})

	t.Run("caches repeated concrete-only and wild+conc light-set unions across roles", func(t *testing.T) {
		// Short 3-byte field/role identifiers so the 3,000-set concrete fixture fits well under 10 MiB.
		const nLightSets = 3000
		const nRoles = 255
		pool257 := make([]string, 257)
		for i := range 257 {
			pool257[i] = fmt.Sprintf("a%02x", i)
		}
		lightRoles := make([]string, nRoles)
		for i := range nRoles {
			lightRoles[i] = fmt.Sprintf("u%02x", i)
		}
		obs := make([]Obligation, 0, nLightSets)
		omA, omB := 0, 1
		for i := range nLightSets {
			sub := make([]string, 0, 255)
			for f := range 257 {
				if f == omA || f == omB {
					continue
				}
				sub = append(sub, pool257[f])
			}
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("c%x", i), Domain: "d", Component: "c", ResourceType: "RT1",
				Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: sub,
			})
			omB++
			if omB >= 257 {
				omA++
				omB = omA + 1
			}
		}
		doc := mustEncodeObs(t, obs)
		if len(doc) >= 10<<20 {
			t.Fatalf("fixture size = %d bytes, want < 10 MiB HTTP upload limit", len(doc))
		}
		p, exc, err := buildV3ObligationsPlan("t", [][]byte{doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err != nil || exc {
			t.Fatalf("plan = (exc=%v, err=%v)", exc, err)
		}
		if len(p.heavySetIDs) != 0 {
			t.Fatalf("heavySetIDs = %d, want 0", len(p.heavySetIDs))
		}
		measBytes, measCount, excM, errM := p.measure(nil)
		if errM != nil || excM || measCount != nRoles {
			t.Fatalf("measure = (%d, %d, %v, %v), want count %d", measBytes, measCount, excM, errM, nRoles)
		}
		if len(p.wildOnlySlotLenCache) != 1 || p.wildOnlyCacheHits != nRoles-1 {
			t.Errorf("wildOnlySlotLenCache=(len=%d, hits=%d), want (1, %d)",
				len(p.wildOnlySlotLenCache), p.wildOnlyCacheHits, nRoles-1)
		}
		items, builtBytes, builtCount, excB, errB := p.build(0)
		if errB != nil || excB || builtBytes != measBytes || builtCount != measCount || len(items) != nRoles {
			t.Fatalf("build = (items=%d, bytes=%d, count=%d, exc=%v, err=%v), want (%d, %d, %d)",
				len(items), builtBytes, builtCount, excB, errB, nRoles, measBytes, measCount)
		}
		if p.concMaterializations != 1 {
			t.Errorf("concMaterializations = %d, want 1 across %d roles", p.concMaterializations, nRoles)
		}

		// Wildcard light + concrete multi-set light ("C" cache) across 255 roles + cache-cap=1 fallback.
		obsWC := append(slices.Clone(obs), Obligation{
			ID: "wl_one", Domain: "d", Component: "c", ResourceType: "all",
			Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a00", "w_only"},
		})
		docWC := mustEncodeObs(t, obsWC)
		pWC, _, errWC := buildV3ObligationsPlan("t", [][]byte{docWC}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errWC != nil {
			t.Fatalf("wild+conc plan: %v", errWC)
		}
		wcMeasBytes, wcMeasCount, _, errWCM := pWC.measure(nil)
		if errWCM != nil || wcMeasCount != 2*nRoles {
			t.Fatalf("wild+conc measure = (%d, %d, %v)", wcMeasBytes, wcMeasCount, errWCM)
		}
		if len(pWC.wildOnlySlotLenCache) != 1 || pWC.wildOnlyCacheHits != nRoles-1 {
			t.Errorf("wild+conc cache=(len=%d, hits=%d), want (1, %d)",
				len(pWC.wildOnlySlotLenCache), pWC.wildOnlyCacheHits, nRoles-1)
		}
		_, wcBuiltBytes, wcBuiltCount, _, errWCB := pWC.build(0)
		if errWCB != nil || wcBuiltBytes != wcMeasBytes || wcBuiltCount != wcMeasCount {
			t.Fatalf("wild+conc build = (%d, %d, %v), want (%d, %d)", wcBuiltBytes, wcBuiltCount, errWCB, wcMeasBytes, wcMeasCount)
		}

		// Cache-cap fallback (unionCacheCap=1) on 2 roles sharing concrete multi-set union.
		obsCap := []Obligation{
			{ID: "cc0", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1", "R2"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a", "b"}},
			{ID: "cc1", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1", "R2"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"b", "c"}},
		}
		docCap := mustEncodeObs(t, obsCap)
		pFullCap, _, _ := buildV3ObligationsPlan("t", [][]byte{docCap}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		itemsFullCap, bytesFullCap, _, _, _ := pFullCap.build(0)
		pTinyCap, _, _ := buildV3ObligationsPlan("t", [][]byte{docCap}, false, nil, 0, 1)
		itemsTinyCap, bytesTinyCap, _, _, _ := pTinyCap.build(0)
		if pFullCap.concMaterializations != 1 || pTinyCap.concMaterializations != 2 || bytesTinyCap != bytesFullCap {
			t.Fatalf("cache-cap fallback = (fullMats=%d, tinyMats=%d, fullBytes=%d, tinyBytes=%d), want (1, 2, equal)",
				pFullCap.concMaterializations, pTinyCap.concMaterializations, bytesFullCap, bytesTinyCap)
		}
		for i := range itemsFullCap {
			if !slices.Equal(itemsTinyCap[i], itemsFullCap[i]) {
				t.Errorf("cache-cap item[%d] mismatch: %s vs %s", i, itemsTinyCap[i], itemsFullCap[i])
			}
		}
	})

	t.Run("enforces v3MaxBitsetBytes on uniform-run padded layout across disconnected components", func(t *testing.T) {
		// 150 disconnected components of 32 heavy sets each with 65 equal-length pairwise-shared
		// atoms per component (4,800 heavy sets, 9,750 atoms). Naive uniform-run word alignment
		// would allocate 4,800 * 300 * 8 = 11.52 MiB > 8 MiB.
		const nComps = 150
		const setsPerComp = 32
		const nConc = 16384
		obs := make([]Obligation, 0, nComps*setsPerComp+nConc)
		for c := range nComps {
			compFields := make([][]string, setsPerComp)
			atomIdx := 0
			addPair := func(a, b int) {
				f := fmt.Sprintf("f%04d", c*65+atomIdx)
				compFields[a] = append(compFields[a], f)
				compFields[b] = append(compFields[b], f)
				atomIdx++
			}
			// 32 cycle edges + 32 stride-2 edges + 1 chord = 65 distinct pairwise-shared atoms,
			// 1 connected component of all 32 sets, every set having >= 4 fields (4 * 16,385 >= 65,536).
			for i := range setsPerComp {
				addPair(i, (i+1)%setsPerComp)
			}
			for i := range setsPerComp {
				addPair(i, (i+2)%setsPerComp)
			}
			addPair(0, 3)
			for s := range setsPerComp {
				obs = append(obs, Obligation{
					ID: fmt.Sprintf("c%03d_s%02d", c, s), Domain: "d", Component: "c", ResourceType: "all",
					Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: compFields[s],
				})
			}
		}
		for i := range nConc {
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("rt%d", i), Domain: "d", Component: "c", ResourceType: fmt.Sprintf("RT_%05d", i),
				Roles: []string{"R1"}, FieldPolicyOperation: "WRITE", FieldPolicyType: "FULL_ACCESS", Fields: []string{},
			})
		}
		doc := mustEncodeObs(t, obs)
		p, exc, err := buildV3ObligationsPlan("t", [][]byte{doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err != nil || exc {
			t.Fatalf("plan = (exc=%v, err=%v)", exc, err)
		}
		if len(p.heavySetIDs) != nComps*setsPerComp || p.numComps != nComps {
			t.Fatalf("layout = (heavy=%d, comps=%d), want (%d, %d)", len(p.heavySetIDs), p.numComps, nComps*setsPerComp, nComps)
		}
		var sharedHeavy int64
		for _, c := range p.heavyComp {
			if c >= 0 {
				sharedHeavy++
			}
		}
		bitsetBytes := sharedHeavy * int64(p.words) * 8
		if bitsetBytes > v3MaxBitsetBytes {
			t.Fatalf("bitsetBytes = %d exceeds v3MaxBitsetBytes (%d) (sharedHeavy=%d, words=%d)",
				bitsetBytes, v3MaxBitsetBytes, sharedHeavy, p.words)
		}
		promotedRuns := 0
		for _, runs := range p.compUniformRuns {
			promotedRuns += len(runs)
		}
		if promotedRuns == 0 || len(p.mixedAtomSlotLen) == 0 {
			t.Errorf("expected mix of promoted uniform runs and packed mixed-tail fallback, got (promotedRuns=%d, mixedAtoms=%d)",
				promotedRuns, len(p.mixedAtomSlotLen))
		}

		// Verify exact measurement across all 16,384 items: 9,750 shared fields (each "f0000" -> 7 bytes + 1 comma = 8 slots)
		// -> fieldsBytes = 9,750*8 - 1 = 77,999.
		// Fixed template (136) + "t" (3) + "R1" (4) + "RT_00000" (10) + false (5) + true (4) + 77,999 = 78,161.
		gotBytes, gotCount, excM, errM := p.measure(nil)
		if errM != nil || excM || gotCount != nConc+1 {
			t.Fatalf("measure = (%d, %d, %v, %v), want count %d", gotBytes, gotCount, excM, errM, nConc+1)
		}
		const wantPerItem = v3OblFixedTemplateBytes + 3 + 4 + 10 + 5 + 4 + int64(nComps*65*8-1)
		const wantAllItem = v3OblFixedTemplateBytes + 3 + 4 + 5 + 5 + 5 + int64(nComps*65*8-1)
		if wantTotal := int64(nConc)*wantPerItem + wantAllItem; gotBytes != wantTotal {
			t.Errorf("bytes = %d, want %d", gotBytes, wantTotal)
		}

		// Verify build() directly on the 150-component promoted+mixed-tail plan (bounded to 2 items)
		// matches wantPerItem byte-for-byte, plus full Measure vs Build parity on a 3-component subset.
		_, b2Bytes, b2Count, b2Exc, b2Err := p.build(2*wantPerItem + 1)
		if b2Err != nil || !b2Exc || b2Count != 2 || b2Bytes != 2*wantPerItem {
			t.Fatalf("p.build(2 items) = (bytes=%d, count=%d, exc=%v, err=%v), want (%d, 2, true, nil)",
				b2Bytes, b2Count, b2Exc, b2Err, 2*wantPerItem)
		}
		subObs := append(slices.Clone(obs[:3*setsPerComp]), obs[nComps*setsPerComp:nComps*setsPerComp+5]...)
		subDoc := mustEncodeObs(t, subObs)
		assertV3Parity(t, "t", [][]byte{subDoc}, false, 0)
	})
}

func TestV3Obligations_ComboTagAndDuplicateSetReuse(t *testing.T) {
	t.Run("avoids copying wildcard light keys per concrete RT and reuses 4-byte combo tag across roles", func(t *testing.T) {
		// 1. 4,000 distinct 4-field wildcard subsets of a 25-field pool + 2,500 concrete RTs
		// each adding the same 2 singleton light sets (4 * 2,501 = 10,004 < 65,536 -> all light).
		const nWild = 4000
		const nConc = 2500
		pool25 := make([]string, 25)
		for i := range 25 {
			pool25[i] = fmt.Sprintf("p%02d", i)
		}
		obs := make([]Obligation, 0, nWild+nConc*2)
		var idx [4]int
		for i := range 4 {
			idx[i] = i
		}
		for i := range nWild {
			sub := []string{pool25[idx[0]], pool25[idx[1]], pool25[idx[2]], pool25[idx[3]]}
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("w%d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: sub,
			})
			pos := 3
			for pos >= 0 && idx[pos] == 25-4+pos {
				pos--
			}
			if pos < 0 {
				break
			}
			idx[pos]++
			for k := pos + 1; k < 4; k++ {
				idx[k] = idx[k-1] + 1
			}
		}
		for i := range nConc {
			rt := fmt.Sprintf("RT_%04d", i)
			obs = append(obs,
				Obligation{ID: fmt.Sprintf("ca%d", i), Domain: "d", Component: "c", ResourceType: rt,
					Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"c_a"}},
				Obligation{ID: fmt.Sprintf("cb%d", i), Domain: "d", Component: "c", ResourceType: rt,
					Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"c_b"}},
			)
		}
		doc := mustEncodeObs(t, obs)
		p, exc, err := buildV3ObligationsPlan("t", [][]byte{doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err != nil || exc {
			t.Fatalf("plan = (exc=%v, err=%v)", exc, err)
		}
		if len(p.heavySetIDs) != 0 {
			t.Fatalf("heavySetIDs = %d, want 0", len(p.heavySetIDs))
		}
		measBytes, measCount, excM, errM := p.measure(nil)
		if errM != nil || excM || measCount != nConc+1 {
			t.Fatalf("measure = (%d, %d, %v, %v), want count %d", measBytes, measCount, excM, errM, nConc+1)
		}
		if p.excLightCacheHits != nConc-1 {
			t.Errorf("excLightCacheHits = %d, want %d", p.excLightCacheHits, nConc-1)
		}
		assertV3Parity(t, "t", [][]byte{doc}, false, 0)

		// 2. Cross-role reuse via 4-byte wildLightComboTag across 255 roles sharing wildcard + 2 concrete light sets.
		roles255 := make([]string, 255)
		for i := range 255 {
			roles255[i] = fmt.Sprintf("U%03d", i)
		}
		obsCross := []Obligation{
			{ID: "xw0", Domain: "d", Component: "c", ResourceType: "all", Roles: roles255, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"p00", "p01"}},
			{ID: "xw1", Domain: "d", Component: "c", ResourceType: "all", Roles: roles255, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"p01", "p02"}},
			{ID: "xc0", Domain: "d", Component: "c", ResourceType: "RT1", Roles: roles255, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"c_a"}},
			{ID: "xc1", Domain: "d", Component: "c", ResourceType: "RT1", Roles: roles255, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"c_b"}},
		}
		docCross := mustEncodeObs(t, obsCross)
		pCross, _, errCross := buildV3ObligationsPlan("t", [][]byte{docCross}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errCross != nil {
			t.Fatalf("cross-role plan: %v", errCross)
		}
		if _, _, _, errM := pCross.measure(nil); errM != nil {
			t.Fatalf("cross-role measure: %v", errM)
		}
		if pCross.wildOnlyCacheHits != 254 {
			t.Errorf("cross-role wildOnlyCacheHits = %d, want 254", pCross.wildOnlyCacheHits)
		}
		assertV3Parity(t, "t", [][]byte{docCross}, false, 0)
	})

	t.Run("reuses wildcard light cache when concrete READ repeats an existing wildcard set", func(t *testing.T) {
		const nLightSets = 3000
		const nRoles = 255
		pool257 := make([]string, 257)
		for i := range 257 {
			pool257[i] = fmt.Sprintf("f%02x", i)
		}
		lightRoles := make([]string, nRoles)
		for i := range nRoles {
			lightRoles[i] = fmt.Sprintf("R%02x", i)
		}
		obs := make([]Obligation, 0, nLightSets+2)
		omA, omB := 0, 1
		var dupWildFields []string
		for i := range nLightSets {
			sub := make([]string, 0, 255)
			for f := range 257 {
				if f == omA || f == omB {
					continue
				}
				sub = append(sub, pool257[f])
			}
			if i == 0 {
				dupWildFields = sub
			}
			obs = append(obs, Obligation{
				ID: fmt.Sprintf("w%04d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: sub,
			})
			omB++
			if omB >= 257 {
				omA++
				omB = omA + 1
			}
		}
		// Add concrete READ obligation repeating wildcard set 0 on RT1 for all 255 roles.
		obs = append(obs, Obligation{
			ID: "c_dup", Domain: "d", Component: "c", ResourceType: "RT1",
			Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: dupWildFields,
		})
		doc := mustEncodeObs(t, obs)
		p, exc, err := buildV3ObligationsPlan("t", [][]byte{doc}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err != nil || exc {
			t.Fatalf("plan = (exc=%v, err=%v)", exc, err)
		}
		if len(p.heavySetIDs) != 0 {
			t.Fatalf("heavySetIDs = %d, want 0", len(p.heavySetIDs))
		}
		if _, gotCount, excM, errM := p.measure(nil); errM != nil || excM || gotCount != 2*nRoles {
			t.Fatalf("measure = (count=%d, exc=%v, err=%v), want %d", gotCount, excM, errM, 2*nRoles)
		}
		if len(p.wildOnlySlotLenCache) != 1 || p.wildOnlyCacheHits != nRoles-1 {
			t.Errorf("wildOnlySlotLenCache=(len=%d, hits=%d), want (1, %d)",
				len(p.wildOnlySlotLenCache), p.wildOnlyCacheHits, nRoles-1)
		}
		assertV3Parity(t, "t", [][]byte{doc}, false, 0)

		// Also verify mixed case: role 0 adds a genuinely new concrete READ set while roles 1..254
		// only repeat the wildcard set -> roles 1..254 still hit wildOnlySlotLenCache.
		obsMixed := append(slices.Clone(obs), Obligation{
			ID: "c_new_r0", Domain: "d", Component: "c", ResourceType: "RT1",
			Roles: []string{lightRoles[0]}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"brand_new"},
		})
		docMixed := mustEncodeObs(t, obsMixed)
		pMixed, _, errMixed := buildV3ObligationsPlan("t", [][]byte{docMixed}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errMixed != nil {
			t.Fatalf("mixed plan: %v", errMixed)
		}
		if _, _, _, errM := pMixed.measure(nil); errM != nil {
			t.Fatalf("mixed measure: %v", errM)
		}
		if pMixed.wildOnlyCacheHits != nRoles-1 {
			t.Errorf("mixed wildOnlyCacheHits = %d, want %d", pMixed.wildOnlyCacheHits, nRoles-1)
		}
		assertV3Parity(t, "t", [][]byte{docMixed}, false, 0)
	})

	t.Run("caches collapsed multi-set light unions across prepareWildOp, Case A, and Case B", func(t *testing.T) {
		const nLightSets = 3000
		const nRoles = 255
		pool257 := make([]string, 257)
		for i := range 257 {
			pool257[i] = fmt.Sprintf("a%02x", i)
		}
		lightRoles := make([]string, nRoles)
		for i := range nRoles {
			lightRoles[i] = fmt.Sprintf("u%02x", i)
		}
		make3000 := func(rt string) []Obligation {
			obs := make([]Obligation, 0, nLightSets+2)
			omA, omB := 0, 1
			for i := range nLightSets {
				sub := make([]string, 0, 255)
				for f := range 257 {
					if f == omA || f == omB {
						continue
					}
					sub = append(sub, pool257[f])
				}
				obs = append(obs, Obligation{
					ID: fmt.Sprintf("s%x", i), Domain: "d", Component: "c", ResourceType: rt,
					Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: sub,
				})
				omB++
				if omB >= 257 {
					omA++
					omB = omA + 1
				}
			}
			return obs
		}

		// Path 1: 3,000 wildcard light sets x 255 roles + 1 concrete 1-field READ addition (prepareWildOp -> collapseLightSets).
		obs1 := append(make3000("all"), Obligation{
			ID: "c1", Domain: "d", Component: "c", ResourceType: "RT1",
			Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"extra1"},
		})
		doc1 := mustEncodeObs(t, obs1)
		if len(doc1) >= 10<<20 {
			t.Fatalf("path 1 fixture size = %d >= 10 MiB", len(doc1))
		}
		p1, exc1, err1 := buildV3ObligationsPlan("t", [][]byte{doc1}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err1 != nil || exc1 || len(p1.heavySetIDs) != 0 {
			t.Fatalf("path 1 plan = (heavy=%d, exc=%v, err=%v)", len(p1.heavySetIDs), exc1, err1)
		}
		if _, _, _, errM := p1.measure(nil); errM != nil {
			t.Fatalf("path 1 measure: %v", errM)
		}
		if p1.collapsedLightCacheHits != nRoles-1 {
			t.Errorf("path 1 collapsedLightCacheHits = %d, want %d", p1.collapsedLightCacheHits, nRoles-1)
		}
		assertV3Parity(t, "t", [][]byte{doc1}, false, 0)

		// Path 2: Active heavy 260-field wildcard READ set + 3,000 concrete light sets x 255 roles (Case B).
		heavy260 := make([]string, 260)
		for i := range 260 {
			if i < 200 {
				heavy260[i] = pool257[i]
			} else {
				heavy260[i] = fmt.Sprintf("hv%02d", i-200)
			}
		}
		obs2 := append(make3000("RT1"), Obligation{
			ID: "wh260", Domain: "d", Component: "c", ResourceType: "all",
			Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: heavy260,
		})
		doc2 := mustEncodeObs(t, obs2)
		if len(doc2) >= 10<<20 {
			t.Fatalf("path 2 fixture size = %d >= 10 MiB", len(doc2))
		}
		p2, exc2, err2 := buildV3ObligationsPlan("t", [][]byte{doc2}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err2 != nil || exc2 || len(p2.heavySetIDs) != 1 {
			t.Fatalf("path 2 plan = (heavy=%d, exc=%v, err=%v), want 1 heavy set", len(p2.heavySetIDs), exc2, err2)
		}
		if _, _, _, errM := p2.measure(nil); errM != nil {
			t.Fatalf("path 2 measure: %v", errM)
		}
		if p2.collapsedLightCacheHits != nRoles-1 {
			t.Errorf("path 2 (Case B) collapsedLightCacheHits = %d, want %d", p2.collapsedLightCacheHits, nRoles-1)
		}
		assertV3Parity(t, "t", [][]byte{doc2}, false, 0)

		// Path 3: Distinct per-role 1-field wildcard READ light set + 3,000 shared concrete light sets x 255 roles (Case A).
		obs3 := make3000("RT1")
		for i, r := range lightRoles {
			obs3 = append(obs3, Obligation{
				ID: fmt.Sprintf("wr%03d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{r}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{fmt.Sprintf("rw%03d", i)},
			})
		}
		doc3 := mustEncodeObs(t, obs3)
		if len(doc3) >= 10<<20 {
			t.Fatalf("path 3 fixture size = %d >= 10 MiB", len(doc3))
		}
		p3, exc3, err3 := buildV3ObligationsPlan("t", [][]byte{doc3}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err3 != nil || exc3 || len(p3.heavySetIDs) != 0 {
			t.Fatalf("path 3 plan = (heavy=%d, exc=%v, err=%v), want 0 heavy sets", len(p3.heavySetIDs), exc3, err3)
		}
		if _, _, _, errM := p3.measure(nil); errM != nil {
			t.Fatalf("path 3 measure: %v", errM)
		}
		if p3.collapsedLightCacheHits != nRoles-1 {
			t.Errorf("path 3 (Case A distinct wild) collapsedLightCacheHits = %d, want %d", p3.collapsedLightCacheHits, nRoles-1)
		}
		assertV3Parity(t, "t", [][]byte{doc3}, false, 0)

		// Cache-cap fallback (unionCacheCap=1) on small multi-role light union.
		obsCap := []Obligation{
			{ID: "cc0", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1", "R2"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"a", "b"}},
			{ID: "cc1", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1", "R2"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"b", "c"}},
			{ID: "wc0", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{"R1"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"w1"}},
			{ID: "wc1", Domain: "d", Component: "c", ResourceType: "all", Roles: []string{"R2"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"w2"}},
		}
		docCap := mustEncodeObs(t, obsCap)
		pCap, _, _ := buildV3ObligationsPlan("t", [][]byte{docCap}, false, nil, 0, 1)
		bCap, cCap, _, errCap := pCap.measure(nil)
		if errCap != nil || pCap.collapsedLightCacheHits != 0 {
			t.Fatalf("cache-cap fallback = (hits=%d, err=%v), want (0, nil)", pCap.collapsedLightCacheHits, errCap)
		}
		_, bFull, cFull := assertV3Parity(t, "t", [][]byte{docCap}, false, 0)
		if bCap != bFull || cCap != cFull {
			t.Errorf("cache-cap fallback = (%d, %d), want (%d, %d)", bCap, cCap, bFull, cFull)
		}
	})
}

func TestV3Obligations_LoserTreeAndProllyCaching(t *testing.T) {
	t.Run("loser-tree merge avoids repeated sibling prefix comparisons in internFieldsKWay and forEachUniqueFieldString", func(t *testing.T) {
		const nShort = 100000
		shortFields := make([]string, nShort)
		for i := range nShort {
			shortFields[i] = fmt.Sprintf("a%05d", i)
		}
		prefix2M := "z" + strings.Repeat("p", (2<<20)-2)
		long1 := prefix2M + "1"
		long2 := prefix2M + "2"

		// Subcase A: 2 roles sharing 3 READ whitelists on RT1 -> multiSetRefs == 2 -> internFieldsKWay.
		obs2 := []Obligation{
			{ID: "s0", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1", "R2"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: shortFields},
			{ID: "s1", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1", "R2"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{long1}},
			{ID: "s2", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1", "R2"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{long2}},
		}
		doc2 := mustEncodeObs(t, obs2)
		if len(doc2) >= 10<<20 {
			t.Fatalf("2-role fixture size = %d >= 10 MiB", len(doc2))
		}
		p2, exc2, err2 := buildV3ObligationsPlan("t", [][]byte{doc2}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err2 != nil || exc2 {
			t.Fatalf("2-role plan = (exc=%v, err=%v)", exc2, err2)
		}
		if p2.stringMergeLongCmps != 1 {
			t.Errorf("internFieldsKWay long-string comparisons = %d, want 1", p2.stringMergeLongCmps)
		}
		measBytes2, measCount2, excM2, errM2 := p2.measure(nil)
		if errM2 != nil || excM2 || measCount2 != 2 {
			t.Fatalf("2-role measure = (%d, %d, %v, %v), want count 2", measBytes2, measCount2, excM2, errM2)
		}
		items2, buildBytes2, buildCount2, excB2, errB2 := p2.build(0)
		if errB2 != nil || excB2 || buildCount2 != 2 || buildBytes2 != measBytes2 || len(items2) != 2 {
			t.Fatalf("2-role build = (items=%d, bytes=%d, count=%d, exc=%v, err=%v), want bytes=%d",
				len(items2), buildBytes2, buildCount2, excB2, errB2, measBytes2)
		}
		if p2.stringMergeLongCmps > 2 {
			t.Errorf("2-role total long-string comparisons after build = %d, want <= 2", p2.stringMergeLongCmps)
		}
		var decItem V3RoleObligation
		if err := json.Unmarshal(items2[0], &decItem); err != nil {
			t.Fatalf("unmarshal item: %v", err)
		}
		if len(decItem.Read.Whitelist.Fields) != nShort+2 ||
			decItem.Read.Whitelist.Fields[0] != "a00000" ||
			decItem.Read.Whitelist.Fields[nShort] != long1 ||
			decItem.Read.Whitelist.Fields[nShort+1] != long2 {
			t.Errorf("merged fields unexpected: len=%d first=%q last2=(len=%d, len=%d)",
				len(decItem.Read.Whitelist.Fields), decItem.Read.Whitelist.Fields[0],
				len(decItem.Read.Whitelist.Fields[nShort]), len(decItem.Read.Whitelist.Fields[nShort+1]))
		}

		// Subcase B: 1 role with the 3 READ whitelists on RT1 -> multiSetRefs == 1 (uninterned) -> forEachUniqueFieldString.
		obs1 := []Obligation{
			{ID: "u0", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: shortFields},
			{ID: "u1", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{long1}},
			{ID: "u2", Domain: "d", Component: "c", ResourceType: "RT1", Roles: []string{"R1"},
				FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{long2}},
		}
		doc1 := mustEncodeObs(t, obs1)
		p1, exc1, err1 := buildV3ObligationsPlan("t", [][]byte{doc1}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err1 != nil || exc1 {
			t.Fatalf("1-role plan = (exc=%v, err=%v)", exc1, err1)
		}
		if len(p1.fieldTable) != 0 {
			t.Fatalf("1-role fieldTable len = %d, want 0 (uninterned path)", len(p1.fieldTable))
		}
		measBytes1, measCount1, excM1, errM1 := p1.measure(nil)
		if errM1 != nil || excM1 || measCount1 != 1 {
			t.Fatalf("1-role measure = (%d, %d, %v, %v), want count 1", measBytes1, measCount1, excM1, errM1)
		}
		if p1.stringMergeLongCmps != 1 {
			t.Errorf("forEachUniqueFieldString long-string comparisons = %d, want 1", p1.stringMergeLongCmps)
		}
		items1, buildBytes1, buildCount1, excB1, errB1 := p1.build(0)
		if errB1 != nil || excB1 || buildCount1 != 1 || buildBytes1 != measBytes1 || len(items1) != 1 {
			t.Fatalf("1-role build = (items=%d, bytes=%d, count=%d, exc=%v, err=%v), want bytes=%d",
				len(items1), buildBytes1, buildCount1, excB1, errB1, measBytes1)
		}
		// 1 in measure + 1 in build's computeOpFieldsBytes + 1 in build's materializeFields = 3.
		if p1.stringMergeLongCmps != 3 {
			t.Errorf("1-role total long-string comparisons after measure+build = %d, want 3", p1.stringMergeLongCmps)
		}

		// Subcase C: varying k (1, 2, 3, 4, 5, 7, 9) with duplicates, empty overlap, and full overlap.
		for _, k := range []int{1, 2, 3, 4, 5, 7, 9} {
			var obsK []Obligation
			for i := range k {
				fs := []string{"shared_all", fmt.Sprintf("u_%02d", i)}
				if i%2 == 0 {
					fs = append(fs, "shared_even", "z_tail")
				}
				if i%3 == 0 {
					fs = append(fs, "a_head", "shared_mod3")
				}
				obsK = append(obsK, Obligation{
					ID: fmt.Sprintf("k%d_%d", k, i), Domain: "d", Component: "c", ResourceType: "RT1",
					Roles: []string{"R1", "R2"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fs,
				})
				obsK = append(obsK, Obligation{
					ID: fmt.Sprintf("ku%d_%d", k, i), Domain: "d", Component: "c", ResourceType: "RT2",
					Roles: []string{"R3"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fs,
				})
			}
			docK := mustEncodeObs(t, obsK)
			assertV3Parity(t, "t", [][]byte{docK}, false, 0)
		}
	})

	t.Run("reuses shared light unions across uninterned singletons, subset variations, and cache caps", func(t *testing.T) {
		const nLightSets = 3000
		const nRoles = 255
		pool257 := make([]string, 257)
		for i := range 257 {
			pool257[i] = fmt.Sprintf("a%02x", i)
		}
		lightRoles := make([]string, nRoles)
		for i := range nRoles {
			lightRoles[i] = fmt.Sprintf("u%02x", i)
		}
		make3000 := func(rt string) []Obligation {
			obs := make([]Obligation, 0, nLightSets+nRoles+2)
			omA, omB := 0, 1
			for i := range nLightSets {
				sub := make([]string, 0, 255)
				for f := range 257 {
					if f == omA || f == omB {
						continue
					}
					sub = append(sub, pool257[f])
				}
				obs = append(obs, Obligation{
					ID: fmt.Sprintf("s%x", i), Domain: "d", Component: "c", ResourceType: rt,
					Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: sub,
				})
				omB++
				if omB >= 257 {
					omA++
					omB = omA + 1
				}
			}
			return obs
		}

		// 1. Codex exact variation (Case A, no wildcard): 3,000 shared 255-field concrete sets x 255 roles
		// + 1 distinct per-role uninterned singleton (even roles disjoint, odd roles overlapping with pool257).
		obs1 := make3000("RT1")
		for i, r := range lightRoles {
			field := fmt.Sprintf("uniq_%03d", i)
			if i%2 == 1 {
				field = pool257[i%len(pool257)]
			}
			obs1 = append(obs1, Obligation{
				ID: fmt.Sprintf("rs%03d", i), Domain: "d", Component: "c", ResourceType: "RT1",
				Roles: []string{r}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{field},
			})
		}
		doc1 := mustEncodeObs(t, obs1)
		if len(doc1) >= 10<<20 {
			t.Fatalf("case 1 fixture size = %d >= 10 MiB", len(doc1))
		}
		p1, exc1, err1 := buildV3ObligationsPlan("t", [][]byte{doc1}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if err1 != nil || exc1 || len(p1.heavySetIDs) != 0 {
			t.Fatalf("case 1 plan = (heavy=%d, exc=%v, err=%v)", len(p1.heavySetIDs), exc1, err1)
		}
		measB1, measC1, excM1, errM1 := p1.measure(nil)
		if errM1 != nil || excM1 || measC1 != nRoles {
			t.Fatalf("case 1 measure = (%d, %d, %v, %v)", measB1, measC1, excM1, errM1)
		}
		if p1.collapsedLightCacheHits != nRoles-1 {
			t.Errorf("case 1 collapsedLightCacheHits = %d, want %d", p1.collapsedLightCacheHits, nRoles-1)
		}
		p1b, _, _ := buildV3ObligationsPlan("t", [][]byte{doc1}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		_, buildB1, buildC1, excB1, errB1 := p1b.build(0)
		if errB1 != nil || excB1 || buildB1 != measB1 || buildC1 != measC1 {
			t.Fatalf("case 1 build = (%d, %d, %v, %v), want (%d, %d)", buildB1, buildC1, excB1, errB1, measB1, measC1)
		}
		if p1b.concMaterializations != 1 {
			t.Errorf("case 1 concMaterializations = %d, want 1", p1b.concMaterializations)
		}
		assertV3Parity(t, "t", [][]byte{doc1}, false, 0)

		// 2. Worst-case Prolly test: 1,500 light concrete sets S_0..S_1499 on RT1 (240 fields each:
		// 239 shared + 1 unique, across 255 shared roles plus bit-encoded extra roles D_0..D_10 so
		// every S_i has a distinct role-membership signature while staying below v3HeavyWeightThreshold),
		// combined with 13 extra sets E_0..E_12 assigned via distinct 10-of-13 subsets across the 255 roles
		// AND a per-role uninterned singleton variant.
		const n1500 = 1500
		shared239 := make([]string, 239)
		for i := range 239 {
			shared239[i] = fmt.Sprintf("b%02x", i)
		}
		dummyRoles := make([]string, 11)
		for b := range 11 {
			dummyRoles[b] = fmt.Sprintf("D%02d", b)
		}
		obsBase1500 := make([]Obligation, 0, n1500+13+nRoles)
		for i := range n1500 {
			roles := make([]string, 0, nRoles+11)
			roles = append(roles, lightRoles...)
			mask := i + 1
			for b := range 11 {
				if mask&(1<<b) != 0 {
					roles = append(roles, dummyRoles[b])
				}
			}
			fields := make([]string, 240)
			copy(fields, shared239)
			fields[239] = fmt.Sprintf("q%03x", i)
			obsBase1500 = append(obsBase1500, Obligation{
				ID: fmt.Sprintf("p%x", i), Domain: "d", Component: "c", ResourceType: "RT1",
				Roles: roles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: fields,
			})
		}
		// Generate 255 distinct 10-of-13 subsets (equivalently omit 3 distinct indices from 0..12).
		extraRoles := make([][]string, 13)
		rIdx := 0
		for a := 0; a < 13 && rIdx < nRoles; a++ {
			for b := a + 1; b < 13 && rIdx < nRoles; b++ {
				for c := b + 1; c < 13 && rIdx < nRoles; c++ {
					for k := range 13 {
						if k != a && k != b && k != c {
							extraRoles[k] = append(extraRoles[k], lightRoles[rIdx])
						}
					}
					rIdx++
				}
			}
		}
		obsSub := append(slices.Clone(obsBase1500), make([]Obligation, 0, 13)...)
		for k := range 13 {
			obsSub = append(obsSub, Obligation{
				ID: fmt.Sprintf("e%02d", k), Domain: "d", Component: "c", ResourceType: "RT1",
				Roles: extraRoles[k], FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{fmt.Sprintf("ex_%02d", k)},
			})
		}
		docSub := mustEncodeObs(t, obsSub)
		if len(docSub) >= 10<<20 {
			t.Fatalf("Prolly C(13,10) fixture size = %d >= 10 MiB", len(docSub))
		}
		pSub, excSub, errSub := buildV3ObligationsPlan("t", [][]byte{docSub}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errSub != nil || excSub || len(pSub.heavySetIDs) != 0 {
			t.Fatalf("Prolly plan = (heavy=%d, exc=%v, err=%v), want 0 heavy sets", len(pSub.heavySetIDs), excSub, errSub)
		}
		measSubB, measSubC, excSubM, errSubM := pSub.measure(nil)
		if errSubM != nil || excSubM || measSubC != nRoles+11 {
			t.Fatalf("Prolly measure = (%d, %d, %v, %v), want count %d", measSubB, measSubC, excSubM, errSubM, nRoles+11)
		}
		if pSub.prollyCacheHits < 10000 {
			t.Errorf("Prolly measure prollyCacheHits = %d, want >= 10000", pSub.prollyCacheHits)
		}
		pSubB, _, _ := buildV3ObligationsPlan("t", [][]byte{docSub}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		_, buildSubB, buildSubC, excSubB, errSubB := pSubB.build(0)
		if errSubB != nil || excSubB || buildSubB != measSubB || buildSubC != measSubC {
			t.Fatalf("Prolly build = (%d, %d, %v, %v), want (%d, %d)",
				buildSubB, buildSubC, excSubB, errSubB, measSubB, measSubC)
		}
		if pSubB.prollyCacheHits < 10000 {
			t.Errorf("Prolly build prollyCacheHits = %d, want >= 10000", pSubB.prollyCacheHits)
		}
		assertV3Parity(t, "t", [][]byte{docSub}, false, 0)

		// Also verify the per-role uninterned singleton variant on top of the bit-encoded 1,500 sets.
		obsSubUnint := slices.Clone(obsSub)
		for i, r := range lightRoles {
			obsSubUnint = append(obsSubUnint, Obligation{
				ID: fmt.Sprintf("ux%03d", i), Domain: "d", Component: "c", ResourceType: "RT1",
				Roles: []string{r}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{fmt.Sprintf("uf_%03d", i)},
			})
		}
		docSubUnint := mustEncodeObs(t, obsSubUnint)
		pSubU, excSubU, errSubU := buildV3ObligationsPlan("t", [][]byte{docSubUnint}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errSubU != nil || excSubU || len(pSubU.heavySetIDs) != 0 {
			t.Fatalf("Prolly+uninterned plan = (heavy=%d, exc=%v, err=%v)", len(pSubU.heavySetIDs), excSubU, errSubU)
		}
		if _, _, _, errM := pSubU.measure(nil); errM != nil {
			t.Fatalf("Prolly+uninterned measure: %v", errM)
		}
		if pSubU.prollyCacheHits < 10000 {
			t.Errorf("Prolly+uninterned prollyCacheHits = %d, want >= 10000", pSubU.prollyCacheHits)
		}
		assertV3Parity(t, "t", [][]byte{docSubUnint}, false, 0)

		// 3. Wildcard (prepareWildOp) and Case B (heavy wildcard + concrete light) with per-role singletons
		// plus cache-cap fallback (unionCacheCap = 1) exercising Prolly uncached path (>32 interned sets).
		obsWild := make3000("all")
		for i, r := range lightRoles {
			obsWild = append(obsWild, Obligation{
				ID: fmt.Sprintf("ws%03d", i), Domain: "d", Component: "c", ResourceType: "all",
				Roles: []string{r}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{fmt.Sprintf("wf_%03d", i)},
			})
		}
		obsWild = append(obsWild, Obligation{
			ID: "wc1", Domain: "d", Component: "c", ResourceType: "RT1",
			Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"extra_c"},
		})
		docWild := mustEncodeObs(t, obsWild)
		pWild, _, errWild := buildV3ObligationsPlan("t", [][]byte{docWild}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errWild != nil {
			t.Fatalf("wildcard plan: %v", errWild)
		}
		if _, _, _, errM := pWild.measure(nil); errM != nil {
			t.Fatalf("wildcard measure: %v", errM)
		}
		if pWild.collapsedLightCacheHits != nRoles-1 {
			t.Errorf("wildcard collapsedLightCacheHits = %d, want %d", pWild.collapsedLightCacheHits, nRoles-1)
		}
		assertV3Parity(t, "t", [][]byte{docWild}, false, 0)

		heavy260 := make([]string, 260)
		for i := range 260 {
			if i < 200 {
				heavy260[i] = pool257[i]
			} else {
				heavy260[i] = fmt.Sprintf("hv%02d", i-200)
			}
		}
		obsCaseB := append(slices.Clone(obs1), Obligation{
			ID: "wh260", Domain: "d", Component: "c", ResourceType: "all",
			Roles: lightRoles, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: heavy260,
		})
		docCaseB := mustEncodeObs(t, obsCaseB)
		pCaseB, _, errCaseB := buildV3ObligationsPlan("t", [][]byte{docCaseB}, false, nil, 0, v3MaxUnionBitsCacheBytes)
		if errCaseB != nil || len(pCaseB.heavySetIDs) != 1 {
			t.Fatalf("Case B plan = (heavy=%d, err=%v), want 1 heavy set", len(pCaseB.heavySetIDs), errCaseB)
		}
		if _, _, _, errM := pCaseB.measure(nil); errM != nil {
			t.Fatalf("Case B measure: %v", errM)
		}
		if pCaseB.collapsedLightCacheHits != nRoles-1 {
			t.Errorf("Case B collapsedLightCacheHits = %d, want %d", pCaseB.collapsedLightCacheHits, nRoles-1)
		}
		assertV3Parity(t, "t", [][]byte{docCaseB}, false, 0)

		// Cache-cap = 1 fallback with 40 shared interned sets (> v3ProllyMaxChunk = 32) + per-role singleton.
		obsCap40 := make([]Obligation, 0, 42)
		for i := range 40 {
			obsCap40 = append(obsCap40, Obligation{
				ID: fmt.Sprintf("c40_%02d", i), Domain: "d", Component: "c", ResourceType: "RT1",
				Roles: []string{"R1", "R2"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST",
				Fields: []string{fmt.Sprintf("f%02d", i), fmt.Sprintf("f%02d", (i+1)%40)},
			})
		}
		obsCap40 = append(obsCap40,
			Obligation{ID: "c40_r1", Domain: "d", Component: "c", ResourceType: "RT1",
				Roles: []string{"R1"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"only_r1"}},
			Obligation{ID: "c40_r2", Domain: "d", Component: "c", ResourceType: "RT1",
				Roles: []string{"R2"}, FieldPolicyOperation: "READ", FieldPolicyType: "WHITELIST", Fields: []string{"only_r2"}},
		)
		docCap40 := mustEncodeObs(t, obsCap40)
		pCap40, _, errCap40 := buildV3ObligationsPlan("t", [][]byte{docCap40}, false, nil, 0, 1)
		if errCap40 != nil {
			t.Fatalf("cap=1 plan: %v", errCap40)
		}
		bCap40, cCap40, _, errCap40M := pCap40.measure(nil)
		if errCap40M != nil || pCap40.collapsedLightCacheHits != 0 || pCap40.prollyCacheHits != 0 {
			t.Fatalf("cap=1 measure = (hits=%d, prollyHits=%d, err=%v), want (0, 0, nil)",
				pCap40.collapsedLightCacheHits, pCap40.prollyCacheHits, errCap40M)
		}
		_, bFull40, cFull40 := assertV3Parity(t, "t", [][]byte{docCap40}, false, 0)
		if bCap40 != bFull40 || cCap40 != cFull40 {
			t.Errorf("cap=1 = (%d, %d), want (%d, %d)", bCap40, cCap40, bFull40, cFull40)
		}
	})
}
