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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCanonicalPIPWithIdentity_Accepts(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		sqlName   string
		domain    string
		hasDomain bool
		want      string
	}{
		{
			name:      "aligns name and domain and sorts keys",
			raw:       `{"pipType":"TOKEN","name":"subject.old","domain":"oldDom","claim":"sub","extra":1}`,
			sqlName:   "subject.sql",
			domain:    "newDom",
			hasDomain: true,
			want:      `{"claim":"sub","domain":"newDom","extra":1,"name":"subject.sql","pipType":"TOKEN"}`,
		},
		{
			name:      "deletes domain when hasDomain is false",
			raw:       `{"name":"subject.a","domain":"stale","pipType":"TOKEN"}`,
			sqlName:   "subject.a",
			domain:    "ignored",
			hasDomain: false,
			want:      `{"name":"subject.a","pipType":"TOKEN"}`,
		},
		{
			name:      "keeps existing name when sqlName is empty",
			raw:       `{"name":"subject.keep","pipType":"HEADER"}`,
			sqlName:   "",
			domain:    "dom1",
			hasDomain: true,
			want:      `{"domain":"dom1","name":"subject.keep","pipType":"HEADER"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalPIPWithIdentity([]byte(tc.raw), tc.sqlName, tc.domain, tc.hasDomain)
			if err != nil {
				t.Fatalf("CanonicalPIPWithIdentity(%s) error = %v", tc.raw, err)
			}
			if string(got) != tc.want {
				t.Errorf("CanonicalPIPWithIdentity(%s) = %s, want %s", tc.raw, got, tc.want)
			}
		})
	}
}

func TestCanonicalPIPWithIdentity_Rejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"null", "null"},
		{"array", "[1]"},
		{"malformed object", "{bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := CanonicalPIPWithIdentity([]byte(tc.raw), "subject.a", "dom", true); err == nil {
				t.Errorf("CanonicalPIPWithIdentity(%q) = %s, want error", tc.raw, got)
			}
		})
	}
}

func TestCanonicalPIPWithName_Accepts(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		sqlName string
		want    string
	}{
		{
			name:    "aligns name and keeps existing domain",
			raw:     `{"domain":"domA","name":"subject.old","pipType":"TOKEN"}`,
			sqlName: "subject.new",
			want:    `{"domain":"domA","name":"subject.new","pipType":"TOKEN"}`,
		},
		{
			name:    "keeps existing name when sqlName is empty",
			raw:     `{"name":"subject.keep","pipType":"GENERAL"}`,
			sqlName: "",
			want:    `{"name":"subject.keep","pipType":"GENERAL"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalPIPWithName([]byte(tc.raw), tc.sqlName)
			if err != nil {
				t.Fatalf("CanonicalPIPWithName(%s) error = %v", tc.raw, err)
			}
			if string(got) != tc.want {
				t.Errorf("CanonicalPIPWithName(%s) = %s, want %s", tc.raw, got, tc.want)
			}
		})
	}
}

func TestCanonicalPIPWithName_Rejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"null", "null"},
		{"array", "[]"},
		{"malformed object", `{"name":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := CanonicalPIPWithName([]byte(tc.raw), "subject.a"); err == nil {
				t.Errorf("CanonicalPIPWithName(%q) = %s, want error", tc.raw, got)
			}
		})
	}
}

func TestBuildTenantV3PIPs(t *testing.T) {
	t.Run("sorts rows, merges MAPPING in order before higher names, treats nil pipType as non-MAPPING, injects tenantId", func(t *testing.T) {
		rows := []TenantPIPInput{
			// Unsorted input: subject.z appears before subject.a; nil pipType is treated as non-MAPPING.
			{Name: "subject.z", Domain: "dZ", HasDomain: true, Raw: []byte(`{"name":"subject.stale_z","url":"http://z"}`)},
			{Name: "subject.m1", Domain: "dM", HasDomain: true, Raw: []byte(`{"name":"subject.m1","pipType":"MAPPING","productMapping":{"R":{"view":["p1"]}}}`)},
			{Name: "subject.a", Domain: "", HasDomain: false, Raw: []byte(`{"name":"subject.a","domain":"stale","pipType":"TOKEN","claim":"c"}`)},
		}
		items, canonicals, err := BuildTenantV3PIPs("acme", rows, false)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs error = %v", err)
		}
		if len(items) != 3 || len(canonicals) != 3 {
			t.Fatalf("BuildTenantV3PIPs counts = (%d, %d), want (3, 3)", len(items), len(canonicals))
		}
		wantNames := []string{"subject.a", "subject.permissions", "subject.z"}
		for i, wantName := range wantNames {
			var obj map[string]any
			if err := json.Unmarshal(items[i], &obj); err != nil {
				t.Fatalf("unmarshal item[%d]: %v", i, err)
			}
			if gotName, _ := obj["name"].(string); gotName != wantName {
				t.Errorf("item[%d].name = %q, want %q", i, gotName, wantName)
			}
			if gotTID, _ := obj["tenantId"].(string); gotTID != "acme" {
				t.Errorf("item[%d].tenantId = %q, want \"acme\"", i, gotTID)
			}
			if strings.Contains(string(canonicals[i]), `"tenantId"`) {
				t.Errorf("canonicals[%d] unexpectedly contains tenantId: %s", i, canonicals[i])
			}
		}
		// subject.a had HasDomain=false, so stale domain must be omitted.
		if strings.Contains(string(items[0]), `"domain"`) {
			t.Errorf("item[0] kept stale domain: %s", items[0])
		}
		// subject.z had stale JSON name, aligned to SQL Name.
		if !strings.Contains(string(canonicals[2]), `"name":"subject.z"`) || !strings.Contains(string(canonicals[2]), `"domain":"dZ"`) {
			t.Errorf("canonicals[2] = %s, want aligned name and domain", canonicals[2])
		}
	})

	t.Run("emits merged MAPPING at end when all non-MAPPING names sort before subject.permissions", func(t *testing.T) {
		rows := []TenantPIPInput{
			{Name: "subject.a", Domain: "d1", HasDomain: true, Raw: []byte(`{"name":"subject.a","pipType":"TOKEN","claim":"c"}`)},
			{Name: "subject.map", Domain: "d2", HasDomain: true, Raw: []byte(`{"name":"subject.map","pipType":"MAPPING","productMapping":{"R":{"view":["p1"]}}}`)},
		}
		items, _, err := BuildTenantV3PIPs("acme", rows, false)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs error = %v", err)
		}
		if len(items) != 2 {
			t.Fatalf("len(items) = %d, want 2", len(items))
		}
		if !strings.Contains(string(items[0]), `"name":"subject.a"`) || !strings.Contains(string(items[1]), `"name":"subject.permissions"`) {
			t.Errorf("order = [%s, %s], want [subject.a, subject.permissions]", items[0], items[1])
		}
	})

	t.Run("lone subject.permissions preserves domain, cacheable false, and emits when bare", func(t *testing.T) {
		rows := []TenantPIPInput{
			{Name: "subject.permissions", Domain: "billing", HasDomain: true, Raw: []byte(`{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","domain":"billing","cacheable":false}`)},
		}
		items, canonicals, err := BuildTenantV3PIPs("acme", rows, false)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs(lone bare) error = %v", err)
		}
		wantItem := `{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","domain":"billing","cacheable":false,"tenantId":"acme"}`
		wantCanon := `{"cacheable":false,"domain":"billing","name":"subject.permissions","pipType":"MAPPING","type":"UUID"}`
		if len(items) != 1 || string(items[0]) != wantItem {
			t.Errorf("items = %s, want [%s]", items, wantItem)
		}
		if len(canonicals) != 1 || string(canonicals[0]) != wantCanon {
			t.Errorf("canonicals = %s, want [%s]", canonicals, wantCanon)
		}
	})

	t.Run("suffixed MAPPING with only customMapping emits productMapping:{} and drops domain", func(t *testing.T) {
		rows := []TenantPIPInput{
			{Name: "subject.permissions.m", Domain: "billing", HasDomain: true, Raw: []byte(`{"name":"subject.permissions.m","pipType":"MAPPING","type":"UUID","domain":"billing","customMapping":{"subject.roles":{"R":["p1"]}},"cacheable":false}`)},
		}
		items, _, err := BuildTenantV3PIPs("acme", rows, false)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs(suffixed custom-only) error = %v", err)
		}
		wantItem := `{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"customMapping":{"subject.roles":{"R":["p1"]}},"cacheable":true,"tenantId":"acme"}`
		if len(items) != 1 || string(items[0]) != wantItem {
			t.Errorf("items = %s, want [%s]", items, wantItem)
		}
	})

	t.Run("bare suffixed MAPPING emits merged subject.permissions with empty productMapping", func(t *testing.T) {
		rows := []TenantPIPInput{
			{Name: "subject.permissions.empty", Domain: "d1", HasDomain: true, Raw: []byte(`{"name":"subject.permissions.empty","pipType":"MAPPING"}`)},
		}
		items, canonicals, err := BuildTenantV3PIPs("acme", rows, false)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs error = %v", err)
		}
		wantItem := `{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"cacheable":true,"tenantId":"acme"}`
		if len(items) != 1 || len(canonicals) != 1 || string(items[0]) != wantItem {
			t.Errorf("BuildTenantV3PIPs = (items=%s, canonicals=%d), want ([%s], 1)", items, len(canonicals), wantItem)
		}
	})

	t.Run("malformed MAPPING payload produces no subject.permissions item", func(t *testing.T) {
		rows := []TenantPIPInput{
			{Name: "subject.permissions.bad", Domain: "d1", HasDomain: true, Raw: []byte(`{"name":"subject.permissions.bad","pipType":"MAPPING","productMapping":123}`)},
		}
		items, canonicals, err := BuildTenantV3PIPs("acme", rows, false)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs error = %v", err)
		}
		if len(items) != 0 || len(canonicals) != 0 {
			t.Errorf("counts = (%d, %d), want (0, 0)", len(items), len(canonicals))
		}
	})

	t.Run("tolerant=true skips corrupt and null rows", func(t *testing.T) {
		corruptRows := []TenantPIPInput{
			{Name: "subject.bad_json", Raw: []byte(`{bad`)},
			{Name: "subject.null_doc", Raw: []byte(`null`)},
			{Name: "subject.bad_type", Raw: []byte(`{"name":"subject.bad_type","pipType":123}`)},
			{Name: "subject.good", Domain: "d1", HasDomain: true, Raw: []byte(`{"name":"subject.good","pipType":"TOKEN","claim":"c"}`)},
		}
		items, canonicals, err := BuildTenantV3PIPs("acme", corruptRows, true)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs(tolerant=true) error = %v", err)
		}
		if len(items) != 1 || len(canonicals) != 1 || !strings.Contains(string(items[0]), `"name":"subject.good"`) {
			t.Errorf("BuildTenantV3PIPs(tolerant=true) = (items=%d, canonicals=%d, %s), want (1, 1, subject.good)", len(items), len(canonicals), items)
		}
	})

	t.Run("tolerant=false rejects corrupt and null rows", func(t *testing.T) {
		for _, bad := range []TenantPIPInput{
			{Name: "subject.bad_json", Raw: []byte(`{bad`)},
			{Name: "subject.null_doc", Raw: []byte(`null`)},
			{Name: "subject.bad_type", Raw: []byte(`{"name":"subject.bad_type","pipType":123}`)},
		} {
			if _, _, err := BuildTenantV3PIPs("acme", []TenantPIPInput{bad}, false); err == nil {
				t.Errorf("BuildTenantV3PIPs(tolerant=false, %s) error = nil, want error", bad.Name)
			}
		}
	})
}

// countErrContext counts Err() calls while always returning nil.
type countErrContext struct {
	context.Context
	count atomic.Int32
}

func newCountErrContext() *countErrContext {
	return &countErrContext{Context: context.Background()}
}

func (c *countErrContext) Err() error {
	c.count.Add(1)
	return nil
}

// cancelAfterErrContext cancels after remaining Err() checks so cooperative
// loops stop deterministically mid-loop without timing dependence.
type cancelAfterErrContext struct {
	context.Context
	remaining atomic.Int32
}

func newCancelAfterErrContext(n int32) *cancelAfterErrContext {
	c := &cancelAfterErrContext{Context: context.Background()}
	c.remaining.Store(n)
	return c
}

func (c *cancelAfterErrContext) Err() error {
	if c.remaining.Add(-1) < 0 {
		return context.Canceled
	}
	return nil
}

func TestV3PIPs_CooperativeContextCancellation(t *testing.T) {
	t.Run("BuildTenantV3PIPsContext stops mid-row loop", func(t *testing.T) {
		rows := make([]TenantPIPInput, 8)
		for i := range rows {
			name := fmt.Sprintf("subject.p%d", i)
			rows[i] = TenantPIPInput{
				Name:      name,
				Domain:    "d1",
				HasDomain: true,
				Raw:       []byte(fmt.Sprintf(`{"name":%q,"pipType":"TOKEN","claim":"c"}`, name)),
			}
		}
		// Place malformed JSON on the final row with tolerant=false so removing
		// the input-loop ctx.Err() check fails with a JSON syntax error before
		// reaching the output loop.
		rows[7].Raw = []byte(`{bad`)
		ctx := newCancelAfterErrContext(3)
		_, _, err := BuildTenantV3PIPsContext(ctx, "acme", rows, false)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("BuildTenantV3PIPsContext = %v, want context.Canceled", err)
		}
	})

	t.Run("BuildTenantV3PIPsContext stops in ordinary output loop and trailing merged emission", func(t *testing.T) {
		// 5 non-mapping rows, 0 MAPPING rows -> insertedMerged == true so no
		// trailing check can mask the output loop. Exact total Err() checks = 12
		// (1 entry + 5 input + 1 MergeMappingPIPsContext entry + 5 output).
		nonMapRows := make([]TenantPIPInput, 5)
		for i := range nonMapRows {
			name := fmt.Sprintf("subject.%c", 'a'+i)
			nonMapRows[i] = TenantPIPInput{
				Name:      name,
				Domain:    "d1",
				HasDomain: true,
				Raw:       []byte(fmt.Sprintf(`{"name":%q,"pipType":"TOKEN","claim":"c"}`, name)),
			}
		}
		cnt1 := newCountErrContext()
		if _, _, err := BuildTenantV3PIPsContext(cnt1, "acme", nonMapRows, false); err != nil {
			t.Fatalf("dry run ordinary output: %v", err)
		}
		if got := cnt1.count.Load(); got != 12 {
			t.Fatalf("ordinary output dry-run Err() checks = %d, want 12", got)
		}
		if _, _, err := BuildTenantV3PIPsContext(newCancelAfterErrContext(10), "acme", nonMapRows, false); !errors.Is(err, context.Canceled) {
			t.Errorf("BuildTenantV3PIPsContext(output loop cancel at 10) = %v, want context.Canceled", err)
		}

		// 2 non-mapping rows sorting before subject.permissions + 1 bare MAPPING row ->
		// exact total Err() checks = 10 (1 entry + 3 input + 3 MergeMappingPIPsContext +
		// 2 output + 1 trailing !insertedMerged). Canceling at 9 hits only the trailing check.
		trailingRows := []TenantPIPInput{
			{Name: "subject.a", Domain: "d1", HasDomain: true, Raw: []byte(`{"name":"subject.a","pipType":"TOKEN","claim":"c"}`)},
			{Name: "subject.b", Domain: "d1", HasDomain: true, Raw: []byte(`{"name":"subject.b","pipType":"TOKEN","claim":"c"}`)},
			{Name: "subject.permissions.m", Domain: "d1", HasDomain: true, Raw: []byte(`{"name":"subject.permissions.m","pipType":"MAPPING"}`)},
		}
		cnt2 := newCountErrContext()
		if _, _, err := BuildTenantV3PIPsContext(cnt2, "acme", trailingRows, false); err != nil {
			t.Fatalf("dry run trailing merged: %v", err)
		}
		if got := cnt2.count.Load(); got != 10 {
			t.Fatalf("trailing merged dry-run Err() checks = %d, want 10", got)
		}
		if _, _, err := BuildTenantV3PIPsContext(newCancelAfterErrContext(9), "acme", trailingRows, false); !errors.Is(err, context.Canceled) {
			t.Errorf("BuildTenantV3PIPsContext(trailing merged cancel at 9) = %v, want context.Canceled", err)
		}
	})

	t.Run("MergeMappingPIPsContext stops in non-mapping output loop", func(t *testing.T) {
		pipType := pipTypeMapping
		tokenType := "TOKEN"
		pips := []PIP{
			{Name: "subject.permissions.m", PipType: &pipType},
		}
		for i := range 5 {
			pips = append(pips, PIP{
				Name:    fmt.Sprintf("subject.%c", 'a'+i),
				PipType: &tokenType,
			})
		}
		// 1 entry + 6 classify + 1 mapping loop + 5 nonMapping output = 13.
		cnt := newCountErrContext()
		if _, err := MergeMappingPIPsContext(cnt, pips); err != nil {
			t.Fatalf("dry run MergeMappingPIPsContext non-mapping output: %v", err)
		}
		if got := cnt.count.Load(); got != 13 {
			t.Fatalf("MergeMappingPIPsContext dry-run Err() checks = %d, want 13", got)
		}
		if _, err := MergeMappingPIPsContext(newCancelAfterErrContext(11), pips); !errors.Is(err, context.Canceled) {
			t.Errorf("MergeMappingPIPsContext(non-mapping output cancel at 11) = %v, want context.Canceled", err)
		}
	})

	t.Run("MergeMappingPIPsContext stops in multi-mapping loop without inner parsing masking", func(t *testing.T) {
		pipType := pipTypeMapping
		pips := make([]PIP, 6)
		for i := range pips {
			// Absent ProductMapping and CustomMapping so parsePermissionMappingContext
			// is never called and cannot mask the for _, p := range mapping check.
			pips[i] = PIP{
				Name:    fmt.Sprintf("subject.permissions.%d", i),
				PipType: &pipType,
			}
		}
		// 1 entry + 6 classification = 7 checks; remaining=9 cancels at mapping[2].
		ctx := newCancelAfterErrContext(9)
		_, err := MergeMappingPIPsContext(ctx, pips)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("MergeMappingPIPsContext = %v, want context.Canceled", err)
		}
	})

	t.Run("parsePermissionMappingContext stops at outer, middle, and inner loops without masking", func(t *testing.T) {
		cases := []struct {
			name      string
			raw       string
			remaining int32
		}{
			{name: "outer attr loop", raw: `{"a":{},"b":{},"c":{},"d":{}}`, remaining: 2},
			{name: "middle val loop", raw: `{"a":{"v1":[],"v2":[],"v3":[],"v4":[]}}`, remaining: 3},
			{name: "inner perms loop", raw: `{"a":{"v1":["p1","p2","p3","p4"]}}`, remaining: 4},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, ok, err := parsePermissionMappingContext(context.Background(), json.RawMessage(tc.raw)); err != nil || !ok {
					t.Fatalf("parsePermissionMappingContext(live, %s) = (ok=%v, err=%v), want (true, nil)", tc.name, ok, err)
				}
				_, _, err := parsePermissionMappingContext(newCancelAfterErrContext(tc.remaining), json.RawMessage(tc.raw))
				if !errors.Is(err, context.Canceled) {
					t.Errorf("parsePermissionMappingContext(%s) = %v, want context.Canceled", tc.name, err)
				}
			})
		}

		// Single large subject.permissions via MergeMappingPIPsContext returns context.Canceled instead of silently skipping.
		pipType := pipTypeMapping
		_, err := MergeMappingPIPsContext(newCancelAfterErrContext(5), []PIP{{
			Name:           subjectPermissionsName,
			PipType:        &pipType,
			ProductMapping: json.RawMessage(`{"a":{"v1":["p1","p2","p3","p4","p5"]}}`),
		}})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("MergeMappingPIPsContext(single subject.permissions) = %v, want context.Canceled", err)
		}
	})

	t.Run("mergePermissionMapContext stops at outer, middle, and inner loops without masking", func(t *testing.T) {
		outerSrc := map[string]map[string]map[string]struct{}{"a": {}, "b": {}, "c": {}, "d": {}}
		if err := mergePermissionMapContext(newCancelAfterErrContext(2), map[string]map[string]map[string]struct{}{}, outerSrc); !errors.Is(err, context.Canceled) {
			t.Errorf("mergePermissionMapContext(outer) = %v, want context.Canceled", err)
		}
		midSrc := map[string]map[string]map[string]struct{}{"a": {"v1": {}, "v2": {}, "v3": {}, "v4": {}}}
		if err := mergePermissionMapContext(newCancelAfterErrContext(3), map[string]map[string]map[string]struct{}{}, midSrc); !errors.Is(err, context.Canceled) {
			t.Errorf("mergePermissionMapContext(middle) = %v, want context.Canceled", err)
		}
		innerSrc := map[string]map[string]map[string]struct{}{"a": {"v1": {"p1": {}, "p2": {}, "p3": {}, "p4": {}}}}
		if err := mergePermissionMapContext(newCancelAfterErrContext(4), map[string]map[string]map[string]struct{}{}, innerSrc); !errors.Is(err, context.Canceled) {
			t.Errorf("mergePermissionMapContext(inner) = %v, want context.Canceled", err)
		}
	})

	t.Run("sortPermissionMapContext stops at outer, middle, and inner loops without masking", func(t *testing.T) {
		outerM := map[string]map[string]map[string]struct{}{"a": {}, "b": {}, "c": {}, "d": {}}
		if _, err := sortPermissionMapContext(newCancelAfterErrContext(2), outerM); !errors.Is(err, context.Canceled) {
			t.Errorf("sortPermissionMapContext(outer) = %v, want context.Canceled", err)
		}
		midM := map[string]map[string]map[string]struct{}{"a": {"v1": {}, "v2": {}, "v3": {}, "v4": {}}}
		if _, err := sortPermissionMapContext(newCancelAfterErrContext(3), midM); !errors.Is(err, context.Canceled) {
			t.Errorf("sortPermissionMapContext(middle) = %v, want context.Canceled", err)
		}
		innerM := map[string]map[string]map[string]struct{}{"a": {"v1": {"p1": {}, "p2": {}, "p3": {}, "p4": {}}}}
		if _, err := sortPermissionMapContext(newCancelAfterErrContext(4), innerM); !errors.Is(err, context.Canceled) {
			t.Errorf("sortPermissionMapContext(inner) = %v, want context.Canceled", err)
		}
	})
}
