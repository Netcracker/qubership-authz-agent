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
	"strings"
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
