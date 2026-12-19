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

func TestApplyStoredPolicySetMetadata(t *testing.T) {
	t.Run("preserves matching uppercase UUID and overwrites status, type, domain", func(t *testing.T) {
		ps := PolicySet{
			PolicySetID: "AAAAAAAA-1111-4111-8111-111111111111",
			Status:      "DRAFT",
			Type:        "DEFAULT",
			Domain:      "old",
		}
		ApplyStoredPolicySetMetadata(&ps, "aaaaaaaa-1111-4111-8111-111111111111", "ACTIVE", "SIMPLIFIED", "newDom", true)
		if ps.PolicySetID != "AAAAAAAA-1111-4111-8111-111111111111" || ps.Status != "ACTIVE" || ps.Type != "SIMPLIFIED" || ps.Domain != "newDom" {
			t.Errorf("got = %+v, want uppercase ID with ACTIVE/SIMPLIFIED/newDom", ps)
		}
	})

	t.Run("overwrites missing or mismatched ID and clears domain when hasDomain is false", func(t *testing.T) {
		missingID := PolicySet{PolicySetID: "", Domain: "stale"}
		ApplyStoredPolicySetMetadata(&missingID, "aaaaaaaa-1111-4111-8111-111111111111", "", "", "ignored", false)
		if missingID.PolicySetID != "aaaaaaaa-1111-4111-8111-111111111111" || missingID.Domain != "" {
			t.Errorf("missing ID got = (id=%q domain=%q), want (aaaaaaaa-1111-4111-8111-111111111111, \"\")", missingID.PolicySetID, missingID.Domain)
		}

		mismatched := PolicySet{PolicySetID: "bbbbbbbb-1111-4111-8111-111111111111", Domain: "stale"}
		ApplyStoredPolicySetMetadata(&mismatched, "aaaaaaaa-1111-4111-8111-111111111111", "", "", "ignored", false)
		if mismatched.PolicySetID != "aaaaaaaa-1111-4111-8111-111111111111" || mismatched.Domain != "" {
			t.Errorf("mismatched ID got = (id=%q domain=%q), want (aaaaaaaa-1111-4111-8111-111111111111, \"\")", mismatched.PolicySetID, mismatched.Domain)
		}

		empty := PolicySet{Status: "INACTIVE", Type: "DEFAULT"}
		ApplyStoredPolicySetMetadata(&empty, "", "", "", "", false)
		if empty.PolicySetID != "" || empty.Status != "INACTIVE" || empty.Type != "DEFAULT" {
			t.Errorf("empty SQL args altered struct: got %+v", empty)
		}
	})
}

func TestCanonicalPolicySetWithMetadata_FullBranches(t *testing.T) {
	const id = "aaaaaaaa-1111-4111-8111-111111111111"
	cases := []struct {
		name      string
		raw       string
		id        string
		status    string
		typ       string
		domain    string
		hasDomain bool
		want      string
	}{
		{
			name:      "keeps uppercase policySetId when case-insensitively equal",
			raw:       `{"policySetId":"` + strings.ToUpper(id) + `","status":"DRAFT","type":"DEFAULT","x":1}`,
			id:        id,
			status:    "ACTIVE",
			typ:       "SIMPLIFIED",
			domain:    "dom1",
			hasDomain: true,
			want:      `{"domain":"dom1","policySetId":"` + strings.ToUpper(id) + `","status":"ACTIVE","type":"SIMPLIFIED","x":1}`,
		},
		{
			name:      "replaces mismatched and non-string policySetId",
			raw:       `{"policySetId":123,"name":"N"}`,
			id:        id,
			status:    "ACTIVE",
			typ:       "DEFAULT",
			hasDomain: false,
			want:      `{"name":"N","policySetId":"` + id + `","status":"ACTIVE","type":"DEFAULT"}`,
		},
		{
			name:      "leaves fields untouched when SQL values are empty",
			raw:       `{"policySetId":"orig","status":"DRAFT","type":"DEFAULT"}`,
			id:        "",
			status:    "",
			typ:       "",
			hasDomain: false,
			want:      `{"policySetId":"orig","status":"DRAFT","type":"DEFAULT"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalPolicySetWithMetadata([]byte(tc.raw), tc.id, tc.status, tc.typ, tc.domain, tc.hasDomain)
			if err != nil {
				t.Fatalf("CanonicalPolicySetWithMetadata(%s) error = %v", tc.raw, err)
			}
			if string(got) != tc.want {
				t.Errorf("CanonicalPolicySetWithMetadata(%s) = %s, want %s", tc.raw, got, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"null", "null"},
		{"array", "[]"},
		{"malformed", "{bad"},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			if got, err := CanonicalPolicySetWithMetadata([]byte(tc.raw), id, "ACTIVE", "DEFAULT", "", false); err == nil {
				t.Errorf("CanonicalPolicySetWithMetadata(%q) = %s, want error", tc.raw, got)
			}
		})
	}
}

func TestTenantJSONAndExportPolicySetV3Bytes(t *testing.T) {
	t.Run("TenantJSON disables HTML escaping", func(t *testing.T) {
		tid, err := TenantJSON("acme<>&")
		if err != nil {
			t.Fatalf("TenantJSON error = %v", err)
		}
		if string(tid) != `"acme<>&"` {
			t.Errorf("TenantJSON = %s, want \"acme<>&\"", tid)
		}
	})

	// Exact 65536-rune expression must rewrite even when skipOversizedRewrite=true;
	// 65537-rune expression must be preserved when skipOversizedRewrite=true and rewritten when false.
	const prefix = "subject.isM2M OR resource.x == '"
	exactExpr := prefix + strings.Repeat("a", MaxExprCharsForSizing-len(prefix)-1) + "'"
	overExpr := prefix + strings.Repeat("a", MaxExprCharsForSizing-len(prefix)) + "'"

	rawDoc, err := encode(map[string]any{
		"policySetId": "11111111-1111-4111-8111-111111111111",
		"name":        "Root",
		"status":      "ACTIVE",
		"type":        "DEFAULT",
		"target":      exactExpr,
		"policies": []map[string]any{
			{
				"policyId": "22222222-2222-4222-8222-222222222222",
				"name":     "P1",
				"target":   "subject.isM2M",
				"rules": []map[string]any{
					{
						"ruleId":    "33333333-3333-4333-8333-333333333333",
						"effect":    "ALLOW",
						"target":    "subject.isM2M",
						"condition": overExpr,
					},
				},
			},
		},
		"policySets": []map[string]any{
			{
				"policySetId": "44444444-4444-4444-8444-444444444444",
				"name":        "Child",
				"status":      "ACTIVE",
				"type":        "DEFAULT",
			},
		},
	})
	if err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
	tenantRaw, err := TenantJSON("acme")
	if err != nil {
		t.Fatalf("TenantJSON(acme): %v", err)
	}

	t.Run("skipOversizedRewrite=true rewrites 65536 runes and preserves 65537 runes", func(t *testing.T) {
		skipped, err := ExportPolicySetV3Bytes(rawDoc, tenantRaw, true)
		if err != nil {
			t.Fatalf("ExportPolicySetV3Bytes(skip=true) error = %v", err)
		}
		var gotSkipped map[string]any
		if err := json.Unmarshal(skipped, &gotSkipped); err != nil {
			t.Fatalf("unmarshal skipped: %v", err)
		}
		if rootTarget, _ := gotSkipped["target"].(string); !strings.Contains(rootTarget, "ROLE_M2M") {
			t.Errorf("skip=true exact 65536 target prefix = %.80q, want ROLE_M2M", rootTarget)
		}
		if !strings.Contains(string(skipped), overExpr) {
			t.Errorf("skip=true rewrote 65537-rune rule condition; want raw subject.isM2M preserved")
		}
		if n := strings.Count(string(skipped), `"tenantId":"acme"`); n != 4 {
			t.Errorf("tenantId count = %d, want 4 (root, policy, rule, child)", n)
		}
		if n := strings.Count(string(skipped), `"policySets":[]`); n != 1 {
			t.Errorf("empty leaf policySets count = %d, want 1", n)
		}
	})

	t.Run("skipOversizedRewrite=false rewrites oversized expressions", func(t *testing.T) {
		full, err := ExportPolicySetV3Bytes(rawDoc, tenantRaw, false)
		if err != nil {
			t.Fatalf("ExportPolicySetV3Bytes(skip=false) error = %v", err)
		}
		if strings.Contains(string(full), "subject.isM2M") {
			t.Errorf("skip=false left subject.isM2M unrewritten")
		}
	})

	t.Run("rejects invalid JSON", func(t *testing.T) {
		if _, err := ExportPolicySetV3Bytes([]byte(`{bad`), tenantRaw, false); err == nil {
			t.Errorf("ExportPolicySetV3Bytes(invalid JSON) error = nil, want error")
		}
	})
}
