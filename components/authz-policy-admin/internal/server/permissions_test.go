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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

const permissionsByRoleBase = "/access/v1/permissions/list/"

func TestPermissionsList_ActiveOnlyDeprecationQuotesBudgetAndCorrupt(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	mux := handlerFor(t, srv.PublicPort())

	// Seed ACTIVE and DRAFT policy sets.
	importBody := `[
		{
			"policySetId": "11111111-1111-4111-8111-111111111111",
			"name": "ActiveSet",
			"description": "Set desc",
			"status": "ACTIVE",
			"deprecated": true,
			"target": "'p_shared' IN subject.permissions",
			"policies": [{
				"policyId": "22222222-2222-4222-8222-222222222222",
				"name": "NestedPol",
				"description": "Pol desc",
				"rules": [{
					"ruleId": "33333333-3333-4333-8333-333333333333",
					"name": "Rule1",
					"condition": "subject.permissions CONTAINS ANY 'p_dep_only', 'p_shared' AND resource.x == 'subject.permissions CONTAINS ignored' AND subject.permissions IS SUBSET 'p_subset_ignored'",
					"effect": "ALLOW"
				}]
			}]
		},
		{
			"policySetId": "44444444-4444-4444-8444-444444444444",
			"name": "SecondActive",
			"status": "ACTIVE",
			"target": "subject.permissions CONTAINS 'p_shared'"
		},
		{
			"policySetId": "55555555-5555-4555-8555-555555555555",
			"name": "DraftSet",
			"status": "DRAFT",
			"target": "'p_draft_only' IN subject.permissions"
		}
	]`
	if rec := do(t, mux, http.MethodPost, importPath, importBody); rec.Code != http.StatusOK {
		t.Fatalf("import policy sets = %d %s", rec.Code, rec.Body)
	}
	before := stored(t, config)

	// Invalid tenant selector answers 400.
	if rec := do(t, mux, http.MethodGet, permissionsListPath+"?tenant_id=bad%0Atenant", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid tenant = %d %s, want 400", rec.Code, rec.Body)
	}

	rec := do(t, mux, http.MethodGet, permissionsListPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET permissions/list = %d %s", rec.Code, rec.Body)
	}
	var list []model.PermissionSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(list) != 2 || list[0].Name != "p_dep_only" || list[1].Name != "p_shared" {
		t.Fatalf("permissions list = %+v, want [p_dep_only, p_shared]", list)
	}
	if !list[0].Deprecated || list[1].Deprecated {
		t.Errorf("deprecated flags = (%v, %v), want (true, false)", list[0].Deprecated, list[1].Deprecated)
	}
	if list[1].DescriptionFromName == nil || !strings.Contains(*list[1].DescriptionFromName, "\n") {
		t.Errorf("p_shared.DescriptionFromName = %v, want newline-joined names", list[1].DescriptionFromName)
	}
	assertDBUnchanged(t, "read-only GET permissions/list", stored(t, config), before)

	// Export budget exceeded answers 500.
	srv.permissionsExportBudget = 10
	if rec := do(t, mux, http.MethodGet, permissionsListPath, ""); rec.Code != http.StatusInternalServerError {
		t.Errorf("over export budget = %d %s, want 500", rec.Code, rec.Body)
	}
	srv.permissionsExportBudget = maxPermissionsExportBytes

	// Corrupt ACTIVE row answers 500.
	exec(t, config,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		 ('acme', '66666666-6666-4666-8666-666666666666', 'ACTIVE', 'DEFAULT', NULL, '{"policies":1}'::jsonb)`)
	if rec := do(t, mux, http.MethodGet, permissionsListPath, ""); rec.Code != http.StatusInternalServerError {
		t.Errorf("corrupt ACTIVE row = %d %s, want 500", rec.Code, rec.Body)
	}
}

func TestPermissionsByRole_LevelsRawHTTPPathAndIsolation(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	mux := handlerFor(t, srv.PublicPort())

	// Seed product-only MAPPING PIP + TOKEN PIP named subject.permissions_v2 with customMapping (ignored).
	if rec := do(t, mux, http.MethodPut, pipsPath+"billing", `[
		{"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["p1","p2"],"ROLE\u00a0NBSP":["p_nbsp"],"a/b":["p_slash"]}}},
		{"name":"subject.permissions_v2","pipType":"TOKEN","claim":"c","customMapping":{"subject.roles":{"ROLE_ADMIN":["ignored"]}}}
	]`); rec.Code != http.StatusCreated {
		t.Fatalf("seed pips = %d %s", rec.Code, rec.Body)
	}

	// Default effective level is product (ignoring TOKEN PIP's customMapping).
	rec := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET role default level = %d %s", rec.Code, rec.Body)
	}
	var resp model.PermissionsByRoleResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode resp: %v", err)
	}
	if resp.Level != "product" || len(resp.Permissions) != 2 {
		t.Fatalf("resp = %+v, want product with 2 permissions", resp)
	}

	// Explicit ?level=custom overrides effective product level during the product-only phase.
	custOverride := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN?level=custom", "")
	if custOverride.Code != http.StatusOK || custOverride.Body.String() != `{"level":"custom","permissions":[]}` {
		t.Errorf("product-only explicit ?level=custom = %d %s, want 200 {\"level\":\"custom\",\"permissions\":[]}",
			custOverride.Code, custOverride.Body)
	}

	// Verbatim U+00A0 role and percent-encoded slash %2f work over the wire.
	nbspRec := do(t, mux, http.MethodGet, permissionsByRoleBase+url.PathEscape("ROLE\u00a0NBSP"), "")
	if nbspRec.Code != http.StatusOK || !strings.Contains(nbspRec.Body.String(), `"p_nbsp"`) {
		t.Errorf("NBSP role = %d %s, want 200 with p_nbsp", nbspRec.Code, nbspRec.Body)
	}
	slashRec := do(t, mux, http.MethodGet, permissionsByRoleBase+"a%2fb", "")
	if slashRec.Code != http.StatusOK || !strings.Contains(slashRec.Body.String(), `"p_slash"`) {
		t.Errorf("encoded slash role = %d %s, want 200 with p_slash", slashRec.Code, slashRec.Body)
	}

	// Invalid level, invalid tenant, blank/control role -> 400.
	for _, p := range []string{
		permissionsByRoleBase + "ROLE_ADMIN?level=bogus",
		permissionsByRoleBase + "ROLE_ADMIN?tenant_id=bad%0Atenant",
		permissionsByRoleBase + "%20",
		permissionsByRoleBase + "bad%0Arole",
		permissionsByRoleBase + "bad%09role",
	} {
		if r := do(t, mux, http.MethodGet, p, ""); r.Code != http.StatusBadRequest {
			t.Errorf("GET %s = %d %s, want 400", p, r.Code, r.Body)
		}
	}

	// Over-the-wire raw HTTP checks: stray percent-encoding, interior dot-segments,
	// trailing dot-segment 404, absolute-form target, and oversized request line 431.
	addr := serve(t, context.Background(), srv.PublicPort(), discardLog{})
	authLine := "Authorization: " + testAuthHeader() + "\r\n"
	for _, tc := range []struct {
		name       string
		rawReq     string
		wantStatus int
		wantSub    string
	}{
		{"stray percent", "GET /access/v1/permissions/list/%%370 HTTP/1.1\r\nHost: test\r\n" + authLine + "\r\n", http.StatusBadRequest, "FORMAT_INVALID"},
		{"invalid utf8 percent encoding", "GET /access/v1/permissions/list/%FF HTTP/1.1\r\nHost: test\r\n" + authLine + "\r\n", http.StatusBadRequest, "FORMAT_INVALID"},
		{"encoded prefix with stray percent", "GET /access/v1/permissions/%6cist/%%370 HTTP/1.1\r\nHost: test\r\n" + authLine + "\r\n", http.StatusBadRequest, "FORMAT_INVALID"},
		{"absolute-form with stray percent", "GET http://test/access/v1/permissions/list/%%370 HTTP/1.1\r\nHost: test\r\n" + authLine + "\r\n", http.StatusBadRequest, "FORMAT_INVALID"},
		{"interior single dot", "GET /access/v1/permissions/list/./ROLE_ADMIN HTTP/1.1\r\nHost: test\r\n" + authLine + "\r\n", http.StatusOK, `"p1"`},
		{"interior double dot", "GET /access/v1/permissions/list/a/../ROLE_ADMIN HTTP/1.1\r\nHost: test\r\n" + authLine + "\r\n", http.StatusOK, `"p1"`},
		{"interior encoded double dot", "GET /access/v1/permissions/list/a/.%2e/ROLE_ADMIN HTTP/1.1\r\nHost: test\r\n" + authLine + "\r\n", http.StatusOK, `"p1"`},
		{"trailing dot segment 404", "GET /access/v1/permissions/list/ROLE_ADMIN/. HTTP/1.1\r\nHost: test\r\n" + authLine + "\r\n", http.StatusNotFound, ""},
		{"oversized request line 431", "GET /access/v1/permissions/list/" + strings.Repeat("R", headerLimit+100) + " HTTP/1.1\r\nHost: test\r\n\r\n", http.StatusRequestHeaderFieldsTooLarge, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := exchange(t, addr, "", writeString(tc.rawReq))
			if resp.StatusCode != tc.wantStatus || (tc.wantSub != "" && !strings.Contains(string(body), tc.wantSub)) {
				t.Errorf("%s: got %d %s, want %d containing %q", tc.name, resp.StatusCode, string(body), tc.wantStatus, tc.wantSub)
			}
		})
	}

	// Empty {} customMapping switches effective level to custom.
	if rec := do(t, mux, http.MethodPut, pipsPath+"billing", `[
		{"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["p1"]}},"customMapping":{}}
	]`); rec.Code != http.StatusCreated {
		t.Fatalf("update with empty customMapping = %d %s", rec.Code, rec.Body)
	}
	rec = do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"level":"custom"`) {
		t.Errorf("effective level with empty customMapping = %d %s, want level custom", rec.Code, rec.Body)
	}

	// Distinct product and custom assignments across two permission MAPPING PIPs
	// verify successful 200 responses for omitted, ?level=, ?level=custom, and explicit ?level=product
	// (overriding effective custom) with sorted multi-PIP attribution.
	if rec := do(t, mux, http.MethodPut, pipsPath+"billing", `[
		{"name":"subject.permissions.a","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["p_prod_a","p_shared"]}}},
		{"name":"subject.permissions.b","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["p_shared"]}},"customMapping":{"subject.roles":{"ROLE_ADMIN":["p_cust_b"]}}}
	]`); rec.Code != http.StatusCreated {
		t.Fatalf("seed two permission PIPs = %d %s", rec.Code, rec.Body)
	}
	for _, q := range []string{"", "?level=", "?level=custom"} {
		r := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN"+q, "")
		want := `{"level":"custom","permissions":[{"permission":"p_cust_b","pipNames":["subject.permissions.b"]}]}`
		if r.Code != http.StatusOK || r.Body.String() != want {
			t.Errorf("GET ROLE_ADMIN%s = %d %s, want 200 %s", q, r.Code, r.Body, want)
		}
	}
	prodExplicit := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN?level=product", "")
	wantProd := `{"level":"product","permissions":[{"permission":"p_prod_a","pipNames":["subject.permissions.a"]},{"permission":"p_shared","pipNames":["subject.permissions.a","subject.permissions.b"]}]}`
	if prodExplicit.Code != http.StatusOK || prodExplicit.Body.String() != wantProd {
		t.Errorf("GET ROLE_ADMIN?level=product = %d %s, want 200 %s", prodExplicit.Code, prodExplicit.Body, wantProd)
	}

	// Restore single subject.permissions row for the remaining export-budget and corrupt-level checks.
	if rec := do(t, mux, http.MethodPut, pipsPath+"billing", `[
		{"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["p1"]}},"customMapping":{}}
	]`); rec.Code != http.StatusCreated {
		t.Fatalf("restore single pip = %d %s", rec.Code, rec.Body)
	}

	// Export budget 500.
	srv.permissionsExportBudget = 5
	if rec := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN?level=product", ""); rec.Code != http.StatusInternalServerError {
		t.Errorf("over export budget = %d %s, want 500", rec.Code, rec.Body)
	}
	srv.permissionsExportBudget = maxPermissionsExportBytes

	// Corrupt mapping confined to the UNSELECTED level still returns 500.
	exec(t, config, `UPDATE pips SET document = '{"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["p1"]}},"customMapping":{"subject.roles":{"ROLE_ADMIN":[123]}}}'::jsonb WHERE tenant = 'acme' AND name = 'subject.permissions'`)
	if rec := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN?level=product", ""); rec.Code != http.StatusInternalServerError {
		t.Errorf("corrupt unselected customMapping = %d %s, want 500", rec.Code, rec.Body)
	}
	// store.listPermissionsByRole with omitted level ("") aborts early on 100k-permission DB row
	// without pre-decoding all permissions, and HTTP omitted-level read returns 500 on malformed customMapping.
	t.Run("store effective-level listPermissionsByRole bounds 100k decode and preserves 500 on corrupt mapping", func(t *testing.T) {
		cfgBig := migratedDatabase(t)
		srvBig := newServer(t, poolOn(t, cfgBig), discardLog{}, "acme")
		muxBig := handlerFor(t, srvBig.PublicPort())
		var sb strings.Builder
		sb.WriteString(`{"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"ADMIN":[`)
		for i := range 100000 {
			if i > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, `"p%05d"`, i)
		}
		sb.WriteString(`]}}}`)
		exec(t, cfgBig, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.permissions', NULL, '`+sb.String()+`'::jsonb)`)

		raw, exceeded, err := srvBig.st.listPermissionsByRole(context.Background(), "acme", "ADMIN", "", 4096)
		if err != nil || !exceeded || raw != nil {
			t.Fatalf("listPermissionsByRole(level=\"\", 4096) = (len=%d, exceeded=%v, err=%v), want (nil, true, nil)", len(raw), exceeded, err)
		}
		// Verify store.listPermissionsByRole with omitted level ("") aborts early without
		// pre-decoding all 100,000 permissions (EffectivePermissionsLevel would allocate >200,000 objects).
		allocs := testing.AllocsPerRun(3, func() {
			r, exc, errRun := srvBig.st.listPermissionsByRole(context.Background(), "acme", "ADMIN", "", 4096)
			if errRun != nil || !exc || r != nil {
				t.Fatalf("alloc run listPermissionsByRole = (len=%d, exceeded=%v, err=%v)", len(r), exc, errRun)
			}
		})
		if allocs > 20000 {
			t.Errorf("store.listPermissionsByRole(level=\"\", 4096) performed %.0f allocs for 100k-permission row (want <= 20000; pre-decode bypass?)", allocs)
		}

		// Corrupt customMapping on a second PIP still returns HTTP 500 on omitted-level GET.
		exec(t, cfgBig, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.permissions.bad', 'd', '{"name":"subject.permissions.bad","pipType":"MAPPING","customMapping":{"bad":1}}'::jsonb)`)
		if rec := do(t, muxBig, http.MethodGet, permissionsByRoleBase+"ADMIN", ""); rec.Code != http.StatusInternalServerError {
			t.Errorf("omitted-level GET with corrupt customMapping = %d %s, want 500", rec.Code, rec.Body)
		}
	})
}

func TestAssignPermissions_EndToEndSemanticsLimitsAndEdgeCases(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// 1. Seed subject.permissions.billing (product-only).
	if rec := do(t, mux, http.MethodPut, pipsPath+"billing", `[
		{"name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["p1"]}}}
	]`); rec.Code != http.StatusCreated {
		t.Fatalf("seed billing pip = %d %s", rec.Code, rec.Body)
	}
	beforeNoOp := stored(t, config)

	// 2. Empty custom removal on product-only tenant is a true no-op: leaves
	// documents, effective "product" level, and revision unchanged.
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"UNUSED","level":"custom","mapping":[]}`); rec.Code != http.StatusOK {
		t.Fatalf("empty custom removal = %d %s, want 200", rec.Code, rec.Body)
	}
	if got := stored(t, config); got != beforeNoOp {
		t.Fatalf("empty custom removal mutated DB:\ngot:\n%s\nwant:\n%s", got, beforeNoOp)
	}

	// 3. Explicit-only assignment targeting subject.permissions.billing does NOT
	// auto-create subject.permissions (verified via export and source_elements),
	// and preserves U+00A0 verbatim in permission names.
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_ADMIN","level":null,"mapping":[{"permission":"p1"},{"permission":"p\u00a02","pipNames":["subject.permissions.billing"]}]}`); rec.Code != http.StatusOK {
		t.Fatalf("explicit billing assign = %d %s", rec.Code, rec.Body)
	}
	exportRec := do(t, mux, http.MethodGet, pipExportPath, "")
	if strings.Contains(exportRec.Body.String(), `"name":"subject.permissions"`) {
		t.Errorf("subject.permissions was auto-created unexpectedly: %s", exportRec.Body)
	}
	roleRec := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "")
	if !strings.Contains(roleRec.Body.String(), "\"p\u00a02\"") || !strings.Contains(roleRec.Body.String(), `"p1"`) {
		t.Errorf("role permissions after explicit assign = %s", roleRec.Body)
	}

	// 4. Re-posting identical assignment (and empty level refusal) is a no-op.
	beforeSame := stored(t, config)
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_ADMIN","mapping":[{"permission":"p1"},{"permission":"p\u00a02"}]}`); rec.Code != http.StatusOK {
		t.Fatalf("no-op assign = %d %s", rec.Code, rec.Body)
	}
	assertDBUnchanged(t, "no-op assign", stored(t, config), beforeSame)
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_ADMIN","level":"","mapping":[{"permission":"p1"}]}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Provided level '' is incorrect") {
		t.Errorf("empty level = %d %s, want 400 Provided level '' is incorrect", rec.Code, rec.Body)
	}
	assertDBUnchanged(t, "refused empty level", stored(t, config), beforeSame)

	// 5. Fallback entry for new permission auto-creates subject.permissions (+1 source_elements)
	// and preserves U+00A0 in verbatim role round-trip.
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"ROLE\u00a0NBSP","mapping":[{"permission":"p_new"}]}`); rec.Code != http.StatusOK {
		t.Fatalf("auto-create assign = %d %s", rec.Code, rec.Body)
	}
	var elems int64
	if err := pgtest.Connect(t, config).QueryRow(context.Background(), `SELECT source_elements FROM admin_state WHERE id = 1`).Scan(&elems); err != nil {
		t.Fatalf("read source_elements: %v", err)
	}
	if elems != 2 {
		t.Errorf("source_elements after auto-create = %d, want 2", elems)
	}
	nbspRec := do(t, mux, http.MethodGet, permissionsByRoleBase+url.PathEscape("ROLE\u00a0NBSP"), "")
	if nbspRec.Code != http.StatusOK || !strings.Contains(nbspRec.Body.String(), `"p_new"`) {
		t.Errorf("NBSP role after assign = %d %s", nbspRec.Code, nbspRec.Body)
	}

	// 6. Verify v3/config/pips parity & collection_sizes exact match.
	v3Rec := do(t, mux, http.MethodGet, v3PIPsPath, "")
	if v3Rec.Code != http.StatusOK {
		t.Fatalf("GET v3/config/pips = %d %s", v3Rec.Code, v3Rec.Body)
	}
	var v3ColBytes, v3ColCount int64
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&v3ColBytes, &v3ColCount); err != nil {
		t.Fatalf("read collection_sizes v3_pips: %v", err)
	}
	if want := v3ResponseBytes(collectionPIPs, v3ColBytes, v3ColCount); int64(v3Rec.Body.Len()) != want {
		t.Errorf("v3/config/pips body len = %d, collection_sizes predicts %d", v3Rec.Body.Len(), want)
	}

	// 7. NBSP vs ASCII space stay distinct permissions, and repeated identical permissions merge (C2, C6).
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_DUP","mapping":[{"permission":"a\u00a0b","pipNames":["subject.permissions.billing"]},{"permission":"a b","pipNames":["subject.permissions"]},{"permission":"a b","pipNames":["subject.permissions.billing"]}]}`); rec.Code != http.StatusOK {
		t.Errorf("distinct NBSP + merged duplicate permission = %d %s, want 200", rec.Code, rec.Body)
	}
	dupRoleRec := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_DUP", "")
	if !strings.Contains(dupRoleRec.Body.String(), "\"a\u00a0b\"") || !strings.Contains(dupRoleRec.Body.String(), `"a b"`) {
		t.Errorf("ROLE_DUP permissions = %s, want both verbatim a\\u00a0b and merged a b", dupRoleRec.Body)
	}

	// 8. Combined CheckStorable + ReadAssignPermissionsWithBudget shared 64-diagnostic cap over HTTP.
	var capBody strings.Builder
	capBody.WriteString(`{"role":"R\u0000bad","mapping":[`)
	for i := range 80 {
		if i > 0 {
			capBody.WriteByte(',')
		}
		capBody.WriteString(`{"permission":""}`)
	}
	capBody.WriteString(`]}`)
	capRec := do(t, mux, http.MethodPost, permissionsAssignPath, capBody.String())
	if capRec.Code != http.StatusBadRequest {
		t.Fatalf("shared cap assign = %d %s, want 400", capRec.Code, capRec.Body)
	}
	var capEB errorBody
	if err := json.Unmarshal(capRec.Body.Bytes(), &capEB); err != nil {
		t.Fatalf("decode capEB: %v", err)
	}
	if len(capEB.Errors) != model.MaxAssignDiagnostics {
		t.Errorf("shared cap assign errors = %d, want %d", len(capEB.Errors), model.MaxAssignDiagnostics)
	}

	// 9. Missing / non-MAPPING target PIP refused 400.
	if rec := do(t, mux, http.MethodPut, pipsPath+"tok", `[{"name":"subject.tok","pipType":"TOKEN","claim":"c"}]`); rec.Code != http.StatusCreated {
		t.Fatalf("seed tok pip = %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_ADMIN","mapping":[{"permission":"p","pipNames":["subject.missing","subject.tok"]}]}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "subject.missing") || !strings.Contains(rec.Body.String(), "pipType MAPPING") {
		t.Errorf("missing + non-MAPPING targets = %d %s", rec.Code, rec.Body)
	}

	// Omitted, null, or non-array mapping must be refused 400 FORMAT_INVALID and never clear assignments.
	beforeInvalidMapping := stored(t, config)
	beforeRoleResp := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "").Body.String()
	for _, tc := range []struct {
		name string
		body string
	}{
		{"omitted mapping", `{"role":"ROLE_ADMIN"}`},
		{"null mapping", `{"role":"ROLE_ADMIN","mapping":null}`},
		{"non-array mapping", `{"role":"ROLE_ADMIN","mapping":{}}`},
	} {
		rec := do(t, mux, http.MethodPost, permissionsAssignPath, tc.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "FORMAT_INVALID") {
			t.Errorf("%s = %d %s, want 400 FORMAT_INVALID", tc.name, rec.Code, rec.Body)
		}
		assertDBUnchanged(t, tc.name, stored(t, config), beforeInvalidMapping)
		if got := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "").Body.String(); got != beforeRoleResp {
			t.Errorf("%s altered ROLE_ADMIN permissions: got %s, want %s", tc.name, got, beforeRoleResp)
		}
	}

	// 10. Unassign all via [] leaves empty slice for role.
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_ADMIN","mapping":[]}`); rec.Code != http.StatusOK {
		t.Fatalf("unassign all = %d %s", rec.Code, rec.Body)
	}
	emptyRoleRec := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "")
	if emptyRoleRec.Code != http.StatusOK || !strings.Contains(emptyRoleRec.Body.String(), `"permissions":[]`) {
		t.Errorf("after unassign = %d %s, want empty permissions", emptyRoleRec.Code, emptyRoleRec.Body)
	}
}

func TestAssignPermissions_CorruptRowsAndOverflowPaths(t *testing.T) {
	t.Run("corrupt unrelated non-perm MAPPING tolerated, corrupt subject.permissions returns 500 without PK error", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})

		exec(t, config,
			`INSERT INTO pips (tenant, name, domain, document) VALUES
			 ('acme', 'subject.permissions.billing', 'billing', '{"name":"subject.permissions.billing","domain":"billing","pipType":"MAPPING","type":"UUID","cacheable":true,"productMapping":{"subject.roles":{"R":["p1"]}}}'::jsonb),
			 ('acme', 'unrelated.bad_map', 'other', '{"name":"unrelated.bad_map","domain":"other","pipType":"MAPPING","productMapping":{"bad":123}}'::jsonb)`)
		if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"R","mapping":[{"permission":"p2","pipNames":["subject.permissions.billing"]}]}`); rec.Code != http.StatusOK {
			t.Fatalf("assign alongside corrupt unrelated MAPPING PIP = %d %s, want 200", rec.Code, rec.Body)
		}

		// Corrupt subject.permissions row must return 500 (never PK 23505 auto-create).
		exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.permissions', NULL, '{"name":123}'::jsonb)`)
		if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"R","mapping":[{"permission":"p3"}]}`); rec.Code != http.StatusInternalServerError {
			t.Errorf("corrupt subject.permissions = %d %s, want 500", rec.Code, rec.Body)
		}

		// Corrupt subject.permissions alone (totalMappingPIPs == 0) with empty mapping and explicit level must return 500
		// without overwriting the corrupt row or corrupting source_elements/v3_pips counters.
		exec(t, config, `DELETE FROM pips WHERE tenant = 'acme' AND name != 'subject.permissions'`)
		beforeCorrupt := stored(t, config)
		for _, lvl := range []string{"product", "custom"} {
			rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"R","level":"`+lvl+`","mapping":[]}`)
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("empty mapping explicit level=%s against corrupt subject.permissions = %d %s, want 500", lvl, rec.Code, rec.Body)
			}
			assertDBUnchanged(t, "corrupt subject.permissions empty mapping "+lvl, stored(t, config), beforeCorrupt)
		}

		// Corrupt mapping confined to the unselected level returns 500 on POST /assign.
		exec(t, config, `DELETE FROM pips WHERE tenant = 'acme' AND name = 'subject.permissions'`)
		exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.permissions.billing', 'billing', '{"name":"subject.permissions.billing","domain":"billing","pipType":"MAPPING","type":"UUID","cacheable":true,"productMapping":{"subject.roles":{"R":["p1"]}},"customMapping":{"subject.roles":{"R":[123]}}}'::jsonb)`)
		if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"R","level":"product","mapping":[{"permission":"p4","pipNames":["subject.permissions.billing"]}]}`); rec.Code != http.StatusInternalServerError {
			t.Errorf("corrupt unselected customMapping on assign = %d %s, want 500", rec.Code, rec.Body)
		}
	})

	t.Run("multi-PIP fan-out preflight reports R12/R16 without spurious R13 and reports real R13 when near limit", func(t *testing.T) {
		config := migratedDatabase(t)
		limits := validate.DefaultLimits
		limits.MaxTenantBytes = 40000
		limits.MaxTotalBytes = 40000
		limits.MaxCollectionBytes = 50000
		mux := serverWithLimits(t, config, limits)

		// Seed 20 permission MAPPING PIPs.
		var seedPIPs []map[string]any
		var targetNames []string
		for i := range 20 {
			name := fmt.Sprintf("subject.permissions.d%02d", i)
			targetNames = append(targetNames, name)
			seedPIPs = append(seedPIPs, map[string]any{
				"name":    name,
				"pipType": "MAPPING",
			})
		}
		rawSeed, _ := json.Marshal(seedPIPs)
		if rec := do(t, mux, http.MethodPut, pipsPath+"d", string(rawSeed)); rec.Code != http.StatusCreated {
			t.Fatalf("seed 20 PIPs = %d %s", rec.Code, rec.Body)
		}

		// Fan out one 4 KiB permission across 20 PIPs -> ~80 KiB stored (> MaxTenantBytes=40 KiB,
		// > MaxTotalBytes=40 KiB), but merged v3_pips is only ~4.3 KiB (< MaxCollectionBytes=50 KiB):
		// must report R12 + R16 WITHOUT spurious R13 v3_pips error!
		bigPerm := strings.Repeat("p", 4096)
		bodyBytes, _ := json.Marshal(map[string]any{
			"role":    "ROLE_ADMIN",
			"level":   "product",
			"mapping": []map[string]any{{"permission": bigPerm, "pipNames": targetNames}},
		})
		rec := do(t, mux, http.MethodPost, permissionsAssignPath, string(bodyBytes))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("fan-out = %d %s, want 400", rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), "tenant stored size") || !strings.Contains(rec.Body.String(), "installation stored size") {
			t.Errorf("fan-out body = %s, want both tenant and installation stored size errors", rec.Body)
		}
		if strings.Contains(rec.Body.String(), "v3 pips") {
			t.Errorf("fan-out body = %s, must NOT contain spurious v3 pips collection error", rec.Body)
		}

		// Now tighten MaxCollectionBytes to 3000 so merged v3_pips ALSO exceeds R13.
		limits2 := limits
		limits2.MaxCollectionBytes = 3000
		mux2 := serverWithLimits(t, config, limits2)
		rec2 := do(t, mux2, http.MethodPost, permissionsAssignPath, string(bodyBytes))
		if rec2.Code != http.StatusBadRequest {
			t.Fatalf("fan-out over R13 = %d %s, want 400", rec2.Code, rec2.Body)
		}
		if !strings.Contains(rec2.Body.String(), "v3 pips") || !strings.Contains(rec2.Body.String(), "tenant stored size") {
			t.Errorf("fan-out over R13 body = %s, want both v3 pips and tenant stored size errors", rec2.Body)
		}
	})

	t.Run("retained invalid PIP reference refused without R17 exemption and shrinking over-limit PIP succeeds", func(t *testing.T) {
		config := migratedDatabase(t)
		limits := validate.DefaultLimits
		limits.MaxTenantBytes = 2000
		mux := serverWithLimits(t, config, limits)

		// Seed oversized MAPPING PIP directly (simulating over-limit tenant).
		bigOld := strings.Repeat("a", 2500)
		doc := fmt.Sprintf(`{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":true,"productMapping":{"subject.roles":{"R":[%q]}}}`, bigOld)
		conn := pgtest.Connect(t, config)
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.permissions', NULL, $1::jsonb)`, doc); err != nil {
			t.Fatalf("insert oversized pip: %v", err)
		}
		if _, err := conn.Exec(context.Background(),
			`UPDATE admin_state SET source_bytes = $1, source_elements = 1 WHERE id = 1`, len(doc)); err != nil {
			t.Fatalf("update admin_state: %v", err)
		}

		// Shrinking via assignPermissions succeeds (after <= before passes CheckLimits without needing R17).
		if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"R","level":"product","mapping":[{"permission":"small"}]}`); rec.Code != http.StatusOK {
			t.Fatalf("shrinking over-limit PIP = %d %s, want 200", rec.Code, rec.Body)
		}

		// Verify retained valid HEADER PIP reference whose row fails json.Unmarshal
		// (claim is a number instead of *string -> enters corruptByName, exercising
		// extractRawPIPType) does not trigger PIP_NOT_DECLARED.
		exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.hdr', 'd', '{"name":"subject.hdr","pipType":"HEADER","claim":123}'::jsonb)`)
		exec(t, config, `UPDATE pips SET document = '{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":true,"productMapping":{"subject.hdr":{"v":["p1"]},"subject.roles":{"R":["a","b"]}}}'::jsonb WHERE tenant = 'acme' AND name = 'subject.permissions'`)
		if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"R","level":"product","mapping":[{"permission":"small2"}]}`); rec.Code != http.StatusOK {
			t.Fatalf("assign with retained ref to partially corrupt HEADER PIP = %d %s, want 200", rec.Code, rec.Body)
		}

		// Retained reference to an undeclared PIP is refused without R17 exemption even when shrinking.
		exec(t, config, `UPDATE pips SET document = '{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":true,"productMapping":{"subject.undeclared":{"v":["p1"]},"subject.roles":{"R":["a","b"]}}}'::jsonb WHERE tenant = 'acme' AND name = 'subject.permissions'`)
		if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"R","level":"product","mapping":[{"permission":"a"}]}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "PIP_NOT_DECLARED") {
			t.Errorf("assign with retained undeclared PIP ref while shrinking = %d %s, want 400 PIP_NOT_DECLARED", rec.Code, rec.Body)
		}

		// Non-executable extension field (query) on an affected MAPPING PIP is
		// refused without R17 exemption even when shrinking.
		exec(t, config, `UPDATE pips SET document = '{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":true,"query":{"k":"v"},"productMapping":{"subject.roles":{"R":["a","b"]}}}'::jsonb WHERE tenant = 'acme' AND name = 'subject.permissions'`)
		if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"R","level":"product","mapping":[{"permission":"a"}]}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "FORM_NOT_EXECUTABLE") {
			t.Errorf("assign rewriting non-executable MAPPING PIP = %d %s, want 400 FORM_NOT_EXECUTABLE", rec.Code, rec.Body)
		}
	})

	t.Run("anyPIPExceeded canonical overflow reconciles corrupt sibling beforeTenantCol", func(t *testing.T) {
		runSubcase := func(t *testing.T, maxColBytes, seedColBytes int64, wantR13 bool) {
			t.Helper()
			config := migratedDatabase(t)
			limits := validate.DefaultLimits
			limits.MaxTenantBytes = 10000
			limits.MaxTotalBytes = 10000
			limits.MaxCollectionBytes = maxColBytes
			srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
			srv.st.limits = limits
			exceededHit := false
			srv.st.onAssignPIPExceeded = func() { exceededHit = true }
			mux := handlerFor(t, srv.PublicPort())

			// 2 MAPPING PIPs with 2,800-byte descriptions (~3,000 bytes each -> D = ~6,000)
			// plus a corrupt non-permission sibling PIP (~50 bytes).
			// beforeTenantBytes = ~6,050 <= 10,000 -> bufCap = 10,001.
			desc := strings.Repeat("d", 2800)
			seedPIPs := []map[string]any{
				{"name": "subject.permissions.a", "pipType": "MAPPING", "description": desc},
				{"name": "subject.permissions.b", "pipType": "MAPPING", "description": desc},
			}
			rawSeed, _ := json.Marshal(seedPIPs)
			if rec := do(t, mux, http.MethodPut, pipsPath+"d", string(rawSeed)); rec.Code != http.StatusCreated {
				t.Fatalf("seed 2 PIPs = %d %s", rec.Code, rec.Body)
			}
			conn := pgtest.Connect(t, config)
			if _, err := conn.Exec(context.Background(),
				`INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.bad', 'd', '{"name":123}'::jsonb)`); err != nil {
				t.Fatalf("seed corrupt sibling: %v", err)
			}
			execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_pips'`, seedColBytes)
			if _, err := conn.Exec(context.Background(),
				`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('acme', 'v3_pips', $1, 1)
				 ON CONFLICT (tenant, form) DO UPDATE SET item_bytes = EXCLUDED.item_bytes, item_count = EXCLUDED.item_count`, seedColBytes); err != nil {
				t.Fatalf("seed tenant_collection_sizes: %v", err)
			}
			before := stored(t, config)

			// Adding one 2,500-byte permission to both PIPs:
			// Preflight projectedDelta ~= 5,100 <= 10,001; mapping re-encode cumulativeEncoded ~= 5,100 <= 10,001;
			// store measurement canonicalization: unchangedPIPsBytes (~50) + doc_a (~5,550) + doc_b (~5,550)
			// = ~11,150 > bufCap (10,001) -> enters anyPIPExceeded == true!
			bigPerm := strings.Repeat("p", 2500)
			bodyBytes, _ := json.Marshal(map[string]any{
				"role":    "ROLE_ADMIN",
				"level":   "product",
				"mapping": []map[string]any{{"permission": bigPerm, "pipNames": []string{"subject.permissions.a", "subject.permissions.b"}}},
			})
			rec := do(t, mux, http.MethodPost, permissionsAssignPath, string(bodyBytes))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("anyPIPExceeded assign = %d %s, want 400", rec.Code, rec.Body)
			}
			if !exceededHit {
				t.Errorf("expected Step 8 anyPIPExceeded overflow branch to execute, but onAssignPIPExceeded did not fire")
			}
			bodyStr := rec.Body.String()
			if !strings.Contains(bodyStr, "tenant stored size") || !strings.Contains(bodyStr, "installation stored size") {
				t.Errorf("anyPIPExceeded body = %s, want both R12 and R16", bodyStr)
			}
			hasR13 := strings.Contains(bodyStr, "v3 pips")
			if hasR13 != wantR13 {
				t.Errorf("anyPIPExceeded has v3 pips (R13) = %v, want %v (body: %s)", hasR13, wantR13, bodyStr)
			}
			assertDBUnchanged(t, "refused anyPIPExceeded write", stored(t, config), before)
		}

		t.Run("reconciled corrupt sibling emits no spurious R13", func(t *testing.T) {
			runSubcase(t, 10000, 9500, false)
		})
		t.Run("real R13 fires alongside R12 and R16 when growing past MaxCollectionBytes", func(t *testing.T) {
			runSubcase(t, 2000, 100, true)
		})
	})

	t.Run("valid multi-PIP grow-then-shrink assignment does not trip anyPIPExceeded", func(t *testing.T) {
		config := migratedDatabase(t)
		limits := validate.DefaultLimits
		limits.MaxTenantBytes = 10000
		limits.MaxTotalBytes = 10000
		limits.MaxCollectionBytes = 10000
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srv.st.limits = limits
		exceededHit := false
		srv.st.onAssignPIPExceeded = func() { exceededHit = true }
		mux := handlerFor(t, srv.PublicPort())

		// Seed subject.permissions.a (~1,000 B) and subject.permissions.b (~6,000 B with 5,000 B for ROLE_A).
		// beforeTenantBytes ~= 7,000, bufCap = 10,001.
		seedPIPs := []map[string]any{
			{"name": "subject.permissions.a", "pipType": "MAPPING", "description": strings.Repeat("a", 850)},
			{
				"name":           "subject.permissions.b",
				"pipType":        "MAPPING",
				"description":    strings.Repeat("b", 850),
				"productMapping": map[string]any{"subject.roles": map[string]any{"ROLE_A": []string{strings.Repeat("p", 5000)}}},
			},
		}
		rawSeed, _ := json.Marshal(seedPIPs)
		if rec := do(t, mux, http.MethodPut, pipsPath+"d", string(rawSeed)); rec.Code != http.StatusCreated {
			t.Fatalf("seed grow-then-shrink PIPs = %d %s", rec.Code, rec.Body)
		}

		// Reassign ROLE_A to one 4,000-byte permission on subject.permissions.a:
		// a grows by ~4,000 (1,000 -> ~5,000) while b shrinks by ~5,000 (6,000 -> ~1,000).
		// Final afterTenant.Bytes ~= 6,000 <= 10,000 -> must succeed 200 without tripping anyPIPExceeded.
		assignBody, _ := json.Marshal(map[string]any{
			"role":    "ROLE_A",
			"level":   "product",
			"mapping": []map[string]any{{"permission": strings.Repeat("q", 4000), "pipNames": []string{"subject.permissions.a"}}},
		})
		if rec := do(t, mux, http.MethodPost, permissionsAssignPath, string(assignBody)); rec.Code != http.StatusOK {
			t.Fatalf("grow-then-shrink assign = %d %s, want 200 OK", rec.Code, rec.Body)
		}
		if exceededHit {
			t.Errorf("grow-then-shrink valid assignment unexpectedly triggered anyPIPExceeded")
		}
		assertAdminCountersMatchStored(t, config)
	})

	t.Run("mapping re-encode budget abort reports R12 without false R16 and reports R16 when truly exceeded", func(t *testing.T) {
		config := migratedDatabase(t)
		// Seed Tenant B (~30 KiB) and Tenant A (~15 KiB across 15 MAPPING PIPs) with generous limits first.
		muxSeed := serverOn(t, config, discardLog{})
		bigB := fmt.Sprintf(`[{"name":"subject.tb","pipType":"TOKEN","claim":%q}]`, strings.Repeat("b", 30000))
		if rec := do(t, muxSeed, http.MethodPut, pipsPath+"db?tenant_id=tenant-b", bigB); rec.Code != http.StatusCreated {
			t.Fatalf("seed tenant-b = %d %s", rec.Code, rec.Body)
		}
		var seedA []map[string]any
		var namesA []string
		existingVal := strings.Repeat("e", 900)
		for i := range 15 {
			n := fmt.Sprintf("subject.permissions.a%02d", i)
			namesA = append(namesA, n)
			seedA = append(seedA, map[string]any{
				"name":           n,
				"pipType":        "MAPPING",
				"productMapping": map[string]any{"subject.roles": map[string]any{"OTHER": []string{existingVal}}},
			})
		}
		rawA, _ := json.Marshal(seedA)
		if rec := do(t, muxSeed, http.MethodPut, pipsPath+"da", string(rawA)); rec.Code != http.StatusCreated {
			t.Fatalf("seed tenant-a = %d %s", rec.Code, rec.Body)
		}

		// MaxTenantBytes = 16 KiB, MaxCollectionBytes = 24 KiB, MaxTotalBytes = 64 KiB (bufCap = 24 KiB + 1).
		// Adding ~10 KiB across 15 PIPs (~680 bytes each): preflight passes (10 KiB <= 24 KiB),
		// mapping re-encode overflows bufCap (cumulativeEncoded = ~25 KiB > 24 KiB), ProjectedDeltaBytes ~= 10 KiB:
		// beforeTotal (~45 KiB) + 10 KiB = 55 KiB <= 64 KiB -> MUST report R12 WITHOUT false R16!
		limits := validate.DefaultLimits
		limits.MaxTenantBytes = 16 << 10
		limits.MaxCollectionBytes = 24 << 10
		limits.MaxTotalBytes = 64 << 10
		mux := serverWithLimits(t, config, limits)
		addPerm := strings.Repeat("p", 650)
		reqBody, _ := json.Marshal(map[string]any{
			"role":    "ROLE_ADMIN",
			"level":   "product",
			"mapping": []map[string]any{{"permission": addPerm, "pipNames": namesA}},
		})
		rec := do(t, mux, http.MethodPost, permissionsAssignPath, string(reqBody))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("mapping re-encode budget abort (total under 64 KiB) = %d %s, want 400", rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), "tenant stored size") {
			t.Errorf("want tenant stored size (R12), got: %s", rec.Body)
		}
		if strings.Contains(rec.Body.String(), "installation stored size") {
			t.Errorf("false installation stored size (R16) emitted under 64 KiB total: %s", rec.Body)
		}

		// Negative control: tighten MaxTotalBytes to 50 KiB (~45 + ~10 = ~55 > 50) -> R16 MUST fire alongside R12.
		limits.MaxTotalBytes = 50 << 10
		muxTight := serverWithLimits(t, config, limits)
		recTight := do(t, muxTight, http.MethodPost, permissionsAssignPath, string(reqBody))
		if recTight.Code != http.StatusBadRequest ||
			!strings.Contains(recTight.Body.String(), "tenant stored size") ||
			!strings.Contains(recTight.Body.String(), "installation stored size") {
			t.Errorf("tight 50 KiB total = %d %s, want both R12 and R16", recTight.Code, recTight.Body)
		}
	})

	t.Run("oversized permission diagnostic response stays bounded over HTTP", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})
		var body strings.Builder
		body.WriteString(`{"role":"ROLE_ADMIN","mapping":[{"permission":"`)
		body.WriteString(strings.Repeat("p", 1<<20))
		body.WriteString(`","pipNames":[`)
		for i := range 64 {
			if i > 0 {
				body.WriteByte(',')
			}
			body.WriteString("null")
		}
		body.WriteString(`]}]}`)
		rec := do(t, mux, http.MethodPost, permissionsAssignPath, body.String())
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("oversized perm HTTP = %d, want 400", rec.Code)
		}
		if rec.Body.Len() >= 16<<10 {
			t.Errorf("HTTP refusal body len = %d, want < 16 KiB", rec.Body.Len())
		}
	})

	t.Run("SQL rows with dropped null members do not trigger false R16 on overflow", func(t *testing.T) {
		config := migratedDatabase(t)
		conn := pgtest.Connect(t, config)
		// Seed 15 legacy SQL MAPPING PIPs each carrying explicit "customMapping":null and
		// "description":null (~43 bytes dropped on re-encoding per PIP -> ~645 bytes total dropped).
		existingVal := strings.Repeat("e", 900)
		var namesA []string
		var seededBytes int64
		for i := range 15 {
			n := fmt.Sprintf("subject.permissions.n%02d", i)
			namesA = append(namesA, n)
			doc := fmt.Sprintf(`{"customMapping":null,"description":null,"name":%q,"pipType":"MAPPING","productMapping":{"subject.roles":{"OTHER":[%q]}},"type":"UUID"}`, n, existingVal)
			canon, err := model.Canonical([]byte(doc))
			if err != nil {
				t.Fatalf("canonical doc: %v", err)
			}
			seededBytes += int64(len(canon))
			if _, err := conn.Exec(context.Background(),
				`INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', $1, NULL, $2::jsonb)`, n, string(canon)); err != nil {
				t.Fatalf("insert pip %s: %v", n, err)
			}
		}
		if _, err := conn.Exec(context.Background(),
			`UPDATE admin_state SET source_bytes = $1, source_elements = 15 WHERE id = 1`, seededBytes); err != nil {
			t.Fatalf("update admin_state: %v", err)
		}

		// Adding a 650-byte permission across all 15 PIPs (~10,000 bytes added to mappings,
		// minus ~645 bytes dropped nulls -> net true delta ~9,355 bytes):
		// Set MaxTenantBytes = 16 KiB, MaxCollectionBytes = 20 KiB (bufCap = 20 KiB + 1 -> mapping re-encode overflows
		// because cumulativeEncoded ~= 25 KiB > 20 KiB), and MaxTotalBytes = seededBytes + 9700
		// (above true net delta ~9,355, BELOW unadjusted mapping delta ~10,000!).
		// Must report R12 (tenant stored size) WITHOUT a false R16 (installation stored size)!
		limits := validate.DefaultLimits
		limits.MaxTenantBytes = 16 << 10
		limits.MaxCollectionBytes = 20 << 10
		limits.MaxTotalBytes = seededBytes + 9700
		mux := serverWithLimits(t, config, limits)

		addPerm := strings.Repeat("p", 650)
		reqBody, _ := json.Marshal(map[string]any{
			"role":    "ROLE_ADMIN",
			"level":   "product",
			"mapping": []map[string]any{{"permission": addPerm, "pipNames": namesA}},
		})
		rec := do(t, mux, http.MethodPost, permissionsAssignPath, string(reqBody))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("SQL dropped-null overflow = %d %s, want 400", rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), "tenant stored size") {
			t.Errorf("want R12 tenant stored size, got: %s", rec.Body)
		}
		if strings.Contains(rec.Body.String(), "installation stored size") {
			t.Errorf("false R16 installation stored size emitted despite dropped null members: %s", rec.Body)
		}

		// Negative control: tighten MaxTotalBytes below true net delta (seededBytes + 9000) -> R16 MUST fire.
		limits.MaxTotalBytes = seededBytes + 9000
		muxTight := serverWithLimits(t, config, limits)
		recTight := do(t, muxTight, http.MethodPost, permissionsAssignPath, string(reqBody))
		if recTight.Code != http.StatusBadRequest ||
			!strings.Contains(recTight.Body.String(), "tenant stored size") ||
			!strings.Contains(recTight.Body.String(), "installation stored size") {
			t.Errorf("tight SQL dropped-null overflow = %d %s, want both R12 and R16", recTight.Code, recTight.Body)
		}
	})

	t.Run("targeting legacy non-permission MAPPING PIP is refused by PIP validation", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})
		exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.custom.nonperm', NULL, '{"name":"subject.custom.nonperm","pipType":"MAPPING","type":"UUID","productMapping":{"subject.roles":{"R":["p1"]}}}'::jsonb)`)
		before := stored(t, config)

		rec := do(t, mux, http.MethodPost, permissionsAssignPath,
			`{"role":"R","level":"product","mapping":[{"permission":"p2","pipNames":["subject.custom.nonperm"]}]}`)
		if rec.Code != http.StatusBadRequest ||
			!strings.Contains(rec.Body.String(), "FORMAT_INVALID") ||
			!strings.Contains(rec.Body.String(), "subject.permissions") {
			t.Errorf("targeting legacy non-permission MAPPING PIP = %d %s, want 400 FORMAT_INVALID naming subject.permissions", rec.Code, rec.Body)
		}
		assertDBUnchanged(t, "refused non-permission MAPPING PIP write", stored(t, config), before)
	})

	t.Run("20-PIP absent-mapping fan-out includes exact 41-byte wrapper overhead in R16 check", func(t *testing.T) {
		config := migratedDatabase(t)
		muxSeed := serverOn(t, config, discardLog{})

		var seedPIPs []map[string]any
		var names []string
		for i := range 20 {
			n := fmt.Sprintf("subject.permissions.f%02d", i)
			names = append(names, n)
			seedPIPs = append(seedPIPs, map[string]any{
				"name":    n,
				"pipType": "MAPPING",
			})
		}
		rawSeed, _ := json.Marshal(seedPIPs)
		if rec := do(t, muxSeed, http.MethodPut, pipsPath+"dfan", string(rawSeed)); rec.Code != http.StatusCreated {
			t.Fatalf("seed 20 PIPs = %d %s", rec.Code, rec.Body)
		}

		conn := pgtest.Connect(t, config)
		var seeded int64
		if err := conn.QueryRow(context.Background(), `SELECT source_bytes FROM admin_state WHERE id = 1`).Scan(&seeded); err != nil {
			t.Fatalf("read admin_state source_bytes: %v", err)
		}
		before := stored(t, config)

		// Exact stored delta per PIP:
		// 4,096-byte permission -> JSON len 4,098
		// "ROLE_ADMIN" -> JSON len 12
		// ,"productMapping":{"subject.roles":{:[]}} -> 18 + 23 = 41 bytes
		// Total across 20 PIPs = (4098 + 12 + 41) * 20 = 83,020 bytes.
		perm4096 := strings.Repeat("p", 4096)
		reqBody, _ := json.Marshal(map[string]any{
			"role":    "ROLE_ADMIN",
			"level":   "product",
			"mapping": []map[string]any{{"permission": perm4096, "pipNames": names}},
		})

		// MaxTotalBytes = seeded + 82,800 (strictly below exact 83,020): MUST report BOTH R12 and R16.
		limitsLow := validate.DefaultLimits
		limitsLow.MaxTenantBytes = 40000
		limitsLow.MaxCollectionBytes = 40000
		limitsLow.MaxTotalBytes = seeded + 82800
		muxLow := serverWithLimits(t, config, limitsLow)
		recLow := do(t, muxLow, http.MethodPost, permissionsAssignPath, string(reqBody))
		if recLow.Code != http.StatusBadRequest ||
			!strings.Contains(recLow.Body.String(), "tenant stored size") ||
			!strings.Contains(recLow.Body.String(), "installation stored size") {
			t.Errorf("MaxTotalBytes=seeded+82800 = %d %s, want both R12 and R16", recLow.Code, recLow.Body)
		}

		// MaxTotalBytes = seeded + 83,019 (1 byte below exact 83,020): MUST report BOTH R12 and R16.
		limitsOff1 := limitsLow
		limitsOff1.MaxTotalBytes = seeded + 83019
		muxOff1 := serverWithLimits(t, config, limitsOff1)
		recOff1 := do(t, muxOff1, http.MethodPost, permissionsAssignPath, string(reqBody))
		if recOff1.Code != http.StatusBadRequest ||
			!strings.Contains(recOff1.Body.String(), "tenant stored size") ||
			!strings.Contains(recOff1.Body.String(), "installation stored size") {
			t.Errorf("MaxTotalBytes=seeded+83019 = %d %s, want both R12 and R16", recOff1.Code, recOff1.Body)
		}

		// MaxTotalBytes = seeded + 83,020 (exact boundary): MUST report R12 WITHOUT R16.
		limitsExact := limitsLow
		limitsExact.MaxTotalBytes = seeded + 83020
		muxExact := serverWithLimits(t, config, limitsExact)
		recExact := do(t, muxExact, http.MethodPost, permissionsAssignPath, string(reqBody))
		if recExact.Code != http.StatusBadRequest ||
			!strings.Contains(recExact.Body.String(), "tenant stored size") ||
			strings.Contains(recExact.Body.String(), "installation stored size") {
			t.Errorf("MaxTotalBytes=seeded+83020 = %d %s, want R12 without R16", recExact.Code, recExact.Body)
		}
		assertDBUnchanged(t, "refused 20-PIP fan-out writes", stored(t, config), before)
	})

	t.Run("preflight BudgetExceeded overflow validates retained refs and reconciles corrupt sibling size drift", func(t *testing.T) {
		runSubcase := func(t *testing.T, maxColBytes, seedColBytes int64, wantR13 bool) {
			t.Helper()
			config := migratedDatabase(t)
			limits := validate.DefaultLimits
			limits.MaxTenantBytes = 4000
			limits.MaxTotalBytes = 4000
			limits.MaxCollectionBytes = maxColBytes
			mux := serverWithLimits(t, config, limits)

			// Seed subject.permissions.a via SQL with BOTH a retained undeclared PIP reference
			// ("subject.undeclared") in productMapping AND 2,500 bytes of existing customMapping,
			// plus clean subject.permissions.b and corrupt non-permission sibling subject.bad.
			customVal := strings.Repeat("c", 2500)
			docA := fmt.Sprintf(`{"name":"subject.permissions.a","pipType":"MAPPING","productMapping":{"subject.undeclared":{"u":["p"]}},"customMapping":{"subject.roles":{"OTHER":[%q]}}}`, customVal)
			docB := `{"name":"subject.permissions.b","pipType":"MAPPING"}`
			docBad := `{"name":123}`
			conn := pgtest.Connect(t, config)
			if _, err := conn.Exec(context.Background(),
				`INSERT INTO pips (tenant, name, domain, document) VALUES
				 ('acme', 'subject.permissions.a', 'd', $1::jsonb),
				 ('acme', 'subject.permissions.b', 'd', $2::jsonb),
				 ('acme', 'subject.bad', 'd', $3::jsonb)`,
				docA, docB, docBad); err != nil {
				t.Fatalf("seed preflight overflow rows: %v", err)
			}
			var seededBytes int64
			if err := conn.QueryRow(context.Background(),
				`SELECT COALESCE(SUM(octet_length(document::text)), 0) FROM pips WHERE tenant = 'acme'`).Scan(&seededBytes); err != nil {
				t.Fatalf("sum seeded bytes: %v", err)
			}
			if _, err := conn.Exec(context.Background(),
				`UPDATE admin_state SET source_bytes = $1, source_elements = 3 WHERE id = 1`, seededBytes); err != nil {
				t.Fatalf("update admin_state: %v", err)
			}
			execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_pips'`, seedColBytes)
			if _, err := conn.Exec(context.Background(),
				`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('acme', 'v3_pips', $1, 1)
				 ON CONFLICT (tenant, form) DO UPDATE SET item_bytes = EXCLUDED.item_bytes, item_count = EXCLUDED.item_count`, seedColBytes); err != nil {
				t.Fatalf("seed tenant_collection_sizes: %v", err)
			}
			before := stored(t, config)

			// Fan a 6,000-byte permission across both permission PIPs at level="product":
			// ProjectedDeltaBytes ~= 12,100 > bufCap = max(4000, maxColBytes) + 1 -> guaranteed
			// preflight BudgetExceeded (not mapping re-encode anyPIPExceeded).
			// Merged v3_pips after-size is ~6,250 without customMapping and ~8,750 with the
			// 2,500-byte customMapping.
			bigPerm := strings.Repeat("p", 6000)
			bodyBytes, _ := json.Marshal(map[string]any{
				"role":    "ROLE_ADMIN",
				"level":   "product",
				"mapping": []map[string]any{{"permission": bigPerm, "pipNames": []string{"subject.permissions.a", "subject.permissions.b"}}},
			})
			rec := do(t, mux, http.MethodPost, permissionsAssignPath, string(bodyBytes))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("preflight BudgetExceeded = %d %s, want 400", rec.Code, rec.Body)
			}
			bodyStr := rec.Body.String()
			if !strings.Contains(bodyStr, "PIP_NOT_DECLARED") {
				t.Errorf("preflight BudgetExceeded body = %s, want retained PIP_NOT_DECLARED error", bodyStr)
			}
			if !strings.Contains(bodyStr, "tenant stored size") || !strings.Contains(bodyStr, "installation stored size") {
				t.Errorf("preflight BudgetExceeded body = %s, want both R12 and R16", bodyStr)
			}
			hasR13 := strings.Contains(bodyStr, "v3 pips")
			if hasR13 != wantR13 {
				t.Errorf("preflight BudgetExceeded has v3 pips (R13) = %v, want %v (body: %s)", hasR13, wantR13, bodyStr)
			}
			assertDBUnchanged(t, "refused preflight BudgetExceeded write", stored(t, config), before)
		}

		// Subcase 1: actual merged ~8,750 <= 10,000 -> reconciled corrupt sibling emits NO spurious R13
		// (un-reconciled seedColBytes 9,500 + delta 6,000 > 10,000 would falsely fire R13).
		t.Run("reconciled corrupt sibling emits no spurious R13", func(t *testing.T) {
			runSubcase(t, 10000, 9500, false)
		})
		// Subcase 2: maxColBytes = 7,500 sits strictly between productMapping-only (~6,250) and
		// productMapping + 2,500-byte customMapping (~8,750), proving customMapping bytes are included.
		t.Run("real R13 fires only when existing customMapping bytes are included", func(t *testing.T) {
			runSubcase(t, 7500, 100, true)
		})
	})
}

func TestAssignPermissions_CustomLevelAndPreservesUnrelatedMappings(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	seed := `[{
		"name":"subject.permissions.app",
		"pipType":"MAPPING",
		"productMapping":{
			"subject.id":{"u1":["v2","v1"]},
			"subject.roles":{"UNTOUCHED":["z","a"],"ROLE_A":["p_prod"]}
		},
		"customMapping":{
			"subject.id":{"u1":["cv2","cv1"]},
			"subject.roles":{"UNTOUCHED":["cz","ca"],"ROLE_A":["p_cust"]}
		}
	}]`
	if rec := do(t, mux, http.MethodPut, pipsPath+"app", seed); rec.Code != http.StatusCreated {
		t.Fatalf("seed app pip = %d %s", rec.Code, rec.Body)
	}

	readExported := func(t *testing.T) (prod, cust map[string]map[string][]string) {
		t.Helper()
		expRec := do(t, mux, http.MethodGet, "/access/v1/pip/export", "")
		if expRec.Code != http.StatusOK {
			t.Fatalf("GET pip/export = %d %s", expRec.Code, expRec.Body)
		}
		var exported []struct {
			ProductMapping map[string]map[string][]string `json:"productMapping"`
			CustomMapping  map[string]map[string][]string `json:"customMapping"`
		}
		if err := json.Unmarshal(expRec.Body.Bytes(), &exported); err != nil || len(exported) != 1 {
			t.Fatalf("decode pip/export = (len=%d, err=%v): %s", len(exported), err, expRec.Body)
		}
		return exported[0].ProductMapping, exported[0].CustomMapping
	}

	// 1. Omitted level resolves to custom and mutates customMapping only.
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath,
		`{"role":"ROLE_A","mapping":[{"permission":"p_cust2","pipNames":["subject.permissions.app"]}]}`); rec.Code != http.StatusOK {
		t.Fatalf("assign omitted level = %d %s", rec.Code, rec.Body)
	}
	prod1, cust1 := readExported(t)
	if !slices.Equal(cust1["subject.roles"]["ROLE_A"], []string{"p_cust2"}) ||
		!slices.Equal(prod1["subject.roles"]["ROLE_A"], []string{"p_prod"}) {
		t.Errorf("after omitted level: prod=%v cust=%v, want prod=[p_prod] cust=[p_cust2]",
			prod1["subject.roles"]["ROLE_A"], cust1["subject.roles"]["ROLE_A"])
	}

	// 2. Empty string level is refused with 400 without mutating state, while null resolves to custom.
	beforeEmpty := stored(t, config)
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath,
		`{"role":"ROLE_A","level":"","mapping":[{"permission":"p_cust3","pipNames":["subject.permissions.app"]}]}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Provided level '' is incorrect") {
		t.Fatalf("assign empty level = %d %s, want 400 Provided level '' is incorrect", rec.Code, rec.Body)
	}
	assertDBUnchanged(t, "refused empty level on custom tenant", stored(t, config), beforeEmpty)
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath,
		`{"role":"ROLE_A","level":null,"mapping":[{"permission":"p_cust3","pipNames":["subject.permissions.app"]}]}`); rec.Code != http.StatusOK {
		t.Fatalf("assign null level = %d %s", rec.Code, rec.Body)
	}
	prod2, cust2 := readExported(t)
	if !slices.Equal(cust2["subject.roles"]["ROLE_A"], []string{"p_cust3"}) ||
		!slices.Equal(prod2["subject.roles"]["ROLE_A"], []string{"p_prod"}) {
		t.Errorf("after null level: prod=%v cust=%v, want prod=[p_prod] cust=[p_cust3]",
			prod2["subject.roles"]["ROLE_A"], cust2["subject.roles"]["ROLE_A"])
	}

	// 3. Explicit "product" overrides effective custom and mutates productMapping only.
	if rec := do(t, mux, http.MethodPost, permissionsAssignPath,
		`{"role":"ROLE_A","level":"product","mapping":[{"permission":"p_prod2","pipNames":["subject.permissions.app"]}]}`); rec.Code != http.StatusOK {
		t.Fatalf("assign explicit product = %d %s", rec.Code, rec.Body)
	}
	prod3, cust3 := readExported(t)
	if !slices.Equal(prod3["subject.roles"]["ROLE_A"], []string{"p_prod2"}) {
		t.Errorf("product ROLE_A = %v, want [p_prod2]", prod3["subject.roles"]["ROLE_A"])
	}
	if !slices.Equal(cust3["subject.roles"]["ROLE_A"], []string{"p_cust3"}) {
		t.Errorf("custom ROLE_A = %v, want [p_cust3]", cust3["subject.roles"]["ROLE_A"])
	}
	if !slices.Equal(prod3["subject.roles"]["UNTOUCHED"], []string{"z", "a"}) {
		t.Errorf("product UNTOUCHED order changed: %v, want [z a]", prod3["subject.roles"]["UNTOUCHED"])
	}
	if !slices.Equal(cust3["subject.roles"]["UNTOUCHED"], []string{"cz", "ca"}) {
		t.Errorf("custom UNTOUCHED order changed: %v, want [cz ca]", cust3["subject.roles"]["UNTOUCHED"])
	}
	if !slices.Equal(prod3["subject.id"]["u1"], []string{"v2", "v1"}) ||
		!slices.Equal(cust3["subject.id"]["u1"], []string{"cv2", "cv1"}) {
		t.Errorf("unrelated subject.id attribute mutated: prod=%v cust=%v",
			prod3["subject.id"], cust3["subject.id"])
	}
}

func TestPermissions_AssignNullLevelAndNullPIPNames(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Seed a custom-active tenant with two permission MAPPING PIPs holding p_keep
	// in customMapping (and distinct productMapping entries).
	const seed = `[
		{
			"name":"subject.permissions.a",
			"pipType":"MAPPING",
			"productMapping":{"subject.roles":{"ROLE_A":["p_prod_a"]}},
			"customMapping":{"subject.roles":{"ROLE_A":["p_keep","p_drop"]}}
		},
		{
			"name":"subject.permissions.b",
			"pipType":"MAPPING",
			"productMapping":{"subject.roles":{"ROLE_A":["p_prod_b"]}},
			"customMapping":{"subject.roles":{"ROLE_A":["p_keep"]}}
		}
	]`
	if rec := do(t, mux, http.MethodPut, pipsPath+"app", seed); rec.Code != http.StatusCreated {
		t.Fatalf("seed app pips = %d %s", rec.Code, rec.Body)
	}

	// Send explicit JSON null for both level and pipNames.
	const body = `{"role":"ROLE_A","level":null,"mapping":[{"permission":"p_keep","pipNames":null},{"permission":"p_new","pipNames":null}]}`
	rec := do(t, mux, http.MethodPost, permissionsAssignPath, body)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("POST assign with null selectors = %d %q, want 200 empty body", rec.Code, rec.Body.String())
	}

	expRec := do(t, mux, http.MethodGet, "/access/v1/pip/export", "")
	if expRec.Code != http.StatusOK {
		t.Fatalf("GET pip/export = %d %s", expRec.Code, expRec.Body)
	}
	type exportedPIP struct {
		Name           string                         `json:"name"`
		ProductMapping map[string]map[string][]string `json:"productMapping"`
		CustomMapping  map[string]map[string][]string `json:"customMapping"`
	}
	var exported []exportedPIP
	if err := json.Unmarshal(expRec.Body.Bytes(), &exported); err != nil {
		t.Fatalf("decode pip/export: %v (%s)", err, expRec.Body)
	}
	byName := make(map[string]exportedPIP, len(exported))
	for _, p := range exported {
		byName[p.Name] = p
	}
	if len(byName) != 3 {
		t.Fatalf("exported PIP count = %d (%v), want 3 (a, b, auto-created subject.permissions)", len(byName), exported)
	}

	pipA := byName["subject.permissions.a"]
	if !slices.Equal(pipA.CustomMapping["subject.roles"]["ROLE_A"], []string{"p_keep"}) {
		t.Errorf("subject.permissions.a custom ROLE_A = %v, want [p_keep]", pipA.CustomMapping["subject.roles"]["ROLE_A"])
	}
	if !slices.Equal(pipA.ProductMapping["subject.roles"]["ROLE_A"], []string{"p_prod_a"}) {
		t.Errorf("subject.permissions.a product ROLE_A = %v, want [p_prod_a]", pipA.ProductMapping["subject.roles"]["ROLE_A"])
	}

	pipB := byName["subject.permissions.b"]
	if !slices.Equal(pipB.CustomMapping["subject.roles"]["ROLE_A"], []string{"p_keep"}) {
		t.Errorf("subject.permissions.b custom ROLE_A = %v, want [p_keep]", pipB.CustomMapping["subject.roles"]["ROLE_A"])
	}
	if !slices.Equal(pipB.ProductMapping["subject.roles"]["ROLE_A"], []string{"p_prod_b"}) {
		t.Errorf("subject.permissions.b product ROLE_A = %v, want [p_prod_b]", pipB.ProductMapping["subject.roles"]["ROLE_A"])
	}

	pipDefault, ok := byName["subject.permissions"]
	if !ok {
		t.Fatal("auto-created subject.permissions PIP missing")
	}
	if !slices.Equal(pipDefault.CustomMapping["subject.roles"]["ROLE_A"], []string{"p_new"}) {
		t.Errorf("subject.permissions custom ROLE_A = %v, want [p_new]", pipDefault.CustomMapping["subject.roles"]["ROLE_A"])
	}
	if pipDefault.ProductMapping != nil {
		t.Errorf("subject.permissions productMapping = %v, want nil", pipDefault.ProductMapping)
	}

	listRec := do(t, mux, http.MethodGet, "/access/v1/permissions/list/ROLE_A", "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET permissions/list/ROLE_A = %d %s", listRec.Code, listRec.Body)
	}
	wantList := `{"level":"custom","permissions":[{"permission":"p_keep","pipNames":["subject.permissions.a","subject.permissions.b"]},{"permission":"p_new","pipNames":["subject.permissions"]}]}`
	if listRec.Body.String() != wantList {
		t.Errorf("GET permissions/list/ROLE_A =\n  %s\nwant:\n  %s", listRec.Body.String(), wantList)
	}
}

func TestPermissions_TenantIsolationAcrossAllThreeRoutes(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	sendWithSelector := func(method, path, body, query, header string) *httptest.ResponseRecorder {
		target := path
		if query != "" {
			target += "?" + query
		}
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, target, bodyReader)
		req.Header.Set("Authorization", testAuthHeader())
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if header != "" {
			req.Header.Set("Tenant", header)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Seed acme (default) and tenant-b with distinct ACTIVE policy sets and distinct subject.permissions.
	psAcme := `[{"policySetId":"11111111-1111-4111-8111-111111111111","name":"ps_acme","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'","policies":[{"policyId":"22222222-2222-4222-8222-222222222222","name":"p","combiningAlgorithm":"DENY_OVERRIDES","rules":[{"ruleId":"33333333-3333-4333-8333-333333333333","name":"r_acme","effect":"ALLOW","condition":"'acme.perm' IN subject.permissions"}]}]}]`
	psB := `[{"policySetId":"44444444-4444-4444-8444-444444444444","name":"ps_b","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'","policies":[{"policyId":"55555555-5555-4555-8555-555555555555","name":"p","combiningAlgorithm":"DENY_OVERRIDES","rules":[{"ruleId":"66666666-6666-4666-8666-666666666666","name":"r_b","effect":"ALLOW","condition":"'b.perm' IN subject.permissions"}]}]}]`
	if rec := do(t, mux, http.MethodPost, "/access/v1/config/import", psAcme); rec.Code != http.StatusOK {
		t.Fatalf("import acme ps = %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, mux, http.MethodPost, "/access/v1/config/import?tenant_id=tenant-b", psB); rec.Code != http.StatusOK {
		t.Fatalf("import tenant-b ps = %d %s", rec.Code, rec.Body)
	}

	// Seed baseline assignments on acme (default selector) and tenant-b (?tenant_id).
	if rec := sendWithSelector(http.MethodPost, permissionsAssignPath,
		`{"role":"ROLE_ADMIN","mapping":[{"permission":"acme.perm"}]}`, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("assign acme = %d %s", rec.Code, rec.Body)
	}
	if rec := sendWithSelector(http.MethodPost, permissionsAssignPath,
		`{"role":"ROLE_ADMIN","mapping":[{"permission":"b.perm"}]}`, "tenant_id=tenant-b", ""); rec.Code != http.StatusOK {
		t.Fatalf("assign tenant-b query = %d %s", rec.Code, rec.Body)
	}
	acmeListBefore := sendWithSelector(http.MethodGet, permissionsListPath, "", "", "").Body.String()
	acmeRoleBefore := sendWithSelector(http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "", "", "").Body.String()

	// 1. Valid GET matrix: 2 GET routes x 3 valid selector modes (default, ?tenant_id, Tenant header).
	validReadMatrix := []struct {
		name       string
		path       string
		query      string
		header     string
		wantSubstr string
		forbidSub  string
	}{
		{"list default acme", permissionsListPath, "", "", `"acme.perm"`, `"b.perm"`},
		{"list ?tenant_id=tenant-b", permissionsListPath, "tenant_id=tenant-b", "", `"b.perm"`, `"acme.perm"`},
		{"list Tenant:tenant-b", permissionsListPath, "", "tenant-b", `"b.perm"`, `"acme.perm"`},
		{"list/role default acme", permissionsByRoleBase + "ROLE_ADMIN", "", "", `"acme.perm"`, `"b.perm"`},
		{"list/role ?tenant_id=tenant-b", permissionsByRoleBase + "ROLE_ADMIN", "tenant_id=tenant-b", "", `"b.perm"`, `"acme.perm"`},
		{"list/role Tenant:tenant-b", permissionsByRoleBase + "ROLE_ADMIN", "", "tenant-b", `"b.perm"`, `"acme.perm"`},
	}
	for _, tc := range validReadMatrix {
		t.Run(tc.name, func(t *testing.T) {
			rec := sendWithSelector(http.MethodGet, tc.path, "", tc.query, tc.header)
			body := rec.Body.String()
			if rec.Code != http.StatusOK || !strings.Contains(body, tc.wantSubstr) || strings.Contains(body, tc.forbidSub) {
				t.Errorf("%s = %d %s, want %s and no %s", tc.name, rec.Code, body, tc.wantSubstr, tc.forbidSub)
			}
		})
	}

	// 2. Valid POST /assign mutations on tenant-b via ?tenant_id AND via Tenant header;
	// verify both GET selector modes see each mutation on tenant-b while acme stays identical.
	validAssignCases := []struct {
		name   string
		query  string
		header string
		perm   string
	}{
		{"assign ?tenant_id=tenant-b", "tenant_id=tenant-b", "", "b.query_perm"},
		{"assign Tenant:tenant-b", "", "tenant-b", "b.header_perm"},
	}
	for _, tc := range validAssignCases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"role":"ROLE_ADMIN","mapping":[{"permission":%q}]}`, tc.perm)
			rec := sendWithSelector(http.MethodPost, permissionsAssignPath, body, tc.query, tc.header)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s = %d %s", tc.name, rec.Code, rec.Body)
			}
			for _, sel := range []struct{ label, q, h string }{
				{"?tenant_id", "tenant_id=tenant-b", ""},
				{"Tenant header", "", "tenant-b"},
			} {
				gotRole := sendWithSelector(http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "", sel.q, sel.h)
				if gotRole.Code != http.StatusOK || !strings.Contains(gotRole.Body.String(), `"`+tc.perm+`"`) || strings.Contains(gotRole.Body.String(), `"acme.perm"`) {
					t.Errorf("after %s, GET list/role (%s) = %d %s", tc.name, sel.label, gotRole.Code, gotRole.Body)
				}
			}
			if got := sendWithSelector(http.MethodGet, permissionsListPath, "", "", "").Body.String(); got != acmeListBefore {
				t.Errorf("acme list changed after %s: got %s, want %s", tc.name, got, acmeListBefore)
			}
			if got := sendWithSelector(http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "", "", "").Body.String(); got != acmeRoleBefore {
				t.Errorf("acme list/role changed after %s: got %s, want %s", tc.name, got, acmeRoleBefore)
			}
		})
	}

	// 3. Invalid selector matrix: ALL 3 routes x BOTH invalid selectors (?tenant_id and Tenant header)
	// must refuse with 400 FORMAT_INVALID and leave the DB untouched.
	snapshotBeforeInvalid := stored(t, config)
	invalidRoutes := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"GET list", http.MethodGet, permissionsListPath, ""},
		{"GET list/role", http.MethodGet, permissionsByRoleBase + "ROLE_ADMIN", ""},
		{"POST assign", http.MethodPost, permissionsAssignPath, `{"role":"ROLE_ADMIN","mapping":[{"permission":"p"}]}`},
	}
	invalidSelectors := []struct {
		name   string
		query  string
		header string
	}{
		{"invalid ?tenant_id", "tenant_id=bad%0Atenant", ""},
		{"invalid Tenant header", "", strings.Repeat("t", 129)},
	}
	for _, rt := range invalidRoutes {
		for _, sel := range invalidSelectors {
			t.Run(rt.name+" "+sel.name, func(t *testing.T) {
				rec := sendWithSelector(rt.method, rt.path, rt.body, sel.query, sel.header)
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "FORMAT_INVALID") {
					t.Errorf("%s (%s) = %d %s, want 400 FORMAT_INVALID", rt.name, sel.name, rec.Code, rec.Body)
				}
				assertDBUnchanged(t, rt.name+" ("+sel.name+") invalid tenant selector", stored(t, config), snapshotBeforeInvalid)
			})
		}
	}

	// 4. Effective mapping-level isolation: seed a non-null customMapping ONLY in tenant-b
	// while acme stays product-only; omitted-level reads and writes must resolve to custom
	// for tenant-b (via both ?tenant_id and Tenant header) and stay product for acme.
	t.Run("effective mapping-level isolation between tenants", func(t *testing.T) {
		customSeed := `[{"name":"subject.permissions.custom_b","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["b.prod"]}},"customMapping":{"subject.roles":{"ROLE_ADMIN":["b.cust"]}}}]`
		if rec := sendWithSelector(http.MethodPut, pipsPath+"dcust", customSeed, "tenant_id=tenant-b", ""); rec.Code != http.StatusCreated {
			t.Fatalf("seed tenant-b customMapping = %d %s", rec.Code, rec.Body)
		}

		// Omitted-level GET /list/ROLE_ADMIN resolves to custom for tenant-b on both selectors,
		// while acme stays on product.
		for _, sel := range []struct {
			name, q, h, wantLevel, wantPerm, forbidPerm string
		}{
			{"acme default stays product", "", "", `"level":"product"`, `"acme.perm"`, `"b.cust"`},
			{"tenant-b ?tenant_id switches to custom", "tenant_id=tenant-b", "", `"level":"custom"`, `"b.cust"`, `"b.prod"`},
			{"tenant-b Tenant header switches to custom", "", "tenant-b", `"level":"custom"`, `"b.cust"`, `"b.prod"`},
		} {
			rec := sendWithSelector(http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "", sel.q, sel.h)
			body := rec.Body.String()
			if rec.Code != http.StatusOK || !strings.Contains(body, sel.wantLevel) || !strings.Contains(body, sel.wantPerm) || strings.Contains(body, sel.forbidPerm) {
				t.Errorf("%s: GET list/ROLE_ADMIN = %d %s, want %s & %s without %s",
					sel.name, rec.Code, body, sel.wantLevel, sel.wantPerm, sel.forbidPerm)
			}
		}

		// Omitted-level POST /assign on tenant-b via ?tenant_id and Tenant header writes customMapping
		// without touching tenant-b's productMapping.
		for _, tc := range []struct{ label, q, h, perm string }{
			{"?tenant_id", "tenant_id=tenant-b", "", "b.cust_q"},
			{"Tenant header", "", "tenant-b", "b.cust_h"},
		} {
			body := fmt.Sprintf(`{"role":"ROLE_ADMIN","mapping":[{"permission":%q,"pipNames":["subject.permissions.custom_b"]}]}`, tc.perm)
			if rec := sendWithSelector(http.MethodPost, permissionsAssignPath, body, tc.q, tc.h); rec.Code != http.StatusOK {
				t.Fatalf("omitted-level assign tenant-b (%s) = %d %s", tc.label, rec.Code, rec.Body)
			}
			gotCust := sendWithSelector(http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "", tc.q, tc.h)
			if gotCust.Code != http.StatusOK || !strings.Contains(gotCust.Body.String(), `"level":"custom"`) || !strings.Contains(gotCust.Body.String(), `"`+tc.perm+`"`) {
				t.Errorf("after tenant-b assign (%s), omitted GET = %d %s", tc.label, gotCust.Code, gotCust.Body)
			}
			gotProd := sendWithSelector(http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN?level=product", "", "", "tenant-b")
			if gotProd.Code != http.StatusOK || !strings.Contains(gotProd.Body.String(), `"b.prod"`) || strings.Contains(gotProd.Body.String(), `"`+tc.perm+`"`) {
				t.Errorf("after tenant-b assign (%s), productMapping changed: %d %s", tc.label, gotProd.Code, gotProd.Body)
			}
		}

		// Omitted-level POST /assign on default acme still writes productMapping and keeps level=="product".
		if rec := sendWithSelector(http.MethodPost, permissionsAssignPath,
			`{"role":"ROLE_ADMIN","mapping":[{"permission":"acme.prod2"}]}`, "", ""); rec.Code != http.StatusOK {
			t.Fatalf("omitted-level assign acme = %d %s", rec.Code, rec.Body)
		}
		gotAcme := sendWithSelector(http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "", "", "")
		if gotAcme.Code != http.StatusOK || !strings.Contains(gotAcme.Body.String(), `"level":"product"`) || !strings.Contains(gotAcme.Body.String(), `"acme.prod2"`) {
			t.Errorf("after omitted-level acme assign, GET list/ROLE_ADMIN = %d %s, want level=product and acme.prod2", gotAcme.Code, gotAcme.Body)
		}
		gotAcmeExp := sendWithSelector(http.MethodGet, "/access/v1/pip/export", "", "", "")
		if strings.Contains(gotAcmeExp.Body.String(), `"customMapping"`) {
			t.Errorf("omitted-level acme assign unexpectedly created customMapping: %s", gotAcmeExp.Body)
		}
	})
}

func TestAssignPermissions_MultiPIPRetainRetargetAndClear(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	seed := `[
		{"name":"subject.permissions.a","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["p_keep","p_move"]}}},
		{"name":"subject.permissions.b","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["p_keep","p_move"]}}}
	]`
	if rec := do(t, mux, http.MethodPut, pipsPath+"dmulti", seed); rec.Code != http.StatusCreated {
		t.Fatalf("seed multi permission PIPs = %d %s", rec.Code, rec.Body)
	}

	readExportedPerms := func(t *testing.T) map[string][]string {
		t.Helper()
		rec := do(t, mux, http.MethodGet, "/access/v1/pip/export", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("pip export = %d %s", rec.Code, rec.Body)
		}
		var exported []struct {
			Name           string                         `json:"name"`
			ProductMapping map[string]map[string][]string `json:"productMapping"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &exported); err != nil {
			t.Fatalf("unmarshal pip export: %v", err)
		}
		out := make(map[string][]string, len(exported))
		for _, p := range exported {
			out[p.Name] = p.ProductMapping["subject.roles"]["ROLE_ADMIN"]
		}
		return out
	}

	// 1. One assign request: implicit p_keep retains BOTH PIPs; explicit p_move retargets to b only (removing from a).
	rec := do(t, mux, http.MethodPost, permissionsAssignPath,
		`{"role":"ROLE_ADMIN","mapping":[{"permission":"p_keep"},{"permission":"p_move","pipNames":["subject.permissions.b"]}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("multi-PIP retain+retarget assign = %d %s", rec.Code, rec.Body)
	}

	// Verify GET /access/v1/permissions/list/ROLE_ADMIN.
	listRec := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET list/ROLE_ADMIN = %d %s", listRec.Code, listRec.Body)
	}
	var listResp struct {
		Permissions []struct {
			Permission string   `json:"permission"`
			PIPNames   []string `json:"pipNames"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list/ROLE_ADMIN: %v", err)
	}
	gotByPerm := make(map[string][]string, len(listResp.Permissions))
	for _, entry := range listResp.Permissions {
		gotByPerm[entry.Permission] = entry.PIPNames
	}
	if !slices.Equal(gotByPerm["p_keep"], []string{"subject.permissions.a", "subject.permissions.b"}) {
		t.Errorf("p_keep pipNames = %v, want [subject.permissions.a subject.permissions.b]", gotByPerm["p_keep"])
	}
	if !slices.Equal(gotByPerm["p_move"], []string{"subject.permissions.b"}) {
		t.Errorf("p_move pipNames = %v, want [subject.permissions.b]", gotByPerm["p_move"])
	}

	// Verify GET /access/v1/pip/export shows p_move removed from a and kept on b.
	exp1 := readExportedPerms(t)
	if !slices.Equal(exp1["subject.permissions.a"], []string{"p_keep"}) {
		t.Errorf("subject.permissions.a ROLE_ADMIN = %v, want [p_keep]", exp1["subject.permissions.a"])
	}
	if !slices.Equal(exp1["subject.permissions.b"], []string{"p_keep", "p_move"}) {
		t.Errorf("subject.permissions.b ROLE_ADMIN = %v, want [p_keep p_move]", exp1["subject.permissions.b"])
	}

	// 2. Empty mapping clears ROLE_ADMIN to [] on BOTH permission PIPs.
	clearRec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_ADMIN","mapping":[]}`)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("multi-PIP clear assign = %d %s", clearRec.Code, clearRec.Body)
	}
	exp2 := readExportedPerms(t)
	if len(exp2["subject.permissions.a"]) != 0 || exp2["subject.permissions.a"] == nil {
		t.Errorf("after clear, subject.permissions.a ROLE_ADMIN = %#v, want non-nil []", exp2["subject.permissions.a"])
	}
	if len(exp2["subject.permissions.b"]) != 0 || exp2["subject.permissions.b"] == nil {
		t.Errorf("after clear, subject.permissions.b ROLE_ADMIN = %#v, want non-nil []", exp2["subject.permissions.b"])
	}
	listClear := do(t, mux, http.MethodGet, permissionsByRoleBase+"ROLE_ADMIN", "")
	if listClear.Code != http.StatusOK || !strings.Contains(listClear.Body.String(), `"permissions":[]`) {
		t.Errorf("after clear, GET list/ROLE_ADMIN = %d %s, want permissions:[]", listClear.Code, listClear.Body)
	}
}

func TestAssignPermissions_ElementLimitOnAutoCreate(t *testing.T) {
	t.Run("MaxTenantElements blocks auto-create on normal and fan-out paths but allows updating existing PIP", func(t *testing.T) {
		config := migratedDatabase(t)
		limits := validate.DefaultLimits
		limits.MaxTenantElements = 1
		limits.MaxTenantBytes = 1000
		mux := serverWithLimits(t, config, limits)

		// Seed 1 existing MAPPING PIP (at MaxTenantElements == 1).
		if rec := do(t, mux, http.MethodPut, pipsPath+"d", `[{"name":"subject.permissions.existing","pipType":"MAPPING"}]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed existing pip = %d %s", rec.Code, rec.Body)
		}

		// Updating the existing PIP succeeds at MaxTenantElements == 1.
		if rec := do(t, mux, http.MethodPost, permissionsAssignPath,
			`{"role":"R","mapping":[{"permission":"p1","pipNames":["subject.permissions.existing"]}]}`); rec.Code != http.StatusOK {
			t.Fatalf("update existing pip at element limit = %d %s, want 200", rec.Code, rec.Body)
		}
		afterUpdate := stored(t, config)

		// Auto-creating subject.permissions (omitted pipNames for new permission) is refused by MaxTenantElements.
		rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"R","mapping":[{"permission":"p_new"}]}`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") || !strings.Contains(rec.Body.String(), "tenant would hold") {
			t.Errorf("auto-create at MaxTenantElements = %d %s, want 400 tenant would hold LIMIT_EXCEEDED", rec.Code, rec.Body)
		}
		assertDBUnchanged(t, "refused auto-create", stored(t, config), afterUpdate)

		// BudgetExceeded fan-out path ALSO reports tenant elements alongside tenant stored size.
		limitsFan := limits
		limitsFan.MaxCollectionBytes = 1000
		muxFan := serverWithLimits(t, config, limitsFan)
		bigPerm := strings.Repeat("x", 2000)
		fanBody := fmt.Sprintf(`{"role":"R","mapping":[{"permission":%q}]}`, bigPerm)
		recFan := do(t, muxFan, http.MethodPost, permissionsAssignPath, fanBody)
		if recFan.Code != http.StatusBadRequest ||
			!strings.Contains(recFan.Body.String(), "tenant element count") ||
			!strings.Contains(recFan.Body.String(), "tenant stored size") {
			t.Errorf("fan-out auto-create at MaxTenantElements = %d %s, want both tenant element count and tenant stored size", recFan.Code, recFan.Body)
		}
	})

	t.Run("MaxTotalElements blocks auto-create on normal and fan-out paths", func(t *testing.T) {
		config := migratedDatabase(t)
		limits := validate.DefaultLimits
		limits.MaxTotalElements = 1
		limits.MaxTenantBytes = 1000
		limits.MaxCollectionBytes = 1000
		mux := serverWithLimits(t, config, limits)

		// Seed 1 element in tenant-b so installation is at MaxTotalElements == 1.
		if rec := do(t, mux, http.MethodPut, pipsPath+"d?tenant_id=tenant-b", `[{"name":"subject.tb","pipType":"TOKEN","claim":"c"}]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed tenant-b = %d %s", rec.Code, rec.Body)
		}
		before := stored(t, config)

		// Normal auto-create in acme refused by MaxTotalElements.
		rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"R","mapping":[{"permission":"p_new"}]}`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "installation would hold") {
			t.Errorf("auto-create at MaxTotalElements = %d %s, want 400 installation would hold", rec.Code, rec.Body)
		}
		assertDBUnchanged(t, "refused MaxTotalElements auto-create", stored(t, config), before)

		// BudgetExceeded fan-out path ALSO reports installation elements.
		bigPerm := strings.Repeat("y", 2000)
		recFan := do(t, mux, http.MethodPost, permissionsAssignPath, fmt.Sprintf(`{"role":"R","mapping":[{"permission":%q}]}`, bigPerm))
		if recFan.Code != http.StatusBadRequest ||
			!strings.Contains(recFan.Body.String(), "installation element count") ||
			!strings.Contains(recFan.Body.String(), "tenant stored size") {
			t.Errorf("fan-out auto-create at MaxTotalElements = %d %s, want installation element count + tenant stored size", recFan.Code, recFan.Body)
		}
	})
}

func TestAssignPermissions_EmptyMappingBareCreateAndReversePIPDependencies(t *testing.T) {
	t.Run("empty mapping on empty tenant creates bare subject.permissions and retry is a no-op", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})

		rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_EMPTY","mapping":[]}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST assign empty mapping on empty tenant = %d %s, want 200", rec.Code, rec.Body)
		}
		expRec := do(t, mux, http.MethodGet, pipExportPath, "")
		wantExport := `[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":true}]`
		if expRec.Code != http.StatusOK || expRec.Body.String() != wantExport {
			t.Errorf("GET pip/export = %d %s, want 200 %s", expRec.Code, expRec.Body, wantExport)
		}
		v3Rec := do(t, mux, http.MethodGet, v3PIPsPath, "")
		wantV3Item := `{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":true,"tenantId":"acme"}`
		if v3Rec.Code != http.StatusOK || !strings.Contains(v3Rec.Body.String(), `"pips":[`+wantV3Item+`]`) {
			t.Errorf("GET v3/config/pips = %d %s, want 200 with pips [%s]", v3Rec.Code, v3Rec.Body, wantV3Item)
		}
		var v3B, v3C int64
		if err := pgtest.Connect(t, config).QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&v3B, &v3C); err != nil ||
			v3ResponseBytes(collectionPIPs, v3B, v3C) != int64(v3Rec.Body.Len()) {
			t.Errorf("collection_sizes v3_pips = (%d, %d, err=%v), v3 len=%d", v3B, v3C, err, v3Rec.Body.Len())
		}

		// Identical retry is a true no-op.
		beforeRetry := stored(t, config)
		if rec := do(t, mux, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_EMPTY","mapping":[]}`); rec.Code != http.StatusOK {
			t.Fatalf("retry empty mapping = %d %s, want 200", rec.Code, rec.Body)
		}
		assertDBUnchanged(t, "retry bare create", stored(t, config), beforeRetry)
	})

	t.Run("empty mapping guards: non-MAPPING subject.permissions alone refused, legacy non-perm MAPPING no-op, mixed clears role", func(t *testing.T) {
		// 1. Legacy non-MAPPING subject.permissions alone (totalMappingPIPs == 0) refuses with 400 FORMAT_INVALID.
		cfg1 := migratedDatabase(t)
		mux1 := serverOn(t, cfg1, discardLog{})
		exec(t, cfg1, `INSERT INTO pips (tenant, name, domain, document) VALUES
			('acme', 'subject.permissions', 'd', '{"cacheable":false,"claim":"p","domain":"d","name":"subject.permissions","pipType":"TOKEN","type":"UUID"}'::jsonb)`)
		before1 := stored(t, cfg1)
		rec1 := do(t, mux1, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_A","mapping":[]}`)
		if rec1.Code != http.StatusBadRequest || !strings.Contains(rec1.Body.String(), "FORMAT_INVALID") {
			t.Errorf("empty mapping with non-MAPPING subject.permissions alone = %d %s, want 400 FORMAT_INVALID", rec1.Code, rec1.Body)
		}
		assertDBUnchanged(t, "refused bare create over TOKEN", stored(t, cfg1), before1)

		// 2. Legacy subject.custom.nonperm MAPPING prevents bare creation (no-op).
		cfg2 := migratedDatabase(t)
		mux2 := serverOn(t, cfg2, discardLog{})
		exec(t, cfg2, `INSERT INTO pips (tenant, name, domain, document) VALUES
			('acme', 'subject.custom.nonperm', NULL, '{"cacheable":true,"name":"subject.custom.nonperm","pipType":"MAPPING","productMapping":{"subject.roles":{"R":["lp"]}},"type":"UUID"}'::jsonb)`)
		before2 := stored(t, cfg2)
		if rec := do(t, mux2, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_A","mapping":[]}`); rec.Code != http.StatusOK {
			t.Fatalf("empty mapping with legacy non-perm MAPPING = %d %s, want 200", rec.Code, rec.Body)
		}
		assertDBUnchanged(t, "legacy non-perm MAPPING no-op", stored(t, cfg2), before2)

		// 3. Mixed legacy non-MAPPING subject.permissions + MAPPING subject.permissions.billing clears role.
		cfg3 := migratedDatabase(t)
		mux3 := serverOn(t, cfg3, discardLog{})
		if rec := do(t, mux3, http.MethodPut, pipsPath+"d", `[
			{"name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p1"]}}}
		]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed billing MAPPING = %d %s", rec.Code, rec.Body)
		}
		exec(t, cfg3, `INSERT INTO pips (tenant, name, domain, document) VALUES
			('acme', 'subject.permissions', 'd', '{"cacheable":false,"claim":"p","domain":"d","name":"subject.permissions","pipType":"TOKEN","type":"UUID"}'::jsonb)`)
		if rec := do(t, mux3, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_A","mapping":[]}`); rec.Code != http.StatusOK {
			t.Fatalf("empty mapping with mixed TOKEN+MAPPING = %d %s, want 200", rec.Code, rec.Body)
		}
		roleRec := do(t, mux3, http.MethodGet, permissionsByRoleBase+"ROLE_A", "")
		if roleRec.Code != http.StatusOK || !strings.Contains(roleRec.Body.String(), `"permissions":[]`) {
			t.Errorf("ROLE_A after clear = %d %s, want empty permissions", roleRec.Code, roleRec.Body)
		}
	})

	t.Run("assignPermissions enforces reverse PIPDependencies on both creation and update/clear", func(t *testing.T) {
		// 1. Creation path: untouched GENERAL PIP references ${subject.permissions}; assign tries to create subject.permissions (MAPPING).
		cfgCreate := migratedDatabase(t)
		muxCreate := serverOn(t, cfgCreate, discardLog{})
		exec(t, cfgCreate, `INSERT INTO pips (tenant, name, domain, document) VALUES
			('acme', 'subject.ref', 'domain-a', '{"cacheable":true,"domain":"domain-a","name":"subject.ref","pipType":"GENERAL","requestAttributes":{"p":"${subject.permissions}"},"type":"UUID","url":"http://pip/ref"}'::jsonb)`)
		beforeCreate := stored(t, cfgCreate)
		recCreate := do(t, muxCreate, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_A","mapping":[{"permission":"p1"}]}`)
		if recCreate.Code != http.StatusBadRequest || !strings.Contains(recCreate.Body.String(), "FORMAT_INVALID") || !strings.Contains(recCreate.Body.String(), "subject.ref") {
			t.Errorf("assignPermissions creation with reverse dep = %d %s, want 400 FORMAT_INVALID naming subject.ref", recCreate.Code, recCreate.Body)
		}
		assertDBUnchanged(t, "refused assignPermissions creation reverse dep", stored(t, cfgCreate), beforeCreate)

		// 2. Update/clear path: existing subject.permissions (MAPPING) + untouched GENERAL PIP referencing ${subject.permissions}.
		cfgUpdate := migratedDatabase(t)
		muxUpdate := serverOn(t, cfgUpdate, discardLog{})
		exec(t, cfgUpdate, `INSERT INTO pips (tenant, name, domain, document) VALUES
			('acme', 'subject.ref', 'domain-a', '{"cacheable":true,"domain":"domain-a","name":"subject.ref","pipType":"GENERAL","requestAttributes":{"p":"${subject.permissions}"},"type":"UUID","url":"http://pip/ref"}'::jsonb),
			('acme', 'subject.permissions', NULL, '{"cacheable":true,"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p1"]}},"type":"UUID"}'::jsonb)`)
		beforeUpdate := stored(t, cfgUpdate)
		recUpdate := do(t, muxUpdate, http.MethodPost, permissionsAssignPath, `{"role":"ROLE_A","mapping":[]}`)
		if recUpdate.Code != http.StatusBadRequest || !strings.Contains(recUpdate.Body.String(), "FORMAT_INVALID") || !strings.Contains(recUpdate.Body.String(), "subject.ref") {
			t.Errorf("assignPermissions clear with reverse dep = %d %s, want 400 FORMAT_INVALID naming subject.ref", recUpdate.Code, recUpdate.Body)
		}
		assertDBUnchanged(t, "refused assignPermissions update/clear reverse dep", stored(t, cfgUpdate), beforeUpdate)
	})

	t.Run("assignPermissions measures verbatim U+2028/U+2029 permissions and trailing-zero Unknown numbers accurately", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			sep  string
		}{
			{"U+2028 line separator", "\u2028"},
			{"U+2029 paragraph separator", "\u2029"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := migratedDatabase(t)
				limits := validate.DefaultLimits
				limits.MaxTenantBytes = 10000
				limits.MaxTotalBytes = 10000
				limits.MaxCollectionBytes = 12000
				mux := serverWithLimits(t, cfg, limits)

				// Seed 3 suffixed MAPPING PIPs via HTTP so admin_state counters start exact,
				// then attach a legacy Unknown trailing-zero decimal number to subject.permissions.a
				// and update admin_state.source_bytes by its MeasurementBytes delta (len(`,"unknownNum":0`) = 15).
				if rec := do(t, mux, http.MethodPut, pipsPath+"d", `[
					{"name":"subject.permissions.a","pipType":"MAPPING"},
					{"name":"subject.permissions.b","pipType":"MAPPING"},
					{"name":"subject.permissions.c","pipType":"MAPPING"}
				]`); rec.Code != http.StatusCreated {
					t.Fatalf("seed 3 PIPs = %d %s", rec.Code, rec.Body)
				}
				exec(t, cfg, `UPDATE pips SET document = '{"cacheable":true,"domain":"d","name":"subject.permissions.a","pipType":"MAPPING","type":"UUID","unknownNum":0.0000000000}'::jsonb WHERE tenant = 'acme' AND name = 'subject.permissions.a'`)
				exec(t, cfg, `SELECT set_config('authz.obligations_aware', '1', true); UPDATE admin_state SET source_bytes = source_bytes + 15 WHERE id = 1`)
				assertAdminCountersMatchStored(t, cfg)
				// Fan a 900-separator permission across 3 PIPs: stored MeasurementBytes ~8.6 KiB <= 10,000,
				// merged v3_pips ~5.6 KiB <= 12,000, while Go-encoded JSON across 3 PIPs is ~16.6 KiB > 12,001.
				perm := "p" + strings.Repeat(tc.sep, 900)
				bodyBytes, _ := json.Marshal(map[string]any{
					"role":  "ROLE_SEP",
					"level": "product",
					"mapping": []map[string]any{{
						"permission": perm,
						"pipNames":   []string{"subject.permissions.a", "subject.permissions.b", "subject.permissions.c"},
					}},
				})
				if rec := do(t, mux, http.MethodPost, permissionsAssignPath, string(bodyBytes)); rec.Code != http.StatusOK {
					t.Fatalf("assign %s within measurement limits = %d %s, want 200", tc.name, rec.Code, rec.Body)
				}
				assertAdminCountersMatchStored(t, cfg)

				// Negative control: 1200 separators across 3 PIPs exceeds MaxTenantBytes=10000 (~11.3 KiB stored).
				bigPerm := "p" + strings.Repeat(tc.sep, 1200)
				bigBody, _ := json.Marshal(map[string]any{
					"role":  "ROLE_SEP",
					"level": "product",
					"mapping": []map[string]any{{
						"permission": bigPerm,
						"pipNames":   []string{"subject.permissions.a", "subject.permissions.b", "subject.permissions.c"},
					}},
				})
				if rec := do(t, mux, http.MethodPost, permissionsAssignPath, string(bigBody)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
					t.Errorf("assign oversized %s = %d %s, want 400 LIMIT_EXCEEDED", tc.name, rec.Code, rec.Body)
				}
			})
		}

		// Overflow path: an ASCII assignment exceeding MaxTenantBytes and pushing installation past MaxTotalBytes
		// reports BOTH tenant and installation LIMIT_EXCEEDED errors without undercounting.
		cfgOver := migratedDatabase(t)
		limitsOver := validate.DefaultLimits
		limitsOver.MaxTenantBytes = 10000
		limitsOver.MaxTotalBytes = 30000
		limitsOver.MaxCollectionBytes = 12000
		muxOver := serverWithLimits(t, cfgOver, limitsOver)
		if rec := do(t, muxOver, http.MethodPut, pipsPath+"d", `[
			{"name":"subject.permissions.a","pipType":"MAPPING"},
			{"name":"subject.permissions.b","pipType":"MAPPING"},
			{"name":"subject.permissions.c","pipType":"MAPPING"},
			{"name":"subject.permissions.d","pipType":"MAPPING"}
		]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed 4 PIPs = %d %s", rec.Code, rec.Body)
		}
		// Seed ~15,000 stored bytes in other tenants as DRAFT policy sets (counts toward MaxTotalBytes, 0 bytes in v3_pips).
		if rec := do(t, muxOver, http.MethodPost, importPath+"?tenant_id=other-tenant",
			`[{"policySetId":"11111111-1111-4111-8111-111111111111","name":"BigDraft1","status":"DRAFT","description":"`+strings.Repeat("x", 9000)+`"}]`); rec.Code != http.StatusOK {
			t.Fatalf("seed other tenant 1 = %d %s", rec.Code, rec.Body)
		}
		if rec := do(t, muxOver, http.MethodPost, importPath+"?tenant_id=other-tenant-2",
			`[{"policySetId":"22222222-2222-4222-8222-222222222222","name":"BigDraft2","status":"DRAFT","description":"`+strings.Repeat("x", 6000)+`"}]`); rec.Code != http.StatusOK {
			t.Fatalf("seed other tenant 2 = %d %s", rec.Code, rec.Body)
		}
		// Fan a 9,500-byte ASCII permission across 4 PIPs -> projected delta ~38,000 > bufCap (12,001),
		// exercising ApplyAssignPermissions's BudgetExceeded preflight and reporting both MaxTenantBytes
		// (10,000) and MaxTotalBytes (30,000) LIMIT_EXCEEDED errors.
		asciiBody, _ := json.Marshal(map[string]any{
			"role":  "ROLE_OVER",
			"level": "product",
			"mapping": []map[string]any{{
				"permission": strings.Repeat("a", 9500),
				"pipNames":   []string{"subject.permissions.a", "subject.permissions.b", "subject.permissions.c", "subject.permissions.d"},
			}},
		})
		recOver := do(t, muxOver, http.MethodPost, permissionsAssignPath, string(asciiBody))
		if recOver.Code != http.StatusBadRequest ||
			!strings.Contains(recOver.Body.String(), "tenant stored size") ||
			!strings.Contains(recOver.Body.String(), "installation stored size") {
			t.Errorf("ASCII overflow past tenant and installation limits = %d %s, want both tenant and installation LIMIT_EXCEEDED",
				recOver.Code, recOver.Body)
		}
	})
}
