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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

const obligationsBase = "/access/v2/obligations/domainObligations/"

func oblRevision(t *testing.T, config *pgx.ConnConfig) int64 {
	t.Helper()
	var rev int64
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT revision FROM collection_state WHERE collection = 'obligations'`).Scan(&rev); err != nil {
		t.Fatalf("read obligations revision: %v", err)
	}
	return rev
}

func assertDBUnchanged(t *testing.T, label, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s mutated DB:\ngot:\n%s\nwant:\n%s", label, got, want)
	}
}

func TestObligations_CRUDNoOpBlankDomainAndTenantIsolation(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Blank domains (%20, %C2%A0) and invalid tenant selector refused with no state change.
	before := stored(t, config)
	for _, p := range []string{
		obligationsBase + "%20",
		obligationsBase + "%C2%A0",
		obligationsBase + "billing?tenant_id=bad%0Atenant",
	} {
		rec := do(t, mux, http.MethodPut, p, `[]`)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d %s, want 400", p, rec.Code, rec.Body)
		}
	}
	if got := stored(t, config); got != before {
		t.Fatalf("refused requests mutated state:\ngot:\n%s\nwant:\n%s", got, before)
	}

	// Empty clear on absent domain is a no-op (revision stays 0).
	rec := do(t, mux, http.MethodPut, obligationsBase+"billing", `[]`)
	if rec.Code != http.StatusOK || rec.Body.String() != `[]` {
		t.Fatalf("PUT [] absent domain = %d %s, want 200 []", rec.Code, rec.Body)
	}
	if rev := oblRevision(t, config); rev != 0 {
		t.Errorf("revision after no-op clear = %d, want 0", rev)
	}

	// Create obligation in billing.
	const obl1 = `[{"id":"11111111-1111-4111-8111-111111111111","component":"svc","resourceType":"Order","roles":["ADMIN"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["id","name"]}]`
	rec = do(t, mux, http.MethodPut, obligationsBase+"billing", obl1)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT billing = %d %s, want 200", rec.Code, rec.Body)
	}
	if rev := oblRevision(t, config); rev != 1 {
		t.Fatalf("revision after create = %d, want 1", rev)
	}

	// Re-PUTting identical obligations is a no-op (revision stays 1).
	rec = do(t, mux, http.MethodPut, obligationsBase+"billing", obl1)
	if rec.Code != http.StatusOK {
		t.Fatalf("no-op PUT billing = %d %s, want 200", rec.Code, rec.Body)
	}
	if rev := oblRevision(t, config); rev != 1 {
		t.Errorf("revision after no-op PUT = %d, want 1", rev)
	}

	// Tenant isolation:
	// - other/billing holds a distinct obligation (same domain as acme/billing,
	//   verifying tenant scoping of DELETE when acme/billing is cleared).
	// - other/other-billing holds the same ID as acme/billing in a different
	//   domain (verifying tenant scoping of cross-domain duplicate-ID discovery).
	const obl2 = `[{"id":"22222222-2222-4222-8222-222222222222","component":"svc","resourceType":"Invoice","roles":["ADMIN"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"FULL_ACCESS"}]`
	rec = do(t, mux, http.MethodPut, obligationsBase+"billing?tenant_id=other", obl2)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT billing tenant=other = %d %s, want 200", rec.Code, rec.Body)
	}
	rec = do(t, mux, http.MethodPut, obligationsBase+"other-billing?tenant_id=other", obl1)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT other-billing tenant=other = %d %s, want 200", rec.Code, rec.Body)
	}

	// Cross-domain duplicate in same tenant is refused.
	rec = do(t, mux, http.MethodPut, obligationsBase+"orders", obl1)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "DUPLICATE_ELEMENT") {
		t.Errorf("cross-domain duplicate = %d %s, want 400 DUPLICATE_ELEMENT", rec.Code, rec.Body)
	}

	// Snapshot other tenant's surviving rows and tenant_collection_sizes before clearing acme/billing.
	db := pgtest.Connect(t, config)
	type oblRow struct {
		doc            string
		accountedBytes int64
	}
	readOblRow := func(tenant, domain string) oblRow {
		t.Helper()
		var r oblRow
		if err := db.QueryRow(context.Background(),
			`SELECT document::text, accounted_bytes FROM obligations WHERE tenant = $1 AND domain = $2`,
			tenant, domain,
		).Scan(&r.doc, &r.accountedBytes); err != nil {
			t.Fatalf("read obligations (%s, %s): %v", tenant, domain, err)
		}
		return r
	}
	beforeOtherBilling := readOblRow("other", "billing")
	beforeOtherAlt := readOblRow("other", "other-billing")
	if beforeOtherBilling.accountedBytes <= 0 || beforeOtherAlt.accountedBytes <= 0 {
		t.Fatalf("other pre-clear accounted_bytes = (%d, %d), want > 0",
			beforeOtherBilling.accountedBytes, beforeOtherAlt.accountedBytes)
	}
	var beforeOtherItemBytes, beforeOtherItemCount int64
	if err := db.QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = 'other' AND form = $1`,
		collectionFormV3Obligations,
	).Scan(&beforeOtherItemBytes, &beforeOtherItemCount); err != nil {
		t.Fatalf("read other tenant_collection_sizes before clear: %v", err)
	}
	if beforeOtherItemBytes <= 0 || beforeOtherItemCount <= 0 {
		t.Fatalf("other pre-clear tenant_collection_sizes = (%d, %d), want > 0",
			beforeOtherItemBytes, beforeOtherItemCount)
	}

	// Clear acme/billing with [] removes only acme's row and preserves other's
	// rows, accounted_bytes, and v3_obligations tenant_collection_sizes contribution.
	rec = do(t, mux, http.MethodPut, obligationsBase+"billing", `[]`)
	if rec.Code != http.StatusOK || rec.Body.String() != `[]` {
		t.Fatalf("PUT billing [] = %d %s, want 200 []", rec.Code, rec.Body)
	}
	var count int64
	if err := db.QueryRow(context.Background(),
		`SELECT obligations_count FROM admin_state WHERE id = 1`).Scan(&count); err != nil {
		t.Fatalf("read obligations_count: %v", err)
	}
	if count != 2 {
		t.Errorf("obligations_count after clearing acme/billing (other/billing + other/other-billing remain) = %d, want 2", count)
	}
	var acmeRows int64
	if err := db.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM obligations WHERE tenant = 'acme'`).Scan(&acmeRows); err != nil {
		t.Fatalf("count acme obligations: %v", err)
	}
	if acmeRows != 0 {
		t.Errorf("acme obligations rows after clear = %d, want 0", acmeRows)
	}
	if afterOtherBilling := readOblRow("other", "billing"); afterOtherBilling != beforeOtherBilling {
		t.Errorf("other/billing row mutated after clearing acme/billing:\ngot:  %+v\nwant: %+v",
			afterOtherBilling, beforeOtherBilling)
	}
	if afterOtherAlt := readOblRow("other", "other-billing"); afterOtherAlt != beforeOtherAlt {
		t.Errorf("other/other-billing row mutated after clearing acme/billing:\ngot:  %+v\nwant: %+v",
			afterOtherAlt, beforeOtherAlt)
	}
	var afterOtherItemBytes, afterOtherItemCount int64
	if err := db.QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = 'other' AND form = $1`,
		collectionFormV3Obligations,
	).Scan(&afterOtherItemBytes, &afterOtherItemCount); err != nil {
		t.Fatalf("read other tenant_collection_sizes after clear: %v", err)
	}
	if afterOtherItemBytes != beforeOtherItemBytes || afterOtherItemCount != beforeOtherItemCount {
		t.Errorf("other tenant_collection_sizes after clear = (%d, %d), want (%d, %d)",
			afterOtherItemBytes, afterOtherItemCount, beforeOtherItemBytes, beforeOtherItemCount)
	}
	var colItemBytes, colItemCount int64
	if err := db.QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM collection_sizes WHERE form = $1`,
		collectionFormV3Obligations,
	).Scan(&colItemBytes, &colItemCount); err != nil {
		t.Fatalf("read collection_sizes after clear: %v", err)
	}
	if colItemBytes != beforeOtherItemBytes || colItemCount != beforeOtherItemCount {
		t.Errorf("collection_sizes after clear = (%d, %d), want other's (%d, %d)",
			colItemBytes, colItemCount, beforeOtherItemBytes, beforeOtherItemCount)
	}
	var acmeTCSRows int64
	if err := db.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM tenant_collection_sizes WHERE tenant = 'acme' AND form = $1`,
		collectionFormV3Obligations,
	).Scan(&acmeTCSRows); err != nil {
		t.Fatalf("count acme tenant_collection_sizes: %v", err)
	}
	if acmeTCSRows != 0 {
		t.Errorf("acme tenant_collection_sizes rows after clear = %d, want 0", acmeTCSRows)
	}
}

func TestObligations_DuplicatesDiagnosticCapsAndR17(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// 1. Combined CheckStorable + ReadObligationsWithBudget shared 64-diagnostic cap over HTTP.
	var mixed strings.Builder
	mixed.WriteByte('[')
	for i := range 50 {
		if i > 0 {
			mixed.WriteByte(',')
		}
		mixed.WriteString(`{"component":"a\u0000b","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`)
	}
	for range 30 {
		mixed.WriteString(`,{"component":"","resourceType":"","roles":[],"fieldPolicyOperation":"BAD","fieldPolicyType":"BAD"}`)
	}
	mixed.WriteByte(']')
	rec := do(t, mux, http.MethodPut, obligationsBase+"captest", mixed.String())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("shared cap PUT = %d %s, want 400", rec.Code, rec.Body)
	}
	var eb errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &eb); err != nil {
		t.Fatalf("decode errorBody: %v", err)
	}
	if len(eb.Errors) != model.MaxObligationDiagnostics {
		t.Errorf("shared cap error count = %d, want %d", len(eb.Errors), model.MaxObligationDiagnostics)
	}

	// 2. 50,001 entries with storable errors in first 64 records returns single LIMIT_EXCEEDED.
	var over50k strings.Builder
	over50k.WriteByte('[')
	for i := range 50001 {
		if i > 0 {
			over50k.WriteByte(',')
		}
		if i < 64 {
			over50k.WriteString(`{"component":"x\u0000y"}`)
		} else {
			over50k.WriteString(`{}`)
		}
	}
	over50k.WriteByte(']')
	rec = do(t, mux, http.MethodPut, obligationsBase+"captest", over50k.String())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("50001 PUT = %d %s, want 400", rec.Code, rec.Body)
	}
	var overEB errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &overEB); err != nil {
		t.Fatalf("decode overEB: %v", err)
	}
	if len(overEB.Errors) != 1 || overEB.Errors[0].Code != string(model.LimitExceeded) {
		t.Errorf("50001 errors = %+v, want single LIMIT_EXCEEDED", overEB.Errors)
	}

	// 3. 65 cross-domain collisions capped at MaxObligationDiagnostics = 64.
	var domA strings.Builder
	domA.WriteByte('[')
	for i := range 65 {
		if i > 0 {
			domA.WriteByte(',')
		}
		fmt.Fprintf(&domA, `{"id":"11111111-1111-4111-8111-%012d","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`, i)
	}
	domA.WriteByte(']')
	if rec := do(t, mux, http.MethodPut, obligationsBase+"domA", domA.String()); rec.Code != http.StatusOK {
		t.Fatalf("seed domA = %d %s", rec.Code, rec.Body)
	}
	rec = do(t, mux, http.MethodPut, obligationsBase+"domB", domA.String())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("65-collision PUT domB = %d %s, want 400", rec.Code, rec.Body)
	}
	var dupEB errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &dupEB); err != nil {
		t.Fatalf("decode dupEB: %v", err)
	}
	if len(dupEB.Errors) != model.MaxObligationDiagnostics {
		t.Errorf("65-collision errors = %d, want %d", len(dupEB.Errors), model.MaxObligationDiagnostics)
	}

	// 4. Partially corrupt sibling domain mixing valid UUID with corrupt fields
	// still blocks cross-domain duplicate IDs (and does not break healthy domain writes).
	exec(t, config,
		`INSERT INTO obligations (tenant, domain, document, accounted_bytes) VALUES
		 ('acme', 'corruptSib', '[{"id":"  99999999-9999-4999-8999-999999999999 ","roles":123},"bad"]'::jsonb, 60)`)
	rec = do(t, mux, http.MethodPut, obligationsBase+"domC",
		`[{"id":"99999999-9999-4999-8999-999999999999","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "DUPLICATE_ELEMENT") {
		t.Errorf("collision with partially corrupt sibling = %d %s, want 400 DUPLICATE_ELEMENT", rec.Code, rec.Body)
	}
	// Non-colliding write to domC succeeds despite corruptSib.
	rec = do(t, mux, http.MethodPut, obligationsBase+"domC",
		`[{"id":"88888888-8888-4888-8888-888888888888","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`)
	if rec.Code != http.StatusOK {
		t.Errorf("healthy write alongside corrupt sibling = %d %s, want 200", rec.Code, rec.Body)
	}

	// 5. In-body duplicate id is refused 400 DUPLICATE_ELEMENT even when retained
	// from a corrupt stored domain, while clearing with [] succeeds.
	exec(t, config,
		`INSERT INTO obligations (tenant, domain, document, accounted_bytes) VALUES
		 ('acme', 'dupStored', '[{"id":"77777777-7777-4777-8777-777777777777","domain":"dupStored","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS","fields":[]},{"id":"77777777-7777-4777-8777-777777777777","domain":"dupStored","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS","fields":[]}]'::jsonb, 350)`)
	rec = do(t, mux, http.MethodPut, obligationsBase+"dupStored",
		`[{"id":"77777777-7777-4777-8777-777777777777","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"},{"id":"77777777-7777-4777-8777-777777777777","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "DUPLICATE_ELEMENT") {
		t.Errorf("in-body duplicate retained from corrupt row = %d %s, want 400 DUPLICATE_ELEMENT", rec.Code, rec.Body)
	}
	rec = do(t, mux, http.MethodPut, obligationsBase+"dupStored", `[]`)
	if rec.Code != http.StatusOK {
		t.Errorf("clear dupStored with [] = %d %s, want 200", rec.Code, rec.Body)
	}

	// 6. Stored obligation with extra JSON member or explicit "reason": null is NOT
	// classified as removal-only (so cross-domain duplicate check runs on rewrite).
	exec(t, config,
		`INSERT INTO obligations (tenant, domain, document, accounted_bytes) VALUES
		 ('acme', 'extraDom', '[{"component":"c","domain":"extraDom","extra":1,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS","fields":[],"id":"88888888-8888-4888-8888-888888888888","resourceType":"Order","roles":["R"]}]'::jsonb, 200),
		 ('acme', 'nullReasonDom', '[{"component":"c","domain":"nullReasonDom","fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS","fields":[],"id":"88888888-8888-4888-8888-888888888888","reason":null,"resourceType":"Order","roles":["R"]}]'::jsonb, 200)`)
	for _, dom := range []string{"extraDom", "nullReasonDom"} {
		rec = do(t, mux, http.MethodPut, obligationsBase+dom,
			`[{"id":"88888888-8888-4888-8888-888888888888","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "DUPLICATE_ELEMENT") {
			t.Errorf("rewriting stored element in %s = %d %s, want 400 DUPLICATE_ELEMENT (not R17 removal-only)", dom, rec.Code, rec.Body)
		}
	}
}

func TestObligations_LimitsDriftReconciliationAndRollbackRestore(t *testing.T) {
	t.Run("MaxTenantBytes includes obligations across policy, PIP, and allDomains writes", func(t *testing.T) {
		config := migratedDatabase(t)
		limits := validate.DefaultLimits
		limits.MaxTenantBytes = 1000
		mux := serverWithLimits(t, config, limits)

		// Store ~700 bytes of obligations.
		bigReason := strings.Repeat("r", 550)
		oblBody := fmt.Sprintf(`[{"id":"11111111-1111-4111-8111-111111111111","component":"c","resourceType":"Order","reason":%q,"roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, bigReason)
		if rec := do(t, mux, http.MethodPut, obligationsBase+"d1", oblBody); rec.Code != http.StatusOK {
			t.Fatalf("seed obligation = %d %s", rec.Code, rec.Body)
		}

		// Adding ~400 bytes via ALL 11 non-obligation write paths must be refused by MaxTenantBytes
		// and leave the database unchanged.
		// Seed one tiny DRAFT policy set and one tiny MAPPING PIP so createChildPolicySet,
		// patchPolicySet, and assignPermissions can target existing rows.
		// First adjust MaxTenantBytes slightly to accommodate the ~200B obligation + ~200B seed rows,
		// then verify all 11 write paths are refused when obligations push tenant bytes over the limit.
		limits.MaxTenantBytes = 1500
		mux = serverWithLimits(t, config, limits)
		parentPS := `{"policySetId":"22222222-2222-4222-8222-222222222222","name":"p","status":"DRAFT","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'"}`
		if rec := do(t, mux, http.MethodPost, "/access/v1/policySets", parentPS); rec.Code != http.StatusOK {
			t.Fatalf("seed parent policy set = %d %s", rec.Code, rec.Body)
		}
		if rec := do(t, mux, http.MethodPut, pipsPath+"base", `[{"name":"subject.permissions","pipType":"MAPPING"}]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed base pip = %d %s", rec.Code, rec.Body)
		}
		pad := strings.Repeat("x", 600)
		beforeTenantRefusals := stored(t, config)
		writeCases := []struct {
			name   string
			method string
			path   string
			body   string
		}{
			{"putPIPs", http.MethodPut, pipsPath + "d2", fmt.Sprintf(`[{"name":"subject.big","pipType":"TOKEN","claim":%q}]`, pad)},
			{"postPIPs", http.MethodPost, pipsPath + "d2", fmt.Sprintf(`[{"name":"subject.big","pipType":"TOKEN","claim":%q}]`, pad)},
			{"putPolicies", http.MethodPut, policiesPath + "d2", fmt.Sprintf(`[{"component":"c","resourceType":"Order","operation":"READ","roles":[%q]}]`, pad)},
			{"putAllDomains", http.MethodPut, allDomainsPath, fmt.Sprintf(`{"domainPIPs":[{"domain":"d2","name":"subject.big","pipType":"TOKEN","claim":%q}]}`, pad)},
			{"importPolicySets", http.MethodPost, "/access/v1/config/import", fmt.Sprintf(`[{"policySetId":"33333333-3333-4333-8333-333333333333","name":%q,"status":"DRAFT","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'"}]`, pad)},
			{"createPolicySet", http.MethodPost, "/access/v1/policySets", fmt.Sprintf(`{"name":%q,"status":"DRAFT","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'"}`, pad)},
			{"createChildPolicySet", http.MethodPost, "/access/v1/policySets/22222222-2222-4222-8222-222222222222", fmt.Sprintf(`{"name":%q,"status":"DRAFT","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'"}`, pad)},
			{"patchPolicySet", http.MethodPatch, "/access/v1/policySets/22222222-2222-4222-8222-222222222222", fmt.Sprintf(`{"name":%q}`, pad)},
			{"importPIPs", http.MethodPost, "/access/v1/pip/import", fmt.Sprintf(`[{"name":"subject.big","pipType":"TOKEN","claim":%q}]`, pad)},
			{"replaceAllPIPs", http.MethodPut, "/access/v1/pip/replaceAll", fmt.Sprintf(`[{"name":"subject.big","pipType":"TOKEN","claim":%q}]`, pad)},
			{"assignPermissions", http.MethodPost, permissionsAssignPath, fmt.Sprintf(`{"role":"ROLE_ADMIN","mapping":[{"permission":%q}]}`, pad)},
			{"putDomainObligations", http.MethodPut, obligationsBase + "d_over", fmt.Sprintf(`[{"component":"c","resourceType":"Order","reason":%q,"roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, pad)},
		}
		doJSON := func(method, path, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Authorization", testAuthHeader())
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec
		}
		for _, tc := range writeCases {
			t.Run("MaxTenantBytes_"+tc.name, func(t *testing.T) {
				rec := doJSON(tc.method, tc.path, tc.body)
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
					t.Errorf("%s over MaxTenantBytes with obligations = %d %s, want 400 LIMIT_EXCEEDED", tc.name, rec.Code, rec.Body)
				}
				assertDBUnchanged(t, tc.name+" refusal", stored(t, config), beforeTenantRefusals)
			})
		}

		// Dedicated check with zero prior obligations where policySet + PIP + new obligation
		// exceeds MaxTenantBytes (1500), while policySet + new obligation (<= 1500) and PIP + new
		// obligation (<= 1500) would each fit alone -- proving putDomainObligations counts BOTH.
		t.Run("MaxTenantBytes_putDomainObligations_counts_policySets_and_pips", func(t *testing.T) {
			cfg2 := migratedDatabase(t)
			lim2 := validate.DefaultLimits
			lim2.MaxTenantBytes = 1500
			mux2 := serverWithLimits(t, cfg2, lim2)

			psPad := strings.Repeat("s", 450)  // policy set ~600 bytes
			pipPad := strings.Repeat("p", 500) // PIP ~550 bytes
			oblPad := strings.Repeat("o", 450) // obligation ~600 bytes
			if rec := do(t, mux2, http.MethodPost, "/access/v1/policySets",
				fmt.Sprintf(`{"policySetId":"44444444-4444-4444-8444-444444444444","name":%q,"status":"DRAFT","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'"}`, psPad)); rec.Code != http.StatusOK {
				t.Fatalf("seed policy set = %d %s", rec.Code, rec.Body)
			}
			if rec := do(t, mux2, http.MethodPut, pipsPath+"d",
				fmt.Sprintf(`[{"name":"subject.pad","pipType":"TOKEN","claim":%q}]`, pipPad)); rec.Code != http.StatusCreated {
				t.Fatalf("seed pip = %d %s", rec.Code, rec.Body)
			}
			before2 := stored(t, cfg2)

			rec := do(t, mux2, http.MethodPut, obligationsBase+"d_only",
				fmt.Sprintf(`[{"component":"c","resourceType":"Order","reason":%q,"roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, oblPad))
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
				t.Errorf("putDomainObligations over MaxTenantBytes with PS+PIP = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
			}
			assertDBUnchanged(t, "refused putDomainObligations", stored(t, cfg2), before2)
		})
	})

	t.Run("v3_obligations MaxCollectionBytes wildcard refusal, rollback, and R17 shrink", func(t *testing.T) {
		config := migratedDatabase(t)
		limits := validate.DefaultLimits
		limits.MaxCollectionBytes = 2000
		mux := serverWithLimits(t, config, limits)

		// Seed 3 concrete RTs for R0, under limit.
		seedBody := `[
			{"id":"11111111-1111-4111-8111-111111111111","component":"c","resourceType":"RT1","roles":["R0"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"},
			{"id":"22222222-2222-4222-8222-222222222222","component":"c","resourceType":"RT2","roles":["R0"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"},
			{"id":"33333333-3333-4333-8333-333333333333","component":"c","resourceType":"RT3","roles":["R0"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}
		]`
		if rec := do(t, mux, http.MethodPut, obligationsBase+"d1", seedBody); rec.Code != http.StatusOK {
			t.Fatalf("seed concrete RTs = %d %s", rec.Code, rec.Body)
		}
		before := stored(t, config)

		// Wildcard obligation across 10 roles expands to 30 items > 2000 bytes -> refused and rolled back.
		wildBody := `[{"id":"44444444-4444-4444-8444-444444444444","component":"c","resourceType":"all","roles":["W0","W1","W2","W3","W4","W5","W6","W7","W8","W9"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`
		rec := do(t, mux, http.MethodPut, obligationsBase+"d2", wildBody)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
			t.Fatalf("wildcard expansion over MaxCollectionBytes = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
		}
		if got := stored(t, config); got != before {
			t.Fatalf("refused wildcard write mutated DB:\ngot:\n%s\nwant:\n%s", got, before)
		}

		// Store oversized state by temporarily raising limit, then verify:
		// (1) dropping FULL_ACCESS (which expands v3 obligations past limit) is refused under ADR-0112 R13/R17;
		// (2) dropping WHITELIST (which leaves v3 size <= before) succeeds under R17.
		muxBig := serverWithLimits(t, config, validate.DefaultLimits)
		overBody := `[
			{"id":"44444444-4444-4444-8444-444444444444","component":"c","resourceType":"all","roles":["W0","W1","W2","W3","W4","W5","W6","W7","W8","W9"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f1","f2","f3","f4"]},
			{"id":"55555555-5555-4555-8555-555555555555","component":"c","resourceType":"all","roles":["W0","W1","W2","W3","W4","W5","W6","W7","W8","W9"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}
		]`
		if rec := do(t, muxBig, http.MethodPut, obligationsBase+"d2", overBody); rec.Code != http.StatusOK {
			t.Fatalf("seed oversized d2 = %d %s", rec.Code, rec.Body)
		}
		// Removing FULL_ACCESS exposes the field list and grows the v3 response past 2000 bytes -> refused.
		expandBody := `[{"id":"44444444-4444-4444-8444-444444444444","component":"c","resourceType":"all","roles":["W0","W1","W2","W3","W4","W5","W6","W7","W8","W9"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f1","f2","f3","f4"]}]`
		if rec := do(t, mux, http.MethodPut, obligationsBase+"d2", expandBody); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
			t.Fatalf("R17 FULL_ACCESS removal expanding past MaxCollectionBytes = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
		}
		// Seed two WHITELIST obligations under muxBig, then verify R17 subset removal that shrinks v3 size succeeds under low limit.
		twoWLBody := `[
			{"id":"44444444-4444-4444-8444-444444444444","component":"c","resourceType":"all","roles":["W0","W1","W2","W3","W4","W5","W6","W7","W8","W9"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f1","f2","f3","f4"]},
			{"id":"55555555-5555-4555-8555-555555555555","component":"c","resourceType":"all","roles":["W0","W1","W2","W3","W4","W5","W6","W7","W8","W9"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["g1","g2"]}
		]`
		if rec := do(t, muxBig, http.MethodPut, obligationsBase+"d2", twoWLBody); rec.Code != http.StatusOK {
			t.Fatalf("seed oversized two-whitelist d2 = %d %s", rec.Code, rec.Body)
		}
		if rec := do(t, mux, http.MethodPut, obligationsBase+"d2", expandBody); rec.Code != http.StatusOK {
			t.Fatalf("R17 shrinking subset removal = %d %s, want 200", rec.Code, rec.Body)
		}

		// Verify both collection_sizes and tenant_collection_sizes match BuildTenantV3Obligations
		// after R17 FULL_ACCESS removal, and a subsequent growing write is refused by R13.
		conn := pgtest.Connect(t, config)
		rows, err := conn.Query(context.Background(), `SELECT document FROM obligations WHERE tenant = 'acme' ORDER BY domain`)
		if err != nil {
			t.Fatalf("query obligations docs: %v", err)
		}
		var docs [][]byte
		for rows.Next() {
			var doc []byte
			if err := rows.Scan(&doc); err != nil {
				rows.Close()
				t.Fatalf("scan obligation doc: %v", err)
			}
			docs = append(docs, doc)
		}
		rows.Close()
		_, wantBytes, wantCount, exceeded, err := model.BuildTenantV3Obligations("acme", docs, true, 0)
		if err != nil || exceeded {
			t.Fatalf("BuildTenantV3Obligations = (exceeded=%v, err=%v)", exceeded, err)
		}
		var csBytes, csCount, tcsBytes, tcsCount int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_obligations'`).Scan(&csBytes, &csCount); err != nil {
			t.Fatalf("read collection_sizes: %v", err)
		}
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = 'acme' AND form = 'v3_obligations'`).Scan(&tcsBytes, &tcsCount); err != nil {
			t.Fatalf("read tenant_collection_sizes: %v", err)
		}
		if csBytes != wantBytes || csCount != wantCount || tcsBytes != wantBytes || tcsCount != wantCount {
			t.Errorf("v3_obligations sizes after R17 = (cs=%d/%d, tcs=%d/%d), want (%d/%d)",
				csBytes, csCount, tcsBytes, tcsCount, wantBytes, wantCount)
		}
		growAfterR17 := `[{"id":"66666666-6666-4666-8666-666666666666","component":"c","resourceType":"RT4","roles":["R0"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`
		if rec := do(t, mux, http.MethodPut, obligationsBase+"d3", growAfterR17); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
			t.Errorf("growing write after R17 expansion = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
		}

		// Non-removal replacement (different field name "z1", not a subset of ["f1","f2","f3","f4"])
		// that shrinks the distributed v3_obligations response while staying above MaxCollectionBytes (2000)
		// must succeed and decrease both collection_sizes and tenant_collection_sizes to exact totals.
		beforeNonRemovalBytes := csBytes
		nonRemovalShrink := `[{"id":"44444444-4444-4444-8444-444444444444","component":"c","resourceType":"all","roles":["W0","W1","W2","W3","W4","W5","W6","W7","W8","W9"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["z1"]}]`
		if rec := do(t, mux, http.MethodPut, obligationsBase+"d2", nonRemovalShrink); rec.Code != http.StatusOK {
			t.Fatalf("non-removal shrinking replacement above MaxCollectionBytes = %d %s, want 200", rec.Code, rec.Body)
		}
		rows2, err := conn.Query(context.Background(), `SELECT document FROM obligations WHERE tenant = 'acme' ORDER BY domain`)
		if err != nil {
			t.Fatalf("query obligations after non-removal shrink: %v", err)
		}
		var docs2 [][]byte
		for rows2.Next() {
			var doc []byte
			if err := rows2.Scan(&doc); err != nil {
				rows2.Close()
				t.Fatalf("scan doc after non-removal shrink: %v", err)
			}
			docs2 = append(docs2, doc)
		}
		rows2.Close()
		_, wantShrinkBytes, wantShrinkCount, excShrink, errShrink := model.BuildTenantV3Obligations("acme", docs2, true, 0)
		if errShrink != nil || excShrink {
			t.Fatalf("BuildTenantV3Obligations after non-removal shrink = (exc=%v, err=%v)", excShrink, errShrink)
		}
		var afterCSBytes, afterCSCount, afterTCSBytes, afterTCSCount int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_obligations'`).Scan(&afterCSBytes, &afterCSCount); err != nil {
			t.Fatalf("read collection_sizes after non-removal shrink: %v", err)
		}
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = 'acme' AND form = 'v3_obligations'`).Scan(&afterTCSBytes, &afterTCSCount); err != nil {
			t.Fatalf("read tenant_collection_sizes after non-removal shrink: %v", err)
		}
		if afterCSBytes >= beforeNonRemovalBytes || afterCSBytes <= limits.MaxCollectionBytes {
			t.Errorf("non-removal shrink bytes = %d, want strictly between MaxCollectionBytes (%d) and before (%d)",
				afterCSBytes, limits.MaxCollectionBytes, beforeNonRemovalBytes)
		}
		if afterCSBytes != wantShrinkBytes || afterCSCount != wantShrinkCount || afterTCSBytes != wantShrinkBytes || afterTCSCount != wantShrinkCount {
			t.Errorf("v3_obligations sizes after non-removal shrink = (cs=%d/%d, tcs=%d/%d), want (%d/%d)",
				afterCSBytes, afterCSCount, afterTCSBytes, afterTCSCount, wantShrinkBytes, wantShrinkCount)
		}
	})

	t.Run("length-corrupted obligation row drift reconciliation and clearing", func(t *testing.T) {
		config := migratedDatabase(t)
		limits := validate.DefaultLimits
		limits.MaxTotalBytes = 10000
		mux := serverWithLimits(t, config, limits)

		// Write two healthy ~1 KiB obligation domains.
		healthyBody := fmt.Sprintf(`[{"id":"11111111-1111-4111-8111-111111111111","component":"c","resourceType":"Order","reason":%q,"roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, strings.Repeat("a", 850))
		corruptInitBody := fmt.Sprintf(`[{"id":"22222222-2222-4222-8222-222222222222","component":"c","resourceType":"Order","reason":%q,"roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, strings.Repeat("b", 850))
		if rec := do(t, mux, http.MethodPut, obligationsBase+"healthy", healthyBody); rec.Code != http.StatusOK {
			t.Fatalf("seed healthy = %d %s", rec.Code, rec.Body)
		}
		if rec := do(t, mux, http.MethodPut, obligationsBase+"corrupt", corruptInitBody); rec.Code != http.StatusOK {
			t.Fatalf("seed corrupt = %d %s", rec.Code, rec.Body)
		}
		var healthyAccounted int64
		if err := pgtest.Connect(t, config).QueryRow(context.Background(),
			`SELECT accounted_bytes FROM obligations WHERE tenant = 'acme' AND domain = 'healthy'`).Scan(&healthyAccounted); err != nil {
			t.Fatalf("read healthy accounted_bytes: %v", err)
		}

		// Seed one tiny parent policy set and base PIP before corrupting so all 11 write paths
		// can be tested against drift-reconciled MaxTotalBytes (> 10,000).
		if rec := do(t, mux, http.MethodPost, "/access/v1/policySets", `{"policySetId":"99999999-9999-4999-8999-999999999999","name":"p","status":"DRAFT","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'"}`); rec.Code != http.StatusOK {
			t.Fatalf("seed parent ps = %d %s", rec.Code, rec.Body)
		}
		if rec := do(t, mux, http.MethodPut, pipsPath+"base", `[{"name":"subject.permissions","pipType":"MAPPING"}]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed base pip = %d %s", rec.Code, rec.Body)
		}

		// Simulate out-of-band length corruption on 'corrupt' row: document grows to ~9.5 KiB while accounted_bytes stays ~1 KiB.
		bigCorruptDoc := fmt.Sprintf(`[{"id":"22222222-2222-4222-8222-222222222222","component":"c","resourceType":"Order","reason":%q,"roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, strings.Repeat("z", 9300))
		if _, err := pgtest.Connect(t, config).Exec(context.Background(), `UPDATE obligations SET document = $1::jsonb WHERE tenant = 'acme' AND domain = 'corrupt'`, bigCorruptDoc); err != nil {
			t.Fatalf("corrupt obligation row: %v", err)
		}

		// Healthy domain growth AND ALL 11 non-obligation write paths alongside drifted sibling
		// must be refused by R16 against drift-reconciled total (>10,000) and leave DB unchanged.
		beforeDriftRefusals := stored(t, config)
		growHealthy := fmt.Sprintf(`[{"id":"11111111-1111-4111-8111-111111111111","component":"c","resourceType":"Order","reason":%q,"roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, strings.Repeat("a", 1200))
		if rec := do(t, mux, http.MethodPut, obligationsBase+"healthy", growHealthy); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
			t.Errorf("healthy growth beside drifted sibling = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
		}
		driftPad := strings.Repeat("y", 250)
		for _, tc := range []struct {
			name   string
			method string
			path   string
			body   string
		}{
			{"putPIPs", http.MethodPut, pipsPath + "d", fmt.Sprintf(`[{"name":"subject.x","pipType":"TOKEN","claim":%q}]`, driftPad)},
			{"postPIPs", http.MethodPost, pipsPath + "d", fmt.Sprintf(`[{"name":"subject.x","pipType":"TOKEN","claim":%q}]`, driftPad)},
			{"putPolicies", http.MethodPut, policiesPath + "d", fmt.Sprintf(`[{"component":"c","resourceType":"Order","operation":"READ","roles":[%q]}]`, driftPad)},
			{"putAllDomains", http.MethodPut, allDomainsPath, fmt.Sprintf(`{"domainPIPs":[{"domain":"d","name":"subject.x","pipType":"TOKEN","claim":%q}]}`, driftPad)},
			{"importPolicySets", http.MethodPost, "/access/v1/config/import", fmt.Sprintf(`[{"policySetId":"88888888-8888-4888-8888-888888888888","name":%q,"status":"DRAFT","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'"}]`, driftPad)},
			{"createPolicySet", http.MethodPost, "/access/v1/policySets", fmt.Sprintf(`{"name":%q,"status":"DRAFT","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'"}`, driftPad)},
			{"createChildPolicySet", http.MethodPost, "/access/v1/policySets/99999999-9999-4999-8999-999999999999", fmt.Sprintf(`{"name":%q,"status":"DRAFT","combiningAlgorithm":"DENY_OVERRIDES","target":"resource.type == 'Order'"}`, driftPad)},
			{"patchPolicySet", http.MethodPatch, "/access/v1/policySets/99999999-9999-4999-8999-999999999999", fmt.Sprintf(`{"name":%q}`, driftPad)},
			{"importPIPs", http.MethodPost, "/access/v1/pip/import", fmt.Sprintf(`[{"name":"subject.x","pipType":"TOKEN","claim":%q}]`, driftPad)},
			{"replaceAllPIPs", http.MethodPut, "/access/v1/pip/replaceAll", fmt.Sprintf(`[{"name":"subject.x","pipType":"TOKEN","claim":%q}]`, driftPad)},
			{"assignPermissions", http.MethodPost, permissionsAssignPath, fmt.Sprintf(`{"role":"ROLE_ADMIN","mapping":[{"permission":%q}]}`, driftPad)},
		} {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", testAuthHeader())
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
				t.Errorf("drift %s = %d %s, want 400 LIMIT_EXCEEDED", tc.name, rec.Code, rec.Body)
			}
			assertDBUnchanged(t, "drift "+tc.name+" refusal", stored(t, config), beforeDriftRefusals)
		}

		// Clean up the helper seed rows before checking exact surviving healthy obligation bytes.
		if rec := do(t, mux, http.MethodDelete, "/access/v1/policySets/99999999-9999-4999-8999-999999999999", ""); rec.Code != http.StatusOK {
			t.Fatalf("delete helper ps = %d %s", rec.Code, rec.Body)
		}
		if rec := do(t, mux, http.MethodDelete, pipsPath+"base", ""); rec.Code != http.StatusOK {
			t.Fatalf("delete helper pip = %d %s", rec.Code, rec.Body)
		}

		// Non-empty shrinking repair of the drifted row (9.5 KiB -> 2 KiB) succeeds under R16 and reconciles counters.
		repairBody := fmt.Sprintf(`[{"id":"22222222-2222-4222-8222-222222222222","component":"c","resourceType":"Order","reason":%q,"roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, strings.Repeat("b", 1800))
		if rec := do(t, mux, http.MethodPut, obligationsBase+"corrupt", repairBody); rec.Code != http.StatusOK {
			t.Fatalf("shrinking repair of drifted row = %d %s, want 200", rec.Code, rec.Body)
		}

		// Re-corrupt 'corrupt' row and clear it with []: surviving healthy row keeps exact source_bytes, obligations_bytes, and obligations_count == 1.
		if _, err := pgtest.Connect(t, config).Exec(context.Background(), `UPDATE obligations SET document = $1::jsonb WHERE tenant = 'acme' AND domain = 'corrupt'`, bigCorruptDoc); err != nil {
			t.Fatalf("re-corrupt obligation row: %v", err)
		}
		if rec := do(t, mux, http.MethodPut, obligationsBase+"corrupt", `[]`); rec.Code != http.StatusOK {
			t.Fatalf("clear drifted row = %d %s, want 200", rec.Code, rec.Body)
		}
		var sb, oc, ob int64
		if err := pgtest.Connect(t, config).QueryRow(context.Background(),
			`SELECT source_bytes, obligations_count, obligations_bytes FROM admin_state WHERE id = 1`).Scan(&sb, &oc, &ob); err != nil {
			t.Fatalf("read admin_state: %v", err)
		}
		if sb != healthyAccounted || ob != healthyAccounted || oc != 1 {
			t.Errorf("admin_state after clearing drifted row = (source_bytes=%d, obl_count=%d, obl_bytes=%d), want (%d, 1, %d)",
				sb, oc, ob, healthyAccounted, healthyAccounted)
		}
	})

	t.Run("SQL backup clear legacy-write restore round-trip", func(t *testing.T) {
		ctx := context.Background()
		config := migratedDatabase(t)
		limits := validate.DefaultLimits
		limits.MaxTenantBytes = 20 << 20
		limits.MaxTotalBytes = 20 << 20
		mux := serverWithLimits(t, config, limits)

		// 1. Seed a > 10 MiB post-enrichment obligation domain via a valid <= 10 MiB HTTP PUT:
		// 1,000 compact obligations omitting id/domain/fields get +~64 KiB on enrichment,
		// pushing stored accounted_bytes past 10 MiB so HTTP replay answers 413 PayloadTooLarge.
		var hugeReq strings.Builder
		hugeReq.WriteByte('[')
		for i := range 1000 {
			if i > 0 {
				hugeReq.WriteByte(',')
			}
			hugeReq.WriteString(`{"component":"c","resourceType":"Order","roles":["R_HUGE"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`)
		}
		const targetReqBytes = (10 << 20) - 512
		padLen := targetReqBytes - hugeReq.Len() - 140
		hugeReq.WriteString(`,{"component":"c","resourceType":"Order","reason":"`)
		hugeReq.WriteString(strings.Repeat("h", padLen))
		hugeReq.WriteString(`","roles":["R_HUGE"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`)
		if rec := do(t, mux, http.MethodPut, obligationsBase+"huge", hugeReq.String()); rec.Code != http.StatusOK {
			t.Fatalf("seed >10 MiB post-enrichment domain = %d %s", rec.Code, rec.Body.String()[:min(300, rec.Body.Len())])
		}

		// Verify stored huge document > 10 MiB and cannot be replayed over HTTP (413).
		conn := pgtest.Connect(t, config)
		var hugeDoc string
		var hugeAccounted int64
		if err := conn.QueryRow(ctx,
			`SELECT document::text, accounted_bytes FROM obligations WHERE tenant = 'acme' AND domain = 'huge'`).Scan(&hugeDoc, &hugeAccounted); err != nil {
			t.Fatalf("read huge obligation: %v", err)
		}
		if hugeAccounted <= 10<<20 {
			t.Fatalf("huge accounted_bytes = %d, want > 10 MiB (%d)", hugeAccounted, 10<<20)
		}
		if rec := do(t, mux, http.MethodPut, obligationsBase+"huge", hugeDoc); rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("replaying >10 MiB enriched domain over HTTP = %d, want 413", rec.Code)
		}

		// 2. Seed an R17-expanded > 24 MiB v3_obligations state:
		// 100 concrete RTs + 100 wildcard roles with a 300-field (~3 KiB) WHITELIST masked by FULL_ACCESS
		// (~1.65 MiB masked -> accepted under 24 MiB), then R17 subset removal drops FULL_ACCESS -> ~31.5 MiB!
		var rtsSB strings.Builder
		rtsSB.WriteByte('[')
		for i := range 100 {
			if i > 0 {
				rtsSB.WriteByte(',')
			}
			fmt.Fprintf(&rtsSB, `{"component":"c","resourceType":"RT_%03d","roles":["R_SEED"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`, i)
		}
		rtsSB.WriteByte(']')
		if rec := do(t, mux, http.MethodPut, obligationsBase+"r17rts", rtsSB.String()); rec.Code != http.StatusOK {
			t.Fatalf("seed r17rts = %d %s", rec.Code, rec.Body)
		}
		wildRoles := make([]string, 100)
		for i := range 100 {
			wildRoles[i] = fmt.Sprintf("WR_%03d", i)
		}
		wildFields := make([]string, 300)
		for i := range 300 {
			wildFields[i] = fmt.Sprintf("field_%04d", i)
		}
		wlObs := map[string]any{
			"id":                   "11111111-1111-4111-8111-111111111111",
			"component":            "c",
			"resourceType":         "all",
			"roles":                wildRoles,
			"fieldPolicyOperation": "READ",
			"fieldPolicyType":      "WHITELIST",
			"fields":               wildFields,
		}
		faObs := map[string]any{
			"id":                   "22222222-2222-4222-8222-222222222222",
			"component":            "c",
			"resourceType":         "all",
			"roles":                wildRoles,
			"fieldPolicyOperation": "READ",
			"fieldPolicyType":      "FULL_ACCESS",
		}
		rawMasked, _ := json.Marshal([]any{wlObs, faObs})
		if rec := do(t, mux, http.MethodPut, obligationsBase+"r17exp", string(rawMasked)); rec.Code != http.StatusOK {
			t.Fatalf("seed masked r17exp = %d %s", rec.Code, rec.Body)
		}
		rawExpanded, _ := json.Marshal([]any{wlObs})
		// Under ADR-0112 R13/R17, removing FULL_ACCESS when it expands v3 obligations past 24 MiB is refused.
		if rec := do(t, mux, http.MethodPut, obligationsBase+"r17exp", string(rawExpanded)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
			t.Fatalf("R17 FULL_ACCESS removal expanding past 24 MiB = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
		}
		// Seed the >24 MiB pre-backup state using a raised collection limit to exercise the SQL backup/restore path.
		bigLimits := validate.DefaultLimits
		bigLimits.MaxCollectionBytes = 256 << 20
		muxBig := serverWithLimits(t, config, bigLimits)
		if rec := do(t, muxBig, http.MethodPut, obligationsBase+"r17exp", string(rawExpanded)); rec.Code != http.StatusOK {
			t.Fatalf("seed >24 MiB r17exp = %d %s, want 200", rec.Code, rec.Body)
		}

		// Snapshot all obligations rows, collection_state, collection_sizes, tenant_collection_sizes, and admin_state.
		type oblRowSnap struct {
			tenant, domain, doc string
			accounted           int64
		}
		readOblRows := func() []oblRowSnap {
			rows, err := conn.Query(ctx, `SELECT tenant, domain, document::text, accounted_bytes FROM obligations ORDER BY tenant, domain`)
			if err != nil {
				t.Fatalf("query obligations: %v", err)
			}
			defer rows.Close()
			var out []oblRowSnap
			for rows.Next() {
				var r oblRowSnap
				if err := rows.Scan(&r.tenant, &r.domain, &r.doc, &r.accounted); err != nil {
					t.Fatalf("scan obligation: %v", err)
				}
				out = append(out, r)
			}
			return out
		}
		wantOblRows := readOblRows()

		var wantRev int64
		var wantMod time.Time
		if err := conn.QueryRow(ctx, `SELECT revision, last_modified FROM collection_state WHERE collection = 'obligations'`).Scan(&wantRev, &wantMod); err != nil {
			t.Fatalf("read pre-backup collection_state: %v", err)
		}
		var wantCSBytes, wantCSCount, wantTCSBytes, wantTCSCount int64
		if err := conn.QueryRow(ctx, `SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_obligations'`).Scan(&wantCSBytes, &wantCSCount); err != nil {
			t.Fatalf("read pre-backup collection_sizes: %v", err)
		}
		if err := conn.QueryRow(ctx, `SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = 'acme' AND form = 'v3_obligations'`).Scan(&wantTCSBytes, &wantTCSCount); err != nil {
			t.Fatalf("read pre-backup tenant_collection_sizes: %v", err)
		}
		if wantCSBytes <= 24<<20 {
			t.Fatalf("pre-backup v3_obligations item_bytes = %d, want > 24 MiB (%d)", wantCSBytes, 24<<20)
		}
		var savedSourceBytes, savedOblBytes, savedOblCount int64
		if err := conn.QueryRow(ctx, `SELECT source_bytes, obligations_bytes, obligations_count FROM admin_state WHERE id = 1`).Scan(&savedSourceBytes, &savedOblBytes, &savedOblCount); err != nil {
			t.Fatalf("read pre-backup admin_state: %v", err)
		}

		// Backup & clear inside one atomic transaction.
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatalf("begin backup tx: %v", err)
		}
		var lockBytes int64
		if err := tx.QueryRow(ctx, `SELECT obligations_bytes FROM admin_state WHERE id = 1 FOR UPDATE`).Scan(&lockBytes); err != nil {
			t.Fatalf("lock admin_state: %v", err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('authz.obligations_aware', '1', true)`); err != nil {
			t.Fatalf("set_config: %v", err)
		}
		for _, q := range []string{
			`CREATE TABLE bak_obligations AS SELECT * FROM obligations`,
			`CREATE TABLE bak_tcs AS SELECT * FROM tenant_collection_sizes WHERE form = 'v3_obligations'`,
			`CREATE TABLE bak_cs AS SELECT * FROM collection_sizes WHERE form = 'v3_obligations'`,
			`CREATE TABLE bak_cstate AS SELECT * FROM collection_state WHERE collection = 'obligations'`,
			`DELETE FROM obligations`,
			`DELETE FROM tenant_collection_sizes WHERE form = 'v3_obligations'`,
			`UPDATE collection_sizes SET item_bytes = 0, item_count = 0 WHERE form = 'v3_obligations'`,
			`UPDATE admin_state SET source_bytes = GREATEST(0, source_bytes - obligations_bytes), obligations_bytes = 0, obligations_count = 0 WHERE id = 1`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				t.Fatalf("backup/clear %s: %v", q, err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit backup tx: %v", err)
		}

		// Legacy write without authz.obligations_aware now succeeds cleanly.
		if _, err := conn.Exec(ctx, `UPDATE admin_state SET source_bytes = source_bytes + 50 WHERE id = 1`); err != nil {
			t.Fatalf("legacy write during rollback window failed: %v", err)
		}

		// Restore inside one atomic transaction (deleting singleton placeholder rows before replay).
		tx2, err := conn.Begin(ctx)
		if err != nil {
			t.Fatalf("begin restore tx: %v", err)
		}
		var lockID int
		if err := tx2.QueryRow(ctx, `SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`).Scan(&lockID); err != nil {
			t.Fatalf("lock admin_state restore: %v", err)
		}
		if _, err := tx2.Exec(ctx, `SELECT set_config('authz.obligations_aware', '1', true)`); err != nil {
			t.Fatalf("set_config restore: %v", err)
		}
		for _, q := range []string{
			`DELETE FROM collection_sizes WHERE form = 'v3_obligations'`,
			`DELETE FROM collection_state WHERE collection = 'obligations'`,
			`INSERT INTO obligations SELECT * FROM bak_obligations`,
			`INSERT INTO tenant_collection_sizes SELECT * FROM bak_tcs`,
			`INSERT INTO collection_sizes SELECT * FROM bak_cs`,
			`INSERT INTO collection_state SELECT * FROM bak_cstate`,
		} {
			if _, err := tx2.Exec(ctx, q); err != nil {
				t.Fatalf("restore %s: %v", q, err)
			}
		}
		if _, err := tx2.Exec(ctx,
			`UPDATE admin_state SET source_bytes = source_bytes + $1, obligations_bytes = $1, obligations_count = (SELECT count(*) FROM obligations) WHERE id = 1`,
			savedOblBytes); err != nil {
			t.Fatalf("restore admin_state: %v", err)
		}
		if err := tx2.Commit(ctx); err != nil {
			t.Fatalf("commit restore tx: %v", err)
		}

		// Assert lossless restoration of every row, document, accounted_bytes, collection_state, sizes, and admin_state.
		gotOblRows := readOblRows()
		if len(gotOblRows) != len(wantOblRows) {
			t.Fatalf("restored obligations rows = %d, want %d", len(gotOblRows), len(wantOblRows))
		}
		for i := range wantOblRows {
			if gotOblRows[i] != wantOblRows[i] {
				t.Errorf("restored row[%d] (%s/%s) mismatch: accounted=(%d vs %d), docLen=(%d vs %d)",
					i, gotOblRows[i].tenant, gotOblRows[i].domain,
					gotOblRows[i].accounted, wantOblRows[i].accounted,
					len(gotOblRows[i].doc), len(wantOblRows[i].doc))
			}
		}
		var gotRev int64
		var gotMod time.Time
		if err := conn.QueryRow(ctx, `SELECT revision, last_modified FROM collection_state WHERE collection = 'obligations'`).Scan(&gotRev, &gotMod); err != nil {
			t.Fatalf("read restored collection_state: %v", err)
		}
		if gotRev != wantRev || !gotMod.Equal(wantMod) {
			t.Errorf("restored collection_state = (rev=%d, mod=%v), want (%d, %v)", gotRev, gotMod, wantRev, wantMod)
		}
		var sb, oc, ob int64
		if err := conn.QueryRow(ctx, `SELECT source_bytes, obligations_count, obligations_bytes FROM admin_state WHERE id = 1`).Scan(&sb, &oc, &ob); err != nil {
			t.Fatalf("read restored admin_state: %v", err)
		}
		if sb != savedSourceBytes+50 || ob != savedOblBytes || oc != savedOblCount {
			t.Errorf("restored admin_state = (%d, %d, %d), want (%d, %d, %d)",
				sb, oc, ob, savedSourceBytes+50, savedOblCount, savedOblBytes)
		}
		var gotCSBytes, gotCSCount, gotTCSBytes, gotTCSCount int64
		if err := conn.QueryRow(ctx, `SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_obligations'`).Scan(&gotCSBytes, &gotCSCount); err != nil {
			t.Fatalf("read restored collection_sizes: %v", err)
		}
		if err := conn.QueryRow(ctx, `SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = 'acme' AND form = 'v3_obligations'`).Scan(&gotTCSBytes, &gotTCSCount); err != nil {
			t.Fatalf("read restored tenant_collection_sizes: %v", err)
		}
		if gotCSBytes != wantCSBytes || gotCSCount != wantCSCount || gotTCSBytes != wantTCSBytes || gotTCSCount != wantTCSCount {
			t.Errorf("restored v3_obligations sizes = (cs=%d/%d, tcs=%d/%d), want (%d/%d, %d/%d)",
				gotCSBytes, gotCSCount, gotTCSBytes, gotTCSCount, wantCSBytes, wantCSCount, wantTCSBytes, wantTCSCount)
		}
	})
}
