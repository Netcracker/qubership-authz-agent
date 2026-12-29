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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/validate"
	"authz-agent/internal/policyir"
)

const (
	importPath    = "/access/v1/config/import"
	exportPath    = "/access/v1/config/export"
	clearPath     = "/access/v1/config/clear"
	policySetBase = "/access/v1/policySets/"
)

func policySetRev(t *testing.T, config *pgx.ConnConfig) int64 {
	t.Helper()
	var rev int64
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT revision FROM collection_state WHERE collection = 'policySets'`).Scan(&rev); err != nil {
		t.Fatalf("read policySets revision: %v", err)
	}
	return rev
}

func TestPolicySets_ImportExportClearDeleteLifecycle(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Empty export returns [].
	rec := request(t, mux, http.MethodGet, exportPath, "")
	if rec.Code != http.StatusOK || rec.Body.String() != "[]" {
		t.Fatalf("GET empty export = %d %s, want 200 []", rec.Code, rec.Body)
	}

	// Empty import is a no-op.
	rev0 := policySetRev(t, config)
	rec = request(t, mux, http.MethodPost, importPath, `[]`)
	if rec.Code != http.StatusOK || rec.Body.String() != "[]" {
		t.Fatalf("POST empty import = %d %s, want 200 []", rec.Code, rec.Body)
	}
	if rev := policySetRev(t, config); rev != rev0 {
		t.Errorf("policySets revision after empty import = %d, want %d", rev, rev0)
	}

	// Import INACTIVE (3333...) before ACTIVE (1111...) so request order differs
	// from ascending policySetId order: POST import keeps request order while
	// GET export sorts ascending by policySetId. Verify description/deprecated on
	// PolicySet, Policy, and Rule across import, export, and v3.
	const (
		rootID   = "11111111-1111-4111-8111-111111111111"
		nestedID = "22222222-2222-4222-8222-222222222222"
		inactID  = "33333333-3333-4333-8333-333333333333"
	)
	body := `[
		{
			"policySetId": "` + inactID + `",
			"name": "Inactive Set",
			"status": "INACTIVE",
			"target": "resourceType == 'Draft'"
		},
		{
			"policySetId": "` + strings.ToUpper(rootID) + `",
			"name": "Root Set",
			"description": "root desc",
			"deprecated": false,
			"target": "resourceType == 'Order'",
			"policies": [{
				"name": "Root Policy",
				"description": "policy desc",
				"deprecated": true,
				"rules": [{
					"description": "rule desc",
					"deprecated": false,
					"target": "subject.isM2M",
					"condition": "true",
					"effect": "ALLOW",
					"customPredicate": {"predicate": "fn", "params": {"n": 1e2}}
				}]
			}],
			"policySets": [{
				"policySetId": "` + nestedID + `",
				"name": "Nested Set",
				"status": "DRAFT",
				"target": "resourceType == 'Order'"
			}]
		}
	]`
	rec = request(t, mux, http.MethodPost, importPath, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import = %d %s, want 200", rec.Code, rec.Body)
	}
	var imported []model.PolicySet
	if err := json.Unmarshal(rec.Body.Bytes(), &imported); err != nil {
		t.Fatalf("decode import response: %v", err)
	}
	if len(imported) != 2 || imported[0].PolicySetID != inactID || imported[1].PolicySetID != rootID || imported[1].Status != "ACTIVE" {
		t.Fatalf("imported = %+v, want request order [%s, %s]", imported, inactID, rootID)
	}
	// Numeric normalization in POST import response matches PostgreSQL numeric form.
	gotParams := string(imported[1].Policies[0].Rules[0].CustomPredicate.Params)
	if gotParams != `{"n":100}` {
		t.Errorf("import response customPredicate.params = %s, want {\"n\":100}", gotParams)
	}
	// Stored target keeps subject.isM2M without roleform conversion.
	if *imported[1].Policies[0].Rules[0].Target != "subject.isM2M" {
		t.Errorf("import response rule target = %q, want subject.isM2M", *imported[1].Policies[0].Rules[0].Target)
	}
	if !model.IsUUID(imported[1].Policies[0].PolicyID) || !model.IsUUID(imported[1].Policies[0].Rules[0].RuleID) {
		t.Errorf("generated IDs not valid UUIDs: policy=%q rule=%q",
			imported[1].Policies[0].PolicyID, imported[1].Policies[0].Rules[0].RuleID)
	}

	// Re-importing the exact same payload is a no-op (revision stays unchanged).
	revAfterImport := policySetRev(t, config)
	if revAfterImport != rev0+1 {
		t.Errorf("revision after first import = %d, want %d", revAfterImport, rev0+1)
	}
	rawExport := request(t, mux, http.MethodGet, exportPath, "")
	if rawExport.Code != http.StatusOK {
		t.Fatalf("GET export = %d %s", rawExport.Code, rawExport.Body)
	}
	if strings.Contains(rawExport.Body.String(), `"tenantId"`) {
		t.Errorf("GET export leaked tenantId: %s", rawExport.Body)
	}
	var exportedOrder []model.PolicySet
	if err := json.Unmarshal(rawExport.Body.Bytes(), &exportedOrder); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if len(exportedOrder) != 2 || exportedOrder[0].PolicySetID != rootID || exportedOrder[1].PolicySetID != inactID {
		t.Errorf("GET export order = [%s, %s], want sorted [%s, %s]",
			exportedOrder[0].PolicySetID, exportedOrder[1].PolicySetID, rootID, inactID)
	}
	if !strings.Contains(rawExport.Body.String(), inactID) || !strings.Contains(rawExport.Body.String(), `"n":100`) {
		t.Errorf("GET export missing inactive set or normalized params: %s", rawExport.Body)
	}
	rec = request(t, mux, http.MethodPost, importPath, rawExport.Body.String())
	if rec.Code != http.StatusOK {
		t.Fatalf("re-import = %d %s", rec.Code, rec.Body)
	}
	if rev := policySetRev(t, config); rev != revAfterImport {
		t.Errorf("revision after identical re-import = %d, want %d", rev, revAfterImport)
	}

	// v3 serves only ACTIVE root, with roleform conversion, tenantId, and
	// description/deprecated on PolicySet, Policy, and Rule.
	v3 := request(t, mux, http.MethodGet, v3PolicySetsPath, "")
	if v3.Code != http.StatusOK {
		t.Fatalf("GET v3 = %d %s", v3.Code, v3.Body)
	}
	if strings.Contains(v3.Body.String(), inactID) {
		t.Errorf("v3 included INACTIVE set %s", inactID)
	}
	if !strings.Contains(v3.Body.String(), "subject.roles CONTAINS 'ROLE_M2M'") {
		t.Errorf("v3 did not convert subject.isM2M to role form: %s", v3.Body)
	}
	for _, wantField := range []string{
		`"description":"root desc"`, `"deprecated":false`,
		`"description":"policy desc"`, `"deprecated":true`,
		`"description":"rule desc"`,
	} {
		if !strings.Contains(v3.Body.String(), wantField) {
			t.Errorf("v3 missing %s in body: %s", wantField, v3.Body)
		}
	}

	// Modifying an INACTIVE set does not bump policySets revision, but updates admin_state.
	usageBefore := adminCounters(t, config)
	rec = request(t, mux, http.MethodPost, importPath, `[{"policySetId":"`+inactID+`","name":"Inactive Renamed","status":"INACTIVE","target":"resourceType == 'Draft'"}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("update inactive = %d %s", rec.Code, rec.Body)
	}
	if rev := policySetRev(t, config); rev != revAfterImport {
		t.Errorf("revision after INACTIVE-only update = %d, want %d", rev, revAfterImport)
	}
	usageAfter := adminCounters(t, config)
	if usageAfter.Bytes <= usageBefore.Bytes || usageAfter.Elements != usageBefore.Elements {
		t.Errorf("admin_state after INACTIVE rename = %+v, before = %+v", usageAfter, usageBefore)
	}

	// Status inheritance: omitting status on root keeps ACTIVE; omitting on inactive keeps INACTIVE.
	rec = request(t, mux, http.MethodPost, importPath, `[{"policySetId":"`+inactID+`","name":"Inactive Inherited","target":"resourceType == 'Draft'"}]`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"INACTIVE"`) {
		t.Fatalf("status inheritance = %d %s, want status INACTIVE", rec.Code, rec.Body)
	}

	// DELETE nested policy set excises it from root document, updates admin_state, bumps revision.
	rec = request(t, mux, http.MethodDelete, policySetBase+strings.ToUpper(nestedID), "")
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("DELETE nested = %d %q, want 200 empty", rec.Code, rec.Body)
	}
	if rev := policySetRev(t, config); rev != revAfterImport+1 {
		t.Errorf("revision after DELETE nested under ACTIVE root = %d, want %d", rev, revAfterImport+1)
	}
	expAfterNestedDel := request(t, mux, http.MethodGet, exportPath, "")
	if strings.Contains(expAfterNestedDel.Body.String(), nestedID) || !strings.Contains(expAfterNestedDel.Body.String(), rootID) {
		t.Errorf("export after nested delete = %s, want root kept and nested removed", expAfterNestedDel.Body)
	}

	// DELETE INACTIVE root does not bump revision.
	revBeforeInactDel := policySetRev(t, config)
	rec = request(t, mux, http.MethodDelete, policySetBase+inactID, "")
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("DELETE inactive root = %d %q, want 200 empty", rec.Code, rec.Body)
	}
	if rev := policySetRev(t, config); rev != revBeforeInactDel {
		t.Errorf("revision after DELETE inactive root = %d, want %d", rev, revBeforeInactDel)
	}

	// DELETE unknown UUID and non-UUID return 404 with exact message.
	for _, tc := range []struct {
		id      string
		rawPath string
	}{
		{"99999999-9999-4999-8999-999999999999", policySetBase + "99999999-9999-4999-8999-999999999999"},
		{"not-a-uuid", policySetBase + "not-a-uuid"},
		{"{28bd4cb3-ef26-b47a-0d62-352c10ac989d}", policySetBase + "%7B28bd4cb3-ef26-b47a-0d62-352c10ac989d%7D"},
	} {
		rec = request(t, mux, http.MethodDelete, tc.rawPath, "")
		wantBody := `{"message":"Policy set with id=` + tc.id + ` doesn't exist","errors":[]}`
		if rec.Code != http.StatusNotFound || rec.Body.String() != wantBody {
			t.Errorf("DELETE %s = %d %s, want 404 %s", tc.rawPath, rec.Code, rec.Body, wantBody)
		}
	}

	// Seed a PIP and verify POST /access/v1/config/clear (without Content-Type) deletes policy sets only.
	if r := request(t, mux, http.MethodPut, pipsPath+"billing", tenantPIP); r.Code != http.StatusCreated {
		t.Fatalf("PUT PIPs = %d %s", r.Code, r.Body)
	}
	clearReq := httptest.NewRequest(http.MethodPost, clearPath, nil)
	clearReq.Header.Set("Authorization", testAuthHeader())
	clearRec := httptest.NewRecorder()
	mux.ServeHTTP(clearRec, clearReq)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("POST clear without Content-Type = %d, want 200", clearRec.Code)
	}
	if exp := request(t, mux, http.MethodGet, exportPath, ""); exp.Body.String() != "[]" {
		t.Errorf("export after clear = %s, want []", exp.Body)
	}
	if pips := request(t, mux, http.MethodGet, pipsPath+"billing", ""); pips.Code != http.StatusOK {
		t.Errorf("GET PIPs after clear = %d, want 200 (PIPs untouched)", pips.Code)
	}
	// Repeat clear on empty tenant is a no-op.
	revAfterClear := policySetRev(t, config)
	if r := request(t, mux, http.MethodPost, clearPath, ""); r.Code != http.StatusOK {
		t.Fatalf("second POST clear = %d", r.Code)
	}
	if rev := policySetRev(t, config); rev != revAfterClear {
		t.Errorf("revision after no-op clear = %d, want %d", rev, revAfterClear)
	}
}

func TestPolicySets_SimplifiedOverwriteRefusedAndNewSimplifiedAllowed(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Seed one SIMPLIFIED set via PUT domainPolicies.
	if r := request(t, mux, http.MethodPut, policiesPath+"billing", billingPolicies); r.Code != http.StatusOK {
		t.Fatalf("PUT domainPolicies = %d %s", r.Code, r.Body)
	}
	var exported []model.PolicySet
	if err := json.Unmarshal(request(t, mux, http.MethodGet, exportPath, "").Body.Bytes(), &exported); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if len(exported) != 1 || exported[0].Type != "SIMPLIFIED" {
		t.Fatalf("exported = %+v, want 1 SIMPLIFIED set", exported)
	}
	existingID := exported[0].PolicySetID

	// Attempting to overwrite the stored SIMPLIFIED set via POST config/import is refused with DUPLICATE_ELEMENT.
	rec := request(t, mux, http.MethodPost, importPath, `[{"policySetId":"`+existingID+`","name":"overwrite","type":"DEFAULT","target":"resourceType == 'X'"}]`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"DUPLICATE_ELEMENT"`) {
		t.Errorf("overwrite stored SIMPLIFIED = %d %s, want 400 DUPLICATE_ELEMENT", rec.Code, rec.Body)
	}

	// Importing a brand-new SIMPLIFIED set (like migrated parity fixtures) succeeds.
	const newSimpID = "00000000-0000-0000-0000-000000000f10"
	newSimp := `[{
		"policySetId":"` + newSimpID + `",
		"name":"PARITY_rls_PolicySet",
		"type":"SIMPLIFIED",
		"domain":"PARITY",
		"component":"PARITY",
		"status":"ACTIVE",
		"target":"resourceType == 'PARITY_FULL'",
		"combiningAlgorithm":"DENY_UNLESS_PERMIT",
		"policies":[{
			"policyId":"00000000-0000-0000-0000-000000000f11",
			"name":"PARITY_rls_Policy",
			"target":"operation == 'LIST'",
			"combiningAlgorithm":"DENY_UNLESS_PERMIT",
			"rules":[{
				"ruleId":"00000000-0000-0000-0000-000000000f12",
				"ruleType":"DEFAULT",
				"target":"subject.roles CONTAINS ANY 'ROLE_PARITY_READER'",
				"condition":"true",
				"effect":"ALLOW",
				"sqlPredicate":"owner_id=${subject.id}"
			}]
		}],
		"policySets":[]
	}]`
	if r := request(t, mux, http.MethodPost, importPath, newSimp); r.Code != http.StatusOK {
		t.Fatalf("import new SIMPLIFIED = %d %s, want 200", r.Code, r.Body)
	}

	// PUT domainPolicies/PARITY with [] removes the imported ACTIVE SIMPLIFIED set of domain PARITY.
	if r := request(t, mux, http.MethodPut, policiesPath+"PARITY", `[]`); r.Code != http.StatusOK {
		t.Fatalf("wipe PARITY = %d %s", r.Code, r.Body)
	}
	if exp := request(t, mux, http.MethodGet, exportPath, ""); strings.Contains(exp.Body.String(), newSimpID) {
		t.Errorf("export after domainPolicies wipe still contains %s", newSimpID)
	}

	// Promoting a nested DEFAULT child out of a stored SIMPLIFIED root is refused
	// with 400 DUPLICATE_ELEMENT and leaves the SIMPLIFIED root unchanged.
	const (
		simpRootID = "00000000-0000-4000-8000-000000000f50"
		defChildID = "00000000-0000-4000-8000-000000000f51"
		defRootID  = "00000000-0000-4000-8000-000000000f60"
		defMidID   = "00000000-0000-4000-8000-000000000f61"
		simpLeafID = "00000000-0000-4000-8000-000000000f62"
		defLeafID  = "00000000-0000-4000-8000-000000000f63"
		defSibID   = "00000000-0000-4000-8000-000000000f64"
	)
	seedNested := `[
		{"policySetId":"` + simpRootID + `","name":"SimpRoot","type":"SIMPLIFIED","domain":"D1","policySets":[
			{"policySetId":"` + defChildID + `","name":"DefChild","type":"DEFAULT"}
		]},
		{"policySetId":"` + defRootID + `","name":"DefRoot","type":"DEFAULT","policySets":[
			{"policySetId":"` + defSibID + `","name":"DefSib","type":"DEFAULT"},
			{"policySetId":"` + defMidID + `","name":"DefMid","type":"DEFAULT","policySets":[
				{"policySetId":"` + simpLeafID + `","name":"SimpLeaf","type":"SIMPLIFIED","domain":"D2","policySets":[
					{"policySetId":"` + defLeafID + `","name":"DefLeaf","type":"DEFAULT"}
				]}
			]}
		]}
	]`
	if r := request(t, mux, http.MethodPost, importPath, seedNested); r.Code != http.StatusOK {
		t.Fatalf("seed nested SIMPLIFIED trees = %d %s", r.Code, r.Body)
	}
	beforeRefused := request(t, mux, http.MethodGet, exportPath, "")
	if beforeRefused.Code != http.StatusOK {
		t.Fatalf("export before refused imports = %d %s", beforeRefused.Code, beforeRefused.Body)
	}
	for _, tc := range []struct {
		name     string
		body     string
		wantElem string
	}{
		{"promote child from SIMPLIFIED root", `[{"policySetId":"` + defChildID + `","name":"Promoted"}]`, simpRootID},
		{"promote grandchild from nested SIMPLIFIED ancestor", `[{"policySetId":"` + defLeafID + `","name":"Promoted"}]`, simpLeafID},
		{"replace DEFAULT root holding nested SIMPLIFIED set", `[{"policySetId":"` + defRootID + `","name":"ReplacedRoot"}]`, simpLeafID},
		{"promote nested DEFAULT ancestor holding SIMPLIFIED grandchild", `[{"policySetId":"` + defMidID + `","name":"Promoted"}]`, simpLeafID},
		{"promote sibling plus grandchild under SIMPLIFIED sibling", `[{"policySetId":"` + defSibID + `","name":"S"},{"policySetId":"` + defLeafID + `","name":"L"}]`, simpLeafID},
	} {
		if r := request(t, mux, http.MethodPost, importPath, tc.body); r.Code != http.StatusBadRequest ||
			!strings.Contains(r.Body.String(), `"code":"DUPLICATE_ELEMENT"`) ||
			!strings.Contains(r.Body.String(), tc.wantElem) {
			t.Errorf("%s = %d %s, want 400 DUPLICATE_ELEMENT for %s", tc.name, r.Code, r.Body, tc.wantElem)
		}
	}
	afterRefused := request(t, mux, http.MethodGet, exportPath, "")
	if afterRefused.Code != http.StatusOK || afterRefused.Body.String() != beforeRefused.Body.String() {
		t.Errorf("stored trees changed after refused imports:\ngot  %s\nwant %s", afterRefused.Body, beforeRefused.Body)
	}
	// Positive control: promoting DEFAULT sibling defSibID alone promotes it to
	// top level and leaves simpLeafID intact inside defRootID.
	if r := request(t, mux, http.MethodPost, importPath, `[{"policySetId":"`+defSibID+`","name":"PromotedSib"}]`); r.Code != http.StatusOK {
		t.Errorf("promote DEFAULT sibling alongside nested SIMPLIFIED = %d %s, want 200", r.Code, r.Body)
	}
	afterPromote := request(t, mux, http.MethodGet, exportPath, "")
	var exportedAfter []model.PolicySet
	if afterPromote.Code != http.StatusOK || json.Unmarshal(afterPromote.Body.Bytes(), &exportedAfter) != nil {
		t.Fatalf("export after positive control = %d %s", afterPromote.Code, afterPromote.Body)
	}
	var promotedTop, defRootIntact bool
	for _, s := range exportedAfter {
		if s.PolicySetID == defSibID {
			promotedTop = true
		}
		if s.PolicySetID == defRootID {
			defRootIntact = len(s.PolicySets) == 1 &&
				s.PolicySets[0].PolicySetID == defMidID &&
				len(s.PolicySets[0].PolicySets) == 1 &&
				s.PolicySets[0].PolicySets[0].PolicySetID == simpLeafID &&
				s.PolicySets[0].PolicySets[0].Type == "SIMPLIFIED"
		}
	}
	if !promotedTop || !defRootIntact {
		t.Errorf("export after positive control: promotedTop=%t defRootIntact=%t body=%s", promotedTop, defRootIntact, afterPromote.Body)
	}
}

func TestPolicySets_PromotionCarryUnknownAndParentValidation(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	const (
		parentID  = "10000000-0000-4000-8000-000000000001"
		childID   = "10000000-0000-4000-8000-000000000002"
		policyPID = "10000000-0000-4000-8000-000000000003"
		rulePID   = "10000000-0000-4000-8000-000000000004"
		unchID    = "10000000-0000-4000-8000-000000000005"
	)

	// Seed PIP, then import parent with child and PIP reference in parent.
	if r := request(t, mux, http.MethodPut, pipsPath+"d", tenantPIP); r.Code != http.StatusCreated {
		t.Fatalf("PUT PIP = %d %s", r.Code, r.Body)
	}
	seed := `[{
		"policySetId":"` + parentID + `",
		"name":"Parent",
		"target":"resourceType == 'A'",
		"policies":[{
			"policyId":"` + policyPID + `",
			"name":"PPol",
			"rules":[{"ruleId":"` + rulePID + `","condition":"subject.tenant == 'x'","effect":"ALLOW"}]
		}],
		"policySets":[{
			"policySetId":"` + childID + `",
			"name":"Child",
			"status":"DRAFT",
			"target":"resourceType == 'B'"
		}]
	}]`
	if r := request(t, mux, http.MethodPost, importPath, seed); r.Code != http.StatusOK {
		t.Fatalf("seed parent = %d %s", r.Code, r.Body)
	}
	// Inject unknown keys onto both parent and child in PostgreSQL.
	exec(t, config, `UPDATE policy_sets SET document = jsonb_set(jsonb_set(document, '{unkParent}', '"p"'), '{policySets,0,unkChild}', '"c"') WHERE id = '`+parentID+`'`)

	// Remove the PIP (R3 allows deleting used PIP). Promoting child rewrites parent, which must fail R2 PIP_NOT_DECLARED.
	if r := request(t, mux, http.MethodPut, pipsPath+"d", `[]`); r.Code != http.StatusCreated {
		t.Fatalf("clear PIP = %d %s", r.Code, r.Body)
	}
	promote := `[{"policySetId":"` + childID + `","name":"Child Promoted","target":"resourceType == 'B'"}]`
	rec := request(t, mux, http.MethodPost, importPath, promote)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"PIP_NOT_DECLARED"`) {
		t.Fatalf("promote with parent missing PIP = %d %s, want 400 PIP_NOT_DECLARED", rec.Code, rec.Body)
	}

	// Restore PIP: now promotion succeeds, excises child from parent, carries unknown keys on both, and inherits DRAFT status.
	if r := request(t, mux, http.MethodPut, pipsPath+"d", tenantPIP); r.Code != http.StatusCreated {
		t.Fatalf("restore PIP = %d %s", r.Code, r.Body)
	}
	rec = request(t, mux, http.MethodPost, importPath, promote)
	if rec.Code != http.StatusOK {
		t.Fatalf("promote child = %d %s, want 200", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"unkChild":"c"`) || !strings.Contains(rec.Body.String(), `"status":"DRAFT"`) {
		t.Errorf("promoted child response = %s, want unkChild carried and status DRAFT", rec.Body)
	}
	exp := request(t, mux, http.MethodGet, exportPath, "")
	if !strings.Contains(exp.Body.String(), `"unkParent":"p"`) {
		t.Errorf("export after promotion lost unkParent: %s", exp.Body)
	}
	var exported []model.PolicySet
	if err := json.Unmarshal(exp.Body.Bytes(), &exported); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if len(exported) != 2 || len(exported[0].PolicySets) != 0 {
		t.Errorf("after promotion want 2 roots and empty parent.PolicySets, got %+v", exported)
	}

	// R4 check on promotion vs unchangedIncoming root sharing a rule ID with modified parent:
	// Insert a second root unchID directly in DB sharing rulePID with parentID, and re-attach childID under parentID.
	exec(t, config,
		`DELETE FROM policy_sets WHERE id = '`+childID+`'`,
		`UPDATE policy_sets SET document = jsonb_set(document, '{policySets}', '[{"policySetId":"`+childID+`","name":"Child","type":"DEFAULT","domain":"","status":"ACTIVE","target":"resourceType == ''B''","combiningAlgorithm":"DENY_UNLESS_PERMIT"}]'::jsonb) WHERE id = '`+parentID+`'`,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '`+unchID+`', 'ACTIVE', 'DEFAULT', NULL, '{"policySetId":"`+unchID+`","name":"Unch","type":"DEFAULT","domain":"","status":"ACTIVE","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"10000000-0000-4000-8000-000000000099","name":"UPol","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"`+rulePID+`","ruleType":"DEFAULT","target":"true","condition":"true","effect":"ALLOW"}]}]}'::jsonb)`,
	)
	unchBody := `{"policySetId":"` + unchID + `","name":"Unch","type":"DEFAULT","domain":"","status":"ACTIVE","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"10000000-0000-4000-8000-000000000099","name":"UPol","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"` + rulePID + `","ruleType":"DEFAULT","target":"true","condition":"true","effect":"ALLOW"}]}]}`
	rec = request(t, mux, http.MethodPost, importPath, `[{"policySetId":"`+childID+`","name":"Child","target":"resourceType == 'B'"},`+unchBody+`]`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"DUPLICATE_ELEMENT"`) || !strings.Contains(rec.Body.String(), rulePID) {
		t.Errorf("promotion colliding modifiedParent with unchangedIncoming = %d %s, want 400 DUPLICATE_ELEMENT on %s", rec.Code, rec.Body, rulePID)
	}
}

func TestPolicySets_R17DeactivationAndR4Clause1EdgeCases(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	lim := validate.DefaultLimits
	lim.MaxTenantBytes = 200 // deliberately tiny so stored set is over limit
	lim.MaxTotalBytes = 200
	srv.st.limits = lim
	mux := handlerFor(t, srv.PublicPort())

	const (
		setB  = "20000000-0000-4000-8000-000000000001"
		setA  = "20000000-0000-4000-8000-000000000002"
		setK  = "20000000-0000-4000-8000-000000000003"
		polB  = "20000000-0000-4000-8000-000000000010"
		ruleD = "20000000-0000-4000-8000-000000000020"
	)

	// Pre-populate DB with an oversized ACTIVE set B holding a missing PIP reference
	// and a rule ID that collides with untouched stored set K.
	docB := `{"policySetId":"` + setB + `","name":"LegacyDup","type":"DEFAULT","domain":"","status":"ACTIVE","target":"resourceType == 'X'","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"` + polB + `","name":"P","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"` + ruleD + `","ruleType":"DEFAULT","target":"true","condition":"subject.missingPip == '1'","effect":"ALLOW"}]}]}`
	docK := `{"policySetId":"` + setK + `","name":"UntouchedK","type":"DEFAULT","domain":"","status":"INACTIVE","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"20000000-0000-4000-8000-000000000011","name":"PK","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"` + ruleD + `","ruleType":"DEFAULT","target":"true","condition":"true","effect":"ALLOW"}]}]}`
	exec(t, config,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '`+setB+`', 'ACTIVE', 'DEFAULT', NULL, '`+strings.ReplaceAll(docB, "'", "''")+`'::jsonb)`,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '`+setK+`', 'INACTIVE', 'DEFAULT', NULL, '`+strings.ReplaceAll(docK, "'", "''")+`'::jsonb)`,
		`UPDATE admin_state SET source_bytes = `+itoa(len(docB)+len(docK))+`, source_elements = 6 WHERE id = 1`,
	)

	// R17: deactivating setB (ACTIVE -> INACTIVE, +2 bytes, still over 200-byte limit, still missing PIP and colliding with stored setK) MUST succeed!
	deactB := strings.Replace(docB, `"status":"ACTIVE"`, `"status":"INACTIVE"`, 1)
	if rec := request(t, mux, http.MethodPost, importPath, `[`+deactB+`]`); rec.Code != http.StatusOK {
		t.Fatalf("R17 deactivation of oversized/broken/stored-dup set = %d %s, want 200", rec.Code, rec.Body)
	}

	// Re-activation (INACTIVE -> ACTIVE) is NOT R17-exempt and must be refused (DUPLICATE_ELEMENT + PIP_NOT_DECLARED).
	if rec := request(t, mux, http.MethodPost, importPath, `[`+docB+`]`); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), `"code":"DUPLICATE_ELEMENT"`) ||
		!strings.Contains(rec.Body.String(), `"code":"PIP_NOT_DECLARED"`) {
		t.Errorf("re-activation of broken/dup set = %d %s, want 400 with DUPLICATE_ELEMENT and PIP_NOT_DECLARED", rec.Code, rec.Body)
	}

	// Raise byte limit for Clause 1 tests.
	srv.st.limits.MaxTenantBytes = 16 << 20
	srv.st.limits.MaxTotalBytes = 64 << 20

	// Non-R17 import [A, dupBodyB] where dupBodyB has internal duplicate ruleD must be refused (R4 Clause 1).
	dupBodyB := `{"policySetId":"` + setB + `","name":"LegacyDup","type":"DEFAULT","domain":"","status":"INACTIVE","target":"resourceType == 'X'","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"` + polB + `","name":"P","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"` + ruleD + `","ruleType":"DEFAULT","target":"true","condition":"subject.missingPip == '1'","effect":"ALLOW"},{"ruleId":"` + ruleD + `","ruleType":"DEFAULT","target":"true","condition":"subject.missingPip == '1'","effect":"ALLOW"}]}]}`
	exec(t, config, `UPDATE policy_sets SET document = '`+strings.ReplaceAll(dupBodyB, "'", "''")+`'::jsonb WHERE id = '`+setB+`'`)
	setABody := `{"policySetId":"` + setA + `","name":"NewA","target":"resourceType == 'Y'"}`
	if rec := request(t, mux, http.MethodPost, importPath, `[`+setABody+`,`+dupBodyB+`]`); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), `"code":"DUPLICATE_ELEMENT"`) {
		t.Errorf("non-R17 [A, unchangedB-with-internal-dup] = %d %s, want 400 DUPLICATE_ELEMENT", rec.Code, rec.Body)
	}

	// Positive control: unchanged B (clean internally) shares ruleD with untouched root K outside body -> [A, cleanB] succeeds.
	cleanB := `{"policySetId":"` + setB + `","name":"CleanB","type":"DEFAULT","domain":"","status":"INACTIVE","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"` + polB + `","name":"P","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"` + ruleD + `","ruleType":"DEFAULT","target":"true","condition":"true","effect":"ALLOW"}]}]}`
	exec(t, config,
		`UPDATE policy_sets SET document = '`+cleanB+`'::jsonb WHERE id = '`+setB+`'`,
	)
	if rec := request(t, mux, http.MethodPost, importPath, `[`+setABody+`,`+cleanB+`]`); rec.Code != http.StatusOK {
		t.Errorf("positive control [A, cleanB] with untouched K sharing ruleD = %d %s, want 200", rec.Code, rec.Body)
	}

	// Non-R17 import [A2, cleanB, docK] where cleanB and docK are both in body and share ruleD must be refused (R4 Clause 1).
	setA2 := `{"policySetId":"20000000-0000-4000-8000-000000000009","name":"NewA2","target":"resourceType == 'Z'"}`
	if rec := request(t, mux, http.MethodPost, importPath, `[`+setA2+`,`+cleanB+`,`+docK+`]`); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), `"code":"DUPLICATE_ELEMENT"`) {
		t.Errorf("non-R17 [A2, cleanB, docK] sharing ruleD in body = %d %s, want 400 DUPLICATE_ELEMENT", rec.Code, rec.Body)
	}
}

func TestPolicySets_TenantIsolationAndConcurrency(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	const idA = "30000000-0000-4000-8000-000000000001"
	const idB = "30000000-0000-4000-8000-000000000002"

	if r := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[{"policySetId":"`+idA+`","name":"T1"}]`); r.Code != http.StatusOK {
		t.Fatalf("import t1 = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodPost, importPath+"?tenant_id=t2", `[{"policySetId":"`+idB+`","name":"T2"}]`); r.Code != http.StatusOK {
		t.Fatalf("import t2 = %d %s", r.Code, r.Body)
	}
	// DELETE of t1's set from t2 returns 404 and leaves t1 intact.
	if r := request(t, mux, http.MethodDelete, policySetBase+idA+"?tenant_id=t2", ""); r.Code != http.StatusNotFound {
		t.Errorf("cross-tenant DELETE = %d, want 404", r.Code)
	}
	// Clear of t2 leaves t1 intact.
	if r := request(t, mux, http.MethodPost, clearPath+"?tenant_id=t2", ""); r.Code != http.StatusOK {
		t.Fatalf("clear t2 = %d", r.Code)
	}
	if exp := request(t, mux, http.MethodGet, exportPath+"?tenant_id=t1", ""); !strings.Contains(exp.Body.String(), idA) {
		t.Errorf("t1 export after t2 clear = %s, want %s", exp.Body, idA)
	}
	if exp := request(t, mux, http.MethodGet, exportPath+"?tenant_id=t2", ""); exp.Body.String() != "[]" {
		t.Errorf("t2 export after clear = %s, want []", exp.Body)
	}

	// Concurrent import and delete serialize under admin_state FOR UPDATE and keep exact counters.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = request(t, mux, http.MethodPost, importPath+"?tenant_id=t2", `[{"policySetId":"`+idB+`","name":"Concurrent"}]`)
	}()
	go func() {
		defer wg.Done()
		_ = request(t, mux, http.MethodDelete, policySetBase+idA+"?tenant_id=t1", "")
	}()
	wg.Wait()

	gotUsage := adminCounters(t, config)
	if gotUsage.Elements != 1 || gotUsage.Bytes <= 0 {
		t.Errorf("admin_state after concurrent import+delete = %+v, want Bytes>0 Elements=1", gotUsage)
	}
}

func TestPolicySets_AdminCountersLimitsRevisionsAndEdgeCases(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Seed a PIP so pipsUsage > 0 in limit and counter calculations.
	if r := request(t, mux, http.MethodPut, pipsPath+"billing",
		`[{"name":"subject.dept","pipType":"TOKEN","claim":"dept"}]`); r.Code != http.StatusCreated {
		t.Fatalf("PUT PIP = %d %s", r.Code, r.Body)
	}
	pipUsage := adminCounters(t, config)
	if pipUsage.Bytes <= 0 || pipUsage.Elements != 1 {
		t.Fatalf("pipUsage = %+v, want Bytes>0 Elements=1", pipUsage)
	}

	// Empty clear is a no-op and does not change revision or counters.
	rev0 := policySetRev(t, config)
	if r := request(t, mux, http.MethodPost, clearPath, ""); r.Code != http.StatusOK {
		t.Fatalf("empty clear = %d %s", r.Code, r.Body)
	}
	if gotRev, gotUsage := policySetRev(t, config), adminCounters(t, config); gotRev != rev0 || gotUsage != pipUsage {
		t.Errorf("empty clear changed rev=%d (want %d) or counters=%+v (want %+v)", gotRev, rev0, gotUsage, pipUsage)
	}

	// Import 2 sets (one ACTIVE with nested child, one INACTIVE with unknown key stored directly).
	const sAct = "40000000-0000-4000-8000-000000000001"
	const sChild = "40000000-0000-4000-8000-000000000002"
	const sInact = "40000000-0000-4000-8000-000000000003"
	const sInactChild = "40000000-0000-4000-8000-000000000004"
	const sOther = "40000000-0000-4000-8000-000000000005"

	body2 := `[
		{"policySetId":"` + sAct + `","name":"Active","status":"ACTIVE","policySets":[{"policySetId":"` + sChild + `","name":"Child","status":"ACTIVE"}]},
		{"policySetId":"` + sInact + `","name":"Inactive","status":"INACTIVE","policySets":[{"policySetId":"` + sInactChild + `","name":"IChild","status":"INACTIVE"}]}
	]`
	if r := request(t, mux, http.MethodPost, importPath, body2); r.Code != http.StatusOK {
		t.Fatalf("import 2 sets = %d %s", r.Code, r.Body)
	}
	after2 := adminCounters(t, config)
	if after2.Elements != pipUsage.Elements+4 || after2.Bytes <= pipUsage.Bytes {
		t.Fatalf("after2 counters = %+v, want Elements=%d Bytes>%d", after2, pipUsage.Elements+4, pipUsage.Bytes)
	}
	rev1 := policySetRev(t, config)
	if rev1 <= rev0 {
		t.Errorf("rev after ACTIVE import = %d, want > %d", rev1, rev0)
	}

	// Re-importing identical sets is a no-op: revision does not bump.
	if r := request(t, mux, http.MethodPost, importPath, body2); r.Code != http.StatusOK {
		t.Fatalf("identical re-import = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != rev1 {
		t.Errorf("rev bumped on identical re-import: %d -> %d", rev1, policySetRev(t, config))
	}

	// Sending [sInact, sInact] with the exact stored document twice is refused as DUPLICATE_ELEMENT.
	dupBody := `[
		{"policySetId":"` + sInact + `","name":"Inactive","status":"INACTIVE","policySets":[{"policySetId":"` + sInactChild + `","name":"IChild","status":"INACTIVE"}]},
		{"policySetId":"` + sInact + `","name":"Inactive","status":"INACTIVE","policySets":[{"policySetId":"` + sInactChild + `","name":"IChild","status":"INACTIVE"}]}
	]`
	if r := request(t, mux, http.MethodPost, importPath, dupBody); r.Code != http.StatusBadRequest ||
		!strings.Contains(r.Body.String(), `"code":"DUPLICATE_ELEMENT"`) {
		t.Errorf("duplicate identical root [S, S] = %d %s, want 400 DUPLICATE_ELEMENT", r.Code, r.Body)
	}

	// CarryUnknown on a replaced root set preserves unknown keys when known fields match.
	t.Run("CarryUnknown on replaced root", func(t *testing.T) {
		c2 := migratedDatabase(t)
		m2 := serverOn(t, c2, discardLog{})
		if r := request(t, m2, http.MethodPost, importPath,
			`[{"policySetId":"`+sInact+`","name":"Inactive","status":"INACTIVE"}]`); r.Code != http.StatusOK {
			t.Fatalf("seed sInact = %d %s", r.Code, r.Body)
		}
		exec(t, c2, `UPDATE policy_sets SET document = jsonb_set(document, '{keptUnknown}', '"yes"'::jsonb) WHERE id = '`+sInact+`'`)
		if r := request(t, m2, http.MethodPost, importPath,
			`[{"policySetId":"`+sInact+`","name":"Inactive","status":"INACTIVE"}]`); r.Code != http.StatusOK {
			t.Fatalf("import preserving unknown = %d %s", r.Code, r.Body)
		}
		if exp := request(t, m2, http.MethodGet, exportPath, ""); !strings.Contains(exp.Body.String(), `"keptUnknown":"yes"`) {
			t.Errorf("CarryUnknown on replaced root did not keep unknown key: %s", exp.Body)
		}
	})

	// Importing a new set that collides with an unmentioned stored set is refused (keptUnchanged check).
	if r := request(t, mux, http.MethodPost, importPath,
		`[{"policySetId":"`+sOther+`","name":"Other","policySets":[{"policySetId":"`+sChild+`","name":"Collide"}]}]`); r.Code != http.StatusBadRequest ||
		!strings.Contains(r.Body.String(), `"code":"DUPLICATE_ELEMENT"`) {
		t.Errorf("collision with unmentioned stored child = %d %s, want 400 DUPLICATE_ELEMENT", r.Code, r.Body)
	}

	// Promoting sChild out of ACTIVE parent sAct as INACTIVE must STILL bump policySets revision (parent was ACTIVE)
	// and update admin_state accurately (cannot be treated as removal-only because parent is modified).
	if r := request(t, mux, http.MethodPost, importPath,
		`[{"policySetId":"`+sChild+`","name":"Child","status":"INACTIVE"}]`); r.Code != http.StatusOK {
		t.Fatalf("promote sChild as INACTIVE = %d %s", r.Code, r.Body)
	}
	rev2 := policySetRev(t, config)
	if rev2 <= rev1 {
		t.Errorf("rev after promoting child out of ACTIVE parent = %d, want > %d", rev2, rev1)
	}
	afterPromote := adminCounters(t, config)
	if afterPromote.Elements != pipUsage.Elements+4 || afterPromote.Bytes <= pipUsage.Bytes {
		t.Errorf("afterPromote counters = %+v, want Elements=%d Bytes>%d", afterPromote, pipUsage.Elements+4, pipUsage.Bytes)
	}

	// Deleting nested child sInactChild from INACTIVE parent sInact decrements counters without bumping v3 revision.
	if r := request(t, mux, http.MethodDelete, policySetBase+sInactChild, ""); r.Code != http.StatusOK {
		t.Fatalf("delete nested child of INACTIVE parent = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != rev2 {
		t.Errorf("rev bumped on deleting nested child of INACTIVE parent: %d -> %d", rev2, policySetRev(t, config))
	}
	afterDelNested := adminCounters(t, config)
	if afterDelNested.Elements != pipUsage.Elements+3 || afterDelNested.Bytes >= afterPromote.Bytes {
		t.Errorf("afterDelNested counters = %+v, want Elements=%d Bytes<%d", afterDelNested, pipUsage.Elements+3, afterPromote.Bytes)
	}

	// Deleting root ACTIVE set sAct bumps revision and decrements counters.
	if r := request(t, mux, http.MethodDelete, policySetBase+sAct, ""); r.Code != http.StatusOK {
		t.Fatalf("delete root ACTIVE set = %d %s", r.Code, r.Body)
	}
	rev3 := policySetRev(t, config)
	if rev3 <= rev2 {
		t.Errorf("rev after deleting root ACTIVE set = %d, want > %d", rev3, rev2)
	}
	afterDelRoot := adminCounters(t, config)
	if afterDelRoot.Elements != pipUsage.Elements+2 || afterDelRoot.Bytes >= afterDelNested.Bytes {
		t.Errorf("afterDelRoot counters = %+v, want Elements=%d Bytes<%d", afterDelRoot, pipUsage.Elements+2, afterDelNested.Bytes)
	}

	// Clear when only INACTIVE sets remain decrements counters back to pipUsage without bumping v3 revision.
	if r := request(t, mux, http.MethodPost, clearPath, ""); r.Code != http.StatusOK {
		t.Fatalf("clear INACTIVE-only tenant = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != rev3 {
		t.Errorf("rev bumped on clearing INACTIVE-only sets: %d -> %d", rev3, policySetRev(t, config))
	}
	if got := adminCounters(t, config); got != pipUsage {
		t.Errorf("counters after clear = %+v, want exact pipUsage %+v", got, pipUsage)
	}

	// Clear when an ACTIVE set exists bumps v3 revision and returns counters to pipUsage.
	if r := request(t, mux, http.MethodPost, importPath,
		`[{"policySetId":"`+sInact+`","name":"I","status":"INACTIVE"},{"policySetId":"`+sAct+`","name":"A","status":"ACTIVE"}]`); r.Code != http.StatusOK {
		t.Fatalf("re-import I+A = %d %s", r.Code, r.Body)
	}
	rev4 := policySetRev(t, config)
	if r := request(t, mux, http.MethodPost, clearPath, ""); r.Code != http.StatusOK {
		t.Fatalf("clear I+A = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) <= rev4 {
		t.Errorf("rev did not bump on clearing ACTIVE set: %d -> %d", rev4, policySetRev(t, config))
	}
	if got := adminCounters(t, config); got != pipUsage {
		t.Errorf("counters after second clear = %+v, want exact pipUsage %+v", got, pipUsage)
	}

	// Tight limits enforce LIMIT_EXCEEDED on import (accounting for pipsUsage in tenant & total).
	tight := validate.DefaultLimits
	tight.MaxTenantElements = 2
	tight.MaxTotalElements = 2
	tightMux := serverWithLimits(t, config, tight)
	// Already 1 PIP stored -> importing 2 sets (3 total elements > 2) must be refused.
	if r := request(t, tightMux, http.MethodPost, importPath,
		`[{"policySetId":"`+sAct+`","name":"A"},{"policySetId":"`+sInact+`","name":"B"}]`); r.Code != http.StatusBadRequest ||
		!strings.Contains(r.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
		t.Errorf("import exceeding tight element limit = %d %s, want 400 LIMIT_EXCEEDED", r.Code, r.Body)
	}
	// Bytes limit check: tight MaxTenantBytes = pipUsage.Bytes + 50 refuses a single policy set;
	// a bound between 1 set and 2 sets allows 1 set but refuses 2 sets (summed incomingUsage.Bytes).
	tightBytes := validate.DefaultLimits
	tightBytes.MaxTenantBytes = pipUsage.Bytes + 50
	tightBytes.MaxTotalBytes = pipUsage.Bytes + 50
	tightBytesMux := serverWithLimits(t, config, tightBytes)
	if r := request(t, tightBytesMux, http.MethodPost, importPath,
		`[{"policySetId":"`+sAct+`","name":"A"}]`); r.Code != http.StatusBadRequest ||
		!strings.Contains(r.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
		t.Errorf("import exceeding tight byte limit = %d %s, want 400 LIMIT_EXCEEDED", r.Code, r.Body)
	}
	oneSetBytes := validate.DefaultLimits
	oneSetBytes.MaxTenantBytes = pipUsage.Bytes + 240
	oneSetBytes.MaxTotalBytes = pipUsage.Bytes + 240
	oneSetBytesMux := serverWithLimits(t, config, oneSetBytes)
	if r := request(t, oneSetBytesMux, http.MethodPost, importPath,
		`[{"policySetId":"`+sAct+`","name":"A"},{"policySetId":"`+sInact+`","name":"B"}]`); r.Code != http.StatusBadRequest ||
		!strings.Contains(r.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
		t.Errorf("2-set import exceeding 1-set byte limit = %d %s, want 400 LIMIT_EXCEEDED", r.Code, r.Body)
	}

	// Non-growing replacement when already over MaxTenantBytes and MaxTenantElements
	// succeeds only when beforeTenant/afterTenant both include oldSetsUsage + pipsUsage.
	if r := request(t, mux, http.MethodPost, importPath,
		`[{"policySetId":"`+sAct+`","name":"AA"}]`); r.Code != http.StatusOK {
		t.Fatalf("seed sAct = %d %s", r.Code, r.Body)
	}
	overLim := validate.DefaultLimits
	overLim.MaxTenantBytes = 1
	overLim.MaxTenantElements = 1
	overMux := serverWithLimits(t, config, overLim)
	if r := request(t, overMux, http.MethodPost, importPath,
		`[{"policySetId":"`+sAct+`","name":"BB"}]`); r.Code != http.StatusOK {
		t.Errorf("non-growing import over limit = %d %s, want 200", r.Code, r.Body)
	}
	// Promoting a nested child out of an oversized parent while over limit is NOT removal-only
	// if it increases bytes (two top-level wrappers are larger than one nested wrapper).
	if r := request(t, mux, http.MethodPost, importPath,
		`[{"policySetId":"`+sAct+`","name":"AA","policySets":[{"policySetId":"`+sChild+`","name":"CC"}]}]`); r.Code != http.StatusOK {
		t.Fatalf("seed parent+child = %d %s", r.Code, r.Body)
	}
	if r := request(t, overMux, http.MethodPost, importPath,
		`[{"policySetId":"`+sChild+`","name":"CC-LONGER-NAME"}]`); r.Code != http.StatusBadRequest ||
		!strings.Contains(r.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
		t.Errorf("growing promotion over limit = %d %s, want 400 LIMIT_EXCEEDED", r.Code, r.Body)
	}
}

func TestPolicySets_ImportTrimsIDsUpToU0020(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	const setID = "44444444-4444-4444-8444-444444444444"

	rec := request(t, mux, http.MethodPost, importPath,
		`[{"policySetId":" `+strings.ToUpper(setID)+`\t","name":"first",`+
			`"policies":[{"policyId":" ","rules":[{"ruleId":"","effect":"ALLOW"}]}]}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import with padded and blank IDs = %d %s, want 200", rec.Code, rec.Body)
	}
	var imported []model.PolicySet
	if err := json.Unmarshal(rec.Body.Bytes(), &imported); err != nil {
		t.Fatalf("decode import response %s: %v", rec.Body, err)
	}
	if len(imported) != 1 || imported[0].PolicySetID != setID ||
		!model.IsUUID(imported[0].Policies[0].PolicyID) || !model.IsUUID(imported[0].Policies[0].Rules[0].RuleID) {
		t.Fatalf("POST import with padded and blank IDs answered %s, want policySetId %s and generated "+
			"policyId and ruleId", rec.Body, setID)
	}

	// A second import of the ID padded another way replaces the stored set.
	if rec = request(t, mux, http.MethodPost, importPath,
		`[{"policySetId":"\n`+setID+` ","name":"second"}]`); rec.Code != http.StatusOK {
		t.Fatalf("POST import of the same ID padded otherwise = %d %s, want 200", rec.Code, rec.Body)
	}
	rec = request(t, mux, http.MethodGet, exportPath, "")
	var exported []model.PolicySet
	if err := json.Unmarshal(rec.Body.Bytes(), &exported); err != nil {
		t.Fatalf("decode export %s: %v", rec.Body, err)
	}
	if len(exported) != 1 || exported[0].PolicySetID != setID || exported[0].Name != "second" {
		t.Errorf("GET export after two imports of one padded ID = %s, want the one set %s named second",
			rec.Body, setID)
	}

	rec = request(t, mux, http.MethodPost, importPath, `[{"policySetId":"\u00a0`+setID+`","name":"third"}]`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"FORMAT_INVALID"`) {
		t.Errorf("POST import of an ID padded with U+00A0 = %d %s, want 400 FORMAT_INVALID", rec.Code, rec.Body)
	}

	// U+0001 is the lowest character trimmed on this route: the body check
	// refuses any string that holds \u0000 before an ID is read.
	const otherID = "55555555-5555-4555-8555-555555555555"
	if rec = request(t, mux, http.MethodPost, importPath,
		`[{"policySetId":"\u0001`+otherID+`\u0020","name":"fourth"}]`); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"policySetId":"`+otherID+`"`) {
		t.Errorf("POST import of an ID padded with U+0001 and U+0020 = %d %s, want 200 with policySetId %s",
			rec.Code, rec.Body, otherID)
	}
	for _, tc := range []struct {
		id          string
		wantElement string
		wantText    string
	}{
		{`\u0000`, "", `record 0: policySetId: the string holds the escape \u0000`},
		{`\u0000` + otherID, otherID, `policySetId: the string holds the escape \u0000`},
	} {
		rec = request(t, mux, http.MethodPost, importPath, `[{"policySetId":"`+tc.id+`","name":"fifth"}]`)
		var refusal struct {
			Errors []struct {
				Code    string `json:"code"`
				Element string `json:"element"`
				Text    string `json:"text"`
			} `json:"errors"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &refusal); err != nil {
			t.Fatalf("POST import of policySetId %q: decode body %s: %v", tc.id, rec.Body, err)
		}
		if rec.Code != http.StatusBadRequest || len(refusal.Errors) != 1 ||
			refusal.Errors[0].Code != "FORMAT_INVALID" ||
			refusal.Errors[0].Element != tc.wantElement ||
			refusal.Errors[0].Text != tc.wantText {
			t.Errorf("POST import of policySetId %q = %d %s, want 400 with one FORMAT_INVALID error "+
				"(element=%q, text=%q)", tc.id, rec.Code, rec.Body, tc.wantElement, tc.wantText)
		}
	}
}

func TestPolicySets_ImportEnforcesMappingR2AndR17Boundaries(t *testing.T) {
	t.Run("rejects reference to consumed MAPPING PIP name (ADR-0112 R2)", func(t *testing.T) {
		mux := newTestServer(t)
		mappingPIP := `[{"name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ADMIN":["p1"]}}}]`
		if rec := request(t, mux, http.MethodPut, pipsPath+"billing", mappingPIP); rec.Code != http.StatusCreated {
			t.Fatalf("PUT mapping PIP = %d %s", rec.Code, rec.Body)
		}
		body := `[{"policySetId":"11111111-1111-4111-8111-111111111111","name":"s","status":"ACTIVE",` +
			`"policies":[{"policyId":"22222222-2222-4222-8222-222222222222","rules":[{"ruleId":"33333333-3333-4333-8333-333333333333",` +
			`"effect":"ALLOW","condition":"subject.permissions.billing CONTAINS 'p1'"}]}]}]`
		rec := request(t, mux, http.MethodPost, importPath, body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"PIP_NOT_DECLARED"`) {
			t.Errorf("POST import referencing consumed MAPPING PIP = %d %s, want 400 PIP_NOT_DECLARED", rec.Code, rec.Body)
		}
	})

	t.Run("nested policy set status deactivation does not bypass R17 validation", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})
		// Seed a stored policy set with an active nested child referencing an undeclared PIP.
		seeded := `{"policySetId":"11111111-1111-4111-8111-111111111111","name":"root","type":"DEFAULT","domain":"","status":"ACTIVE","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","policySets":[{"policySetId":"22222222-2222-4222-8222-222222222222","name":"child","type":"DEFAULT","domain":"","status":"ACTIVE","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"33333333-3333-4333-8333-333333333333","name":"p","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"44444444-4444-4444-8444-444444444444","ruleType":"DEFAULT","target":"true","effect":"ALLOW","condition":"subject.missing == 'x'"}]}]}]}`
		exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			('acme', '11111111-1111-4111-8111-111111111111', 'ACTIVE', 'DEFAULT', NULL, '`+
			strings.ReplaceAll(seeded, "'", "''")+`'::jsonb)`)
		// Changing only the nested child's status to INACTIVE must NOT qualify for R17.
		nestedDeactivate := `[` + strings.Replace(seeded, `"child","type":"DEFAULT","domain":"","status":"ACTIVE"`, `"child","type":"DEFAULT","domain":"","status":"INACTIVE"`, 1) + `]`
		rec := request(t, mux, http.MethodPost, importPath, nestedDeactivate)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"PIP_NOT_DECLARED"`) {
			t.Errorf("POST import deactivating nested child with undeclared PIP = %d %s, want 400 PIP_NOT_DECLARED", rec.Code, rec.Body)
		}
		// Control: deactivating the top-level root DOES qualify for R17.
		rootDeactivate := `[` + strings.Replace(seeded, `"root","type":"DEFAULT","domain":"","status":"ACTIVE"`, `"root","type":"DEFAULT","domain":"","status":"INACTIVE"`, 1) + `]`
		if rec := request(t, mux, http.MethodPost, importPath, rootDeactivate); rec.Code != http.StatusOK {
			t.Errorf("POST import deactivating top-level root under R17 = %d %s, want 200", rec.Code, rec.Body)
		}
	})

	t.Run("request-body duplicate IDs are refused even on R17 deactivation", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})
		// Seed a legacy set with duplicate rule IDs inside it.
		exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			('acme', '11111111-1111-4111-8111-111111111111', 'ACTIVE', 'DEFAULT', NULL,
			 '{"policySetId":"11111111-1111-4111-8111-111111111111","name":"root","type":"DEFAULT","status":"ACTIVE",`+
			`"combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"33333333-3333-4333-8333-333333333333",`+
			`"name":"p","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[`+
			`{"ruleId":"44444444-4444-4444-8444-444444444444","ruleType":"DEFAULT","effect":"ALLOW"},`+
			`{"ruleId":"44444444-4444-4444-8444-444444444444","ruleType":"DEFAULT","effect":"ALLOW"}]}]}')`)
		body := `[{"policySetId":"11111111-1111-4111-8111-111111111111","name":"root","type":"DEFAULT","status":"INACTIVE",` +
			`"policies":[{"policyId":"33333333-3333-4333-8333-333333333333","name":"p","rules":[` +
			`{"ruleId":"44444444-4444-4444-8444-444444444444","effect":"ALLOW"},` +
			`{"ruleId":"44444444-4444-4444-8444-444444444444","effect":"ALLOW"}]}]}]`
		rec := request(t, mux, http.MethodPost, importPath, body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"DUPLICATE_ELEMENT"`) {
			t.Errorf("POST import with duplicate rule IDs during R17 deactivation = %d %s, want 400 DUPLICATE_ELEMENT", rec.Code, rec.Body)
		}
	})
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestPolicySets_CreateGetChildPatchAndLifecycle(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	const (
		rootID  = "aaaaaaaa-1111-4111-8111-111111111111"
		draftID = "bbbbbbbb-2222-4222-8222-222222222222"
		childID = "cccccccc-3333-4333-8333-333333333333"
		grandID = "dddddddd-4444-4444-8444-444444444444"
		missing = "99999999-9999-4999-8999-999999999999"
	)

	// Seed an unrelated corrupt PIP row to confirm CRUD & lifecycle remain tolerant.
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.corrupt', 'other', '{"name":123}')`)

	rev0 := policySetRev(t, config)

	// 1. POST /access/v1/policySets defaults status to ACTIVE, binds empty domain as SQL NULL, bumps v3 revision.
	rec := request(t, mux, http.MethodPost, policySetsPath,
		`{"policySetId":"`+rootID+`","name":"Root","target":"resourceType == 'Order'"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /policySets = %d %s, want 200", rec.Code, rec.Body)
	}
	var created model.PolicySet
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.PolicySetID != rootID || created.Status != "ACTIVE" || created.Type != "DEFAULT" {
		t.Errorf("created = %+v, want ACTIVE DEFAULT %s", created, rootID)
	}
	if rev := policySetRev(t, config); rev != rev0+1 {
		t.Errorf("policySets revision after ACTIVE create = %d, want %d", rev, rev0+1)
	}
	var dbDom *string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT domain FROM policy_sets WHERE tenant = 'acme' AND id = $1`, rootID).Scan(&dbDom); err != nil {
		t.Fatalf("query domain column: %v", err)
	}
	if dbDom != nil {
		t.Errorf("empty domain stored as %q, want SQL NULL", *dbDom)
	}

	// 2. POST /access/v1/policySets with explicit DRAFT does NOT bump v3 revision and stays hidden from v3.
	rev1 := policySetRev(t, config)
	rec = request(t, mux, http.MethodPost, policySetsPath,
		`{"policySetId":"`+draftID+`","name":"DraftRoot","status":"DRAFT","domain":"billing"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST DRAFT /policySets = %d %s, want 200", rec.Code, rec.Body)
	}
	if rev := policySetRev(t, config); rev != rev1 {
		t.Errorf("policySets revision after DRAFT create = %d, want %d (unchanged)", rev, rev1)
	}
	v3Rec := request(t, mux, http.MethodGet, "/access/v3/config/policySets", "")
	if strings.Contains(v3Rec.Body.String(), draftID) || !strings.Contains(v3Rec.Body.String(), rootID) {
		t.Errorf("v3 policySets should include ACTIVE %s and exclude DRAFT %s: %s", rootID, draftID, v3Rec.Body)
	}

	// 3. POST /access/v1/policySets refusals: 4 KiB domain, SIMPLIFIED, duplicate ID, non-empty policies/policySets, invalid expr, undeclared PIP.
	refusedWith(t, request(t, mux, http.MethodPost, policySetsPath,
		`{"name":"LongDom","domain":"`+strings.Repeat("d", 4096)+`"}`), "FORMAT_INVALID")
	refusedWith(t, request(t, mux, http.MethodPost, policySetsPath,
		`{"name":"Simp","type":"SIMPLIFIED"}`), "FORMAT_INVALID")
	refusedWith(t, request(t, mux, http.MethodPost, policySetsPath,
		`{"policySetId":"`+rootID+`","name":"Dup"}`), "DUPLICATE_ELEMENT "+rootID)
	refusedWith(t, request(t, mux, http.MethodPost, policySetsPath,
		`{"name":"WithPol","policies":[{"rules":[{"effect":"ALLOW"}]}]}`), "FORMAT_INVALID")
	refusedWith(t, request(t, mux, http.MethodPost, policySetsPath,
		`{"name":"WithChild","policySets":[{"name":"c"}]}`), "FORMAT_INVALID")
	refusedWith(t, request(t, mux, http.MethodPost, policySetsPath,
		`{"policySetId":"eeeeeeee-5555-4555-8555-555555555555","target":"subject.missing == 'x'"}`),
		"PIP_NOT_DECLARED eeeeeeee-5555-4555-8555-555555555555")

	// Tenant isolation: same ID succeeds in another tenant.
	rec = request(t, mux, http.MethodPost, policySetsPath+"?tenant_id=other",
		`{"policySetId":"`+rootID+`","name":"OtherTenant"}`)
	if rec.Code != http.StatusOK {
		t.Errorf("POST same ID in other tenant = %d %s, want 200", rec.Code, rec.Body)
	}

	// 4. POST /access/v1/policySets/{id}: child under top-level and under nested parent, 400 missing UUID, 404 non-UUID, depth 9 refused.
	rev2 := policySetRev(t, config)
	rec = request(t, mux, http.MethodPost, policySetBase+rootID,
		`{"policySetId":"`+childID+`","name":"Child","status":"ACTIVE"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"policySetId":"`+childID+`"`) {
		t.Fatalf("POST child under root = %d %s, want 200 child", rec.Code, rec.Body)
	}
	if rev := policySetRev(t, config); rev != rev2+1 {
		t.Errorf("revision after child under ACTIVE root = %d, want %d", rev, rev2+1)
	}
	// Grandchild under nested parent.
	rec = request(t, mux, http.MethodPost, policySetBase+childID,
		`{"policySetId":"`+grandID+`","name":"Grandchild","status":"DRAFT"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"policySetId":"`+grandID+`"`) {
		t.Fatalf("POST grandchild = %d %s, want 200", rec.Code, rec.Body)
	}
	// Child under DRAFT root does NOT bump v3 revision.
	revDraft := policySetRev(t, config)
	rec = request(t, mux, http.MethodPost, policySetBase+draftID,
		`{"policySetId":"12121212-1212-4121-8121-121212121212","name":"DraftChild"}`)
	if rec.Code != http.StatusOK || policySetRev(t, config) != revDraft {
		t.Errorf("POST child under DRAFT root = %d (rev %d vs %d), want 200 with unchanged rev", rec.Code, policySetRev(t, config), revDraft)
	}
	// Missing parent UUID -> 400 with errors: [], non-UUID -> 404.
	rec = request(t, mux, http.MethodPost, policySetBase+missing, `{"name":"Orphan"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"errors":[]`) ||
		!strings.Contains(rec.Body.String(), "Parent policy set with id="+missing) {
		t.Errorf("POST missing parent = %d %s, want 400 empty errors", rec.Code, rec.Body)
	}
	rec = request(t, mux, http.MethodPost, policySetBase+"not-a-uuid", `{"name":"Orphan"}`)
	if rec.Code != http.StatusNotFound {
		t.Errorf("POST non-UUID parent = %d %s, want 404", rec.Code, rec.Body)
	}
	// Duplicate ID against nested set refused.
	refusedWith(t, request(t, mux, http.MethodPost, policySetsPath,
		`{"policySetId":"`+childID+`","name":"DupNested"}`), "DUPLICATE_ELEMENT "+childID)

	// Depth 9 refused.
	parentCur := grandID // currently depth 3
	for depth := 4; depth <= 8; depth++ {
		nextID := "00000000-0000-4000-8000-00000000000" + itoa(depth)
		if r := request(t, mux, http.MethodPost, policySetBase+parentCur, `{"policySetId":"`+nextID+`","name":"D`+itoa(depth)+`"}`); r.Code != http.StatusOK {
			t.Fatalf("POST depth %d = %d %s, want 200", depth, r.Code, r.Body)
		}
		parentCur = nextID
	}
	refusedWith(t, request(t, mux, http.MethodPost, policySetBase+parentCur,
		`{"policySetId":"00000000-0000-4000-8000-000000000009","name":"D9"}`), "LIMIT_EXCEEDED "+rootID)

	// 5. GET /access/v1/policySets/{id}: top-level, nested, 404 missing/non-UUID, read-only invariance.
	revBeforeGet := policySetRev(t, config)
	for _, id := range []string{rootID, strings.ToUpper(childID), grandID} {
		rec = request(t, mux, http.MethodGet, policySetBase+id, "")
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"tenantId"`) {
			t.Errorf("GET %s = %d %s, want 200 without tenantId", id, rec.Code, rec.Body)
		}
	}
	if got := policySetRev(t, config); got != revBeforeGet {
		t.Errorf("policySets revision after GET = %d, want %d", got, revBeforeGet)
	}
	for _, id := range []string{missing, "not-a-uuid"} {
		if r := request(t, mux, http.MethodGet, policySetBase+id, ""); r.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", id, r.Code)
		}
	}

	// 6. PATCH /access/v1/policySets/{id}: name, target, combiningAlgorithm, no-ops, errors, nested update.
	revPatch := policySetRev(t, config)
	// No-op patches ("name": "", "target": null, identical values) do not bump revision.
	for _, noopBody := range []string{`{}`, `{"name":""}`, `{"target":null}`, `{"name":"Root"}`} {
		if r := request(t, mux, http.MethodPatch, policySetBase+rootID, noopBody); r.Code != http.StatusOK {
			t.Errorf("PATCH noop %s = %d %s, want 200", noopBody, r.Code, r.Body)
		}
	}
	if got := policySetRev(t, config); got != revPatch {
		t.Errorf("policySets revision after no-op PATCH = %d, want %d", got, revPatch)
	}
	// Blank target -> 400 with element == rootID; R18 duplicate key (including leading whitespace) -> 400 with element == rootID; non-object -> anonymous.
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+rootID, `{"target":"   "}`), "FORMAT_INVALID "+rootID)
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+rootID, `{"a":1,"a":2}`), "FORMAT_INVALID "+rootID)
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+rootID, " \t\n{\"a\":1,\"a\":2}"), "FORMAT_INVALID "+rootID)
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+rootID, `[]`), "FORMAT_INVALID")

	// Real PATCH on nested child updates fields and bumps revision (since root is ACTIVE).
	rec = request(t, mux, http.MethodPatch, policySetBase+childID,
		`{"name":"ChildRenamed","target":"resourceType == 'Invoice'","combiningAlgorithm":"PERMIT_OVERRIDES"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"ChildRenamed"`) ||
		!strings.Contains(rec.Body.String(), `"combiningAlgorithm":"PERMIT_OVERRIDES"`) {
		t.Fatalf("PATCH nested child = %d %s, want 200 updated", rec.Code, rec.Body)
	}
	if got := policySetRev(t, config); got != revPatch+1 {
		t.Errorf("policySets revision after PATCH on child of ACTIVE root = %d, want %d", got, revPatch+1)
	}

	// 7. Full lifecycle chain on imported DRAFT set with 1 policy + 1 rule:
	// DRAFT -> INACTIVE -> ACTIVE -> ARCHIVED -> ACTIVE -> INACTIVE -> DRAFT.
	const lcID = "f0f0f0f0-1111-4111-8111-111111111111"
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme' AND name = 'subject.corrupt'`)
	rec = request(t, mux, http.MethodPost, importPath, `[{
		"policySetId":"`+lcID+`","name":"Lifecycle","status":"DRAFT",
		"policies":[{"name":"P","rules":[{"effect":"ALLOW","target":"true","condition":"true"}]}]
	}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("import lifecycle set = %d %s", rec.Code, rec.Body)
	}
	// Re-seed unrelated corrupt PIP row to confirm lifecycle routes remain tolerant.
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.corrupt', 'other', '{"name":123}')`)
	// Invalid jumps from DRAFT: activate, archive.
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+lcID+"/activate", ""), "FORMAT_INVALID "+lcID)
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+lcID+"/archive", ""), "FORMAT_INVALID "+lcID)
	// Valid chain (no Content-Type header!).
	for _, step := range []struct {
		suffix string
		want   string
	}{
		{"deactivate", "INACTIVE"},
		{"activate", "ACTIVE"},
		{"archive", "ARCHIVED"},
		{"activate", "ACTIVE"},
		{"deactivate", "INACTIVE"},
		{"draft", "DRAFT"},
		{"draft", "DRAFT"}, // same-status no-op
	} {
		r := request(t, mux, http.MethodPatch, policySetBase+lcID+"/"+step.suffix, "")
		if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"status":"`+step.want+`"`) {
			t.Fatalf("PATCH /%s = %d %s, want 200 status %s", step.suffix, r.Code, r.Body, step.want)
		}
	}
	// DRAFT -> INACTIVE without policies/rules fails on draftID.
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+draftID+"/deactivate", ""), "FORMAT_INVALID "+draftID)
	// Non-identity Content-Encoding on lifecycle -> 415.
	if r := request(t, mux, http.MethodPatch, policySetBase+lcID+"/draft", "", "Content-Encoding", "gzip"); r.Code != http.StatusUnsupportedMediaType {
		t.Errorf("PATCH lifecycle with gzip = %d, want 415", r.Code)
	}
}

func TestPolicySets_SparseMigratedSimplifiedPrecedenceAndR17(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	const (
		sparseActiveID = "10000000-0000-4000-8000-000000000001"
		sparseSimpID   = "20000000-0000-4000-8000-000000000002"
		brokenID       = "30000000-0000-4000-8000-000000000003"
		lowerRootID    = "00000000-0000-4000-8000-000000000001"
		sharedID       = "4a000000-0000-4000-8000-000000000004"
	)

	// Seed sparse migrated rows missing JSON policySetId/status/type/domain,
	// a broken ACTIVE set referencing an undeclared PIP (for R17 deactivation),
	// and a top-level-vs-nested ID collision (nested under lower UUID root).
	exec(t, config,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		 ('acme', '`+sparseActiveID+`', 'ACTIVE', 'DEFAULT', 'dom1', '{"name":"SparseActive","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}'),
		 ('acme', '`+sparseSimpID+`', 'ACTIVE', 'SIMPLIFIED', 'dom1', '{"name":"SparseSimp","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}'),
		 ('acme', '`+brokenID+`', 'ACTIVE', 'DEFAULT', NULL, '{"policySetId":"`+brokenID+`","name":"Broken","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"subject.missing == ''x''","policies":[{"policyId":"30000000-0000-4000-8000-000000000010","name":"P","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","rules":[{"ruleId":"30000000-0000-4000-8000-000000000011","ruleType":"DEFAULT","effect":"ALLOW","target":"true","condition":"true"}]}]}'),
		 ('acme', '`+lowerRootID+`', 'ACTIVE', 'DEFAULT', NULL, '{"policySetId":"`+lowerRootID+`","name":"LowerRoot","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policySets":[{"policySetId":"`+strings.ToUpper(sharedID)+`","name":"NestedCopy","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}]}'),
		 ('acme', '`+sharedID+`', 'ACTIVE', 'DEFAULT', NULL, '{"policySetId":"`+strings.ToUpper(sharedID)+`","name":"TopLevelCopy","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}')`)

	// Sync collection_sizes so v3 and v4 sizing arithmetic stays consistent.
	execV4Aware(t, config,
		`UPDATE collection_sizes SET item_bytes = 10000, item_count = 5 WHERE form IN ('v3_policySets', 'v4_policySets')`)

	// 1. GET sparse active root returns resolved SQL id/status/type/domain.
	rec := request(t, mux, http.MethodGet, policySetBase+sparseActiveID, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"policySetId":"`+sparseActiveID+`"`) ||
		!strings.Contains(rec.Body.String(), `"status":"ACTIVE"`) || !strings.Contains(rec.Body.String(), `"domain":"dom1"`) {
		t.Errorf("GET sparse active = %d %s, want resolved SQL metadata", rec.Code, rec.Body)
	}

	// 2. Duplicate ID against sparse root refused with 400 DUPLICATE_ELEMENT (not DB PK 500).
	refusedWith(t, request(t, mux, http.MethodPost, policySetsPath,
		`{"policySetId":"`+sparseActiveID+`","name":"DupSparse"}`), "DUPLICATE_ELEMENT "+sparseActiveID)

	// 3. Child with same ID as sparse parent refused with 400 DUPLICATE_ELEMENT.
	refusedWith(t, request(t, mux, http.MethodPost, policySetBase+sparseActiveID,
		`{"policySetId":"`+sparseActiveID+`","name":"SelfChild"}`), "DUPLICATE_ELEMENT "+sparseActiveID)

	// 4. Sparse SIMPLIFIED parent/target refused on POST child, PATCH, and lifecycle with exact message.
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"POST child", http.MethodPost, policySetBase + sparseSimpID, `{"name":"c"}`},
		{"PATCH", http.MethodPatch, policySetBase + sparseSimpID, `{"name":"x"}`},
		{"deactivate", http.MethodPatch, policySetBase + sparseSimpID + "/deactivate", ""},
	} {
		t.Run("SIMPLIFIED refusal "+tc.name, func(t *testing.T) {
			r := request(t, mux, tc.method, tc.path, tc.body)
			refusedWith(t, r, "FORMAT_INVALID "+sparseSimpID)
			if !strings.Contains(r.Body.String(), `"text":"a SIMPLIFIED policy set is changed only through domainPolicies"`) {
				t.Errorf("%s on SIMPLIFIED set body = %s, want exact SIMPLIFIED refusal text", tc.name, r.Body)
			}
		})
	}

	// 5. No-op PATCH {} and same-status /activate on sparse root leave raw DB document, revision,
	// and last_modified untouched while returning resolved status ACTIVE; name-only PATCH persists
	// SparseRenamed with SQL status ACTIVE, JSON domain "dom1", and v3 membership.
	readSparseRow := func() (status, rawDoc string, rev int64, lastMod time.Time) {
		t.Helper()
		conn := pgtest.Connect(t, config)
		if err := conn.QueryRow(context.Background(),
			`SELECT status, document::text FROM policy_sets WHERE tenant = 'acme' AND id = $1`, sparseActiveID).Scan(&status, &rawDoc); err != nil {
			t.Fatalf("read sparseActiveID row: %v", err)
		}
		if err := conn.QueryRow(context.Background(),
			`SELECT revision, last_modified FROM collection_state WHERE collection = 'policySets'`).Scan(&rev, &lastMod); err != nil {
			t.Fatalf("read collection_state: %v", err)
		}
		return status, rawDoc, rev, lastMod
	}
	st0, rawDoc0, rev0, lastMod0 := readSparseRow()
	rec = request(t, mux, http.MethodPatch, policySetBase+sparseActiveID, `{}`)
	st1, rawDoc1, rev1, lastMod1 := readSparseRow()
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ACTIVE"`) ||
		st1 != st0 || rawDoc1 != rawDoc0 || rev1 != rev0 || !lastMod1.Equal(lastMod0) {
		t.Errorf("no-op PATCH {} sparse root = %d %s (status %q->%q, docSame=%v, rev %d->%d, tsSame=%v)",
			rec.Code, rec.Body, st0, st1, rawDoc1 == rawDoc0, rev0, rev1, lastMod1.Equal(lastMod0))
	}
	rec = request(t, mux, http.MethodPatch, policySetBase+sparseActiveID+"/activate", "")
	st2, rawDoc2, rev2, lastMod2 := readSparseRow()
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ACTIVE"`) ||
		st2 != st0 || rawDoc2 != rawDoc0 || rev2 != rev0 || !lastMod2.Equal(lastMod0) {
		t.Errorf("no-op PATCH /activate sparse root = %d %s (status %q->%q, docSame=%v, rev %d->%d, tsSame=%v)",
			rec.Code, rec.Body, st0, st2, rawDoc2 == rawDoc0, rev0, rev2, lastMod2.Equal(lastMod0))
	}
	// Invalid transition on sparse root attributes element == sparseActiveID.
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+sparseActiveID+"/draft", ""), "FORMAT_INVALID "+sparseActiveID)
	// Name-only PATCH on sparse ACTIVE root persists name, SQL status ACTIVE, JSON status/domain, and v3 membership.
	rec = request(t, mux, http.MethodPatch, policySetBase+sparseActiveID, `{"name":"SparseRenamed"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH name on sparse root = %d %s", rec.Code, rec.Body)
	}
	st3, rawDoc3, rev3, _ := readSparseRow()
	var persistedSparse model.PolicySet
	if err := json.Unmarshal([]byte(rawDoc3), &persistedSparse); err != nil {
		t.Fatalf("decode persisted sparse doc: %v", err)
	}
	if st3 != "ACTIVE" || persistedSparse.Name != "SparseRenamed" || persistedSparse.Status != "ACTIVE" ||
		model.PolicySetDomain(&persistedSparse) != "dom1" || rev3 != rev0+1 {
		t.Errorf("persisted sparse root = (sqlStatus=%q name=%q jsonStatus=%q domain=%q rev=%d), want (ACTIVE SparseRenamed ACTIVE dom1 %d)",
			st3, persistedSparse.Name, persistedSparse.Status, model.PolicySetDomain(&persistedSparse), rev3, rev0+1)
	}
	v3AfterSparse := request(t, mux, http.MethodGet, "/access/v3/config/policySets", "")
	if v3AfterSparse.Code != http.StatusOK || !strings.Contains(v3AfterSparse.Body.String(), `"policySetId":"`+sparseActiveID+`"`) ||
		!strings.Contains(v3AfterSparse.Body.String(), `"name":"SparseRenamed"`) {
		t.Errorf("v3 policySets missing renamed sparse root: %d %s", v3AfterSparse.Code, v3AfterSparse.Body)
	}

	// 6. R17 deactivation of broken set succeeds, while re-activating it fails with PIP_NOT_DECLARED.
	if r := request(t, mux, http.MethodPatch, policySetBase+brokenID+"/deactivate", ""); r.Code != http.StatusOK {
		t.Fatalf("R17 deactivate broken set = %d %s, want 200", r.Code, r.Body)
	}
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+brokenID+"/activate", ""), "PIP_NOT_DECLARED "+brokenID)

	// 7. Top-level-first precedence when nested set under lowerRootID shares ID with top-level sharedID.
	rec = request(t, mux, http.MethodGet, policySetBase+sharedID, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"TopLevelCopy"`) {
		t.Errorf("GET sharedID = %d %s, want TopLevelCopy", rec.Code, rec.Body)
	}
	rec = request(t, mux, http.MethodPatch, policySetBase+sharedID+"/deactivate", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"TopLevelCopy"`) ||
		!strings.Contains(rec.Body.String(), `"status":"INACTIVE"`) {
		t.Errorf("deactivate sharedID = %d %s, want TopLevelCopy INACTIVE", rec.Code, rec.Body)
	}
	// Verify nested copy inside lowerRootID stayed ACTIVE by decoding the child directly.
	nestedRec := request(t, mux, http.MethodGet, policySetBase+lowerRootID, "")
	if nestedRec.Code != http.StatusOK {
		t.Fatalf("GET lowerRootID = %d %s", nestedRec.Code, nestedRec.Body)
	}
	var lowerRoot model.PolicySet
	if err := json.Unmarshal(nestedRec.Body.Bytes(), &lowerRoot); err != nil {
		t.Fatalf("decode lowerRootID: %v", err)
	}
	var foundNested *model.PolicySet
	for i := range lowerRoot.PolicySets {
		if strings.EqualFold(lowerRoot.PolicySets[i].PolicySetID, sharedID) {
			foundNested = &lowerRoot.PolicySets[i]
			break
		}
	}
	if foundNested == nil || foundNested.Name != "NestedCopy" || foundNested.Status != "ACTIVE" {
		t.Errorf("lowerRootID nested copy = %+v, want Name=NestedCopy Status=ACTIVE", foundNested)
	}

	// 8. Legacy root with duplicate internal rule IDs (ADR-0112 R4 vs R17):
	// POST child and non-R17 PATCH fail with 400 DUPLICATE_ELEMENT; R17 deactivate succeeds.
	const dupRootID = "50000000-0000-4000-8000-000000000005"
	const dupRuleID = "50000000-0000-4000-8000-000000000099"
	exec(t, config,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		 ('acme', '`+dupRootID+`', 'ACTIVE', 'DEFAULT', NULL, '{"policySetId":"`+dupRootID+`","name":"LegacyDup","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policies":[{"policyId":"50000000-0000-4000-8000-000000000010","name":"P","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","rules":[{"ruleId":"`+dupRuleID+`","ruleType":"DEFAULT","effect":"ALLOW","target":"true","condition":"true"},{"ruleId":"`+dupRuleID+`","ruleType":"DEFAULT","effect":"DENY","target":"true","condition":"true"}]}]}')`)
	execV4Aware(t, config,
		`UPDATE collection_sizes SET item_bytes = item_bytes + 1000, item_count = item_count + 1 WHERE form IN ('v3_policySets', 'v4_policySets')`)
	rDupChild := request(t, mux, http.MethodPost, policySetBase+dupRootID, `{"name":"NewChild"}`)
	if rDupChild.Code != http.StatusBadRequest || !strings.Contains(rDupChild.Body.String(), `"code":"DUPLICATE_ELEMENT"`) ||
		!strings.Contains(rDupChild.Body.String(), "written policy sets") {
		t.Errorf("POST child under legacy dup root = %d %s, want 400 DUPLICATE_ELEMENT citing written policy sets", rDupChild.Code, rDupChild.Body)
	}
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+dupRootID, `{"name":"Renamed"}`), "DUPLICATE_ELEMENT "+dupRuleID)
	if r := request(t, mux, http.MethodPatch, policySetBase+dupRootID+"/deactivate", ""); r.Code != http.StatusOK {
		t.Errorf("R17 deactivate legacy dup root = %d %s, want 200", r.Code, r.Body)
	}

	// 9. Migrated rows with inconsistent SQL vs JSON metadata:
	// SQL status = 'DRAFT' with JSON "status":"ACTIVE" must NOT be silently activated by root or nested PATCH,
	// and SQL type = 'SIMPLIFIED' with JSON "type":"DEFAULT" must still refuse PATCH.
	const (
		incRoot1ID = "50000000-0000-4000-8000-000000000011"
		incRoot2ID = "50000000-0000-4000-8000-000000000012"
		incChildID = "50000000-0000-4000-8000-000000000013"
		incSimpID  = "50000000-0000-4000-8000-000000000014"
	)
	exec(t, config,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		 ('acme', '`+incRoot1ID+`', 'DRAFT', 'DEFAULT', NULL, '{"policySetId":"`+incRoot1ID+`","name":"IncDraft1","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}'),
		 ('acme', '`+incRoot2ID+`', 'DRAFT', 'DEFAULT', NULL, '{"policySetId":"`+incRoot2ID+`","name":"IncDraft2","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policySets":[{"policySetId":"`+incChildID+`","name":"IncChild","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}]}'),
		 ('acme', '`+incSimpID+`', 'ACTIVE', 'SIMPLIFIED', 'incDom', '{"policySetId":"`+incSimpID+`","name":"IncSimp","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}')`)

	if getInc := request(t, mux, http.MethodGet, policySetBase+incRoot1ID, ""); getInc.Code != http.StatusOK || !strings.Contains(getInc.Body.String(), `"status":"DRAFT"`) {
		t.Errorf("GET inconsistent DRAFT root = %d %s, want status DRAFT", getInc.Code, getInc.Body)
	}
	// Root /activate from SQL DRAFT is refused (DRAFT -> ACTIVE forbidden).
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+incRoot1ID+"/activate", ""), "FORMAT_INVALID "+incRoot1ID)
	// Root metadata-only PATCH preserves SQL status DRAFT, writes JSON DRAFT, and does not enter v3.
	revBeforeInc := policySetRev(t, config)
	if r := request(t, mux, http.MethodPatch, policySetBase+incRoot1ID, `{"name":"IncDraft1Renamed"}`); r.Code != http.StatusOK {
		t.Fatalf("root PATCH on inconsistent DRAFT = %d %s", r.Code, r.Body)
	}
	var inc1SQL, inc1JSON string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT status, document->>'status' FROM policy_sets WHERE tenant = 'acme' AND id = $1`, incRoot1ID).Scan(&inc1SQL, &inc1JSON); err != nil {
		t.Fatalf("read incRoot1ID: %v", err)
	}
	if inc1SQL != "DRAFT" || inc1JSON != "DRAFT" || policySetRev(t, config) != revBeforeInc {
		t.Errorf("after root PATCH on inconsistent DRAFT: sql=%q json=%q rev=%d (want DRAFT, DRAFT, %d)",
			inc1SQL, inc1JSON, policySetRev(t, config), revBeforeInc)
	}
	// Nested child PATCH under fresh inconsistent DRAFT root also preserves SQL status DRAFT and does not enter v3.
	if r := request(t, mux, http.MethodPatch, policySetBase+incChildID, `{"name":"IncChildRenamed"}`); r.Code != http.StatusOK {
		t.Fatalf("nested PATCH under inconsistent DRAFT = %d %s", r.Code, r.Body)
	}
	var inc2SQL, inc2JSON string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT status, document->>'status' FROM policy_sets WHERE tenant = 'acme' AND id = $1`, incRoot2ID).Scan(&inc2SQL, &inc2JSON); err != nil {
		t.Fatalf("read incRoot2ID: %v", err)
	}
	if inc2SQL != "DRAFT" || inc2JSON != "DRAFT" || policySetRev(t, config) != revBeforeInc {
		t.Errorf("after nested PATCH under inconsistent DRAFT: sql=%q json=%q rev=%d (want DRAFT, DRAFT, %d)",
			inc2SQL, inc2JSON, policySetRev(t, config), revBeforeInc)
	}
	v3AfterInc := request(t, mux, http.MethodGet, "/access/v3/config/policySets", "").Body.String()
	if strings.Contains(v3AfterInc, incRoot1ID) || strings.Contains(v3AfterInc, incRoot2ID) {
		t.Errorf("inconsistent DRAFT roots leaked into v3: %s", v3AfterInc)
	}
	// SQL type = SIMPLIFIED with JSON type = DEFAULT still refuses PATCH.
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+incSimpID, `{"name":"NoEdit"}`), "FORMAT_INVALID "+incSimpID)

	// 10. Importing top-level X when a nested copy of X is excised from parent P preserves original ancestor paths:
	// editing top-level X to match the nested copy's known fields keeps top-level unknown metadata, not nested metadata.
	const (
		excParentID = "50000000-0000-4000-8000-000000000021"
		excSharedID = "50000000-0000-4000-8000-000000000022"
	)
	exec(t, config,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		 ('acme', '`+excParentID+`', 'DRAFT', 'DEFAULT', NULL, '{"policySetId":"`+excParentID+`","name":"ExcParent","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policySets":[{"policySetId":"`+excSharedID+`","name":"NestedName","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","origin":"nested"}]}'),
		 ('acme', '`+excSharedID+`', 'DRAFT', 'DEFAULT', NULL, '{"policySetId":"`+excSharedID+`","name":"TopOld","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","origin":"top"}')`)
	if r := request(t, mux, http.MethodPost, importPath,
		`[{"policySetId":"`+excSharedID+`","name":"NestedName","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}]`); r.Code != http.StatusOK {
		t.Fatalf("import top-level excSharedID = %d %s, want 200", r.Code, r.Body)
	}
	var keptOrigin string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->>'origin' FROM policy_sets WHERE tenant = 'acme' AND id = $1`, excSharedID).Scan(&keptOrigin); err != nil || keptOrigin != "top" {
		t.Errorf("excSharedID origin after import = %q (err=%v), want top", keptOrigin, err)
	}
	var parentChildren int
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT jsonb_array_length(document->'policySets') FROM policy_sets WHERE tenant = 'acme' AND id = $1`, excParentID).Scan(&parentChildren); err != nil || parentChildren != 0 {
		t.Errorf("excParentID child count after excision = %d (err=%v), want 0", parentChildren, err)
	}

	// 11. Migrated ACTIVE root with SQL id A and JSON policySetId B:
	// creating a new ACTIVE root B succeeds and GET /access/v3/config/policySets distributes
	// distinct IDs A and B with zero policyir.FromRegular collisions and exact collection_sizes parity.
	t.Run("v3 aligns distributed policySetId with SQL id", func(t *testing.T) {
		cfg := migratedDatabase(t)
		m := serverOn(t, cfg, discardLog{})
		const (
			sqlID_A  = "60000000-0000-4000-8000-000000000001"
			jsonID_B = "60000000-0000-4000-8000-000000000002"
		)
		seedA := `{"policySetId":"` + jsonID_B + `","name":"SeedA","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`
		tidAcme, _ := model.TenantJSON("acme")
		alignedA, _ := model.CanonicalPolicySetWithMetadata([]byte(seedA), sqlID_A, "ACTIVE", "DEFAULT", "", false)
		v3A, err := model.ExportPolicySetV3Bytes(alignedA, tidAcme, false)
		if err != nil {
			t.Fatalf("ExportPolicySetV3Bytes(alignedA): %v", err)
		}
		execArgs(t, cfg, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
			sqlID_A, seedA)
		execV4AwareArgs(t, cfg,
			`UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form IN ('v3_policySets', 'v4_policySets')`, int64(len(v3A)))

		if r := request(t, m, http.MethodPost, policySetsPath,
			`{"policySetId":"`+jsonID_B+`","name":"NewB","status":"ACTIVE","target":"true"}`); r.Code != http.StatusOK {
			t.Fatalf("POST new ACTIVE root B = %d %s, want 200", r.Code, r.Body)
		}
		v3Resp := request(t, m, http.MethodGet, "/access/v3/config/policySets", "")
		if v3Resp.Code != http.StatusOK {
			t.Fatalf("GET v3 policySets = %d %s", v3Resp.Code, v3Resp.Body)
		}
		body := v3Resp.Body.Bytes()
		if !strings.Contains(string(body), `"policySetId":"`+sqlID_A+`"`) || !strings.Contains(string(body), `"policySetId":"`+jsonID_B+`"`) {
			t.Errorf("v3 policySets missing distinct IDs %s and %s: %s", sqlID_A, jsonID_B, body)
		}
		exp, err := policyir.FromRegular(body, []byte(`{"pips":[]}`))
		if err != nil {
			t.Fatalf("policyir.FromRegular(v3 body) = %v", err)
		}
		if len(exp.Failed) > 0 || len(exp.Dropped["acme"]) > 0 || exp.Trees["acme"] == nil || len(exp.Trees["acme"].Sets) != 2 {
			t.Errorf("FromRegular(acme) failed=%v dropped=%v tree=%+v, want 2 policy sets with 0 drops",
				exp.Failed, exp.Dropped["acme"], exp.Trees["acme"])
		}
		sz := readDBCollectionSize(t, cfg, collectionFormV3PolicySets)
		if got := v3ResponseBytes(collectionPolicySets, sz.itemBytes, sz.itemCount); got != int64(len(body)) {
			t.Errorf("collection_sizes respBytes = %d, want exact %d", got, len(body))
		}
	})

	// 12. Migrated ACTIVE root with SQL status='ACTIVE' and JSON status='DRAFT':
	// v3 distributes status="ACTIVE", deactivating an ACTIVE child does NOT bypass validation on an
	// invalid root (while deactivating the root itself still qualifies for R17), and deactivating a
	// child of a valid root normalizes JSON status to ACTIVE with exact collection_sizes parity.
	t.Run("SQL ACTIVE with JSON DRAFT guards child R17 and keeps v3 sizing exact", func(t *testing.T) {
		cfg := migratedDatabase(t)
		m := serverOn(t, cfg, discardLog{})
		const (
			badRootID   = "61000000-0000-4000-8000-000000000001"
			badChildID  = "61000000-0000-4000-8000-000000000002"
			goodRootID  = "61000000-0000-4000-8000-000000000003"
			goodChildID = "61000000-0000-4000-8000-000000000004"
		)
		badDoc := `{"policySetId":"` + badRootID + `","name":"BadActiveDraft","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"subject.undeclared == 'x'","policySets":[{"policySetId":"` + badChildID + `","name":"BadChild","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}]}`
		goodDoc := `{"policySetId":"` + goodRootID + `","name":"GoodActiveDraft","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policySets":[{"policySetId":"` + goodChildID + `","name":"GoodChild","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}]}`
		tidAcme, _ := model.TenantJSON("acme")
		alignedBad, _ := model.CanonicalPolicySetWithMetadata([]byte(badDoc), badRootID, "ACTIVE", "DEFAULT", "", false)
		alignedGood, _ := model.CanonicalPolicySetWithMetadata([]byte(goodDoc), goodRootID, "ACTIVE", "DEFAULT", "", false)
		v3Bad, _ := model.ExportPolicySetV3Bytes(alignedBad, tidAcme, false)
		v3Good, _ := model.ExportPolicySetV3Bytes(alignedGood, tidAcme, false)
		execArgs(t, cfg, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb),
			('acme', $3, 'ACTIVE', 'DEFAULT', NULL, $4::jsonb)`,
			badRootID, badDoc, goodRootID, goodDoc)
		execV4AwareArgs(t, cfg,
			`UPDATE collection_sizes SET item_bytes = $1, item_count = 2 WHERE form IN ('v3_policySets', 'v4_policySets')`,
			int64(len(v3Bad)+len(v3Good)))

		// v3 distributes both roots with status="ACTIVE".
		v3Init := request(t, m, http.MethodGet, "/access/v3/config/policySets", "")
		if v3Init.Code != http.StatusOK || strings.Contains(v3Init.Body.String(), `"status":"DRAFT"`) {
			t.Fatalf("v3 distributed stale DRAFT status: %d %s", v3Init.Code, v3Init.Body)
		}
		// Deactivating nested child of invalid root must NOT bypass validation via R17.
		refusedWith(t, request(t, m, http.MethodPatch, policySetBase+badChildID+"/deactivate", ""), "PIP_NOT_DECLARED "+badRootID)
		// Deactivating the invalid root itself still succeeds via R17.
		if r := request(t, m, http.MethodPatch, policySetBase+badRootID+"/deactivate", ""); r.Code != http.StatusOK {
			t.Fatalf("root R17 deactivate on SQL ACTIVE/JSON DRAFT = %d %s, want 200", r.Code, r.Body)
		}
		// Deactivating nested child of valid root succeeds, normalizes root JSON status to ACTIVE, and matches v3 bytes exactly.
		if r := request(t, m, http.MethodPatch, policySetBase+goodChildID+"/deactivate", ""); r.Code != http.StatusOK {
			t.Fatalf("valid nested deactivate on SQL ACTIVE/JSON DRAFT = %d %s, want 200", r.Code, r.Body)
		}
		var goodJSONStatus string
		if err := pgtest.Connect(t, cfg).QueryRow(context.Background(),
			`SELECT document->>'status' FROM policy_sets WHERE tenant = 'acme' AND id = $1`, goodRootID).Scan(&goodJSONStatus); err != nil || goodJSONStatus != "ACTIVE" {
			t.Errorf("goodRootID JSON status after nested deactivate = %q (%v), want ACTIVE", goodJSONStatus, err)
		}
		v3After := request(t, m, http.MethodGet, "/access/v3/config/policySets", "").Body.Bytes()
		sz := readDBCollectionSize(t, cfg, collectionFormV3PolicySets)
		if got := v3ResponseBytes(collectionPolicySets, sz.itemBytes, sz.itemCount); got != int64(len(v3After)) {
			t.Errorf("collection_sizes respBytes = %d, want exact %d", got, len(v3After))
		}
	})

	// 13. Import of byte-identical JSON whose SQL domain differs in length from JSON domain alongside
	// a second changed ACTIVE root must reconcile SQL domain and keep v3_policySets sizing exact.
	t.Run("config import reconciles SQL domain mismatch and preserves v3_policySets sizing", func(t *testing.T) {
		cfg := migratedDatabase(t)
		m := serverOn(t, cfg, discardLog{})
		const (
			idDomMismatch = "62000000-0000-4000-8000-000000000001"
			idSecondRoot  = "62000000-0000-4000-8000-000000000002"
		)
		rawDoc := `{"combiningAlgorithm":"DENY_UNLESS_PERMIT","domain":"short","name":"MismatchedDom","policySetId":"` + idDomMismatch + `","status":"ACTIVE","target":"true","type":"DEFAULT"}`
		tidAcme, _ := model.TenantJSON("acme")
		alignedDoc, _ := model.CanonicalPolicySetWithMetadata([]byte(rawDoc), idDomMismatch, "ACTIVE", "DEFAULT", "very_long_sql_domain_name", true)
		v3Before, err := model.ExportPolicySetV3Bytes(alignedDoc, tidAcme, false)
		if err != nil {
			t.Fatalf("ExportPolicySetV3Bytes: %v", err)
		}
		execArgs(t, cfg, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'DEFAULT', 'very_long_sql_domain_name', $2::jsonb)`,
			idDomMismatch, rawDoc)
		execV4AwareArgs(t, cfg,
			`UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form IN ('v3_policySets', 'v4_policySets')`, int64(len(v3Before)))

		importBody := `[` + rawDoc + `,{"policySetId":"` + idSecondRoot + `","name":"Second","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}]`
		if r := request(t, m, http.MethodPost, importPath, importBody); r.Code != http.StatusOK {
			t.Fatalf("POST config/import = %d %s, want 200", r.Code, r.Body)
		}
		var sqlDom string
		if err := pgtest.Connect(t, cfg).QueryRow(context.Background(),
			`SELECT domain FROM policy_sets WHERE tenant = 'acme' AND id = $1`, idDomMismatch).Scan(&sqlDom); err != nil || sqlDom != "short" {
			t.Errorf("SQL domain after import = %q (%v), want short", sqlDom, err)
		}
		v3Body := request(t, m, http.MethodGet, "/access/v3/config/policySets", "").Body.Bytes()
		sz := readDBCollectionSize(t, cfg, collectionFormV3PolicySets)
		if got := v3ResponseBytes(collectionPolicySets, sz.itemBytes, sz.itemCount); got != int64(len(v3Body)) {
			t.Errorf("collection_sizes respBytes = %d, want exact %d", got, len(v3Body))
		}
	})
}

func TestPolicySets_CountersLimitsPrecedenceAndMultiPIPs(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	mux := handlerFor(t, srv.PublicPort())

	// Seed 2 PIPs so every route that builds declaredPIPs must iterate beyond the first row.
	if r := request(t, mux, http.MethodPost, pipImportPath, `[
		{"name":"subject.first","pipType":"TOKEN","claim":"f"},
		{"name":"subject.second","pipType":"TOKEN","claim":"s"}
	]`); r.Code != http.StatusOK {
		t.Fatalf("seed 2 PIPs = %d %s", r.Code, r.Body)
	}

	const (
		r1ID = "a1000000-0000-4000-8000-000000000001"
		r2ID = "a2000000-0000-4000-8000-000000000002"
		c1ID = "a3000000-0000-4000-8000-000000000003"
	)

	// 1. POST /policySets with non-empty domain stores SQL domain column, references 2nd PIP, updates admin_state & collection_sizes.
	u0 := adminCounters(t, config)
	if r := request(t, mux, http.MethodPost, policySetsPath,
		`{"policySetId":"`+r1ID+`","name":"R1","domain":"billing","target":"subject.second == 'ok'"}`); r.Code != http.StatusOK {
		t.Fatalf("POST r1 = %d %s", r.Code, r.Body)
	}
	var dbDom string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT domain FROM policy_sets WHERE tenant = 'acme' AND id = $1`, r1ID).Scan(&dbDom); err != nil || dbDom != "billing" {
		t.Errorf("SQL domain for r1 = %q (err=%v), want billing", dbDom, err)
	}
	u1 := adminCounters(t, config)
	if u1.Elements != u0.Elements+1 || u1.Bytes <= u0.Bytes {
		t.Errorf("admin_state after POST r1 = %+v, before = %+v", u1, u0)
	}
	col1 := readDBCollectionSize(t, config, collectionFormV3PolicySets)
	if col1.itemCount != 1 || col1.itemBytes <= 0 {
		t.Errorf("collection_sizes after ACTIVE POST = %+v, want count 1 bytes > 0", col1)
	}

	// 2. POST a second DRAFT root r2 (does not bump collection_sizes), then verify child creation under r1:
	// - child referencing 2nd PIP succeeds & updates admin_state + collection_sizes
	// - child colliding with 2nd root r2 is refused with DUPLICATE_ELEMENT.
	if r := request(t, mux, http.MethodPost, policySetsPath,
		`{"policySetId":"`+r2ID+`","name":"R2","status":"DRAFT","target":"true"}`); r.Code != http.StatusOK {
		t.Fatalf("POST r2 = %d %s", r.Code, r.Body)
	}
	if col2 := readDBCollectionSize(t, config, collectionFormV3PolicySets); col2 != col1 {
		t.Errorf("DRAFT POST mutated collection_sizes: %+v vs %+v", col2, col1)
	}
	refusedWith(t, request(t, mux, http.MethodPost, policySetBase+r1ID,
		`{"policySetId":"`+r2ID+`","name":"CollideOtherRoot"}`), "DUPLICATE_ELEMENT "+r2ID)
	if r := request(t, mux, http.MethodPost, policySetBase+r1ID,
		`{"policySetId":"`+c1ID+`","name":"Child1","target":"subject.second == 'ok'"}`); r.Code != http.StatusOK {
		t.Fatalf("POST child referencing 2nd PIP = %d %s", r.Code, r.Body)
	}
	u2 := adminCounters(t, config)
	if u2.Elements != u1.Elements+2 {
		t.Errorf("admin_state elements after r2 + child = %d, want %d", u2.Elements, u1.Elements+2)
	}
	if col3 := readDBCollectionSize(t, config, collectionFormV3PolicySets); col3.itemBytes <= col1.itemBytes {
		t.Errorf("collection_sizes after child under ACTIVE root = %+v, want > %d", col3, col1.itemBytes)
	}

	// 3. PATCH r2 (2nd root) referencing 2nd PIP; PATCH whitespace-prefixed non-object & empty body.
	if r := request(t, mux, http.MethodPatch, policySetBase+r2ID, `{"target":"subject.second == 'v'"}`); r.Code != http.StatusOK {
		t.Fatalf("PATCH 2nd root with 2nd PIP = %d %s", r.Code, r.Body)
	}
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+r2ID, "  []"), "FORMAT_INVALID")
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+r2ID, "", "Content-Type", "application/json"), "FORMAT_INVALID")

	// 4. Lifecycle transitions on r1 verify exact v3 revision & collection_sizes deltas:
	// ACTIVE -> INACTIVE bumps v3 & drops collection_sizes to 0; INACTIVE -> DRAFT does NOT bump v3;
	// DRAFT -> INACTIVE (using imported set with rule) does NOT bump v3; INACTIVE -> ACTIVE bumps v3 & restores collection_sizes.
	revActive := policySetRev(t, config)
	if r := request(t, mux, http.MethodPatch, policySetBase+r1ID+"/deactivate", ""); r.Code != http.StatusOK {
		t.Fatalf("deactivate r1 = %d %s", r.Code, r.Body)
	}
	if got := policySetRev(t, config); got != revActive+1 {
		t.Errorf("ACTIVE -> INACTIVE revision = %d, want %d", got, revActive+1)
	}
	if colZero := readDBCollectionSize(t, config, collectionFormV3PolicySets); colZero.itemCount != 0 || colZero.itemBytes != 0 {
		t.Errorf("collection_sizes after deactivating sole ACTIVE root = %+v, want {0 0}", colZero)
	}
	revInact := policySetRev(t, config)
	if r := request(t, mux, http.MethodPatch, policySetBase+r1ID+"/draft", ""); r.Code != http.StatusOK {
		t.Fatalf("INACTIVE -> DRAFT r1 = %d %s", r.Code, r.Body)
	}
	if got := policySetRev(t, config); got != revInact {
		t.Errorf("INACTIVE -> DRAFT revision = %d, want %d", got, revInact)
	}
	if r := request(t, mux, http.MethodPatch, policySetBase+r1ID+"/deactivate", ""); r.Code == http.StatusOK {
		t.Errorf("DRAFT -> INACTIVE with 0 rules = %d %s, want 400", r.Code, r.Body)
	}

	// 4b. Rule-bearing lifecycle & nested child v3 accounting:
	// DRAFT -> INACTIVE (no v3 change), INACTIVE -> ACTIVE (+1 rev & exact v3 collection_sizes),
	// ACTIVE -> ACTIVE no-op (0 change), nested child deactivate (+1 rev & exact v3 update),
	// ACTIVE -> ARCHIVED (+1 rev & {0 0}), ARCHIVED -> ACTIVE (+1 rev & restored exact v3 size).
	const (
		lcRootID  = "a4000000-0000-4000-8000-0000000000a4"
		lcChildID = "a5000000-0000-4000-8000-0000000000a5"
	)
	if r := request(t, mux, http.MethodPost, importPath, `[{
		"policySetId":"`+lcRootID+`","name":"LifecycleV3","status":"DRAFT","target":"true",
		"policies":[{"name":"P","rules":[{"effect":"ALLOW","target":"true","condition":"true"}]}],
		"policySets":[{"policySetId":"`+lcChildID+`","name":"NestedLC","status":"ACTIVE","target":"true"}]
	}]`); r.Code != http.StatusOK {
		t.Fatalf("import rule-bearing lifecycle root = %d %s", r.Code, r.Body)
	}
	assertV3Matches := func(step string, wantCount int64) {
		t.Helper()
		col := readDBCollectionSize(t, config, collectionFormV3PolicySets)
		v3Body := request(t, mux, http.MethodGet, "/access/v3/config/policySets", "").Body.Bytes()
		if col.itemCount != wantCount || v3ResponseBytes(collectionPolicySets, col.itemBytes, col.itemCount) != int64(len(v3Body)) {
			t.Errorf("%s: collection_sizes = %+v (respBytes=%d), want count=%d respBytes=%d",
				step, col, v3ResponseBytes(collectionPolicySets, col.itemBytes, col.itemCount), wantCount, len(v3Body))
		}
	}
	revLC := policySetRev(t, config)
	if r := request(t, mux, http.MethodPatch, policySetBase+lcRootID+"/deactivate", ""); r.Code != http.StatusOK {
		t.Fatalf("DRAFT -> INACTIVE = %d %s", r.Code, r.Body)
	}
	if got := policySetRev(t, config); got != revLC {
		t.Errorf("DRAFT -> INACTIVE revision = %d, want %d", got, revLC)
	}
	assertV3Matches("DRAFT->INACTIVE", 0)
	if r := request(t, mux, http.MethodPatch, policySetBase+lcRootID+"/activate", ""); r.Code != http.StatusOK {
		t.Fatalf("INACTIVE -> ACTIVE = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != revLC+1 {
		t.Errorf("INACTIVE -> ACTIVE revision = %d, want %d", policySetRev(t, config), revLC+1)
	}
	assertV3Matches("INACTIVE->ACTIVE", 1)
	if r := request(t, mux, http.MethodPatch, policySetBase+lcRootID+"/activate", ""); r.Code != http.StatusOK {
		t.Fatalf("ACTIVE -> ACTIVE no-op = %d %s", r.Code, r.Body)
	}
	if got := policySetRev(t, config); got != revLC+1 {
		t.Errorf("ACTIVE -> ACTIVE no-op revision = %d, want %d", got, revLC+1)
	}
	assertV3Matches("ACTIVE->ACTIVE no-op", 1)
	if r := request(t, mux, http.MethodPatch, policySetBase+lcChildID+"/deactivate", ""); r.Code != http.StatusOK {
		t.Fatalf("nested child deactivate = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != revLC+2 {
		t.Errorf("nested child deactivate revision = %d, want %d", policySetRev(t, config), revLC+2)
	}
	assertV3Matches("nested child deactivate", 1)
	if r := request(t, mux, http.MethodPatch, policySetBase+lcRootID+"/archive", ""); r.Code != http.StatusOK {
		t.Fatalf("ACTIVE -> ARCHIVED = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != revLC+3 {
		t.Errorf("ACTIVE -> ARCHIVED revision = %d, want %d", policySetRev(t, config), revLC+3)
	}
	assertV3Matches("ACTIVE->ARCHIVED", 0)
	if r := request(t, mux, http.MethodPatch, policySetBase+lcRootID+"/activate", ""); r.Code != http.StatusOK {
		t.Fatalf("ARCHIVED -> ACTIVE = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != revLC+4 {
		t.Errorf("ARCHIVED -> ACTIVE revision = %d, want %d", policySetRev(t, config), revLC+4)
	}
	assertV3Matches("ARCHIVED->ACTIVE", 1)
	if r := request(t, mux, http.MethodDelete, policySetBase+lcRootID, ""); r.Code != http.StatusOK {
		t.Fatalf("cleanup lcRootID = %d %s", r.Code, r.Body)
	}

	// 4c. Oversized >65536-rune target on PATCH of ACTIVE migrated root with unknown combiningAlgorithm:
	// FromRegular returns ELEMENT_UNREADABLE before checkExprLengths; candidate sizing must STILL skip ToRoleForm
	// on the oversized target so MaxCollectionBytes set strictly between unrewritten and ROLE_M2M-rewritten sizes does not fire LIMIT_EXCEEDED.
	const badAlgRootID = "a6000000-0000-4000-8000-0000000000a6"
	badAlgSeedJSON := `{"policySetId":"` + badAlgRootID + `","name":"BadAlg","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"UNKNOWN_ALG","target":"true"}`
	exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('acme', '`+badAlgRootID+`', 'ACTIVE', 'DEFAULT', NULL, '`+badAlgSeedJSON+`')`)
	tidJSON, _ := tenantID("acme")
	seedBadAlgCanon, _ := model.Canonical([]byte(badAlgSeedJSON))
	seedBadAlgSz, err := policySetsSizesForSizing([][]byte{seedBadAlgCanon}, tidJSON, false)
	if err != nil {
		t.Fatalf("seed badAlg size: %v", err)
	}
	execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_policySets'`, seedBadAlgSz.v3.itemBytes)
	execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v4_policySets'`, seedBadAlgSz.v4.itemBytes)

	// Build flat DNF without parentheses using 100 distinct rewritable disjuncts so joinUniqueMatchingAST does not collapse them.
	var m2mBuf strings.Builder
	for i := range 100 {
		if i > 0 {
			m2mBuf.WriteString(" OR ")
		}
		m2mBuf.WriteString("subject.isM2M AND resource.k" + itoa(i) + " == '" + itoa(i) + "'")
	}
	m2mPart := m2mBuf.String()
	hugeM2MTarget := m2mPart + " OR '" + strings.Repeat("z", 65536-len(m2mPart)+10) + "' == 'a'"
	candSet := model.PolicySet{
		PolicySetID:        badAlgRootID,
		Name:               "BadAlg",
		Type:               "DEFAULT",
		Status:             "ACTIVE",
		CombiningAlgorithm: "UNKNOWN_ALG",
		Target:             strPtr(hugeM2MTarget),
	}
	candDoc, err := document(candSet)
	if err != nil {
		t.Fatalf("document(candSet): %v", err)
	}
	unrewrittenSz, err := policySetsSizesForSizing([][]byte{candDoc}, tidJSON, true)
	if err != nil {
		t.Fatalf("unrewritten size: %v", err)
	}
	fullSz, err := policySetsSizesForSizing([][]byte{candDoc}, tidJSON, false)
	if err != nil {
		t.Fatalf("full size: %v", err)
	}
	unrewrittenResp := v3ResponseBytes(collectionPolicySets, unrewrittenSz.v3.itemBytes, unrewrittenSz.v3.itemCount)
	fullResp := v3ResponseBytes(collectionPolicySets, fullSz.v3.itemBytes, fullSz.v3.itemCount)
	if fullResp <= unrewrittenResp+500 {
		t.Fatalf("distinct flat-DNF target did not expand under ToRoleForm: full=%d unrewritten=%d", fullResp, unrewrittenResp)
	}
	savedAlgLimits := srv.st.limits
	srv.st.limits.MaxCollectionBytes = (unrewrittenResp + fullResp) / 2
	rawTgt, _ := json.Marshal(hugeM2MTarget)
	patchBadAlg := request(t, mux, http.MethodPatch, policySetBase+badAlgRootID, `{"target":`+string(rawTgt)+`}`)
	srv.st.limits = savedAlgLimits
	if patchBadAlg.Code != http.StatusBadRequest || !strings.Contains(patchBadAlg.Body.String(), `"code":"ELEMENT_UNREADABLE"`) ||
		strings.Contains(patchBadAlg.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
		t.Errorf("PATCH oversized target on UNKNOWN_ALG root = %d %s, want 400 ELEMENT_UNREADABLE without LIMIT_EXCEEDED",
			patchBadAlg.Code, patchBadAlg.Body)
	}
	exec(t, config, `DELETE FROM policy_sets WHERE tenant = 'acme' AND id = '`+badAlgRootID+`'`)
	execV4Aware(t, config, `UPDATE collection_sizes SET item_bytes = 0, item_count = 0 WHERE form IN ('v3_policySets', 'v4_policySets')`)

	// 5. Tight tenant limits enforced on POST /policySets, POST /policySets/{id}, and PATCH /policySets/{id}.
	savedLimits := srv.st.limits
	srv.st.limits.MaxTenantElements = u2.Elements
	refusedWith(t, request(t, mux, http.MethodPost, policySetsPath, `{"name":"OverElem"}`), "LIMIT_EXCEEDED")
	refusedWith(t, request(t, mux, http.MethodPost, policySetBase+r1ID, `{"name":"OverElemChild"}`), "LIMIT_EXCEEDED")
	srv.st.limits = savedLimits
	srv.st.limits.MaxTenantBytes = u2.Bytes
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+r2ID, `{"name":"`+strings.Repeat("x", 100)+`"}`), "LIMIT_EXCEEDED")
	srv.st.limits = savedLimits

	// 5b. Tight MaxCollectionBytes (with generous tenant limits) enforced on all 4 valid ACTIVE-affecting mutations:
	// POST /policySets, POST /policySets/{id}, PATCH /policySets/{id}, and PATCH /policySets/{id}/activate.
	const (
		colActiveID   = "a7000000-0000-4000-8000-0000000000a7"
		colInactiveID = "a8000000-0000-4000-8000-0000000000a8"
		colNewRootID  = "a9000000-0000-4000-8000-0000000000a9"
		colChildID    = "aa000000-0000-4000-8000-0000000000aa"
	)
	if r := request(t, mux, http.MethodPost, policySetsPath,
		`{"policySetId":"`+colActiveID+`","name":"ColActive","status":"ACTIVE","target":"true"}`); r.Code != http.StatusOK {
		t.Fatalf("seed colActiveID = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodPost, importPath, `[{
		"policySetId":"`+colInactiveID+`","name":"ColInactive","status":"INACTIVE","target":"true",
		"policies":[{"name":"P","rules":[{"effect":"ALLOW","target":"true","condition":"true"}]}]
	}]`); r.Code != http.StatusOK {
		t.Fatalf("seed colInactiveID = %d %s", r.Code, r.Body)
	}
	assertCollectionLimitRefusal := func(name, method, path, body string, projLimit int64) {
		t.Helper()
		conn := pgtest.Connect(t, config)
		var rowsBefore int
		if err := conn.QueryRow(context.Background(), `SELECT count(*) FROM policy_sets WHERE tenant = 'acme'`).Scan(&rowsBefore); err != nil {
			t.Fatalf("%s count before: %v", name, err)
		}
		var activeDocBefore string
		if err := conn.QueryRow(context.Background(), `SELECT document::text FROM policy_sets WHERE tenant = 'acme' AND id = $1`, colActiveID).Scan(&activeDocBefore); err != nil {
			t.Fatalf("%s activeDoc before: %v", name, err)
		}
		var inactiveStatusBefore string
		if err := conn.QueryRow(context.Background(), `SELECT status FROM policy_sets WHERE tenant = 'acme' AND id = $1`, colInactiveID).Scan(&inactiveStatusBefore); err != nil {
			t.Fatalf("%s inactiveStatus before: %v", name, err)
		}
		adminBefore := adminCounters(t, config)
		colBefore := readDBCollectionSize(t, config, collectionFormV3PolicySets)
		revBefore := policySetRev(t, config)

		srv.st.limits = savedLimits
		srv.st.limits.MaxCollectionBytes = projLimit
		refusedWith(t, request(t, mux, method, path, body), "LIMIT_EXCEEDED", "LIMIT_EXCEEDED")
		srv.st.limits = savedLimits

		var rowsAfter int
		if err := conn.QueryRow(context.Background(), `SELECT count(*) FROM policy_sets WHERE tenant = 'acme'`).Scan(&rowsAfter); err != nil {
			t.Fatalf("%s count after: %v", name, err)
		}
		var activeDocAfter string
		if err := conn.QueryRow(context.Background(), `SELECT document::text FROM policy_sets WHERE tenant = 'acme' AND id = $1`, colActiveID).Scan(&activeDocAfter); err != nil {
			t.Fatalf("%s activeDoc after: %v", name, err)
		}
		var inactiveStatusAfter string
		if err := conn.QueryRow(context.Background(), `SELECT status FROM policy_sets WHERE tenant = 'acme' AND id = $1`, colInactiveID).Scan(&inactiveStatusAfter); err != nil {
			t.Fatalf("%s inactiveStatus after: %v", name, err)
		}
		if rowsAfter != rowsBefore || activeDocAfter != activeDocBefore || inactiveStatusAfter != inactiveStatusBefore ||
			adminCounters(t, config) != adminBefore || readDBCollectionSize(t, config, collectionFormV3PolicySets) != colBefore ||
			policySetRev(t, config) != revBefore {
			t.Errorf("%s: state mutated after LIMIT_EXCEEDED refusal", name)
		}
	}
	baseCol := readDBCollectionSize(t, config, collectionFormV3PolicySets)
	baseResp := v3ResponseBytes(collectionPolicySets, baseCol.itemBytes, baseCol.itemCount)
	// 1. Valid ACTIVE-root POST /policySets.
	assertCollectionLimitRefusal("POST /policySets", http.MethodPost, policySetsPath,
		`{"policySetId":"`+colNewRootID+`","name":"OverColRoot","status":"ACTIVE","target":"true"}`, baseResp+10)
	// 2. Valid child POST /policySets/{id} under ACTIVE root.
	assertCollectionLimitRefusal("POST /policySets/{id}", http.MethodPost, policySetBase+colActiveID,
		`{"policySetId":"`+colChildID+`","name":"OverColChild","status":"ACTIVE","target":"true"}`, baseResp+10)
	// 3. Valid PATCH expanding ACTIVE root.
	assertCollectionLimitRefusal("PATCH /policySets/{id}", http.MethodPatch, policySetBase+colActiveID,
		`{"name":"`+strings.Repeat("x", 120)+`"}`, baseResp+10)
	// 4. Valid INACTIVE -> ACTIVE transition.
	assertCollectionLimitRefusal("PATCH /policySets/{id}/activate", http.MethodPatch, policySetBase+colInactiveID+"/activate",
		"", baseResp+10)

	// Tight MaxTenantBytes refusals on POST child and PATCH expanding an existing root.
	{
		saved := srv.st.limits
		curBytes := adminCounters(t, config).Bytes
		srv.st.limits.MaxTenantBytes = curBytes + 10
		refusedWith(t, request(t, mux, http.MethodPost, policySetBase+colActiveID,
			`{"policySetId":"`+colChildID+`","name":"OverTenantByteChild","status":"ACTIVE","target":"true"}`), "LIMIT_EXCEEDED")
		refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+colActiveID,
			`{"name":"`+strings.Repeat("b", 120)+`"}`), "LIMIT_EXCEEDED")
		srv.st.limits = saved
	}

	// Clean up colActiveID and colInactiveID.
	if r := request(t, mux, http.MethodDelete, policySetBase+colActiveID, ""); r.Code != http.StatusOK {
		t.Fatalf("cleanup colActiveID = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodDelete, policySetBase+colInactiveID, ""); r.Code != http.StatusOK {
		t.Fatalf("cleanup colInactiveID = %d %s", r.Code, r.Body)
	}

	// 6. Top-level-first parent precedence on POST /policySets/{sharedID}:
	// when sharedID is both nested under lowerRootID and top-level, POST child selects the top-level
	// sharedID (so StoredDuplicates reports the legacy collision against lowerID, not against sharedID).
	const (
		lowerID  = "00000000-0000-4000-8000-000000000050"
		sharedID = "b0000000-0000-4000-8000-000000000050"
		appID    = "b0000000-0000-4000-8000-000000000051"
	)
	exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('acme', '`+lowerID+`', 'DRAFT', 'DEFAULT', NULL, '{"policySetId":"`+lowerID+`","name":"Lower","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policySets":[{"policySetId":"`+strings.ToUpper(sharedID)+`","name":"Nested","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}]}'),
		('acme', '`+sharedID+`', 'DRAFT', 'DEFAULT', NULL, '{"policySetId":"`+sharedID+`","name":"Top","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}')`)
	rShared := request(t, mux, http.MethodPost, policySetBase+sharedID, `{"policySetId":"`+appID+`","name":"AppendedToTop"}`)
	if rShared.Code != http.StatusBadRequest || !strings.Contains(rShared.Body.String(), `"code":"DUPLICATE_ELEMENT"`) ||
		!strings.Contains(rShared.Body.String(), "stored in the policy set "+lowerID) {
		t.Errorf("POST child under top-level/nested sharedID = %d %s, want 400 DUPLICATE_ELEMENT citing %s", rShared.Code, rShared.Body, lowerID)
	}
	// Also append a child under the non-first root r2ID to exercise parent matching beyond index 0.
	if r := request(t, mux, http.MethodPost, policySetBase+r2ID, `{"policySetId":"`+appID+`","name":"ChildOfR2"}`); r.Code != http.StatusOK {
		t.Fatalf("POST child under 2nd root r2ID = %d %s, want 200", r.Code, r.Body)
	}
}
