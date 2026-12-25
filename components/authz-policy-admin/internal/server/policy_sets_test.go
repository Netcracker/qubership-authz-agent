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

	"github.com/jackc/pgx/v5"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/validate"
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
	srv := New(poolOn(t, config), discardLog{}, "acme")
	srv.st.limits = validate.Limits{
		MaxSetDepth:       8,
		MaxExprChars:      64 << 10,
		MaxTenantElements: 50_000,
		MaxTenantBytes:    200, // deliberately tiny so stored set is over limit
		MaxTotalElements:  150_000,
		MaxTotalBytes:     200,
	}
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
