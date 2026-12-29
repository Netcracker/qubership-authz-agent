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
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

func execArgs(t *testing.T, config *pgx.ConnConfig, query string, args ...any) {
	t.Helper()
	if _, err := pgtest.Connect(t, config).Exec(context.Background(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func TestAllDomains_GetAndPutScopingRoundTripAndShape(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Empty tenant returns {}.
	rec := request(t, mux, http.MethodGet, allDomainsPath, "")
	if rec.Code != http.StatusOK || rec.Body.String() != `{}` {
		t.Fatalf("GET empty allDomains = %d %s, want 200 {}", rec.Code, rec.Body)
	}

	// Blank and invalid ?domain= query parameters return 400 with errors: [].
	for _, q := range []string{"?domain=", "?domain=%20", "?domain=a%2Fb", "?domain=" + strings.Repeat("d", 129)} {
		r := request(t, mux, http.MethodGet, allDomainsPath+q, "")
		if r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), `"errors":[]`) {
			t.Errorf("GET allDomains%s = %d %s, want 400 empty errors", q, r.Code, r.Body)
		}
	}

	// Upload policies and PIPs across domains A, B, and blank -> "default".
	const (
		ruleA = "11111111-1111-4111-8111-111111111111"
		ruleB = "22222222-2222-4222-8222-222222222222"
		ruleD = "33333333-3333-4333-8333-333333333333"
	)
	initial := `{
		"domainPolicies": [
			{"domain":"domA","component":"compA","resourceType":"Order","operation":"READ","roles":["ROLE_A"],"id":"` + ruleA + `"},
			{"domain":"domB","component":"compB","resourceType":"Invoice","operation":"WRITE","allowM2MAccess":true,"id":"` + ruleB + `"},
			{"domain":"   ","component":"compD","resourceType":"Item","operation":"GET","serviceAccounts":["svc"],"id":"` + ruleD + `"}
		],
		"domainPIPs": [
			{"domain":"domA","name":"subject.pipA","pipType":"TOKEN","claim":"a"},
			{"domain":"domB","name":"subject.pipB","pipType":"HEADER","header":"X-B"},
			{"domain":"","name":"subject.pipDef","pipType":"TOKEN","claim":"d"}
		]
	}`
	if r := request(t, mux, http.MethodPut, allDomainsPath, initial); r.Code != http.StatusOK || r.Body.Len() != 0 {
		t.Fatalf("PUT allDomains initial = %d %s, want 200 empty", r.Code, r.Body)
	}

	// Seed a DEFAULT set, a domainless PIP, and a whitespace-only-domain PIP to verify GET excludes them.
	if r := request(t, mux, http.MethodPost, policySetsPath,
		`{"policySetId":"44444444-4444-4444-8444-444444444444","name":"DefaultSet","domain":"domA"}`); r.Code != http.StatusOK {
		t.Fatalf("POST default set = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodPost, pipImportPath,
		`[{"name":"subject.domainless","pipType":"TOKEN","claim":"dl"},{"name":"subject.wsdom","pipType":"TOKEN","claim":"ws","domain":"   "}]`); r.Code != http.StatusOK {
		t.Fatalf("POST pip/import = %d %s", r.Code, r.Body)
	}

	// Seed distinct unknown keys on domA's policy set, policy, and rule to verify PUT -> GET -> PUT
	// round-trip preserves all stored IDs and all three unknown metadata levels with 0 rev bump.
	exec(t, config, `UPDATE policy_sets SET document = jsonb_set(
		jsonb_set(
			jsonb_set(document, '{customSetKey}', '"kept-set"'),
			'{policies,0,customPolKey}', '"kept-pol"'),
		'{policies,0,rules,0,customRuleKey}', '"kept-rule"')
		WHERE tenant = 'acme' AND domain = 'domA' AND type = 'SIMPLIFIED'`)
	var wantSetID, wantPolID, wantRuleID string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->>'policySetId', document->'policies'->0->>'policyId', document->'policies'->0->'rules'->0->>'ruleId'
		 FROM policy_sets WHERE tenant = 'acme' AND domain = 'domA' AND type = 'SIMPLIFIED'`).Scan(&wantSetID, &wantPolID, &wantRuleID); err != nil {
		t.Fatalf("read domA IDs before round-trip: %v", err)
	}

	// GET unfiltered verifies AllDomainsPolicy shape and excludes DEFAULT set + domainless/whitespace-domain PIPs.
	getAll := request(t, mux, http.MethodGet, allDomainsPath, "")
	if getAll.Code != http.StatusOK {
		t.Fatalf("GET allDomains = %d %s", getAll.Code, getAll.Body)
	}
	bodyStr := getAll.Body.String()
	if strings.Contains(bodyStr, "DefaultSet") || strings.Contains(bodyStr, "subject.domainless") || strings.Contains(bodyStr, "subject.wsdom") {
		t.Errorf("GET allDomains leaked excluded items: %s", bodyStr)
	}
	if strings.Contains(bodyStr, `"condition":null`) || strings.Contains(bodyStr, `"reason":null`) {
		t.Errorf("GET allDomains emitted null optional scalars: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, `"allowM2MAccess":false`) || !strings.Contains(bodyStr, `"serviceAccounts":[]`) {
		t.Errorf("GET allDomains missing boolean allowM2MAccess or [] serviceAccounts: %s", bodyStr)
	}

	// Round-trip: PUT the exact GET response back -> 200 no-op (0 rev bumps) and preserves all IDs & unknown keys!
	psRev0, pipRev0 := policySetRev(t, config), pipsRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, bodyStr); r.Code != http.StatusOK {
		t.Fatalf("PUT round-trip GET body = %d %s, want 200", r.Code, r.Body)
	}
	if policySetRev(t, config) != psRev0 || pipsRev(t, config) != pipRev0 {
		t.Errorf("round-trip PUT bumped revisions: ps %d->%d, pips %d->%d",
			psRev0, policySetRev(t, config), pipRev0, pipsRev(t, config))
	}
	var gotSetID, gotPolID, gotRuleID, keptSet, keptPol, keptRule string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->>'policySetId', document->'policies'->0->>'policyId', document->'policies'->0->'rules'->0->>'ruleId',
		        document->>'customSetKey', document->'policies'->0->>'customPolKey', document->'policies'->0->'rules'->0->>'customRuleKey'
		 FROM policy_sets WHERE tenant = 'acme' AND domain = 'domA' AND type = 'SIMPLIFIED'`).Scan(
		&gotSetID, &gotPolID, &gotRuleID, &keptSet, &keptPol, &keptRule); err != nil {
		t.Fatalf("read domA metadata after round-trip: %v", err)
	}
	if gotSetID != wantSetID || gotPolID != wantPolID || gotRuleID != wantRuleID ||
		keptSet != "kept-set" || keptPol != "kept-pol" || keptRule != "kept-rule" {
		t.Errorf("after round-trip got ids=(%s %s %s) meta=(%q %q %q), want ids=(%s %s %s) meta=(kept-set kept-pol kept-rule)",
			gotSetID, gotPolID, gotRuleID, keptSet, keptPol, keptRule, wantSetID, wantPolID, wantRuleID)
	}

	// Filtered GET ?domain=domA returns only domA policies and PIPs.
	getA := request(t, mux, http.MethodGet, allDomainsPath+"?domain=domA", "")
	if getA.Code != http.StatusOK || !strings.Contains(getA.Body.String(), ruleA) || !strings.Contains(getA.Body.String(), "subject.pipA") ||
		strings.Contains(getA.Body.String(), ruleB) || strings.Contains(getA.Body.String(), "subject.pipB") {
		t.Errorf("GET ?domain=domA = %d %s", getA.Code, getA.Body)
	}

	// Independent scoping: update domainPolicies ONLY in domA and domainPIPs ONLY in domB ->
	// domA's PIPs and domB's policies survive untouched, and both revisions bump independently when only one changes.
	psRev1, pipRev1 := policySetRev(t, config), pipsRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [{"domain":"domA","component":"compA","resourceType":"Order","operation":"PATCH","roles":["ROLE_NEW"]}],
		"domainPIPs": [{"domain":"domB","name":"subject.pipB2","pipType":"TOKEN","claim":"b2"}]
	}`); r.Code != http.StatusOK {
		t.Fatalf("PUT independent scoped = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != psRev1+1 || pipsRev(t, config) != pipRev1+1 {
		t.Errorf("revisions after combined write = (%d, %d), want (%d, %d)",
			policySetRev(t, config), pipsRev(t, config), psRev1+1, pipRev1+1)
	}
	afterScoped := request(t, mux, http.MethodGet, allDomainsPath, "").Body.String()
	if !strings.Contains(afterScoped, "subject.pipA") || !strings.Contains(afterScoped, ruleB) ||
		!strings.Contains(afterScoped, "subject.pipB2") || strings.Contains(afterScoped, "subject.pipB\"") {
		t.Errorf("independent scoping violated: %s", afterScoped)
	}

	// Policies-only write bumps only policySets revision; PIPs-only write bumps only pips revision.
	psRev2, pipRev2 := policySetRev(t, config), pipsRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPolicies":[{"domain":"domA","component":"compA","resourceType":"Order","operation":"READ","roles":["ROLE_A2"]}]}`); r.Code != http.StatusOK {
		t.Fatalf("PUT policies-only = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != psRev2+1 || pipsRev(t, config) != pipRev2 {
		t.Errorf("policies-only write bumped wrong revisions: ps %d->%d, pips %d->%d",
			psRev2, policySetRev(t, config), pipRev2, pipsRev(t, config))
	}

	// Moving a PIP between two domains both listed in domainPIPs succeeds.
	psRev3, pipRev3 := policySetRev(t, config), pipsRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPIPs": [
			{"domain":"domB","name":"subject.pipA","pipType":"TOKEN","claim":"a"},
			{"domain":"domA","name":"subject.pipB2","pipType":"TOKEN","claim":"b2"}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("PUT swap PIP domains = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != psRev3 || pipsRev(t, config) != pipRev3+1 {
		t.Errorf("PIPs-only write bumped wrong revisions: ps %d->%d, pips %d->%d",
			psRev3, policySetRev(t, config), pipRev3, pipsRev(t, config))
	}

	// Moving an explicit rule ID with stored unknown fields from domB to domA succeeds when both domains are in domainPolicies.
	exec(t, config, `UPDATE policy_sets SET document = jsonb_set(document, '{policies,0,rules,0,ruleMeta}', '"moved-meta"') WHERE tenant = 'acme' AND domain = 'domB' AND type = 'SIMPLIFIED'`)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"domA","component":"compB","resourceType":"Invoice","operation":"WRITE","allowM2MAccess":true,"id":"`+ruleB+`"},
			{"domain":"domB","component":"compB","resourceType":"Other","operation":"READ","roles":["ROLE_X"]}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("PUT move rule between domains = %d %s", r.Code, r.Body)
	}
	var movedMeta string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->'policies'->0->'rules'->0->>'ruleMeta' FROM policy_sets WHERE tenant = 'acme' AND domain = 'domA' AND type = 'SIMPLIFIED'`).Scan(&movedMeta); err != nil || movedMeta != "moved-meta" {
		t.Errorf("moved ruleMeta = %q (%v), want moved-meta", movedMeta, err)
	}
}

func TestAllDomains_JointValidationR17ConflictAndCorruptTolerance(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	mux := handlerFor(t, srv.PublicPort())

	// 1. Policy referencing PIP added in the SAME request succeeds.
	const r1 = "11111111-1111-4111-8111-111111111111"
	const r2 = "22222222-2222-4222-8222-222222222222"
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"],"condition":"subject.org == 'x'","id":"`+r1+`"},
			{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_B"],"id":"`+r2+`"}
		],
		"domainPIPs": [
			{"domain":"d1","name":"subject.org","pipType":"TOKEN","claim":"org"},
			{"domain":"d2","name":"subject.outside","pipType":"TOKEN","claim":"out"}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("PUT joint policy+PIP = %d %s", r.Code, r.Body)
	}

	// 2. 409 Conflict when incoming PIP collides with unlisted domain PIP, atomically rolling back policy changes
	// AND carrying both the conflict and independent policy errors (ADR-0112 R15).
	rec := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"],"condition":"subject.missing == 'y'"}
		],
		"domainPIPs": [
			{"domain":"d1","name":"subject.outside","pipType":"TOKEN","claim":"conflict"}
		]
	}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("PUT PIP conflict = %d %s, want 409", rec.Code, rec.Body)
	}
	var errResp refusalBody
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode 409: %v", err)
	}
	hasDup, hasMissingPIP := false, false
	for _, e := range errResp.Errors {
		if e.Code == "DUPLICATE_ELEMENT" && e.Element == "subject.outside" {
			hasDup = true
		}
		if e.Code == "PIP_NOT_DECLARED" {
			hasMissingPIP = true
		}
	}
	if !hasDup || !hasMissingPIP {
		t.Errorf("409 errors = %+v, want BOTH DUPLICATE_ELEMENT subject.outside and PIP_NOT_DECLARED", errResp.Errors)
	}
	// Verify atomic rollback: r2 still exists in d1.
	if got := request(t, mux, http.MethodGet, allDomainsPath+"?domain=d1", "").Body.String(); !strings.Contains(got, r2) {
		t.Errorf("409 did not roll back d1 policies: %s", got)
	}

	// 2b. Conflict against a domainless stored PIP (SQL domain IS NULL) returns 409 citing "without a domain"
	// and atomically rolls back both policies and PIPs.
	if r := request(t, mux, http.MethodPost, pipImportPath,
		`[{"name":"subject.domless","pipType":"TOKEN","claim":"dl"}]`); r.Code != http.StatusOK {
		t.Fatalf("seed domainless PIP = %d %s", r.Code, r.Body)
	}
	domlessConflict := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_ONLY"],"id":"`+r1+`"}
		],
		"domainPIPs": [
			{"domain":"d1","name":"subject.domless","pipType":"TOKEN","claim":"moved"}
		]
	}`)
	if domlessConflict.Code != http.StatusConflict ||
		!strings.Contains(domlessConflict.Body.String(), `"code":"DUPLICATE_ELEMENT"`) ||
		!strings.Contains(domlessConflict.Body.String(), `"element":"subject.domless"`) ||
		!strings.Contains(domlessConflict.Body.String(), "a PIP declaration with this name is stored without a domain") {
		t.Errorf("409 domainless conflict = %d %s, want 409 DUPLICATE_ELEMENT citing without a domain",
			domlessConflict.Code, domlessConflict.Body)
	}
	if got := request(t, mux, http.MethodGet, allDomainsPath+"?domain=d1", "").Body.String(); !strings.Contains(got, r2) {
		t.Errorf("domainless 409 did not roll back d1 policies: %s", got)
	}
	var domlessCol *string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT domain FROM pips WHERE tenant = 'acme' AND name = 'subject.domless'`).Scan(&domlessCol); err != nil || domlessCol != nil {
		t.Errorf("domainless PIP domain after 409 = %v (err=%v), want NULL", domlessCol, err)
	}

	// 2c. Incoming-wins conflict projection in afterPIPsMap:
	// (i) stored TOKEN in d2 overridden by conflicting incoming GENERAL in d1 -> referencing PIP fails FORMAT_INVALID;
	// (ii) stored GENERAL in d2 overridden by conflicting incoming TOKEN in d1 -> referencing PIP does NOT fail.
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPIPs": [
			{"domain":"d2","name":"subject.outside","pipType":"TOKEN","claim":"out"},
			{"domain":"d2","name":"subject.storedgen","pipType":"GENERAL","url":"http://svc/g"}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("seed d2 PIPs for conflict projection = %d %s", r.Code, r.Body)
	}
	proj1 := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPIPs": [
			{"domain":"d1","name":"subject.outside","pipType":"GENERAL","url":"http://svc/override"},
			{"domain":"d1","name":"subject.ref1","pipType":"GENERAL","url":"http://svc/ref1","requestAttributes":{"k":"${subject.outside}"}}
		]
	}`)
	if proj1.Code != http.StatusConflict || !strings.Contains(proj1.Body.String(), `"element":"subject.outside"`) ||
		!strings.Contains(proj1.Body.String(), `"element":"subject.ref1"`) || !strings.Contains(proj1.Body.String(), "got GENERAL") {
		t.Errorf("conflict projection (TOKEN->GENERAL) = %d %s, want 409 with DUPLICATE_ELEMENT + FORMAT_INVALID on subject.ref1 citing got GENERAL",
			proj1.Code, proj1.Body)
	}
	proj2 := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPIPs": [
			{"domain":"d1","name":"subject.storedgen","pipType":"TOKEN","claim":"override"},
			{"domain":"d1","name":"subject.ref2","pipType":"GENERAL","url":"http://svc/ref2","requestAttributes":{"k":"${subject.storedgen}"}}
		]
	}`)
	if proj2.Code != http.StatusConflict || !strings.Contains(proj2.Body.String(), `"element":"subject.storedgen"`) ||
		strings.Contains(proj2.Body.String(), `"element":"subject.ref2"`) {
		t.Errorf("conflict projection (GENERAL->TOKEN) = %d %s, want 409 with DUPLICATE_ELEMENT only (no spurious error on subject.ref2)",
			proj2.Code, proj2.Body)
	}

	// 2d. Migrated stored PIP with explicit "pipType": null is resolved as "GENERAL" by extractRawPIPType.
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.nullpt', 'dNull', '{"name":"subject.nullpt","pipType":null,"url":"http://svc/n"}')`)
	nullRef := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPIPs": [
			{"domain":"d1","name":"subject.refnull","pipType":"GENERAL","url":"http://svc/r","requestAttributes":{"k":"${subject.nullpt}"}}
		]
	}`)
	if nullRef.Code != http.StatusBadRequest || !strings.Contains(nullRef.Body.String(), "got GENERAL") ||
		strings.Contains(nullRef.Body.String(), "got invalid pipType") {
		t.Errorf("ref to stored pipType:null = %d %s, want 400 citing got GENERAL", nullRef.Code, nullRef.Body)
	}
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme' AND name = 'subject.nullpt'`)

	// 3. Transaction-wide R17: remove subject.org via deletePIP so r1 now references an undeclared PIP;
	// removing r2 alone succeeds (200), while removing r2 AND adding an unrelated PIP fails (400 PIP_NOT_DECLARED).
	if r := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.org", ""); r.Code != http.StatusOK {
		t.Fatalf("DELETE subject.org = %d %s", r.Code, r.Body)
	}
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"],"condition":"subject.org == 'x'","id":"`+r1+`"}
		],
		"domainPIPs": [
			{"domain":"d3","name":"subject.added","pipType":"TOKEN","claim":"added"}
		]
	}`), "PIP_NOT_DECLARED "+func() string {
		sets, _ := model.Build("d1", []model.Record{{Component: strPtr("c"), ResourceType: "R", Operation: "READ", Roles: []string{"ROLE_A"}, Condition: strPtr("subject.org == 'x'"), ID: strPtr(r1)}})
		return sets[0].PolicySetID
	}())
	// Removing r2 alone succeeds via R17!
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"],"condition":"subject.org == 'x'","id":"`+r1+`"}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("PUT R17 removal of r2 alone = %d %s, want 200", r.Code, r.Body)
	}

	// 4. Corrupt-row tolerance split independently in both directions:
	// 4a. Corrupt retained policy_sets row ONLY -> PIP-only replacement AND PIP-only R17 removal succeed
	// (retaining an invalid GENERAL PIP referencing undeclared ${subject.missing} while dropping a sibling),
	// with exact usage, v3 counters, and revisions.
	const (
		corruptSetID  = "99999999-9999-4999-8999-999999999991"
		corruptSetDoc = `{"policySetId":"99999999-9999-4999-8999-999999999991","policies":1}`
	)
	corruptSetCanon, _ := model.Canonical([]byte(corruptSetDoc))
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"dCorruptPip","name":"subject.dep","pipType":"TOKEN","claim":"dep"},
		{"domain":"dCorruptPip","name":"subject.sib","pipType":"TOKEN","claim":"sib"}
	]}`); r.Code != http.StatusOK {
		t.Fatalf("seed dCorruptPip = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"dCorruptPip","name":"subject.dep","pipType":"TOKEN","claim":"dep"},
		{"domain":"dCorruptPip","name":"subject.refbroken","pipType":"GENERAL","url":"http://svc/b","requestAttributes":{"k":"${subject.dep}"}},
		{"domain":"dCorruptPip","name":"subject.sib","pipType":"TOKEN","claim":"sib"}
	]}`); r.Code != http.StatusOK {
		t.Fatalf("seed subject.refbroken = %d %s", r.Code, r.Body)
	}
	// Deleting subject.dep while subject.refbroken references it is refused under ADR-0112 R20.
	refusedWith(t, request(t, mux, http.MethodDelete, pipDeleteBase+"subject.dep", ""), "PIP_NOT_DECLARED subject.refbroken")
	// Simulate a pre-existing broken migrated state where subject.dep is absent while subject.refbroken remains.
	var depRaw string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document::text FROM pips WHERE tenant = 'acme' AND name = 'subject.dep'`).Scan(&depRaw); err != nil {
		t.Fatalf("read subject.dep raw: %v", err)
	}
	depSize, _ := model.MeasurementBytes([]byte(depRaw))
	depV3Items, _, err := model.BuildTenantV3PIPs("acme", []model.TenantPIPInput{
		{Name: "subject.dep", Domain: "dCorruptPip", HasDomain: true, Raw: []byte(depRaw)},
	}, false)
	if err != nil || len(depV3Items) != 1 {
		t.Fatalf("size subject.dep v3: len=%d err=%v", len(depV3Items), err)
	}
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme' AND name = 'subject.dep'`)
	execArgs(t, config, `UPDATE admin_state SET source_bytes = source_bytes - $1, source_elements = source_elements - 1 WHERE id = 1`, depSize)
	execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = item_bytes - $1, item_count = item_count - 1 WHERE form = 'v3_pips'`, int64(len(depV3Items[0])))
	execArgs(t, config, `UPDATE tenant_collection_sizes SET item_bytes = item_bytes - $1, item_count = item_count - 1 WHERE tenant = 'acme' AND form = 'v3_pips'`, int64(len(depV3Items[0])))
	// Insert corrupt policy_sets row and sync admin_state counters.
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'INACTIVE', 'DEFAULT', 'untouched', $2::jsonb)`,
		corruptSetID, corruptSetDoc)
	execArgs(t, config, `UPDATE admin_state SET source_bytes = source_bytes + $1, source_elements = source_elements + 1 WHERE id = 1`, int64(len(corruptSetCanon)))

	psRev4a, pipRev4a := policySetRev(t, config), pipsRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPIPs":[{"domain":"d2","name":"subject.outside","pipType":"TOKEN","claim":"updated"}]}`); r.Code != http.StatusOK {
		t.Fatalf("PUT PIP-only replacement with corrupt policy_set = %d %s, want 200", r.Code, r.Body)
	}
	if policySetRev(t, config) != psRev4a || pipsRev(t, config) != pipRev4a+1 {
		t.Errorf("4a replacement revisions = (%d, %d), want (%d, %d)",
			policySetRev(t, config), pipsRev(t, config), psRev4a, pipRev4a+1)
	}
	// Non-R17 write while tenant exceeds MaxTenantElements fails LIMIT_EXCEEDED, whereas PIP-only R17 removal
	// (dropping subject.sib while keeping subject.refbroken unchanged) succeeds despite the corrupt policy_set and tight limit.
	savedLimits4a := srv.st.limits
	srv.st.limits.MaxTenantElements = 1
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"dCorruptPip","name":"subject.refbroken","pipType":"GENERAL","url":"http://svc/b","requestAttributes":{"k":"${subject.dep}"}},
		{"domain":"dCorruptPip","name":"subject.sib","pipType":"TOKEN","claim":"sib"},
		{"domain":"dCorruptPip","name":"subject.added2","pipType":"TOKEN","claim":"a2"}
	]}`), "LIMIT_EXCEEDED")
	// PIP-only R17 removal drops subject.sib while keeping broken subject.refbroken unchanged.
	adminBefore4a := adminCounters(t, config)
	var sibRaw string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document::text FROM pips WHERE tenant = 'acme' AND name = 'subject.sib'`).Scan(&sibRaw); err != nil {
		t.Fatalf("read subject.sib raw: %v", err)
	}
	sibCanon, _ := model.Canonical([]byte(sibRaw))
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"dCorruptPip","name":"subject.refbroken","pipType":"GENERAL","url":"http://svc/b","requestAttributes":{"k":"${subject.dep}"}}
	]}`); r.Code != http.StatusOK {
		t.Fatalf("PUT PIP-only R17 removal with corrupt policy_set = %d %s, want 200", r.Code, r.Body)
	}
	srv.st.limits = savedLimits4a
	if policySetRev(t, config) != psRev4a || pipsRev(t, config) != pipRev4a+2 {
		t.Errorf("4a R17 revisions = (%d, %d), want (%d, %d)",
			policySetRev(t, config), pipsRev(t, config), psRev4a, pipRev4a+2)
	}
	adminAfter4a := adminCounters(t, config)
	if adminAfter4a.Bytes != adminBefore4a.Bytes-int64(len(sibCanon)) || adminAfter4a.Elements != adminBefore4a.Elements-1 {
		t.Errorf("4a admin_state after R17 removal = %+v, want bytes=%d elements=%d",
			adminAfter4a, adminBefore4a.Bytes-int64(len(sibCanon)), adminBefore4a.Elements-1)
	}
	v3Pips4a := request(t, mux, http.MethodGet, "/access/v3/config/pips", "").Body.Bytes()
	colPips4a := readDBCollectionSize(t, config, collectionFormV3PIPs)
	if v3ResponseBytes(collectionPIPs, colPips4a.itemBytes, colPips4a.itemCount) != int64(len(v3Pips4a)) {
		t.Errorf("4a v3_pips collection_sizes resp=%d, want %d",
			v3ResponseBytes(collectionPIPs, colPips4a.itemBytes, colPips4a.itemCount), len(v3Pips4a))
	}
	if tsz4a, ok := readDBTenantCollectionSize(t, config, "acme", collectionFormV3PIPs); !ok || tsz4a != colPips4a {
		t.Errorf("4a tenant_collection_sizes = (%+v, %v), want %+v", tsz4a, ok, colPips4a)
	}
	// Clean up 4a corrupt policy_set and dCorruptPip.
	execArgs(t, config, `DELETE FROM policy_sets WHERE tenant = 'acme' AND id = $1`, corruptSetID)
	execArgs(t, config, `UPDATE admin_state SET source_bytes = source_bytes - $1, source_elements = source_elements - 1 WHERE id = 1`, int64(len(corruptSetCanon)))
	if r := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.refbroken", ""); r.Code != http.StatusOK {
		t.Fatalf("cleanup subject.refbroken = %d %s", r.Code, r.Body)
	}

	// 4b. Corrupt retained pips row in untouched domain ONLY -> policies-only replacement AND
	// policies-only R17 removal succeed with exact admin_state, collection_sizes, and revisions.
	const (
		r4bKeep   = "33333333-3333-4333-8333-333333333331"
		r4bDrop   = "33333333-3333-4333-8333-333333333332"
		badPipDoc = `{"name":123}`
	)
	badPipCanon, _ := model.Canonical([]byte(badPipDoc))
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPIPs": [{"domain":"d4bPip","name":"subject.temp4b","pipType":"TOKEN","claim":"t4b"}],
		"domainPolicies": [
			{"domain":"dCorruptPol","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_1"],"condition":"subject.temp4b == 'x'","id":"`+r4bKeep+`"},
			{"domain":"dCorruptPol","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_2"],"id":"`+r4bDrop+`"}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("seed dCorruptPol = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.temp4b", ""); r.Code != http.StatusOK {
		t.Fatalf("delete subject.temp4b = %d %s", r.Code, r.Body)
	}
	execArgs(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.badpip', 'untouched', $1::jsonb)`, badPipDoc)
	execArgs(t, config, `UPDATE admin_state SET source_bytes = source_bytes + $1, source_elements = source_elements + 1 WHERE id = 1`, int64(len(badPipCanon)))

	psRev4b, pipRev4b := policySetRev(t, config), pipsRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [{"domain":"d4bOther","component":"c","resourceType":"R2","operation":"READ","roles":["ROLE_OK"]}]
	}`); r.Code != http.StatusOK {
		t.Fatalf("PUT policies-only replacement with corrupt PIP = %d %s, want 200", r.Code, r.Body)
	}
	if policySetRev(t, config) != psRev4b+1 || pipsRev(t, config) != pipRev4b {
		t.Errorf("4b replacement revisions = (%d, %d), want (%d, %d)",
			policySetRev(t, config), pipsRev(t, config), psRev4b+1, pipRev4b)
	}
	adminBefore4b := adminCounters(t, config)
	var oldPolRaw string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document::text FROM policy_sets WHERE tenant = 'acme' AND domain = 'dCorruptPol' AND type = 'SIMPLIFIED'`).Scan(&oldPolRaw); err != nil {
		t.Fatalf("read dCorruptPol before R17: %v", err)
	}
	oldPolCanon, _ := model.Canonical([]byte(oldPolRaw))
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"dCorruptPol","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_1"],"condition":"subject.temp4b == 'x'","id":"`+r4bKeep+`"}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("PUT policies-only R17 removal with corrupt PIP = %d %s, want 200", r.Code, r.Body)
	}
	if policySetRev(t, config) != psRev4b+2 || pipsRev(t, config) != pipRev4b {
		t.Errorf("4b R17 revisions = (%d, %d), want (%d, %d)",
			policySetRev(t, config), pipsRev(t, config), psRev4b+2, pipRev4b)
	}
	var newPolRaw string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document::text FROM policy_sets WHERE tenant = 'acme' AND domain = 'dCorruptPol' AND type = 'SIMPLIFIED'`).Scan(&newPolRaw); err != nil {
		t.Fatalf("read dCorruptPol after R17: %v", err)
	}
	newPolCanon, _ := model.Canonical([]byte(newPolRaw))
	adminAfter4b := adminCounters(t, config)
	wantBytes4b := adminBefore4b.Bytes - int64(len(oldPolCanon)) + int64(len(newPolCanon))
	if adminAfter4b.Bytes != wantBytes4b || adminAfter4b.Elements != adminBefore4b.Elements-1 {
		t.Errorf("4b admin_state after R17 removal = %+v, want bytes=%d elements=%d",
			adminAfter4b, wantBytes4b, adminBefore4b.Elements-1)
	}
	v3Sets4b := request(t, mux, http.MethodGet, "/access/v3/config/policySets", "").Body.Bytes()
	colSets4b := readDBCollectionSize(t, config, collectionFormV3PolicySets)
	if v3ResponseBytes(collectionPolicySets, colSets4b.itemBytes, colSets4b.itemCount) != int64(len(v3Sets4b)) {
		t.Errorf("4b v3_policySets collection_sizes resp=%d, want %d",
			v3ResponseBytes(collectionPolicySets, colSets4b.itemBytes, colSets4b.itemCount), len(v3Sets4b))
	}
	// 4c. PIP replacement in another domain while subject.badpip remains stored exercises
	// putAllDomains -> planTenantPIPsV3Size(..., tolerant=true).
	adminBefore4c := adminCounters(t, config)
	var oldOutRaw string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document::text FROM pips WHERE tenant = 'acme' AND name = 'subject.outside'`).Scan(&oldOutRaw); err != nil {
		t.Fatalf("read subject.outside before 4c: %v", err)
	}
	oldOutCanon, _ := model.Canonical([]byte(oldOutRaw))
	psRev4c, pipRev4c := policySetRev(t, config), pipsRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPIPs": [{"domain":"d2","name":"subject.outside","pipType":"TOKEN","claim":"updated-under-corrupt"}]
	}`); r.Code != http.StatusOK {
		t.Fatalf("PUT PIP replacement while corrupt PIP remains stored = %d %s, want 200", r.Code, r.Body)
	}
	if policySetRev(t, config) != psRev4c || pipsRev(t, config) != pipRev4c+1 {
		t.Errorf("4c revisions = (%d, %d), want (%d, %d)",
			policySetRev(t, config), pipsRev(t, config), psRev4c, pipRev4c+1)
	}
	var newOutRaw string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document::text FROM pips WHERE tenant = 'acme' AND name = 'subject.outside'`).Scan(&newOutRaw); err != nil {
		t.Fatalf("read subject.outside after 4c: %v", err)
	}
	newOutCanon, _ := model.Canonical([]byte(newOutRaw))
	adminAfter4c := adminCounters(t, config)
	if wantB := adminBefore4c.Bytes - int64(len(oldOutCanon)) + int64(len(newOutCanon)); adminAfter4c.Bytes != wantB || adminAfter4c.Elements != adminBefore4c.Elements {
		t.Errorf("4c admin_state = %+v, want bytes=%d elements=%d", adminAfter4c, wantB, adminBefore4c.Elements)
	}
	// While subject.badpip is stored, GET /access/v3/config/pips returns 500 (tolerant=false),
	// while collection_sizes and tenant_collection_sizes match the healthy PIPs' exact v3 bytes.
	if v3Err := request(t, mux, http.MethodGet, "/access/v3/config/pips", ""); v3Err.Code != http.StatusInternalServerError {
		t.Errorf("GET v3 pips with corrupt PIP stored = %d, want 500", v3Err.Code)
	}
	colPips4c := readDBCollectionSize(t, config, collectionFormV3PIPs)
	if tsz4c, ok := readDBTenantCollectionSize(t, config, "acme", collectionFormV3PIPs); !ok || tsz4c != colPips4c {
		t.Errorf("4c tenant_collection_sizes = (%+v, %v), want %+v", tsz4c, ok, colPips4c)
	}
	// Clean up 4b corrupt PIP row and restore admin_state; then verify live v3 pips parity to the exact byte.
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme' AND name = 'subject.badpip'`)
	execArgs(t, config, `UPDATE admin_state SET source_bytes = source_bytes - $1, source_elements = source_elements - 1 WHERE id = 1`, int64(len(badPipCanon)))
	v3Pips4c := request(t, mux, http.MethodGet, "/access/v3/config/pips", "")
	if v3Pips4c.Code != http.StatusOK {
		t.Fatalf("GET v3 pips after deleting subject.badpip = %d %s, want 200", v3Pips4c.Code, v3Pips4c.Body)
	}
	if got := v3ResponseBytes(collectionPIPs, colPips4c.itemBytes, colPips4c.itemCount); got != int64(v3Pips4c.Body.Len()) {
		t.Errorf("4c collection_sizes respBytes = %d, want exact %d", got, v3Pips4c.Body.Len())
	}

	// Explicit blank pipType is refused even in a genuinely removal-only write (ADR-0112 R7):
	// seed a migrated PIP with pipType:"" and a sibling PIP in dBlank, then resubmit the blank PIP unchanged
	// while dropping the sibling -> 400 FORMAT_INVALID and sibling is NOT deleted.
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
		('acme', 'subject.blankpt', 'dBlank', '{"cacheable":true,"claim":"b","domain":"dBlank","name":"subject.blankpt","pipType":"","type":"UUID"}'),
		('acme', 'subject.blanksib', 'dBlank', '{"cacheable":false,"claim":"s","domain":"dBlank","name":"subject.blanksib","pipType":"TOKEN","type":"UUID"}')`)
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPIPs":[{"domain":"dBlank","name":"subject.blankpt","pipType":"","claim":"b","cacheable":true,"type":"UUID"}]}`),
		"FORMAT_INVALID subject.blankpt")
	var sibCount int
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT count(*) FROM pips WHERE tenant = 'acme' AND name = 'subject.blanksib'`).Scan(&sibCount); err != nil || sibCount != 1 {
		t.Errorf("sibling PIP deleted after refused blank-pipType removal-only upload: count=%d (err=%v), want 1", sibCount, err)
	}
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme' AND domain = 'dBlank'`)

	// 5. Migrated PIP with stale/omitted JSON name or omitted JSON domain resolves identity from SQL columns,
	// and a whitespace-only SQL domain PIP is excluded from unfiltered GET allDomains.
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
		('acme', 'subject.real', 'dSqlName', '{"cacheable":false,"claim":"r","legacyMeta":"keep-real","name":"subject.stale","pipType":"TOKEN","type":"UUID"}'),
		('acme', 'subject.blank_dom', '   ', '{"cacheable":false,"claim":"b","name":"subject.blank_dom","pipType":"TOKEN","type":"UUID"}')`)
	getSqlName := request(t, mux, http.MethodGet, allDomainsPath+"?domain=dSqlName", "")
	if getSqlName.Code != http.StatusOK || !strings.Contains(getSqlName.Body.String(), `"name":"subject.real"`) ||
		!strings.Contains(getSqlName.Body.String(), `"domain":"dSqlName"`) ||
		strings.Contains(getSqlName.Body.String(), `"name":"subject.stale"`) {
		t.Errorf("GET allDomains?domain=dSqlName = %d %s, want SQL name subject.real and SQL domain dSqlName", getSqlName.Code, getSqlName.Body)
	}
	getUnfilteredBlankDom := request(t, mux, http.MethodGet, allDomainsPath, "")
	if getUnfilteredBlankDom.Code != http.StatusOK || strings.Contains(getUnfilteredBlankDom.Body.String(), `"subject.blank_dom"`) {
		t.Errorf("GET allDomains (unfiltered) = %d %s, want whitespace-domain PIP excluded", getUnfilteredBlankDom.Code, getUnfilteredBlankDom.Body)
	}
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme' AND name = 'subject.blank_dom'`)
	// Retaining dSqlName untouched while uploading new PIPs in ANOTHER domain dOther must export
	// ONE subject.real, ONE subject.stale, and ONE subject.stale2 in v3 pips (never two subject.stale entries).
	// Uploading subject.real in dOther must conflict (409) with the exact conflict message, code, element, and text.
	conflictRec := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"dOther","name":"subject.real","pipType":"TOKEN","claim":"collide"}
	]}`)
	wantConflict := `{"message":"PIP declaration conflicts with another domain","errors":[{"code":"DUPLICATE_ELEMENT","text":"a PIP declaration with this name is stored in the domain \"dSqlName\"","element":"subject.real"}]}`
	if conflictRec.Code != http.StatusConflict || strings.TrimSpace(conflictRec.Body.String()) != wantConflict {
		t.Errorf("PUT colliding PIP across domains = %d %s, want 409 %s", conflictRec.Code, conflictRec.Body, wantConflict)
	}
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"dOther","name":"subject.stale","pipType":"TOKEN","claim":"other-stale"},
		{"domain":"dOther","name":"subject.stale2","pipType":"TOKEN","claim":"other-stale2"}
	]}`); r.Code != http.StatusOK {
		t.Fatalf("PUT dOther subject.stale while retaining dSqlName = %d %s, want 200", r.Code, r.Body)
	}
	v3RetainedPIPs := request(t, mux, http.MethodGet, "/access/v3/config/pips", "")
	if v3RetainedPIPs.Code != http.StatusOK ||
		strings.Count(v3RetainedPIPs.Body.String(), `"name":"subject.real"`) != 1 ||
		strings.Count(v3RetainedPIPs.Body.String(), `"name":"subject.stale"`) != 1 ||
		strings.Count(v3RetainedPIPs.Body.String(), `"name":"subject.stale2"`) != 1 {
		t.Errorf("v3 pips after retaining stale-JSON subject.real = %d %s, want 1 each of subject.real, subject.stale, subject.stale2",
			v3RetainedPIPs.Code, v3RetainedPIPs.Body)
	}
	// Clean up dOther before testing replacement of dSqlName itself.
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme' AND domain = 'dOther'`)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"dSqlName","name":"subject.real","pipType":"TOKEN","claim":"r2"},
		{"domain":"dSqlName","name":"subject.stale","pipType":"TOKEN","claim":"s2"}
	]}`); r.Code != http.StatusOK {
		t.Fatalf("PUT dSqlName = %d %s, want 200", r.Code, r.Body)
	}
	var realMeta, staleMeta *string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->>'legacyMeta' FROM pips WHERE tenant = 'acme' AND name = 'subject.real'`).Scan(&realMeta); err != nil || realMeta == nil || *realMeta != "keep-real" {
		t.Errorf("subject.real legacyMeta = %v (err=%v), want keep-real", realMeta, err)
	}
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->>'legacyMeta' FROM pips WHERE tenant = 'acme' AND name = 'subject.stale'`).Scan(&staleMeta); err != nil || staleMeta != nil {
		t.Errorf("subject.stale legacyMeta = %v (err=%v), want nil (must not steal subject.real unknown fields)", staleMeta, err)
	}
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme' AND domain = 'dSqlName'`)
}

func TestAllDomains_RepeatableReadBudgetsAndMigratedEdgeCases(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	mux := handlerFor(t, srv.PublicPort())

	// Seed d1 policy + PIP.
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_OLD"],"id":"11111111-1111-4111-8111-111111111111"}],
		"domainPIPs": [{"domain":"d1","name":"subject.p","pipType":"TOKEN","claim":"old"}]
	}`); r.Code != http.StatusOK {
		t.Fatalf("seed d1 = %d %s", r.Code, r.Body)
	}

	// 1. Deterministic REPEATABLE READ snapshot test via afterReadSets hook.
	srv.st.afterReadSets = func() {
		srv.st.afterReadSets = nil
		r := request(t, mux, http.MethodPut, allDomainsPath, `{
			"domainPolicies": [{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_NEW"],"id":"11111111-1111-4111-8111-111111111111"}],
			"domainPIPs": [{"domain":"d1","name":"subject.p","pipType":"TOKEN","claim":"new"}]
		}`)
		if r.Code != http.StatusOK {
			t.Errorf("concurrent PUT during GET = %d %s", r.Code, r.Body)
		}
	}
	snapRec := request(t, mux, http.MethodGet, allDomainsPath+"?domain=d1", "")
	if snapRec.Code != http.StatusOK {
		t.Fatalf("GET during concurrent PUT = %d %s", snapRec.Code, snapRec.Body)
	}
	if !strings.Contains(snapRec.Body.String(), "ROLE_OLD") || !strings.Contains(snapRec.Body.String(), `"claim":"old"`) {
		t.Errorf("REPEATABLE READ snapshot mixed old/new state: %s", snapRec.Body)
	}

	// 2. Restore work budget and export size budget -> 500.
	srv.allDomainsRestoreWorkBudget = 10
	if r := request(t, mux, http.MethodGet, allDomainsPath, ""); r.Code != http.StatusInternalServerError {
		t.Errorf("GET exceeding restore work budget = %d, want 500", r.Code)
	}
	srv.allDomainsRestoreWorkBudget = maxAllDomainsRestoreWorkBytes
	srv.allDomainsExportBudget = 20
	if r := request(t, mux, http.MethodGet, allDomainsPath, ""); r.Code != http.StatusInternalServerError {
		t.Errorf("GET exceeding export size budget = %d, want 500", r.Code)
	}
	srv.allDomainsExportBudget = maxAllDomainsExportBytes

	// 3. Sparse migrated SIMPLIFIED row (SQL domain, JSON "domain" key actually omitted) + uppercase rule UUID GET -> PUT.
	const upperRule = "aaaaaaaa-1111-4111-8111-111111111111"
	built, bErrs := model.Build("sparseDom", []model.Record{{Component: strPtr("c"), ResourceType: "R", Operation: "READ", Roles: []string{"ROLE_S"}, ID: strPtr(upperRule)}})
	if len(bErrs) > 0 {
		t.Fatalf("Build sparseDom: %+v", bErrs)
	}
	built[0].Policies[0].Rules[0].RuleID = strings.ToUpper(upperRule)
	rawDoc, _ := encode(built[0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'sparseDom', $2::jsonb - 'domain')`,
		built[0].PolicySetID, string(rawDoc))
	var hasDomainKey bool
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document ? 'domain' FROM policy_sets WHERE tenant = 'acme' AND id = $1`, built[0].PolicySetID).Scan(&hasDomainKey); err != nil || hasDomainKey {
		t.Fatalf("sparseDom fixture still has JSON domain key: has=%v err=%v", hasDomainKey, err)
	}

	getSparse := request(t, mux, http.MethodGet, allDomainsPath+"?domain=sparseDom", "")
	if getSparse.Code != http.StatusOK || !strings.Contains(getSparse.Body.String(), `"domain":"sparseDom"`) ||
		!strings.Contains(getSparse.Body.String(), `"id":"`+upperRule+`"`) {
		t.Fatalf("GET sparseDom = %d %s, want domain sparseDom + lowercase %s", getSparse.Code, getSparse.Body, upperRule)
	}
	getUnfiltered := request(t, mux, http.MethodGet, allDomainsPath, "")
	if getUnfiltered.Code != http.StatusOK || !strings.Contains(getUnfiltered.Body.String(), `"domain":"sparseDom"`) ||
		!strings.Contains(getUnfiltered.Body.String(), `"id":"`+upperRule+`"`) {
		t.Fatalf("GET unfiltered allDomains = %d %s, want domain sparseDom + lowercase %s", getUnfiltered.Code, getUnfiltered.Body, upperRule)
	}
	// First PUT normalizes uppercase UUID and omitted JSON domain (1 rev bump); second PUT is a 0-rev no-op.
	rev0 := policySetRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, getSparse.Body.String()); r.Code != http.StatusOK {
		t.Fatalf("PUT 1 sparseDom = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != rev0+1 {
		t.Errorf("PUT 1 sparseDom rev = %d, want %d", policySetRev(t, config), rev0+1)
	}
	if r := request(t, mux, http.MethodPut, allDomainsPath, getSparse.Body.String()); r.Code != http.StatusOK {
		t.Fatalf("PUT 2 sparseDom = %d %s", r.Code, r.Body)
	}
	if policySetRev(t, config) != rev0+1 {
		t.Errorf("PUT 2 sparseDom rev = %d, want %d (no-op)", policySetRev(t, config), rev0+1)
	}

	// 3b. Migrated ACTIVE SIMPLIFIED row with SQL id A whose JSON document is byte-identical to derived root B:
	// PUT allDomains must NOT treat this as a no-op; it must replace SQL row A with B and bump revision.
	const (
		wrongSQLID  = "11111111-aaaa-4aaa-8aaa-111111111111"
		sameValRule = "22222222-aaaa-4aaa-8aaa-222222222222"
	)
	derivedSets, dErrs := model.Build("idFixDom", []model.Record{{
		Component: strPtr("c"), ResourceType: "IdFix", Operation: "READ", Roles: []string{"ROLE_F"}, ID: strPtr(sameValRule),
	}})
	if len(dErrs) > 0 {
		t.Fatalf("Build idFixDom: %+v", dErrs)
	}
	derivedID_B := derivedSets[0].PolicySetID
	derivedDoc, _ := document(derivedSets[0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'idFixDom', $2::jsonb)`,
		wrongSQLID, string(derivedDoc))
	idFixPayload := `{"domainPolicies":[{"domain":"idFixDom","component":"c","resourceType":"IdFix","operation":"READ","roles":["ROLE_F"],"id":"` + sameValRule + `"}]}`
	revIdFix := policySetRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, idFixPayload); r.Code != http.StatusOK {
		t.Fatalf("PUT idFixDom = %d %s, want 200", r.Code, r.Body)
	}
	if policySetRev(t, config) != revIdFix+1 {
		t.Errorf("PUT idFixDom rev = %d, want %d (SQL id mismatch must not be no-op)", policySetRev(t, config), revIdFix+1)
	}
	if getB := request(t, mux, http.MethodGet, policySetBase+derivedID_B, ""); getB.Code != http.StatusOK {
		t.Errorf("GET derived root B after idFixDom PUT = %d %s, want 200", getB.Code, getB.Body)
	}
	if getA := request(t, mux, http.MethodGet, policySetBase+wrongSQLID, ""); getA.Code != http.StatusNotFound {
		t.Errorf("GET stale SQL id A after idFixDom PUT = %d %s, want 404", getA.Code, getA.Body)
	}
	// Second identical PUT is now a 0-rev no-op.
	if r := request(t, mux, http.MethodPut, allDomainsPath, idFixPayload); r.Code != http.StatusOK || policySetRev(t, config) != revIdFix+1 {
		t.Errorf("PUT 2 idFixDom = %d rev=%d, want 200 rev=%d", r.Code, policySetRev(t, config), revIdFix+1)
	}

	// 3c. Migrated ACTIVE SIMPLIFIED row with SQL domain 'domSql' and stale JSON domain 'domStale':
	// GET ?domain=domSql exports "domain":"domSql", GET ?domain=domStale omits it, GET->PUT round-trip
	// succeeds without DUPLICATE_ELEMENT (normalizing JSON domain), and R17 removal on domSql succeeds.
	const (
		domSqlRule1 = "33333333-aaaa-4aaa-8aaa-333333333331"
		domSqlRule2 = "33333333-aaaa-4aaa-8aaa-333333333332"
	)
	domSqlSets, dsErrs := model.Build("domSql", []model.Record{
		{Component: strPtr("c"), ResourceType: "DomFix", Operation: "READ", Roles: []string{"ROLE_1"}, Condition: strPtr("subject.undeclared_dom == 'x'"), ID: strPtr(domSqlRule1)},
		{Component: strPtr("c"), ResourceType: "DomFix", Operation: "READ", Roles: []string{"ROLE_2"}, ID: strPtr(domSqlRule2)},
	})
	if len(dsErrs) > 0 {
		t.Fatalf("Build domSql: %+v", dsErrs)
	}
	domSqlSets[0].Domain = strPtr("domStale") // stale JSON domain disagreeing with SQL domain 'domSql'
	staleDomDoc, _ := document(domSqlSets[0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'domSql', $2::jsonb)`,
		domSqlSets[0].PolicySetID, string(staleDomDoc))

	getDomSql := request(t, mux, http.MethodGet, allDomainsPath+"?domain=domSql", "")
	if getDomSql.Code != http.StatusOK || !strings.Contains(getDomSql.Body.String(), `"domain":"domSql"`) ||
		strings.Contains(getDomSql.Body.String(), `"domain":"domStale"`) {
		t.Fatalf("GET ?domain=domSql = %d %s, want SQL domain domSql", getDomSql.Code, getDomSql.Body)
	}
	getDomStale := request(t, mux, http.MethodGet, allDomainsPath+"?domain=domStale", "")
	if getDomStale.Code != http.StatusOK || strings.Contains(getDomStale.Body.String(), domSqlRule1) {
		t.Errorf("GET ?domain=domStale leaked domSql row: %d %s", getDomStale.Code, getDomStale.Body)
	}
	// R17 removal dropping domSqlRule2 while keeping broken domSqlRule1 (referencing undeclared PIP) succeeds!
	revDomSql := policySetRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPolicies":[
		{"domain":"domSql","component":"c","resourceType":"DomFix","operation":"READ","roles":["ROLE_1"],"condition":"subject.undeclared_dom == 'x'","id":"`+domSqlRule1+`"}
	]}`); r.Code != http.StatusOK {
		t.Fatalf("R17 removal on mismatched SQL/JSON domain = %d %s, want 200", r.Code, r.Body)
	}
	if policySetRev(t, config) != revDomSql+1 {
		t.Errorf("R17 domSql rev = %d, want %d", policySetRev(t, config), revDomSql+1)
	}
	var persistedDom string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->>'domain' FROM policy_sets WHERE tenant = 'acme' AND id = $1`, domSqlSets[0].PolicySetID).Scan(&persistedDom); err != nil || persistedDom != "domSql" {
		t.Errorf("domSql JSON domain after R17 = %q (%v), want domSql", persistedDom, err)
	}
	// Round-trip GET -> PUT on domSql now succeeds with 0 rev bump (no DUPLICATE_ELEMENT).
	getDomSqlAfter := request(t, mux, http.MethodGet, allDomainsPath+"?domain=domSql", "")
	if r := request(t, mux, http.MethodPut, allDomainsPath, getDomSqlAfter.Body.String()); r.Code != http.StatusOK || policySetRev(t, config) != revDomSql+1 {
		t.Errorf("round-trip PUT domSql = %d %s rev=%d, want 200 rev=%d", r.Code, r.Body, policySetRev(t, config), revDomSql+1)
	}

	// 3d. Swapped SQL domain columns across two domains in one PUT allDomains:
	// both rows have matching SQL id and byte-identical canonical JSON, differing ONLY in SQL domain;
	// sameValues must NOT treat this as a no-op, so SQL domain columns are repaired on PUT 1 and no-op on PUT 2.
	const (
		swapRuleA = "44444444-aaaa-4aaa-8aaa-444444444441"
		swapRuleB = "44444444-aaaa-4aaa-8aaa-444444444442"
	)
	swapSetsA, saErrs := model.Build("domSwapA", []model.Record{{Component: strPtr("c"), ResourceType: "SwapA", Operation: "READ", Roles: []string{"ROLE_SA"}, ID: strPtr(swapRuleA)}})
	swapSetsB, sbErrs := model.Build("domSwapB", []model.Record{{Component: strPtr("c"), ResourceType: "SwapB", Operation: "READ", Roles: []string{"ROLE_SB"}, ID: strPtr(swapRuleB)}})
	if len(saErrs) > 0 || len(sbErrs) > 0 {
		t.Fatalf("Build swap domains: %+v %+v", saErrs, sbErrs)
	}
	swapDocA, _ := document(swapSetsA[0])
	swapDocB, _ := document(swapSetsB[0])
	// Deliberately swap SQL domain columns while keeping exact derived SQL id and exact canonical JSON!
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'domSwapB', $2::jsonb),
		('acme', $3, 'ACTIVE', 'SIMPLIFIED', 'domSwapA', $4::jsonb)`,
		swapSetsA[0].PolicySetID, string(swapDocA), swapSetsB[0].PolicySetID, string(swapDocB))
	swapPayload := `{"domainPolicies":[
		{"domain":"domSwapA","component":"c","resourceType":"SwapA","operation":"READ","roles":["ROLE_SA"],"id":"` + swapRuleA + `"},
		{"domain":"domSwapB","component":"c","resourceType":"SwapB","operation":"READ","roles":["ROLE_SB"],"id":"` + swapRuleB + `"}
	]}`
	revSwap := policySetRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, swapPayload); r.Code != http.StatusOK {
		t.Fatalf("PUT 1 swapped SQL domains = %d %s, want 200", r.Code, r.Body)
	}
	if policySetRev(t, config) != revSwap+1 {
		t.Errorf("PUT 1 swapped SQL domains rev = %d, want %d (must not be no-op)", policySetRev(t, config), revSwap+1)
	}
	var sqlDomA, sqlDomB string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT domain FROM policy_sets WHERE tenant = 'acme' AND id = $1`, swapSetsA[0].PolicySetID).Scan(&sqlDomA); err != nil || sqlDomA != "domSwapA" {
		t.Errorf("swapSetsA SQL domain = %q (%v), want domSwapA", sqlDomA, err)
	}
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT domain FROM policy_sets WHERE tenant = 'acme' AND id = $1`, swapSetsB[0].PolicySetID).Scan(&sqlDomB); err != nil || sqlDomB != "domSwapB" {
		t.Errorf("swapSetsB SQL domain = %q (%v), want domSwapB", sqlDomB, err)
	}
	if r := request(t, mux, http.MethodPut, allDomainsPath, swapPayload); r.Code != http.StatusOK || policySetRev(t, config) != revSwap+1 {
		t.Errorf("PUT 2 swapped SQL domains = %d rev=%d, want 200 rev=%d (no-op)", r.Code, policySetRev(t, config), revSwap+1)
	}

	// 3e. Swapped SQL domains where one root has an invalid rule referencing an undeclared PIP:
	// writtenSets MUST include the SQL-domain-changed root so validate.PolicySets refuses with 400 PIP_NOT_DECLARED.
	const (
		swapBadRuleA = "55555555-aaaa-4aaa-8aaa-555555555551"
		swapBadRuleB = "55555555-aaaa-4aaa-8aaa-555555555552"
	)
	swapBadA, _ := model.Build("domBadSwapA", []model.Record{{
		Component: strPtr("c"), ResourceType: "BadSwapA", Operation: "READ", Roles: []string{"ROLE_A"},
		Condition: strPtr("subject.undeclared_swap == 'x'"), ID: strPtr(swapBadRuleA),
	}})
	swapBadB, _ := model.Build("domBadSwapB", []model.Record{{
		Component: strPtr("c"), ResourceType: "BadSwapB", Operation: "READ", Roles: []string{"ROLE_B"}, ID: strPtr(swapBadRuleB),
	}})
	swapBadDocA, _ := document(swapBadA[0])
	swapBadDocB, _ := document(swapBadB[0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'domBadSwapB', $2::jsonb),
		('acme', $3, 'ACTIVE', 'SIMPLIFIED', 'domBadSwapA', $4::jsonb)`,
		swapBadA[0].PolicySetID, string(swapBadDocA), swapBadB[0].PolicySetID, string(swapBadDocB))
	revBadSwap := policySetRev(t, config)
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath, `{"domainPolicies":[
		{"domain":"domBadSwapA","component":"c","resourceType":"BadSwapA","operation":"READ","roles":["ROLE_A"],"condition":"subject.undeclared_swap == 'x'","id":"`+swapBadRuleA+`"},
		{"domain":"domBadSwapB","component":"c","resourceType":"BadSwapB","operation":"READ","roles":["ROLE_B"],"id":"`+swapBadRuleB+`"}
	]}`), "PIP_NOT_DECLARED "+swapBadA[0].PolicySetID)
	if policySetRev(t, config) != revBadSwap {
		t.Errorf("refused swapped-domain PUT bumped revision: %d vs %d", policySetRev(t, config), revBadSwap)
	}
	var rolledBackDom string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT domain FROM policy_sets WHERE tenant = 'acme' AND id = $1`, swapBadA[0].PolicySetID).Scan(&rolledBackDom); err != nil || rolledBackDom != "domBadSwapB" {
		t.Errorf("swapBadA SQL domain after refused PUT = %q (%v), want unchanged domBadSwapB", rolledBackDom, err)
	}

	// 4. Request-body duplicates are always refused under ADR-0112 R4 Clause 1 / R17,
	// whereas dropping a duplicate so the request body has unique IDs succeeds via R17
	// and preserves Unknown fields on retained elements.
	const dupRule = "bbbbbbbb-1111-4111-8111-111111111111"
	const dropRule = "cccccccc-1111-4111-8111-111111111111"
	rec1 := model.Record{Component: strPtr("c"), ResourceType: "Dup", Operation: "READ", Roles: []string{"ROLE_1"}, ID: strPtr(dupRule)}
	rec2 := model.Record{Component: strPtr("c"), ResourceType: "Dup", Operation: "READ", Roles: []string{"ROLE_2"}, ID: strPtr(dupRule)}
	rec3 := model.Record{Component: strPtr("c"), ResourceType: "Dup", Operation: "READ", Roles: []string{"ROLE_3"}, ID: strPtr(dropRule)}
	dupSets, _, _ := model.BuildAllDomains([]model.DomainRecord{{Domain: "dupDom", Record: rec1}, {Domain: "dupDom", Record: rec2}, {Domain: "dupDom", Record: rec3}})
	dupSets["dupDom"][0].Policies[0].Rules[0].Unknown = map[string]json.RawMessage{"u": json.RawMessage(`"r1"`)}
	dupSets["dupDom"][0].Policies[0].Rules[1].Unknown = map[string]json.RawMessage{"u": json.RawMessage(`"r2"`)}
	dupRaw, _ := document(dupSets["dupDom"][0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'dupDom', $2::jsonb)`,
		dupSets["dupDom"][0].PolicySetID, string(dupRaw))

	// Re-uploading a body with duplicate rule IDs is refused (ADR-0112 R4 Clause 1, R17) and leaves revision unchanged.
	revDup := policySetRev(t, config)
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath, `{"domainPolicies":[
		{"domain":"dupDom","component":"c","resourceType":"Dup","operation":"READ","roles":["ROLE_1"],"id":"`+dupRule+`"},
		{"domain":"dupDom","component":"c","resourceType":"Dup","operation":"READ","roles":["ROLE_2"],"id":"`+dupRule+`"},
		{"domain":"dupDom","component":"c","resourceType":"Dup","operation":"READ","roles":["ROLE_3"],"id":"`+dropRule+`"}
	]}`), "DUPLICATE_ELEMENT "+dupRule)
	if policySetRev(t, config) != revDup {
		t.Errorf("refused duplicate re-upload changed rev %d -> %d", revDup, policySetRev(t, config))
	}
	// Duplicate in body alongside a new PIP refuses and atomically rolls back BOTH collections.
	dupPlusPIP := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"dupDom","component":"c","resourceType":"Dup","operation":"READ","roles":["ROLE_1"],"id":"`+dupRule+`"},
			{"domain":"dupDom","component":"c","resourceType":"Dup","operation":"READ","roles":["ROLE_2"],"id":"`+dupRule+`"}
		],
		"domainPIPs": [
			{"domain":"dupPipDom","name":"subject.addedWithDup","pipType":"TOKEN","claim":"x"}
		]
	}`)
	if dupPlusPIP.Code != http.StatusBadRequest || !strings.Contains(dupPlusPIP.Body.String(), `"code":"DUPLICATE_ELEMENT"`) ||
		!strings.Contains(dupPlusPIP.Body.String(), dupRule) {
		t.Errorf("removal of rec3 + new PIP = %d %s, want 400 DUPLICATE_ELEMENT for %s", dupPlusPIP.Code, dupPlusPIP.Body, dupRule)
	}
	if got := request(t, mux, http.MethodGet, allDomainsPath+"?domain=dupDom", "").Body.String(); !strings.Contains(got, dropRule) {
		t.Errorf("failed dup+PIP write did not roll back dupDom policies (missing %s): %s", dropRule, got)
	}
	var addedDupPIPs int
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT count(*) FROM pips WHERE tenant = 'acme' AND name = 'subject.addedWithDup'`).Scan(&addedDupPIPs); err != nil || addedDupPIPs != 0 {
		t.Errorf("failed dup+PIP write left %d PIP rows (err=%v), want 0", addedDupPIPs, err)
	}
	// Dropping both rec2 and rec3 leaves a body with unique IDs -> succeeds via R17 and preserves Unknown on rec1!
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPolicies":[
		{"domain":"dupDom","component":"c","resourceType":"Dup","operation":"READ","roles":["ROLE_1"],"id":"`+dupRule+`"}
	]}`); r.Code != http.StatusOK {
		t.Fatalf("R17 removal leaving unique rule ID = %d %s", r.Code, r.Body)
	}
	var u0 string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->'policies'->0->'rules'->0->>'u'
		 FROM policy_sets WHERE tenant = 'acme' AND domain = 'dupDom'`).Scan(&u0); err != nil || u0 != "r1" {
		t.Errorf("retained rule Unknown = (%q, err=%v), want r1", u0, err)
	}

	// 4b. Genuinely sparse migrated ACTIVE SIMPLIFIED root (omitting JSON "status" and "domain",
	// uppercase hex UUIDs, distinct rule IDs with Unknown fields): first PUT normalizes stored JSON
	// (+1 rev bump) while preserving both Unknown maps; second PUT is a 0-rev byte-identical no-op.
	const (
		sparseRule1 = "ba000000-1111-4111-8111-1111111111ab"
		sparseRule2 = "ba000000-2222-4222-8222-2222222222ab"
	)
	sd1 := model.Record{Component: strPtr("c"), ResourceType: "SparseDup", Operation: "READ", Roles: []string{"ROLE_S1"}, ID: strPtr(sparseRule1)}
	sd2 := model.Record{Component: strPtr("c"), ResourceType: "SparseDup", Operation: "READ", Roles: []string{"ROLE_S2"}, ID: strPtr(sparseRule2)}
	sdBuilt, _, _ := model.BuildAllDomains([]model.DomainRecord{{Domain: "sparseDupDom", Record: sd1}, {Domain: "sparseDupDom", Record: sd2}})
	sdSet := sdBuilt["sparseDupDom"][0]
	sdRaw := `{"policySetId":"` + strings.ToUpper(sdSet.PolicySetID) + `","name":` + mustJSONStr(t, sdSet.Name) +
		`,"type":"SIMPLIFIED","component":"c","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":` + mustJSONStr(t, *sdSet.Target) +
		`,"policies":[{"policyId":"` + strings.ToUpper(sdSet.Policies[0].PolicyID) + `","name":` + mustJSONStr(t, sdSet.Policies[0].Name) +
		`,"combiningAlgorithm":"DENY_UNLESS_PERMIT","target":` + mustJSONStr(t, *sdSet.Policies[0].Target) + `,"rules":[` +
		`{"ruleId":"` + strings.ToUpper(sparseRule1) + `","ruleType":"DEFAULT","effect":"ALLOW","target":` + mustJSONStr(t, *sdSet.Policies[0].Rules[0].Target) + `,"condition":"true","u":"s1"},` +
		`{"ruleId":"` + strings.ToUpper(sparseRule2) + `","ruleType":"DEFAULT","effect":"ALLOW","target":` + mustJSONStr(t, *sdSet.Policies[0].Rules[1].Target) + `,"condition":"true","u":"s2"}` +
		`]}]}`
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'sparseDupDom', $2::jsonb)`,
		sdSet.PolicySetID, sdRaw)
	sparseBody := `{"domainPolicies":[` +
		`{"domain":"sparseDupDom","component":"c","resourceType":"SparseDup","operation":"READ","roles":["ROLE_S1"],"id":"` + sparseRule1 + `"},` +
		`{"domain":"sparseDupDom","component":"c","resourceType":"SparseDup","operation":"READ","roles":["ROLE_S2"],"id":"` + sparseRule2 + `"}` +
		`]}`
	revSD := policySetRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, sparseBody); r.Code != http.StatusOK {
		t.Fatalf("first PUT sparse migrated root = %d %s, want 200", r.Code, r.Body)
	}
	if policySetRev(t, config) != revSD+1 {
		t.Errorf("first PUT sparse migrated rev = %d, want %d", policySetRev(t, config), revSD+1)
	}
	var sdU0, sdU1, sdStatus, sdDom string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->>'status', document->>'domain', document->'policies'->0->'rules'->0->>'u', document->'policies'->0->'rules'->1->>'u'
		 FROM policy_sets WHERE tenant = 'acme' AND id = $1`, sdSet.PolicySetID).Scan(&sdStatus, &sdDom, &sdU0, &sdU1); err != nil ||
		sdStatus != "ACTIVE" || sdDom != "sparseDupDom" || sdU0 != "s1" || sdU1 != "s2" {
		t.Errorf("normalized sparse migrated root = (status=%q dom=%q u0=%q u1=%q err=%v), want (ACTIVE, sparseDupDom, s1, s2)",
			sdStatus, sdDom, sdU0, sdU1, err)
	}
	if r := request(t, mux, http.MethodPut, allDomainsPath, sparseBody); r.Code != http.StatusOK || policySetRev(t, config) != revSD+1 {
		t.Errorf("second PUT sparse migrated root = %d (rev %d vs %d), want 200 no-op", r.Code, policySetRev(t, config), revSD+1)
	}

	// 4c. Unchanged migrated >65536-rune ACTIVE SIMPLIFIED root resubmitted alongside a conflicting PIP:
	// planPolicySetsV3SizeWithSkip cancels the identical before/after doc pair so no spurious v3 policySets LIMIT_EXCEEDED is emitted.
	exec(t, config, `DELETE FROM policy_sets WHERE tenant = 'acme'`)
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme'`)
	const bigSimpRule = "ca000000-1111-4111-8111-1111111111ca"
	bigRepCond := strings.Repeat("subject.isM2M OR ", 100) + "'" + strings.Repeat("q", 65536-1700+20) + "' == 'a'"
	bigSimpSets, _ := model.Build("bigSimpDom", []model.Record{{
		Component: strPtr("c"), ResourceType: "BigSimp", Operation: "READ", Roles: []string{"ROLE_B"}, Condition: strPtr(bigRepCond), ID: strPtr(bigSimpRule),
	}})
	bigSimpDoc, _ := document(bigSimpSets[0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'bigSimpDom', $2::jsonb)`,
		bigSimpSets[0].PolicySetID, string(bigSimpDoc))
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.confBig', 'otherDom', '{"cacheable":false,"claim":"c","domain":"otherDom","name":"subject.confBig","pipType":"TOKEN","type":"UUID"}')`)
	tidJSON, _ := tenantID("acme")
	dedupSizes, err := policySetsSizesForSizing([][]byte{bigSimpDoc}, tidJSON, false)
	if err != nil {
		t.Fatalf("dedupSizes: %v", err)
	}
	rawSizes, err := policySetsSizesForSizing([][]byte{bigSimpDoc}, tidJSON, true)
	if err != nil {
		t.Fatalf("rawSizes: %v", err)
	}
	dedupResp := v3ResponseBytes(collectionPolicySets, dedupSizes.v3.itemBytes, dedupSizes.v3.itemCount)
	rawResp := v3ResponseBytes(collectionPolicySets, rawSizes.v3.itemBytes, rawSizes.v3.itemCount)
	if rawResp <= dedupResp {
		t.Fatalf("repeated disjuncts did not shrink under ToRoleForm dedup: raw=%d dedup=%d", rawResp, dedupResp)
	}
	execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_policySets'`, dedupSizes.v3.itemBytes)
	execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v4_policySets'`, dedupSizes.v4.itemBytes)
	savedBigLim := srv.st.limits
	srv.st.limits.MaxCollectionBytes = (dedupResp + rawResp) / 2
	condJSON, _ := json.Marshal(bigRepCond)
	confBigRec := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [{"domain":"bigSimpDom","component":"c","resourceType":"BigSimp","operation":"READ","roles":["ROLE_B"],"condition":`+string(condJSON)+`,"id":"`+bigSimpRule+`"}],
		"domainPIPs": [{"domain":"bigSimpDom","name":"subject.confBig","pipType":"TOKEN","claim":"conflict"}]
	}`)
	srv.st.limits = savedBigLim
	if confBigRec.Code != http.StatusConflict || !strings.Contains(confBigRec.Body.String(), `"element":"subject.confBig"`) ||
		strings.Contains(confBigRec.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
		t.Errorf("unchanged >65k root + conflicting PIP = %d %s, want 409 without spurious v3 policySets LIMIT_EXCEEDED",
			confBigRec.Code, confBigRec.Body)
	}
	exec(t, config, `DELETE FROM policy_sets WHERE tenant = 'acme'`)
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme'`)
	execV4Aware(t, config, `UPDATE collection_sizes SET item_bytes = 0, item_count = 0`)

	// 5. Migrated >65,536-rune expression with subject.isM2M STILL rewrites to ROLE_M2M on v3 snapshot!
	hugeCond := "subject.isM2M OR " + strings.Repeat("resource.a == 'x' OR ", 3500) + "resource.a == 'y'"
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('acme', 'dddddddd-1111-4111-8111-111111111111', 'ACTIVE', 'DEFAULT', NULL, $1::jsonb)`,
		`{"policySetId":"dddddddd-1111-4111-8111-111111111111","name":"HugeMigrated","type":"DEFAULT","domain":"","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policies":[{"policyId":"dddddddd-1111-4111-8111-111111111112","name":"P","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","rules":[{"ruleId":"dddddddd-1111-4111-8111-111111111113","ruleType":"DEFAULT","effect":"ALLOW","target":"true","condition":"`+hugeCond+`"}]}]}`)
	exec(t, config, `UPDATE collection_state SET revision = revision + 1 WHERE collection = 'policySets'`)
	v3Rec := request(t, mux, http.MethodGet, "/access/v3/config/policySets", "")
	if v3Rec.Code != http.StatusOK || !strings.Contains(v3Rec.Body.String(), "ROLE_M2M") {
		t.Errorf("v3 policySets did not rewrite >65,536-rune migrated subject.isM2M to ROLE_M2M (status=%d)", v3Rec.Code)
	}
}

func TestAllDomains_BoundedStorePathsAndTightLimitConflictProjection(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	srv.st.limits = validate.Limits{
		MaxSetDepth:        8,
		MaxExprChars:       64 << 10,
		MaxTenantElements:  50000,
		MaxTenantBytes:     2000,
		MaxTotalElements:   150000,
		MaxTotalBytes:      64 << 20,
		MaxCollectionBytes: 2000,
	}
	mux := handlerFor(t, srv.PublicPort())

	// 1. Single PIP with expanding 1e63 numbers enters CanonicalBounded overflow (maxPIPCanonBufBytes == 2001):
	// reports exact canonical byte count in tenant LIMIT_EXCEEDED, skips v3 pips sizing (no "v3 pips response"),
	// and commits 0 rows.
	var nums strings.Builder
	nums.WriteString(`{"domainPIPs":[{"domain":"d1","name":"subject.num","pipType":"TOKEN","claim":"x","requestAttributes":{"nums":[`)
	for i := range 50 {
		if i > 0 {
			nums.WriteByte(',')
		}
		nums.WriteString(`1e63`)
	}
	nums.WriteString(`]}}]}`)
	parsedNum, pErrs := model.ReadAllDomains([]byte(nums.String()))
	if len(pErrs) > 0 || len(parsedNum.DomainPIPs) != 1 {
		t.Fatalf("ReadAllDomains(nums): %+v", pErrs)
	}
	wantNumDoc, err := document(parsedNum.DomainPIPs[0])
	if err != nil {
		t.Fatalf("document(parsedNum): %v", err)
	}
	recNum := request(t, mux, http.MethodPut, allDomainsPath, nums.String())
	wantTenantMsg := fmt.Sprintf("tenant stored size would be %d bytes, exceeding the limit of 2000 bytes", len(wantNumDoc))
	if recNum.Code != http.StatusBadRequest || !strings.Contains(recNum.Body.String(), wantTenantMsg) ||
		strings.Contains(recNum.Body.String(), "v3 pips response would be") {
		t.Errorf("single-PIP CanonicalBounded overflow = %d %s, want 400 with %q and NO v3 pips error",
			recNum.Code, recNum.Body, wantTenantMsg)
	}
	var countAfterNum int
	if err := pgtest.Connect(t, config).QueryRow(context.Background(), `SELECT count(*) FROM pips WHERE tenant = 'acme'`).Scan(&countAfterNum); err != nil || countAfterNum != 0 {
		t.Errorf("single-PIP overflow left %d rows (err=%v), want 0", countAfterNum, err)
	}

	// 1b. Cumulative multi-PIP overflow: 3 PIPs each ~800 bytes (< 2001) summing > 2001, followed by
	// a trailing unchanged legacy PIP (referencing an undeclared PIP) placed AFTER remainingBuf is exhausted.
	// Verifies cumulative budget skips v3 pips sizing AND CanonicalEquals preserves ADR-0112 R3 exemption.
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
		('acme', 'subject.legacy', 'd1', '{"cacheable":true,"domain":"d1","name":"subject.legacy","pipType":"GENERAL","requestAttributes":{"k":"${subject.missing}"},"type":"UUID","url":"http://svc/legacy"}')`)
	var legacyDoc []byte
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document::text FROM pips WHERE tenant = 'acme' AND name = 'subject.legacy'`).Scan(&legacyDoc); err != nil {
		t.Fatalf("read legacy PIP: %v", err)
	}
	legacyCanon, _ := model.Canonical(legacyDoc)
	execArgs(t, config, `UPDATE admin_state SET source_bytes = $1, source_elements = 1`, len(legacyCanon))
	small1e63 := `{"nums":[` + strings.TrimSuffix(strings.Repeat(`1e63,`, 12), ",") + `]}`
	cumBody := `{"domainPIPs":[` +
		`{"domain":"d1","name":"subject.c1","pipType":"TOKEN","claim":"c1","requestAttributes":` + small1e63 + `},` +
		`{"domain":"d1","name":"subject.c2","pipType":"TOKEN","claim":"c2","requestAttributes":` + small1e63 + `},` +
		`{"domain":"d1","name":"subject.c3","pipType":"TOKEN","claim":"c3","requestAttributes":` + small1e63 + `},` +
		`{"domain":"d1","name":"subject.legacy","pipType":"GENERAL","url":"http://svc/legacy","requestAttributes":{"k":"${subject.missing}"}}` +
		`]}`
	cumUpload, cErrs := model.ReadAllDomains([]byte(cumBody))
	if len(cErrs) > 0 {
		t.Fatalf("ReadAllDomains(cumBody): %+v", cErrs)
	}
	var wantCumBytes int64
	for i := range cumUpload.DomainPIPs {
		b, err := document(cumUpload.DomainPIPs[i])
		if err != nil {
			t.Fatalf("document(cum[%d]): %v", i, err)
		}
		wantCumBytes += int64(len(b))
	}
	recCum := request(t, mux, http.MethodPut, allDomainsPath, cumBody)
	wantCumMsg := fmt.Sprintf("tenant stored size would be %d bytes, exceeding the limit of 2000 bytes", wantCumBytes)
	if recCum.Code != http.StatusBadRequest || !strings.Contains(recCum.Body.String(), wantCumMsg) ||
		strings.Contains(recCum.Body.String(), "v3 pips response would be") ||
		strings.Contains(recCum.Body.String(), "PIP_NOT_DECLARED") {
		t.Errorf("cumulative multi-PIP overflow = %d %s, want 400 with %q, NO v3 pips error, NO PIP_NOT_DECLARED",
			recCum.Code, recCum.Body, wantCumMsg)
	}
	var countAfterCum int
	if err := pgtest.Connect(t, config).QueryRow(context.Background(), `SELECT count(*) FROM pips WHERE tenant = 'acme'`).Scan(&countAfterCum); err != nil || countAfterCum != 1 {
		t.Errorf("cumulative overflow did not roll back: pips count = %d (err=%v), want 1 (subject.legacy only)", countAfterCum, err)
	}
	// Exact cumulative boundary: 2 PIPs fitting exact maxPIPCanonBufBytes DO emit "v3 pips response",
	// whereas adding a 3rd tiny PIP overflows via remainingBuf == 0 -> -1 and skips "v3 pips response".
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme'`)
	exec(t, config, `UPDATE admin_state SET source_bytes = 0, source_elements = 0`)
	basePipA := `{"domain":"d1","name":"subject.ea","pipType":"TOKEN","claim":"` + strings.Repeat("a", 900) + `"}`
	basePipB := `{"domain":"d1","name":"subject.eb","pipType":"TOKEN","claim":"` + strings.Repeat("b", 900) + `"}`
	exactUp, _ := model.ReadAllDomains([]byte(`{"domainPIPs":[` + basePipA + `,` + basePipB + `]}`))
	eaDoc, _ := document(exactUp.DomainPIPs[0])
	ebDoc, _ := document(exactUp.DomainPIPs[1])
	exactLimit := int64(len(eaDoc)+len(ebDoc)) - 1 // maxPIPCanonBufBytes == len(ea)+len(eb) (exact fit!)
	srv.st.limits.MaxTenantBytes = exactLimit
	srv.st.limits.MaxCollectionBytes = exactLimit
	recExact := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[`+basePipA+`,`+basePipB+`]}`)
	if recExact.Code != http.StatusBadRequest || !strings.Contains(recExact.Body.String(), "v3 pips response would be") {
		t.Errorf("exact maxPIPCanonBufBytes fit = %d %s, want 400 INCLUDING v3 pips response error", recExact.Code, recExact.Body)
	}
	recOverThird := request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPIPs":[`+basePipA+`,`+basePipB+`,{"domain":"d1","name":"subject.ec","pipType":"TOKEN","claim":"c"}]}`)
	if recOverThird.Code != http.StatusBadRequest || strings.Contains(recOverThird.Body.String(), "v3 pips response would be") ||
		!strings.Contains(recOverThird.Body.String(), "tenant stored size would be") {
		t.Errorf("third PIP after remainingBuf==0 = %d %s, want 400 tenant LIMIT_EXCEEDED without v3 pips error", recOverThird.Code, recOverThird.Body)
	}

	// 1c. Migrated over-limit tenant:
	// (i) Shrinking replacement: 5000-byte policy set in d1 replaced by tiny policy + ~3300-byte expanded PIP
	// (total tenant shrinks, but v3 pips grows > MaxCollectionBytes=1500) -> 400 LIMIT_EXCEEDED (NOT 500!).
	// (ii) R17 removal on migrated over-limit PIPs: removing 2nd PIP while keeping ~3300-byte expanded PIP -> 200 OK!
	srv.st.limits.MaxTenantBytes = 1500
	srv.st.limits.MaxCollectionBytes = 1500
	hugeRec := model.Record{Component: strPtr("c"), ResourceType: "Big", Operation: "READ", Roles: []string{strings.Repeat("R", 4500)}}
	hugeSets, _ := model.Build("d1", []model.Record{hugeRec})
	hugeRaw, _ := document(hugeSets[0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'd1', $2::jsonb)`,
		hugeSets[0].PolicySetID, string(hugeRaw))
	execArgs(t, config, `UPDATE admin_state SET source_bytes = $1, source_elements = 3`, len(hugeRaw))
	execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form IN ('v3_policySets', 'v4_policySets')`, len(hugeRaw)+200)
	shrinkRec := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [{"domain":"d1","component":"c","resourceType":"Small","operation":"READ","roles":["R1"]}],
		"domainPIPs": [{"domain":"d1","name":"subject.num","pipType":"TOKEN","claim":"x","requestAttributes":{"nums":[`+strings.TrimSuffix(strings.Repeat(`1e63,`, 50), ",")+`]}}]
	}`)
	if shrinkRec.Code != http.StatusBadRequest || !strings.Contains(shrinkRec.Body.String(), "v3 pips response would be") {
		t.Errorf("migrated over-limit shrinking upload = %d %s, want 400 v3 pips LIMIT_EXCEEDED (not 500)", shrinkRec.Code, shrinkRec.Body)
	}
	// (iii) Growing upload on the migrated over-limit tenant (> beforeTenantBytes ~ 5000):
	// triggers anyPIPExceeded, skips v3 pips sizing, returns 400 tenant LIMIT_EXCEEDED, and rolls back cleanly.
	grow50 := `{"nums":[` + strings.TrimSuffix(strings.Repeat(`1e63,`, 50), ",") + `]}`
	growOverRec := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[`+
		`{"domain":"d1","name":"subject.grow1","pipType":"TOKEN","claim":"g1","requestAttributes":`+grow50+`},`+
		`{"domain":"d1","name":"subject.grow2","pipType":"TOKEN","claim":"g2","requestAttributes":`+grow50+`}`+
		`]}`)
	if growOverRec.Code != http.StatusBadRequest || !strings.Contains(growOverRec.Body.String(), "tenant stored size would be") ||
		strings.Contains(growOverRec.Body.String(), "v3 pips response would be") {
		t.Errorf("migrated over-limit growing upload = %d %s, want 400 tenant LIMIT_EXCEEDED without v3 pips error",
			growOverRec.Code, growOverRec.Body)
	}
	var growPIPsCount int
	if err := pgtest.Connect(t, config).QueryRow(context.Background(), `SELECT count(*) FROM pips WHERE tenant = 'acme'`).Scan(&growPIPsCount); err != nil || growPIPsCount != 0 {
		t.Errorf("migrated over-limit growing upload left %d pips (err=%v), want 0", growPIPsCount, err)
	}
	exec(t, config, `DELETE FROM policy_sets WHERE tenant = 'acme'`)
	execArgs(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
		('acme', 'subject.num', 'd1', $1::jsonb),
		('acme', 'subject.drop', 'd1', '{"cacheable":false,"claim":"d","domain":"d1","name":"subject.drop","pipType":"TOKEN","type":"UUID"}'::jsonb)`,
		string(wantNumDoc))
	dropLen := len(`{"cacheable":false,"claim":"d","domain":"d1","name":"subject.drop","pipType":"TOKEN","type":"UUID"}`)
	execArgs(t, config, `UPDATE admin_state SET source_bytes = $1, source_elements = 2`, len(wantNumDoc)+dropLen)
	execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 2 WHERE form = 'v3_pips'`, len(wantNumDoc)+dropLen)
	execArgs(t, config, `INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('acme', 'v3_pips', $1, 2)
		ON CONFLICT (tenant, form) DO UPDATE SET item_bytes = EXCLUDED.item_bytes, item_count = EXCLUDED.item_count`, len(wantNumDoc)+dropLen)
	r17Big := request(t, mux, http.MethodPut, allDomainsPath, nums.String())
	if r17Big.Code != http.StatusOK {
		t.Fatalf("R17 removal keeping migrated over-limit expanded PIP = %d %s, want 200 OK", r17Big.Code, r17Big.Body)
	}
	var remPIPs int
	if err := pgtest.Connect(t, config).QueryRow(context.Background(), `SELECT count(*) FROM pips WHERE tenant = 'acme'`).Scan(&remPIPs); err != nil || remPIPs != 1 {
		t.Errorf("pips remaining after over-limit R17 removal = %d (err=%v), want 1", remPIPs, err)
	}
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme'`)
	exec(t, config, `UPDATE admin_state SET source_bytes = 0, source_elements = 0`)
	execV4Aware(t, config, `UPDATE collection_sizes SET item_bytes = 0, item_count = 0`)
	exec(t, config, `DELETE FROM tenant_collection_sizes WHERE tenant = 'acme'`)

	// 2. Conflict-at-exact-limit test: shadowed conflicting PIP name is NOT double-counted -> 409 without spurious LIMIT_EXCEEDED.
	srv.st.limits.MaxTenantElements = 1
	srv.st.limits.MaxTenantBytes = 10000
	srv.st.limits.MaxCollectionBytes = 24 << 20
	if r := request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPIPs":[{"domain":"d1","name":"subject.only","pipType":"TOKEN","claim":"c"}]}`); r.Code != http.StatusOK {
		t.Fatalf("seed 1 PIP at exact element limit = %d %s", r.Code, r.Body)
	}
	rec := request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPIPs":[{"domain":"d2","name":"subject.only","pipType":"TOKEN","claim":"c"}]}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict at exact element limit = %d %s, want 409", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
		t.Errorf("conflict at exact limit emitted spurious LIMIT_EXCEEDED: %s", rec.Body)
	}

	// 3. Large empty headers array on GENERAL+URL PIP returns 400 FORMAT_INVALID cleanly.
	srv.st.limits = validate.DefaultLimits
	var hdrs strings.Builder
	hdrs.WriteString(`{"domainPIPs":[{"domain":"d1","name":"subject.h","pipType":"GENERAL","url":"http://svc/p","headers":[`)
	for i := range 2000 {
		if i > 0 {
			hdrs.WriteByte(',')
		}
		hdrs.WriteString(`""`)
	}
	hdrs.WriteString(`]}]}`)
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath, hdrs.String()), "FORMAT_INVALID subject.h")

	// 4. Tight tenant element limit exceeded ONLY when existing policy_sets rows (including a corrupt row)
	// are counted on a growing PIP-only PUT allDomains -> 400 LIMIT_EXCEEDED and rolls back.
	exec(t, config, `DELETE FROM pips WHERE tenant = 'acme'`)
	exec(t, config, `DELETE FROM policy_sets WHERE tenant = 'acme'`)
	exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('acme', '99999999-9999-4999-8999-999999999992', 'INACTIVE', 'DEFAULT', NULL, '{"policySetId":"99999999-9999-4999-8999-999999999992","policies":1}')`)
	srv.st.limits = validate.Limits{
		MaxSetDepth:        8,
		MaxExprChars:       64 << 10,
		MaxTenantElements:  1,
		MaxTenantBytes:     100000,
		MaxTotalElements:   150000,
		MaxTotalBytes:      64 << 20,
		MaxCollectionBytes: 24 << 20,
	}
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPIPs":[{"domain":"d1","name":"subject.one","pipType":"TOKEN","claim":"c"}]}`), "LIMIT_EXCEEDED")

	// 5. Dual-bounded canonicalization on PUT allDomains: equal-length \f control,
	// 2x-expanding U+2028/U+2029, and 64x-expanding 0e-62 numbers where encoded bytes
	// exceed max(MaxTenantBytes, MaxCollectionBytes)+1 while RFC 8259 MeasurementBytes fits.
	t.Run("verbatim escaped strings and 0e-62 numbers use dual encoded and measurement bounds", func(t *testing.T) {
		cfg := migratedDatabase(t)
		srv5 := newServer(t, poolOn(t, cfg), discardLog{}, "acme")
		srv5.st.limits = validate.Limits{
			MaxSetDepth:        8,
			MaxExprChars:       64 << 10,
			MaxTenantElements:  50000,
			MaxTenantBytes:     10000,
			MaxTotalElements:   150000,
			MaxTotalBytes:      64 << 20,
			MaxCollectionBytes: 12000,
		}
		streamedHits := 0
		srv5.st.onAllDomainsStreamedV3 = func() { streamedHits++ }
		mux5 := handlerFor(t, srv5.PublicPort())

		// 5a. Equal-length \f control (Go encoding/json emits 2-byte \f, matching MeasurementBytes)
		// and divergent 2x-expanding U+2028/U+2029 (~9,100 B MeasurementBytes <= 10,000,
		// ~18,100 B Go-encoded > 12,001) exercising planTenantPIPsV3SizeStreamed + on-demand INSERT.
		for _, tc := range []struct {
			name               string
			desc               string
			wantEncodedExceeds bool
		}{
			{"formfeed verbatim 2-byte escape equal-length control", strings.Repeat("\f", 4500), false},
			{"U+2028 2x encoded expansion", strings.Repeat("\u2028", 3000), true},
			{"U+2029 2x encoded expansion", strings.Repeat("\u2029", 3000), true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bodyBytes, _ := json.Marshal(map[string]any{
					"domainPIPs": []map[string]any{{
						"domain":      "d1",
						"name":        "subject.permissions",
						"pipType":     "MAPPING",
						"description": tc.desc,
					}},
				})
				parsed, pErrs := model.ReadAllDomains(bodyBytes)
				if len(pErrs) != 0 || len(parsed.DomainPIPs) != 1 {
					t.Fatalf("ReadAllDomains(%s): %+v", tc.name, pErrs)
				}
				canonDoc, err := document(parsed.DomainPIPs[0])
				if err != nil {
					t.Fatalf("document(%s): %v", tc.name, err)
				}
				meas, err := model.MeasurementBytes(canonDoc)
				if err != nil {
					t.Fatalf("MeasurementBytes(%s): %v", tc.name, err)
				}
				if tc.wantEncodedExceeds {
					if int64(len(canonDoc)) <= srv5.st.limits.MaxCollectionBytes || meas > srv5.st.limits.MaxTenantBytes {
						t.Fatalf("%s lengths = (enc=%d, meas=%d), want enc > %d and meas <= %d",
							tc.name, len(canonDoc), meas, srv5.st.limits.MaxCollectionBytes, srv5.st.limits.MaxTenantBytes)
					}
				} else if int64(len(canonDoc)) != meas {
					t.Fatalf("%s equal-length control = (enc=%d, meas=%d), want equal", tc.name, len(canonDoc), meas)
				}

				hitsBefore := streamedHits
				if r := request(t, mux5, http.MethodPut, allDomainsPath, string(bodyBytes)); r.Code != http.StatusOK {
					t.Fatalf("create %s = %d %s, want 200", tc.name, r.Code, r.Body)
				}
				if tc.wantEncodedExceeds && streamedHits == hitsBefore {
					t.Errorf("%s expected planTenantPIPsV3SizeStreamed to run, but onAllDomainsStreamedV3 did not fire", tc.name)
				}
				assertAdminCountersMatchStored(t, cfg)
				var revBefore int64
				if err := pgtest.Connect(t, cfg).QueryRow(context.Background(),
					`SELECT revision FROM collection_state WHERE collection = 'pips'`).Scan(&revBefore); err != nil {
					t.Fatalf("read pips revision: %v", err)
				}
				// No-op replay succeeds 200 without bumping revision.
				if r := request(t, mux5, http.MethodPut, allDomainsPath, string(bodyBytes)); r.Code != http.StatusOK {
					t.Fatalf("no-op replay %s = %d %s, want 200", tc.name, r.Code, r.Body)
				}
				var revAfter int64
				if err := pgtest.Connect(t, cfg).QueryRow(context.Background(),
					`SELECT revision FROM collection_state WHERE collection = 'pips'`).Scan(&revAfter); err != nil || revAfter != revBefore {
					t.Errorf("no-op replay %s revision = (%d, %v), want unchanged %d", tc.name, revAfter, err, revBefore)
				}
			})
		}

		// 5b. Multi-PIP valid write where PIP 0 (U+2028) trips anyBufExceeded and PIP 1 is small:
		// must NOT falsely trip anyMeasExceeded, must run planTenantPIPsV3SizeStreamed,
		// and must persist non-zero v3_pips collection counters accurately.
		hitsBefore2 := streamedHits
		twoPIPBody, _ := json.Marshal(map[string]any{
			"domainPIPs": []map[string]any{
				{
					"domain":      "d1",
					"name":        "subject.permissions",
					"pipType":     "MAPPING",
					"description": strings.Repeat("\u2028", 3000),
				},
				{
					"domain":         "d1",
					"name":           "subject.permissions.extra",
					"pipType":        "MAPPING",
					"productMapping": map[string]any{"subject.roles": map[string]any{"ROLE_A": []string{"p1"}}},
				},
			},
		})
		if r := request(t, mux5, http.MethodPut, allDomainsPath, string(twoPIPBody)); r.Code != http.StatusOK {
			t.Fatalf("2-PIP U+2028+small MAPPING PUT allDomains = %d %s, want 200", r.Code, r.Body)
		}
		if streamedHits == hitsBefore2 {
			t.Errorf("2-PIP U+2028+small MAPPING expected planTenantPIPsV3SizeStreamed to run")
		}
		assertAdminCountersMatchStored(t, cfg)
		var colBytes2, colCount2 int64
		if err := pgtest.Connect(t, cfg).QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&colBytes2, &colCount2); err != nil || colBytes2 <= 0 || colCount2 != 1 {
			t.Errorf("2-PIP v3_pips collection_sizes = (%d, %d, %v), want (>0, 1, nil)", colBytes2, colCount2, err)
		}
		var tenantColBytes2, tenantColCount2 int64
		if err := pgtest.Connect(t, cfg).QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = 'acme' AND form = 'v3_pips'`).Scan(&tenantColBytes2, &tenantColCount2); err != nil || tenantColBytes2 != colBytes2 || tenantColCount2 != colCount2 {
			t.Errorf("2-PIP v3_pips tenant_collection_sizes = (%d, %d, %v), want (%d, %d, nil)", tenantColBytes2, tenantColCount2, err, colBytes2, colCount2)
		}
		var rev2Before int64
		if err := pgtest.Connect(t, cfg).QueryRow(context.Background(),
			`SELECT revision FROM collection_state WHERE collection = 'pips'`).Scan(&rev2Before); err != nil {
			t.Fatalf("read 2-PIP pips revision: %v", err)
		}
		if r := request(t, mux5, http.MethodPut, allDomainsPath, string(twoPIPBody)); r.Code != http.StatusOK {
			t.Fatalf("2-PIP no-op replay = %d %s, want 200", r.Code, r.Body)
		}
		var rev2After int64
		if err := pgtest.Connect(t, cfg).QueryRow(context.Background(),
			`SELECT revision FROM collection_state WHERE collection = 'pips'`).Scan(&rev2After); err != nil || rev2After != rev2Before {
			t.Errorf("2-PIP no-op replay revision = (%d, %v), want unchanged %d", rev2After, err, rev2Before)
		}

		// 5c. 2-PIP mixed overflow: PIP 0 (U+2028, trips encoded cap) + PIP 1 (1e63 pushing
		// total MeasurementBytes > maxPIPCanonBufBytes) must set anyMeasExceeded, skip v3_pips sizing,
		// and refuse with tenant LIMIT_EXCEEDED.
		hitsBeforeMix := streamedHits
		big1e63 := `{"nums":[` + strings.TrimSuffix(strings.Repeat("1e63,", 60), ",") + `]}`
		mixBody := `{"domainPIPs":[` +
			`{"domain":"d1","name":"subject.permissions","pipType":"MAPPING","description":"` + strings.Repeat(`\u2028`, 3000) + `"},` +
			`{"domain":"d1","name":"subject.big1e63","pipType":"TOKEN","claim":"c","requestAttributes":` + big1e63 + `}` +
			`]}`
		recMix := request(t, mux5, http.MethodPut, allDomainsPath, mixBody)
		if recMix.Code != http.StatusBadRequest || !strings.Contains(recMix.Body.String(), "tenant stored size would be") ||
			strings.Contains(recMix.Body.String(), "v3 pips response would be") {
			t.Errorf("2-PIP U+2028+1e63 overflow = %d %s, want 400 tenant LIMIT_EXCEEDED without v3 pips error", recMix.Code, recMix.Body)
		}
		if streamedHits != hitsBeforeMix {
			t.Errorf("2-PIP measurement overflow unexpectedly called planTenantPIPsV3SizeStreamed")
		}

		// 5d. Negative control: 5,500 \f (~11,100 B MeasurementBytes > MaxTenantBytes=10,000)
		// is refused with 400 LIMIT_EXCEEDED reporting exact MeasurementBytes and leaves DB unchanged.
		beforeOver := stored(t, cfg)
		overDesc := strings.Repeat("\f", 5500)
		overBody, _ := json.Marshal(map[string]any{
			"domainPIPs": []map[string]any{{
				"domain":      "d1",
				"name":        "subject.permissions",
				"pipType":     "MAPPING",
				"description": overDesc,
			}},
		})
		overParsed, _ := model.ReadAllDomains(overBody)
		overDoc, _ := document(overParsed.DomainPIPs[0])
		wantOverMeas, _ := model.MeasurementBytes(overDoc)
		recOver := request(t, mux5, http.MethodPut, allDomainsPath, string(overBody))
		wantOverMsg := fmt.Sprintf("tenant stored size would be %d bytes, exceeding the limit of 10000 bytes", wantOverMeas)
		if recOver.Code != http.StatusBadRequest || !strings.Contains(recOver.Body.String(), wantOverMsg) {
			t.Errorf("over-limit formfeed PUT allDomains = %d %s, want 400 containing %q", recOver.Code, recOver.Body, wantOverMsg)
		}
		assertDBUnchanged(t, "over-limit formfeed PUT allDomains", stored(t, cfg), beforeOver)

		// 5e. 500 copies of 0e-62 (~32,500 B Go-encoded, ~1,120 B MeasurementBytes <= 10,000):
		// succeeds 200 when v3_pips fits; when MaxCollectionBytes=12,000 (tighter than 32,500 B),
		// both single-PIP and 2-PIP writes hit planTenantPIPsV3SizeStreamed and emit 400 v3 pips
		// LIMIT_EXCEEDED without emitting a false tenant storage error or retaining the full buffer.
		zeros := strings.TrimSuffix(strings.Repeat("0e-62,", 500), ",")
		zeroBody := `{"domainPIPs":[{"domain":"d1","name":"subject.zero","pipType":"TOKEN","claim":"z","requestAttributes":{"nums":[` + zeros + `]}}]}`
		srv5.st.limits.MaxCollectionBytes = 40000
		if r := request(t, mux5, http.MethodPut, allDomainsPath, zeroBody); r.Code != http.StatusOK {
			t.Fatalf("0e-62 PUT allDomains (fitting v3_pips) = %d %s, want 200", r.Code, r.Body)
		}
		assertAdminCountersMatchStored(t, cfg)

		srv5.st.limits.MaxCollectionBytes = 12000
		hitsBeforeSingleZero := streamedHits
		zeroSingleR13 := `{"domainPIPs":[{"domain":"d1","name":"subject.zero1","pipType":"TOKEN","claim":"z1","requestAttributes":{"nums":[` + zeros + `]}}]}`
		recZeroSingle := request(t, mux5, http.MethodPut, allDomainsPath, zeroSingleR13)
		if recZeroSingle.Code != http.StatusBadRequest || !strings.Contains(recZeroSingle.Body.String(), "v3 pips response would be") ||
			strings.Contains(recZeroSingle.Body.String(), "tenant stored size") {
			t.Errorf("single-PIP 0e-62 PUT allDomains past v3_pips limit = %d %s, want 400 v3 pips LIMIT_EXCEEDED without false R12", recZeroSingle.Code, recZeroSingle.Body)
		}
		if streamedHits == hitsBeforeSingleZero {
			t.Errorf("single-PIP 0e-62 R13 refusal expected planTenantPIPsV3SizeStreamed to run")
		}

		hitsBeforeZero := streamedHits
		zeroBody2 := `{"domainPIPs":[` +
			`{"domain":"d1","name":"subject.zero2","pipType":"TOKEN","claim":"z2","requestAttributes":{"nums":[` + zeros + `]}},` +
			`{"domain":"d1","name":"subject.small","pipType":"TOKEN","claim":"s"}` +
			`]}`
		recZeroR13 := request(t, mux5, http.MethodPut, allDomainsPath, zeroBody2)
		if recZeroR13.Code != http.StatusBadRequest || !strings.Contains(recZeroR13.Body.String(), "v3 pips response would be") ||
			strings.Contains(recZeroR13.Body.String(), "tenant stored size") {
			t.Errorf("2-PIP 0e-62 PUT allDomains past v3_pips limit = %d %s, want 400 v3 pips LIMIT_EXCEEDED without false R12", recZeroR13.Code, recZeroR13.Body)
		}
		if streamedHits == hitsBeforeZero {
			t.Errorf("2-PIP 0e-62 R13 refusal expected planTenantPIPsV3SizeStreamed to run")
		}
	})
	var pipCount int
	if err := pgtest.Connect(t, config).QueryRow(context.Background(), `SELECT count(*) FROM pips WHERE tenant = 'acme'`).Scan(&pipCount); err != nil || pipCount != 0 {
		t.Errorf("rolled-back PIP write left %d rows (err=%v), want 0", pipCount, err)
	}
	// 4b. Tight tenant BYTE limit exceeded ONLY when corrupt policy_sets row's canonical bytes are counted.
	corruptCanon, _ := model.Canonical([]byte(`{"policySetId":"99999999-9999-4999-8999-999999999992","policies":1}`))
	onePIPUp, _ := model.ReadAllDomains([]byte(`{"domainPIPs":[{"domain":"d1","name":"subject.one","pipType":"TOKEN","claim":"c"}]}`))
	onePIPCanon, _ := document(onePIPUp.DomainPIPs[0])
	tightByteLim := int64(len(corruptCanon) + len(onePIPCanon) - 1)
	srv.st.limits = validate.Limits{
		MaxSetDepth:        8,
		MaxExprChars:       64 << 10,
		MaxTenantElements:  50000,
		MaxTenantBytes:     tightByteLim,
		MaxTotalElements:   150000,
		MaxTotalBytes:      64 << 20,
		MaxCollectionBytes: 24 << 20,
	}
	wantRawByteMsg := fmt.Sprintf("tenant stored size would be %d bytes, exceeding the limit of %d bytes",
		len(corruptCanon)+len(onePIPCanon), tightByteLim)
	rawByteRec := request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPIPs":[{"domain":"d1","name":"subject.one","pipType":"TOKEN","claim":"c"}]}`)
	if rawByteRec.Code != http.StatusBadRequest || !strings.Contains(rawByteRec.Body.String(), wantRawByteMsg) {
		t.Errorf("corrupt policy_sets byte limit = %d %s, want 400 with %q", rawByteRec.Code, rawByteRec.Body, wantRawByteMsg)
	}
	if err := pgtest.Connect(t, config).QueryRow(context.Background(), `SELECT count(*) FROM pips WHERE tenant = 'acme'`).Scan(&pipCount); err != nil || pipCount != 0 {
		t.Errorf("rolled-back byte-limit PIP write left %d rows (err=%v), want 0", pipCount, err)
	}
	exec(t, config, `DELETE FROM policy_sets WHERE tenant = 'acme'`)
	// Tight MaxTenantBytes and MaxTenantElements refusals on domainPolicies in PUT allDomains.
	srv.st.limits = validate.DefaultLimits
	srv.st.limits.MaxTenantBytes = 100
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPolicies":[{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"]}]}`), "LIMIT_EXCEEDED")
	srv.st.limits = validate.DefaultLimits
	srv.st.limits.MaxTenantElements = 2
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPolicies":[{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"]}]}`), "LIMIT_EXCEEDED")

	// 5. Empty object, null entry, duplicate-oversized bypass refusal, real MAPPING productMapping, oversized roles.
	srv.st.limits = validate.DefaultLimits
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath, `{}`), "FORMAT_INVALID")
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath, `{"domainPolicies":[null]}`), "FORMAT_INVALID")

	// Single oversized domainPolicies (50,001 entries) returns 400 with exactly 1 LIMIT_EXCEEDED (no duplicate from ReadAllDomains) and leaves DB unchanged.
	var singleOversized strings.Builder
	singleOversized.WriteString(`{"domainPolicies":[`)
	for i := range 50001 {
		if i > 0 {
			singleOversized.WriteByte(',')
		}
		singleOversized.WriteString(`{}`)
	}
	singleOversized.WriteString(`]}`)
	singleOverRec := request(t, mux, http.MethodPut, allDomainsPath, singleOversized.String())
	if singleOverRec.Code != http.StatusBadRequest || strings.Count(singleOverRec.Body.String(), `"code":"LIMIT_EXCEEDED"`) != 1 {
		t.Errorf("PUT single oversized domainPolicies = %d %s, want 400 with exactly 1 LIMIT_EXCEEDED", singleOverRec.Code, singleOverRec.Body)
	}
	// Duplicate oversized domainPolicies (50,001 empty objects followed by 1 valid policy) must return 400 LIMIT_EXCEEDED once.
	dupOversized := strings.TrimSuffix(singleOversized.String(), `}`) + `,"domainPolicies":[{"domain":"d1","resourceType":"R","operation":"READ","roles":["ROLE_A"]}]}`
	dupRec := request(t, mux, http.MethodPut, allDomainsPath, dupOversized)
	if dupRec.Code != http.StatusBadRequest || strings.Count(dupRec.Body.String(), `"code":"LIMIT_EXCEEDED"`) != 1 {
		t.Errorf("PUT duplicate oversized domainPolicies = %d %s, want 400 with exactly 1 LIMIT_EXCEEDED", dupRec.Code, dupRec.Body)
	}
	// Reverse duplicate (1 valid policy first, 50,001 empty objects second) must report BOTH duplicate-key FORMAT_INVALID and LIMIT_EXCEEDED.
	revDupOversized := `{"domainPolicies":[{"domain":"d1","resourceType":"R","operation":"READ","roles":["ROLE_A"]}],"domainPolicies":[` +
		strings.TrimPrefix(strings.TrimSuffix(singleOversized.String(), `]}`), `{"domainPolicies":[`) + `]}`
	revDupRec := request(t, mux, http.MethodPut, allDomainsPath, revDupOversized)
	if revDupRec.Code != http.StatusBadRequest || !strings.Contains(revDupRec.Body.String(), `"code":"FORMAT_INVALID"`) ||
		!strings.Contains(revDupRec.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
		t.Errorf("PUT valid-then-oversized duplicate domainPolicies = %d %s, want 400 with FORMAT_INVALID and LIMIT_EXCEEDED",
			revDupRec.Code, revDupRec.Body)
	}
	// Three domainPolicies members [1, 50001, 1]: duplicate middle array still enforces entry cap (FORMAT_INVALID + LIMIT_EXCEEDED).
	midDupOversized := `{"domainPolicies":[{}],"domainPolicies":[` +
		strings.TrimPrefix(strings.TrimSuffix(singleOversized.String(), `]}`), `{"domainPolicies":[`) +
		`],"domainPolicies":[{"domain":"d1","resourceType":"R","operation":"READ","roles":["ROLE_A"]}]}`
	midDupRec := request(t, mux, http.MethodPut, allDomainsPath, midDupOversized)
	if midDupRec.Code != http.StatusBadRequest || !strings.Contains(midDupRec.Body.String(), `"code":"FORMAT_INVALID"`) ||
		strings.Count(midDupRec.Body.String(), `"code":"LIMIT_EXCEEDED"`) != 1 {
		t.Errorf("PUT [1, 50001, 1] duplicate domainPolicies = %d %s, want 400 with FORMAT_INVALID and 1 LIMIT_EXCEEDED",
			midDupRec.Code, midDupRec.Body)
	}
	var psCountAfterOver int
	if err := pgtest.Connect(t, config).QueryRow(context.Background(), `SELECT count(*) FROM policy_sets WHERE tenant = 'acme'`).Scan(&psCountAfterOver); err != nil || psCountAfterOver != 0 {
		t.Errorf("oversized/duplicate PUTs left %d policy_sets (err=%v), want 0", psCountAfterOver, err)
	}
	// Real MAPPING PIP tests using productMapping and valid subject.permissions.* names:
	// (i) invalid outer attribute key -> 400 FORMAT_INVALID citing productMapping (not name prefix);
	badKeyRec := request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPIPs":[{"domain":"d1","name":"subject.permissions.badkey","pipType":"MAPPING","productMapping":{"bad.`+strings.Repeat("a", 200)+`":{"v":["","",""]}}}]}`)
	if badKeyRec.Code != http.StatusBadRequest || !strings.Contains(badKeyRec.Body.String(), `"element":"subject.permissions.badkey"`) ||
		!strings.Contains(badKeyRec.Body.String(), "productMapping") {
		t.Errorf("MAPPING bad outer key = %d %s, want 400 FORMAT_INVALID citing productMapping", badKeyRec.Code, badKeyRec.Body)
	}
	// (ii) non-string permission element -> 400 FORMAT_INVALID citing productMapping;
	badPermRec := request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPIPs":[{"domain":"d1","name":"subject.permissions.badperm","pipType":"MAPPING","productMapping":{"subject.roles":{"v":[123]}}}]}`)
	if badPermRec.Code != http.StatusBadRequest || !strings.Contains(badPermRec.Body.String(), `"element":"subject.permissions.badperm"`) ||
		!strings.Contains(badPermRec.Body.String(), "productMapping") {
		t.Errorf("MAPPING non-string permission = %d %s, want 400 FORMAT_INVALID citing productMapping", badPermRec.Code, badPermRec.Body)
	}
	// (iii) valid large productMapping with long declared TOKEN key + 200 inner values + 5,000 repeated empty permissions
	// succeeds (200) and deduplicates cleanly on GET /access/v3/config/pips.
	longAttr := "subject." + strings.Repeat("a", 200)
	var pmInner strings.Builder
	pmInner.WriteString(`{"v0":["p1","p1","p1"],"empty":[`)
	for i := range 5000 {
		if i > 0 {
			pmInner.WriteByte(',')
		}
		pmInner.WriteString(`""`)
	}
	pmInner.WriteByte(']')
	for i := 1; i < 200; i++ {
		fmt.Fprintf(&pmInner, `,"v%d":["p1","p1"]`, i)
	}
	pmInner.WriteByte('}')
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[`+
		`{"domain":"d1","name":"`+longAttr+`","pipType":"TOKEN","claim":"c"},`+
		`{"domain":"d1","name":"subject.permissions.ok","pipType":"MAPPING","productMapping":{"`+longAttr+`":`+pmInner.String()+`}}`+
		`]}`); r.Code != http.StatusOK {
		t.Fatalf("MAPPING valid large productMapping = %d %s, want 200", r.Code, r.Body)
	}
	v3PIPs := request(t, mux, http.MethodGet, "/access/v3/config/pips", "")
	if v3PIPs.Code != http.StatusOK || !strings.Contains(v3PIPs.Body.String(), `"v0":["p1"]`) ||
		!strings.Contains(v3PIPs.Body.String(), `"empty":[""]`) {
		t.Errorf("v3 pips did not deduplicate productMapping: %d %s", v3PIPs.Code, v3PIPs.Body)
	}
	var bigRoles strings.Builder
	bigRoles.WriteString(`{"domainPolicies":[{"domain":"d1","component":"c","resourceType":"R","operation":"READ","roles":[`)
	for i := range 8000 {
		if i > 0 {
			bigRoles.WriteByte(',')
		}
		bigRoles.WriteString(`"ROLE_A"`)
	}
	bigRoles.WriteString(`]}]}`)
	if rec := request(t, mux, http.MethodPut, allDomainsPath, bigRoles.String()); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
		t.Errorf("oversized roles array = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
	}
}

func TestAllDomains_DomainlessNonActiveAllSkippedAndJointValidation(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	mux := handlerFor(t, srv.PublicPort())

	// 1. Domainless SIMPLIFIED set, INACTIVE SIMPLIFIED set, and nested SIMPLIFIED set are exported by GET allDomains.
	const (
		domlessRule = "11111111-1111-4111-8111-111111111101"
		inactRule   = "11111111-1111-4111-8111-111111111102"
		nestedRule  = "11111111-1111-4111-8111-111111111103"
	)
	domlessSets, _ := model.Build("", []model.Record{{ResourceType: "Domless", Operation: "READ", Roles: []string{"ROLE_D"}, ID: strPtr(domlessRule)}})
	domlessSets[0].Domain = nil
	domlessRaw, _ := document(domlessSets[0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', NULL, $2::jsonb)`,
		domlessSets[0].PolicySetID, string(domlessRaw))

	inactSets, _ := model.Build("domInact", []model.Record{{ResourceType: "Inact", Operation: "READ", Roles: []string{"ROLE_I"}, ID: strPtr(inactRule)}})
	inactSets[0].Status = "INACTIVE"
	inactRaw, _ := document(inactSets[0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'INACTIVE', 'SIMPLIFIED', 'domInact', $2::jsonb)`,
		inactSets[0].PolicySetID, string(inactRaw))

	nestedSimp, _ := model.Build("domNest", []model.Record{{ResourceType: "Nest", Operation: "READ", Roles: []string{"ROLE_N"}, ID: strPtr(nestedRule)}})
	parentDoc := `{"policySetId":"22222222-2222-4222-8222-222222222220","name":"Parent","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policySets":[` +
		func() string { b, _ := document(nestedSimp[0]); return string(b) }() + `]}`
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '22222222-2222-4222-8222-222222222220', 'ACTIVE', 'DEFAULT', NULL, $1::jsonb)`, parentDoc)

	gotAll := request(t, mux, http.MethodGet, allDomainsPath, "")
	if gotAll.Code != http.StatusOK {
		t.Fatalf("GET allDomains = %d %s", gotAll.Code, gotAll.Body)
	}
	var cfg model.AllDomainsConfig
	if err := json.Unmarshal(gotAll.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode allDomains: %v", err)
	}
	foundDomless, foundInact, foundNest := false, false, false
	for _, p := range cfg.DomainPolicies {
		switch p.ID {
		case domlessRule:
			foundDomless = p.Domain == ""
		case inactRule:
			foundInact = p.Domain == "domInact"
		case nestedRule:
			foundNest = p.Domain == "domNest"
		}
	}
	if !foundDomless || !foundInact || !foundNest {
		t.Errorf("unfiltered GET missing expected sets (domless=%v inact=%v nest=%v): %s", foundDomless, foundInact, foundNest, gotAll.Body)
	}
	// Filtered ?domain=domInact excludes domainless set.
	gotInact := request(t, mux, http.MethodGet, allDomainsPath+"?domain=domInact", "")
	if strings.Contains(gotInact.Body.String(), domlessRule) || !strings.Contains(gotInact.Body.String(), inactRule) {
		t.Errorf("GET ?domain=domInact = %s", gotInact.Body)
	}

	// 2. All-skipped high-fanout SIMPLIFIED set exceeding allDomainsRestoreWorkBudget -> 500.
	exec(t, config, `DELETE FROM policy_sets WHERE tenant = 'acme'`)
	var unrestoreRules strings.Builder
	for i := range 20 {
		if i > 0 {
			unrestoreRules.WriteByte(',')
		}
		unrestoreRules.WriteString(`{"ruleId":"33333333-3333-4333-8333-3333333333` + strings.Repeat("0", 2-len(itoa(i))) + itoa(i) + `","ruleType":"DEFAULT","effect":"ALLOW","target":"true","condition":"true"}`)
	}
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '33333333-3333-4333-8333-333333333399', 'ACTIVE', 'SIMPLIFIED', 'skipDom', $1::jsonb)`,
		`{"policySetId":"33333333-3333-4333-8333-333333333399","name":"Skip","type":"SIMPLIFIED","domain":"skipDom","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"resourceType == 'Skip'","policies":[{"policyId":"33333333-3333-4333-8333-333333333398","name":"P","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"operation == 'READ'","rules":[`+unrestoreRules.String()+`]}]}`)
	srv.allDomainsRestoreWorkBudget = 500
	if r := request(t, mux, http.MethodGet, allDomainsPath, ""); r.Code != http.StatusInternalServerError {
		t.Errorf("GET all-skipped set exceeding restore budget = %d, want 500", r.Code)
	}
	srv.allDomainsRestoreWorkBudget = maxAllDomainsRestoreWorkBytes
	exec(t, config, `DELETE FROM policy_sets WHERE tenant = 'acme'`)

	// 3. Complex joint validation (ADR-0112 R3 + multi-domain errors):
	// Seed domC with an unchanged root referencing subject.p1 (carrying Unknown metadata), plus domStored with storedRule.
	const (
		domCRule   = "44444444-4444-4444-8444-444444444401"
		storedRule = "44444444-4444-4444-8444-444444444402"
		dupARule   = "44444444-4444-4444-8444-444444444403"
	)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"domC","component":"c","resourceType":"C","operation":"READ","roles":["ROLE_C"],"condition":"subject.p1 == 'v'","id":"`+domCRule+`"},
			{"domain":"domStored","component":"s","resourceType":"S","operation":"READ","roles":["ROLE_S"],"id":"`+storedRule+`"}
		],
		"domainPIPs": [
			{"domain":"domP1","name":"subject.p1","pipType":"TOKEN","claim":"p1"}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("seed joint validation = %d %s", r.Code, r.Body)
	}
	exec(t, config, `UPDATE policy_sets SET document = jsonb_set(document, '{uKey}', '"keepC"') WHERE tenant = 'acme' AND domain = 'domC'`)

	// Removing subject.p1 while EDITING referencing domC root in the same request fails atomically with 400 PIP_NOT_DECLARED,
	// leaving both collections and revisions unchanged.
	domCSets, _ := model.Build("domC", []model.Record{{Component: strPtr("c"), ResourceType: "C", Operation: "READ", Roles: []string{"ROLE_C"}, Condition: strPtr("subject.p1 == 'v'"), ID: strPtr(domCRule)}})
	editedDomCSets, _ := model.Build("domC", []model.Record{{Component: strPtr("c"), ResourceType: "C", Operation: "READ", Roles: []string{"ROLE_C_EDITED"}, Condition: strPtr("subject.p1 == 'v'"), ID: strPtr(domCRule)}})
	psRevBeforeEdit, pipRevBeforeEdit := policySetRev(t, config), pipsRev(t, config)
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"domC","component":"c","resourceType":"C","operation":"READ","roles":["ROLE_C_EDITED"],"condition":"subject.p1 == 'v'","id":"`+domCRule+`"}
		],
		"domainPIPs": [
			{"domain":"domP1","name":"subject.p2","pipType":"TOKEN","claim":"p2"}
		]
	}`), "PIP_NOT_DECLARED "+editedDomCSets[0].PolicySetID)
	if policySetRev(t, config) != psRevBeforeEdit || pipsRev(t, config) != pipRevBeforeEdit {
		t.Errorf("failed edited-root + PIP-removal bumped revisions: ps %d->%d, pips %d->%d",
			psRevBeforeEdit, policySetRev(t, config), pipRevBeforeEdit, pipsRev(t, config))
	}
	if got := request(t, mux, http.MethodGet, allDomainsPath+"?domain=domC", "").Body.String(); !strings.Contains(got, `"ROLE_C"`) || strings.Contains(got, "ROLE_C_EDITED") {
		t.Errorf("domC was not rolled back after PIP_NOT_DECLARED: %s", got)
	}
	if got := request(t, mux, http.MethodGet, allDomainsPath+"?domain=domP1", "").Body.String(); !strings.Contains(got, "subject.p1") || strings.Contains(got, "subject.p2") {
		t.Errorf("domP1 was not rolled back after PIP_NOT_DECLARED: %s", got)
	}

	// Removing subject.p1 while adding subject.p2 (overallRemovalOnly == false) and resubmitting unchanged domC succeeds (ADR-0112 R3).
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"domC","component":"c","resourceType":"C","operation":"READ","roles":["ROLE_C"],"condition":"subject.p1 == 'v'","id":"`+domCRule+`"}
		],
		"domainPIPs": [
			{"domain":"domP1","name":"subject.p2","pipType":"TOKEN","claim":"p2"}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("PUT unchanged domC while replacing PIP = %d %s, want 200 (ADR-0112 R3)", r.Code, r.Body)
	}

	// Non-R17 write with: dup in domA + invalid domB (missing PIP) + unchanged domC (must NOT be reported!) +
	// stored collision against domStored + invalid PIP -> reports all independent errors except unchanged domC.
	rec := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"domA","component":"a","resourceType":"A","operation":"READ","roles":["ROLE_1"],"id":"`+dupARule+`"},
			{"domain":"domA","component":"a","resourceType":"A","operation":"READ","roles":["ROLE_2"],"id":"`+dupARule+`"},
			{"domain":"domB","component":"b","resourceType":"B","operation":"READ","roles":["ROLE_B"],"condition":"subject.missingB == 'x'"},
			{"domain":"domC","component":"c","resourceType":"C","operation":"READ","roles":["ROLE_C"],"condition":"subject.p1 == 'v'","id":"`+domCRule+`"},
			{"domain":"domCol","component":"x","resourceType":"X","operation":"READ","roles":["ROLE_X"],"id":"`+storedRule+`"}
		],
		"domainPIPs": [
			{"domain":"domP2","name":"subject.bad","pipType":"TOKEN"}
		]
	}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("joint non-R17 errors = %d %s, want 400", rec.Code, rec.Body)
	}
	gotErr := rec.Body.String()
	if strings.Contains(gotErr, domCSets[0].PolicySetID) {
		t.Errorf("unchanged domC root %s was erroneously reported under ADR-0112 R3: %s", domCSets[0].PolicySetID, gotErr)
	}
	for _, want := range []string{dupARule, "subject.missingB", storedRule, "subject.bad"} {
		if !strings.Contains(gotErr, want) {
			t.Errorf("joint refusal missing %q: %s", want, gotErr)
		}
	}
}

func TestConfigImportAndDomainPolicies_MigratedUnknownAndPrecedenceRegressions(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// (a) Deactivating migrated DEFAULT root with PolicySet.Iterate.Unknown + two uppercase hex-letter duplicate rule IDs
	// carrying distinct Rule.Unknown and CustomPredicate.Unknown preserves every unknown map at its exact JSON path.
	const (
		dupRoot = "6a000000-0000-4000-8000-0000000000a1"
		dupPol  = "6b000000-0000-4000-8000-0000000000b2"
		dupRule = "6c000000-0000-4000-8000-0000000000c3"
	)
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
		dupRoot, `{
			"policySetId":"`+strings.ToUpper(dupRoot)+`","name":"MigDup","type":"DEFAULT","status":"ACTIVE",
			"combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true",
			"iterate":{"foreach":"subject.items","combiningAlgorithm":"DENY_UNLESS_PERMIT","itExtra":"i1"},
			"policies":[{
				"policyId":"`+strings.ToUpper(dupPol)+`","name":"P","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true",
				"rules":[
					{"ruleId":"`+strings.ToUpper(dupRule)+`","ruleType":"DEFAULT","effect":"ALLOW","target":"true","condition":"true","rExtra":"one","customPredicate":{"predicate":"p","params":{},"cpExtra":"c1"}},
					{"ruleId":"`+strings.ToUpper(dupRule)+`","ruleType":"DEFAULT","effect":"DENY","target":"true","condition":"true","rExtra":"two","customPredicate":{"predicate":"q","params":{},"cpExtra":"c2"}}
				]
			}]
		}`)
	execV4Aware(t, config, `UPDATE collection_sizes SET item_bytes = 5000, item_count = 1 WHERE form IN ('v3_policySets', 'v4_policySets')`)
	// Request-body duplicates in config/import are refused under ADR-0112 R4 Clause 1 / R17,
	// whereas PATCH /access/v1/policySets/{id} deactivates the migrated root via R17 without
	// repeating duplicate IDs in the request body and preserves all nested Unknown fields.
	refusedWith(t, request(t, mux, http.MethodPost, importPath, `[{
		"policySetId":"`+dupRoot+`","name":"MigDup","type":"DEFAULT","status":"INACTIVE",
		"combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true",
		"iterate":{"foreach":"subject.items","combiningAlgorithm":"DENY_UNLESS_PERMIT"},
		"policies":[{
			"policyId":"`+dupPol+`","name":"P","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true",
			"rules":[
				{"ruleId":"`+dupRule+`","ruleType":"DEFAULT","effect":"ALLOW","target":"true","condition":"true","customPredicate":{"predicate":"p","params":{}}},
				{"ruleId":"`+dupRule+`","ruleType":"DEFAULT","effect":"DENY","target":"true","condition":"true","customPredicate":{"predicate":"q","params":{}}}
			]
		}]
	}]`), "DUPLICATE_ELEMENT "+dupRule)
	if r := request(t, mux, http.MethodPatch, policySetBase+dupRoot, `{"status":"INACTIVE"}`); r.Code != http.StatusOK {
		t.Fatalf("R17 deactivate migrated dup root via PATCH = %d %s", r.Code, r.Body)
	}
	var rawAfter []byte
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document::text FROM policy_sets WHERE tenant = 'acme' AND id = $1`, dupRoot).Scan(&rawAfter); err != nil {
		t.Fatalf("read deactivated root: %v", err)
	}
	var docAfter map[string]any
	if err := json.Unmarshal(rawAfter, &docAfter); err != nil {
		t.Fatalf("unmarshal deactivated root: %v", err)
	}
	iterObj, _ := docAfter["iterate"].(map[string]any)
	if iterObj["itExtra"] != "i1" {
		t.Errorf("iterate.itExtra = %v, want i1 (full doc: %s)", iterObj["itExtra"], rawAfter)
	}
	polsAfter, _ := docAfter["policies"].([]any)
	rulesAfter, _ := polsAfter[0].(map[string]any)["rules"].([]any)
	r0 := rulesAfter[0].(map[string]any)
	r1 := rulesAfter[1].(map[string]any)
	if r0["rExtra"] != "one" || r0["customPredicate"].(map[string]any)["cpExtra"] != "c1" ||
		r1["rExtra"] != "two" || r1["customPredicate"].(map[string]any)["cpExtra"] != "c2" {
		t.Errorf("retained rule unknowns mismatch: r0=%v r1=%v", r0, r1)
	}

	// (b) Top-level status precedence over earlier uppercase hex-letter nested ACTIVE of same UUID + promoting nested DRAFT.
	const (
		earlyRoot = "00000000-0000-4000-8000-000000000010"
		sharedSet = "7a000000-0000-4000-8000-0000000000a0"
		nestDraft = "7b000000-0000-4000-8000-0000000000b1"
	)
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb),
		('acme', $3, 'DRAFT', 'DEFAULT', NULL, $4::jsonb)`,
		earlyRoot, `{"policySetId":"`+earlyRoot+`","name":"Early","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policySets":[{"policySetId":"`+strings.ToUpper(sharedSet)+`","name":"NestedActive","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"},{"policySetId":"`+strings.ToUpper(nestDraft)+`","name":"NestedDraft","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}]}`,
		sharedSet, `{"policySetId":"`+sharedSet+`","name":"TopDraft","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`)
	rProm := request(t, mux, http.MethodPost, importPath, `[{"policySetId":"`+sharedSet+`","name":"TopDraftEdited"},{"policySetId":"`+nestDraft+`","name":"PromotedDraft"}]`)
	if rProm.Code != http.StatusOK {
		t.Fatalf("import omitted-status precedence + promote = %d %s", rProm.Code, rProm.Body)
	}
	var promRes []model.PolicySet
	if err := json.Unmarshal(rProm.Body.Bytes(), &promRes); err != nil || len(promRes) != 2 || promRes[0].Status != "DRAFT" || promRes[1].Status != "DRAFT" {
		t.Errorf("resolved statuses = %+v (err=%v), want both DRAFT", promRes, err)
	}
	// Verify promoted nested occurrence was actually excised from earlyRoot.
	earlyAfter := request(t, mux, http.MethodGet, policySetBase+earlyRoot, "")
	if earlyAfter.Code != http.StatusOK || strings.Contains(strings.ToLower(earlyAfter.Body.String()), nestDraft) {
		t.Errorf("earlyRoot still contains promoted nested set %s: %d %s", nestDraft, earlyAfter.Code, earlyAfter.Body)
	}

	// (d) Sparse migrated unchanged root omitting JSON policySetId caught by BOTH CheckImportDuplicates (config/import)
	// and StoredDuplicates (PUT domainPolicies).
	const sparseRoot = "80000000-0000-4000-8000-000000000010"
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'INACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
		sparseRoot, `{"name":"SparseRoot","type":"DEFAULT","status":"INACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`)
	refusedWith(t, request(t, mux, http.MethodPost, importPath, `[{"policySetId":"80000000-0000-4000-8000-000000000099","name":"Wrap","policySets":[{"policySetId":"`+sparseRoot+`","name":"Collide"}]}]`),
		"DUPLICATE_ELEMENT "+sparseRoot)

	derivedSets, _ := model.Build("otherDom", []model.Record{{Component: strPtr("comp"), ResourceType: "Res", Operation: "READ", Roles: []string{"ROLE_A"}}})
	derivedSetID := derivedSets[0].PolicySetID
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'INACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
		derivedSetID, `{"name":"SparseKeptDefault","type":"DEFAULT","status":"INACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`)
	refusedWith(t, request(t, mux, http.MethodPut, policiesPath+"otherDom",
		`[{"component":"comp","resourceType":"Res","operation":"READ","roles":["ROLE_A"]}]`),
		"DUPLICATE_ELEMENT "+derivedSetID)
	var keptType string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT type FROM policy_sets WHERE tenant = 'acme' AND id = $1`, derivedSetID).Scan(&keptType); err != nil || keptType != "DEFAULT" {
		t.Errorf("sparse kept root after refused PUT domainPolicies = %q (err=%v), want DEFAULT", keptType, err)
	}

	// (e) Mixed removal/edit in BOTH config/import and PUT allDomains:
	// two same-ID/same-parent migrated uppercase rules with distinct known fields and Unknown metadata;
	// retaining ONLY the second alongside a non-removal edit exercises CarryUnknown Pass 1 and preserves "second".
	const (
		mixRoot  = "6d000000-0000-4000-8000-0000000000d1"
		mixPol   = "6d000000-0000-4000-8000-0000000000d2"
		mixRule  = "6d000000-0000-4000-8000-0000000000d3"
		ancRule  = "6e000000-0000-4000-8000-0000000000e0"
		mixSRule = "6e000000-0000-4000-8000-0000000000e1"
	)
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'INACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
		mixRoot, `{"policySetId":"`+strings.ToUpper(mixRoot)+`","name":"MixOrig","type":"DEFAULT","status":"INACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policies":[{"policyId":"`+strings.ToUpper(mixPol)+`","name":"P","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","rules":[`+
			`{"ruleId":"`+strings.ToUpper(mixRule)+`","ruleType":"DEFAULT","effect":"ALLOW","target":"true","condition":"true","u":"first"},`+
			`{"ruleId":"`+strings.ToUpper(mixRule)+`","ruleType":"DEFAULT","effect":"DENY","target":"true","condition":"true","u":"second"}`+
			`]}]}`)
	if r := request(t, mux, http.MethodPost, importPath, `[{
		"policySetId":"`+mixRoot+`","name":"MixEdited","type":"DEFAULT","status":"INACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true",
		"policies":[{"policyId":"`+mixPol+`","name":"P","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","rules":[
			{"ruleId":"`+mixRule+`","ruleType":"DEFAULT","effect":"DENY","target":"true","condition":"true"}
		]}]
	}]`); r.Code != http.StatusOK {
		t.Fatalf("config/import mixed removal+edit = %d %s", r.Code, r.Body)
	}
	var mixImportU string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->'policies'->0->'rules'->0->>'u' FROM policy_sets WHERE tenant = 'acme' AND id = $1`, mixRoot).Scan(&mixImportU); err != nil || mixImportU != "second" {
		t.Errorf("config/import mixed surviving rule u = %q (err=%v), want second", mixImportU, err)
	}

	// Parallel PUT allDomains case: retained leading anchor rule keeps PolicySetID & PolicyID identical so Pass 1 (byAncOwn) matches!
	mixAnc := model.Record{Component: strPtr("c"), ResourceType: "Mix", Operation: "READ", Roles: []string{"ROLE_ANCHOR"}, ID: strPtr(ancRule)}
	mixR1 := model.Record{Component: strPtr("c"), ResourceType: "Mix", Operation: "READ", Roles: []string{"ROLE_FIRST"}, ID: strPtr(mixSRule)}
	mixR2 := model.Record{Component: strPtr("c"), ResourceType: "Mix", Operation: "READ", Roles: []string{"ROLE_SECOND"}, ID: strPtr(mixSRule)}
	mixBuilt, _, _ := model.BuildAllDomains([]model.DomainRecord{{Domain: "mixDom", Record: mixAnc}, {Domain: "mixDom", Record: mixR1}, {Domain: "mixDom", Record: mixR2}})
	mixBuilt["mixDom"][0].Policies[0].Rules[1].RuleID = strings.ToUpper(mixSRule)
	mixBuilt["mixDom"][0].Policies[0].Rules[1].Unknown = map[string]json.RawMessage{"u": json.RawMessage(`"first"`)}
	mixBuilt["mixDom"][0].Policies[0].Rules[2].RuleID = strings.ToUpper(mixSRule)
	mixBuilt["mixDom"][0].Policies[0].Rules[2].Unknown = map[string]json.RawMessage{"u": json.RawMessage(`"second"`)}
	mixSimpRaw, _ := document(mixBuilt["mixDom"][0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'mixDom', $2::jsonb)`,
		mixBuilt["mixDom"][0].PolicySetID, string(mixSimpRaw))
	execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = item_bytes + 5000, item_count = item_count + 1 WHERE form IN ('v3_policySets', 'v4_policySets')`)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPolicies":[`+
		`{"domain":"mixDom","component":"c","resourceType":"Mix","operation":"READ","roles":["ROLE_ANCHOR"],"id":"`+ancRule+`"},`+
		`{"domain":"mixDom","component":"c","resourceType":"Mix","operation":"READ","roles":["ROLE_SECOND"],"id":"`+mixSRule+`"},`+
		`{"domain":"mixDom2","component":"c","resourceType":"Added","operation":"READ","roles":["ROLE_NEW"]}`+
		`]}`); r.Code != http.StatusOK {
		t.Fatalf("PUT allDomains mixed removal+edit = %d %s", r.Code, r.Body)
	}
	var mixAllDomU string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->'policies'->0->'rules'->1->>'u' FROM policy_sets WHERE tenant = 'acme' AND id = $1`, mixBuilt["mixDom"][0].PolicySetID).Scan(&mixAllDomU); err != nil || mixAllDomU != "second" {
		t.Errorf("PUT allDomains mixed surviving rule u = %q (err=%v), want second", mixAllDomU, err)
	}
}

func mustJSONStr(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal(%q): %v", s, err)
	}
	return string(b)
}

func TestAllDomains_RetainedSQLIdentityV3AndSizing(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Seed a migrated PIP whose SQL name is subject.real while JSON name is stale subject.stale,
	// synced to collection_sizes/tenant_collection_sizes.
	const staleDoc = `{"cacheable":false,"claim":"r","domain":"dSqlName","name":"subject.stale","pipType":"TOKEN","type":"UUID"}`
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.real', 'dSqlName', '`+staleDoc+`')`)
	tidJSON, _ := tenantID("acme")
	seedItems, _, err := buildTenantPIPs("acme", []tenantPIPInput{{
		name:   "subject.real",
		domain: sql.NullString{String: "dSqlName", Valid: true},
		raw:    []byte(staleDoc),
	}}, tidJSON, false)
	if err != nil || len(seedItems) != 1 {
		t.Fatalf("buildTenantPIPs seed = (len=%d, err=%v)", len(seedItems), err)
	}
	execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_pips'`, len(seedItems[0]))
	execArgs(t, config, `INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('acme', 'v3_pips', $1, 1)`, len(seedItems[0]))

	// Upload a new subject.stale in ANOTHER domain dOther while retaining dSqlName untouched.
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"dOther","name":"subject.stale","pipType":"TOKEN","claim":"other-stale"}
	]}`); r.Code != http.StatusOK {
		t.Fatalf("PUT dOther subject.stale = %d %s, want 200", r.Code, r.Body)
	}
	v3Body := request(t, mux, http.MethodGet, "/access/v3/config/pips", "")
	if v3Body.Code != http.StatusOK ||
		strings.Count(v3Body.Body.String(), `"name":"subject.real"`) != 1 ||
		strings.Count(v3Body.Body.String(), `"name":"subject.stale"`) != 1 {
		t.Errorf("v3 pips = %d %s, want 1 subject.real and 1 subject.stale", v3Body.Code, v3Body.Body)
	}
	colPIP := readDBCollectionSize(t, config, collectionFormV3PIPs)
	if colPIP.itemCount != 2 || v3ResponseBytes(collectionPIPs, colPIP.itemBytes, colPIP.itemCount) != int64(len(v3Body.Body.Bytes())) {
		t.Errorf("v3_pips collection_sizes = %+v (respBytes=%d), want count=2 exact respBytes=%d",
			colPIP, v3ResponseBytes(collectionPIPs, colPIP.itemBytes, colPIP.itemCount), len(v3Body.Body.Bytes()))
	}
	tenantPIP, ok := readDBTenantCollectionSize(t, config, "acme", collectionFormV3PIPs)
	if !ok || tenantPIP != colPIP {
		t.Errorf("tenant_collection_sizes(acme, v3_pips) = (%+v, %t), want exact match %+v", tenantPIP, ok, colPIP)
	}
}

func TestAllDomains_WarningsCountersMultiPIPAndLimits(t *testing.T) {
	config := migratedDatabase(t)
	log := &recordLog{}
	srv := newServer(t, poolOn(t, config), log, "acme")
	mux := handlerFor(t, srv.PublicPort())

	// 1. GET allDomains logs NO warning when nothing is skipped, and logs a warning when a rule is skipped.
	if r := request(t, mux, http.MethodGet, allDomainsPath, ""); r.Code != http.StatusOK {
		t.Fatalf("GET empty = %d", r.Code)
	}
	if len(log.warned()) != 0 {
		t.Errorf("unexpected warnings on clean GET: %v", log.warned())
	}
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('acme', '91000000-0000-4000-8000-000000000001', 'ACTIVE', 'SIMPLIFIED', 'warnDom', $1::jsonb)`,
		`{"policySetId":"91000000-0000-4000-8000-000000000001","name":"WarnSet","type":"SIMPLIFIED","domain":"warnDom","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"resourceType == 'W'","policies":[{"policyId":"91000000-0000-4000-8000-000000000002","name":"P","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"operation == 'READ'","rules":[{"ruleId":"91000000-0000-4000-8000-000000000003","ruleType":"DEFAULT","effect":"ALLOW","target":"true","condition":"true"}]}]}`)
	if r := request(t, mux, http.MethodGet, allDomainsPath, ""); r.Code != http.StatusOK {
		t.Fatalf("GET skipped = %d", r.Code)
	}
	if len(log.warned()) == 0 {
		t.Errorf("GET with skipped simplified rule did not emit warning")
	}
	exec(t, config, `DELETE FROM policy_sets WHERE tenant = 'acme'`)

	// 2. Multi-domain PUT with 2+ PIPs in same domain, 2+ kept PIPs, Unknown on PIP preserved,
	// INACTIVE + domainless SIMPLIFIED sets preserved in updated domain, and exact counter tracking.
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"dA","component":"c","resourceType":"A","operation":"READ","roles":["ROLE_A"],"id":"92000000-0000-4000-8000-000000000001"},
			{"domain":"dB","component":"c","resourceType":"B","operation":"READ","roles":["ROLE_B"],"id":"92000000-0000-4000-8000-000000000002"}
		],
		"domainPIPs": [
			{"domain":"dA","name":"subject.a1","pipType":"TOKEN","claim":"a1"},
			{"domain":"dA","name":"subject.a2","pipType":"TOKEN","claim":"a2"},
			{"domain":"dB","name":"subject.b1","pipType":"TOKEN","claim":"b1"},
			{"domain":"dB","name":"subject.b2","pipType":"TOKEN","claim":"b2"}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("seed multi-domain = %d %s", r.Code, r.Body)
	}
	// Seed unknown key on subject.a1 and an INACTIVE SIMPLIFIED set in dA, then sync counters to exact DB parity.
	exec(t, config, `UPDATE pips SET document = jsonb_set(document, '{pipMeta}', '"kept-pip"') WHERE tenant = 'acme' AND name = 'subject.a1'`)
	inactDA, _ := model.Build("dA", []model.Record{{ResourceType: "InactA", Operation: "READ", Roles: []string{"ROLE_IA"}, ID: strPtr("92000000-0000-4000-8000-000000000009")}})
	inactDA[0].Status = "INACTIVE"
	inactRaw, _ := document(inactDA[0])
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'INACTIVE', 'SIMPLIFIED', 'dA', $2::jsonb)`,
		inactDA[0].PolicySetID, string(inactRaw))
	computeDBUsage := func() validate.Usage {
		conn := pgtest.Connect(t, config)
		var u validate.Usage
		rows, err := conn.Query(context.Background(), `SELECT document::text FROM policy_sets WHERE tenant = 'acme'`)
		if err != nil {
			t.Fatalf("query policy_sets: %v", err)
		}
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				t.Fatalf("scan policy_set: %v", err)
			}
			canon, err := model.Canonical(raw)
			if err != nil {
				t.Fatalf("Canonical policy_set: %v", err)
			}
			var ps model.PolicySet
			if err := json.Unmarshal(canon, &ps); err != nil {
				t.Fatalf("unmarshal policy_set: %v", err)
			}
			u.Bytes += int64(len(canon))
			u.Elements += int64(model.CountPolicySetElements(&ps))
		}
		rows.Close()
		pRows, err := conn.Query(context.Background(), `SELECT document::text FROM pips WHERE tenant = 'acme'`)
		if err != nil {
			t.Fatalf("query pips: %v", err)
		}
		for pRows.Next() {
			var raw []byte
			if err := pRows.Scan(&raw); err != nil {
				t.Fatalf("scan pip: %v", err)
			}
			canon, err := model.Canonical(raw)
			if err != nil {
				t.Fatalf("Canonical pip: %v", err)
			}
			u.Bytes += int64(len(canon))
			u.Elements++
		}
		pRows.Close()
		return u
	}
	baseUsage := computeDBUsage()
	execArgs(t, config, `UPDATE admin_state SET source_bytes = $1, source_elements = $2`, baseUsage.Bytes, baseUsage.Elements)
	v3PIPBeforeBody := request(t, mux, http.MethodGet, "/access/v3/config/pips", "").Body.Bytes()
	var v3BeforeEnv struct {
		Pips []json.RawMessage `json:"pips"`
	}
	if err := json.Unmarshal(v3PIPBeforeBody, &v3BeforeEnv); err != nil {
		t.Fatalf("decode v3 pips before: %v", err)
	}
	var pipItemBytesBefore int64
	for _, it := range v3BeforeEnv.Pips {
		pipItemBytesBefore += int64(len(it))
	}
	pipItemCountBefore := int64(len(v3BeforeEnv.Pips))
	execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = $2 WHERE form = 'v3_pips'`,
		pipItemBytesBefore, pipItemCountBefore)
	execArgs(t, config, `UPDATE tenant_collection_sizes SET item_bytes = $1, item_count = $2 WHERE tenant = 'acme' AND form = 'v3_pips'`,
		pipItemBytesBefore, pipItemCountBefore)

	// Update dA policies (referencing 2nd kept PIP subject.b2) and dA PIPs (keeping subject.a1 to verify pipMeta carried).
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies": [
			{"domain":"dA","component":"c","resourceType":"A","operation":"READ","roles":["ROLE_A"],"condition":"subject.b2 == 'ok'","id":"92000000-0000-4000-8000-000000000001"}
		],
		"domainPIPs": [
			{"domain":"dA","name":"subject.a1","pipType":"TOKEN","claim":"a1-new"},
			{"domain":"dA","name":"subject.a2","pipType":"TOKEN","claim":"a2"}
		]
	}`); r.Code != http.StatusOK {
		t.Fatalf("PUT partial update = %d %s", r.Code, r.Body)
	}
	var keptPipMeta string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT document->>'pipMeta' FROM pips WHERE tenant = 'acme' AND name = 'subject.a1'`).Scan(&keptPipMeta); err != nil || keptPipMeta != "kept-pip" {
		t.Errorf("pipMeta after PUT allDomains = %q (err=%v), want kept-pip", keptPipMeta, err)
	}
	// Verify INACTIVE SIMPLIFIED set in dA survived!
	var inactCount int
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT count(*) FROM policy_sets WHERE tenant = 'acme' AND id = $1`, inactDA[0].PolicySetID).Scan(&inactCount); err != nil || inactCount != 1 {
		t.Errorf("INACTIVE SIMPLIFIED set in dA count = %d (err=%v), want 1", inactCount, err)
	}
	// Exact counter verification: admin_state, collection_sizes (v3_policySets & v3_pips), and tenant_collection_sizes (acme, v3_pips).
	wantUsageAfter := computeDBUsage()
	uAfter := adminCounters(t, config)
	if uAfter != wantUsageAfter {
		t.Errorf("admin_state after partial-domain PUT = %+v, want exact %+v", uAfter, wantUsageAfter)
	}
	v3PSAfter := request(t, mux, http.MethodGet, "/access/v3/config/policySets", "").Body.Bytes()
	colPSAfter := readDBCollectionSize(t, config, collectionFormV3PolicySets)
	if colPSAfter.itemCount != 2 || v3ResponseBytes(collectionPolicySets, colPSAfter.itemBytes, colPSAfter.itemCount) != int64(len(v3PSAfter)) {
		t.Errorf("v3_policySets collection_sizes = %+v (respBytes=%d), want count=2 and exact respBytes=%d",
			colPSAfter, v3ResponseBytes(collectionPolicySets, colPSAfter.itemBytes, colPSAfter.itemCount), len(v3PSAfter))
	}
	v3PIPAfter := request(t, mux, http.MethodGet, "/access/v3/config/pips", "").Body.Bytes()
	colPIPAfter := readDBCollectionSize(t, config, collectionFormV3PIPs)
	if colPIPAfter.itemCount != 4 || v3ResponseBytes(collectionPIPs, colPIPAfter.itemBytes, colPIPAfter.itemCount) != int64(len(v3PIPAfter)) {
		t.Errorf("v3_pips collection_sizes = %+v (respBytes=%d), want count=4 and exact respBytes=%d",
			colPIPAfter, v3ResponseBytes(collectionPIPs, colPIPAfter.itemBytes, colPIPAfter.itemCount), len(v3PIPAfter))
	}
	tenantPIPAfter, okTenantPIP := readDBTenantCollectionSize(t, config, "acme", collectionFormV3PIPs)
	if !okTenantPIP || tenantPIPAfter != colPIPAfter {
		t.Errorf("tenant_collection_sizes(acme, v3_pips) = (%+v, %t), want exact match with collection_sizes %+v",
			tenantPIPAfter, okTenantPIP, colPIPAfter)
	}

	// 3. Re-uploading identical dA PIPs alone is a 0-revision no-op (pipsSame == true).
	pipRev0 := pipsRev(t, config)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPIPs": [
			{"domain":"dA","name":"subject.a1","pipType":"TOKEN","claim":"a1-new"},
			{"domain":"dA","name":"subject.a2","pipType":"TOKEN","claim":"a2"}
		]
	}`); r.Code != http.StatusOK || pipsRev(t, config) != pipRev0 {
		t.Errorf("identical PIP re-upload = %d (rev %d vs %d), want 200 no-op", r.Code, pipsRev(t, config), pipRev0)
	}

	// 4. MaxCollectionBytes enforced for BOTH policySets and pips on PUT allDomains.
	saved := srv.st.limits
	srv.st.limits.MaxCollectionBytes = 100
	if r := request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPolicies":[{"domain":"dA","component":"c","resourceType":"A","operation":"READ","roles":["ROLE_VERY_LONG_NAME_EXCEEDING_LIMIT"]}]}`); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "LIMIT_EXCEEDED") {
		t.Errorf("PUT over policySets MaxCollectionBytes = %d %s, want 400 LIMIT_EXCEEDED", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodPut, allDomainsPath,
		`{"domainPIPs":[{"domain":"dA","name":"subject.big","pipType":"TOKEN","claim":"`+strings.Repeat("c", 200)+`"}]}`); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "LIMIT_EXCEEDED") {
		t.Errorf("PUT over pips MaxCollectionBytes = %d %s, want 400 LIMIT_EXCEEDED", r.Code, r.Body)
	}
	srv.st.limits = saved
}

func TestPolicySetCRUDAndAllDomains_ADR0112R2R17R20(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Seed a MAPPING PIP and a HEADER PIP plus a GENERAL PIP referencing the HEADER PIP.
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"d1","name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p1"]}}},
		{"domain":"d1","name":"subject.hdr","pipType":"HEADER","header":"X-Hdr"},
		{"domain":"d2","name":"subject.gen","pipType":"GENERAL","url":"http://svc/g","requestAttributes":{"h":"${subject.hdr}"}}
	]}`); r.Code != http.StatusOK {
		t.Fatalf("seed PIPs = %d %s", r.Code, r.Body)
	}

	// ADR-0112 R2: CRUD policy set routes and putAllDomains refuse references to MAPPING PIP names.
	const refMapID = "89000000-0000-4000-8000-000000000001"
	refusedWith(t, request(t, mux, http.MethodPost, policySetBase[:len(policySetBase)-1], `{
		"policySetId":"`+refMapID+`","name":"RefMapping","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT",
		"target":"subject.permissions.billing == 'x'"
	}`), "PIP_NOT_DECLARED "+refMapID)
	if r := request(t, mux, http.MethodPut, allDomainsPath, `{
		"domainPolicies":[{"domain":"d1","component":"c","resourceType":"Order","operation":"READ","roles":["ROLE_A"],"condition":"subject.permissions.billing == 'x'"}]
	}`); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), `"code":"PIP_NOT_DECLARED"`) {
		t.Errorf("PUT allDomains referencing MAPPING PIP = %d %s, want 400 PIP_NOT_DECLARED", r.Code, r.Body)
	}

	// Create valid root + nested set referencing an undeclared PIP via SQL to test R17 nested deactivation.
	const (
		rootID   = "8a000000-0000-4000-8000-000000000001"
		nestedID = "8b000000-0000-4000-8000-000000000002"
	)
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
		rootID, `{"policySetId":"`+rootID+`","name":"Root","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"subject.missing == 'x'","policySets":[{"policySetId":"`+nestedID+`","name":"Nested","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}]}`)

	// ADR-0112 R17: deactivating a nested policy set does NOT waive validation of the parent tree.
	refusedWith(t, request(t, mux, http.MethodPatch, policySetBase+nestedID, `{"status":"INACTIVE"}`), "PIP_NOT_DECLARED "+rootID)
	// Deactivating the top-level policy set DOES succeed under R17.
	if r := request(t, mux, http.MethodPatch, policySetBase+rootID, `{"status":"INACTIVE"}`); r.Code != http.StatusOK {
		t.Fatalf("PATCH root status INACTIVE under R17 = %d %s, want 200", r.Code, r.Body)
	}

	// ADR-0112 R17, R20: putAllDomains refuses removing or re-typing subject.hdr while subject.gen in d2 depends on it.
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"d1","name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p1"]}}}
	]}`), "PIP_NOT_DECLARED subject.gen")
	refusedWith(t, request(t, mux, http.MethodPut, allDomainsPath, `{"domainPIPs":[
		{"domain":"d1","name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p1"]}}},
		{"domain":"d1","name":"subject.hdr","pipType":"GENERAL","url":"http://svc/retyped"}
	]}`), "FORMAT_INVALID subject.gen")
}
