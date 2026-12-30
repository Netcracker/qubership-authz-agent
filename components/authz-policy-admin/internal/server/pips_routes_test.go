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
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

const (
	pipImportPath     = "/access/v1/pip/import"
	pipExportPath     = "/access/v1/pip/export"
	pipReplaceAllPath = "/access/v1/pip/replaceAll"
	pipDeleteBase     = "/access/v1/pip/delete/"
)

func pipsRev(t *testing.T, config *pgx.ConnConfig) int64 {
	t.Helper()
	return revision(t, config, collectionPIPs)
}

func formatOptString(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func actualStoredUsage(t *testing.T, config *pgx.ConnConfig) validate.Usage {
	t.Helper()
	conn := pgtest.Connect(t, config)
	var u validate.Usage

	rows, err := conn.Query(context.Background(), `SELECT document::text FROM policy_sets`)
	if err != nil {
		t.Fatalf("read policy_sets: %v", err)
	}
	for rows.Next() {
		var doc []byte
		if err := rows.Scan(&doc); err != nil {
			t.Fatalf("scan policy_sets: %v", err)
		}
		var ps model.PolicySet
		if err := json.Unmarshal(doc, &ps); err != nil {
			t.Fatalf("unmarshal policy_set: %v", err)
		}
		sz, err := model.MeasurementBytes(doc)
		if err != nil {
			t.Fatalf("measure policy_set: %v", err)
		}
		u.Bytes += sz
		u.Elements += int64(model.CountPolicySetElements(&ps))
	}
	rows.Close()

	rows, err = conn.Query(context.Background(), `SELECT document::text FROM pips`)
	if err != nil {
		t.Fatalf("read pips: %v", err)
	}
	for rows.Next() {
		var doc []byte
		if err := rows.Scan(&doc); err != nil {
			t.Fatalf("scan pips: %v", err)
		}
		sz, err := model.MeasurementBytes(doc)
		if err != nil {
			t.Fatalf("measure pip: %v", err)
		}
		u.Bytes += sz
		u.Elements++
	}
	rows.Close()
	return u
}

func assertAdminCountersMatchStored(t *testing.T, config *pgx.ConnConfig) {
	t.Helper()
	got := adminCounters(t, config)
	want := actualStoredUsage(t, config)
	if got != want {
		t.Errorf("admin_state = %+v, want actual stored usage %+v", got, want)
	}
}

func TestPIPs_ImportExportReplaceAllDeleteLifecycle(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Empty export returns [] and empty import is a no-op.
	rec := request(t, mux, http.MethodGet, pipExportPath, "")
	if rec.Code != http.StatusOK || rec.Body.String() != "[]" {
		t.Fatalf("GET empty export = %d %s, want 200 []", rec.Code, rec.Body)
	}
	rev0 := pipsRev(t, config)
	rec = request(t, mux, http.MethodPost, pipImportPath, `[]`)
	if rec.Code != http.StatusOK || rec.Body.String() != "[]" {
		t.Fatalf("POST empty import = %d %s, want 200 []", rec.Code, rec.Body)
	}
	if rev := pipsRev(t, config); rev != rev0 {
		t.Errorf("pips revision after empty import = %d, want %d", rev, rev0)
	}

	// Import preserves request order (z before a), canonicalizes numbers per PostgreSQL numeric
	// (1e2 -> 100, 1.50e1 -> 15.0, -0 -> 0, while 1.00 preserves display scale), drops tenantId,
	// and stores both domain-scoped and domainless PIPs.
	importBody := `[
		{"name":"subject.z","pipType":"TOKEN","claim":"z","domain":"billing","tenantId":"ignored","requestAttributes":{"exp":1e2,"scaled":1.50e1,"negZero":-0,"keepScale":1.00}},
		{"name":"subject.a","pipType":"HEADER","header":"X-Org","domain":""}
	]`
	rec = request(t, mux, http.MethodPost, pipImportPath, importBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import = %d %s, want 200", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), `"tenantId"`) {
		t.Errorf("POST import response contains tenantId: %s", rec.Body)
	}
	var imported []model.PIP
	if err := json.Unmarshal(rec.Body.Bytes(), &imported); err != nil {
		t.Fatalf("unmarshal import response: %v", err)
	}
	if len(imported) != 2 || imported[0].Name != "subject.z" || imported[1].Name != "subject.a" {
		t.Fatalf("POST import order = %+v, want [subject.z, subject.a]", imported)
	}
	if imported[0].Domain == nil || *imported[0].Domain != "billing" {
		t.Errorf("subject.z domain = %q, want %q", formatOptString(imported[0].Domain), "billing")
	}
	if imported[1].Domain != nil {
		t.Errorf("subject.a domain = %q, want <nil>", formatOptString(imported[1].Domain))
	}
	wantAttrs := `{"exp":100,"keepScale":1.00,"negZero":0,"scaled":15.0}`
	if string(imported[0].RequestAttributes) != wantAttrs {
		t.Errorf("subject.z requestAttributes = %s, want %s", imported[0].RequestAttributes, wantAttrs)
	}
	assertAdminCountersMatchStored(t, config)

	// Identical re-import is a no-op (no revision bump).
	rev1 := pipsRev(t, config)
	rec = request(t, mux, http.MethodPost, pipImportPath, importBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-import = %d %s, want 200", rec.Code, rec.Body)
	}
	if rev := pipsRev(t, config); rev != rev1 {
		t.Errorf("pips revision after identical re-import = %d, want %d", rev, rev1)
	}

	// GET /access/v1/pip/export sorts ascending by name COLLATE "C", includes both domain-scoped
	// and domainless PIPs, and omits tenantId and domain (on domainless PIPs).
	rec = request(t, mux, http.MethodGet, pipExportPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET export = %d %s, want 200", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), `"tenantId"`) {
		t.Errorf("GET export contains tenantId: %s", rec.Body)
	}
	var exported []model.PIP
	if err := json.Unmarshal(rec.Body.Bytes(), &exported); err != nil {
		t.Fatalf("unmarshal export: %v", err)
	}
	if len(exported) != 2 || exported[0].Name != "subject.a" || exported[1].Name != "subject.z" {
		t.Fatalf("GET export = %+v, want [subject.a, subject.z]", exported)
	}
	if exported[0].Domain != nil || exported[1].Domain == nil || *exported[1].Domain != "billing" {
		t.Errorf("GET export domains = (%q, %q), want (<nil>, billing)",
			formatOptString(exported[0].Domain), formatOptString(exported[1].Domain))
	}

	// Upsert updates existing PIP (moving subject.z to orders and then clearing its domain)
	// while keeping untouched subject.a intact.
	rec = request(t, mux, http.MethodPost, pipImportPath,
		`[{"name":"subject.z","pipType":"TOKEN","claim":"z2","domain":"orders"}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import move domain = %d %s, want 200", rec.Code, rec.Body)
	}
	if got := request(t, mux, http.MethodGet, pipsPath+"billing", ""); got.Code != http.StatusNotFound {
		t.Errorf("GET domainPIPs/billing after move = %d %s, want 404", got.Code, got.Body)
	}
	if got := request(t, mux, http.MethodGet, pipsPath+"orders", ""); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"subject.z"`) {
		t.Errorf("GET domainPIPs/orders after move = %d %s, want 200 with subject.z", got.Code, got.Body)
	}
	// Clear domain via absent domain.
	rec = request(t, mux, http.MethodPost, pipImportPath,
		`[{"name":"subject.z","pipType":"TOKEN","claim":"z2"}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import clear domain = %d %s, want 200", rec.Code, rec.Body)
	}
	if got := request(t, mux, http.MethodGet, pipsPath+"orders", ""); got.Code != http.StatusNotFound {
		t.Errorf("GET domainPIPs/orders after clear = %d %s, want 404", got.Code, got.Body)
	}
	assertAdminCountersMatchStored(t, config)

	// v3/config/pips serves domainless and domain-scoped PIPs with tenantId and merges MAPPING.
	rec = request(t, mux, http.MethodPost, pipImportPath, `[
		{"name":"subject.permissions.m1","pipType":"MAPPING","domain":"orders","productMapping":{"subject.roles":{"ROLE_A":["p1"]}}},
		{"name":"subject.permissions.m2","pipType":"MAPPING","customMapping":{"subject.roles":{"ROLE_B":["p2"]}}}
	]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import MAPPING = %d %s, want 200", rec.Code, rec.Body)
	}
	// GET /pip/export does NOT merge MAPPING PIPs.
	expRec := request(t, mux, http.MethodGet, pipExportPath, "")
	if !strings.Contains(expRec.Body.String(), `"subject.permissions.m1"`) || !strings.Contains(expRec.Body.String(), `"subject.permissions.m2"`) {
		t.Errorf("GET /pip/export should not merge MAPPING PIPs: %s", expRec.Body)
	}
	v3Rec := request(t, mux, http.MethodGet, v3PIPsPath, "")
	if v3Rec.Code != http.StatusOK {
		t.Fatalf("GET v3 pips = %d %s, want 200", v3Rec.Code, v3Rec.Body)
	}
	var v3 struct {
		PIPs []map[string]any `json:"pips"`
	}
	if err := json.Unmarshal(v3Rec.Body.Bytes(), &v3); err != nil {
		t.Fatalf("unmarshal v3 pips: %v", err)
	}
	if len(v3.PIPs) != 3 {
		t.Fatalf("v3 pips count = %d (%s), want 3 (subject.a, subject.permissions, subject.z)", len(v3.PIPs), v3Rec.Body)
	}
	for _, item := range v3.PIPs {
		if item["tenantId"] != "acme" {
			t.Errorf("v3 pip %v tenantId = %v, want acme", item["name"], item["tenantId"])
		}
		if _, hasDomain := item["domain"]; hasDomain {
			t.Errorf("v3 pip %v has domain %v, want omitted", item["name"], item["domain"])
		}
	}

	// DELETE /access/v1/pip/delete/{name} deletes existing, is a no-op on absent, and handles
	// percent-encoded names and control characters safely.
	revBeforeDel := pipsRev(t, config)
	rec = request(t, mux, http.MethodDelete, pipDeleteBase+"subject.a", "")
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
		t.Errorf("DELETE existing PIP = %d ct=%q body=%q, want empty 200", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
	if rev := pipsRev(t, config); rev != revBeforeDel+1 {
		t.Errorf("pips revision after delete = %d, want %d", rev, revBeforeDel+1)
	}
	assertAdminCountersMatchStored(t, config)

	revAbsent := pipsRev(t, config)
	for _, path := range []string{
		pipDeleteBase + "subject.missing",
		pipDeleteBase + "subject%2Emissing",
		pipDeleteBase + "bad%00name",
		pipDeleteBase + "bad%0Aname",
	} {
		rec = request(t, mux, http.MethodDelete, path, "")
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
			t.Errorf("DELETE %s = %d ct=%q body=%q, want empty 200", path, rec.Code, rec.Header().Get("Content-Type"), rec.Body)
		}
	}
	if rev := pipsRev(t, config); rev != revAbsent {
		t.Errorf("pips revision after absent/control deletes = %d, want %d", rev, revAbsent)
	}
	assertAdminCountersMatchStored(t, config)

	// Percent-encoded existing PIP name is unescaped and deleted.
	rec = request(t, mux, http.MethodDelete, pipDeleteBase+"subject%2Ez", "")
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("DELETE percent-encoded subject.z = %d %q, want empty 200", rec.Code, rec.Body)
	}
	if exp := request(t, mux, http.MethodGet, pipExportPath, ""); strings.Contains(exp.Body.String(), `"subject.z"`) {
		t.Errorf("subject.z still present after percent-encoded delete: %s", exp.Body)
	}
	assertAdminCountersMatchStored(t, config)
}

func TestPIPs_PathDomainIdentityRoundTrip(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// PUT domainPIPs with a domain containing NBSP (\u00a0) preserves the domain verbatim.
	const nbspEncoded = "a%C2%A0b"
	const nbspLiteral = "a\u00a0b"
	rec := request(t, mux, http.MethodPut, pipsPath+nbspEncoded,
		`[{"name":"subject.nbsp","pipType":"TOKEN","claim":"nbsp"}]`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT domainPIPs NBSP = %d %s, want 201", rec.Code, rec.Body)
	}
	exported := request(t, mux, http.MethodGet, pipExportPath, "")
	if exported.Code != http.StatusOK {
		t.Fatalf("GET export = %d %s, want 200", exported.Code, exported.Body)
	}
	var pips []model.PIP
	if err := json.Unmarshal(exported.Body.Bytes(), &pips); err != nil {
		t.Fatalf("unmarshal export: %v", err)
	}
	if len(pips) != 1 || pips[0].Domain == nil || *pips[0].Domain != nbspLiteral {
		t.Fatalf("exported domain = %+v, want %q", pips, nbspLiteral)
	}

	// Re-importing and replacingAll with the exported body keeps the domain verbatim and is a no-op.
	rev0 := pipsRev(t, config)
	for _, call := range []struct{ method, path string }{
		{http.MethodPost, pipImportPath},
		{http.MethodPut, pipReplaceAllPath},
	} {
		rec = request(t, mux, call.method, call.path, exported.Body.String())
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s = %d %s, want 200", call.method, call.path, rec.Code, rec.Body)
		}
		if rev := pipsRev(t, config); rev != rev0 {
			t.Errorf("%s %s bumped revision from %d to %d", call.method, call.path, rev0, rev)
		}
		if got := request(t, mux, http.MethodGet, pipsPath+nbspEncoded, ""); got.Code != http.StatusOK {
			t.Errorf("GET domainPIPs/%s after %s %s = %d, want 200", nbspEncoded, call.method, call.path, got.Code)
		}
	}
}

func TestPIPs_ImportMappingProductMappingPreservationAndUnknownKeys(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Seed a MAPPING PIP with productMapping, customMapping, and an unknown key from a future release.
	exec(t, config,
		`INSERT INTO pips (tenant, name, domain, document) VALUES (
			'acme',
			'subject.permissions.billing',
			'billing',
			'{"name":"subject.permissions.billing","pipType":"MAPPING","type":"UUID","domain":"billing","productMapping":{"subject.roles":{"ROLE_ADMIN":["p1"]}},"customMapping":{"subject.roles":{"ROLE_USER":["c1"]}},"cacheable":true,"futureFlag":42}'::jsonb
		)`)
	actual := actualStoredUsage(t, config)
	exec(t, config, `UPDATE admin_state SET source_bytes = `+itoa64(actual.Bytes)+`, source_elements = `+itoa64(actual.Elements)+` WHERE id = 1`)

	// Import omitting productMapping preserves stored productMapping and unknown key, while replacing customMapping.
	rec := request(t, mux, http.MethodPost, pipImportPath,
		`[{"name":"subject.permissions.billing","pipType":"MAPPING","domain":"billing","customMapping":{"subject.roles":{"ROLE_USER":["c2"]}}}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import MAPPING omit productMapping = %d %s, want 200", rec.Code, rec.Body)
	}
	var got []model.PIP
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if string(got[0].ProductMapping) != `{"subject.roles":{"ROLE_ADMIN":["p1"]}}` {
		t.Errorf("productMapping = %s, want preserved productMapping", got[0].ProductMapping)
	}
	if string(got[0].CustomMapping) != `{"subject.roles":{"ROLE_USER":["c2"]}}` {
		t.Errorf("customMapping = %s, want replaced customMapping", got[0].CustomMapping)
	}
	if string(got[0].Unknown["futureFlag"]) != "42" {
		t.Errorf("futureFlag = %s, want 42", got[0].Unknown["futureFlag"])
	}
	assertAdminCountersMatchStored(t, config)

	// Re-importing with null productMapping and unchanged customMapping is a no-op after inheritance.
	rev0 := pipsRev(t, config)
	rec = request(t, mux, http.MethodPost, pipImportPath,
		`[{"name":"subject.permissions.billing","pipType":"MAPPING","domain":"billing","productMapping":null,"customMapping":{"subject.roles":{"ROLE_USER":["c2"]}}}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import MAPPING null productMapping = %d %s, want 200", rec.Code, rec.Body)
	}
	if rev := pipsRev(t, config); rev != rev0 {
		t.Errorf("pips revision after unchanged inherited MAPPING = %d, want %d", rev, rev0)
	}

	// Explicit empty productMapping {} replaces stored productMapping instead of inheriting.
	rec = request(t, mux, http.MethodPost, pipImportPath,
		`[{"name":"subject.permissions.billing","pipType":"MAPPING","domain":"billing","productMapping":{},"customMapping":{}}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import MAPPING explicit empty = %d %s, want 200", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if string(got[0].ProductMapping) != `{}` || string(got[0].CustomMapping) != `{}` {
		t.Errorf("explicit empty mappings = (%s, %s), want ({}, {})", got[0].ProductMapping, got[0].CustomMapping)
	}
	assertAdminCountersMatchStored(t, config)

	// Re-seed productMapping and confirm PUT /access/v1/pip/replaceAll does NOT inherit productMapping
	// while still carrying unknown keys.
	rec = request(t, mux, http.MethodPost, pipImportPath,
		`[{"name":"subject.permissions.billing","pipType":"MAPPING","domain":"billing","productMapping":{"subject.roles":{"ROLE_ADMIN":["p1"]}}}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-seed productMapping = %d %s, want 200", rec.Code, rec.Body)
	}
	rec = request(t, mux, http.MethodPut, pipReplaceAllPath,
		`[{"name":"subject.permissions.billing","pipType":"MAPPING","domain":"billing","customMapping":{}}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT replaceAll = %d %s, want 200", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got[0].ProductMapping) != 0 {
		t.Errorf("PUT replaceAll inherited productMapping = %s, want empty", got[0].ProductMapping)
	}
	if string(got[0].Unknown["futureFlag"]) != "42" {
		t.Errorf("PUT replaceAll futureFlag = %s, want 42", got[0].Unknown["futureFlag"])
	}
	assertAdminCountersMatchStored(t, config)
}

func TestPIPs_ImportValidationDependenciesAndR1R3(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Intra-batch dependency: HEADER PIP and GENERAL PIP referencing it succeed in one import.
	rec := request(t, mux, http.MethodPost, pipImportPath, `[
		{"name":"subject.dept","pipType":"HEADER","header":"X-Dept"},
		{"name":"subject.org","pipType":"GENERAL","url":"http://pip/org","requestAttributes":{"d":"${subject.dept}"}}
	]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import intra-batch dependency = %d %s, want 200", rec.Code, rec.Body)
	}

	// Post-write type change breaks another written PIP in the same batch.
	rec = request(t, mux, http.MethodPost, pipImportPath, `[
		{"name":"subject.dept","pipType":"GENERAL","url":"http://pip/dept"},
		{"name":"subject.org","pipType":"GENERAL","url":"http://pip/org2","requestAttributes":{"d":"${subject.dept}"}}
	]`)
	refusedWith(t, rec, "FORMAT_INVALID subject.org")

	// Duplicate name across two domains in one batch is refused with DUPLICATE_ELEMENT.
	rec = request(t, mux, http.MethodPost, pipImportPath, `[
		{"name":"subject.dup","pipType":"TOKEN","claim":"a","domain":"dom1"},
		{"name":"subject.dup","pipType":"TOKEN","claim":"b","domain":"dom2"}
	]`)
	refusedWith(t, rec, "DUPLICATE_ELEMENT subject.dup")

	// Whole-batch refusal leaves stored PIPs untouched.
	before := stored(t, config)
	rec = request(t, mux, http.MethodPost, pipImportPath, `[
		{"name":"subject.good","pipType":"TOKEN","claim":"g"},
		{"name":"subject.bad","pipType":"UNKNOWN_TYPE"}
	]`)
	refusedWith(t, rec, "ELEMENT_UNREADABLE subject.bad")
	if got := stored(t, config); got != before {
		t.Errorf("stored state changed after refused import:\n%s\nwant:\n%s", got, before)
	}

	// ADR-0112 R1: an unchanged invalid stored PIP is not re-validated when importing another PIP.
	exec(t, config,
		`INSERT INTO pips (tenant, name, domain, document) VALUES (
			'acme',
			'subject.legacyBad',
			'legacy',
			'{"name":"subject.legacyBad","pipType":"GENERAL","type":"JSON","domain":"legacy","url":"http://pip/x","jsonPath":"invalid","cacheable":true}'::jsonb
		)`)
	actual := actualStoredUsage(t, config)
	exec(t, config, `UPDATE admin_state SET source_bytes = `+itoa64(actual.Bytes)+`, source_elements = `+itoa64(actual.Elements)+` WHERE id = 1`)
	rec = request(t, mux, http.MethodPost, pipImportPath, `[
		{"name":"subject.legacyBad","pipType":"GENERAL","type":"JSON","domain":"legacy","url":"http://pip/x","jsonPath":"invalid","cacheable":true},
		{"name":"subject.extra","pipType":"TOKEN","claim":"extra"}
	]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST import with unchanged invalid PIP = %d %s, want 200", rec.Code, rec.Body)
	}
	assertAdminCountersMatchStored(t, config)

	// ADR-0112 R3: replacing or deleting a PIP referenced by a stored policy set is allowed.
	polRec := request(t, mux, http.MethodPut, policiesPath+"billing",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],"condition":"subject.extra == 'x'"}]`)
	if polRec.Code != http.StatusOK {
		t.Fatalf("seed policy referencing subject.extra = %d %s, want 200", polRec.Code, polRec.Body)
	}
	if rec := request(t, mux, http.MethodPost, pipImportPath, `[{"name":"subject.extra","pipType":"TOKEN","claim":"extra2","domain":"billing"}]`); rec.Code != http.StatusOK {
		t.Fatalf("import replacing referenced PIP = %d %s, want 200", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.extra", ""); rec.Code != http.StatusOK {
		t.Fatalf("delete referenced PIP = %d %s, want 200", rec.Code, rec.Body)
	}
	assertAdminCountersMatchStored(t, config)
}

func TestPIPs_ReplaceAllRemovalOnlyLimitsAndR3(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	mux := handlerFor(t, srv.PublicPort())

	// Seed HEADER PIP, GENERAL PIP referencing it, and a policy set referencing the HEADER PIP.
	rec := request(t, mux, http.MethodPost, pipImportPath, `[
		{"name":"subject.hdr","pipType":"HEADER","header":"X-Hdr","domain":"d1"},
		{"name":"subject.gen","pipType":"GENERAL","url":"http://pip/g","requestAttributes":{"h":"${subject.hdr}"},"domain":"d1"}
	]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("seed pips = %d %s, want 200", rec.Code, rec.Body)
	}
	polRec := request(t, mux, http.MethodPut, policiesPath+"d1",
		`[{"component":"d1","resourceType":"Item","operation":"READ","roles":["ROLE_A"],"condition":"subject.hdr == 'v'"}]`)
	if polRec.Code != http.StatusOK {
		t.Fatalf("seed policy = %d %s, want 200", polRec.Code, polRec.Body)
	}

	// Identical replaceAll is a no-op.
	expBody := request(t, mux, http.MethodGet, pipExportPath, "").Body.String()
	rev0 := pipsRev(t, config)
	rec = request(t, mux, http.MethodPut, pipReplaceAllPath, expBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("identical replaceAll = %d %s, want 200", rec.Code, rec.Body)
	}
	if rev := pipsRev(t, config); rev != rev0 {
		t.Errorf("pips revision after identical replaceAll = %d, want %d", rev, rev0)
	}

	// Lower limits below current usage to verify ADR-0112 R17 removalOnly exemption AND growth refusal.
	lim := validate.DefaultLimits
	lim.MaxTenantElements = 1
	lim.MaxTenantBytes = 1
	lim.MaxTotalElements = 1
	lim.MaxTotalBytes = 1
	srv.st.limits = lim

	// Growth is refused with LIMIT_EXCEEDED.
	rec = request(t, mux, http.MethodPut, pipReplaceAllPath, `[
		{"name":"subject.hdr","pipType":"HEADER","header":"X-Hdr","domain":"d1"},
		{"name":"subject.gen","pipType":"GENERAL","url":"http://pip/g","requestAttributes":{"h":"${subject.hdr}"},"domain":"d1"},
		{"name":"subject.third","pipType":"TOKEN","claim":"c3"}
	]`)
	refusedWith(t, rec, "LIMIT_EXCEEDED", "LIMIT_EXCEEDED", "LIMIT_EXCEEDED", "LIMIT_EXCEEDED")

	// Changing subject.gen's domain while dropping subject.hdr is NOT removalOnly, so validation
	// catches the missing subject.hdr reference (PIP_NOT_DECLARED).
	rec = request(t, mux, http.MethodPut, pipReplaceAllPath, `[
		{"name":"subject.gen","pipType":"GENERAL","url":"http://pip/g","requestAttributes":{"h":"${subject.hdr}"},"domain":"d2"}
	]`)
	refusedWith(t, rec, "PIP_NOT_DECLARED subject.gen")

	// Removing subject.hdr while subject.gen remains referencing it is refused
	// even on a removalOnly replaceAll (ADR-0112 R20, R17).
	rec = request(t, mux, http.MethodPut, pipReplaceAllPath, `[
		{"name":"subject.gen","pipType":"GENERAL","url":"http://pip/g","requestAttributes":{"h":"${subject.hdr}"},"domain":"d1"}
	]`)
	refusedWith(t, rec, "PIP_NOT_DECLARED subject.gen")

	// Pure removal that preserves PIP-to-PIP dependencies (dropping subject.gen
	// while keeping subject.hdr, even though stored policy sets reference them
	// and tenant/total are over limits) succeeds under ADR-0112 R3 and R17.
	rec = request(t, mux, http.MethodPut, pipReplaceAllPath, `[
		{"name":"subject.hdr","pipType":"HEADER","header":"X-Hdr","domain":"d1"}
	]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("removalOnly replaceAll keeping subject.hdr = %d %s, want 200", rec.Code, rec.Body)
	}
	assertAdminCountersMatchStored(t, config)

	// Clearing all PIPs via [] (even while a policy set references subject.hdr)
	// is removalOnly and succeeds under ADR-0112 R3 and R17.
	rec = request(t, mux, http.MethodPut, pipReplaceAllPath, `[]`)
	if rec.Code != http.StatusOK || rec.Body.String() != "[]" {
		t.Fatalf("replaceAll [] = %d %s, want 200 []", rec.Code, rec.Body)
	}
	assertAdminCountersMatchStored(t, config)
}

func TestPIPs_R20RefusesBreakingDependenciesOnDeleteAndImport(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	if rec := request(t, mux, http.MethodPost, pipImportPath, `[
		{"name":"subject.hdr","pipType":"HEADER","header":"X-Hdr","domain":"base"},
		{"name":"subject.gen","pipType":"GENERAL","url":"http://pip/g","domain":"billing","requestAttributes":{"h":"${subject.hdr}"}}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("seed PIPs = %d %s", rec.Code, rec.Body)
	}

	// DELETE /access/v1/pip/delete/{name} refuses removing referenced HEADER PIP.
	refusedWith(t, request(t, mux, http.MethodDelete, pipDeleteBase+"subject.hdr", ""), "PIP_NOT_DECLARED subject.gen")

	// DELETE /access/v1/simplifiedPolicies/domainPIPs/{domain} refuses removing domain holding referenced HEADER PIP.
	refusedWith(t, request(t, mux, http.MethodDelete, pipsPath+"base", ""), "PIP_NOT_DECLARED subject.gen")

	// POST /access/v1/pip/import refuses re-typing referenced HEADER PIP to GENERAL.
	refusedWith(t, request(t, mux, http.MethodPost, pipImportPath, `[
		{"name":"subject.hdr","pipType":"GENERAL","url":"http://pip/h","domain":"base"}
	]`), "FORMAT_INVALID subject.gen")

	// Deleting the referencing PIP first allows deleting subject.hdr.
	if rec := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.gen", ""); rec.Code != http.StatusOK {
		t.Fatalf("DELETE subject.gen = %d %s, want 200", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.hdr", ""); rec.Code != http.StatusOK {
		t.Fatalf("DELETE subject.hdr after subject.gen removed = %d %s, want 200", rec.Code, rec.Body)
	}
	assertAdminCountersMatchStored(t, config)
}

func TestPIPs_R20SparseRowWithoutJSONNameRefusesDelete(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
		('acme', 'subject.hdr', 'base', '{"pipType":"HEADER","header":"X-Hdr"}'),
		('acme', 'subject.gen', 'billing', '{"pipType":"GENERAL","url":"http://pip/g","requestAttributes":{"h":"${subject.hdr}"}}')`)

	refusedWith(t, request(t, mux, http.MethodDelete, pipDeleteBase+"subject.hdr", ""), "PIP_NOT_DECLARED subject.gen")
	refusedWith(t, request(t, mux, http.MethodDelete, pipsPath+"base", ""), "PIP_NOT_DECLARED subject.gen")
}

func TestPIPs_PostAndDeleteDomainPIPsLifecycle(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// DELETE unknown domain -> empty 404 without bumping revision.
	rev0 := pipsRev(t, config)
	rec := request(t, mux, http.MethodDelete, pipsPath+"billing", "")
	if rec.Code != http.StatusNotFound || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
		t.Fatalf("DELETE unknown domainPIPs = %d ct=%q body=%q, want empty 404", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
	if rev := pipsRev(t, config); rev != rev0 {
		t.Errorf("pips revision after 404 delete = %d, want %d", rev, rev0)
	}

	// POST [] on an empty domain -> 201 [] without bumping revision.
	rec = request(t, mux, http.MethodPost, pipsPath+"billing", `[]`)
	if rec.Code != http.StatusCreated || rec.Body.String() != "[]" {
		t.Fatalf("POST empty domainPIPs = %d %s, want 201 []", rec.Code, rec.Body)
	}
	if rev := pipsRev(t, config); rev != rev0 {
		t.Errorf("pips revision after POST [] = %d, want %d", rev, rev0)
	}

	// POST creates PIPs on an empty domain and returns them sorted by name with path domain.
	rec = request(t, mux, http.MethodPost, pipsPath+"billing", `[
		{"name":"subject.z","pipType":"TOKEN","claim":"z","domain":"ignored"},
		{"name":"subject.a","pipType":"HEADER","header":"X-A"}
	]`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST domainPIPs = %d %s, want 201", rec.Code, rec.Body)
	}
	var created []model.PIP
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(created) != 2 || created[0].Name != "subject.a" || created[1].Name != "subject.z" {
		t.Fatalf("POST domainPIPs order = %+v, want [subject.a, subject.z]", created)
	}
	if *created[0].Domain != "billing" || *created[1].Domain != "billing" {
		t.Errorf("POST domainPIPs domains = (%q, %q), want billing", *created[0].Domain, *created[1].Domain)
	}
	assertAdminCountersMatchStored(t, config)

	// Second POST on the populated domain returns empty 409 (both for valid body and for [])
	// and leaves database and revision unchanged.
	rev1 := pipsRev(t, config)
	before := stored(t, config)
	for _, body := range []string{
		`[{"name":"subject.other","pipType":"TOKEN","claim":"o"}]`,
		`[]`,
	} {
		rec = request(t, mux, http.MethodPost, pipsPath+"billing", body)
		if rec.Code != http.StatusConflict || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
			t.Errorf("POST populated domainPIPs(%s) = %d ct=%q body=%q, want empty 409",
				body, rec.Code, rec.Header().Get("Content-Type"), rec.Body)
		}
	}
	if rev := pipsRev(t, config); rev != rev1 {
		t.Errorf("pips revision after 409 = %d, want %d", rev, rev1)
	}
	if got := stored(t, config); got != before {
		t.Errorf("stored state changed after 409:\n%s\nwant:\n%s", got, before)
	}

	// Cross-domain name collision on POST another empty domain -> 400 DUPLICATE_ELEMENT.
	rec = request(t, mux, http.MethodPost, pipsPath+"orders",
		`[{"name":"subject.a","pipType":"TOKEN","claim":"x"}]`)
	refusedWith(t, rec, "DUPLICATE_ELEMENT subject.a")

	// Seed a domainless PIP, an orders PIP, and a policy set referencing billing PIPs (ADR-0112 R3).
	if r := request(t, mux, http.MethodPost, pipImportPath, `[{"name":"subject.global","pipType":"TOKEN","claim":"g"}]`); r.Code != http.StatusOK {
		t.Fatalf("seed domainless PIP = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodPost, pipsPath+"orders", `[{"name":"subject.ord","pipType":"TOKEN","claim":"o"}]`); r.Code != http.StatusCreated {
		t.Fatalf("seed orders PIP = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodPut, policiesPath+"billing",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],"condition":"subject.a == '1'"}]`); r.Code != http.StatusOK {
		t.Fatalf("seed billing policy = %d %s", r.Code, r.Body)
	}

	// DELETE domainPIPs/billing deletes only billing PIPs, leaving orders, domainless PIP, and policies intact.
	rec = request(t, mux, http.MethodDelete, pipsPath+"billing", "")
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
		t.Fatalf("DELETE domainPIPs/billing = %d ct=%q body=%q, want empty 200", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
	if r := request(t, mux, http.MethodGet, pipsPath+"billing", ""); r.Code != http.StatusNotFound {
		t.Errorf("GET domainPIPs/billing after delete = %d, want 404", r.Code)
	}
	if r := request(t, mux, http.MethodGet, pipsPath+"orders", ""); r.Code != http.StatusOK {
		t.Errorf("GET domainPIPs/orders after billing delete = %d, want 200", r.Code)
	}
	if r := request(t, mux, http.MethodGet, pipExportPath, ""); !strings.Contains(r.Body.String(), `"subject.global"`) {
		t.Errorf("domainless PIP missing after billing delete: %s", r.Body)
	}
	assertAdminCountersMatchStored(t, config)

	// After DELETE, POST domainPIPs/billing succeeds again with 201.
	rec = request(t, mux, http.MethodPost, pipsPath+"billing",
		`[{"name":"subject.reborn","pipType":"TOKEN","claim":"r"}]`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST domainPIPs/billing after delete = %d %s, want 201", rec.Code, rec.Body)
	}
	assertAdminCountersMatchStored(t, config)
}

func TestPIPs_LimitsAndFramingOnNewWriteRoutes(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	lim := validate.DefaultLimits
	lim.MaxTenantElements = 1
	lim.MaxTenantBytes = 10000
	lim.MaxTotalElements = 10000
	lim.MaxTotalBytes = 10000
	srv.st.limits = lim
	mux := handlerFor(t, srv.PublicPort())

	twoPIPs := `[{"name":"subject.one","pipType":"TOKEN","claim":"1"},{"name":"subject.two","pipType":"TOKEN","claim":"2"}]`
	for _, call := range []struct{ method, path string }{
		{http.MethodPost, pipImportPath},
		{http.MethodPut, pipReplaceAllPath},
		{http.MethodPost, pipsPath + "billing"},
	} {
		rec := request(t, mux, call.method, call.path, twoPIPs)
		refusedWith(t, rec, "LIMIT_EXCEEDED")

		// Non-identity Content-Encoding -> 415.
		rec = request(t, mux, call.method, call.path, `[]`, "Content-Encoding", "gzip")
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s %s with gzip = %d, want 415", call.method, call.path, rec.Code)
		}
		// Wrong Content-Type -> 415.
		rec = request(t, mux, call.method, call.path, `[]`, "Content-Type", "text/plain")
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s %s with text/plain = %d, want 415", call.method, call.path, rec.Code)
		}
		// Over 10 MiB -> 413.
		rec = request(t, mux, call.method, call.path, strings.Repeat(" ", maxBodyBytes)+"[]")
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s %s over 10 MiB = %d, want 413", call.method, call.path, rec.Code)
		}
	}
}

func TestPIPs_TenantIsolationAcrossAllNewRoutes(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Seed tenant t2 via POST domainPIPs using Tenant header.
	rec := request(t, mux, http.MethodPost, pipsPath+"shared",
		`[{"name":"subject.shared","pipType":"TOKEN","claim":"t2"}]`, "Tenant", "t2")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST t2 domainPIPs = %d %s, want 201", rec.Code, rec.Body)
	}

	// Tenant t1 can POST the exact same domain and PIP name without 409 or duplicate collision.
	rec = request(t, mux, http.MethodPost, pipsPath+"shared?tenant_id=t1",
		`[{"name":"subject.shared","pipType":"TOKEN","claim":"t1"}]`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST t1 domainPIPs = %d %s, want 201", rec.Code, rec.Body)
	}

	// Import, export, delete single PIP, delete domain PIPs, and replaceAll on t1 never affect t2.
	// Execute both DELETE routes while t1 holds matching rows so DELETE FROM pips executes on t1
	// and proves its tenant predicate protects t2's identically named row and domain.
	if r := request(t, mux, http.MethodPost, pipImportPath+"?tenant_id=t1",
		`[{"name":"subject.t1only","pipType":"TOKEN","claim":"only","domain":"shared"}]`); r.Code != http.StatusOK {
		t.Fatalf("POST t1 import = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodGet, pipExportPath, "", "Tenant", "t2"); strings.Contains(r.Body.String(), "subject.t1only") || !strings.Contains(r.Body.String(), `"claim":"t2"`) {
		t.Errorf("GET t2 export = %s, want only t2 PIPs", r.Body)
	}
	if r := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.shared?tenant_id=t1", ""); r.Code != http.StatusOK {
		t.Fatalf("DELETE t1 existing pip = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodGet, pipExportPath+"?tenant_id=t1", ""); strings.Contains(r.Body.String(), `"subject.shared"`) {
		t.Errorf("t1 subject.shared still present after delete: %s", r.Body)
	}
	if r := request(t, mux, http.MethodDelete, pipsPath+"shared?tenant_id=t1", ""); r.Code != http.StatusOK {
		t.Fatalf("DELETE t1 existing domain = %d %s, want 200", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodPost, pipImportPath+"?tenant_id=t1",
		`[{"name":"subject.t1rep","pipType":"TOKEN","claim":"rep"}]`); r.Code != http.StatusOK {
		t.Fatalf("re-seed t1 before replaceAll = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodPut, pipReplaceAllPath+"?tenant_id=t1", `[]`); r.Code != http.StatusOK {
		t.Fatalf("PUT t1 replaceAll [] = %d %s", r.Code, r.Body)
	}
	if r := request(t, mux, http.MethodGet, pipExportPath, "", "Tenant", "t2"); !strings.Contains(r.Body.String(), `"claim":"t2"`) {
		t.Errorf("t2 PIPs lost after t1 deletes/replaceAll: %s", r.Body)
	}
	if r := request(t, mux, http.MethodGet, pipsPath+"shared", "", "Tenant", "t2"); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"claim":"t2"`) {
		t.Errorf("t2 domainPIPs affected by t1 deletes/replaceAll: %d %s", r.Code, r.Body)
	}
	assertAdminCountersMatchStored(t, config)
}

func TestPIPs_ConcurrentPostDomainPIPsAndWritesSerialize(t *testing.T) {
	// Race two POST domainPIPs requests on the same empty domain: exactly one creates (201)
	// and the second waits on admin_state FOR UPDATE and observes 409 Conflict.
	t.Run("concurrent POST domainPIPs races to one 201 and one 409", func(t *testing.T) {
		config := migratedDatabase(t)
		first := newServer(t, poolOn(t, config), discardLog{}, "acme")
		read, release := make(chan struct{}), make(chan struct{})
		first.st.afterRead = func() {
			close(read)
			<-release
		}
		second := serverOn(t, config, discardLog{})

		codes := make(chan int, 2)
		go func() {
			codes <- request(t, handlerFor(t, first.PublicPort()), http.MethodPost, pipsPath+"race",
				`[{"name":"subject.one","pipType":"TOKEN","claim":"1"}]`).Code
		}()
		<-read
		go func() {
			codes <- request(t, second, http.MethodPost, pipsPath+"race",
				`[{"name":"subject.two","pipType":"TOKEN","claim":"2"}]`).Code
		}()
		waitForLockWait(t, config)
		close(release)

		got := map[int]int{<-codes: 1}
		got[<-codes]++
		if got[http.StatusCreated] != 1 || got[http.StatusConflict] != 1 {
			t.Errorf("concurrent POST domainPIPs = %v, want one 201 and one 409", got)
		}
		assertAdminCountersMatchStored(t, config)
	})

	// Race import, replaceAll, and delete writes across two replicas and assert exact admin_state counters.
	t.Run("concurrent import replaceAll and delete keep exact admin_state counters", func(t *testing.T) {
		config := migratedDatabase(t)
		first := newServer(t, poolOn(t, config), discardLog{}, "acme")
		read, release := make(chan struct{}), make(chan struct{})
		first.st.afterRead = func() {
			close(read)
			<-release
		}
		second := serverOn(t, config, discardLog{})

		done := make(chan int, 2)
		go func() {
			done <- request(t, handlerFor(t, first.PublicPort()), http.MethodPost, pipImportPath,
				`[{"name":"subject.a","pipType":"TOKEN","claim":"a","domain":"d1"}]`).Code
		}()
		<-read
		go func() {
			done <- request(t, second, http.MethodDelete, pipDeleteBase+"subject.a", "").Code
		}()
		waitForLockWait(t, config)
		close(release)

		if c1, c2 := <-done, <-done; c1 != http.StatusOK || c2 != http.StatusOK {
			t.Fatalf("concurrent import + delete = (%d, %d), want (200, 200)", c1, c2)
		}
		// Because delete waited for import to commit, subject.a was imported then deleted.
		if exp := request(t, second, http.MethodGet, pipExportPath, ""); exp.Body.String() != "[]" {
			t.Errorf("export after serialized import then delete = %s, want []", exp.Body)
		}
		assertAdminCountersMatchStored(t, config)

		// Also verify replaceAll serializes after an in-flight import.
		first2 := newServer(t, poolOn(t, config), discardLog{}, "acme")
		read2, release2 := make(chan struct{}), make(chan struct{})
		first2.st.afterRead = func() {
			close(read2)
			<-release2
		}
		go func() {
			done <- request(t, handlerFor(t, first2.PublicPort()), http.MethodPost, pipImportPath,
				`[{"name":"subject.b","pipType":"TOKEN","claim":"b","domain":"d1"}]`).Code
		}()
		<-read2
		go func() {
			done <- request(t, second, http.MethodPut, pipReplaceAllPath,
				`[{"name":"subject.c","pipType":"TOKEN","claim":"c"}]`).Code
		}()
		waitForLockWait(t, config)
		close(release2)

		if c1, c2 := <-done, <-done; c1 != http.StatusOK || c2 != http.StatusOK {
			t.Fatalf("concurrent import + replaceAll = (%d, %d), want (200, 200)", c1, c2)
		}
		if exp := request(t, second, http.MethodGet, pipExportPath, ""); !strings.Contains(exp.Body.String(), `"subject.c"`) || strings.Contains(exp.Body.String(), `"subject.b"`) {
			t.Errorf("export after serialized import then replaceAll = %s, want only subject.c", exp.Body)
		}
		assertAdminCountersMatchStored(t, config)
	})
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestPIPs_ValidationEdgeCasesAndCrossRouteDependencies(t *testing.T) {
	t.Run("invalid domain, invalid tenant, and malformed body on new write routes", func(t *testing.T) {
		mux := newTestServer(t)

		// Invalid domain and invalid tenant on POST domainPIPs.
		if rec := request(t, mux, http.MethodPost, pipsPath+"bad%0Aname", `[]`); rec.Code != http.StatusBadRequest {
			t.Errorf("POST domainPIPs invalid domain = %d, want 400", rec.Code)
		}
		if rec := request(t, mux, http.MethodPost, pipsPath+"billing?tenant_id=bad%0Atenant", `[]`); rec.Code != http.StatusBadRequest {
			t.Errorf("POST domainPIPs invalid tenant = %d, want 400", rec.Code)
		}
		// Format-invalid JSON body on POST domainPIPs and PUT replaceAll.
		refusedWith(t, request(t, mux, http.MethodPost, pipsPath+"billing", `[{`), "FORMAT_INVALID")
		refusedWith(t, request(t, mux, http.MethodPut, pipReplaceAllPath, `[{`), "FORMAT_INVALID")

		// Invalid tenant on POST import and PUT replaceAll.
		refusedWith(t, request(t, mux, http.MethodPost, pipImportPath+"?tenant_id=bad%0Atenant", `[]`), "FORMAT_INVALID")
		refusedWith(t, request(t, mux, http.MethodPut, pipReplaceAllPath+"?tenant_id=bad%0Atenant", `[]`), "FORMAT_INVALID")

		// DELETE /access/v1/pip/delete/{name} with double-encoded invalid escape or invalid UTF-8 answers empty 200.
		for _, path := range []string{pipDeleteBase + "bad%25ZZname", pipDeleteBase + "bad%FFname"} {
			rec := request(t, mux, http.MethodDelete, path, "")
			if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
				t.Errorf("DELETE %s = %d %q, want empty 200", path, rec.Code, rec.Body)
			}
		}
	})

	t.Run("POST domainPIPs cross-domain collision wording and dependency resolution", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})

		// Seed one domainless HEADER PIP and one domain-scoped HEADER PIP.
		if rec := request(t, mux, http.MethodPost, pipImportPath, `[
			{"name":"subject.globalHdr","pipType":"HEADER","header":"X-Global"},
			{"name":"subject.otherHdr","pipType":"HEADER","header":"X-Other","domain":"other"}
		]`); rec.Code != http.StatusOK {
			t.Fatalf("seed = %d %s", rec.Code, rec.Body)
		}

		// Colliding with domainless vs domain-scoped names reports distinct locations.
		rec := request(t, mux, http.MethodPost, pipsPath+"billing", `[
			{"name":"subject.globalHdr","pipType":"TOKEN","claim":"g"},
			{"name":"subject.otherHdr","pipType":"TOKEN","claim":"o"}
		]`)
		body := refusedWith(t, rec, "DUPLICATE_ELEMENT subject.globalHdr", "DUPLICATE_ELEMENT subject.otherHdr")
		if !strings.Contains(body.Errors[0].Text, "without a domain") {
			t.Errorf("domainless collision text = %q, want 'without a domain'", body.Errors[0].Text)
		}
		if !strings.Contains(body.Errors[1].Text, `in the domain "other"`) {
			t.Errorf("other-domain collision text = %q, want 'in the domain \"other\"'", body.Errors[1].Text)
		}

		// POST domainPIPs referencing both a stored PIP from another domain and a PIP declared
		// in the same POST batch succeeds.
		rec = request(t, mux, http.MethodPost, pipsPath+"billing", `[
			{"name":"subject.localHdr","pipType":"HEADER","header":"X-Local"},
			{"name":"subject.gen","pipType":"GENERAL","url":"http://pip/g","requestAttributes":{"a":"${subject.otherHdr}","b":"${subject.localHdr}"}}
		]`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST domainPIPs with cross-domain and intra-batch refs = %d %s, want 201", rec.Code, rec.Body)
		}
	})

	t.Run("import and replaceAll reference kept and intra-batch PIPs and preserve MAPPING in mixed batch", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})

		// Seed a kept HEADER PIP and a MAPPING PIP with productMapping.
		if rec := request(t, mux, http.MethodPost, pipImportPath, `[
			{"name":"subject.keptHdr","pipType":"HEADER","header":"X-Kept","domain":"base"},
			{"name":"subject.permissions.m1","pipType":"MAPPING","domain":"base","productMapping":{"subject.roles":{"ROLE_A":["p1"]}}}
		]`); rec.Code != http.StatusOK {
			t.Fatalf("seed = %d %s", rec.Code, rec.Body)
		}

		// Mixed import batch: non-MAPPING referencing kept HEADER PIP, existing MAPPING omitting
		// productMapping (inherits), and brand-new MAPPING without stored counterpart.
		rec := request(t, mux, http.MethodPost, pipImportPath, `[
			{"name":"subject.usesKept","pipType":"GENERAL","url":"http://pip/u","requestAttributes":{"k":"${subject.keptHdr}"}},
			{"name":"subject.permissions.m1","pipType":"MAPPING","domain":"base","customMapping":{"subject.roles":{"ROLE_B":["c1"]}}},
			{"name":"subject.permissions.m2","pipType":"MAPPING","customMapping":{"subject.roles":{"ROLE_C":["c2"]}}}
		]`)
		if rec.Code != http.StatusOK {
			t.Fatalf("mixed import = %d %s, want 200", rec.Code, rec.Body)
		}
		var out []model.PIP
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if string(out[1].ProductMapping) != `{"subject.roles":{"ROLE_A":["p1"]}}` {
			t.Errorf("m1 productMapping = %s, want inherited", out[1].ProductMapping)
		}
		if len(out[2].ProductMapping) != 0 {
			t.Errorf("m2 productMapping = %s, want empty", out[2].ProductMapping)
		}

		// PUT replaceAll containing a HEADER PIP and a GENERAL PIP referencing it succeeds.
		rec = request(t, mux, http.MethodPut, pipReplaceAllPath, `[
			{"name":"subject.repHdr","pipType":"HEADER","header":"X-Rep"},
			{"name":"subject.repGen","pipType":"GENERAL","url":"http://pip/r","requestAttributes":{"h":"${subject.repHdr}"}}
		]`)
		if rec.Code != http.StatusOK {
			t.Fatalf("replaceAll intra-batch ref = %d %s, want 200", rec.Code, rec.Body)
		}
	})

	t.Run("byte limits include stored policy sets on POST domainPIPs and POST import", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		// Seed a policy set (~350 bytes, 3 elements) so setsUsage is non-zero.
		if rec := request(t, mux, http.MethodPut, policiesPath+"billing",
			`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`); rec.Code != http.StatusOK {
			t.Fatalf("seed policy = %d %s", rec.Code, rec.Body)
		}
		baseUsage := actualStoredUsage(t, config)

		// Set MaxTenantBytes just above policy sets alone so adding a PIP exceeds tenant bytes.
		lim := validate.DefaultLimits
		lim.MaxTenantElements = 1000
		lim.MaxTenantBytes = baseUsage.Bytes + 10
		lim.MaxTotalElements = 1000
		lim.MaxTotalBytes = 100000
		srv.st.limits = lim
		refusedWith(t, request(t, mux, http.MethodPost, pipsPath+"d1",
			`[{"name":"subject.p1","pipType":"TOKEN","claim":"c1"}]`), "LIMIT_EXCEEDED")
		refusedWith(t, request(t, mux, http.MethodPost, pipImportPath,
			`[{"name":"subject.p1","pipType":"TOKEN","claim":"c1"}]`), "LIMIT_EXCEEDED")
	})

	t.Run("export and v3 reflect SQL domain column and export answers 500 on corrupt JSON", func(t *testing.T) {
		config := migratedDatabase(t)
		exec(t, config,
			`INSERT INTO pips (tenant, name, domain, document) VALUES
			 ('acme', 'subject.fromCol', 'sql-dom', '{"name":"subject.fromCol","pipType":"TOKEN","type":"UUID","claim":"a","cacheable":false}'::jsonb),
			 ('acme', 'subject.nullCol', NULL, '{"name":"subject.nullCol","pipType":"TOKEN","type":"UUID","domain":"stale","claim":"b","cacheable":false}'::jsonb)`)
		mux := serverOn(t, config, discardLog{})

		expRec := request(t, mux, http.MethodGet, pipExportPath, "")
		if expRec.Code != http.StatusOK {
			t.Fatalf("GET export = %d %s", expRec.Code, expRec.Body)
		}
		var exported []model.PIP
		if err := json.Unmarshal(expRec.Body.Bytes(), &exported); err != nil {
			t.Fatalf("unmarshal export: %v", err)
		}
		if len(exported) != 2 {
			t.Fatalf("export count = %d (%s), want 2", len(exported), expRec.Body)
		}
		if exported[0].Domain == nil || *exported[0].Domain != "sql-dom" || exported[1].Domain != nil {
			t.Fatalf("export domains = (%q, %q), want (sql-dom, <nil>)",
				formatOptString(exported[0].Domain), formatOptString(exported[1].Domain))
		}

		v3Rec := request(t, mux, http.MethodGet, v3PIPsPath, "")
		if v3Rec.Code != http.StatusOK {
			t.Fatalf("GET v3 pips = %d %s", v3Rec.Code, v3Rec.Body)
		}
		var v3 struct {
			PIPs []map[string]any `json:"pips"`
		}
		if err := json.Unmarshal(v3Rec.Body.Bytes(), &v3); err != nil {
			t.Fatalf("unmarshal v3: %v", err)
		}
		if v3.PIPs[0]["domain"] != "sql-dom" {
			t.Errorf("v3 subject.fromCol domain = %v, want sql-dom", v3.PIPs[0]["domain"])
		}
		if _, has := v3.PIPs[1]["domain"]; has {
			t.Errorf("v3 subject.nullCol has domain %v, want omitted", v3.PIPs[1]["domain"])
		}

		// Corrupt document fails unmarshal -> 500 on exportPIPs.
		exec(t, config, `UPDATE pips SET document = '{"name":1}'::jsonb WHERE name = 'subject.fromCol'`)
		if rec := request(t, mux, http.MethodGet, pipExportPath, ""); rec.Code != http.StatusInternalServerError {
			t.Errorf("GET export with corrupt document = %d, want 500", rec.Code)
		}
	})

	t.Run("afterRead hook runs on deleteDomainPIPs, replaceAllPIPs, and deletePIP", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		if rec := request(t, mux, http.MethodPost, pipsPath+"d1",
			`[{"name":"subject.a","pipType":"TOKEN","claim":"a"}]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed = %d %s", rec.Code, rec.Body)
		}
		calls := 0
		srv.st.afterRead = func() { calls++ }

		if rec := request(t, mux, http.MethodDelete, pipsPath+"d1", ""); rec.Code != http.StatusOK {
			t.Fatalf("DELETE domainPIPs = %d", rec.Code)
		}
		if rec := request(t, mux, http.MethodPut, pipReplaceAllPath,
			`[{"name":"subject.b","pipType":"TOKEN","claim":"b"}]`); rec.Code != http.StatusOK {
			t.Fatalf("PUT replaceAll = %d", rec.Code)
		}
		if rec := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.b", ""); rec.Code != http.StatusOK {
			t.Fatalf("DELETE pip = %d", rec.Code)
		}
		if calls != 3 {
			t.Errorf("afterRead called %d times, want 3", calls)
		}
	})

	t.Run("POST domainPIPs enforces reverse PIPDependencies against untouched GENERAL PIPs in other domains", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})

		// Seed domain-a with a stored GENERAL PIP referencing ${subject.permissions} directly
		// in PostgreSQL (representing a legacy stored reference).
		exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
			('acme', 'subject.ref', 'domain-a', '{"cacheable":true,"domain":"domain-a","name":"subject.ref","pipType":"GENERAL","requestAttributes":{"p":"${subject.permissions}"},"type":"UUID","url":"http://pip/ref"}'::jsonb)`)
		before := stored(t, config)

		// POST subject.permissions (MAPPING) into an empty domain-b must be refused by reverse PIPDependencies.
		rec := request(t, mux, http.MethodPost, pipsPath+"domain-b",
			`[{"name":"subject.permissions","pipType":"MAPPING"}]`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "FORMAT_INVALID") ||
			!strings.Contains(rec.Body.String(), "subject.ref") || !strings.Contains(rec.Body.String(), "subject.permissions") {
			t.Errorf("POST MAPPING subject.permissions into empty domain-b = %d %s, want 400 FORMAT_INVALID naming subject.ref", rec.Code, rec.Body)
		}
		assertDBUnchanged(t, "refused POST domainPIPs reverse dependency", stored(t, config), before)
	})

	t.Run("PUT domainPIPs with reordered nested keys on unchanged MAPPING stays exempt from reverse PIPDependencies", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})

		exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
			('acme', 'subject.ref', 'domain-a', '{"cacheable":true,"domain":"domain-a","name":"subject.ref","pipType":"GENERAL","requestAttributes":{"p":"${subject.permissions}"},"type":"UUID","url":"http://pip/ref"}'::jsonb),
			('acme', 'subject.permissions', 'domain-b', '{"cacheable":true,"domain":"domain-b","name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"ADMIN":["p1"],"USER":["p2"]}},"type":"UUID"}'::jsonb)`)

		// Same declaration with reversed nested role keys is a canonical no-op: accepted (201).
		rec := request(t, mux, http.MethodPut, pipsPath+"domain-b",
			`[{"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"USER":["p2"],"ADMIN":["p1"]}}}]`)
		if rec.Code != http.StatusCreated {
			t.Errorf("PUT domainPIPs reordered keys no-op = %d %s, want 201", rec.Code, rec.Body)
		}

		// Real change to subject.permissions marks it touched and refuses the legacy reference (400).
		recChanged := request(t, mux, http.MethodPut, pipsPath+"domain-b",
			`[{"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"USER":["p2"],"ADMIN":["p1","p3"]}}}]`)
		if recChanged.Code != http.StatusBadRequest || !strings.Contains(recChanged.Body.String(), "FORMAT_INVALID") {
			t.Errorf("PUT domainPIPs modified MAPPING = %d %s, want 400 FORMAT_INVALID", recChanged.Code, recChanged.Body)
		}
	})

	t.Run("DELETE domainPIPs and DELETE pip refuse v3_pips growth past MaxCollectionBytes when lone subject.permissions exposes domain", func(t *testing.T) {
		config := migratedDatabase(t)
		// Seed bare subject.permissions in a long-named domain and bare subject.permissions.extra in domain-b.
		// While both exist, MergeMappingPIPs merges them without a domain field (~165 bytes with envelope).
		// Deleting subject.permissions.extra leaves lone subject.permissions, which emits its long domain (~260+ bytes).
		longDomain := "domain-" + strings.Repeat("a", 110)
		muxSeed := serverOn(t, config, discardLog{})
		if rec := request(t, muxSeed, http.MethodPut, pipsPath+longDomain,
			`[{"name":"subject.permissions","pipType":"MAPPING"}]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed %s = %d %s", longDomain, rec.Code, rec.Body)
		}
		if rec := request(t, muxSeed, http.MethodPut, pipsPath+"domain-b",
			`[{"name":"subject.permissions.extra","pipType":"MAPPING"}]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed domain-b = %d %s", rec.Code, rec.Body)
		}

		// Measure exact pre-delete and post-delete v3_pips sizes and place MaxCollectionBytes strictly between them.
		var preBytes, preCount int64
		if err := pgtest.Connect(t, config).QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&preBytes, &preCount); err != nil {
			t.Fatalf("read pre-delete v3_pips size: %v", err)
		}
		preTotal := v3ResponseBytes("pips", preBytes, preCount)
		postItem := `{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","domain":"` + longDomain + `","cacheable":true,"tenantId":"acme"}`
		postTotal := v3ResponseBytes("pips", int64(len(postItem)), 1)
		if preTotal >= postTotal {
			t.Fatalf("expected delete to grow v3_pips: preTotal=%d, postTotal=%d", preTotal, postTotal)
		}

		tight := validate.DefaultLimits
		tight.MaxCollectionBytes = preTotal + (postTotal-preTotal)/2
		if tight.MaxCollectionBytes < preTotal || tight.MaxCollectionBytes >= postTotal {
			t.Fatalf("tight.MaxCollectionBytes=%d not strictly between preTotal=%d and postTotal=%d", tight.MaxCollectionBytes, preTotal, postTotal)
		}
		muxTight := serverWithLimits(t, config, tight)
		before := stored(t, config)

		// DELETE domainPIPs/domain-b must be refused with 400 LIMIT_EXCEEDED.
		recDom := request(t, muxTight, http.MethodDelete, pipsPath+"domain-b", "")
		if recDom.Code != http.StatusBadRequest || !strings.Contains(recDom.Body.String(), "LIMIT_EXCEEDED") {
			t.Errorf("DELETE domainPIPs past MaxCollectionBytes = %d %s, want 400 LIMIT_EXCEEDED", recDom.Code, recDom.Body)
		}
		assertDBUnchanged(t, "refused DELETE domainPIPs collection limit", stored(t, config), before)

		// DELETE /access/v1/pip/delete/subject.permissions.extra must also be refused with 400 LIMIT_EXCEEDED.
		recOne := request(t, muxTight, http.MethodDelete, pipDeleteBase+"subject.permissions.extra", "")
		if recOne.Code != http.StatusBadRequest || !strings.Contains(recOne.Body.String(), "LIMIT_EXCEEDED") {
			t.Errorf("DELETE pip past MaxCollectionBytes = %d %s, want 400 LIMIT_EXCEEDED", recOne.Code, recOne.Body)
		}
		assertDBUnchanged(t, "refused DELETE pip collection limit", stored(t, config), before)

		// Positive control: raising MaxCollectionBytes above the post-delete lone subject.permissions size succeeds.
		ample := validate.DefaultLimits
		ample.MaxCollectionBytes = 4096
		muxAmple := serverWithLimits(t, config, ample)
		if recOK := request(t, muxAmple, http.MethodDelete, pipDeleteBase+"subject.permissions.extra", ""); recOK.Code != http.StatusOK {
			t.Errorf("DELETE pip within MaxCollectionBytes = %d %s, want 200", recOK.Code, recOK.Body)
		}
		assertAdminCountersMatchStored(t, config)
	})

	t.Run("PUT and POST domainPIPs cross-domain collision does not falsely trigger reverse PIPDependencies", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})

		exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
			('acme', 'subject.ref', 'domain-c', '{"cacheable":true,"domain":"domain-c","name":"subject.ref","pipType":"GENERAL","requestAttributes":{"p":"${subject.permissions}"},"type":"UUID","url":"http://pip/ref"}'::jsonb),
			('acme', 'subject.permissions', 'domain-a', '{"cacheable":true,"domain":"domain-a","name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"ADMIN":["p1"]}},"type":"UUID"}'::jsonb)`)

		for _, method := range []string{http.MethodPut, http.MethodPost} {
			rec := request(t, mux, method, pipsPath+"domain-b",
				`[{"name":"subject.permissions","pipType":"MAPPING"}]`)
			if rec.Code != http.StatusBadRequest ||
				!strings.Contains(rec.Body.String(), "DUPLICATE_ELEMENT") ||
				strings.Contains(rec.Body.String(), "FORMAT_INVALID") ||
				strings.Contains(rec.Body.String(), "subject.ref") {
				t.Errorf("%s domainPIPs cross-domain collision = %d %s, want only DUPLICATE_ELEMENT without spurious FORMAT_INVALID",
					method, rec.Code, rec.Body)
			}
		}
	})

	t.Run("DELETE domainPIPs accumulates both PIP_NOT_DECLARED and LIMIT_EXCEEDED in one refusal", func(t *testing.T) {
		config := migratedDatabase(t)
		muxSeed := serverOn(t, config, discardLog{})
		// domain-a holds bare subject.permissions (128-byte domain name so lone emission > merged emission + subject.h)
		// and a GENERAL PIP referencing subject.h.
		// domain "b" holds subject.h (HEADER) and bare subject.permissions.extra (merges subject.permissions without domain).
		longDom := "domain-a-" + strings.Repeat("x", 119)
		if rec := request(t, muxSeed, http.MethodPut, pipsPath+"b", `[
			{"name":"subject.h","pipType":"HEADER","header":"X"},
			{"name":"subject.permissions.extra","pipType":"MAPPING"}
		]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed domain b = %d %s", rec.Code, rec.Body)
		}
		if rec := request(t, muxSeed, http.MethodPut, pipsPath+longDom, `[
			{"name":"subject.permissions","pipType":"MAPPING"},
			{"name":"subject.ref","pipType":"GENERAL","url":"http://pip/ref","requestAttributes":{"h":"${subject.h}"}}
		]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed domain-a = %d %s", rec.Code, rec.Body)
		}

		// Measure exact pre-delete v3_pips size and exact post-delete size (domain "b" deleted)
		// from the real stored documents, then place MaxCollectionBytes strictly between them.
		var preBytes, preCount int64
		conn := pgtest.Connect(t, config)
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&preBytes, &preCount); err != nil {
			t.Fatalf("read pre-delete v3_pips size: %v", err)
		}
		preTotal := v3ResponseBytes("pips", preBytes, preCount)
		rows, err := conn.Query(context.Background(),
			`SELECT name, domain, document::text FROM pips WHERE tenant = 'acme' AND COALESCE(domain, '') <> 'b' ORDER BY name COLLATE "C"`)
		if err != nil {
			t.Fatalf("query remaining pips: %v", err)
		}
		var remaining []model.TenantPIPInput
		for rows.Next() {
			var name, dom, doc string
			if err := rows.Scan(&name, &dom, &doc); err != nil {
				rows.Close()
				t.Fatalf("scan remaining pip: %v", err)
			}
			remaining = append(remaining, model.TenantPIPInput{Name: name, Domain: dom, HasDomain: dom != "", Raw: []byte(doc)})
		}
		rows.Close()
		postItems, _, err := model.BuildTenantV3PIPs("acme", remaining, true)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs(post-delete): %v", err)
		}
		var postBytes int64
		for _, item := range postItems {
			postBytes += int64(len(item))
		}
		postTotal := v3ResponseBytes("pips", postBytes, int64(len(postItems)))
		if preTotal >= postTotal {
			t.Fatalf("expected delete to grow v3_pips: preTotal=%d, postTotal=%d", preTotal, postTotal)
		}

		tight := validate.DefaultLimits
		tight.MaxCollectionBytes = preTotal
		if tight.MaxCollectionBytes < preTotal || tight.MaxCollectionBytes >= postTotal {
			t.Fatalf("tight.MaxCollectionBytes=%d not strictly between preTotal=%d and postTotal=%d", tight.MaxCollectionBytes, preTotal, postTotal)
		}
		muxTight := serverWithLimits(t, config, tight)
		before := stored(t, config)

		rec := request(t, muxTight, http.MethodDelete, pipsPath+"b", "")
		if rec.Code != http.StatusBadRequest ||
			!strings.Contains(rec.Body.String(), "PIP_NOT_DECLARED") ||
			!strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
			t.Errorf("DELETE domainPIPs combined dependency + collection growth = %d %s, want both PIP_NOT_DECLARED and LIMIT_EXCEEDED",
				rec.Code, rec.Body)
		}
		assertDBUnchanged(t, "refused combined DELETE domainPIPs", stored(t, config), before)
	})
}
