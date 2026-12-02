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

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	policiesPath = "/access/v1/simplifiedPolicies/domainPolicies/"
	pipsPath     = "/access/v1/simplifiedPolicies/domainPIPs/"
)

const parityAPolicies = `[
  {"component":"PARITY_A","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}
]`

// tenantPIP declares the TOKEN PIP subject.tenant, which the PIP upload
// accepts.
const tenantPIP = `[{"name":"subject.tenant","pipType":"TOKEN","claim":"tenant_id"}]`

const parityBPolicies = `[
  {"component":"PARITY_B","resourceType":"Ticket","operation":"UPDATE","roles":["ROLE_ENGINEER"]}
]`

func newTestServer(t *testing.T, dataDir string) *http.ServeMux {
	t.Helper()
	return newTestServerWithDefaultTenantID(t, dataDir, defaultTenant)
}

// newTestServerWithDefaultTenantID is newTestServer whose export gives the
// default tenant the ID defaultTenantID.
func newTestServerWithDefaultTenantID(t *testing.T, dataDir, defaultTenantID string) *http.ServeMux {
	t.Helper()
	st, err := newStore(dataDir, defaultTenantID)
	if err != nil {
		t.Fatalf("newStore: %v", err)
	}
	mux := http.NewServeMux()
	(&server{st: st}).routes(mux)
	return mux
}

// do sends the request to mux with no Tenant header, fails the test unless
// the answer has the status want, and returns the body of the answer.
func do(t *testing.T, mux *http.ServeMux, method, path, body string, want int) *bytes.Buffer {
	t.Helper()
	return doWithTenantHeader(t, mux, method, path, body, "", want)
}

// doWithTenantHeader is do with the Tenant header set to tenant, or with no
// Tenant header when tenant is empty.
func doWithTenantHeader(t *testing.T, mux *http.ServeMux, method, path, body, tenant string, want int) *bytes.Buffer {
	t.Helper()
	rec := serve(mux, method, path, body, tenant)
	if rec.Code != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, rec.Code, rec.Body, want)
	}
	return rec.Body
}

// serve sends the request to mux with the Tenant header set to tenant, or
// with no Tenant header when tenant is empty, and checks nothing. It is for a
// test whose assertion is the status itself.
func serve(mux *http.ServeMux, method, path, body, tenant string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test")
	if tenant != "" {
		req.Header.Set("Tenant", tenant)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// Uploading one domain must not disturb another. This is the whole reason the
// store is keyed by the domain from the request path rather than holding one flat
// list: access-control scopes `PUT .../domainPolicies/PARITY_A` to PARITY_A, and the export
// the agent pulls is the union.
func TestDomainsAreIndependentAndExportIsTheUnion(t *testing.T) {
	mux := newTestServer(t, t.TempDir())

	do(t, mux, http.MethodPut, policiesPath+"PARITY_A", parityAPolicies, http.StatusOK)
	do(t, mux, http.MethodPut, policiesPath+"PARITY_B", parityBPolicies, http.StatusOK)

	// Each domain still reads back its own content.
	for domain, want := range map[string]string{"PARITY_A": "Invoice", "PARITY_B": "Ticket"} {
		body := do(t, mux, http.MethodGet, policiesPath+domain, "", http.StatusOK)
		var items []simplifiedPolicy
		decode(t, body.Bytes(), &items)
		if len(items) != 1 || items[0].ResourceType != want {
			t.Errorf("GET %s returned %+v, want one policy on %s", domain, items, want)
		}
	}

	// The v3 export carries both, so the agent applies both.
	var resp v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &resp)
	domains := map[string]bool{}
	for _, ps := range resp.PolicySets {
		domains[ps.Domain] = true
	}
	if !domains["PARITY_A"] || !domains["PARITY_B"] {
		t.Errorf("v3 export covers %v, want both PARITY_A and PARITY_B", domains)
	}
}

// TestTwoDomainsKeepTheirPoliciesInTwoSets: the same component and resource
// type uploaded to two domains are two policy sets, as in access-control,
// where each set is its own filter group.
func TestTwoDomainsKeepTheirPoliciesInTwoSets(t *testing.T) {
	mux := newTestServer(t, t.TempDir())
	for _, domain := range []string{"domain1", "domain2"} {
		body := `[{"component":"PARITY","resourceType":"PARITY_DOC","operation":"READ","roles":["ROLE_A"],` +
			`"rsqlPredicate":"` + domain + `==1"}]`
		do(t, mux, http.MethodPut, policiesPath+domain, body, http.StatusOK)
	}

	var resp v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &resp)
	var got []string
	for _, ps := range resp.PolicySets {
		var preds []string
		for _, p := range ps.Policies {
			for _, r := range p.Rules {
				preds = append(preds, r.RSQLPredicate)
			}
		}
		got = append(got, ps.PolicySetID+" "+strings.Join(preds, ","))
	}
	want := []string{"ps-domain1/PARITY/PARITY_DOC domain1==1", "ps-domain2/PARITY/PARITY_DOC domain2==1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("policy sets =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestPolicySetIDsTellTheKeysApart: keys whose parts differ only in where a
// hyphen falls get two ids, since the agent isolates every set whose id
// another set repeats.
func TestPolicySetIDsTellTheKeysApart(t *testing.T) {
	mux := newTestServer(t, t.TempDir())
	for domain, component := range map[string]string{"a-b": "c", "a": "b-c"} {
		body := `[{"component":"` + component + `","resourceType":"PARITY_DOC","operation":"READ","roles":["ROLE_A"]}]`
		do(t, mux, http.MethodPut, policiesPath+domain, body, http.StatusOK)
	}

	var resp v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &resp)
	var got []string
	for _, ps := range resp.PolicySets {
		got = append(got, ps.PolicySetID)
	}
	want := []string{"ps-a/b-c/PARITY_DOC", "ps-a-b/c/PARITY_DOC"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("policy set ids = %q, want %q", got, want)
	}
}

// An unknown domain reads as an empty collection, which is what access-control
// answers for a domain nobody has uploaded yet.
func TestUnknownDomainReadsEmpty(t *testing.T) {
	mux := newTestServer(t, t.TempDir())
	body := do(t, mux, http.MethodGet, policiesPath+"NOPE", "", http.StatusOK)
	var items []simplifiedPolicy
	decode(t, body.Bytes(), &items)
	if len(items) != 0 {
		t.Errorf("got %d policies for an unused domain, want 0", len(items))
	}
}

// A restart must serve exactly the same policies under exactly the same hash:
// the puller caches the hash it applied, so a hash that changed for no reason
// costs a needless re-push, and a hash that repeated over different data would
// hide a real change.
func TestStoreReloadsPersistedDomainsWithSameHash(t *testing.T) {
	dir := t.TempDir()

	first := newTestServer(t, dir)
	do(t, first, http.MethodPut, policiesPath+"PARITY_A", parityAPolicies, http.StatusOK)
	do(t, first, http.MethodPut, policiesPath+"PARITY_B", parityBPolicies, http.StatusOK)
	do(t, first, http.MethodPut, pipsPath+"PARITY_A", tenantPIP, http.StatusOK)
	before := hashOf(t, first)

	second := newTestServer(t, dir)
	if got := hashOf(t, second); got != before {
		t.Errorf("hash changed across restart: %q → %q", before, got)
	}
	var resp v3PolicySetsResponse
	decode(t, do(t, second, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &resp)
	if len(resp.PolicySets) != 2 {
		t.Errorf("reloaded %d policy sets, want 2 (one per domain)", len(resp.PolicySets))
	}

	raw, err := os.ReadFile(filepath.Join(dir, scopeFileName(policiesFilePrefix, defaultTenant, "PARITY_A")))
	if err != nil {
		t.Fatalf("read persisted file: %v", err)
	}
	if string(raw) != parityAPolicies {
		t.Errorf("persisted file is not the uploaded body verbatim:\n%s", raw)
	}
}

// The hash identifies content, not upload count: re-uploading the same policies
// formatted differently must not make the puller re-apply them.
func TestHashIsContentBased(t *testing.T) {
	mux := newTestServer(t, t.TempDir())

	do(t, mux, http.MethodPut, policiesPath+"PARITY_A", parityAPolicies, http.StatusOK)
	original := hashOf(t, mux)

	reformatted := `[{"operation":"READ","roles":["ROLE_ADMIN"],"resourceType":"Invoice","component":"PARITY_A"}]`
	do(t, mux, http.MethodPut, policiesPath+"PARITY_A", reformatted, http.StatusOK)
	if got := hashOf(t, mux); got != original {
		t.Errorf("hash changed on a semantically identical upload: %q → %q", original, got)
	}

	changed := `[{"component":"PARITY_A","resourceType":"Invoice","operation":"UPDATE","roles":["ROLE_ADMIN"]}]`
	do(t, mux, http.MethodPut, policiesPath+"PARITY_A", changed, http.StatusOK)
	if got := hashOf(t, mux); got == original {
		t.Errorf("hash unchanged after the policies changed: %q", got)
	}
}

// Policies and PIPs carry independent hashes, so a PIP upload does not make the
// puller believe the policy set changed.
func TestPolicyAndPIPHashesAreIndependent(t *testing.T) {
	mux := newTestServer(t, t.TempDir())

	do(t, mux, http.MethodPut, policiesPath+"PARITY_A", parityAPolicies, http.StatusOK)
	policiesHash := hashOf(t, mux)

	do(t, mux, http.MethodPut, pipsPath+"PARITY_A", tenantPIP, http.StatusOK)
	if got := hashOf(t, mux); got != policiesHash {
		t.Errorf("policy hash moved on a PIP upload: %q → %q", policiesHash, got)
	}

	var pipsResp v3PIPsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/pips", "", http.StatusOK).Bytes(), &pipsResp)
	if pipsResp.Hash == policiesHash {
		t.Error("PIP and policy hashes are identical; they must be computed per collection")
	}
}

// An upload that cannot be persisted must be reported as a failure and must
// leave the served content untouched — a 200 whose data disappears on the next
// restart is the failure mode this ordering exists to prevent.
func TestFailedPersistKeepsPreviousContent(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	mux := newTestServer(t, dir)
	do(t, mux, http.MethodPut, policiesPath+"PARITY_A", parityAPolicies, http.StatusOK)
	before := hashOf(t, mux)
	beforeSets := exported(t, mux, "policySets")

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	do(t, mux, http.MethodPut, policiesPath+"PARITY_A", `[]`, http.StatusInternalServerError)
	if got := hashOf(t, mux); got != before {
		t.Errorf("served hash changed despite the failed write: %q → %q", before, got)
	}
	if got := exported(t, mux, "policySets"); got != beforeSets {
		t.Errorf("served policy sets changed despite the failed write:\n%s\nwant\n%s", got, beforeSets)
	}
	// A brand-new domain must not linger in memory either.
	do(t, mux, http.MethodPut, policiesPath+"FRESH", parityBPolicies, http.StatusInternalServerError)
	var items []simplifiedPolicy
	decode(t, do(t, mux, http.MethodGet, policiesPath+"FRESH", "", http.StatusOK).Bytes(), &items)
	if len(items) != 0 {
		t.Errorf("failed upload of a new domain left %d policies behind", len(items))
	}
}

// The PIP upload owes the same promise as the policy upload: a write that
// does not reach disk is a failure, and what the agent pulls is what the last
// upload that did reach disk left.
func TestFailedPIPPersistKeepsPreviousContent(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	mux := newTestServer(t, dir)
	do(t, mux, http.MethodPut, pipsPath+"PARITY_A", tenantPIP, http.StatusOK)
	before := exported(t, mux, "pips")

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	do(t, mux, http.MethodPut, pipsPath+"PARITY_A", `[]`, http.StatusInternalServerError)
	if got := exported(t, mux, "pips"); got != before {
		t.Errorf("served PIPs changed despite the failed write:\n%s\nwant\n%s", got, before)
	}
	do(t, mux, http.MethodPut, pipsPath+"FRESH", `[{"name":"subject.fresh","pipType":"TOKEN","claim":"f"}]`,
		http.StatusInternalServerError)
	if got := exported(t, mux, "pips"); got != before {
		t.Errorf("served PIPs changed despite the failed write of a new domain:\n%s\nwant\n%s", got, before)
	}
}

func TestNewStoreRejectsUnwritableDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if _, err := newStore(dir, defaultTenant); err == nil {
		t.Fatal("newStore accepted a read-only data dir; the Pod must fail fast instead")
	}
}

// A SIGKILL between CreateTemp and Rename leaves a temp file behind. On a small
// PVC these would accumulate for the lifetime of the volume.
func TestNewStoreSweepsStaleTempFiles(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, ".acstub-deadbeef.json")
	if err := os.WriteFile(stale, []byte("{}"), 0o644); err != nil {
		t.Fatalf("seed stale file: %v", err)
	}
	if _, err := newStore(dir, defaultTenant); err != nil {
		t.Fatalf("newStore: %v", err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale temp file survived startup: %v", err)
	}
}

// Malformed persisted data must not take the container down, and must not take
// the other domains with it: the file stays as evidence and its domain is empty.
func TestMalformedDomainFileSkipsOnlyThatDomain(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, scopeFileName(policiesFilePrefix, defaultTenant, "BROKEN"))
	if err := os.WriteFile(bad, []byte("{not json"), 0o644); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, policiesFilePrefix+"PARITY_A.json"), []byte(parityAPolicies), 0o644); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	mux := newTestServer(t, dir)
	var resp v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &resp)
	if len(resp.PolicySets) != 1 || resp.PolicySets[0].Domain != "PARITY_A" {
		t.Errorf("got %+v, want only the PARITY_A policy set", resp.PolicySets)
	}
	if _, err := os.Stat(bad); err != nil {
		t.Errorf("malformed file was removed; it should be kept as evidence: %v", err)
	}
}

// seedUnreadable puts a directory where each kind of file belongs, so that
// reading one returns an error that is not "no such file", the absent case.
func seedUnreadable(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{policiesFilePrefix + "DIR.json", pipsFilePrefix + "DIR.json", stateFileName} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatalf("seed directory: %v", err)
		}
	}
}

// seedUnparsable writes content no JSON decoder accepts.
func seedUnparsable(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{pipsFilePrefix + "BROKEN.json", stateFileName} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{not json"), 0o644); err != nil {
			t.Fatalf("seed file: %v", err)
		}
	}
}

// seedNotADomain writes a file whose name holds something the domain pattern
// refuses.
func seedNotADomain(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, policiesFilePrefix+"not a domain.json"), []byte(parityAPolicies), 0o644); err != nil {
		t.Fatalf("seed file: %v", err)
	}
}

// assertOnlyTheReadableDomainSurvived fails unless the export and the status name the one
// domain the store could read.
func assertOnlyTheReadableDomainSurvived(t *testing.T, mux *http.ServeMux) {
	t.Helper()
	var resp v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &resp)
	if len(resp.PolicySets) != 1 || resp.PolicySets[0].Domain != "PARITY_A" {
		t.Errorf("the export holds %+v, want only the PARITY_A policy set the store could read", resp.PolicySets)
	}
	var status struct {
		Revision int      `json:"revision"`
		Domains  []string `json:"domains"`
	}
	decode(t, do(t, mux, http.MethodGet, "/authz-policy-admin/hash", "", http.StatusOK).Bytes(), &status)
	if status.Revision != 0 {
		t.Errorf("revision = %d, want 0: no state the store could read", status.Revision)
	}
	if len(status.Domains) != 1 || status.Domains[0] != "PARITY_A" {
		t.Errorf("domains = %v, want PARITY_A alone", status.Domains)
	}
}

// A restart reads whatever the volume holds, which is the last run's files
// plus anything an operator put there by hand. Each kind of unusable file is
// reported and skipped, and the domains the store can read still load: a stub
// that refused to start over one bad file would take the namespace's whole
// policy surface with it.
func TestUnusableFilesInTheDataDirectoryAreSkipped(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"a file the store cannot read":     seedUnreadable,
		"a file the store cannot parse":    seedUnparsable,
		"a file name that is not a domain": seedNotADomain,
	}
	for name, seed := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			seed(t, dir)
			if err := os.WriteFile(filepath.Join(dir, policiesFilePrefix+"PARITY_A.json"), []byte(parityAPolicies), 0o644); err != nil {
				t.Fatalf("seed file: %v", err)
			}
			assertOnlyTheReadableDomainSurvived(t, newTestServer(t, dir))
		})
	}
}

// The domain lands in a file name, so anything that could escape the data
// directory is refused rather than sanitised into a different domain.
func TestInvalidDomainIsRejected(t *testing.T) {
	mux := newTestServer(t, t.TempDir())

	// Reach the handler and fail validation.
	for _, domain := range []string{"has%20space", "sub%2Fdir", "quote%27", strings.Repeat("x", 65)} {
		rec := serve(mux, http.MethodPut, policiesPath+domain, parityAPolicies, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("domain %q: got %d, want 400", domain, rec.Code)
		}
	}

	// `.` and `..` never reach the handler: net/http cleans the path first and
	// answers a redirect. Either way no file is written for them.
	for _, domain := range []string{".", ".."} {
		rec := serve(mux, http.MethodPut, policiesPath+domain, parityAPolicies, "")
		if rec.Code == http.StatusOK {
			t.Errorf("domain %q was accepted (%d)", domain, rec.Code)
		}
	}
}

// access-control serves POST / PATCH / DELETE on the PIP path. This stub does
// not, and says so with 405 and an Allow header instead of a silent 404.
func TestUnsupportedMethodsAnswer405(t *testing.T) {
	mux := newTestServer(t, t.TempDir())
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, pipsPath + "PARITY_A"},
		{http.MethodPatch, pipsPath + "PARITY_A"},
		{http.MethodDelete, pipsPath + "PARITY_A"},
		{http.MethodPost, policiesPath + "PARITY_A"},
	} {
		rec := serve(mux, tc.method, tc.path, `[]`, "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: got %d, want 405", tc.method, tc.path, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != "GET, PUT" {
			t.Errorf("%s %s: Allow header %q, want \"GET, PUT\"", tc.method, tc.path, allow)
		}
	}
}

// The v3 export is the agent's entry point and must keep rejecting an anonymous
// caller, because the real access-control does.
func TestV3ExportRequiresAuthorizationHeader(t *testing.T) {
	mux := newTestServer(t, t.TempDir())
	for _, p := range []string{"/access/v3/config/policySets", "/access/v3/config/pips"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without Authorization: got %d, want 401", p, rec.Code)
		}
	}
}

// In-memory mode (no AUTHZ_POLICY_ADMIN_DATA_DIR) is what the Compose test stacks run:
// uploads must work with no data directory at all.
func TestInMemoryModeServesUploads(t *testing.T) {
	mux := newTestServer(t, "")
	do(t, mux, http.MethodPut, policiesPath+"PARITY_A", parityAPolicies, http.StatusOK)
	var resp v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &resp)
	if len(resp.PolicySets) != 1 {
		t.Errorf("got %d policy sets, want 1", len(resp.PolicySets))
	}
}

// The health probe reports the domains it holds, which is the first thing anyone
// debugging "my policies did not arrive" wants to see.
func TestHashEndpointListsDomains(t *testing.T) {
	mux := newTestServer(t, t.TempDir())
	do(t, mux, http.MethodPut, policiesPath+"billing", `[]`, http.StatusOK)
	do(t, mux, http.MethodPut, pipsPath+"network", `[]`, http.StatusOK)
	do(t, mux, http.MethodPut, pipsPath+"support?tenant_id=tenant-a", `[]`, http.StatusOK)

	var status struct {
		Domains []string `json:"domains"`
		Hash    string   `json:"hash"`
	}
	decode(t, do(t, mux, http.MethodGet, "/authz-policy-admin/hash", "", http.StatusOK).Bytes(), &status)
	if fmt.Sprint(status.Domains) != "[billing network tenant-a/support]" {
		t.Errorf("domains %v, want [billing network tenant-a/support]", status.Domains)
	}
	if status.Hash == "" {
		t.Error("hash is empty")
	}
}

// The agent rejects an export whose policySets is null, so an empty store has
// to export an empty array.
func TestEmptyStoreExportsEmptyArrays(t *testing.T) {
	mux := newTestServer(t, t.TempDir())
	for _, tc := range []struct{ path, field string }{
		{"/access/v3/config/policySets", "policySets"},
		{"/access/v3/config/pips", "pips"},
	} {
		var resp map[string]json.RawMessage
		decode(t, do(t, mux, http.MethodGet, tc.path, "", http.StatusOK).Bytes(), &resp)
		if got := string(resp[tc.field]); got != "[]" {
			t.Errorf("GET %s: %s = %s, want []", tc.path, tc.field, got)
		}
	}
}

// Each tenant holds its own collection for a domain, and the export stamps
// every policy set and PIP with the tenant that uploaded it. The tenant is the
// tenant_id query parameter, else the Tenant header, else "default".
func TestTenantsKeepSeparateCollectionsOfOneDomain(t *testing.T) {
	mux := newTestServer(t, t.TempDir())
	uploads := []struct {
		name, query, header, resourceType string
	}{
		{name: "default", resourceType: "Invoice"},
		{name: "query", query: "?tenant_id=tenant-a", resourceType: "Ticket"},
		{name: "header", header: "tenant-b", resourceType: "Order"},
		{name: "query over header", query: "?tenant_id=tenant-c", header: "tenant-b-ignored", resourceType: "Quote"},
	}
	for _, u := range uploads {
		body := `[{"component":"billing","resourceType":"` + u.resourceType + `","operation":"READ","roles":["ROLE_ADMIN"]}]`
		doWithTenantHeader(t, mux, http.MethodPut, policiesPath+"billing"+u.query, body, u.header, http.StatusOK)
		pip := `[{"name":"subject.org","pipType":"TOKEN","claim":"` + u.resourceType + `"}]`
		doWithTenantHeader(t, mux, http.MethodPut, pipsPath+"billing"+u.query, pip, u.header, http.StatusOK)
	}

	for _, tc := range []struct{ query, header, want string }{
		{"", "", "Invoice"},
		{"?tenant_id=tenant-a", "", "Ticket"},
		{"", "tenant-b", "Order"},
		{"?tenant_id=tenant-c", "", "Quote"},
		{"", "tenant-b-ignored", ""},
	} {
		var items []simplifiedPolicy
		decode(t, doWithTenantHeader(t, mux, http.MethodGet, policiesPath+"billing"+tc.query, "", tc.header, http.StatusOK).Bytes(), &items)
		var got []string
		for _, p := range items {
			got = append(got, p.ResourceType)
		}
		if want := tc.want; fmt.Sprint(got) != fmt.Sprint(strings.Fields(want)) {
			t.Errorf("GET billing%s with Tenant %q: resource types %v, want [%s]", tc.query, tc.header, got, want)
		}
	}

	var sets v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &sets)
	gotSets := map[string]string{}
	for _, ps := range sets.PolicySets {
		gotSets[ps.TenantID] = ps.Target
	}
	wantSets := map[string]string{
		"default":  "resourceType == 'Invoice'",
		"tenant-a": "resourceType == 'Ticket'",
		"tenant-b": "resourceType == 'Order'",
		"tenant-c": "resourceType == 'Quote'",
	}
	if fmt.Sprint(gotSets) != fmt.Sprint(wantSets) {
		t.Errorf("policy set targets by tenantId = %v, want %v", gotSets, wantSets)
	}

	var pips v3PIPsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/pips", "", http.StatusOK).Bytes(), &pips)
	gotPIPs := map[string]string{}
	for _, p := range pips.PIPs {
		gotPIPs[p.TenantID] = p.Claim
	}
	wantPIPs := map[string]string{"default": "Invoice", "tenant-a": "Ticket", "tenant-b": "Order", "tenant-c": "Quote"}
	if fmt.Sprint(gotPIPs) != fmt.Sprint(wantPIPs) {
		t.Errorf("PIP claims by tenantId = %v, want %v", gotPIPs, wantPIPs)
	}
}

// A collection survives a restart under the tenant that uploaded it, the
// default tenant included, and its file is named for that tenant.
func TestStoreReloadsTenantCollections(t *testing.T) {
	dir := t.TempDir()
	first := newTestServer(t, dir)
	do(t, first, http.MethodPut, policiesPath+"billing", `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`, http.StatusOK)
	do(t, first, http.MethodPut, policiesPath+"support?tenant_id=tenant-a", `[{"component":"support","resourceType":"Ticket","operation":"UPDATE","roles":["ROLE_ENGINEER"]}]`, http.StatusOK)
	before := hashOf(t, first)

	for _, name := range []string{policiesFilePrefix + defaultTenant + "@billing.json", policiesFilePrefix + "tenant-a@support.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("data file %s: %v", name, err)
		}
	}

	second := newTestServer(t, dir)
	if got := hashOf(t, second); got != before {
		t.Errorf("hash changed across restart: %q → %q", before, got)
	}
	var resp v3PolicySetsResponse
	decode(t, do(t, second, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &resp)
	got := map[string]string{}
	for _, ps := range resp.PolicySets {
		got[ps.Domain] = ps.TenantID
	}
	if want := map[string]string{"billing": "default", "support": "tenant-a"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("reloaded tenantId by domain = %v, want %v", got, want)
	}
}

// The export gives the default tenant the configured tenantId, which a
// stand sets to the ID tenant-manager resolves the default tenant to, and
// leaves the tenant an upload named as it is.
func TestTheDefaultTenantIsExportedUnderItsConfiguredID(t *testing.T) {
	mux := newTestServerWithDefaultTenantID(t, t.TempDir(), "6f1c2a9e-3b4d-4e8f-9a1b-2c3d4e5f6a7b")
	do(t, mux, http.MethodPut, policiesPath+"billing", `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`, http.StatusOK)
	do(t, mux, http.MethodPut, policiesPath+"billing?tenant_id=tenant-a", `[{"component":"billing","resourceType":"Ticket","operation":"READ","roles":["ROLE_ADMIN"]}]`, http.StatusOK)
	do(t, mux, http.MethodPut, pipsPath+"billing", `[{"name":"subject.org","pipType":"TOKEN","claim":"org"}]`, http.StatusOK)

	var sets v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &sets)
	got := map[string]string{}
	for _, ps := range sets.PolicySets {
		got[ps.TenantID] = ps.Target
	}
	want := map[string]string{"6f1c2a9e-3b4d-4e8f-9a1b-2c3d4e5f6a7b": "resourceType == 'Invoice'", "tenant-a": "resourceType == 'Ticket'"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("policy set targets by tenantId = %v, want %v", got, want)
	}
	var pips v3PIPsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/pips", "", http.StatusOK).Bytes(), &pips)
	if len(pips.PIPs) != 1 || pips.PIPs[0].TenantID != "6f1c2a9e-3b4d-4e8f-9a1b-2c3d4e5f6a7b" {
		t.Errorf("PIPs = %+v, want one PIP of tenantId 6f1c2a9e-3b4d-4e8f-9a1b-2c3d4e5f6a7b", pips.PIPs)
	}
}

// A tenant an upload names is that tenant ID, as the agent reads it, and an
// upload that names none goes to the default tenant. So with the default
// tenant ID T1, tenant_id=default is the tenant "default", and an upload naming
// T1 replaces what an upload without a tenant left for the domain.
func TestATenantAnUploadNamesIsThatTenantID(t *testing.T) {
	mux := newTestServerWithDefaultTenantID(t, t.TempDir(), "T1")
	policy := func(resourceType string) string {
		return `[{"component":"billing","resourceType":"` + resourceType + `","operation":"READ","roles":["ROLE_ADMIN"]}]`
	}
	do(t, mux, http.MethodPut, policiesPath+"billing", policy("Invoice"), http.StatusOK)
	doWithTenantHeader(t, mux, http.MethodPut, policiesPath+"billing", policy("Ticket"), "T1", http.StatusOK)
	do(t, mux, http.MethodPut, policiesPath+"billing?tenant_id=default", policy("Order"), http.StatusOK)

	var sets v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &sets)
	got := map[string][]string{}
	for _, ps := range sets.PolicySets {
		got[ps.TenantID] = append(got[ps.TenantID], ps.Target)
	}
	want := map[string][]string{"T1": {"resourceType == 'Ticket'"}, "default": {"resourceType == 'Order'"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("policy set targets by tenantId = %v, want %v", got, want)
	}
}

// writePolicyFile writes a data file of one policy of resourceType
// resourceType, or the text malformed for an empty resourceType.
func writePolicyFile(t *testing.T, dir, name, resourceType string) {
	t.Helper()
	body := "{not json"
	if resourceType != "" {
		body = `[{"component":"billing","resourceType":"` + resourceType + `","operation":"READ","roles":["ROLE_ADMIN"]}]`
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// exportedTargets returns the targets of the exported policy sets.
func exportedTargets(t *testing.T, mux *http.ServeMux) []string {
	t.Helper()
	var sets v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &sets)
	targets := []string{}
	for _, ps := range sets.PolicySets {
		targets = append(targets, ps.TenantID+": "+ps.Target)
	}
	return targets
}

// A data file without a tenant in its name, which an earlier version of the
// stub wrote for its default tenant, takes the name of the default tenant
// the stub starts with.
func TestAFileWithoutATenantTakesTheNameOfTheDefaultTenant(t *testing.T) {
	dir := t.TempDir()
	writePolicyFile(t, dir, policiesFilePrefix+"billing.json", "Old")
	got := exportedTargets(t, newTestServerWithDefaultTenantID(t, dir, "T1"))
	if want := []string{"T1: resourceType == 'Old'"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("exported sets = %q, want %q", got, want)
	}
	if _, err := os.Stat(filepath.Join(dir, policiesFilePrefix+"T1@billing.json")); err != nil {
		t.Errorf("stat of policies-T1@billing.json: %v, want the renamed file", err)
	}
	if _, err := os.Stat(filepath.Join(dir, policiesFilePrefix+"billing.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("stat of policies-billing.json: %v, want it renamed", err)
	}
}

// A file without a tenant beside the file that names the default tenant for
// the same domain was written for another default tenant: the named file is
// read, the other is kept aside as <name>.shadowed rather than deleted, and
// no later upload of another tenant removes the named file.
func TestAFileWithoutATenantBesideTheNamedOneIsKeptAside(t *testing.T) {
	for _, prefix := range []string{policiesFilePrefix, pipsFilePrefix} {
		t.Run(prefix, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range map[string][]byte{"billing.json": collectionFile(prefix, "Old"), "T1@billing.json": collectionFile(prefix, "New")} {
				if err := os.WriteFile(filepath.Join(dir, prefix+name), body, 0o600); err != nil {
					t.Fatalf("write %s: %v", name, err)
				}
			}
			mux := newTestServerWithDefaultTenantID(t, dir, "T1")
			if got, want := exportedNames(t, mux, prefix), []string{"T1: New"}; fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("exported = %q, want %q", got, want)
			}
			kept, err := os.ReadFile(filepath.Join(dir, prefix+"billing.json.shadowed"))
			if err != nil || string(kept) != string(collectionFile(prefix, "Old")) {
				t.Errorf("read of %sbilling.json.shadowed = %q, %v; want the file without a tenant as it was", prefix, kept, err)
			}
			path := policiesPath
			if prefix == pipsFilePrefix {
				path = pipsPath
			}
			do(t, mux, http.MethodPut, path+"billing?tenant_id=default", string(collectionFile(prefix, "Other")), http.StatusOK)
			if got, want := exportedNames(t, newTestServerWithDefaultTenantID(t, dir, "T1"), prefix),
				[]string{"T1: New", "default: Other"}; fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("exported after an upload of tenant default and a restart = %q, want %q", got, want)
			}
		})
	}
}

// A file already kept aside by an earlier start keeps its content when
// another start keeps a second file aside for the same collection.
func TestAFileKeptAsideDoesNotReplaceOneKeptAsideBefore(t *testing.T) {
	dir := t.TempDir()
	writePolicyFile(t, dir, policiesFilePrefix+"T1@billing.json", "New")
	writePolicyFile(t, dir, policiesFilePrefix+"billing.json.shadowed", "Older")
	writePolicyFile(t, dir, policiesFilePrefix+"billing.json", "Old")
	newTestServerWithDefaultTenantID(t, dir, "T1")
	for name, want := range map[string]string{"billing.json.shadowed": "Older", "billing.json.shadowed-2": "Old"} {
		got, err := os.ReadFile(filepath.Join(dir, policiesFilePrefix+name))
		if want := string(collectionFile(policiesFilePrefix, want)); err != nil || string(got) != want {
			t.Errorf("read of %s%s = %q, %v; want %q", policiesFilePrefix, name, got, err, want)
		}
	}
}

// A file without a tenant that is still on disk, as one the start could not
// rename is, goes away once the default tenant uploads its domain, so a later
// loss of the named file cannot bring the old collection back.
func TestTheDefaultTenantsUploadRemovesItsFileWithoutATenant(t *testing.T) {
	for _, prefix := range []string{policiesFilePrefix, pipsFilePrefix} {
		t.Run(prefix, func(t *testing.T) {
			dir := t.TempDir()
			mux := newTestServerWithDefaultTenantID(t, dir, "T1")
			unnamed := filepath.Join(dir, prefix+"billing.json")
			if err := os.WriteFile(unnamed, collectionFile(prefix, "Old"), 0o600); err != nil {
				t.Fatalf("write %s: %v", unnamed, err)
			}
			path := policiesPath
			if prefix == pipsFilePrefix {
				path = pipsPath
			}
			do(t, mux, http.MethodPut, path+"billing", string(collectionFile(prefix, "New")), http.StatusOK)
			if _, err := os.Stat(unnamed); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("stat of %s after the default tenant's upload: %v, want it removed", unnamed, err)
			}
		})
	}
}

// globDomainFiles is tested on its own: a file without a tenant beside the
// named one reaches it only when the start could not rename the file, which
// no test can arrange without a fault in the file system.
func TestAFileWithoutATenantIsReadOnlyWhileNoNamedFileExists(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []string
		want  string
	}{
		{"beside the named file", []string{"T1@billing.json", "billing.json"}, "[T1@billing:policies-T1@billing.json]"},
		{"alone", []string{"billing.json"}, "[T1@billing:policies-billing.json]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range tc.files {
				writePolicyFile(t, dir, policiesFilePrefix+f, "X")
			}
			var got []string
			for _, f := range globDomainFiles(dir, policiesFilePrefix, "T1") {
				got = append(got, f.tenant+"@"+f.domain+":"+filepath.Base(f.path))
			}
			if fmt.Sprint(got) != tc.want {
				t.Errorf("globDomainFiles over %q = %v, want %s", tc.files, got, tc.want)
			}
		})
	}
}

// collectionFile is the body of a data file with prefix whose one item is
// named by v: a policy of resource type v, or a TOKEN PIP reading claim v.
func collectionFile(prefix, v string) []byte {
	if prefix == pipsFilePrefix {
		return pipFile(v)
	}
	return []byte(`[{"component":"billing","resourceType":"` + v + `","operation":"READ","roles":["ROLE_ADMIN"]}]`)
}

// exportedNames returns, for the export of the collections with prefix, the
// tenantId of each item and the value collectionFile named it by, sorted.
func exportedNames(t *testing.T, mux *http.ServeMux, prefix string) []string {
	t.Helper()
	var out []string
	if prefix == pipsFilePrefix {
		out = exportedPIPClaims(t, mux)
	} else {
		for _, target := range exportedTargets(t, mux) {
			tenant, rest, _ := strings.Cut(target, ": ")
			out = append(out, tenant+": "+strings.TrimSuffix(strings.TrimPrefix(rest, "resourceType == '"), "'"))
		}
	}
	slices.Sort(out)
	return out
}

// exportedPIPClaims returns the tenantId and the claim of each exported PIP.
func exportedPIPClaims(t *testing.T, mux *http.ServeMux) []string {
	t.Helper()
	var pips v3PIPsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/pips", "", http.StatusOK).Bytes(), &pips)
	claims := []string{}
	for _, p := range pips.PIPs {
		claims = append(claims, p.TenantID+": "+p.Claim)
	}
	return claims
}

// pipFile is the body of a PIP data file of one TOKEN PIP reading claim.
func pipFile(claim string) []byte {
	return []byte(`[{"name":"subject.org","pipType":"TOKEN","claim":"` + claim + `"}]`)
}

// A tenant names a data file, so a tenant that is not a legal name is
// refused with 400 and writes nothing.
func TestInvalidTenantIsRejected(t *testing.T) {
	dir := t.TempDir()
	mux := newTestServer(t, dir)
	for _, tc := range []struct{ name, query, header string }{
		{"a path in the query", "?tenant_id=..%2Fx", ""},
		{"an @ in the header", "", "a@b"},
	} {
		rec := serve(mux, http.MethodPut, policiesPath+"billing"+tc.query, `[]`, tc.header)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", tc.name, rec.Code)
		}
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "*.json")); len(files) != 0 {
		t.Errorf("data files after the refused uploads = %v, want none", files)
	}
}

func hashOf(t *testing.T, mux *http.ServeMux) string {
	t.Helper()
	var resp v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK).Bytes(), &resp)
	return resp.Hash
}

// exported returns the array field of the export document
// /access/v3/config/<field> as JSON text.
func exported(t *testing.T, mux *http.ServeMux, field string) string {
	t.Helper()
	var resp map[string]json.RawMessage
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/"+field, "", http.StatusOK).Bytes(), &resp)
	return string(resp[field])
}

func decode(t *testing.T, raw []byte, into any) {
	t.Helper()
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("decode response: %v (%s)", err, raw)
	}
}
