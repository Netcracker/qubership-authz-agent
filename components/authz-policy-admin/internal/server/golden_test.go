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
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/access"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/golden from the responses of this run")

// goldenTimestamp matches the one field of a response that differs between
// two runs over the same requests.
var goldenTimestamp = regexp.MustCompile(`"lastModificationTimestamp":"[^"]*"`)

// goldenRequest is one request of the golden sequence. Its response is kept in
// testdata/golden/<name>.golden.
type goldenRequest struct {
	name   string
	method string
	path   string
	body   string
	// noAuth sends the request without an Authorization header.
	noAuth bool
	// authHeader, when non-empty, overrides the default test Authorization header.
	authHeader string
	// contentEncoding, when set, is sent as the Content-Encoding header. The
	// body is sent as it is either way.
	contentEncoding string
	// contentType, when set, is sent as the Content-Type header in place of
	// application/json; "-" sends none.
	contentType string
	// tenant, when set, is sent as the header Tenant.
	tenant string
	// contract is how the request stands against api/openapi.yaml.
	contract contract
}

// Every public route answers the same status, headers, and body as
// the responses recorded in testdata/golden. The requests run in order on one
// database, so a response reflects the writes before it.
//
// After a deliberate change of a response, rerun with -update and review the
// diff of testdata/golden.
func TestRoutesAnswerAsRecorded(t *testing.T) {
	mux := newTestServer(t)

	for _, r := range goldenRequests() {
		t.Run(r.name, func(t *testing.T) {
			got := goldenRecord(send(mux, r))

			file := filepath.Join("testdata", "golden", r.name+".golden")
			if *updateGolden {
				if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
					t.Fatalf("write %s: %v", file, err)
				}
				return
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("read %s: %v; run go test -run TestRoutesAnswerAsRecorded -update to record it", file, err)
			}
			if got != string(want) {
				t.Errorf("%s %s answered\n%s\nwant (%s)\n%s", r.method, r.path, got, file, want)
			}
		})
	}
}

// goldenRequests returns the golden sequence, in the order it runs.
func goldenRequests() []goldenRequest {
	const (
		billing  = `{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN","ROLE_BILLING"],"id":"5f0c3a8e-6d0b-4c63-9b9e-0b7d1c2a4e11"}`
		update   = `{"component":"billing","resourceType":"Invoice","operation":"UPDATE","condition":"subject.tenant == resource.tenant","rsqlPredicate":"tenant==${subject.tenant}","roles":["ROLE_ADMIN"],"id":"8a2e4b6c-1d3f-4e5a-8b7c-9d0e1f2a3b4c"}`
		policies = "[\n  " + billing + ",\n  " + update + "\n]"
		tokenPIP = `{"name":"subject.tenant","pipType":"TOKEN","type":"UUID","claim":"tenant_id"}`
		httpPIP  = `{"name":"subject.department","pipType":"GENERAL","type":"JSON","url":"http://pip:8080/api/v1/department","httpMethod":"GET","jsonPath":"$.id"}`
	)
	return []goldenRequest{
		{name: "v3-policy-sets-of-an-empty-store", method: http.MethodGet, path: "/access/v3/config/policySets", contract: matches},
		{name: "v4-policy-sets-of-an-empty-store", method: http.MethodGet, path: "/access/v4/config/policySets", contract: matches},
		{name: "v1-export-all-active-of-an-empty-store", method: http.MethodGet, path: "/access/v1/config/export/all/active", contract: matches},
		{name: "v3-pips-of-an-empty-store", method: http.MethodGet, path: "/access/v3/config/pips", contract: matches},
		{name: "v1-pip-export-all-of-an-empty-store", method: http.MethodGet, path: "/access/v1/pip/export/all", contract: matches},
		{name: "v3-obligations-of-an-empty-store", method: http.MethodGet, path: "/access/v3/config/obligations", contract: matches},
		{name: "v3-polling-of-an-empty-store", method: http.MethodGet, path: "/access/v3/config/polling", contract: matches},
		{name: "api-version", method: http.MethodGet, path: "/api-version", noAuth: true, contract: matches},
		{name: "post-api-version", method: http.MethodPost, path: "/api-version", noAuth: true, contract: unrouted},
		{name: "export-policy-sets-empty", method: http.MethodGet, path: exportPath, contract: matches},
		{name: "get-the-default-tenant", method: http.MethodGet, path: defaultTenantPath, contract: matches},
		{name: "get-the-default-tenant-without-authorization", method: http.MethodGet, path: defaultTenantPath, noAuth: true, contract: breaksSecurity},
		{name: "post-the-default-tenant", method: http.MethodPost, path: defaultTenantPath, contract: unrouted},
		{name: "v3-policy-sets-without-authorization", method: http.MethodGet, path: "/access/v3/config/policySets", noAuth: true, contract: breaksSecurity},
		{name: "v4-policy-sets-without-authorization", method: http.MethodGet, path: "/access/v4/config/policySets", noAuth: true, contract: breaksSecurity},
		{name: "v1-export-all-active-without-authorization", method: http.MethodGet, path: "/access/v1/config/export/all/active", noAuth: true, contract: breaksSecurity},
		{name: "v3-pips-without-authorization", method: http.MethodGet, path: "/access/v3/config/pips", noAuth: true, contract: breaksSecurity},
		{name: "v1-pip-export-all-without-authorization", method: http.MethodGet, path: "/access/v1/pip/export/all", noAuth: true, contract: breaksSecurity},
		{name: "v3-obligations-without-authorization", method: http.MethodGet, path: "/access/v3/config/obligations", noAuth: true, contract: breaksSecurity},
		{name: "v3-polling-without-authorization", method: http.MethodGet, path: "/access/v3/config/polling", noAuth: true, contract: breaksSecurity},
		{name: "v3-polling-with-invalid-timeout", method: http.MethodGet, path: "/access/v3/config/polling?timeout=bad", contract: breaksTimeout},
		{name: "v3-polling-with-repeated-invalid-timeout", method: http.MethodGet, path: "/access/v3/config/polling?timeout=1&timeout=bad", contract: breaksTimeout},
		{name: "post-v3-polling", method: http.MethodPost, path: "/access/v3/config/polling", contract: unrouted},

		{name: "put-pips-with-a-repeated-name", method: http.MethodPut, path: pipsPath + "billing",
			body: "[" + tokenPIP + "," + strings.Replace(tokenPIP, "TOKEN", "HEADER", 1) + "]", contract: matches},
		{name: "put-pips", method: http.MethodPut, path: pipsPath + "billing", body: "[" + tokenPIP + "," + httpPIP + "]",
			contract: matches},
		{name: "get-pips", method: http.MethodGet, path: pipsPath + "billing", contract: matches},
		{name: "put-pips-with-a-name-declared-in-another-domain", method: http.MethodPut, path: pipsPath + "orders",
			body: "[" + tokenPIP + "]", contract: matches},
		{name: "put-an-empty-pip-array", method: http.MethodPut, path: pipsPath + "empty", body: `[]`, contract: matches},
		{name: "get-pips-of-an-unknown-domain", method: http.MethodGet, path: pipsPath + "nope", contract: matches},

		{name: "put-policies", method: http.MethodPut, path: policiesPath + "billing", body: policies, contract: matches},
		{name: "get-policies", method: http.MethodGet, path: policiesPath + "billing", contract: matches},
		{name: "put-the-same-policies-again", method: http.MethodPut, path: policiesPath + "billing", body: policies, contract: matches},
		{name: "put-policies-of-the-same-component-in-another-domain", method: http.MethodPut, path: policiesPath + "orders",
			body: `[{"component":"billing","resourceType":"Invoice","operation":"DELETE","roles":["ROLE_ADMIN"]}]`, contract: matches},
		{name: "put-policies-with-an-id-stored-in-another-domain", method: http.MethodPut, path: policiesPath + "refunds",
			body: "[" + strings.Replace(billing, `"billing"`, `"refunds"`, 1) + "]", contract: matches},
		{name: "put-an-empty-policy-array", method: http.MethodPut, path: policiesPath + "empty", body: `[]`, contract: matches},
		{name: "get-policies-of-an-unknown-domain", method: http.MethodGet, path: policiesPath + "nope", contract: matches},
		{name: "get-policies-applicable-for-the-frontend", method: http.MethodGet,
			path: policiesPath + "billing?applicableForFrontend=true", contract: matches},

		{name: "put-policies-of-a-tenant-by-parameter", method: http.MethodPut, path: policiesPath + "billing?tenant_id=tenant-b",
			body: `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_B"]}]`, contract: matches},
		{name: "get-policies-of-a-tenant-by-header", method: http.MethodGet, path: policiesPath + "billing",
			tenant: "tenant-b", contract: matches},
		{name: "get-policies-of-a-tenant-of-129-bytes", method: http.MethodGet,
			path: policiesPath + "billing?tenant_id=" + strings.Repeat("t", 129), contract: matches},
		{name: "put-policies-caller-not-allowed", method: http.MethodPut, path: policiesPath + "billing",
			body: `[]`, authHeader: testReadonlyAuthHeader(), contract: matches},
		{name: "put-policies-caller-tenant-mismatch", method: http.MethodPut, path: policiesPath + "billing?tenant_id=other",
			body: `[]`, authHeader: "Bearer " + testSignToken(map[string]any{
				"tenant-id":    "tenant-a",
				"realm_access": map[string]any{"roles": []string{access.DefaultTenantAdminRole}},
			}), contract: matches},
		{name: "put-policies-conflicting-tenant-params", method: http.MethodPut, path: policiesPath + "billing?tenant_id=a&tenant_id=b",
			body: `[]`, contract: matches},

		{name: "v3-policy-sets", method: http.MethodGet, path: "/access/v3/config/policySets", contract: matches},
		{name: "v3-policy-sets-filtered-invoice", method: http.MethodGet, path: "/access/v3/config/policySets?resource_types=Invoice", contract: matches},
		{name: "v3-policy-sets-filtered-none", method: http.MethodGet, path: "/access/v3/config/policySets?resource_types=NoSuchType", contract: matches},
		{name: "v3-pips", method: http.MethodGet, path: "/access/v3/config/pips", contract: matches},

		{name: "get-policies-of-a-domain-with-a-forbidden-character", method: http.MethodGet, path: policiesPath + "bad%0Aname", contract: breaksDomainName},
		{name: "put-pips-of-a-domain-with-a-forbidden-character", method: http.MethodPut, path: pipsPath + "bad%0Aname", body: `[]`, contract: breaksDomainName},
		{name: "get-policies-of-a-dot-dot-domain", method: http.MethodGet, path: policiesPath + "..", contract: normalized},
		{name: "put-policies-with-a-body-that-is-not-json", method: http.MethodPut, path: policiesPath + "billing", body: `[{`, contract: breaksBody},
		{name: "put-pips-with-a-body-that-is-not-json", method: http.MethodPut, path: pipsPath + "billing", body: `[{`, contract: breaksBody},
		{name: "delete-policies", method: http.MethodDelete, path: policiesPath + "billing", contract: unrouted},
		{name: "post-pips-conflict", method: http.MethodPost, path: pipsPath + "billing", body: `[]`, contract: matches},
		{name: "patch-pips", method: http.MethodPatch, path: pipsPath + "billing", body: `[]`, contract: unrouted},
		{name: "post-v3-policy-sets", method: http.MethodPost, path: "/access/v3/config/policySets", contract: unrouted},
		{name: "get-an-unknown-path-under-access", method: http.MethodGet, path: "/access/v2/config/policySets", contract: unrouted},
		{name: "get-v3-pips-with-a-trailing-slash", method: http.MethodGet, path: "/access/v3/config/pips/", contract: unrouted},
		{name: "get-v3-pips-in-another-case", method: http.MethodGet, path: "/access/v3/config/PIPS", contract: unrouted},
		{name: "get-an-unknown-path-under-template", method: http.MethodGet, path: "/template/v1/templates", contract: unrouted},
		{name: "get-the-removed-status-route", method: http.MethodGet, path: "/authz-policy-admin/hash", contract: unrouted},

		{name: "put-policies-of-exactly-the-body-limit", method: http.MethodPut, path: policiesPath + "large",
			body: policiesPaddedTo(maxBodyBytes), contract: matches},
		{name: "put-policies-one-byte-over-the-body-limit", method: http.MethodPut, path: policiesPath + "large",
			body: policiesPaddedTo(maxBodyBytes + 1), contract: matches},
		// The JSON of the body ends at the limit and one more byte follows,
		// so the 413 shows that the server refuses the body by its length.
		// The document check reads one JSON value and ignores what follows,
		// so the request matches.
		{name: "put-policies-whose-json-ends-at-the-body-limit", method: http.MethodPut, path: policiesPath + "large",
			body: policiesPaddedTo(maxBodyBytes) + "]", contract: matches},

		{name: "get-pips-of-a-domain-with-a-forbidden-character", method: http.MethodGet, path: pipsPath + "bad%0Aname",
			contract: breaksDomainName},
		{name: "get-policies-of-a-128-byte-domain", method: http.MethodGet, path: policiesPath + strings.Repeat("d", 128),
			contract: matches},
		{name: "get-policies-of-a-129-byte-domain", method: http.MethodGet, path: policiesPath + strings.Repeat("d", 129),
			contract: breaksDomainName},
		// The server decodes an escaped dot segment and removes it as it
		// removes one sent as a dot, so no handler reads the domain name "..".
		{name: "get-policies-of-an-escaped-dot-dot-domain", method: http.MethodGet, path: policiesPath + "%2e%2e",
			contract: normalized},
		{name: "put-pips-of-an-escaped-dot-dot-domain", method: http.MethodPut, path: pipsPath + "%2e%2e", body: `[]`,
			contract: normalized},
		{name: "get-an-escaped-dot-dot-path-under-v3", method: http.MethodGet, path: "/access/v3/config/%2e%2e",
			contract: normalized},
		{name: "get-v3-policy-sets-through-an-escaped-dot-dot-segment", method: http.MethodGet,
			path: "/access/v3/config/x/%2e%2e/policySets", contract: normalized},
		{name: "delete-policies-of-an-escaped-dot-dot-domain", method: http.MethodDelete, path: policiesPath + "%2e%2e",
			contract: normalized},
		{name: "put-policies-of-a-dot-domain", method: http.MethodPut, path: policiesPath + ".", body: `[]`,
			contract: normalized},
		{name: "get-a-path-with-an-empty-segment", method: http.MethodGet, path: "//access/v3/config/pips",
			contract: unrouted},

		{name: "put-policies-of-two-values", method: http.MethodPut, path: policiesPath + "sales",
			body: `["a" "b"]`, contract: breaksBody},
		{name: "put-policies-of-an-object", method: http.MethodPut, path: policiesPath + "sales", body: `{}`,
			contract: breaksBody},
		{name: "put-policies-with-an-empty-body", method: http.MethodPut, path: policiesPath + "sales",
			contract: breaksBody},
		{name: "put-policies-with-a-content-encoding", method: http.MethodPut, path: policiesPath + "sales", body: `[]`,
			contentEncoding: "gzip", contract: matches},
		{name: "put-policies-with-the-identity-content-encoding-in-another-case", method: http.MethodPut,
			path: policiesPath + "sales", body: `[]`, contentEncoding: "Identity", contract: matches},
		{name: "put-pips-with-a-content-encoding", method: http.MethodPut, path: pipsPath + "sales", body: `[]`,
			contentEncoding: "gzip", contract: matches},
		{name: "put-policies-as-plain-text", method: http.MethodPut, path: policiesPath + "sales", body: `[]`,
			contentType: "text/plain", contract: breaksBody},
		{name: "put-pips-without-a-content-type", method: http.MethodPut, path: pipsPath + "sales", body: `[]`,
			contentType: "-", contract: breaksBody},
		{name: "put-policies-with-a-content-type-in-another-case", method: http.MethodPut, path: policiesPath + "sales",
			body: `[]`, contentType: "Application/JSON; charset=UTF-8", contract: matches},
		{name: "put-pips-over-the-body-limit", method: http.MethodPut, path: pipsPath + "large",
			body: strings.Repeat(" ", maxBodyBytes) + "[]", contract: matches},
		{name: "put-policies-of-null", method: http.MethodPut, path: policiesPath + "null", body: `null`, contract: breaksBody},
		{name: "put-policies-of-a-null-item", method: http.MethodPut, path: policiesPath + "null", body: `[null]`,
			contract: breaksBody},
		{name: "put-policies-with-a-differently-cased-key", method: http.MethodPut, path: policiesPath + "sales",
			body: `[{"component":"sales","ResourceType":"Report","operation":"READ","roles":["ROLE_A"]}]`, contract: breaksBody},
		{name: "put-policies-without-a-subject", method: http.MethodPut, path: policiesPath + "sales",
			body:     `[{"component":"sales","resourceType":"Report","operation":"READ","id":"0b5d6c7e-8f90-4a1b-9c2d-3e4f5a6b7c8d"}]`,
			contract: matches},
		{name: "put-policies-with-a-member-twice", method: http.MethodPut, path: policiesPath + "sales",
			body:     `[{"component":"sales","resourceType":"Report","operation":"READ","roles":["ROLE_A"],"reason":"a","reason":"b"}]`,
			contract: breaksBody},
		{name: "get-policies-of-an-escaped-name", method: http.MethodGet, path: policiesPath + "%62illing", contract: matches},
		{name: "put-policies-with-null-properties", method: http.MethodPut, path: policiesPath + "null-properties",
			body: `[
  {"component":"sales","resourceType":"Report","operation":"READ","condition":null,"rsqlPredicate":null,"sqlPredicate":null,
   "mongodbPredicate":null,"predicate":null,"serviceAccounts":null,"allowM2MAccess":null,"roles":["ROLE_A"]}
]`, contract: matches},
		{name: "get-policies-with-null-properties", method: http.MethodGet, path: policiesPath + "null-properties",
			contract: matches},
		{name: "put-pips-without-a-name", method: http.MethodPut, path: pipsPath + "null-properties",
			body: `[{"name":null,"pipType":"TOKEN","claim":"a"}]`, contract: breaksBody},
		{name: "head-policies", method: http.MethodHead, path: policiesPath + "sales", contract: unrouted},
		{name: "put-pips-with-null-values", method: http.MethodPut, path: pipsPath + "nulls", body: `[
  {"name":"subject.nulls","url":"http://pip:8080/nulls","defaultValue":null,"headers":null,"body":null,"response":null,
   "requestAttributes":{"tenant":null}}
]`, contract: matches},
		{name: "get-pips-with-null-values", method: http.MethodGet, path: pipsPath + "nulls", contract: matches},
		{name: "v3-pips-with-null-values", method: http.MethodGet, path: "/access/v3/config/pips", contract: matches},
		{name: "put-pips-with-unsupported-query-extension", method: http.MethodPut, path: pipsPath + "invalid",
			body: `[{"name":"subject.ext","url":"http://pip:8080/ext","query":{"page":"1"}}]`, contract: matches},
		{name: "put-pips-with-unknown-pip-type", method: http.MethodPut, path: pipsPath + "invalid",
			body: `[{"name":"subject.unknownType","pipType":"CUSTOM"}]`, contract: matches},
		{name: "put-pips-with-prohibited-header", method: http.MethodPut, path: pipsPath + "invalid",
			body: `[{"name":"subject.authHeader","pipType":"HEADER","header":"Authorization"}]`, contract: matches},
		{name: "put-policies-with-undeclared-pip", method: http.MethodPut, path: policiesPath + "invalid",
			body: `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"],"condition":"subject.missing == 'x'"}]`, contract: matches},
		{name: "put-policies-with-broken-condition-syntax", method: http.MethodPut, path: policiesPath + "invalid",
			body: `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"],"condition":"resource.a == 1 && resource.b == 2"}]`, contract: matches},
		{name: "v3-policy-sets-after-every-request", method: http.MethodGet, path: "/access/v3/config/policySets",
			contract: matches},

		{name: "import-policy-sets", method: http.MethodPost, path: importPath + "?tenant_id=policy-sets",
			body:     `[{"policySetId":"11111111-1111-4111-8111-111111111111","name":"Root","description":"root desc","deprecated":false,"target":"resourceType == 'Order'","policies":[{"policyId":"11111111-1111-4111-8111-111111111112","name":"P1","rules":[{"ruleId":"11111111-1111-4111-8111-111111111113","effect":"ALLOW","target":"subject.roles CONTAINS 'ROLE_ADMIN'","condition":"true"}]}],"policySets":[{"policySetId":"22222222-2222-4222-8222-222222222222","name":"Nested","status":"DRAFT","target":"resourceType == 'Order'"}]},{"policySetId":"33333333-3333-4333-8333-333333333333","name":"Inactive","status":"INACTIVE","target":"resourceType == 'Audit'"}]`,
			contract: matches},
		{name: "export-policy-sets", method: http.MethodGet, path: exportPath + "?tenant_id=policy-sets", contract: matches},
		{name: "export-policy-sets-invalid-tenant", method: http.MethodGet, path: exportPath + "?tenant_id=bad%0Atenant", contract: matches},
		{name: "import-policy-sets-invalid", method: http.MethodPost, path: importPath + "?tenant_id=policy-sets",
			body:     `[{"policySetId":"not-a-uuid","policies":[{"rules":[{"effect":"ALLOW","condition":"subject.missing == 'x'"}]}]}]`,
			contract: matches},
		{name: "import-policy-sets-too-large", method: http.MethodPost, path: importPath + "?tenant_id=policy-sets",
			body: strings.Repeat(" ", maxBodyBytes) + "[]", contract: matches},
		{name: "import-policy-sets-wrong-content-type", method: http.MethodPost, path: importPath + "?tenant_id=policy-sets",
			body: `[]`, contentType: "text/plain", contract: breaksBody},
		{name: "delete-nested-policy-set", method: http.MethodDelete, path: policySetBase + "22222222-2222-4222-8222-222222222222?tenant_id=policy-sets",
			contract: matches},
		{name: "delete-root-policy-set", method: http.MethodDelete, path: policySetBase + "11111111-1111-4111-8111-111111111111?tenant_id=policy-sets",
			contract: matches},
		{name: "delete-unknown-policy-set", method: http.MethodDelete, path: policySetBase + "99999999-9999-4999-8999-999999999999?tenant_id=policy-sets",
			contract: matches},
		{name: "delete-non-uuid-policy-set", method: http.MethodDelete, path: policySetBase + "not-a-uuid?tenant_id=policy-sets",
			contract: matches},
		{name: "delete-policy-set-invalid-tenant", method: http.MethodDelete, path: policySetBase + "11111111-1111-4111-8111-111111111111?tenant_id=bad%0Atenant",
			contract: matches},
		{name: "clear-policy-sets", method: http.MethodPost, path: clearPath + "?tenant_id=policy-sets",
			contentType: "-", contract: matches},
		{name: "clear-policy-sets-invalid-tenant", method: http.MethodPost, path: clearPath + "?tenant_id=bad%0Atenant",
			contentType: "-", contract: matches},
		{name: "clear-policy-sets-too-large", method: http.MethodPost, path: clearPath + "?tenant_id=policy-sets",
			body: strings.Repeat(" ", maxBodyBytes+1), contentType: "-", contract: matches},
		{name: "clear-policy-sets-gzip-encoding", method: http.MethodPost, path: clearPath + "?tenant_id=policy-sets",
			contentType: "-", contentEncoding: "gzip", contract: matches},

		{name: "export-pips-empty", method: http.MethodGet, path: pipExportPath + "?tenant_id=pips-api", contract: matches},
		{name: "export-pips-invalid-tenant", method: http.MethodGet, path: pipExportPath + "?tenant_id=bad%0Atenant", contract: matches},
		{name: "post-domain-pips", method: http.MethodPost, path: pipsPath + "created?tenant_id=pips-api",
			body: `[{"name":"subject.created","pipType":"TOKEN","claim":"created"}]`, contract: matches},
		{name: "post-domain-pips-invalid", method: http.MethodPost, path: pipsPath + "bad-post?tenant_id=pips-api",
			body: `[{"name":"subject.bad","pipType":"UNKNOWN"}]`, contract: matches},
		{name: "post-domain-pips-too-large", method: http.MethodPost, path: pipsPath + "large?tenant_id=pips-api",
			body: strings.Repeat(" ", maxBodyBytes) + "[]", contract: matches},
		{name: "post-domain-pips-wrong-content-type", method: http.MethodPost, path: pipsPath + "created?tenant_id=pips-api",
			body: `[]`, contentType: "text/plain", contract: breaksBody},
		{name: "delete-domain-pips", method: http.MethodDelete, path: pipsPath + "created?tenant_id=pips-api", contract: matches},
		{name: "delete-domain-pips-unknown", method: http.MethodDelete, path: pipsPath + "created?tenant_id=pips-api", contract: matches},
		{name: "delete-domain-pips-invalid-domain", method: http.MethodDelete, path: pipsPath + "bad%0Aname?tenant_id=pips-api", contract: breaksDomainName},
		{name: "import-pips", method: http.MethodPost, path: pipImportPath + "?tenant_id=pips-api",
			body:     `[{"name":"subject.imported","pipType":"TOKEN","claim":"imp","domain":"sales"},{"name":"subject.domainless","pipType":"HEADER","header":"X-Org"}]`,
			contract: matches},
		{name: "export-pips", method: http.MethodGet, path: pipExportPath + "?tenant_id=pips-api", contract: matches},
		{name: "import-pips-invalid", method: http.MethodPost, path: pipImportPath + "?tenant_id=pips-api",
			body: `[{"name":"subject.bad","pipType":"HEADER"}]`, contract: matches},
		{name: "import-pips-too-large", method: http.MethodPost, path: pipImportPath + "?tenant_id=pips-api",
			body: strings.Repeat(" ", maxBodyBytes) + "[]", contract: matches},
		{name: "import-pips-wrong-content-type", method: http.MethodPost, path: pipImportPath + "?tenant_id=pips-api",
			body: `[]`, contentType: "text/plain", contract: breaksBody},
		{name: "replace-all-pips", method: http.MethodPut, path: pipReplaceAllPath + "?tenant_id=pips-api",
			body: `[{"name":"subject.replaced","pipType":"TOKEN","claim":"rep"}]`, contract: matches},
		{name: "replace-all-pips-invalid", method: http.MethodPut, path: pipReplaceAllPath + "?tenant_id=pips-api",
			body: `[{"name":"subject.bad","pipType":"TOKEN"}]`, contract: matches},
		{name: "replace-all-pips-too-large", method: http.MethodPut, path: pipReplaceAllPath + "?tenant_id=pips-api",
			body: strings.Repeat(" ", maxBodyBytes) + "[]", contract: matches},
		{name: "replace-all-pips-wrong-content-type", method: http.MethodPut, path: pipReplaceAllPath + "?tenant_id=pips-api",
			body: `[]`, contentType: "text/plain", contract: breaksBody},
		{name: "delete-pip", method: http.MethodDelete, path: pipDeleteBase + "subject.replaced?tenant_id=pips-api", contract: matches},
		{name: "delete-pip-absent", method: http.MethodDelete, path: pipDeleteBase + "subject.missing?tenant_id=pips-api", contract: matches},
		{name: "delete-pip-invalid-tenant", method: http.MethodDelete, path: pipDeleteBase + "subject.replaced?tenant_id=bad%0Atenant", contract: matches},

		// Policy-set CRUD & lifecycle operations (tenant_id=crud).
		{name: "create-policy-set", method: http.MethodPost, path: policySetsPath + "?tenant_id=crud",
			body:     `{"policySetId":"44444444-4444-4444-8444-444444444444","name":"Created Root","target":"resourceType == 'Order'"}`,
			contract: matches},
		{name: "create-policy-set-invalid", method: http.MethodPost, path: policySetsPath + "?tenant_id=crud",
			body:     `{"policySetId":"44444444-4444-4444-8444-444444444444","name":"Dup"}`,
			contract: matches},
		{name: "create-policy-set-simplified-rejected", method: http.MethodPost, path: policySetsPath + "?tenant_id=crud",
			body:     `{"name":"Bad","type":"SIMPLIFIED"}`,
			contract: breaksBody},
		{name: "create-policy-set-too-large", method: http.MethodPost, path: policySetsPath + "?tenant_id=crud",
			body: strings.Repeat(" ", maxBodyBytes) + "{}", contract: matches},
		{name: "create-policy-set-wrong-content-type", method: http.MethodPost, path: policySetsPath + "?tenant_id=crud",
			body: `{}`, contentType: "text/plain", contract: breaksBody},
		{name: "get-policy-set", method: http.MethodGet, path: policySetBase + "44444444-4444-4444-8444-444444444444?tenant_id=crud",
			contract: matches},
		{name: "get-policy-set-not-found", method: http.MethodGet, path: policySetBase + "99999999-9999-4999-8999-999999999999?tenant_id=crud",
			contract: matches},
		{name: "get-policy-set-invalid-tenant", method: http.MethodGet, path: policySetBase + "44444444-4444-4444-8444-444444444444?tenant_id=bad%0Atenant",
			contract: matches},
		{name: "create-child-policy-set", method: http.MethodPost, path: policySetBase + "44444444-4444-4444-8444-444444444444?tenant_id=crud",
			body:     `{"policySetId":"55555555-5555-4555-8555-555555555555","name":"Child Set","status":"ACTIVE"}`,
			contract: matches},
		{name: "create-child-policy-set-missing-parent", method: http.MethodPost, path: policySetBase + "99999999-9999-4999-8999-999999999999?tenant_id=crud",
			body:     `{"policySetId":"66666666-6666-4666-8666-666666666666","name":"Orphan"}`,
			contract: matches},
		{name: "create-child-policy-set-non-uuid", method: http.MethodPost, path: policySetBase + "not-a-uuid?tenant_id=crud",
			body:     `{"policySetId":"66666666-6666-4666-8666-666666666666","name":"Orphan"}`,
			contract: matches},
		{name: "create-child-policy-set-too-large", method: http.MethodPost, path: policySetBase + "44444444-4444-4444-8444-444444444444?tenant_id=crud",
			body: strings.Repeat(" ", maxBodyBytes) + "{}", contract: matches},
		{name: "create-child-policy-set-wrong-content-type", method: http.MethodPost, path: policySetBase + "44444444-4444-4444-8444-444444444444?tenant_id=crud",
			body: `{}`, contentType: "text/plain", contract: breaksBody},
		{name: "patch-policy-set", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444?tenant_id=crud",
			body:     `{"name":"Renamed Root","target":"resourceType == 'Invoice'"}`,
			contract: matches},
		{name: "patch-policy-set-invalid", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444?tenant_id=crud",
			body:     `{"target":""}`,
			contract: matches},
		{name: "patch-policy-set-not-found", method: http.MethodPatch, path: policySetBase + "99999999-9999-4999-8999-999999999999?tenant_id=crud",
			body:     `{"name":"Missing"}`,
			contract: matches},
		{name: "patch-policy-set-too-large", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444?tenant_id=crud",
			body: strings.Repeat(" ", maxBodyBytes) + "{}", contract: matches},
		{name: "patch-policy-set-wrong-content-type", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444?tenant_id=crud",
			body: `{}`, contentType: "text/plain", contract: breaksBody},

		// Lifecycle transitions on 4444... (currently ACTIVE): archive -> activate -> deactivate -> draft.
		{name: "archive-policy-set", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/archive?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "archive-policy-set-not-found", method: http.MethodPatch, path: policySetBase + "99999999-9999-4999-8999-999999999999/archive?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "archive-policy-set-too-large", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/archive?tenant_id=crud",
			body: strings.Repeat(" ", maxBodyBytes+1), contentType: "-", contract: matches},
		{name: "archive-policy-set-gzip", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/archive?tenant_id=crud",
			contentType: "-", contentEncoding: "gzip", contract: matches},
		{name: "deactivate-policy-set-invalid-from-archived", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/deactivate?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "draft-policy-set-invalid-from-archived", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/draft?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "activate-policy-set", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/activate?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "activate-policy-set-not-found", method: http.MethodPatch, path: policySetBase + "99999999-9999-4999-8999-999999999999/activate?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "activate-policy-set-too-large", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/activate?tenant_id=crud",
			body: strings.Repeat(" ", maxBodyBytes+1), contentType: "-", contract: matches},
		{name: "activate-policy-set-gzip", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/activate?tenant_id=crud",
			contentType: "-", contentEncoding: "gzip", contract: matches},
		{name: "deactivate-policy-set", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/deactivate?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "deactivate-policy-set-not-found", method: http.MethodPatch, path: policySetBase + "99999999-9999-4999-8999-999999999999/deactivate?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "deactivate-policy-set-too-large", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/deactivate?tenant_id=crud",
			body: strings.Repeat(" ", maxBodyBytes+1), contentType: "-", contract: matches},
		{name: "deactivate-policy-set-gzip", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/deactivate?tenant_id=crud",
			contentType: "-", contentEncoding: "gzip", contract: matches},
		{name: "archive-policy-set-invalid-from-inactive", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/archive?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "draft-policy-set", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/draft?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "draft-policy-set-not-found", method: http.MethodPatch, path: policySetBase + "99999999-9999-4999-8999-999999999999/draft?tenant_id=crud",
			contentType: "-", contract: matches},
		{name: "draft-policy-set-too-large", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/draft?tenant_id=crud",
			body: strings.Repeat(" ", maxBodyBytes+1), contentType: "-", contract: matches},
		{name: "draft-policy-set-gzip", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/draft?tenant_id=crud",
			contentType: "-", contentEncoding: "gzip", contract: matches},
		{name: "activate-policy-set-invalid-from-draft", method: http.MethodPatch, path: policySetBase + "44444444-4444-4444-8444-444444444444/activate?tenant_id=crud",
			contentType: "-", contract: matches},

		// All-domains simplified configuration operations (tenant_id=all-domains).
		{name: "get-all-domains-empty", method: http.MethodGet, path: allDomainsPath + "?tenant_id=all-domains", contract: matches},
		{name: "get-all-domains-blank-domain", method: http.MethodGet, path: allDomainsPath + "?tenant_id=all-domains&domain=", contract: matches},
		{name: "put-all-domains", method: http.MethodPut, path: allDomainsPath + "?tenant_id=all-domains",
			body:     `{"domainPolicies":[{"domain":"billing","component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"],"id":"77777777-7777-4777-8777-777777777777"}],"domainPIPs":[{"domain":"billing","name":"subject.alldom","pipType":"TOKEN","claim":"alldom"}]}`,
			contract: matches},
		{name: "get-all-domains", method: http.MethodGet, path: allDomainsPath + "?tenant_id=all-domains", contract: matches},
		{name: "get-all-domains-filtered", method: http.MethodGet, path: allDomainsPath + "?tenant_id=all-domains&domain=billing", contract: matches},
		{name: "put-all-domains-invalid", method: http.MethodPut, path: allDomainsPath + "?tenant_id=all-domains",
			body: `{}`, contract: matches},
		{name: "put-all-domains-conflict", method: http.MethodPut, path: allDomainsPath + "?tenant_id=all-domains",
			body:     `{"domainPIPs":[{"domain":"orders","name":"subject.alldom","pipType":"TOKEN","claim":"conflict"}]}`,
			contract: matches},
		{name: "put-all-domains-too-large", method: http.MethodPut, path: allDomainsPath + "?tenant_id=all-domains",
			body: strings.Repeat(" ", maxBodyBytes) + "{}", contract: matches},
		{name: "put-all-domains-wrong-content-type", method: http.MethodPut, path: allDomainsPath + "?tenant_id=all-domains",
			body: `{}`, contentType: "text/plain", contract: breaksBody},

		// Domain obligations and permissions administration routes (tenant_id=obl-perm).
		{name: "put-domain-obligations", method: http.MethodPut, path: "/access/v2/obligations/domainObligations/billing?tenant_id=obl-perm",
			body:     `[{"id":"11111111-1111-4111-8111-111111111111","component":"billing","resourceType":"Invoice","roles":["ROLE_ADMIN"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["id","amount"]}]`,
			contract: matches},
		{name: "put-domain-obligations-empty", method: http.MethodPut, path: "/access/v2/obligations/domainObligations/billing?tenant_id=obl-perm",
			body: `[]`, contract: matches},
		{name: "put-domain-obligations-invalid", method: http.MethodPut, path: "/access/v2/obligations/domainObligations/billing?tenant_id=obl-perm",
			body:     `[{"component":"billing","resourceType":"Invoice","roles":["ROLE#BAD"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[]}]`,
			contract: breaksBody},
		{name: "put-domain-obligations-blank-domain", method: http.MethodPut, path: "/access/v2/obligations/domainObligations/%20?tenant_id=obl-perm",
			body: `[]`, contract: breaksDomainName},
		{name: "put-domain-obligations-too-large", method: http.MethodPut, path: "/access/v2/obligations/domainObligations/billing?tenant_id=obl-perm",
			body: strings.Repeat(" ", maxBodyBytes) + "[]", contract: matches},
		{name: "put-domain-obligations-wrong-content-type", method: http.MethodPut, path: "/access/v2/obligations/domainObligations/billing?tenant_id=obl-perm",
			body: `[]`, contentType: "text/plain", contract: breaksBody},

		{name: "list-permissions-empty", method: http.MethodGet, path: permissionsListPath + "?tenant_id=obl-perm", contract: matches},
		{name: "list-permissions-invalid-tenant", method: http.MethodGet, path: permissionsListPath + "?tenant_id=bad%0Atenant", contract: matches},
		{name: "import-policy-set-with-permissions", method: http.MethodPost, path: importPath + "?tenant_id=obl-perm",
			body:     `[{"policySetId":"22222222-2222-4222-8222-222222222222","name":"BillingSet","description":"Billing access","status":"ACTIVE","target":"'invoice.read' IN subject.permissions","policies":[{"policyId":"33333333-3333-4333-8333-333333333333","name":"InvoicePolicy","rules":[{"ruleId":"44444444-4444-4444-8444-444444444444","name":"AllowRule","condition":"subject.permissions CONTAINS 'invoice.write'","effect":"ALLOW"}]}]}]`,
			contract: matches},
		{name: "list-permissions", method: http.MethodGet, path: permissionsListPath + "?tenant_id=obl-perm", contract: matches},

		{name: "list-permissions-by-role-empty", method: http.MethodGet, path: "/access/v1/permissions/list/ROLE_ADMIN?tenant_id=obl-perm", contract: matches},
		{name: "list-permissions-by-role-invalid-level", method: http.MethodGet, path: "/access/v1/permissions/list/ROLE_ADMIN?tenant_id=obl-perm&level=wrong", contract: breaksLevel},
		{name: "assign-permissions", method: http.MethodPost, path: permissionsAssignPath + "?tenant_id=obl-perm",
			body:     `{"role":"ROLE_ADMIN","mapping":[{"permission":"invoice.read"},{"permission":"invoice.write"}]}`,
			contract: matches},
		{name: "list-permissions-by-role", method: http.MethodGet, path: "/access/v1/permissions/list/ROLE_ADMIN?tenant_id=obl-perm", contract: matches},
		{name: "assign-permissions-invalid", method: http.MethodPost, path: permissionsAssignPath + "?tenant_id=obl-perm",
			body:     `{"role":"","mapping":[]}`,
			contract: breaksBody},
		{name: "assign-permissions-too-large", method: http.MethodPost, path: permissionsAssignPath + "?tenant_id=obl-perm",
			body: strings.Repeat(" ", maxBodyBytes) + `{"role":"ROLE_ADMIN","mapping":[]}`, contract: matches},
		{name: "assign-permissions-wrong-content-type", method: http.MethodPost, path: permissionsAssignPath + "?tenant_id=obl-perm",
			body: `{}`, contentType: "text/plain", contract: breaksBody},

		// Stage 5 distribution routes (v4 policySets, v1 active policySets, v1 PIPs, v3 obligations).
		{name: "put-obligations-for-distribution", method: http.MethodPut, path: "/access/v2/obligations/domainObligations/billing?tenant_id=obl-perm",
			body:     `[{"id":"11111111-1111-4111-8111-111111111111","component":"billing","resourceType":"Invoice","roles":["ROLE_ADMIN"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["id","amount"]},{"id":"11111111-1111-4111-8111-111111111112","component":"billing","resourceType":"all","roles":["ROLE_AUDITOR"],"fieldPolicyOperation":"ALL","fieldPolicyType":"WHITELIST","fields":["tenantId"]}]`,
			contract: matches},
		{name: "import-m2m-policy-set-for-distribution", method: http.MethodPost, path: importPath + "?tenant_id=obl-perm",
			body:     `[{"policySetId":"55555555-5555-4555-8555-555555555555","name":"M2MSet","status":"ACTIVE","target":"resourceType == 'Invoice' AND subject.isM2M == true","policies":[{"policyId":"66666666-6666-4666-8666-666666666666","name":"M2MPolicy","rules":[{"ruleId":"77777777-7777-4777-8777-777777777778","name":"AllowM2M","condition":"subject.serviceAccount == 'svc-a'","effect":"ALLOW"}]}]}]`,
			contract: matches},
		{name: "v4-policy-sets", method: http.MethodGet, path: "/access/v4/config/policySets", contract: matches},
		{name: "v4-policy-sets-filtered-invoice", method: http.MethodGet, path: "/access/v4/config/policySets?resource_types=Invoice", contract: matches},
		{name: "v1-export-all-active", method: http.MethodGet, path: "/access/v1/config/export/all/active", contract: matches},
		{name: "v1-export-all-active-filtered-invoice", method: http.MethodGet, path: "/access/v1/config/export/all/active?resource_types=Invoice", contract: matches},
		{name: "v1-pip-export-all", method: http.MethodGet, path: "/access/v1/pip/export/all", contract: matches},
		{name: "v3-obligations", method: http.MethodGet, path: "/access/v3/config/obligations", contract: matches},
		{name: "v3-obligations-filtered", method: http.MethodGet, path: "/access/v3/config/obligations?resource_types=invoice,UnlistedType", contract: matches},
	}
}

// send serves r on mux and returns the response. A request with a body
// carries Content-Type: application/json unless contentType says otherwise.
func send(mux http.Handler, r goldenRequest) *httptest.ResponseRecorder {
	req := httptest.NewRequest(r.method, r.path, strings.NewReader(r.body))
	if r.authHeader != "" {
		req.Header.Set("Authorization", r.authHeader)
	} else if !r.noAuth {
		req.Header.Set("Authorization", testAuthHeader())
	}
	switch {
	case r.contentType == "-":
	case r.contentType != "":
		req.Header.Set("Content-Type", r.contentType)
	case r.body != "":
		req.Header.Set("Content-Type", "application/json")
	}
	if r.tenant != "" {
		req.Header.Set("Tenant", r.tenant)
	}
	if r.contentEncoding != "" {
		req.Header.Set("Content-Encoding", r.contentEncoding)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// goldenRecord renders the status, every header sorted by name, and the body
// of a response, with the time in lastModificationTimestamp replaced by
// <timestamp> and the value of X-Request-Id, which differs from request to
// request, by <id>.
func goldenRecord(rec *httptest.ResponseRecorder) string {
	var b strings.Builder
	b.WriteString("HTTP " + strconv.Itoa(rec.Code) + "\n")
	names := make([]string, 0, len(rec.Header()))
	for name := range rec.Header() {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		value := strings.Join(rec.Header()[name], ", ")
		if name == "X-Request-Id" {
			value = "<id>"
		}
		b.WriteString(name + ": " + value + "\n")
	}
	b.WriteString("\n")
	b.WriteString(goldenTimestamp.ReplaceAllString(rec.Body.String(), `"lastModificationTimestamp":"<timestamp>"`))
	return b.String()
}

// policiesPaddedTo returns a policy array of one policy, padded with spaces
// before its closing bracket to exactly size bytes.
func policiesPaddedTo(size int) string {
	const head = `[{"component":"LARGE","resourceType":"Report","operation":"READ","roles":["ROLE_ADMIN"]}`
	return head + strings.Repeat(" ", size-len(head)-1) + "]"
}
