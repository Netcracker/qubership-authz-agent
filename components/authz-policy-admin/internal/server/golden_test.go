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
	// contentEncoding, when set, is sent as the Content-Encoding header. The
	// body is sent as it is either way.
	contentEncoding string
	// contract is how the request stands against api/openapi.yaml.
	contract contract
}

// Every public route answers the same status, headers, and body as
// the responses recorded in testdata/golden. The requests run in order on one
// store, so a response reflects the writes before it; the revision in each
// body counts them.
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
	return []goldenRequest{
		{name: "hash-of-an-empty-store", method: http.MethodGet, path: "/authz-policy-admin/hash", contract: matches},
		{name: "v3-policy-sets-of-an-empty-store", method: http.MethodGet, path: "/access/v3/config/policySets", contract: matches},
		{name: "v3-pips-of-an-empty-store", method: http.MethodGet, path: "/access/v3/config/pips", contract: matches},
		{name: "get-the-default-tenant", method: http.MethodGet, path: defaultTenantPath, noAuth: true, contract: matches},
		{name: "post-the-default-tenant", method: http.MethodPost, path: defaultTenantPath, contract: unrouted},
		{name: "v3-policy-sets-without-authorization", method: http.MethodGet, path: "/access/v3/config/policySets", noAuth: true, contract: breaksSecurity},
		{name: "v3-pips-without-authorization", method: http.MethodGet, path: "/access/v3/config/pips", noAuth: true, contract: breaksSecurity},

		{name: "put-policies", method: http.MethodPut, path: policiesPath + "BSS", body: `[
  {"component":"BSS","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN","ROLE_BILLING"]},
  {"component":"BSS","resourceType":"Invoice","operation":"UPDATE","condition":"subject.tenant == resource.tenant",
   "rsqlPredicate":"tenant==${subject.tenant}","roles":["ROLE_ADMIN"]}
]`, contract: matches},
		{name: "get-policies", method: http.MethodGet, path: policiesPath + "BSS", contract: matches},
		{name: "put-the-same-policies-again", method: http.MethodPut, path: policiesPath + "BSS", body: `[
  {"component":"BSS","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN","ROLE_BILLING"]},
  {"component":"BSS","resourceType":"Invoice","operation":"UPDATE","condition":"subject.tenant == resource.tenant",
   "rsqlPredicate":"tenant==${subject.tenant}","roles":["ROLE_ADMIN"]}
]`, contract: matches},
		{name: "put-policies-of-the-same-component-in-another-domain", method: http.MethodPut, path: policiesPath + "OSS",
			body: `[{"component":"BSS","resourceType":"Invoice","operation":"DELETE","roles":["ROLE_ADMIN"]}]`, contract: matches},
		{name: "put-an-empty-policy-array", method: http.MethodPut, path: policiesPath + "EMPTY", body: `[]`, contract: matches},
		{name: "get-policies-of-an-unknown-domain", method: http.MethodGet, path: policiesPath + "NOPE", contract: matches},

		{name: "put-pips-with-a-repeated-name", method: http.MethodPut, path: pipsPath + "BSS", body: `[
  {"name":"tenant","pipType":"TOKEN","claim":"tenant_id"},
  {"name":"tenant","pipType":"HTTP","url":"http://tenant-manager:8080/api/v4/tenants/{tenant}","httpMethod":"GET",
   "jsonPath":"$.id"}
]`, contract: matches},
		{name: "get-pips", method: http.MethodGet, path: pipsPath + "BSS", contract: matches},
		{name: "put-an-empty-pip-array", method: http.MethodPut, path: pipsPath + "EMPTY", body: `[]`, contract: matches},
		{name: "get-pips-of-an-unknown-domain", method: http.MethodGet, path: pipsPath + "NOPE", contract: matches},

		{name: "v3-policy-sets", method: http.MethodGet, path: "/access/v3/config/policySets", contract: matches},
		{name: "v3-pips", method: http.MethodGet, path: "/access/v3/config/pips", contract: matches},
		{name: "hash-after-uploads", method: http.MethodGet, path: "/authz-policy-admin/hash", contract: matches},

		{name: "get-policies-of-a-domain-with-a-forbidden-character", method: http.MethodGet, path: policiesPath + "bad!name", contract: breaksDomainName},
		{name: "put-pips-of-a-domain-with-a-forbidden-character", method: http.MethodPut, path: pipsPath + "bad!name", body: `[]`, contract: breaksDomainName},
		{name: "get-policies-of-a-dot-dot-domain", method: http.MethodGet, path: policiesPath + "..", contract: normalized},
		{name: "put-policies-with-a-body-that-is-not-json", method: http.MethodPut, path: policiesPath + "BSS", body: `[{`, contract: breaksBody},
		{name: "put-pips-with-a-body-that-is-not-json", method: http.MethodPut, path: pipsPath + "BSS", body: `[{`, contract: breaksBody},
		{name: "delete-policies", method: http.MethodDelete, path: policiesPath + "BSS", contract: unrouted},
		{name: "post-pips", method: http.MethodPost, path: pipsPath + "BSS", body: `[]`, contract: unrouted},
		{name: "post-v3-policy-sets", method: http.MethodPost, path: "/access/v3/config/policySets", contract: unrouted},
		{name: "get-an-unknown-path-under-access", method: http.MethodGet, path: "/access/v2/config/policySets", contract: unrouted},
		{name: "get-v3-pips-with-a-trailing-slash", method: http.MethodGet, path: "/access/v3/config/pips/", contract: unrouted},
		{name: "get-v3-pips-in-another-case", method: http.MethodGet, path: "/access/v3/config/PIPS", contract: unrouted},
		{name: "get-an-unknown-path-under-template", method: http.MethodGet, path: "/template/v1/templates", contract: unrouted},

		{name: "put-policies-of-exactly-the-body-limit", method: http.MethodPut, path: policiesPath + "LARGE",
			body: policiesPaddedTo(maxBodyBytes), contract: matches},
		{name: "put-policies-one-byte-over-the-body-limit", method: http.MethodPut, path: policiesPath + "LARGE",
			body: policiesPaddedTo(maxBodyBytes + 1), contract: matches},
		// The JSON of the body ends at the limit and one more byte follows,
		// so the 413 shows that the server refuses the body by its length.
		// The document check reads one JSON value and ignores what follows,
		// so the request matches.
		{name: "put-policies-whose-json-ends-at-the-body-limit", method: http.MethodPut, path: policiesPath + "LARGE",
			body: policiesPaddedTo(maxBodyBytes) + "]", contract: matches},

		{name: "get-pips-of-a-domain-with-a-forbidden-character", method: http.MethodGet, path: pipsPath + "bad!name",
			contract: breaksDomainName},
		{name: "get-policies-of-a-64-character-domain", method: http.MethodGet, path: policiesPath + strings.Repeat("d", 64),
			contract: matches},
		{name: "get-policies-of-a-65-character-domain", method: http.MethodGet, path: policiesPath + strings.Repeat("d", 65),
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

		// The parser's message holds a double quote, which the body of the 400
		// escapes. The error lies inside the first JSON value, where a
		// validator that reads one value finds it too.
		{name: "put-policies-whose-parser-error-has-a-quote", method: http.MethodPut, path: policiesPath + "SALES",
			body: `["a" "b"]`, contract: breaksBody},
		{name: "put-policies-of-an-object", method: http.MethodPut, path: policiesPath + "SALES", body: `{}`,
			contract: breaksBody},
		{name: "put-policies-with-an-empty-body", method: http.MethodPut, path: policiesPath + "SALES",
			contract: breaksBody},
		{name: "put-policies-with-a-content-encoding", method: http.MethodPut, path: policiesPath + "SALES", body: `[]`,
			contentEncoding: "gzip", contract: matches},
		{name: "put-policies-with-the-identity-content-encoding-in-another-case", method: http.MethodPut,
			path: policiesPath + "SALES", body: `[]`, contentEncoding: "Identity", contract: matches},
		{name: "put-pips-with-a-content-encoding", method: http.MethodPut, path: pipsPath + "SALES", body: `[]`,
			contentEncoding: "gzip", contract: matches},
		{name: "put-pips-over-the-body-limit", method: http.MethodPut, path: pipsPath + "LARGE",
			body: strings.Repeat(" ", maxBodyBytes) + "[]", contract: matches},
		{name: "put-policies-of-null", method: http.MethodPut, path: policiesPath + "NULL", body: `null`, contract: matches},
		{name: "get-policies-of-null", method: http.MethodGet, path: policiesPath + "NULL", contract: matches},
		{name: "put-policies-of-a-null-item", method: http.MethodPut, path: policiesPath + "NULL-ITEM", body: `[null]`,
			contract: matches},
		{name: "get-policies-of-a-null-item", method: http.MethodGet, path: policiesPath + "NULL-ITEM", contract: matches},
		{name: "put-policies-with-a-differently-cased-key-and-no-other", method: http.MethodPut, path: policiesPath + "SALES",
			body: `[{"Component":"SALES"}]`, contract: matches},
		{name: "get-policies-with-a-differently-cased-key-and-no-other", method: http.MethodGet, path: policiesPath + "SALES",
			contract: matches},
		{name: "get-policies-of-an-escaped-name", method: http.MethodGet, path: policiesPath + "%53ALES", contract: matches},
		{name: "put-policies-with-null-and-empty-properties", method: http.MethodPut, path: policiesPath + "NULL-PROPERTIES",
			body: `[
  {"component":null,"resourceType":null,"operation":null,"condition":null,"rsqlPredicate":"","sqlPredicate":null,
   "mongodbPredicate":null,"predicate":null,"roles":[null]},
  {"component":"SALES","resourceType":"Report","operation":"READ","roles":[]}
]`, contract: matches},
		{name: "get-policies-with-null-and-empty-properties", method: http.MethodGet, path: policiesPath + "NULL-PROPERTIES",
			contract: matches},
		{name: "put-pips-with-null-and-empty-properties", method: http.MethodPut, path: pipsPath + "NULL-PROPERTIES",
			body: `[
  {"name":null,"pipType":null,"url":"","httpMethod":null,"header":null,"claim":null,"beanName":null,"domain":null,
   "type":null,"jsonPath":null,"timeoutSeconds":null,"requestAttributes":{},"query":null}
]`, contract: matches},
		{name: "get-pips-with-null-and-empty-properties", method: http.MethodGet, path: pipsPath + "NULL-PROPERTIES",
			contract: matches},
		{name: "head-policies", method: http.MethodHead, path: policiesPath + "SALES", contract: unrouted},
		{name: "put-pips-with-null-values", method: http.MethodPut, path: pipsPath + "NULLS", body: `[
  {"name":"nulls","defaultValue":null,"headers":null,"body":null,"response":null,
   "requestAttributes":{"tenant":null},"query":{"page":null}}
]`, contract: matches},
		{name: "get-pips-with-null-values", method: http.MethodGet, path: pipsPath + "NULLS", contract: matches},
		{name: "v3-pips-with-null-values", method: http.MethodGet, path: "/access/v3/config/pips", contract: matches},

		{name: "hash-after-every-request", method: http.MethodGet, path: "/authz-policy-admin/hash", contract: matches},
	}
}

// send serves r on mux and returns the response. A request with a body
// carries Content-Type: application/json, as api/openapi.yaml requires; the
// stub does not read the header.
func send(mux http.Handler, r goldenRequest) *httptest.ResponseRecorder {
	req := httptest.NewRequest(r.method, r.path, strings.NewReader(r.body))
	if !r.noAuth {
		req.Header.Set("Authorization", "Bearer test")
	}
	if r.body != "" {
		req.Header.Set("Content-Type", "application/json")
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
