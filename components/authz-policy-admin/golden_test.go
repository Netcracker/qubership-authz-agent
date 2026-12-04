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
}

// Every route of the service answers the same status, headers, and body as
// the responses recorded in testdata/golden. The requests run in order on one
// store, so a response reflects the writes before it; the revision in each
// body counts them.
//
// After a deliberate change of a response, rerun with -update and review the
// diff of testdata/golden.
func TestRoutesAnswerAsRecorded(t *testing.T) {
	mux := newTestServer(t, "")

	requests := []goldenRequest{
		{name: "hash-of-an-empty-store", method: http.MethodGet, path: "/authz-policy-admin/hash"},
		{name: "v3-policy-sets-of-an-empty-store", method: http.MethodGet, path: "/access/v3/config/policySets"},
		{name: "v3-pips-of-an-empty-store", method: http.MethodGet, path: "/access/v3/config/pips"},
		{name: "v3-policy-sets-without-authorization", method: http.MethodGet, path: "/access/v3/config/policySets", noAuth: true},
		{name: "v3-pips-without-authorization", method: http.MethodGet, path: "/access/v3/config/pips", noAuth: true},

		{name: "put-policies", method: http.MethodPut, path: policiesPath + "BSS", body: `[
  {"component":"BSS","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN","ROLE_BILLING"]},
  {"component":"BSS","resourceType":"Invoice","operation":"UPDATE","condition":"subject.tenant == resource.tenant",
   "rsqlPredicate":"tenant==${subject.tenant}","roles":["ROLE_ADMIN"]}
]`},
		{name: "get-policies", method: http.MethodGet, path: policiesPath + "BSS"},
		{name: "put-the-same-policies-again", method: http.MethodPut, path: policiesPath + "BSS", body: `[
  {"component":"BSS","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN","ROLE_BILLING"]},
  {"component":"BSS","resourceType":"Invoice","operation":"UPDATE","condition":"subject.tenant == resource.tenant",
   "rsqlPredicate":"tenant==${subject.tenant}","roles":["ROLE_ADMIN"]}
]`},
		{name: "put-policies-of-the-same-component-in-another-domain", method: http.MethodPut, path: policiesPath + "OSS",
			body: `[{"component":"BSS","resourceType":"Invoice","operation":"DELETE","roles":["ROLE_ADMIN"]}]`},
		{name: "put-an-empty-policy-array", method: http.MethodPut, path: policiesPath + "EMPTY", body: `[]`},
		{name: "get-policies-of-an-unknown-domain", method: http.MethodGet, path: policiesPath + "NOPE"},

		{name: "put-pips-with-a-repeated-name", method: http.MethodPut, path: pipsPath + "BSS", body: `[
  {"name":"tenant","pipType":"TOKEN","claim":"tenant_id"},
  {"name":"tenant","pipType":"HTTP","url":"http://tenant-manager:8080/api/v4/tenants/{tenant}","httpMethod":"GET",
   "jsonPath":"$.id"}
]`},
		{name: "get-pips", method: http.MethodGet, path: pipsPath + "BSS"},
		{name: "put-an-empty-pip-array", method: http.MethodPut, path: pipsPath + "EMPTY", body: `[]`},
		{name: "get-pips-of-an-unknown-domain", method: http.MethodGet, path: pipsPath + "NOPE"},

		{name: "v3-policy-sets", method: http.MethodGet, path: "/access/v3/config/policySets"},
		{name: "v3-pips", method: http.MethodGet, path: "/access/v3/config/pips"},
		{name: "hash-after-uploads", method: http.MethodGet, path: "/authz-policy-admin/hash"},

		{name: "get-policies-of-a-domain-with-a-forbidden-character", method: http.MethodGet, path: policiesPath + "bad!name"},
		{name: "put-pips-of-a-domain-with-a-forbidden-character", method: http.MethodPut, path: pipsPath + "bad!name", body: `[]`},
		{name: "get-policies-of-a-dot-dot-domain", method: http.MethodGet, path: policiesPath + ".."},
		{name: "put-policies-with-a-body-that-is-not-json", method: http.MethodPut, path: policiesPath + "BSS", body: `[{`},
		{name: "put-pips-with-a-body-that-is-not-json", method: http.MethodPut, path: pipsPath + "BSS", body: `[{`},
		{name: "delete-policies", method: http.MethodDelete, path: policiesPath + "BSS"},
		{name: "post-pips", method: http.MethodPost, path: pipsPath + "BSS", body: `[]`},
		{name: "post-v3-policy-sets", method: http.MethodPost, path: "/access/v3/config/policySets"},
		{name: "get-an-unknown-path-under-access", method: http.MethodGet, path: "/access/v2/config/policySets"},
		{name: "get-an-unknown-path-under-template", method: http.MethodGet, path: "/template/v1/templates"},

		{name: "put-policies-of-exactly-the-body-limit", method: http.MethodPut, path: policiesPath + "LARGE",
			body: policiesPaddedTo(maxBodyBytes)},
		{name: "put-policies-one-byte-over-the-body-limit", method: http.MethodPut, path: policiesPath + "LARGE",
			body: policiesPaddedTo(maxBodyBytes + 1)},

		{name: "hash-after-every-request", method: http.MethodGet, path: "/authz-policy-admin/hash"},
	}

	for _, r := range requests {
		t.Run(r.name, func(t *testing.T) {
			req := httptest.NewRequest(r.method, r.path, strings.NewReader(r.body))
			if !r.noAuth {
				req.Header.Set("Authorization", "Bearer test")
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			got := goldenRecord(rec)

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

// goldenRecord renders the status, every header sorted by name, and the body
// of a response, with the time in lastModificationTimestamp replaced by
// <timestamp>.
func goldenRecord(rec *httptest.ResponseRecorder) string {
	var b strings.Builder
	b.WriteString("HTTP " + strconv.Itoa(rec.Code) + "\n")
	names := make([]string, 0, len(rec.Header()))
	for name := range rec.Header() {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		b.WriteString(name + ": " + strings.Join(rec.Header()[name], ", ") + "\n")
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
