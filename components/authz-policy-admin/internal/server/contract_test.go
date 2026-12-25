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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/model"
)

// contractDocument is the OpenAPI document of the public port.
const contractDocument = "../../api/openapi.yaml"

// contract is how a request stands against the document.
type contract string

const (
	// matches: an operation of the document takes the request as it is. The
	// service may still refuse it, as it refuses a body over its limit.
	matches contract = "matches its operation"
	// breaksSecurity: the request has no Authorization header.
	breaksSecurity contract = "breaks the security requirement"
	// breaksDomainName: the domain name is outside the DomainName parameter.
	breaksDomainName contract = "breaks the domainName parameter"
	// breaksLevel: the level query parameter is outside the PermissionLevel enum.
	breaksLevel contract = "breaks the level parameter"
	// breaksRole: the role path parameter is outside the RoleName pattern.
	breaksRole contract = "breaks the role parameter"
	// breaksTimeout: at least one timeout query parameter is outside the base-10 integer pattern.
	breaksTimeout contract = "breaks the timeout parameter"
	// breaksBody: the body is outside the request body of the operation.
	breaksBody contract = "breaks the request body"
	// normalized: the path has a "." or ".." segment, as sent or
	// percent-encoded, which the server removes before it selects a route,
	// so no operation of the path as sent runs.
	normalized contract = "has a dot segment"
	// unrouted: the document has no operation for the method and path.
	unrouted contract = "has no operation"
)

// contractChecker validates requests and responses against the document.
type contractChecker struct {
	doc    *openapi3.T
	router routers.Router
}

func newContractChecker(t *testing.T) *contractChecker {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile(contractDocument)
	if err != nil {
		t.Fatalf("load %s: %v", contractDocument, err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatalf("%s is not a valid OpenAPI document: %v", contractDocument, err)
	}
	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		t.Fatalf("route %s: %v", contractDocument, err)
	}
	return &contractChecker{doc: doc, router: router}
}

// validationOptions turns on the check that the status is one the operation
// lists, and admits any non-empty Authorization header, the only check the
// service makes of it.
var validationOptions = &openapi3filter.Options{
	IncludeResponseStatus: true,
	AuthenticationFunc: func(_ context.Context, in *openapi3filter.AuthenticationInput) error {
		if in.RequestValidationInput.Request.Header.Get("Authorization") == "" {
			return errors.New("no Authorization header")
		}
		return nil
	},
}

// check returns how r stands against the document and the ID of the
// operation that takes r, or "" when none does. rec is the answer of the
// service to r. Wherever an operation takes r, check also validates rec against it,
// whether or not r breaks the operation, and fails t when the operation does
// not describe rec.
func (c *contractChecker) check(t *testing.T, r goldenRequest, rec *httptest.ResponseRecorder) (contract, string) {
	t.Helper()
	if hasDotSegment(r.path) {
		return normalized, ""
	}
	// The router matches the scheme and host of servers, so the request is
	// built on the first of them.
	req, err := http.NewRequest(r.method, c.doc.Servers[0].URL+r.path, strings.NewReader(r.body))
	if err != nil {
		t.Fatalf("%s %s: %v", r.method, r.path, err)
	}
	if !r.noAuth {
		req.Header.Set("Authorization", "Bearer test")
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
	route, params, err := c.router.FindRoute(req)
	if err != nil {
		return unrouted, ""
	}
	// The router returns a path parameter as it was sent, percent escapes
	// included; the service reads it decoded.
	for name, value := range params {
		decoded, err := url.PathUnescape(value)
		if err != nil {
			t.Fatalf("%s %s: decode %s %q: %v", r.method, r.path, name, value, err)
		}
		params[name] = decoded
	}
	in := &openapi3filter.RequestValidationInput{Request: req, PathParams: params, Route: route, Options: validationOptions}
	got := classify(openapi3filter.ValidateRequest(context.Background(), in))
	if got == matches && route.Operation.OperationID == "pollV3Config" {
		if timeoutParam := route.Operation.Parameters.GetByInAndName("query", "timeout"); timeoutParam != nil && timeoutParam.Schema != nil {
			for _, rawTimeout := range req.URL.Query()["timeout"] {
				if err := timeoutParam.Schema.Value.VisitJSON(rawTimeout); err != nil {
					got = breaksTimeout
					break
				}
			}
		}
	}

	err = openapi3filter.ValidateResponse(context.Background(), &openapi3filter.ResponseValidationInput{
		RequestValidationInput: in,
		Status:                 rec.Code,
		Header:                 rec.Header(),
		Body:                   io.NopCloser(strings.NewReader(rec.Body.String())),
		Options:                validationOptions,
	})
	if err != nil {
		t.Errorf("%s %s answered %d outside %s: %v", r.method, r.path, rec.Code, route.Operation.OperationID, err)
	}
	return got, route.Operation.OperationID
}

// hasDotSegment reports whether a segment of the path of target is "." or
// "..", as sent or percent-encoded.
func hasDotSegment(target string) bool {
	path, _, _ := strings.Cut(target, "?")
	for _, segment := range strings.Split(path, "/") {
		if decoded, err := url.PathUnescape(segment); err == nil && (decoded == "." || decoded == "..") {
			return true
		}
	}
	return false
}

// classify names the place of the document that err from ValidateRequest
// reports.
func classify(err error) contract {
	var security *openapi3filter.SecurityRequirementsError
	var request *openapi3filter.RequestError
	switch {
	case err == nil:
		return matches
	case errors.As(err, &security):
		return breaksSecurity
	case errors.As(err, &request) && request.Parameter != nil && request.Parameter.Name == "domainName":
		return breaksDomainName
	case errors.As(err, &request) && request.Parameter != nil && request.Parameter.Name == "level":
		return breaksLevel
	case errors.As(err, &request) && request.Parameter != nil && request.Parameter.Name == "role":
		return breaksRole
	case errors.As(err, &request) && request.Parameter != nil && request.Parameter.Name == "timeout":
		return breaksTimeout
	case errors.As(err, &request) && request.RequestBody != nil:
		return breaksBody
	}
	return contract("breaks the document: " + err.Error())
}

// Every public route takes and answers what api/openapi.yaml states. The
// golden sequence runs on a server of its own, and each response is checked
// as the service sent it: the golden files replace the timestamps. Each request
// stands against the document as its contract says, and every status the
// document lists for an operation is answered by some request, the store
// failure included.
func TestRoutesAnswerAsTheContractStates(t *testing.T) {
	c := newContractChecker(t)
	answered := map[string]bool{}

	mux := newTestServer(t)
	for _, r := range goldenRequests() {
		t.Run(r.name, func(t *testing.T) {
			if r.contract == "" {
				t.Fatalf("%s %s sets no contract; set how it stands against %s", r.method, r.path, contractDocument)
			}
			rec := send(mux, r)
			got, operation := c.check(t, r, rec)
			if got != r.contract {
				t.Errorf("%s %s %s, want it to be one that %s", r.method, r.path, got, r.contract)
			}
			if operation != "" {
				answered[fmt.Sprintf("%s %d", operation, rec.Code)] = true
			}
		})
	}

	t.Run("poll-no-content", func(t *testing.T) {
		answerPollNoContent(t, c, answered)
	})

	t.Run("store-failure", func(t *testing.T) {
		answerFromAFailingStore(t, c, answered)
	})

	t.Run("corrupt-store-v3", func(t *testing.T) {
		answerV3FromCorruptStore(t, c, answered)
	})

	t.Run("role-form-projection-failure", func(t *testing.T) {
		config := migratedDatabase(t)
		exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			('acme', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing',
			 '{"policySetId":"11111111-1111-1111-1111-111111111111","name":"s","type":"SIMPLIFIED",`+
			`"status":"ACTIVE","target":"subject.serviceAccount MATCH svc*","combiningAlgorithm":"DENY_UNLESS_PERMIT"}')`)
		muxBroken := serverOn(t, config, discardLog{})
		for _, p := range []string{v3PolicySetsPath, v1ActivePolicySetsPath} {
			r := goldenRequest{method: http.MethodGet, path: p}
			rec := send(muxBroken, r)
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("GET %s with non-projectable M2M expression = %d %s, want 503", p, rec.Code, rec.Body)
			}
			if got, operation := c.check(t, r, rec); got != matches {
				t.Errorf("GET %s %s, want it to be one that %s", p, got, matches)
			} else {
				answered[fmt.Sprintf("%s %d", operation, rec.Code)] = true
			}
		}
		// v4 serves stored direct expressions without role-form projection (ADR-0110 R4).
		rV4 := goldenRequest{method: http.MethodGet, path: v4PolicySetsPath}
		recV4 := send(muxBroken, rV4)
		if recV4.Code != http.StatusOK || !strings.Contains(recV4.Body.String(), "subject.serviceAccount MATCH svc*") {
			t.Errorf("GET %s with non-projectable M2M expression = %d %s, want 200 with direct expression", v4PolicySetsPath, recV4.Code, recV4.Body)
		}
		if got, operation := c.check(t, rV4, recV4); got != matches {
			t.Errorf("GET %s %s, want it to be one that %s", v4PolicySetsPath, got, matches)
		} else {
			answered[fmt.Sprintf("%s %d", operation, recV4.Code)] = true
		}
	})

	t.Run("resource-types-filter-limit", func(t *testing.T) {
		parts := make([]string, maxResourceTypesFilter+1)
		for i := range parts {
			parts[i] = fmt.Sprintf("T%d", i)
		}
		query := "?resource_types=" + strings.Join(parts, ",")
		for _, p := range []string{v3PolicySetsPath, v4PolicySetsPath, v1ActivePolicySetsPath, v3ObligationsPath} {
			r := goldenRequest{method: http.MethodGet, path: p + query}
			rec := send(mux, r)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("GET %s over resource_types limit = %d %s, want 400", p, rec.Code, rec.Body)
			}
			if got, operation := c.check(t, r, rec); got != matches {
				t.Errorf("GET %s %s, want it to be one that %s", p, got, matches)
			} else {
				answered[fmt.Sprintf("%s %d", operation, rec.Code)] = true
			}
		}
	})

	for _, pair := range listedResponses(c.doc) {
		if !answered[pair] {
			t.Errorf("no request is answered with %s, which %s lists", pair, contractDocument)
		}
	}
}

// answerFromAFailingStore sends a request to each operation of a server whose
// store cannot be opened, checks that northbound routes answer 500 and v3
// distribution routes answer 503 as the document states, and records each
// operation and status in answered.
func answerFromAFailingStore(t *testing.T, c *contractChecker, answered map[string]bool) {
	failing := handlerFor(t, New(func(context.Context) (*bun.DB, error) {
		return nil, errors.New("the database is unreachable")
	}, discardLog{}, "acme").PublicPort())
	for _, r := range []struct {
		req        goldenRequest
		wantStatus int
	}{
		{goldenRequest{method: http.MethodGet, path: policiesPath + "sales"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPut, path: policiesPath + "sales", body: `[]`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodGet, path: pipsPath + "sales"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPut, path: pipsPath + "sales", body: `[]`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPost, path: pipsPath + "sales", body: `[{"name":"subject.fail","pipType":"TOKEN","claim":"x"}]`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodDelete, path: pipsPath + "sales"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodGet, path: allDomainsPath}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPut, path: allDomainsPath, body: `{"domainPIPs":[{"name":"subject.fail","pipType":"TOKEN","claim":"x"}]}`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPost, path: importPath, body: `[{"policySetId":"11111111-1111-4111-8111-111111111111","name":"Fail"}]`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodGet, path: exportPath}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPost, path: clearPath, contentType: "-"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPost, path: policySetsPath, body: `{"name":"Fail"}`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodGet, path: policySetBase + "11111111-1111-4111-8111-111111111111"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPatch, path: policySetBase + "11111111-1111-4111-8111-111111111111", body: `{"name":"Fail"}`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPost, path: policySetBase + "11111111-1111-4111-8111-111111111111", body: `{"name":"Child"}`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodDelete, path: policySetBase + "11111111-1111-4111-8111-111111111111"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPatch, path: policySetBase + "11111111-1111-4111-8111-111111111111/activate", contentType: "-"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPatch, path: policySetBase + "11111111-1111-4111-8111-111111111111/deactivate", contentType: "-"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPatch, path: policySetBase + "11111111-1111-4111-8111-111111111111/draft", contentType: "-"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPatch, path: policySetBase + "11111111-1111-4111-8111-111111111111/archive", contentType: "-"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPost, path: pipImportPath, body: `[{"name":"subject.fail","pipType":"TOKEN","claim":"x"}]`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodGet, path: pipExportPath}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPut, path: pipReplaceAllPath, body: `[]`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodDelete, path: pipDeleteBase + "subject.fail"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPut, path: "/access/v2/obligations/domainObligations/sales", body: `[]`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodGet, path: permissionsListPath}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodGet, path: "/access/v1/permissions/list/ROLE_ADMIN"}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodPost, path: permissionsAssignPath, body: `{"role":"ROLE_ADMIN","mapping":[]}`}, http.StatusInternalServerError},
		{goldenRequest{method: http.MethodGet, path: "/access/v3/config/policySets"}, http.StatusServiceUnavailable},
		{goldenRequest{method: http.MethodGet, path: "/access/v4/config/policySets"}, http.StatusServiceUnavailable},
		{goldenRequest{method: http.MethodGet, path: "/access/v3/config/pips"}, http.StatusServiceUnavailable},
		{goldenRequest{method: http.MethodGet, path: "/access/v3/config/obligations"}, http.StatusServiceUnavailable},
		{goldenRequest{method: http.MethodGet, path: "/access/v3/config/polling"}, http.StatusServiceUnavailable},
		{goldenRequest{method: http.MethodGet, path: "/access/v1/config/export/all/active"}, http.StatusServiceUnavailable},
		{goldenRequest{method: http.MethodGet, path: "/access/v1/pip/export/all"}, http.StatusServiceUnavailable},
		{goldenRequest{method: http.MethodGet, path: "/api-version", noAuth: true}, http.StatusOK},
	} {
		rec := send(failing, r.req)
		if rec.Code != r.wantStatus {
			t.Errorf("%s %s on a failing store answered %d, want %d", r.req.method, r.req.path, rec.Code, r.wantStatus)
		}
		if got, operation := c.check(t, r.req, rec); got != matches {
			t.Errorf("%s %s %s, want it to be one that %s", r.req.method, r.req.path, got, matches)
		} else {
			answered[fmt.Sprintf("%s %d", operation, rec.Code)] = true
		}
	}
}

// answerV3FromCorruptStore verifies that v3 routes answer 500 when a stored
// document cannot be decoded into the model, covering the 500 responses listed
// in api/openapi.yaml for v3 operations.
func answerV3FromCorruptStore(t *testing.T, c *contractChecker, answered map[string]bool) {
	config := migratedDatabase(t)
	exec(t, config,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		 ('acme', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing',
		  '{"policySetId":"11111111-1111-1111-1111-111111111111","policies":1}')`,
		`INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'a', 'billing', '{"name":1}')`,
		`INSERT INTO obligations (tenant, domain, document, accounted_bytes) VALUES ('acme', 'billing', '{"not":"an-array"}', 18)`)
	corrupt := serverOn(t, config, discardLog{})
	for _, r := range []goldenRequest{
		{method: http.MethodGet, path: "/access/v3/config/policySets"},
		{method: http.MethodGet, path: "/access/v4/config/policySets"},
		{method: http.MethodGet, path: "/access/v3/config/pips"},
		{method: http.MethodGet, path: "/access/v3/config/obligations"},
		{method: http.MethodGet, path: "/access/v3/config/polling"},
		{method: http.MethodGet, path: "/access/v1/config/export/all/active"},
		{method: http.MethodGet, path: "/access/v1/pip/export/all"},
	} {
		rec := send(corrupt, r)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("%s %s on a corrupt store answered %d, want 500", r.method, r.path, rec.Code)
		}
		if got, operation := c.check(t, r, rec); got != matches {
			t.Errorf("%s %s %s, want it to be one that %s", r.method, r.path, got, matches)
		} else {
			answered[fmt.Sprintf("%s %d", operation, rec.Code)] = true
		}
	}
}

// answerPollNoContent verifies the 204 No Content response of pollV3Config
// against api/openapi.yaml with a short hold duration.
func answerPollNoContent(t *testing.T, c *contractChecker, answered map[string]bool) {
	t.Helper()
	config := migratedDatabase(t)
	srv := New(poolOn(t, config), discardLog{}, "acme")
	srv.pollMaxHold = 100 * time.Millisecond
	mux := handlerFor(t, srv.PublicPort())

	hashOf := func(path string) string {
		rec := send(mux, goldenRequest{method: http.MethodGet, path: path})
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s, want 200", path, rec.Code, rec.Body)
		}
		var env struct {
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || len(env.Hash) != v3HashHexLen {
			t.Fatalf("GET %s invalid hash %q: %v", path, env.Hash, err)
		}
		return env.Hash
	}

	req := goldenRequest{
		method: http.MethodGet,
		path: fmt.Sprintf("/access/v3/config/polling?policy_sets_hash=%s&pips_hash=%s&obligations_hash=%s&timeout=1",
			hashOf("/access/v3/config/policySets"),
			hashOf("/access/v3/config/pips"),
			hashOf("/access/v3/config/obligations")),
	}
	rec := send(mux, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("GET %s = %d %q, want 204", req.path, rec.Code, rec.Body.String())
	}
	if got, operation := c.check(t, req, rec); got != matches {
		t.Errorf("GET %s %s, want it to be one that %s", req.path, got, matches)
	} else {
		answered[fmt.Sprintf("%s %d", operation, rec.Code)] = true
	}
}

// listedResponses returns each operation of doc with each status it lists,
// as "operationId status", sorted.
func listedResponses(doc *openapi3.T) []string {
	var listed []string
	for _, item := range doc.Paths.Map() {
		for _, operation := range item.Operations() {
			for status := range operation.Responses.Map() {
				listed = append(listed, operation.OperationID+" "+status)
			}
		}
	}
	slices.Sort(listed)
	return listed
}

// The DomainName parameter takes the names the service stores: 1 to 128 bytes
// of valid UTF-8 with no control character and no "/", other than "." and "..".
// The server removes a "." or ".." segment, as sent or percent-encoded, before
// any operation runs, so no request of the golden sequence carries either as
// a domain name, and this test checks them and the empty name on the schema
// directly.
func TestContractDomainNameIsWhatTheServiceStores(t *testing.T) {
	c := newContractChecker(t)
	schema := c.doc.Components.Parameters["DomainName"].Value.Schema.Value
	valid := []string{
		"A", "a.b", ".a", "...", "A_b-9", "bad!name", "my domain", "a\u00a0b",
		"\u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0430", strings.Repeat("d", 128),
	}
	for _, name := range valid {
		if err := schema.VisitJSON(name); err != nil {
			t.Errorf("DomainName refuses %q, which the service stores: %v", name, err)
		}
		if !validDomain(name) {
			t.Errorf("validDomain(%q) = false, want true", name)
		}
	}
	invalid := []string{
		"", ".", "..", "a/b", "bad\nname", "bad\x7fname", "bad\u0085name", strings.Repeat("d", 129),
	}
	for _, name := range invalid {
		if err := schema.VisitJSON(name); err == nil {
			t.Errorf("DomainName takes %q, which the service refuses", name)
		}
		if validDomain(name) {
			t.Errorf("validDomain(%q) = true, want false", name)
		}
	}
	// Multi-byte UTF-8 and invalid UTF-8 byte bounds are enforced by validDomain.
	if !validDomain(strings.Repeat("\u0430", 64)) {
		t.Errorf("validDomain(64 2-byte runes = 128 bytes) = false, want true")
	}
	if validDomain(strings.Repeat("\u0430", 65)) {
		t.Errorf("validDomain(65 2-byte runes = 130 bytes) = true, want false")
	}
	if validDomain("a\xffb") {
		t.Errorf("validDomain(invalid UTF-8) = true, want false")
	}

	// ObligationDomainName rejects blank domains (ASCII whitespace and U+00A0)
	// while DomainName on existing routes keeps accepting them. Remaining
	// unicode.IsSpace runes (such as U+2003) are also refused by model.BlankDomain.
	oblSchema := c.doc.Components.Parameters["ObligationDomainName"].Value.Schema.Value
	for _, blank := range []string{" ", "   ", "\u00a0", " \u00a0 "} {
		if err := schema.VisitJSON(blank); err != nil {
			t.Errorf("DomainName refuses %q, which existing domain routes accept: %v", blank, err)
		}
		if err := oblSchema.VisitJSON(blank); err == nil {
			t.Errorf("ObligationDomainName accepts blank domain %q, want refusal", blank)
		}
		if !model.BlankDomain(blank) {
			t.Errorf("model.BlankDomain(%q) = false, want true", blank)
		}
	}
	for _, name := range valid {
		if err := oblSchema.VisitJSON(name); err != nil {
			t.Errorf("ObligationDomainName refuses valid domain %q: %v", name, err)
		}
	}
	for _, name := range invalid {
		if err := oblSchema.VisitJSON(name); err == nil {
			t.Errorf("ObligationDomainName accepts invalid domain %q, want refusal", name)
		}
	}
	if !model.BlankDomain("\u2003") {
		t.Errorf("model.BlankDomain(U+2003) = false, want true")
	}
}

// The PermissionMapping schema of UploadedPIP takes nil, empty objects, and
// nested string arrays, and refuses scalars, null nested maps, null slices,
// and null or non-string elements.
func TestContractPermissionMappingIsWhatTheServiceStores(t *testing.T) {
	c := newContractChecker(t)
	schema := c.doc.Components.Schemas["PermissionMapping"].Value
	for _, valid := range []any{
		nil,
		map[string]any{},
		map[string]any{"subject.roles": map[string]any{"ROLE_A": []any{}}},
		map[string]any{"subject.roles": map[string]any{"ROLE_A": []any{"p1"}}},
	} {
		if err := schema.VisitJSON(valid); err != nil {
			t.Errorf("PermissionMapping refuses %#v: %v", valid, err)
		}
	}
	for _, invalid := range []any{
		123,
		[]any{},
		map[string]any{"subject.roles": nil},
		map[string]any{"subject.roles": map[string]any{"ROLE_A": nil}},
		map[string]any{"subject.roles": map[string]any{"ROLE_A": []any{nil}}},
		map[string]any{"subject.roles": map[string]any{"ROLE_A": []any{1}}},
	} {
		if err := schema.VisitJSON(invalid); err == nil {
			t.Errorf("PermissionMapping accepts %#v, want refusal", invalid)
		}
	}
}

// NewPolicySet refuses SIMPLIFIED and non-empty policies/policySets while
// UploadedPolicySet (config/import) accepts them.
func TestContractNewPolicySetRestrictsTypeAndChildren(t *testing.T) {
	c := newContractChecker(t)
	newPS := c.doc.Components.Schemas["NewPolicySet"].Value
	uploadedPS := c.doc.Components.Schemas["UploadedPolicySet"].Value
	for _, tc := range []struct {
		name string
		val  map[string]any
	}{
		{"SIMPLIFIED type", map[string]any{"name": "s", "type": "SIMPLIFIED"}},
		{"non-empty policies", map[string]any{"name": "s", "policies": []any{map[string]any{"name": "p"}}}},
		{"non-empty policySets", map[string]any{"name": "s", "policySets": []any{map[string]any{"name": "c"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := newPS.VisitJSON(tc.val); err == nil {
				t.Errorf("NewPolicySet accepts %s, want refusal", tc.name)
			}
			if err := uploadedPS.VisitJSON(tc.val); err != nil {
				t.Errorf("UploadedPolicySet refuses %s: %v", tc.name, err)
			}
		})
	}
	for _, okVal := range []map[string]any{
		{"name": "default", "type": "DEFAULT", "policies": []any{}, "policySets": []any{}},
		{"name": "nullable", "type": nil, "domain": nil, "policies": nil, "policySets": nil},
		{"name": "empty domain", "domain": ""},
	} {
		if err := newPS.VisitJSON(okVal); err != nil {
			t.Errorf("NewPolicySet refuses %#v: %v", okVal, err)
		}
	}
	if err := newPS.VisitJSON(map[string]any{"domain": "a/b"}); err == nil {
		t.Errorf("NewPolicySet accepts invalid domain a/b, want refusal")
	}
}

// The public routes are the operations of the document, so a route is added
// to both or to neither.
func TestContractListsThePublicRoutes(t *testing.T) {
	c := newContractChecker(t)
	var operations []string
	for path, item := range c.doc.Paths.Map() {
		for method := range item.Operations() {
			operations = append(operations, method+" "+path)
		}
	}
	var patterns []string
	for _, route := range New(nil, discardLog{}, "acme").PublicRoutes() {
		patterns = append(patterns, route.Method+" "+openAPIPath(route.Path))
	}
	slices.Sort(operations)
	slices.Sort(patterns)
	if !slices.Equal(patterns, operations) {
		t.Errorf("PublicRoutes() serves\n  %s\nwant the operations of %s\n  %s",
			strings.Join(patterns, "\n  "), contractDocument, strings.Join(operations, "\n  "))
	}
}

// HEAD on a path that has a GET operation answers with the status,
// Content-Type, and Content-Length of that GET, a refusal included. The
// server sends no body for HEAD whatever the handler writes, so
// Content-Length shows that the handler wrote the same body as for GET.
func TestHeadAnswersAsGet(t *testing.T) {
	server := httptest.NewServer(newTestServer(t))
	t.Cleanup(server.Close)
	for _, r := range []goldenRequest{
		{path: policiesPath + "sales"},
		{path: allDomainsPath},
		{path: exportPath},
		{path: policySetBase + "11111111-1111-4111-8111-111111111111"},
		{path: pipExportPath},
		{path: permissionsListPath},
		{path: "/access/v1/permissions/list/ROLE_ADMIN"},
		{path: "/access/v1/permissions/list/bad%0Arole"},
		{path: "/access/v3/config/pips"},
		{path: "/access/v3/config/policySets"},
		{path: "/access/v4/config/policySets"},
		{path: "/access/v3/config/obligations"},
		{path: "/access/v3/config/polling"},
		{path: "/access/v3/config/polling?timeout=bad"},
		{path: "/access/v3/config/polling", noAuth: true},
		{path: "/access/v1/config/export/all/active"},
		{path: "/access/v1/pip/export/all"},
		{path: "/api-version", noAuth: true},
		{path: defaultTenantPath},
		{path: policiesPath + "bad%0Aname"},
		{path: pipsPath + "%2e%2e"},
		{path: "/access/v3/config/policySets", noAuth: true},
	} {
		path := r.path
		get := overTheWire(t, server, http.MethodGet, r)
		head := overTheWire(t, server, http.MethodHead, r)
		if get.Header.Get("Content-Length") == "" {
			t.Fatalf("GET %s answered without Content-Length, so HEAD cannot be compared with it", path)
		}
		for _, header := range []string{"Content-Type", "Content-Length"} {
			if head.Header.Get(header) != get.Header.Get(header) {
				t.Errorf("HEAD %s answered %s %q, want %q as GET", path, header, head.Header.Get(header), get.Header.Get(header))
			}
		}
		if head.StatusCode != get.StatusCode {
			t.Errorf("HEAD %s answered %d, want %d as GET", path, head.StatusCode, get.StatusCode)
		}
	}
}

// overTheWire sends method on the path of r to server, with an
// Authorization header unless r.noAuth, and returns the response with its
// body read and closed.
func overTheWire(t *testing.T, server *httptest.Server, method string, r goldenRequest) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, server.URL+r.path, nil)
	if err != nil {
		t.Fatalf("%s %s: %v", method, r.path, err)
	}
	if !r.noAuth {
		req.Header.Set("Authorization", "Bearer test")
	}
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, r.path, err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("%s %s: read the body: %v", method, r.path, err)
	}
	_ = resp.Body.Close()
	return resp
}

// openAPIPath returns path, a path in the syntax of Fiber, in the syntax of
// OpenAPI: each :parameter segment becomes {parameter}.
func openAPIPath(path string) string {
	segments := strings.Split(path, "/")
	for i, s := range segments {
		if name, ok := strings.CutPrefix(s, ":"); ok {
			segments[i] = "{" + name + "}"
		}
	}
	return strings.Join(segments, "/")
}

func TestContractSchemaConstraints_ObligationsAndPermissionLevel(t *testing.T) {
	c := newContractChecker(t)

	validateReq := func(t *testing.T, method, path, body string) contract {
		t.Helper()
		req, err := http.NewRequest(method, c.doc.Servers[0].URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		req.Header.Set("Authorization", "Bearer test")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		route, params, err := c.router.FindRoute(req)
		if err != nil {
			return unrouted
		}
		for name, value := range params {
			decoded, err := url.PathUnescape(value)
			if err != nil {
				t.Fatalf("decode %s: %v", name, err)
			}
			params[name] = decoded
		}
		in := &openapi3filter.RequestValidationInput{
			Request:    req,
			PathParams: params,
			Route:      route,
			Options:    validationOptions,
		}
		return classify(openapi3filter.ValidateRequest(context.Background(), in))
	}

	// All 9 Obligation (roles, fieldPolicyType, fields) combinations.
	oblPath := "/access/v2/obligations/domainObligations/billing"
	for _, tc := range []struct {
		name string
		body string
		want contract
	}{
		{
			name: "WHITELIST with non-empty fields",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f1"]}]`,
			want: matches,
		},
		{
			name: "FULL_ACCESS with omitted fields",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`,
			want: matches,
		},
		{
			name: "FULL_ACCESS with null fields",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS","fields":null}]`,
			want: matches,
		},
		{
			name: "FULL_ACCESS with empty fields",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS","fields":[]}]`,
			want: matches,
		},
		{
			name: "empty roles array rejected",
			body: `[{"component":"c","resourceType":"R","roles":[],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`,
			want: breaksBody,
		},
		{
			name: "WHITELIST with empty fields rejected",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[]}]`,
			want: breaksBody,
		},
		{
			name: "WHITELIST with null fields rejected",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":null}]`,
			want: breaksBody,
		},
		{
			name: "WHITELIST with omitted fields rejected",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST"}]`,
			want: breaksBody,
		},
		{
			name: "FULL_ACCESS with non-empty fields rejected",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS","fields":["f1"]}]`,
			want: breaksBody,
		},
		// Non-blank and forbidden-character constraints on Obligation strings.
		{
			name: "blank component empty rejected",
			body: `[{"component":"","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`,
			want: breaksBody,
		},
		{
			name: "blank component spaces rejected",
			body: `[{"component":"   \u00a0","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`,
			want: breaksBody,
		},
		{
			name: "blank resourceType rejected",
			body: `[{"component":"c","resourceType":"  ","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`,
			want: breaksBody,
		},
		{
			name: "role containing hash rejected",
			body: `[{"component":"c","resourceType":"R","roles":["R#1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`,
			want: breaksBody,
		},
		{
			name: "role hash only rejected",
			body: `[{"component":"c","resourceType":"R","roles":["#"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`,
			want: breaksBody,
		},
		{
			name: "blank role rejected",
			body: `[{"component":"c","resourceType":"R","roles":["  "],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`,
			want: breaksBody,
		},
		{
			name: "WHITELIST empty field string rejected",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[""]}]`,
			want: breaksBody,
		},
		{
			name: "WHITELIST blank field string rejected",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[" \u00a0 "]}]`,
			want: breaksBody,
		},
		{
			name: "WHITELIST field containing hash rejected",
			body: `[{"component":"c","resourceType":"R","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f#1"]}]`,
			want: breaksBody,
		},
		{
			name: "obligation strings containing embedded newlines accepted",
			body: `[{"component":"a\nb","resourceType":"R\n1","roles":["R\n1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f\n1"]}]`,
			want: matches,
		},
	} {
		t.Run("Obligation/"+tc.name, func(t *testing.T) {
			if got := validateReq(t, http.MethodPut, oblPath, tc.body); got != tc.want {
				t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
			}
		})
	}

	// PermissionLevel query param and AssignPermissionsRequest.level enum constraints.
	for _, tc := range []struct {
		name string
		path string
		want contract
	}{
		{"omitted", "/access/v1/permissions/list/ROLE_ADMIN", matches},
		{"empty", "/access/v1/permissions/list/ROLE_ADMIN?level=", matches},
		{"product", "/access/v1/permissions/list/ROLE_ADMIN?level=product", matches},
		{"custom", "/access/v1/permissions/list/ROLE_ADMIN?level=custom", matches},
		{"wrong", "/access/v1/permissions/list/ROLE_ADMIN?level=wrong", breaksLevel},
		{"role_with_hash", "/access/v1/permissions/list/ROLE%231", matches},
		{"role_blank_space", "/access/v1/permissions/list/%20", breaksRole},
		{"role_blank_nbsp", "/access/v1/permissions/list/%C2%A0", breaksRole},
		{"role_control_lf", "/access/v1/permissions/list/bad%0Arole", breaksRole},
		{"role_control_del", "/access/v1/permissions/list/bad%7Frole", breaksRole},
	} {
		t.Run("GET_level/"+tc.name, func(t *testing.T) {
			if got := validateReq(t, http.MethodGet, tc.path, ""); got != tc.want {
				t.Errorf("GET %s: got %q, want %q", tc.path, got, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name string
		body string
		want contract
	}{
		{"omitted", `{"role":"ROLE_ADMIN","mapping":[]}`, matches},
		{"null", `{"role":"ROLE_ADMIN","level":null,"mapping":[]}`, matches},
		{"empty", `{"role":"ROLE_ADMIN","level":"","mapping":[]}`, matches},
		{"product", `{"role":"ROLE_ADMIN","level":"product","mapping":[]}`, matches},
		{"custom", `{"role":"ROLE_ADMIN","level":"custom","mapping":[]}`, matches},
		{"wrong", `{"role":"ROLE_ADMIN","level":"wrong","mapping":[]}`, breaksBody},
		// Non-blank and control-character constraints on AssignPermissionsRequest / AssignPermissionMapping.
		{"role_empty", `{"role":"","mapping":[]}`, breaksBody},
		{"role_spaces", `{"role":"   ","mapping":[]}`, breaksBody},
		{"role_nbsp", `{"role":"\u00a0","mapping":[]}`, breaksBody},
		{"role_control_lf", `{"role":"R\n1","mapping":[]}`, breaksBody},
		{"role_control_del", `{"role":"R\u007f1","mapping":[]}`, breaksBody},
		{"role_control_c1", `{"role":"R\u00851","mapping":[]}`, breaksBody},
		{"role_spaces_and_hash_valid", `{"role":" ROLE#1 ","mapping":[{"permission":"p1","pipNames":null}]}`, matches},
		{"permission_empty", `{"role":"ROLE_ADMIN","mapping":[{"permission":""}]}`, breaksBody},
		{"permission_blank", `{"role":"ROLE_ADMIN","mapping":[{"permission":" \u00a0 "}]}`, breaksBody},
		{"pipName_empty", `{"role":"ROLE_ADMIN","mapping":[{"permission":"p1","pipNames":[""]}]}`, breaksBody},
		{"pipName_blank", `{"role":"ROLE_ADMIN","mapping":[{"permission":"p1","pipNames":["  "]}]}`, breaksBody},
		{"pipNames_empty_array_valid", `{"role":"ROLE_ADMIN","mapping":[{"permission":"p1","pipNames":[]}]}`, matches},
	} {
		t.Run("POST_level/"+tc.name, func(t *testing.T) {
			if got := validateReq(t, http.MethodPost, permissionsAssignPath, tc.body); got != tc.want {
				t.Errorf("POST assign (%s): got %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}
