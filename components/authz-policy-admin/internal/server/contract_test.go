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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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
	"github.com/prometheus/client_golang/prometheus"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/access"
	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/internal/token/verify"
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
// lists. For OpenAPI security-scheme validation, kin-openapi only checks that
// an Authorization header is present; full JWT authentication runs on the
// /access/ prefix before routing, and per-route role authorization runs on
// matched handlers.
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

	t.Run("access-refusals", func(t *testing.T) {
		answerAccessRefusals(t, c, mux, answered)
	})

	t.Run("distribution-selectors", func(t *testing.T) {
		answerDistributionSelectors(t, c, mux)
	})

	t.Run("default-tenant-selectors", func(t *testing.T) {
		answerDefaultTenantSelectors(t, c, mux, answered)
	})

	for _, pair := range listedResponses(c.doc) {
		if !answered[pair] {
			t.Errorf("no request is answered with %s, which %s lists", pair, contractDocument)
		}
	}
}

// allAccessRequests returns one valid sample request for each of the 36
// authenticated /access/* operations declared in api/openapi.yaml, along with
// whether the route is a distribution (ADR-0108 R3) operation and whether a
// read-only M2M caller (ROLE_M2M without policy-manager role) is admitted.
func allAccessRequests() []struct {
	req                goldenRequest
	distribution       bool
	readonlyM2MAllowed bool
} {
	return []struct {
		req                goldenRequest
		distribution       bool
		readonlyM2MAllowed bool
	}{
		{req: goldenRequest{method: http.MethodGet, path: policiesPath + "sales"}, readonlyM2MAllowed: true},
		{req: goldenRequest{method: http.MethodPut, path: policiesPath + "sales", body: `[]`}},
		{req: goldenRequest{method: http.MethodGet, path: pipsPath + "sales"}},
		{req: goldenRequest{method: http.MethodPut, path: pipsPath + "sales", body: `[]`}},
		{req: goldenRequest{method: http.MethodPost, path: pipsPath + "sales", body: `[{"name":"subject.fail","pipType":"TOKEN","claim":"x"}]`}},
		{req: goldenRequest{method: http.MethodDelete, path: pipsPath + "sales"}},
		{req: goldenRequest{method: http.MethodGet, path: allDomainsPath}, readonlyM2MAllowed: true},
		{req: goldenRequest{method: http.MethodPut, path: allDomainsPath, body: `{"domainPIPs":[{"name":"subject.fail","pipType":"TOKEN","claim":"x"}]}`}},
		{req: goldenRequest{method: http.MethodPost, path: importPath, body: `[{"policySetId":"11111111-1111-4111-8111-111111111111","name":"Fail"}]`}},
		{req: goldenRequest{method: http.MethodGet, path: exportPath}},
		{req: goldenRequest{method: http.MethodPost, path: clearPath, contentType: "-"}},
		{req: goldenRequest{method: http.MethodPost, path: policySetsPath, body: `{"name":"Fail"}`}},
		{req: goldenRequest{method: http.MethodGet, path: policySetBase + "11111111-1111-4111-8111-111111111111"}},
		{req: goldenRequest{method: http.MethodPatch, path: policySetBase + "11111111-1111-4111-8111-111111111111", body: `{"name":"Fail"}`}},
		{req: goldenRequest{method: http.MethodPost, path: policySetBase + "11111111-1111-4111-8111-111111111111", body: `{"name":"Child"}`}},
		{req: goldenRequest{method: http.MethodDelete, path: policySetBase + "11111111-1111-4111-8111-111111111111"}},
		{req: goldenRequest{method: http.MethodPatch, path: policySetBase + "11111111-1111-4111-8111-111111111111/activate", contentType: "-"}},
		{req: goldenRequest{method: http.MethodPatch, path: policySetBase + "11111111-1111-4111-8111-111111111111/deactivate", contentType: "-"}},
		{req: goldenRequest{method: http.MethodPatch, path: policySetBase + "11111111-1111-4111-8111-111111111111/draft", contentType: "-"}},
		{req: goldenRequest{method: http.MethodPatch, path: policySetBase + "11111111-1111-4111-8111-111111111111/archive", contentType: "-"}},
		{req: goldenRequest{method: http.MethodPost, path: pipImportPath, body: `[{"name":"subject.fail","pipType":"TOKEN","claim":"x"}]`}},
		{req: goldenRequest{method: http.MethodGet, path: pipExportPath}},
		{req: goldenRequest{method: http.MethodPut, path: pipReplaceAllPath, body: `[]`}},
		{req: goldenRequest{method: http.MethodDelete, path: pipDeleteBase + "subject.fail"}},
		{req: goldenRequest{method: http.MethodPut, path: "/access/v2/obligations/domainObligations/sales", body: `[]`}},
		{req: goldenRequest{method: http.MethodGet, path: permissionsListPath}},
		{req: goldenRequest{method: http.MethodGet, path: "/access/v1/permissions/list/ROLE_ADMIN"}},
		{req: goldenRequest{method: http.MethodPost, path: permissionsAssignPath, body: `{"role":"ROLE_ADMIN","mapping":[]}`}},
		{req: goldenRequest{method: http.MethodGet, path: defaultTenantPath}, readonlyM2MAllowed: true},
		{req: goldenRequest{method: http.MethodGet, path: "/access/v3/config/policySets"}, distribution: true, readonlyM2MAllowed: true},
		{req: goldenRequest{method: http.MethodGet, path: "/access/v4/config/policySets"}, distribution: true, readonlyM2MAllowed: true},
		{req: goldenRequest{method: http.MethodGet, path: "/access/v3/config/pips"}, distribution: true, readonlyM2MAllowed: true},
		{req: goldenRequest{method: http.MethodGet, path: "/access/v3/config/obligations"}, distribution: true, readonlyM2MAllowed: true},
		{req: goldenRequest{method: http.MethodGet, path: "/access/v3/config/polling"}, distribution: true, readonlyM2MAllowed: true},
		{req: goldenRequest{method: http.MethodGet, path: "/access/v1/config/export/all/active"}, distribution: true, readonlyM2MAllowed: true},
		{req: goldenRequest{method: http.MethodGet, path: "/access/v1/pip/export/all"}, distribution: true, readonlyM2MAllowed: true},
	}
}

type unavailableKeysVerifier struct{}

func (unavailableKeysVerifier) Verify(context.Context, string) (*verify.Token, error) {
	return nil, &verify.Error{Code: verify.CodeKeysUnavailable, ProviderID: "identity-provider", Realm: "cloud-common"}
}

func assertADR0095Refusal(t *testing.T, label string, rec *httptest.ResponseRecorder, wantStatus int) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Errorf("%s status = %d, want %d (body=%q)", label, rec.Code, wantStatus, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Errorf("%s body = %q, want empty ADR-0095 refusal body", label, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "" {
		t.Errorf("%s Content-Type = %q, want absent on ADR-0095 refusal", label, ct)
	}
	if rid := rec.Header().Get("X-Request-Id"); rid == "" {
		t.Errorf("%s X-Request-Id is empty, want non-empty", label)
	}
	if wantStatus == http.StatusUnauthorized {
		if wa := rec.Header().Get("WWW-Authenticate"); wa != "Bearer" {
			t.Errorf("%s WWW-Authenticate = %q, want Bearer", label, wa)
		}
	}
	if wantStatus == http.StatusServiceUnavailable {
		if ra := rec.Header().Get("Retry-After"); ra != "60" {
			t.Errorf("%s Retry-After = %q, want 60", label, ra)
		}
	}
}

// answerAccessRefusals verifies 401, 403, and 503 ADR-0095 refusal headers,
// empty bodies, and OpenAPI compliance across all 36 /access/* operations.
func answerAccessRefusals(t *testing.T, c *contractChecker, mux http.Handler, answered map[string]bool) {
	t.Helper()
	unprivilegedUser := "Bearer " + testSignToken(map[string]any{
		"tenant-id":    "acme",
		"realm_access": map[string]any{"roles": []string{"ROLE_USER"}},
	})

	keysUnavailGuard, err := access.New(access.Config{
		Verifier:           unavailableKeysVerifier{},
		DefaultTenant:      staticDefaultTenant("acme"),
		PolicyManagerRoles: []string{testPolicyManagerRole},
		RefusalLog:         discardLog{},
		AuditLog:           discardLog{},
		CEFLog:             discardLog{},
		Registerer:         prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("access.New(keysUnavailable): %v", err)
	}
	keysUnavailMux := handlerFor(t, New(nil, discardLog{}, keysUnavailGuard, staticDefaultTenant("acme")).PublicPort())

	noDefaultGuard, err := access.New(access.Config{
		Verifier:           getTestAuth().verifier,
		DefaultTenant:      staticDefaultTenant(""),
		PolicyManagerRoles: []string{testPolicyManagerRole},
		RefusalLog:         discardLog{},
		AuditLog:           discardLog{},
		CEFLog:             discardLog{},
		Registerer:         prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("access.New(noDefaultTenant): %v", err)
	}
	noDefaultMux := handlerFor(t, New(nil, discardLog{}, noDefaultGuard, staticDefaultTenant("")).PublicPort())

	for _, item := range allAccessRequests() {
		// 401: missing Authorization header.
		r401 := item.req
		r401.noAuth = true
		rec401 := send(mux, r401)
		assertADR0095Refusal(t, "401 "+r401.method+" "+r401.path, rec401, http.StatusUnauthorized)
		if got, op := c.check(t, r401, rec401); got != breaksSecurity {
			t.Errorf("401 %s %s %s, want %s", r401.method, r401.path, got, breaksSecurity)
		} else {
			answered[fmt.Sprintf("%s %d", op, rec401.Code)] = true
		}

		// 403: caller not allowed (user without tenant-admin role).
		r403 := item.req
		r403.authHeader = unprivilegedUser
		rec403 := send(mux, r403)
		assertADR0095Refusal(t, "403 "+r403.method+" "+r403.path, rec403, http.StatusForbidden)
		if got, op := c.check(t, r403, rec403); got != matches {
			t.Errorf("403 %s %s %s, want %s", r403.method, r403.path, got, matches)
		} else {
			answered[fmt.Sprintf("%s %d", op, rec403.Code)] = true
		}

		// Read-only M2M (ROLE_M2M without policy-manager role): distinguishes
		// distribution, simplified read, and defaultTenant routes from all
		// ClassAdmin routes (including GET domainPIPs) in Server.PublicRoutes().
		rRO := item.req
		rRO.authHeader = testReadonlyAuthHeader()
		recRO := send(mux, rRO)
		if item.readonlyM2MAllowed {
			if recRO.Code != http.StatusOK {
				t.Errorf("readonly M2M %s %s = %d %s, want 200", rRO.method, rRO.path, recRO.Code, recRO.Body.String())
			}
		} else {
			assertADR0095Refusal(t, "readonly-M2M-403 "+rRO.method+" "+rRO.path, recRO, http.StatusForbidden)
		}

		// 503: TOKEN_KEYS_UNAVAILABLE across all 36 /access/* operations.
		r503 := item.req
		rec503 := send(keysUnavailMux, r503)
		assertADR0095Refusal(t, "503 "+r503.method+" "+r503.path, rec503, http.StatusServiceUnavailable)
		if !item.distribution {
			// R2 operations declare AuthServiceUnavailable (empty body).
			if got, op := c.check(t, r503, rec503); got != matches {
				t.Errorf("503 %s %s %s, want %s", r503.method, r503.path, got, matches)
			} else {
				answered[fmt.Sprintf("%s %d", op, rec503.Code)] = true
			}
		}
	}

	// Also verify DEFAULT_TENANT_NOT_TRANSLATED 503 refusal shape on R2 and R3.
	for _, r := range []goldenRequest{
		{method: http.MethodGet, path: defaultTenantPath},
		{method: http.MethodPut, path: policiesPath + "sales", body: `[]`},
		{
			method: http.MethodGet,
			path:   v3PolicySetsPath,
			authHeader: "Bearer " + testSignToken(map[string]any{
				"tenant-id":    "acme",
				"realm_access": map[string]any{"roles": []string{access.DefaultTenantAdminRole}},
			}),
		},
	} {
		rec := send(noDefaultMux, r)
		assertADR0095Refusal(t, "503-default-tenant "+r.method+" "+r.path, rec, http.StatusServiceUnavailable)
	}
}

// answerDistributionSelectors verifies ADR-0111 R3 selector rules on GET and
// HEAD across all seven distribution routes for both user and M2M callers.
func answerDistributionSelectors(t *testing.T, c *contractChecker, mux http.Handler) {
	t.Helper()
	defaultAdmin := "Bearer " + testSignToken(map[string]any{
		"tenant-id":    "acme",
		"realm_access": map[string]any{"roles": []string{access.DefaultTenantAdminRole}},
	})
	nonAdminUser := "Bearer " + testSignToken(map[string]any{
		"tenant-id":    "acme",
		"realm_access": map[string]any{"roles": []string{"ROLE_USER"}},
	})
	paths := []string{
		v3PolicySetsPath,
		v4PolicySetsPath,
		"/access/v3/config/pips",
		v3ObligationsPath,
		"/access/v3/config/polling",
		v1ActivePolicySetsPath,
		"/access/v1/pip/export/all",
	}
	oversized := strings.Repeat("t", 129)
	for _, p := range paths {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			// User token with mismatched query selector -> 403 CALLER_TENANT_MISMATCH.
			rMisQuery := goldenRequest{method: method, path: p + "?tenant_id=other", authHeader: nonAdminUser}
			recMisQuery := send(mux, rMisQuery)
			assertADR0095Refusal(t, method+" "+p+" user query mismatch", recMisQuery, http.StatusForbidden)
			if method == http.MethodGet {
				c.check(t, rMisQuery, recMisQuery)
			}

			// User token with mismatched Tenant header -> 403 CALLER_TENANT_MISMATCH.
			rMisHdr := goldenRequest{method: method, path: p, tenant: "other", authHeader: defaultAdmin}
			recMisHdr := send(mux, rMisHdr)
			assertADR0095Refusal(t, method+" "+p+" admin header mismatch", recMisHdr, http.StatusForbidden)

			// Default-tenant admin with matching selector -> 200.
			rAdminOK := goldenRequest{method: method, path: p + "?tenant_id=acme", tenant: "acme", authHeader: defaultAdmin}
			recAdminOK := send(mux, rAdminOK)
			if recAdminOK.Code != http.StatusOK {
				t.Errorf("%s %s default-tenant admin matching selector = %d, want 200", method, p, recAdminOK.Code)
			}

			// M2M caller with conflicting/oversized selectors -> 200 (not 400).
			rM2M := goldenRequest{method: method, path: p + "?tenant_id=a&tenant_id=b", tenant: oversized}
			recM2M := send(mux, rM2M)
			if recM2M.Code != http.StatusOK {
				t.Errorf("%s %s M2M conflicting/oversized selectors = %d, want 200", method, p, recM2M.Code)
			}
		}
	}
}

// answerDefaultTenantSelectors verifies GET and HEAD selector validation (400
// FORMAT_INVALID) on GET /access/v1/technical/defaultTenant.
func answerDefaultTenantSelectors(t *testing.T, c *contractChecker, mux http.Handler, answered map[string]bool) {
	t.Helper()
	oversized := strings.Repeat("t", 129)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		rConflict := goldenRequest{method: method, path: defaultTenantPath + "?tenant_id=a&tenant_id=b"}
		recConflict := send(mux, rConflict)
		if recConflict.Code != http.StatusBadRequest {
			t.Errorf("%s defaultTenant conflicting tenant_id = %d %s, want 400", method, recConflict.Code, recConflict.Body)
		}
		if method == http.MethodGet {
			if got, op := c.check(t, rConflict, recConflict); got != matches {
				t.Errorf("GET defaultTenant conflicting tenant_id %s, want %s", got, matches)
			} else {
				answered[fmt.Sprintf("%s %d", op, recConflict.Code)] = true
			}
		}

		rInvalidHdr := goldenRequest{method: method, path: defaultTenantPath, tenant: oversized}
		recInvalidHdr := send(mux, rInvalidHdr)
		if recInvalidHdr.Code != http.StatusBadRequest {
			t.Errorf("%s defaultTenant 129-byte Tenant header = %d %s, want 400", method, recInvalidHdr.Code, recInvalidHdr.Body)
		}
	}
}

// answerFromAFailingStore sends a request to each operation of a server whose
// store cannot be opened, checks that northbound routes answer 500 and v3
// distribution routes answer 503 as the document states, and records each
// operation and status in answered.
func answerFromAFailingStore(t *testing.T, c *contractChecker, answered map[string]bool) {
	failing := handlerFor(t, newServer(t, func(context.Context) (*bun.DB, error) {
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
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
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
	for _, route := range newServer(t, nil, discardLog{}, "acme").PublicRoutes() {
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
// Content-Type, and Content-Length of that GET, a refusal included. On
// empty-body ADR-0095 refusals (401/403/503), HEAD also carries matching
// refusal headers and emits zero body bytes on the wire.
func TestHeadAnswersAsGet(t *testing.T) {
	server := httptest.NewServer(newTestServer(t))
	t.Cleanup(server.Close)
	unprivilegedUser := "Bearer " + testSignToken(map[string]any{
		"tenant-id":    "acme",
		"realm_access": map[string]any{"roles": []string{"ROLE_USER"}},
	})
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
		{path: defaultTenantPath, noAuth: true},
		{path: defaultTenantPath + "?tenant_id=a&tenant_id=b"},
		{path: policiesPath + "sales", authHeader: unprivilegedUser},
		{path: "/access/v3/config/policySets", authHeader: unprivilegedUser},
		{path: policiesPath + "bad%0Aname"},
		{path: pipsPath + "%2e%2e"},
		{path: "/access/v3/config/policySets", noAuth: true},
	} {
		path := r.path
		get, getBodyLen := overTheWire(t, server, http.MethodGet, r)
		head, _ := overTheWire(t, server, http.MethodHead, r)
		if head.StatusCode != get.StatusCode {
			t.Errorf("HEAD %s answered %d, want %d as GET", path, head.StatusCode, get.StatusCode)
		}
		if head.Header.Get("Content-Type") != get.Header.Get("Content-Type") {
			t.Errorf("HEAD %s answered Content-Type %q, want %q as GET", path, head.Header.Get("Content-Type"), get.Header.Get("Content-Type"))
		}
		if getBodyLen > 0 {
			if get.Header.Get("Content-Length") == "" {
				t.Fatalf("GET %s answered without Content-Length, so HEAD cannot be compared with it", path)
			}
			if head.Header.Get("Content-Length") != get.Header.Get("Content-Length") {
				t.Errorf("HEAD %s answered Content-Length %q, want %q as GET", path, head.Header.Get("Content-Length"), get.Header.Get("Content-Length"))
			}
		} else {
			for _, h := range []string{"WWW-Authenticate", "Retry-After"} {
				if head.Header.Get(h) != get.Header.Get(h) {
					t.Errorf("HEAD %s answered %s %q, want %q as GET", path, h, head.Header.Get(h), get.Header.Get(h))
				}
			}
			if get.Header.Get("X-Request-Id") != "" && head.Header.Get("X-Request-Id") == "" {
				t.Errorf("HEAD %s omitted X-Request-Id present on GET", path)
			}
		}
	}

	// Prove GET vs HEAD header parity AND zero wire body bytes on raw TCP HEAD
	// for 401, 403, and both 503 ADR-0095 refusal conditions
	// (DEFAULT_TENANT_NOT_TRANSLATED and TOKEN_KEYS_UNAVAILABLE).
	noDefaultGuard, err := access.New(access.Config{
		Verifier:           getTestAuth().verifier,
		DefaultTenant:      staticDefaultTenant(""),
		PolicyManagerRoles: []string{testPolicyManagerRole},
		RefusalLog:         discardLog{},
		AuditLog:           discardLog{},
		CEFLog:             discardLog{},
		Registerer:         prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("access.New (noDefault): %v", err)
	}
	keysUnavailGuard, err := access.New(access.Config{
		Verifier:           stubKeysUnavailableVerifier{},
		DefaultTenant:      staticDefaultTenant("acme"),
		PolicyManagerRoles: []string{testPolicyManagerRole},
		RefusalLog:         discardLog{},
		AuditLog:           discardLog{},
		CEFLog:             discardLog{},
		Registerer:         prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("access.New (keysUnavailable): %v", err)
	}

	noDefaultSrv := httptest.NewServer(handlerFor(t, New(nil, discardLog{}, noDefaultGuard, staticDefaultTenant("")).PublicPort()))
	defer noDefaultSrv.Close()
	keysUnavailSrv := httptest.NewServer(handlerFor(t, New(nil, discardLog{}, keysUnavailGuard, staticDefaultTenant("acme")).PublicPort()))
	defer keysUnavailSrv.Close()

	for _, tc := range []struct {
		name string
		srv  *httptest.Server
		req  goldenRequest
	}{
		{"503_default_tenant_not_translated", noDefaultSrv, goldenRequest{path: defaultTenantPath}},
		{"503_token_keys_unavailable_default_tenant", keysUnavailSrv, goldenRequest{path: defaultTenantPath}},
		{"503_token_keys_unavailable_distribution", keysUnavailSrv, goldenRequest{path: "/access/v3/config/policySets"}},
	} {
		t.Run("head_parity/"+tc.name, func(t *testing.T) {
			get, getBodyLen := overTheWire(t, tc.srv, http.MethodGet, tc.req)
			head, headBodyLen := overTheWire(t, tc.srv, http.MethodHead, tc.req)
			if get.StatusCode != http.StatusServiceUnavailable || head.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("GET=%d HEAD=%d, want 503/503", get.StatusCode, head.StatusCode)
			}
			if getBodyLen != 0 || headBodyLen != 0 {
				t.Errorf("body lengths GET=%d HEAD=%d, want 0/0", getBodyLen, headBodyLen)
			}
			if get.Header.Get("Retry-After") != "60" || head.Header.Get("Retry-After") != "60" {
				t.Errorf("Retry-After GET=%q HEAD=%q, want 60/60", get.Header.Get("Retry-After"), head.Header.Get("Retry-After"))
			}
			if get.Header.Get("Content-Type") != "" || head.Header.Get("Content-Type") != "" {
				t.Errorf("Content-Type GET=%q HEAD=%q, want empty/empty", get.Header.Get("Content-Type"), head.Header.Get("Content-Type"))
			}
			if get.Header.Get("X-Request-Id") == "" || head.Header.Get("X-Request-Id") == "" {
				t.Errorf("X-Request-Id GET=%q HEAD=%q, want non-empty", get.Header.Get("X-Request-Id"), head.Header.Get("X-Request-Id"))
			}
		})
	}

	fiberLn := serve(t, context.Background(), New(nil, discardLog{}, noDefaultGuard, staticDefaultTenant("")).PublicPort(), discardLog{})
	keysUnavailLn := serve(t, context.Background(), New(nil, discardLog{}, keysUnavailGuard, staticDefaultTenant("acme")).PublicPort(), discardLog{})
	for _, tc := range []struct {
		name           string
		ln             interface{ Dial() (net.Conn, error) }
		path           string
		authHeader     string
		wantStatus     string
		wantRetryAfter bool
	}{
		{"401", fiberLn, defaultTenantPath, "", "HTTP/1.1 401 Unauthorized", false},
		{"403", fiberLn, policiesPath + "sales", unprivilegedUser, "HTTP/1.1 403 Forbidden", false},
		{"503_default_tenant", fiberLn, defaultTenantPath, testAuthHeader(), "HTTP/1.1 503 Service Unavailable", true},
		{"503_keys_unavailable", keysUnavailLn, "/access/v3/config/policySets", testAuthHeader(), "HTTP/1.1 503 Service Unavailable", true},
	} {
		t.Run("raw_tcp_head_zero_body/"+tc.name, func(t *testing.T) {
			conn, err := tc.ln.Dial()
			if err != nil {
				t.Fatalf("dial fiber listener: %v", err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			var req strings.Builder
			req.WriteString("HEAD " + tc.path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Request-Id: head-raw-" + tc.name + "\r\n")
			if tc.authHeader != "" {
				req.WriteString("Authorization: " + tc.authHeader + "\r\n")
			}
			req.WriteString("\r\n")
			if _, err := io.WriteString(conn, req.String()); err != nil {
				t.Fatalf("write raw HEAD: %v", err)
			}
			rawResp, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("read raw HEAD response: %v", err)
			}
			headBytes, bodyBytes, found := bytes.Cut(rawResp, []byte("\r\n\r\n"))
			if !found {
				t.Fatalf("raw HEAD response missing header terminator: %q", rawResp)
			}
			headText := string(headBytes)
			if !strings.HasPrefix(headText, tc.wantStatus) {
				t.Errorf("raw HEAD status line = %q, want prefix %q", headText, tc.wantStatus)
			}
			if len(bodyBytes) != 0 {
				t.Errorf("raw HEAD %s emitted %d body bytes after CRLFCRLF: %q", tc.name, len(bodyBytes), bodyBytes)
			}
			if strings.Contains(strings.ToLower(headText), "\r\ncontent-type:") {
				t.Errorf("raw HEAD %s unexpectedly sent Content-Type:\n%s", tc.name, headText)
			}
			if !strings.Contains(strings.ToLower(headText), "\r\nx-request-id:") {
				t.Errorf("raw HEAD %s omitted X-Request-Id:\n%s", tc.name, headText)
			}
			if tc.wantRetryAfter && !strings.Contains(strings.ToLower(headText), "\r\nretry-after: 60") {
				t.Errorf("raw HEAD %s omitted Retry-After: 60:\n%s", tc.name, headText)
			}
		})
	}
}

type stubKeysUnavailableVerifier struct{}

func (stubKeysUnavailableVerifier) Verify(context.Context, string) (*verify.Token, error) {
	return nil, &verify.Error{Code: verify.CodeKeysUnavailable}
}

// overTheWire sends method on the path of r to server, with an
// Authorization header unless r.noAuth, and returns the response and its body
// byte count with its body read and closed.
func overTheWire(t *testing.T, server *httptest.Server, method string, r goldenRequest) (*http.Response, int64) {
	t.Helper()
	req, err := http.NewRequest(method, server.URL+r.path, nil)
	if err != nil {
		t.Fatalf("%s %s: %v", method, r.path, err)
	}
	req.Header.Set("X-Request-Id", "head-parity-req")
	if r.authHeader != "" {
		req.Header.Set("Authorization", r.authHeader)
	} else if !r.noAuth {
		req.Header.Set("Authorization", testAuthHeader())
	}
	if r.tenant != "" {
		req.Header.Set("Tenant", r.tenant)
	}
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, r.path, err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read the body: %v", method, r.path, err)
	}
	_ = resp.Body.Close()
	return resp, n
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
		req.Header.Set("Authorization", testAuthHeader())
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
		{"empty", `{"role":"ROLE_ADMIN","level":"","mapping":[]}`, breaksBody},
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
	t.Run("POST_import/domainless_and_non_string_externalId", func(t *testing.T) {
		body := `[{"policySetId":"11111111-1111-4111-8111-111111111111","name":"NoDomain","externalId":{"ignored":1}}]`
		if got := validateReq(t, http.MethodPost, importPath, body); got != matches {
			t.Errorf("POST import (domainless + non-string externalId): got %q, want %q", got, matches)
		}
	})
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
		want   contract
	}{
		{"UploadedPolicy_missing_component", http.MethodPut, policiesPath + "billing",
			`[{"resourceType":"R","operation":"READ","roles":["ROLE_A"]}]`, breaksBody},
		{"UploadedPolicy_with_component", http.MethodPut, policiesPath + "billing",
			`[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"]}]`, matches},
		{"UploadedDomainPolicy_missing_component", http.MethodPut, allDomainsPath,
			`{"domainPolicies":[{"resourceType":"R","operation":"READ","roles":["ROLE_A"]}]}`, breaksBody},
		{"UploadedDomainPolicy_with_component", http.MethodPut, allDomainsPath,
			`{"domainPolicies":[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"]}]}`, matches},
		{"UploadedPIP_non_string_headers", http.MethodPut, pipsPath + "billing",
			`[{"name":"subject.h","pipType":"GENERAL","url":"http://svc/p","headers":["X-A"]}]`, breaksBody},
		{"UploadedPIP_non_string_defaultValue", http.MethodPut, pipsPath + "billing",
			`[{"name":"subject.h","pipType":"GENERAL","url":"http://svc/p","defaultValue":123}]`, breaksBody},
		{"UploadedPIP_string_headers_and_defaultValue", http.MethodPut, pipsPath + "billing",
			`[{"name":"subject.h","pipType":"GENERAL","url":"http://svc/p","headers":"X-A","defaultValue":"d"}]`, matches},
	} {
		t.Run("TightenedSchemas/"+tc.name, func(t *testing.T) {
			if got := validateReq(t, tc.method, tc.path, tc.body); got != tc.want {
				t.Errorf("%s (%s %s): got %q, want %q", tc.name, tc.method, tc.path, got, tc.want)
			}
		})
	}
}
