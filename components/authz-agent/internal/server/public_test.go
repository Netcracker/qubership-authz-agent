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
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/baseproviders"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/baseproviders/xrequestid"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/ctxhelper"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/ctxmanager"

	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
)

// publicSets stands in for the product policies on the public routes, in
// the tenant default: a READ of an ORDER is allowed with the rsql predicate
// type==ORDER, and any other operation is denied.
const publicSets = `{"policySets": [{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "default",
	"target": "resourceType == 'ORDER'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
	"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "default",
		"rules": [{"ruleId": "r", "target": "operation == 'READ'", "effect": "ALLOW", "tenantId": "default",
			"rsqlPredicate": "type==ORDER"}]}]}]}`

// newPublicApp builds the public surface over publicSets, with the routing
// options main uses.
func newPublicApp(t *testing.T) *fiber.App {
	t.Helper()
	return newPublicAppWithLog(t, nil)
}

// newPublicAppWithLog is newPublicApp with the diagnostics of the request
// path sent to log, and the platform's context middleware ahead of the
// routes, as the platform's Fiber builder installs it in main.
func newPublicAppWithLog(t *testing.T, log Logger) *fiber.App {
	t.Helper()
	return newPublicAppOver(t, parityTokens,
		Options{Log: log, Snapshots: registry(t, publicSets), DefaultTenant: func() string { return "default" }})
}

// registry is a snapshot registry loaded with the policy sets of sets and
// no PIPs.
func registry(t testing.TB, sets string) *snapshot.Registry {
	t.Helper()
	return registryWithPIPs(t, sets, `{"pips": []}`)
}

// registryWithPIPs is a snapshot registry loaded with the policy sets of
// sets and the PIP declarations of pips, which calls them.
func registryWithPIPs(t testing.TB, sets, pips string) *snapshot.Registry {
	t.Helper()
	tab, err := regogen.DefaultTable()
	if err != nil {
		t.Fatal(err)
	}
	reg := snapshot.New(snapshot.Config{HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab, quietLoader{})
	if _, err := reg.Load(context.Background(), []byte(sets), []byte(pips)); err != nil {
		t.Fatal(err)
	}
	return reg
}

// newPublicAppOver builds the public surface, which verifies tokens, with the
// platform's context middleware ahead of the routes, as the platform's Fiber
// builder installs it in main.
func newPublicAppOver(t *testing.T, tokens tokenClaims, opts Options) *fiber.App {
	t.Helper()
	return publicApp(tokens.sign(t), opts)
}

// publicApp is the public surface that verifier checks the tokens of, as
// newPublicAppOver builds it.
func publicApp(verifier tokenVerifier, opts Options) *fiber.App {
	srv := Register(fiber.New(fiber.Config{Immutable: true, DisableStartupMessage: true}), opts)
	app := fiber.New(fiber.Config{Immutable: true, StrictRouting: true, CaseSensitive: true, DisableStartupMessage: true})
	app.Use(platformContext)
	srv.RegisterPublic(app, verifier)
	return app
}

// call sends one request and returns the status, the body, and the
// Content-Type of the response. It fails the test where api/openapi.yaml
// does not declare a query parameter or a header of the request, or the
// status of the response, on the operation the request reaches, except in
// the cases knownSpecDrift lists, which it logs.
func call(t *testing.T, app *fiber.App, method, path, body string, headers map[string]string) (int, string, string) {
	t.Helper()
	return send(t, app, method, path, body, headers, true)
}

// callUndeclared is call without the check against api/openapi.yaml, for a
// request that deliberately sends a parameter the spec does not declare, to
// show that the route ignores it.
func callUndeclared(t *testing.T, app *fiber.App, method, path, body string, headers map[string]string) (int, string, string) {
	t.Helper()
	return send(t, app, method, path, body, headers, false)
}

func send(t *testing.T, app *fiber.App, method, path, body string, headers map[string]string, conform bool) (int, string, string) {
	t.Helper()
	code, got, header := sendFor(t, app, method, path, body, headers, conform)
	return code, got, header.Get(fiber.HeaderContentType)
}

// callForHeaders is call that returns every header of the response in place
// of its Content-Type.
func callForHeaders(t *testing.T, app *fiber.App, method, path, body string, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	return sendFor(t, app, method, path, body, headers, true)
}

func sendFor(t *testing.T, app *fiber.App, method, path, body string, headers map[string]string, conform bool) (int, string, http.Header) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := app.Test(req, 5000)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if conform {
		checkAgainstSpec(t, app, req, resp.StatusCode)
	}
	return resp.StatusCode, string(raw), resp.Header
}

var admin = map[string]string{"Authorization": "Bearer m2m", "Incoming-Token": "Bearer u1"}

// contextIDs keeps the request id of the context every line was written
// under, which is the id the platform log format prints as request_id.
type contextIDs struct{ seen []string }

func (r *contextIDs) record(ctx context.Context) {
	if id, err := xrequestid.Of(ctx); err == nil {
		r.seen = append(r.seen, id.GetRequestId())
	}
}

func (r *contextIDs) DebugC(ctx context.Context, _ string, _ ...any) { r.record(ctx) }
func (r *contextIDs) WarnC(ctx context.Context, _ string, _ ...any)  { r.record(ctx) }
func (r *contextIDs) ErrorC(ctx context.Context, _ string, _ ...any) { r.record(ctx) }

// platformContext is the middleware the platform's Fiber builder installs
// ahead of the routes: it builds the propagated context from the headers as
// they arrived, and copies what is propagated back into the response.
func platformContext(c *fiber.Ctx) error {
	headers := map[string]any{}
	for key, value := range c.Request().Header.All() {
		headers[string(key)] = string(value)
	}
	c.SetUserContext(ctxmanager.InitContext(context.Background(), headers))
	if err := ctxhelper.AddResponsePropagatableContextData(c.UserContext(), c.Response().Header.Add); err != nil {
		return err
	}
	return c.Next()
}

// The response and every line of the log carry one id, so that support finds a
// request under either: the id the caller sent, else a generated one, which the
// context built from the headers as they arrived does not hold yet.
func TestPublic_TheRequestIdNamesTheRequestEverywhere(t *testing.T) {
	ctxmanager.Register(baseproviders.Get())
	for _, tc := range []struct{ name, given string }{
		{"no request id was sent", ""},
		{"the caller sent a request id", "id-from-the-caller"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := &contextIDs{}
			headers := maps.Clone(admin)
			if tc.given != "" {
				headers[fiber.HeaderXRequestID] = tc.given
			}

			code, _, header := callForHeaders(t, newPublicAppWithLog(t, lines), http.MethodPost, "/access/v1/check/resource",
				`{"type":"ORDER","operation":"READ"}`, headers)

			got := header.Get(fiber.HeaderXRequestID)
			if code != http.StatusOK || (tc.given != "" && got != tc.given) || (tc.given == "" && len(got) != 36) {
				t.Errorf("POST /access/v1/check/resource with the id %q = %d with the id %q, want 200 and that id, or a UUID for none",
					tc.given, code, got)
			}
			if want := []string{got}; !slices.Equal(lines.seen, want) {
				t.Errorf("request ids of the lines of the log = %q, want %q", lines.seen, want)
			}
		})
	}
}

// TestPublic_CheckResource: the v1 route answers a bare boolean and the v2
// route {"decision": bool}, both as JSON, from the first result.
func TestPublic_CheckResource(t *testing.T) {
	app := newPublicApp(t)
	cases := []struct {
		name, path, body, want string
	}{
		{"v1 allowed", "/access/v1/check/resource?tenant_id=default", `{"type":"ORDER","operation":"READ","resource":{}}`, `true`},
		{"v1 denied", "/access/v1/check/resource", `{"type":"ORDER","operation":"DELETE"}`, `false`},
		{"v2 allowed", "/access/v2/check/resource?obligations=false", `{"type":"ORDER","operation":"READ"}`, `{"decision":true}`},
		{"v2 denied", "/access/v2/check/resource", `{"type":"ORDER","operation":"DELETE"}`, `{"decision":false}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body, contentType := call(t, app, http.MethodPost, tc.path, tc.body, admin)
			if code != 200 || body != tc.want || contentType != fiber.MIMEApplicationJSON {
				t.Errorf("POST %s = %d %s (%s), want 200 %s (%s)", tc.path, code, body, contentType, tc.want, fiber.MIMEApplicationJSON)
			}
		})
	}
}

// TestPublic_CheckResource_Refusals: a request the legacy API rejects is a
// 400 with the legacy message before any policy runs; a request without a token
// is a 401 with an empty body; and a GET reaches
// the handler like a POST, so its empty body is what is rejected.
func TestPublic_CheckResource_Refusals(t *testing.T) {
	app := newPublicApp(t)
	cases := []struct {
		name, method, body string
		headers            map[string]string
		status             int
		want               string
	}{
		{"an empty body", http.MethodPost, ``, admin, 400, `{"message":"bad request"}`},
		{"a missing type", http.MethodPost, `{"resource":{"id":"1"}}`, admin, 400, `{"message":"The request 'type' cannot be empty"}`},
		{"an empty operation", http.MethodPost, `{"type":"ORDER","operation":""}`, admin, 400, `{"message":"The request 'operation' cannot be empty"}`},
		{"no token", http.MethodPost, `{"type":"ORDER","operation":"READ"}`, nil, 401, ``},
		{"a GET without a body", http.MethodGet, ``, admin, 400, `{"message":"bad request"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body, _ := call(t, app, tc.method, "/access/v1/check/resource", tc.body, tc.headers)
			if code != tc.status || body != tc.want {
				t.Errorf("%s /access/v1/check/resource = %d %s, want %d %s", tc.method, code, body, tc.status, tc.want)
			}
		})
	}
}

// A body the route cannot read is refused for the rule it breaks, in the
// response and in the debug line, and neither quotes the body. A body that
// breaks more than one rule, or one that is not JSON, is refused with the
// message that lists every rule.
func TestPublic_CheckResource_AnUnreadableBodyIsRefusedForTheRuleItBreaks(t *testing.T) {
	cases := []struct {
		name, body, message, rule string
	}{
		{"a repeated key", `{"type":"PARITY_TYPE","type":"PARITY_SECRET","operation":"READ"}`,
			"The request body repeats a key within one JSON object", "repeats a key"},
		{"a lone surrogate escape", `{"type":"PARITY_TYPE","operation":"READ","resource":{"PARITY_SECRET":"\ud800"}}`,
			"The request body is not valid UTF-8, or it holds a ", "unpaired surrogate"},
		{"invalid UTF-8", "{\"type\":\"PARITY_TYPE\",\"operation\":\"READ\",\"resource\":\"PARITY_SECRET\xff\"}",
			"The request body is not valid UTF-8", "not valid UTF-8"},
		{"a repeated key and invalid UTF-8", "{\"type\":\"PARITY_TYPE\",\"type\":\"PARITY_SECRET\xff\"}",
			"The request body cannot be read", "cannot be read"},
		{"a truncated body", `{"type":"PARITY_TYPE","operation":"READ","resource":"PARITY_SECRET"`,
			"The request body cannot be read", "cannot be read"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reported := &levels{}
			app := newPublicAppWithLog(t, reported)
			code, body, _ := callUndeclared(t, app, http.MethodPost, "/access/v1/check/resource", tc.body, admin)
			if code != http.StatusBadRequest || !strings.HasPrefix(body, `{"message":"`+tc.message) {
				t.Errorf("POST /access/v1/check/resource = %d %s, want 400 with a message that starts with %q",
					code, body, tc.message)
			}
			var rejected []string
			for _, line := range reported.at("debug") {
				if strings.Contains(line, "rejected") {
					rejected = append(rejected, line)
				}
			}
			if len(rejected) != 1 || !strings.Contains(rejected[0], tc.rule) {
				t.Errorf("POST /access/v1/check/resource logged at debug %q, want one rejected line that names %q",
					reported.at("debug"), tc.rule)
			}
			for _, quoted := range append(rejected, body) {
				if strings.Contains(quoted, "PARITY_SECRET") {
					t.Errorf("POST /access/v1/check/resource reported %q, which quotes the body", quoted)
				}
			}
		})
	}
}

// TestPublic_Bulk: the bulk route lists the allowed ids and the
// bulk/operations routes group them by operation.
func TestPublic_Bulk(t *testing.T) {
	app := newPublicApp(t)
	cases := []struct {
		name, path, body string
		headers          map[string]string
		status           int
		want             string
	}{
		{"bulk lists the allowed ids", "/access/v1/check/resource/bulk?tenant_id=default",
			`[{"id":"a","type":"ORDER","operation":"READ"},{"id":"b","type":"ORDER","operation":"DELETE"},{"type":"ORDER","operation":"READ"}]`,
			admin, 200, `["a"]`},
		{"bulk refuses duplicate ids", "/access/v1/check/resource/bulk",
			`[{"id":"a","type":"ORDER","operation":"READ"},{"id":"a","type":"ORDER","operation":"READ"}]`,
			admin, 400, `{"message":"Duplicate resource id in bulk request: resource ids must be unique"}`},
		{"v1 bulk/operations groups by operation", "/access/v1/check/resource/bulk/operations",
			`[{"id":"a","type":"ORDER","operations":["READ","DELETE"]},{"id":"b","type":"ORDER","operations":["READ"]}]`,
			admin, 200, `{"DELETE":[],"READ":["a","b"]}`},
		{"v1 preview is the same route", "/preview/v1/check/resource/bulk/operations",
			`[{"id":"a","type":"ORDER","operations":["READ"]}]`, admin, 200, `{"READ":["a"]}`},
		{"v2 bulk/operations wraps the map", "/access/v2/check/resource/bulk/operations",
			`{"type":"ORDER","entries":[{"id":"a","operations":["READ","DELETE"]}]}`, admin, 200, `{"decision":{"DELETE":[],"READ":["a"]}}`},
		{"v2 preview is the same route", "/preview/v2/check/resource/bulk/operations",
			`{"type":"ORDER","entries":[{"id":"a","operations":["DELETE"]}]}`, admin, 200, `{"decision":{"DELETE":[]}}`},
		{"v1 refuses a request with a null operation", "/access/v1/check/resource/bulk/operations",
			`[{"id":"a","type":"ORDER","operations":[null,"READ"]},{"id":"b","type":"ORDER","operations":["READ"]}]`,
			admin, 400, `{"message":"bad request"}`},
		{"v2 refuses a request with a null operation", "/access/v2/check/resource/bulk/operations",
			`{"type":"ORDER","entries":[{"id":"a","operations":["READ",null]}]}`, admin, 400, `{"message":"bad request"}`},
		{"v1 lists an empty operation that allows nothing", "/access/v1/check/resource/bulk/operations",
			`[{"id":"a","type":"ORDER","operations":[""]}]`, admin, 200, `{"":[]}`},
		{"v2 lists an empty operation that allows nothing", "/access/v2/check/resource/bulk/operations",
			`{"type":"ORDER","entries":[{"id":"a","operations":[""]}]}`, admin, 200, `{"decision":{"":[]}}`},
		{"bulk refuses an item with an empty type", "/access/v1/check/resource/bulk",
			`[{"id":"a","type":"","operation":"READ"},{"id":"b","type":"ORDER","operation":"READ"}]`,
			admin, 400, `{"message":"The request 'type' cannot be empty"}`},
		{"v1 bulk/operations refuses an item without operations", "/access/v1/check/resource/bulk/operations",
			`[{"id":"a","type":"ORDER","operations":[]}]`, admin, 400, `{"message":"The request 'operations' cannot be empty"}`},
		{"a body the v1 route cannot parse", "/access/v1/check/resource/bulk/operations",
			`{"type":"ORDER"}`, admin, 400, `{"message":"bad request"}`},
		{"a body the v2 route cannot parse", "/access/v2/check/resource/bulk/operations",
			`[{"id":"a","type":"ORDER","operations":["READ"]}]`, admin, 400, `{"message":"bad request"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body, _ := call(t, app, http.MethodPost, tc.path, tc.body, tc.headers)
			if code != tc.status || body != tc.want {
				t.Errorf("POST %s = %d %s, want %d %s", tc.path, code, body, tc.status, tc.want)
			}
		})
	}
}

// resourceTypeMissing is the body that refuses a filter request without a
// resourceType.
const resourceTypeMissing = `{"message":"The resourceType query parameter is missing. ` +
	`Send the type of the resources to filter, as in ?resourceType=ORDER."}`

// TestPublic_Filter: the filter routes read the query, not the body, and
// answer the legacy filter shape with the policy's predicates, a dialect
// the policy gives none as null.
func TestPublic_Filter(t *testing.T) {
	app := newPublicApp(t)
	const useFilter = `{"calculationResult":"USE_FILTER_CONDITION","filterCondition":null,"mongodbFilterCondition":null,"rsqlFilterCondition":"type==ORDER","sqlFilterCondition":null,"customFilterCondition":null}`
	const denied = `{"calculationResult":"DENY","filterCondition":null,"mongodbFilterCondition":null,"rsqlFilterCondition":null,"sqlFilterCondition":null,"customFilterCondition":null}`
	cases := []struct {
		name, path, body string
		status           int
		want             string
	}{
		{"v1 with an operation", "/access/v1/check/filter?resourceType=ORDER&operation=READ&tenant_id=default", "", 200, useFilter},
		{"v2 is the same shape", "/access/v2/check/filter?resourceType=ORDER&operation=READ", "", 200, useFilter},
		{"a denied operation", "/access/v1/check/filter?resourceType=ORDER&operation=DELETE", "", 200, denied},
		{"the last resourceType wins", "/access/v1/check/filter?resourceType=DOC&resourceType=ORDER&operation=READ", "", 200, useFilter},
		{"a body is ignored", "/access/v1/check/filter?resourceType=ORDER&operation=READ", `{"type":"DOC","operation":"DELETE"}`, 200, useFilter},
		{"v1 without a resourceType is refused", "/access/v1/check/filter?operation=READ", "", 400, resourceTypeMissing},
		{"v2 without a resourceType is refused", "/access/v2/check/filter?operation=READ", "", 400, resourceTypeMissing},
		{"a resourceType without an equals sign is denied", "/access/v1/check/filter?resourceType&operation=READ", "", 200, denied},
		{"an empty resourceType is denied", "/access/v2/check/filter?resourceType=&operation=READ", "", 200, denied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body, _ := call(t, app, http.MethodPost, tc.path, tc.body, admin)
			if code != tc.status || body != tc.want {
				t.Errorf("POST %s = %d %s, want %d %s", tc.path, code, body, tc.status, tc.want)
			}
		})
	}
}

func TestPublicFilter_AResourceTypeInAnotherCaseIsMissing(t *testing.T) {
	const path = "/access/v1/check/filter?resourcetype=ORDER&operation=READ"
	code, body, _ := callUndeclared(t, newPublicApp(t), http.MethodPost, path, "", admin)
	if code != http.StatusBadRequest || body != resourceTypeMissing {
		t.Errorf("POST %s = %d %s, want 400 %s", path, code, body, resourceTypeMissing)
	}
}

func TestPublicFilter_WritesMarkupCharactersAsTheyAre(t *testing.T) {
	const sets = `{"policySets": [{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "default",
		"target": "resourceType == 'ORDER'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "default", "rules": [{"ruleId": "r", "target": "operation == 'READ'", "effect": "ALLOW",
				"tenantId": "default", "rsqlPredicate": "n<5", "sqlPredicate": "n>5 & m",
				"mongodbPredicate": "{n: '<&>'}"}]}]}]}`
	app := newPublicAppOver(t, parityTokens,
		Options{Snapshots: registry(t, sets), DefaultTenant: func() string { return "default" }})
	const want = `{"calculationResult":"USE_FILTER_CONDITION","filterCondition":null,` +
		`"mongodbFilterCondition":"{{n: '<&>'}}","rsqlFilterCondition":"n<5","sqlFilterCondition":"n>5 & m",` +
		`"customFilterCondition":null}`
	code, got, _ := call(t, app, http.MethodPost, "/access/v1/check/filter?resourceType=ORDER&operation=READ", "", admin)
	if code != 200 || got != want {
		t.Errorf("check/filter = %d %s, want 200 %s", code, got, want)
	}
}

// TestPublic_Surface: the check routes, /api-version, and /health answer as
// Envoy answered them, and every other path, /access/v1/authorize and
// /internal/v1/decision-logs included, is 404 {"message":"not found"}.
func TestPublic_Surface(t *testing.T) {
	app := newPublicApp(t)
	authorize := `{"input":{"subject":"Bearer u1","resources":[{"resourceType":"ORDER","operation":"READ"}]}}`
	cases := []struct {
		name, method, path, body string
		status                   int
		want                     string
	}{
		{"an unknown path", http.MethodGet, "/unknown/endpoint", "", 404, `{"message":"not found"}`},
		{"POST /access/v1/authorize", http.MethodPost, "/access/v1/authorize", authorize, 404, `{"message":"not found"}`},
		{"a check route with a trailing slash", http.MethodPost, "/access/v1/check/resource/", `{"type":"ORDER","operation":"READ"}`, 404, `{"message":"not found"}`},
		{"a mistyped check route", http.MethodPost, "/access/v1/check/resourc", `{"type":"ORDER","operation":"READ"}`, 404, `{"message":"not found"}`},
		{"api-version by GET", http.MethodGet, "/api-version", "", 200, LegacyAPIVersion},
		{"api-version by POST", http.MethodPost, "/api-version", "", 200, LegacyAPIVersion},
		{"GET /internal/v1/decision-logs", http.MethodGet, "/internal/v1/decision-logs", "", 404, `{"message":"not found"}`},
		{"POST /internal/v1/decision-logs", http.MethodPost, "/internal/v1/decision-logs", "", 404, `{"message":"not found"}`},
		{"health by GET without a pap-client", http.MethodGet, "/health", "", 200, `{"status":"healthy"}`},
		{"health by POST without a pap-client", http.MethodPost, "/health", "", 405, `{"message":"method not allowed"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body, _ := call(t, app, tc.method, tc.path, tc.body, nil)
			if code != tc.status || body != tc.want {
				t.Errorf("%s %s = %d %s, want %d %s", tc.method, tc.path, code, body, tc.status, tc.want)
			}
		})
	}
}

// TestPublic_CheckRoutesIgnoreExplain: a check route reads no query
// parameter beyond the ones its request shape names, so ?explain=full gets
// the same answer as the plain request.
func TestPublic_CheckRoutesIgnoreExplain(t *testing.T) {
	app := newPublicApp(t)
	body := `{"type":"ORDER","operation":"READ"}`
	for _, path := range []string{"/access/v1/check/resource", "/access/v1/check/resource?explain=full"} {
		if code, got, _ := callUndeclared(t, app, http.MethodPost, path, body, admin); code != 200 || got != "true" {
			t.Errorf("POST %s = %d %s, want 200 true", path, code, got)
		}
	}
}

// TestPublic_HealthCountsTheTenantsWithoutNamingThem: the public /health
// gives the status and the tenant counts, whether or not the service is ready,
// and no tenant, set, PIP, or reason, which the internal /health gives to the
// operator.
func TestPublic_HealthCountsTheTenantsWithoutNamingThem(t *testing.T) {
	snapshots := &snapshot.Health{Tenants: []snapshot.TenantHealth{
		{Tenant: "PARITY_TENANT_A", Ready: true, Failures: []snapshot.Failure{{Set: "PARITY_SET", Reason: "PARITY_REASON"}}},
		{Tenant: "PARITY_TENANT_B", Ready: true, Rejected: &snapshot.Rejection{Stage: "compile", Reason: "PARITY_REFUSAL"}},
		{Tenant: "PARITY_TENANT_C", Rejected: &snapshot.Rejection{Stage: "export", Reason: "PARITY_REFUSAL"}},
	}}
	counts := `"tenants":3,"served":2,"rejected":2,"failing":1}`
	cases := []struct {
		name   string
		report Report
		want   string
	}{
		{"ready", Report{Snapshots: snapshots}, `{"status":"healthy",` + counts},
		{"not ready", Report{Unready: []string{"PARITY_CONDITION"}, Snapshots: snapshots}, `{"status":"healthy",` + counts},
		{"without a registry", Report{Unready: []string{"PARITY_CONDITION"}}, `{"status":"healthy"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := newPublicAppOver(t, parityTokens, Options{Health: func() Report { return tc.report }})

			code, body, _ := call(t, app, http.MethodGet, "/health", "", nil)

			if code != 200 || body != tc.want {
				t.Errorf("public GET /health = %d %s, want 200 %s", code, body, tc.want)
			}
		})
	}
}

// userIDRefused is the body that refuses a request with a userId.
const userIDRefused = `{"message":"The userId query parameter is not supported yet. ` +
	`To get the decision for another user, send that user's token in the Incoming-Token header."}`

func TestPublic_EveryCheckRouteRefusesAUserID(t *testing.T) {
	const one = `{"type":"ORDER","operation":"READ"}`
	const v1ops = `[{"id":"a","type":"ORDER","operations":["READ"]}]`
	const v2ops = `{"type":"ORDER","entries":[{"id":"a","operations":["READ"]}]}`
	cases := []struct{ name, path, body string }{
		{"v1 single", "/access/v1/check/resource", one},
		{"v1 bulk", "/access/v1/check/resource/bulk", `[{"id":"a","type":"ORDER","operation":"READ"}]`},
		{"v1 bulk operations", "/access/v1/check/resource/bulk/operations", v1ops},
		{"v1 bulk operations without an operation", "/access/v1/check/resource/bulk/operations", `[]`},
		{"v1 preview bulk operations", "/preview/v1/check/resource/bulk/operations", v1ops},
		{"v1 filter", "/access/v1/check/filter?resourceType=ORDER", ""},
		{"v2 single", "/access/v2/check/resource", one},
		{"v2 bulk operations", "/access/v2/check/resource/bulk/operations", v2ops},
		{"v2 bulk operations without an operation", "/access/v2/check/resource/bulk/operations",
			`{"type":"ORDER","entries":[]}`},
		{"v2 preview bulk operations", "/preview/v2/check/resource/bulk/operations", v2ops},
		{"v2 filter", "/access/v2/check/filter?resourceType=ORDER", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reported := &levels{}
			app := newPublicAppWithLog(t, reported)
			path := tc.path + "?userId=u2"
			if strings.Contains(tc.path, "?") {
				path = tc.path + "&userId=u2"
			}
			code, body, contentType := call(t, app, http.MethodPost, path, tc.body, admin)
			if code != http.StatusBadRequest || body != userIDRefused || contentType != fiber.MIMEApplicationJSON {
				t.Errorf("POST %s = %d %s (%s), want 400 %s (%s)",
					path, code, body, contentType, userIDRefused, fiber.MIMEApplicationJSON)
			}
			for _, line := range reported.at("debug") {
				if strings.HasPrefix(line, "decision ") {
					t.Errorf("POST %s logged %q, want no decision", path, line)
				}
			}
		})
	}
}

func TestPublic_OnlyANonEmptyUserIDRefusesARequest(t *testing.T) {
	app := newPublicApp(t)
	cases := []struct {
		name, query string
		status      int
		want        string
	}{
		{"absent", "", 200, `true`},
		{"empty", "?userId=", 200, `true`},
		{"empty twice", "?userId=&userId=", 200, `true`},
		{"a value", "?userId=u2", 400, userIDRefused},
		{"a value after an empty one", "?userId=&userId=u2", 400, userIDRefused},
		{"a value before an empty one", "?userId=u2&userId=", 400, userIDRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := "/access/v1/check/resource" + tc.query
			code, body, _ := call(t, app, http.MethodPost, path, `{"type":"ORDER","operation":"READ"}`, admin)
			if code != tc.status || body != tc.want {
				t.Errorf("POST %s = %d %s, want %d %s", path, code, body, tc.status, tc.want)
			}
		})
	}
	t.Run("a name in another case", func(t *testing.T) {
		const path = "/access/v1/check/resource?userid=u2"
		code, body, _ := callUndeclared(t, app, http.MethodPost, path, `{"type":"ORDER","operation":"READ"}`, admin)
		if code != 200 || body != `true` {
			t.Errorf("POST %s = %d %s, want 200 true", path, code, body)
		}
	})
}

func TestPublic_AFaultOfTheRequestIsReportedBeforeItsUserID(t *testing.T) {
	app := newPublicApp(t)
	for _, tc := range []struct{ name, path, body, want string }{
		{"a truncated body", "/access/v1/check/resource?userId=u2", `{"type":`, `{"message":"The request body cannot be read`},
		{"a bulk item without operations", "/access/v1/check/resource/bulk/operations?userId=u2",
			`[{"id":"a","type":"ORDER","operations":[]}]`, `{"message":"The request 'operations' cannot be empty"}`},
		{"a filter without a resourceType", "/access/v1/check/filter?userId=u2", "", resourceTypeMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body, _ := call(t, app, http.MethodPost, tc.path, tc.body, admin)
			if code != http.StatusBadRequest || !strings.HasPrefix(body, tc.want) {
				t.Errorf("POST %s %s = %d %s, want 400 and a body that starts with %s", tc.path, tc.body, code, body, tc.want)
			}
		})
	}
}

// checkInput is what a request to a check route adds to its path: the query,
// without the question mark, and the body.
type checkInput struct{ params, body string }

// wellFormed holds, for each check route, a request that the agent decides.
var wellFormed = map[string]checkInput{
	"/access/v1/check/resource":                  {body: `{"type":"ORDER","operation":"READ"}`},
	"/access/v2/check/resource":                  {body: `{"type":"ORDER","operation":"READ"}`},
	"/access/v1/check/resource/bulk":             {body: `[{"id":"a","type":"ORDER","operation":"READ"}]`},
	"/access/v1/check/resource/bulk/operations":  {body: `[{"id":"a","type":"ORDER","operations":["READ"]}]`},
	"/preview/v1/check/resource/bulk/operations": {body: `[{"id":"a","type":"ORDER","operations":["READ"]}]`},
	"/access/v2/check/resource/bulk/operations":  {body: `{"type":"ORDER","entries":[{"id":"a","operations":["READ"]}]}`},
	"/preview/v2/check/resource/bulk/operations": {body: `{"type":"ORDER","entries":[{"id":"a","operations":["READ"]}]}`},
	"/access/v1/check/filter":                    {params: "resourceType=ORDER"},
	"/access/v2/check/filter":                    {params: "resourceType=ORDER"},
}

// The routes come from the registration, so a new check route fails here until
// it has a request in wellFormed.
func TestPublic_AMalformedRequestIsRefusedRightAfterTheTokenInAuthorization(t *testing.T) {
	withoutToken := map[string]bool{"/": true, "/api-version": true, "/health": true}
	type request struct {
		name string
		checkInput
		refusal string // the start of the body of the 400, "" for a well-formed request
	}
	senders := []struct {
		name, authorization, incoming, defaultTenant string
		wellFormed                                   int
		// refusedFirst is set where the answer does not depend on the request.
		refusedFirst bool
	}{
		{"no token", "", "", "default", 401, true},
		{"an expired token", "expired", "", "default", 401, true},
		{"a token with roles that are not a list", "odd-roles", "", "default", 401, true},
		{"a token whose keys are not available", "keyless", "", "default", 503, true},
		{"an Incoming-Token whose keys are not available", "m2m", "keyless", "default", 503, false},
		{"an expired Incoming-Token", "m2m", "expired", "default", 200, false},
		{"an Incoming-Token with roles that are not a list", "m2m", "odd-roles", "default", 200, false},
		{"a caller of another tenant", "of-b", "", "default", 403, false},
		{"a default tenant without an ID", "m2m", "u1", "", 503, false},
		{"a request that is decided", "m2m", "u1", "default", 200, false},
	}
	for _, sender := range senders {
		app := publicApp(keylessVerifier{parityTokens.sign(t)}, Options{
			Snapshots:     registry(t, publicSets),
			DefaultTenant: func() string { return sender.defaultTenant },
		})
		headers := map[string]string{}
		if sender.authorization != "" {
			headers["Authorization"] = "Bearer " + sender.authorization
		}
		if sender.incoming != "" {
			headers["Incoming-Token"] = "Bearer " + sender.incoming
		}
		paths := map[string]bool{}
		for _, r := range app.GetRoutes(true) {
			if !withoutToken[r.Path] {
				paths[r.Path] = true
			}
		}
		for path := range paths {
			good, ok := wellFormed[path]
			if !ok {
				t.Errorf("no well-formed request for the route %s", path)
				continue
			}
			requests := []request{
				{"well-formed", good, ""},
				{"a userId", checkInput{good.params + "&userId=u2", good.body}, userIDRefused},
			}
			if good.body == "" {
				requests = append(requests, request{"no resourceType", checkInput{"operation=READ", ""}, resourceTypeMissing})
			} else {
				requests = append(requests, request{"a body that does not parse", checkInput{"", `{"type":`}, `{"message":`})
			}
			for _, req := range requests {
				t.Run(sender.name+path+"/"+req.name, func(t *testing.T) {
					want := sender.wellFormed
					if req.refusal != "" && !sender.refusedFirst {
						want = 400
					}
					code, body, _ := call(t, app, http.MethodPost, path+"?"+req.params, req.body, headers)
					if code != want {
						t.Errorf("POST %s?%s %s = %d %s, want %d", path, req.params, req.body, code, body, want)
					}
					if code == 400 && !strings.HasPrefix(body, req.refusal) {
						t.Errorf("POST %s?%s %s = 400 %s, want a body that starts with %s", path, req.params, req.body, body, req.refusal)
					}
					if (code == 401 || code == 403 || code == 503) && body != "" {
						t.Errorf("POST %s?%s %s = %d %s, want no body", path, req.params, req.body, code, body)
					}
				})
			}
		}
	}
}
