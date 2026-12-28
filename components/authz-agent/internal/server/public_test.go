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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/baseproviders"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/baseproviders/xrequestid"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/ctxhelper"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/ctxmanager"

	"authz-agent/components/authz-agent/internal/engine"
	"authz-agent/components/authz-agent/internal/snapshot"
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
	return newPublicAppOver(t, map[string]string{"internals.rego": admissionStub},
		Options{Log: log, Snapshots: registry(t, publicSets), DefaultTenant: func() string { return "default" }})
}

// registry is a snapshot registry loaded with the policy sets of sets and
// no PIPs.
func registry(t *testing.T, sets string) *snapshot.Registry {
	t.Helper()
	return registryWithPIPs(t, sets, `{"pips": []}`)
}

// registryWithPIPs is a snapshot registry loaded with the policy sets of
// sets and the PIP declarations of pips.
func registryWithPIPs(t *testing.T, sets, pips string) *snapshot.Registry {
	t.Helper()
	tab, err := regogen.DefaultTable()
	if err != nil {
		t.Fatal(err)
	}
	reg := snapshot.New(snapshot.Config{}, tab, quietLoader{})
	if _, err := reg.Load(context.Background(), []byte(sets), []byte(pips)); err != nil {
		t.Fatal(err)
	}
	return reg
}

// newPublicAppOver builds the public surface over modules, with
// data.users.admin set to root and the platform's context middleware ahead
// of the routes, as the platform's Fiber builder installs it in main.
func newPublicAppOver(t *testing.T, modules map[string]string, opts Options) *fiber.App {
	t.Helper()
	eng, err := engine.New(engine.Options{Modules: modules})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	if err := eng.Put(context.Background(), []string{"users"}, map[string]any{"admin": "root"}); err != nil {
		t.Fatal(err)
	}
	srv := Register(fiber.New(fiber.Config{Immutable: true, DisableStartupMessage: true}), eng, opts)
	app := fiber.New(fiber.Config{Immutable: true, StrictRouting: true, CaseSensitive: true, DisableStartupMessage: true})
	app.Use(platformContext)
	srv.RegisterPublic(app)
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

var admin = map[string]string{"Authorization": "Bearer m2m", "Incoming-Token": "Bearer admin"}

// contextIDs keeps the request id of the context every line was written
// under, which is the id the platform log format prints as request_id.
type contextIDs struct{ seen []string }

func (r *contextIDs) record(ctx context.Context) {
	if id, err := xrequestid.Of(ctx); err == nil {
		r.seen = append(r.seen, id.GetRequestId())
	}
}

func (r *contextIDs) DebugC(ctx context.Context, _ string, _ ...any) { r.record(ctx) }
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

// requestIDPolicy refuses every request with the id the policy read from
// the input as its message, so a test can read input.requestId from the
// response.
const requestIDPolicy = `package authorize_internals

import rego.v1

admission := {"authError": {"status": 403, "message": input.requestId}}
`

// TestPublic_TheRequestIdNamesTheRequestEverywhere: a policy reads the input
// and a log line reads the propagated context, so support holding one of two
// ids finds nothing under the other. A request that arrives without an
// X-Request-Id is given one, and the context built from that same absent
// header holds an id of its own, which the generated one replaces; a request
// that brings an id keeps it in all three places.
func TestPublic_TheRequestIdNamesTheRequestEverywhere(t *testing.T) {
	ctxmanager.Register(baseproviders.Get())
	for _, tc := range []struct{ name, given string }{
		{"no request id was sent", ""},
		{"the caller sent a request id", "id-from-the-caller"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := &contextIDs{}
			app := newPublicAppOver(t, map[string]string{"internals.rego": requestIDPolicy}, Options{Log: lines})

			resp := checkResourceWithID(t, app, tc.given)
			defer func() { _ = resp.Body.Close() }()

			read := idThePolicyRead(t, resp, tc.given)
			if got := resp.Header.Get(fiber.HeaderXRequestID); got != read {
				t.Errorf("the response carries request id %q, want %q, the one the policy read", got, read)
			}
			assertLinesCarry(t, lines, read)
		})
	}
}

// checkResourceWithID sends one legacy check, under the given request id when
// it is not empty, and fails the test unless requestIDPolicy refuses it.
func checkResourceWithID(t *testing.T, app *fiber.App, given string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/access/v1/check/resource",
		strings.NewReader(`{"type":"ORDER","operation":"READ"}`))
	req.Header.Set("Incoming-Token", "Bearer admin")
	if given != "" {
		req.Header.Set(fiber.HeaderXRequestID, given)
	}
	resp, err := app.Test(req, 5000)
	if err != nil {
		t.Fatalf("POST /access/v1/check/resource: %v", err)
	}
	checkAgainstSpec(t, app, req, resp.StatusCode)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /access/v1/check/resource = %d, want 403", resp.StatusCode)
	}
	return resp
}

// idThePolicyRead is the input.requestId the refusal carries: the id the
// caller gave, or a generated UUID when it gave none.
func idThePolicyRead(t *testing.T, resp *http.Response, given string) string {
	t.Helper()
	var refusal struct {
		Message string `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&refusal); err != nil {
		t.Fatalf("the refusal is not JSON: %v", err)
	}
	if given != "" && refusal.Message != given {
		t.Fatalf("the policy read request id %q, want %q, the one the caller sent", refusal.Message, given)
	}
	if given == "" && len(refusal.Message) != 36 {
		t.Fatalf("the policy read request id %q, want a generated UUID", refusal.Message)
	}
	return refusal.Message
}

// assertLinesCarry fails unless every line the request produced was written
// under want, and unless it produced any.
func assertLinesCarry(t *testing.T, lines *contextIDs, want string) {
	t.Helper()
	if len(lines.seen) == 0 {
		t.Fatal("no line was written under the request's context, so the id it carries cannot be checked")
	}
	for i, got := range lines.seen {
		if got != want {
			t.Errorf("line %d was written under request id %q, want %q, the one the policy read", i+1, got, want)
		}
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
// 400 with the legacy message before any policy runs; a request the policy
// refuses carries the authError's status and message; and a GET reaches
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
		{"no subject", http.MethodPost, `{"type":"ORDER","operation":"READ"}`, nil, 403, `{"message":"no subject"}`},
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
// bulk/operations routes group them by operation; a bulk/operations request
// without a single operation is answered without the policy, so it needs no
// token.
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
		{"v1 without an operation needs no token", "/access/v1/check/resource/bulk/operations",
			`[]`, nil, 200, `{}`},
		{"v2 without an operation needs no token", "/access/v2/check/resource/bulk/operations",
			`{"type":"ORDER","entries":[]}`, nil, 200, `{"decision":{}}`},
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
		{"a resourceType in another case is missing", "/access/v1/check/filter?resourcetype=ORDER&operation=READ", "", 400,
			resourceTypeMissing},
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

func TestPublicFilter_AMissingResourceTypeIsRefusedAfterTheAdmissionTokenOnly(t *testing.T) {
	const path = "/access/v1/check/filter?operation=READ"
	cases := []struct {
		name       string
		headers    map[string]string
		unresolved bool
		status     int
		want       string
	}{
		{"no token", nil, false, 403, `{"message":"no subject"}`},
		{"a caller of another tenant", map[string]string{"Incoming-Token": "Bearer of-b"}, false, 400, resourceTypeMissing},
		{"a refused subject token", map[string]string{"Incoming-Token": "Bearer expired"}, false, 400, resourceTypeMissing},
		{"a default tenant without an ID", admin, true, 400, resourceTypeMissing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := newPublicAppOver(t, map[string]string{"internals.rego": admissionStub}, Options{
				Snapshots:             registry(t, `{"policySets": []}`),
				DefaultTenant:         func() string { return "default" },
				DefaultTenantResolved: func() bool { return !tc.unresolved },
			})
			code, body, _ := call(t, app, http.MethodPost, path, "", tc.headers)
			if code != tc.status || body != tc.want {
				t.Errorf("POST %s = %d %s, want %d %s", path, code, body, tc.status, tc.want)
			}
		})
	}
}

func TestPublicFilter_WritesMarkupCharactersAsTheyAre(t *testing.T) {
	const sets = `{"policySets": [{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "default",
		"target": "resourceType == 'ORDER'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "default", "rules": [{"ruleId": "r", "target": "operation == 'READ'", "effect": "ALLOW",
				"tenantId": "default", "rsqlPredicate": "n<5", "sqlPredicate": "n>5 & m",
				"mongodbPredicate": "{n: '<&>'}"}]}]}]}`
	app := newPublicAppOver(t, map[string]string{"internals.rego": admissionStub},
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
	authorize := `{"input":{"subject":"Bearer admin","resources":[{"resourceType":"ORDER","operation":"READ"}]}}`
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

// TestPublic_HealthLeavesOutTheTenants: the public /health answers the
// verdict and counts the tenants, whose IDs and refusals are not for a
// caller of the check routes; the internal /health keeps them.
func TestPublic_HealthLeavesOutTheTenants(t *testing.T) {
	snapshots := &snapshot.Health{Tenants: []snapshot.TenantHealth{{Tenant: "PARITY_TENANT", Dropped: []string{"PARITY_SET"}}}}
	cases := []struct {
		name   string
		report Report
		public string
	}{
		{"healthy", Report{Healthy: true, Snapshots: snapshots}, `{"status":"healthy","tenants":1,"served":0,"rejected":0,"failing":0}`},
		{"unhealthy", Report{Message: "bootstrap threshold not met", Snapshots: snapshots}, `{"status":"unhealthy","tenants":1,"served":0,"rejected":0,"failing":0}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := engine.New(engine.Options{Modules: map[string]string{"internals.rego": admissionStub}})
			if err != nil {
				t.Fatalf("engine: %v", err)
			}
			internal := fiber.New(fiber.Config{DisableStartupMessage: true})
			srv := Register(internal, eng, Options{Health: func() Report { return tc.report }})
			public := fiber.New(fiber.Config{DisableStartupMessage: true})
			srv.RegisterPublic(public)

			if _, body, _ := call(t, public, http.MethodGet, "/health", "", nil); body != tc.public {
				t.Errorf("public GET /health = %s, want %s", body, tc.public)
			}
			if _, body, _ := call(t, internal, http.MethodGet, "/health", "", nil); !strings.Contains(body, "PARITY_TENANT") {
				t.Errorf("internal GET /health = %s, want the tenant PARITY_TENANT in it", body)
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
// gives the status and the tenant counts, healthy or not, and no tenant,
// set, PIP, or reason, which the internal /health gives to the operator.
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
		status int
		want   string
	}{
		{"healthy", Report{Healthy: true, Snapshots: snapshots}, 200, `{"status":"healthy",` + counts},
		{"unhealthy", Report{Message: "PARITY_MESSAGE", ConfigError: "PARITY_CONFIG", Snapshots: snapshots}, 503, `{"status":"unhealthy",` + counts},
		{"healthy without a registry", Report{Healthy: true}, 200, `{"status":"healthy"}`},
		{"unhealthy without a registry", Report{Message: "PARITY_MESSAGE"}, 503, `{"status":"unhealthy"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := newPublicAppOver(t, map[string]string{"internals.rego": admissionStub},
				Options{Health: func() Report { return tc.report }})

			code, body, _ := call(t, app, http.MethodGet, "/health", "", nil)

			if code != tc.status || body != tc.want {
				t.Errorf("GET /health = %d %s, want %d %s", code, body, tc.status, tc.want)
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
			code, body, contentType := callUndeclared(t, app, http.MethodPost, path, tc.body, admin)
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
		{"a name in another case", "?userid=u2", 200, `true`},
		{"a value", "?userId=u2", 400, userIDRefused},
		{"a value after an empty one", "?userId=&userId=u2", 400, userIDRefused},
		{"a value before an empty one", "?userId=u2&userId=", 400, userIDRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := "/access/v1/check/resource" + tc.query
			code, body, _ := callUndeclared(t, app, http.MethodPost, path, `{"type":"ORDER","operation":"READ"}`, admin)
			if code != tc.status || body != tc.want {
				t.Errorf("POST %s = %d %s, want %d %s", path, code, body, tc.status, tc.want)
			}
		})
	}
}

func TestPublic_TheCallerIsCheckedBeforeTheUserID(t *testing.T) {
	app := newPublicApp(t)
	const one = `{"type":"ORDER","operation":"READ"}`
	cases := []struct {
		name, path, body string
		headers          map[string]string
		status           int
		want             string
	}{
		{"no token, single", "/access/v1/check/resource", one, nil, 403, `{"message":"no subject"}`},
		{"no token, filter", "/access/v1/check/filter", "", nil, 403, `{"message":"no subject"}`},
		{"no token, bulk operations without an operation", "/access/v1/check/resource/bulk/operations", `[]`,
			nil, 403, `{"message":"no subject"}`},
		{"a caller of another tenant", "/access/v1/check/resource", one,
			map[string]string{"Incoming-Token": "Bearer of-b"}, 403, ""},
		{"a refused subject token", "/access/v1/check/resource", one,
			map[string]string{"Incoming-Token": "Bearer expired"}, 400, userIDRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path + "?userId=u2"
			code, body, _ := callUndeclared(t, app, http.MethodPost, path, tc.body, tc.headers)
			if code != tc.status || body != tc.want {
				t.Errorf("POST %s = %d %s, want %d %s", path, code, body, tc.status, tc.want)
			}
		})
	}
}
