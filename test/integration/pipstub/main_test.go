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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func resetState() {
	routes = map[string]*pipRoute{}
	calls = newCallJournal(maxCalls)
	counters = map[string]int{}
	rules = nil
	ruleCounter = map[string]int{}
	compiledRe = map[string]*regexp.Regexp{}
}

func TestJsonPathGet(t *testing.T) {
	body := map[string]any{
		"requestAttributes": map[string]any{"resourceType": "Customer"},
		"ids":               []any{map[string]any{"id": "C1"}, map[string]any{"id": "C2"}},
	}
	cases := []struct {
		path string
		want any
		ok   bool
	}{
		{"$", body, true},
		{"$.requestAttributes.resourceType", "Customer", true},
		{"$.ids[0].id", "C1", true},
		{"$.ids[1].id", "C2", true},
		{"$.ids[9].id", nil, false},
		{"$.missing.x", nil, false},
	}
	for _, c := range cases {
		got, ok := jsonPathGet(body, c.path)
		if ok != c.ok {
			t.Fatalf("%s: ok=%v want %v", c.path, ok, c.ok)
		}
		if ok && !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%s: got %v want %v", c.path, got, c.want)
		}
	}
}

func TestRuleMatches_ContentMatching(t *testing.T) {
	m := stubMatch{
		Method:  "POST",
		Path:    "/api/v1/pip/allowed",
		Query:   map[string]string{"tenant": "100"},
		Headers: map[string]string{"X-Trace-Id": "*"},
		Body:    []bodyPredicate{{JsonPath: "$.requestAttributes.resourceType", Equals: "Customer"}},
	}
	match := callRecord{
		Method:  "POST",
		Path:    "/api/v1/pip/allowed",
		Query:   map[string][]string{"tenant": {"100"}},
		Headers: map[string]string{"x-trace-id": "abc"},
		Body:    map[string]any{"requestAttributes": map[string]any{"resourceType": "Customer"}},
	}
	if !ruleMatches(m, match) {
		t.Fatal("expected full match")
	}
	// wrong tenant
	bad := match
	bad.Query = map[string][]string{"tenant": {"999"}}
	if ruleMatches(m, bad) {
		t.Fatal("expected query mismatch to fail")
	}
	// missing header
	bad2 := match
	bad2.Headers = map[string]string{}
	if ruleMatches(m, bad2) {
		t.Fatal("expected missing header to fail")
	}
	// wrong body predicate
	bad3 := match
	bad3.Body = map[string]any{"requestAttributes": map[string]any{"resourceType": "Order"}}
	if ruleMatches(m, bad3) {
		t.Fatal("expected body predicate mismatch to fail")
	}
}

func TestHandlePIP_EchoRule(t *testing.T) {
	resetState()
	rules = []stubRule{{
		Name:    "echo",
		Match:   stubMatch{Path: "/api/v1/pip/echo"},
		Respond: &stubRespond{Status: 200, Echo: true},
	}}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/pip/echo?a=1", strings.NewReader(`{"k":"v"}`))
	req.Header.Set("X-Trace-Id", "t-1")
	rr := httptest.NewRecorder()
	handlePIP(rr, req)

	if rr.Code != 200 {
		t.Fatalf("status %d", rr.Code)
	}
	var echoed map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &echoed); err != nil {
		t.Fatalf("echo body: %v (%s)", err, rr.Body.String())
	}
	if echoed["method"] != "POST" || echoed["path"] != "/api/v1/pip/echo" {
		t.Fatalf("echo mismatch: %v", echoed)
	}
	body, _ := echoed["body"].(map[string]any)
	if body["k"] != "v" {
		t.Fatalf("echo body payload mismatch: %v", echoed["body"])
	}
	// the call was captured with full request content
	if got := calls.snapshot(); len(got) != 1 || got[0].BodyRaw != `{"k":"v"}` || got[0].Headers["x-trace-id"] != "t-1" {
		t.Fatalf("call capture mismatch: %+v", got)
	}
}

func TestHandlePIP_RuleThenLegacyFallback(t *testing.T) {
	resetState()
	// a rule for /rule only; legacy route for /legacy
	rules = []stubRule{{
		Name:    "r",
		Match:   stubMatch{Path: "/rule"},
		Respond: &stubRespond{Status: 200, JSON: map[string]any{"from": "rule"}},
	}}
	routes["/legacy"] = &pipRoute{Path: "/legacy", Responses: []pipResponse{{StatusCode: 200, Body: map[string]any{"from": "route"}}}}

	// /rule → rule engine
	rr := httptest.NewRecorder()
	handlePIP(rr, httptest.NewRequest(http.MethodGet, "/rule", nil))
	if !strings.Contains(rr.Body.String(), `"from":"rule"`) {
		t.Fatalf("expected rule response, got %s", rr.Body.String())
	}
	// /legacy → falls through to legacy path route
	rr2 := httptest.NewRecorder()
	handlePIP(rr2, httptest.NewRequest(http.MethodGet, "/legacy", nil))
	if !strings.Contains(rr2.Body.String(), `"from":"route"`) {
		t.Fatalf("expected legacy route response, got %s", rr2.Body.String())
	}
	// unknown → 404
	rr3 := httptest.NewRecorder()
	handlePIP(rr3, httptest.NewRequest(http.MethodGet, "/nope", nil))
	if rr3.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rr3.Code)
	}
}

func TestLoadRuleConfigFile(t *testing.T) {
	resetState()
	loadRuleConfig("config/requestargs.responses.yaml")
	if len(rules) == 0 {
		t.Fatal("expected rules loaded from config/requestargs.responses.yaml")
	}
	byName := map[string]stubRule{}
	for _, r := range rules {
		byName[r.Name] = r
	}
	echo, ok := byName["echo-parity"]
	if !ok || echo.Respond == nil || !echo.Respond.Echo {
		t.Fatalf("echo-parity rule missing or not echo: %+v", echo)
	}
	slow, ok := byName["slow-upstream"]
	if !ok || slow.Respond == nil || slow.Respond.DelayMs != 3000 {
		t.Fatalf("slow-upstream rule missing delayMs: %+v", slow)
	}
	flaky, ok := byName["flaky-then-ok"]
	if !ok || len(flaky.RespondSequence) != 2 {
		t.Fatalf("flaky-then-ok sequence wrong: %+v", flaky)
	}
	allowed, ok := byName["allowed-ids-for-customer-read"]
	if !ok || len(allowed.Match.Body) != 1 || allowed.Match.Body[0].Equals != "Customer" {
		t.Fatalf("allowed rule body predicate wrong: %+v", allowed)
	}
}

func TestHandlePIP_RespondSequence(t *testing.T) {
	resetState()
	rules = []stubRule{{
		Name:  "flaky",
		Match: stubMatch{Path: "/flaky"},
		RespondSequence: []stubRespond{
			{Status: 503, JSON: map[string]any{"error": "warmup"}},
			{Status: 200, JSON: []any{"X1", "X2"}},
		},
	}}
	codes := []int{}
	for i := 0; i < 3; i++ {
		rr := httptest.NewRecorder()
		handlePIP(rr, httptest.NewRequest(http.MethodGet, "/flaky", nil))
		codes = append(codes, rr.Code)
	}
	// 503, then 200, then clamps to last (200)
	if !reflect.DeepEqual(codes, []int{503, 200, 200}) {
		t.Fatalf("sequence codes: %v", codes)
	}
}

// serve sends one request to handlePIP and returns its status and body.
func serve(method, target string) (int, string) {
	rr := httptest.NewRecorder()
	handlePIP(rr, httptest.NewRequest(method, target, nil))
	return rr.Code, strings.TrimSpace(rr.Body.String())
}

// The default route answers a path that has no route of its own or whose
// route has no responses, the routed path keeps its own answer, and a stub
// with no default route, or one with no responses, answers 404.
func TestHandlePIP_DefaultRouteAnswersUnroutedPaths(t *testing.T) {
	routed := []pipResponse{{StatusCode: 200, Body: map[string]any{"from": "route"}}}
	fallback := []pipResponse{{StatusCode: 200, Body: map[string]any{"from": "default"}}}
	cases := []struct {
		name, path       string
		routedResponses  []pipResponse
		defaultResponses []pipResponse // nil: no default route
		wantStatus       int
		wantBody         string
	}{
		{"an unrouted path gets the default answer", "/users/u-1", routed, fallback, 200, `{"from":"default"}`},
		{"a routed path keeps its own answer", "/routed", routed, fallback, 200, `{"from":"route"}`},
		{"a routed path with no responses gets the default answer", "/routed", []pipResponse{}, fallback, 200,
			`{"from":"default"}`},
		{"an unrouted path without a default route is 404", "/users/u-1", routed, nil, 404,
			`{"error":"no rule or route for /users/u-1"}`},
		{"an unrouted path with an empty default route is 404", "/users/u-1", routed, []pipResponse{}, 404,
			`{"error":"no rule or route for /users/u-1"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetState()
			routes["/routed"] = &pipRoute{Path: "/routed", Responses: tc.routedResponses}
			if tc.defaultResponses != nil {
				routes[defaultRoute] = &pipRoute{Path: defaultRoute, Responses: tc.defaultResponses}
			}
			status, body := serve(http.MethodGet, tc.path)
			if status != tc.wantStatus || body != tc.wantBody {
				t.Errorf("GET %s = %d %s, want %d %s", tc.path, status, body, tc.wantStatus, tc.wantBody)
			}
		})
	}
}

// A route that names a method answers another method 405, a method that
// differs in case included, and keeps its first response for the method it
// names; a route that names none answers every method.
func TestHandlePIP_ARouteWithAMethodAnswersOnlyThatMethod(t *testing.T) {
	resetState()
	config := `[{"path":"/ent/u1","method":"get","responses":[{"body":"first"},{"body":"second"}]},` +
		`{"path":"/any","responses":[{"body":"any"}]}]`
	rr := httptest.NewRecorder()
	handleConfigure(rr, httptest.NewRequest(http.MethodPut, "/pip-stub/configure", strings.NewReader(config)))
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /pip-stub/configure %s = %d %s, want 200", config, rr.Code, strings.TrimSpace(rr.Body.String()))
	}

	var got []string
	for _, req := range [][2]string{{http.MethodPost, "/ent/u1"}, {"get", "/ent/u1"}, {http.MethodGet, "/ent/u1"}, {http.MethodPost, "/any"}} {
		status, body := serve(req[0], req[1])
		got = append(got, fmt.Sprintf("%s %s = %d %s", req[0], req[1], status, body))
	}
	want := []string{
		`POST /ent/u1 = 405 {"error":"route /ent/u1 answers GET, not POST"}`,
		`get /ent/u1 = 405 {"error":"route /ent/u1 answers GET, not get"}`,
		`GET /ent/u1 = 200 "first"`,
		`POST /any = 200 "any"`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("answers =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The 404 body is JSON for a path that holds a quote once decoded.
func TestHandlePIP_UnroutedPathWithAQuoteGetsAJSONError(t *testing.T) {
	resetState()
	status, body := serve(http.MethodGet, "/a%22b")
	var refusal struct{ Error string }
	decodeErr := json.Unmarshal([]byte(body), &refusal)
	if want := `no rule or route for /a"b`; status != http.StatusNotFound || decodeErr != nil || refusal.Error != want {
		t.Errorf("GET /a%%22b = %d %s (decode error %v), want 404 with error %q", status, body, decodeErr, want)
	}
}

// The default route serves its responses in sequence across every unrouted
// path, clamped to the last, as one route does for its own path.
func TestHandlePIP_DefaultRouteServesItsSequenceAcrossPaths(t *testing.T) {
	resetState()
	routes[defaultRoute] = &pipRoute{Path: defaultRoute, Responses: []pipResponse{{StatusCode: 503}, {StatusCode: 200}}}
	var got []int
	for _, path := range []string{"/a", "/b", "/a"} {
		status, _ := serve(http.MethodGet, path)
		got = append(got, status)
	}
	if want := []int{503, 200, 200}; !reflect.DeepEqual(got, want) {
		t.Errorf("statuses of /a, /b, /a = %v, want %v", got, want)
	}
}

// The call record keeps the request target as it arrived, while path holds it
// decoded and without the query.
func TestHandlePIP_RecordsTheRequestTargetAsSent(t *testing.T) {
	resetState()
	serve(http.MethodGet, "/users/a%2Fb%20c%3F?x=1")
	recorded := calls.snapshot()
	if len(recorded) != 1 {
		t.Fatalf("recorded %d calls, want 1", len(recorded))
	}
	got := recorded[0]
	if got.RequestURI != "/users/a%2Fb%20c%3F?x=1" || got.Path != "/users/a/b c?" {
		t.Errorf("requestUri %q, path %q, want %q and %q", got.RequestURI, got.Path, "/users/a%2Fb%20c%3F?x=1", "/users/a/b c?")
	}
}

// getCalls returns the paths that GET /pip-stub/calls lists and its
// Pip-Stub-Calls-Dropped header.
func getCalls(t *testing.T) (paths []string, dropped string) {
	t.Helper()
	rr := httptest.NewRecorder()
	handleCalls(rr, httptest.NewRequest(http.MethodGet, "/pip-stub/calls", nil))
	var recorded []callRecord
	if err := json.Unmarshal(rr.Body.Bytes(), &recorded); err != nil {
		t.Fatalf("decode /pip-stub/calls: %v", err)
	}
	for _, c := range recorded {
		paths = append(paths, c.Path)
	}
	return paths, rr.Header().Get(callsDroppedHeader)
}

// The journal keeps the latest requests up to its limit, oldest first, and
// the calls response counts the requests it dropped, so a caller can tell a
// complete list from a truncated one.
func TestHandleCalls_KeepsTheLatestCallsUpToTheLimit(t *testing.T) {
	cases := []struct {
		name        string
		sent        []string
		wantPaths   []string
		wantDropped string
	}{
		{"a journal at its limit keeps every call", []string{"/a", "/b", "/c"}, []string{"/a", "/b", "/c"}, "0"},
		{"a journal past its limit keeps the latest calls", []string{"/a", "/b", "/c", "/d", "/e"},
			[]string{"/c", "/d", "/e"}, "2"},
		{"a journal past twice its limit keeps the latest calls in order", []string{"/a", "/b", "/c", "/d", "/e", "/f", "/g"},
			[]string{"/e", "/f", "/g"}, "4"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetState()
			calls = newCallJournal(3)
			for _, path := range tc.sent {
				serve(http.MethodGet, path)
			}
			paths, dropped := getCalls(t)
			if !reflect.DeepEqual(paths, tc.wantPaths) || dropped != tc.wantDropped {
				t.Errorf("calls after %v = %v dropped %s, want %v dropped %s",
					tc.sent, paths, dropped, tc.wantPaths, tc.wantDropped)
			}
		})
	}
}

// A reset empties a full journal and its dropped count, and keeps the limit.
func TestHandleReset_EmptiesAFullJournal(t *testing.T) {
	resetState()
	calls = newCallJournal(2)
	for _, path := range []string{"/a", "/b", "/c", "/d", "/e"} {
		serve(http.MethodGet, path)
	}
	handleReset(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/pip-stub/reset", nil))
	for _, path := range []string{"/x", "/y", "/z"} {
		serve(http.MethodGet, path)
	}
	paths, dropped := getCalls(t)
	if want := []string{"/y", "/z"}; !reflect.DeepEqual(paths, want) || dropped != "1" {
		t.Errorf("calls after reset and /x, /y, /z = %v dropped %s, want %v dropped 1", paths, dropped, want)
	}
}

// A configured route answers each number in its body with the digits it was
// configured with, including a value that float64 cannot hold or holds only
// approximately.
func TestHandleConfigure_KeepsNumbersAsWritten(t *testing.T) {
	for _, number := range []string{"9007199254740993", "-9007199254740993", "1e400", "0.1", "1e3"} {
		t.Run(number, func(t *testing.T) {
			resetState()
			config := `[{"path":"/n","responses":[{"statusCode":200,"body":{"value":[` + number + `]}}]}]`
			rr := httptest.NewRecorder()
			handleConfigure(rr, httptest.NewRequest(http.MethodPut, "/pip-stub/configure", strings.NewReader(config)))
			if rr.Code != http.StatusOK {
				t.Fatalf("PUT /pip-stub/configure %s = %d %s, want 200", config, rr.Code, strings.TrimSpace(rr.Body.String()))
			}
			want := `{"value":[` + number + `]}`
			if status, body := serve(http.MethodGet, "/n"); status != http.StatusOK || body != want {
				t.Errorf("GET /n = %d %s, want 200 %s", status, body, want)
			}
		})
	}
}

// A header named twice in one route response, in different case, refuses the
// whole payload, including the routes before it.
func TestHandleConfigure_RefusesAHeaderNamedTwice(t *testing.T) {
	resetState()
	config := `[{"path":"/ok","responses":[{"headers":{"X-Result":"a","X-Other":"b"}}]},` +
		`{"path":"/\"dup\"","responses":[{"headers":{"X-Result":"a","x-result":"b"}}]}]`
	rr := httptest.NewRecorder()
	handleConfigure(rr, httptest.NewRequest(http.MethodPut, "/pip-stub/configure", strings.NewReader(config)))
	var refusal struct{ Error string }
	decodeErr := json.Unmarshal(rr.Body.Bytes(), &refusal)
	if want := `route /"dup" sets header X-Result more than once`; rr.Code != http.StatusBadRequest || decodeErr != nil || refusal.Error != want {
		t.Errorf("PUT /pip-stub/configure %s = %d %s (decode error %v), want 400 with error %q",
			config, rr.Code, strings.TrimSpace(rr.Body.String()), decodeErr, want)
	}
	if len(routes) != 0 {
		t.Errorf("routes after a refused configure = %v, want none", routes)
	}
}

// Distinct header names, in any case, configure the route.
func TestHandleConfigure_AcceptsDistinctHeaders(t *testing.T) {
	resetState()
	config := `[{"path":"/ok","responses":[{"headers":{"X-Result":"a","x-other":"b"}}]}]`
	rr := httptest.NewRecorder()
	handleConfigure(rr, httptest.NewRequest(http.MethodPut, "/pip-stub/configure", strings.NewReader(config)))
	if rr.Code != http.StatusOK {
		t.Errorf("PUT /pip-stub/configure %s = %d %s, want 200", config, rr.Code, strings.TrimSpace(rr.Body.String()))
	}
	if _, ok := routes["/ok"]; !ok {
		t.Errorf("routes after configure = %v, want /ok", routes)
	}
}

func TestHandleConfigure_RefusesAnInvalidNumber(t *testing.T) {
	resetState()
	config := `[{"path":"/n","responses":[{"statusCode":200,"body":{"value":[1e]}}]}]`
	rr := httptest.NewRecorder()
	handleConfigure(rr, httptest.NewRequest(http.MethodPut, "/pip-stub/configure", strings.NewReader(config)))
	if rr.Code != http.StatusBadRequest {
		t.Errorf("PUT /pip-stub/configure %s = %d %s, want 400", config, rr.Code, strings.TrimSpace(rr.Body.String()))
	}
	if route, ok := routes["/n"]; ok {
		t.Errorf("routes[\"/n\"] = %+v after a refused configure, want no route", route)
	}
}

// A route's headers are set on its response after Content-Type, so a route can
// send a redirect with Location and can replace Content-Type; a route without
// headers still sends application/json.
func TestHandlePIP_RouteSendsItsHeaders(t *testing.T) {
	cases := []struct {
		name        string
		response    pipResponse
		wantStatus  int
		wantHeaders map[string]string
	}{
		{"a redirect carries Location", pipResponse{StatusCode: 302, Body: []string{"x"},
			Headers: map[string]string{"Location": "/guard"}}, 302,
			map[string]string{"Location": "/guard", "Content-Type": "application/json"}},
		{"a header replaces Content-Type", pipResponse{StatusCode: 200, BodyRaw: "x",
			Headers: map[string]string{"Content-Type": "text/plain", "Content-Encoding": "identity"}}, 200,
			map[string]string{"Content-Type": "text/plain", "Content-Encoding": "identity"}},
		{"no headers keep application/json", pipResponse{StatusCode: 200, Body: []string{"x"}}, 200,
			map[string]string{"Content-Type": "application/json", "Location": ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetState()
			routes["/r"] = &pipRoute{Path: "/r", Responses: []pipResponse{tc.response}}
			rr := httptest.NewRecorder()
			handlePIP(rr, httptest.NewRequest(http.MethodPost, "/r", nil))
			if rr.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", rr.Code, tc.wantStatus)
			}
			for name, want := range tc.wantHeaders {
				if got := rr.Header().Get(name); got != want {
					t.Errorf("header %s = %q, want %q", name, got, want)
				}
			}
		})
	}
}

// A route with noBody sends an empty body, whatever body members it has, and a
// route with neither noBody nor a body sends the text null.
func TestHandlePIP_NoBodySendsNothing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response pipResponse
		want     string
	}{
		{"noBody", pipResponse{StatusCode: 302, NoBody: true, Body: []string{"x"}}, ""},
		{"noBody with bodyRaw", pipResponse{StatusCode: 302, NoBody: true, BodyRaw: "raw"}, ""},
		{"noBody with no body members", pipResponse{StatusCode: 302, NoBody: true}, ""},
		{"no body member", pipResponse{StatusCode: 302}, "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetState()
			routes["/r"] = &pipRoute{Path: "/r", Responses: []pipResponse{tc.response}}
			if _, body := serve(http.MethodPost, "/r"); body != tc.want {
				t.Errorf("body = %q, want %q", body, tc.want)
			}
		})
	}
}

// The probe on /pip-stub/health goes through the handler main serves and
// leaves the call journal empty.
func TestNewStub_HealthAnswers200WithoutRecordingTheCall(t *testing.T) {
	stub := newStub("")
	health := httptest.NewRecorder()
	stub.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/pip-stub/health", nil))
	if health.Code != http.StatusOK || health.Body.Len() != 0 {
		t.Errorf("GET /pip-stub/health = %d %q, want 200 with an empty body", health.Code, health.Body.String())
	}
	calls := httptest.NewRecorder()
	stub.ServeHTTP(calls, httptest.NewRequest(http.MethodGet, "/pip-stub/calls", nil))
	body, dropped := strings.TrimSpace(calls.Body.String()), calls.Header().Get(callsDroppedHeader)
	if calls.Code != http.StatusOK || body != "[]" || dropped != "0" {
		t.Errorf("GET /pip-stub/calls after the probe = %d %s, %s %q; want 200 [], %s \"0\"",
			calls.Code, body, callsDroppedHeader, dropped, callsDroppedHeader)
	}
}

// Only GET and HEAD on /pip-stub/health reach the probe handler; another
// method on that path is routed and recorded like any other request.
func TestNewStub_PostToHealthReachesTheRoutes(t *testing.T) {
	stub := newStub("")
	post := httptest.NewRecorder()
	stub.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/pip-stub/health", nil))
	if post.Code != http.StatusNotFound {
		t.Errorf("POST /pip-stub/health = %d %s, want 404 from a stub with no route for it",
			post.Code, strings.TrimSpace(post.Body.String()))
	}
	if paths, _ := getCalls(t); !reflect.DeepEqual(paths, []string{"/pip-stub/health"}) {
		t.Errorf("recorded calls after POST /pip-stub/health = %v, want [/pip-stub/health]", paths)
	}
}

// add reports the first record that drops an older one, once per journal, so
// handlePIP logs the overflow once between resets.
func TestCallJournal_AddReportsOnlyTheFirstDrop(t *testing.T) {
	journal := newCallJournal(1)
	var got []bool
	for _, path := range []string{"/a", "/b", "/c"} {
		got = append(got, journal.add(callRecord{Path: path}))
	}
	if want := []bool{false, true, false}; !reflect.DeepEqual(got, want) {
		t.Errorf("add(/a), add(/b), add(/c) on a journal of 1 = %v, want %v", got, want)
	}
}

func TestValuesEqual_MatchesOneTypeAndOneValue(t *testing.T) {
	var yamlDoc map[string]any
	if err := yaml.Unmarshal([]byte(`{n: 1, s: "true", b: true, o: {a: [1, x]}, z: null}`), &yamlDoc); err != nil {
		t.Fatal(err)
	}
	var jsonDoc map[string]any
	if err := json.Unmarshal([]byte(`{"n": 1, "s": "true", "b": true, "o": {"a": [1.0, "x"]}, "z": null}`), &jsonDoc); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		got, want any
		equal     bool
	}{
		{"a JSON number and a YAML int", jsonDoc["n"], yamlDoc["n"], true},
		{"a JSON number and a YAML int above MaxInt64", 18446744073709551615.0, uint64(18446744073709551615), true},
		{"two strings", jsonDoc["s"], yamlDoc["s"], true},
		{"two booleans", jsonDoc["b"], yamlDoc["b"], true},
		{"nested objects and lists", jsonDoc["o"], yamlDoc["o"], true},
		{"two nulls", jsonDoc["z"], yamlDoc["z"], true},
		{"the boolean true and the string true", jsonDoc["b"], yamlDoc["s"], false},
		{"the string true and the boolean true", jsonDoc["s"], yamlDoc["b"], false},
		{"a number and its text", jsonDoc["n"], "1", false},
		{"a text and the number", "1", yamlDoc["n"], false},
		{"null and the text null", jsonDoc["z"], "<nil>", false},
		{"lists of different lengths", []any{1.0}, []any{1, 2}, false},
		{"an object missing a member", map[string]any{"a": 1.0}, map[string]any{"b": 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := valuesEqual(tc.got, tc.want); got != tc.equal {
				t.Errorf("valuesEqual(%#v, %#v) = %v, want %v", tc.got, tc.want, got, tc.equal)
			}
		})
	}
}
