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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/logline"
)

// newApp builds the internal surface.
func newApp(t *testing.T, health func() Report) *fiber.App {
	t.Helper()
	app := fiber.New(fiber.Config{Immutable: true, DisableStartupMessage: true})
	Register(app, Options{Health: health})
	return app
}

// pullServer registers both surfaces with pullNow as [Options.PullNow] and
// returns the internal one and the public one.
func pullServer(t *testing.T, pullNow func(context.Context) error) (internal, public *fiber.App) {
	t.Helper()
	internal = fiber.New(fiber.Config{Immutable: true, DisableStartupMessage: true})
	public = fiber.New(fiber.Config{Immutable: true, DisableStartupMessage: true})
	Register(internal, Options{PullNow: pullNow}).RegisterPublic(public, parityTokens.sign(t))
	return internal, public
}

// checkAs sends one READ of an ORDER to /access/v1/check/resource with an
// admission token and the subject token "Bearer <subject>", plus headers.
func checkAs(t *testing.T, app *fiber.App, subject string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	all := map[string]string{"Authorization": "Bearer m2m", "Incoming-Token": "Bearer " + subject}
	for k, v := range headers {
		all[k] = v
	}
	return do(t, app, http.MethodPost, "/access/v1/check/resource", `{"type":"ORDER","operation":"READ"}`, all)
}

func do(t *testing.T, app *fiber.App, method, path, body string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := app.Test(req, 5000)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	checkAgainstSpec(t, app, req, resp.StatusCode)
	raw, _ := io.ReadAll(resp.Body)
	var parsed map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &parsed)
	}
	return resp.StatusCode, parsed, string(raw)
}

func TestReady_NamesEachConditionTheServiceWaitsFor(t *testing.T) {
	const ready = `{"status":"ready"}`
	for _, tc := range []struct {
		name   string
		health func() Report
		status int
		want   string
	}{
		{"no report", nil, 200, ready},
		{"nothing left to wait for", func() Report { return Report{} }, 200, ready},
		{"one condition", func() Report { return Report{Unready: []string{"policies not loaded yet"}} }, 503,
			`{"message":"policies not loaded yet","details":{}}`},
		{"two conditions and the state of a tenant", func() Report {
			return Report{Unready: []string{"no key of a", "no policies of b"},
				Snapshots: &snapshot.Health{Tenants: []snapshot.TenantHealth{{Tenant: "b"}}}}
		}, 503, `{"message":"no key of a; no policies of b","details":{"snapshots":{"tenants":[{"tenant":"b","ready":false}]}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, raw := do(t, newApp(t, tc.health), http.MethodGet, "/ready", "", nil)
			if code != tc.status || raw != tc.want {
				t.Errorf("GET /ready = %d %s, want %d %s", code, raw, tc.status, tc.want)
			}
		})
	}
}

// A restart brings neither a key nor a policy source back, so a service that
// waits for one is alive.
func TestHealth_StaysHealthyWhileTheServiceIsNotReady(t *testing.T) {
	for _, tc := range []struct {
		name   string
		health func() Report
		want   string
	}{
		{"no report", nil, `{"status":"healthy"}`},
		{"not ready", func() Report {
			return Report{Unready: []string{"no key of a"},
				Snapshots: &snapshot.Health{Tenants: []snapshot.TenantHealth{{Tenant: "b"}}}}
		}, `{"status":"healthy","snapshots":{"tenants":[{"tenant":"b","ready":false}]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, raw := do(t, newApp(t, tc.health), http.MethodGet, "/health", "", nil)
			if code != 200 || raw != tc.want {
				t.Errorf("GET /health = %d %s, want 200 %s", code, raw, tc.want)
			}
		})
	}
}

// TestAPIVersion_LegacyBody: the body is the legacy JSON, byte for byte,
// with integer versions.
func TestAPIVersion_LegacyBody(t *testing.T) {
	app := newApp(t, nil)
	code, body, raw := do(t, app, http.MethodGet, "/api-version", "", nil)
	if code != 200 || raw != LegacyAPIVersion {
		t.Fatalf("api-version: %d %s", code, raw)
	}
	specs := body["specs"].([]any)
	if first := specs[0].(map[string]any); first["specRootUrl"] != "/access" || first["major"] != float64(3) {
		t.Fatalf("first spec = %v", first)
	}
}

// TestRegister_ServesNoDecision: the internal surface has no decision route,
// so a decision request there is 404 like any path it does not serve.
func TestRegister_ServesNoDecision(t *testing.T) {
	app := newApp(t, nil)
	for _, path := range []string{"/access/v1/authorize", "/access/v1/check/resource", "/v1/data/authorize"} {
		if code, _, raw := do(t, app, http.MethodPost, path, `{"input": {}}`, nil); code != 404 {
			t.Errorf("POST %s on the internal surface = %d %s, want 404", path, code, raw)
		}
	}
}

// escaping is to behind the logger that the agent gives the server.
func escaping(to Logger) Logger {
	return logline.New(struct {
		Logger
		logline.Lines
	}{Logger: to})
}

// levels keeps the level of every line, for a test whose subject is what the
// request path reports rather than what it answers.
type levels struct{ lines []string }

func (l *levels) record(level, format string, args ...any) {
	l.lines = append(l.lines, level+": "+fmt.Sprintf(format, args...))
}

func (l *levels) DebugC(_ context.Context, format string, args ...any) {
	l.record("debug", format, args...)
}
func (l *levels) WarnC(_ context.Context, format string, args ...any) {
	l.record("warn", format, args...)
}
func (l *levels) ErrorC(_ context.Context, format string, args ...any) {
	l.record("error", format, args...)
}

// at returns the lines reported at one level.
func (l *levels) at(level string) []string {
	var out []string
	for _, line := range l.lines {
		if strings.HasPrefix(line, level+": ") {
			out = append(out, line)
		}
	}
	return out
}

// TestDecide_ReportsTheDecisionAtDebug: the decision is the line a policy
// author asks for, and it names the document and the tenant. It is debug
// because every request writes one, and it does not carry the input, which
// holds the claims of the subject.
func TestDecide_ReportsTheDecisionAtDebug(t *testing.T) {
	reported := &levels{}
	app := newPublicAppWithLog(t, reported)

	if code, _, raw := checkAs(t, app, "u1", nil); code != 200 {
		t.Fatalf("POST /access/v1/check/resource = %d %s, want 200", code, raw)
	}
	debug := reported.at("debug")
	if len(debug) != 1 {
		t.Fatalf("one decision reported %v, want one debug line", reported.lines)
	}
	if !strings.Contains(debug[0], "path=authorize") || !strings.Contains(debug[0], "tenant=default") {
		t.Errorf("the decision reported %q, want the path authorize and tenant=default", debug[0])
	}
	if strings.Contains(debug[0], "u1") {
		t.Errorf("the decision reported %q, which carries the input", debug[0])
	}
}

// TestRegister_APanicAnswers500: a handler that panics answers its request
// with 500, on the internal and the public surface, each counted under its
// surface, and the next request is answered.
func TestRegister_APanicAnswers500(t *testing.T) {
	reported := &levels{}
	internal := fiber.New(fiber.Config{DisableStartupMessage: true})
	srv := Register(internal, Options{Log: reported, Health: func() Report { panic("health exploded") }})
	public := fiber.New(fiber.Config{DisableStartupMessage: true})
	srv.RegisterPublic(public, parityTokens.sign(t))

	for _, app := range []struct {
		name string
		app  *fiber.App
	}{{"internal", internal}, {"public", public}} {
		t.Run(app.name, func(t *testing.T) {
			for i := range 2 {
				code, body, _ := call(t, app.app, http.MethodGet, "/health", "", nil)
				if code != http.StatusInternalServerError || body != `{"code":"internal_error","message":"internal error"}` {
					t.Errorf("GET /health %d = %d %s, want 500 internal_error", i+1, code, body)
				}
			}
			if got := testutil.ToFloat64(srv.panics.WithLabelValues(app.name, "/health")); got != 2 {
				t.Errorf(`%s{surface=%q,route="/health"} = %v after 2 panics there, want 2`, panicsName, app.name, got)
			}
		})
	}
}

// Each panic is counted, while its stack is logged once for each place in
// the code that panics.
func TestRegister_APanicIsCountedAndItsStackLoggedOncePerSite(t *testing.T) {
	var elsewhere atomic.Bool
	reported := &levels{}
	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	srv := Register(app, Options{Log: escaping(reported), Health: func() Report {
		if elsewhere.Load() {
			panic("health exploded elsewhere")
		}
		panic("health exploded")
	}})

	for range 100 {
		if code, _, _ := call(t, app, http.MethodGet, "/health", "", nil); code != http.StatusInternalServerError {
			t.Fatalf("GET /health = %d, want 500", code)
		}
	}
	elsewhere.Store(true)
	call(t, app, http.MethodGet, "/health", "", nil)

	if got := testutil.ToFloat64(srv.panics.WithLabelValues("internal", "/health")); got != 101 {
		t.Errorf(`%s{surface="internal",route="/health"} = %v after 101 panics, want 101`, panicsName, got)
	}
	errs := reported.at("error")
	if len(errs) != 2 || !strings.Contains(errs[0], ": health exploded; ") || !strings.Contains(errs[1], ": health exploded elsewhere; ") {
		t.Fatalf("error lines %q, want one for each of the two panics", errs)
	}
	for _, e := range errs {
		if strings.Count(e, " [running]:\n") != 1 || !strings.Contains(e, "TestRegister_APanicIsCountedAndItsStackLoggedOncePerSite") {
			t.Errorf("error line %q, want the stack of the panic once, with its line breaks, through the function that panicked", e)
		}
	}
	debugs := reported.at("debug")
	if len(debugs) != 99 {
		t.Fatalf("%d debug lines, want 99, one for each repeated panic", len(debugs))
	}
	if strings.Contains(debugs[0], " [running]:") {
		t.Errorf("debug line %q, want no stack", debugs[0])
	}
}
