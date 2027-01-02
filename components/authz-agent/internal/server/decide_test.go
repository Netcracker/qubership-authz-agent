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
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gofiber/fiber/v2"

	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/badrequest"
	"authz-agent/internal/token/verify"
)

type quietLoader struct{}

func (quietLoader) Infof(string, ...any) {}
func (quietLoader) Warnf(string, ...any) {}

// tenantSet is a set of tenant that allows the operation read on a doc
// where condition holds.
func tenantSet(tenant, condition string) string {
	return fmt.Sprintf(`{"policySetId": "s-%[1]s", "name": "s", "status": "ACTIVE", "tenantId": %[1]q,
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": %[1]q, "rules": [{"ruleId": "r", "target": "operation == 'read'",
				"condition": %[2]q, "effect": "ALLOW", "tenantId": %[1]q}]}]}`, tenant, condition)
}

// newDecideApp builds the public surface over a registry in which tenant a
// allows every read of a doc and tenant b none, with b the default tenant.
func newDecideApp(t *testing.T) *fiber.App {
	t.Helper()
	reg := registry(t, `{"policySets": [`+tenantSet("a", "true")+`,`+tenantSet("b", "false")+`]}`)
	return newPublicAppOver(t, parityTokens,
		Options{Snapshots: reg, DefaultTenant: func() string { return "b" }})
}

func TestTheDebugLineOfADecisionGivesTheOutcomeAndTheReasonOfADenial(t *testing.T) {
	const doc = `"resource": {"a": "secret-value"}`
	const noPolicy = `reason="no policy of the tenant allows the operation on the resource"`
	const failed = `reason="PIP resolution failed: subject.g"`
	reg := registry(t, `{"policySets": [`+tenantSet("a", "resource.a IS NOT NULL")+`,`+tenantSet("p", "subject.g == 'x'")+`,`+
		strings.Replace(tenantSet("f", "true"), `"effect"`, `"sqlPredicate": "`+strings.Repeat("x", 1<<20+1)+`", "effect"`, 1)+`,`+
		strings.Replace(tenantSet("q", "true"), `"effect"`, `"sqlPredicate": "a = ${subject.g}", "effect"`, 1)+`]}`)
	for _, tc := range []struct{ name, token, path, body, want string }{
		{"an allowed check", "u1", "/access/v1/check/resource?tenant_id=a", `{"type":"doc","operation":"read",` + doc + `}`,
			"tenant=a decisions=1 denied=0"},
		{"a check no policy allows", "u1", "/access/v1/check/resource?tenant_id=a", `{"type":"doc","operation":"write",` + doc + `}`,
			"tenant=a decisions=1 denied=1 " + noPolicy},
		{"a check that depends on a failed source", "u1", "/access/v1/check/resource?tenant_id=p", `{"type":"doc","operation":"read",` + doc + `}`,
			"tenant=p decisions=1 denied=1 " + failed},
		{"a v2 check", "u1", "/access/v2/check/resource?tenant_id=p", `{"type":"doc","operation":"read",` + doc + `}`,
			"tenant=p decisions=1 denied=1 " + failed},
		{"a bulk request with one denied item", "u1", "/access/v1/check/resource/bulk?tenant_id=a",
			`[{"type":"doc","operation":"read",` + doc + `},{"type":"doc","operation":"write",` + doc + `}]`,
			"tenant=a decisions=2 denied=1 " + noPolicy},
		{"a bulk/operations request with one denied operation", "u1", "/access/v1/check/resource/bulk/operations?tenant_id=a",
			`[{"type":"doc","operations":["read","write"],` + doc + `}]`,
			"tenant=a decisions=2 denied=1 " + noPolicy},
		{"a refused subject token", "expired", "/access/v1/check/resource?tenant_id=a", `{"type":"doc","operation":"read",` + doc + `}`,
			`tenant=a decisions=1 denied=1 reason="TOKEN_EXPIRED"`},
		{"a filter over its size limit", "u1", "/access/v1/check/filter?tenant_id=f&resourceType=doc&operation=read", "",
			`tenant=f result=DENY reason="the filter text exceeds 1 MiB (1048576 bytes)"`},
		{"a filter", "u1", "/access/v1/check/filter?tenant_id=a&resourceType=other&operation=read", "", "tenant=a result=DENY"},
		{"a filter with a refused subject token", "expired", "/access/v1/check/filter?tenant_id=a&resourceType=doc&operation=read", "",
			`tenant=a result=DENY reason="TOKEN_EXPIRED"`},
		{"a filter of a tenant without policies", "u1", "/access/v1/check/filter?tenant_id=x&resourceType=doc&operation=read", "",
			`tenant=x result=DENY reason="no policies are published for tenant x"`},
		{"a filter with roles the agent refuses", "odd-roles", "/access/v1/check/filter?tenant_id=a&resourceType=doc&operation=read", "",
			"tenant=a result=DENY " + `reason="TOKEN_ROLES_INVALID"`},
		{"a filter with roles the agent refuses and a tenant without policies", "odd-roles",
			"/access/v1/check/filter?tenant_id=x&resourceType=doc&operation=read", "", "tenant=x result=DENY " + `reason="TOKEN_ROLES_INVALID"`},
		{"a filter with a predicate that reads a failed source", "u1", "/access/v1/check/filter?tenant_id=q&resourceType=doc&operation=read", "",
			"tenant=q result=DENY " + failed},
		{"a filter with a condition that reads a failed source", "u1", "/access/v1/check/filter?tenant_id=p&resourceType=doc&operation=read", "",
			"tenant=p result=DENY " + failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reported := &levels{}
			app := newPublicAppOver(t, parityTokens, Options{Log: reported, Snapshots: reg})
			headers := map[string]string{"Authorization": "Bearer m2m", "Incoming-Token": "Bearer " + tc.token}
			method := http.MethodPost
			if tc.body == "" {
				method = http.MethodGet
			}

			_, got, _ := call(t, app, method, tc.path, tc.body, headers)

			// the line of a refused Incoming-Token comes before the decision
			lines := slices.DeleteFunc(reported.lines, func(l string) bool { return strings.HasPrefix(l, "debug: token refused ") })
			if want := []string{"debug: decision path=authorize " + tc.want}; !slices.Equal(lines, want) {
				t.Errorf("lines = %q, want %q", lines, want)
			}
			if strings.Contains(got, "reason") {
				t.Errorf("response = %s, want no reason", got)
			}
		})
	}
}

func TestTheDebugLineOfAServiceWithoutPoliciesGivesTheReason(t *testing.T) {
	const reason = `reason="no policies are published for tenant a"`
	for _, tc := range []struct{ method, path, body, want string }{
		{http.MethodPost, "/access/v1/check/resource?tenant_id=a", `{"type":"doc","operation":"read","resource":{}}`,
			"tenant=a decisions=1 denied=1 " + reason},
		{http.MethodGet, "/access/v1/check/filter?tenant_id=a&resourceType=doc", "", "tenant=a result=DENY " + reason},
	} {
		t.Run(tc.path, func(t *testing.T) {
			reported := &levels{}
			app := newPublicAppOver(t, parityTokens, Options{Log: reported})

			call(t, app, tc.method, tc.path, tc.body,
				map[string]string{"Authorization": "Bearer m2m", "Incoming-Token": "Bearer u1"})

			if want := []string{"debug: decision path=authorize " + tc.want}; !slices.Equal(reported.lines, want) {
				t.Errorf("lines = %q, want %q", reported.lines, want)
			}
		})
	}
}

func TestTheDebugLineOfARequestRefusedBeforeItsPoliciesGivesTheStatus(t *testing.T) {
	reg := registry(t, `{"policySets": [`+tenantSet("a", "true")+`]}`)
	for _, tc := range []struct {
		name, token, query string
		opts               Options
		status             int
		want               string
	}{
		{"a caller of another tenant", "of-b", "?tenant_id=a", Options{Snapshots: reg}, http.StatusForbidden,
			"tenant=a status=403 reason=CALLER_TENANT_MISMATCH"},
		{"a default tenant without its ID", "m2m", "",
			Options{Snapshots: reg, DefaultTenant: func() string { return "" }},
			http.StatusServiceUnavailable, "tenant= status=503 reason=DEFAULT_TENANT_NOT_TRANSLATED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reported := &levels{}
			tc.opts.Log = reported
			app := newPublicAppOver(t, parityTokens, tc.opts)

			status, _, _ := call(t, app, http.MethodPost, "/access/v1/check/resource"+tc.query,
				`{"type":"doc","operation":"read","resource":{}}`,
				map[string]string{"Authorization": "Bearer " + tc.token})

			want := []string{"debug: request refused path=/access/v1/check/resource " + tc.want}
			if status != tc.status || !slices.Equal(reported.lines, want) {
				t.Errorf("status = %d, lines = %q, want %d, %q", status, reported.lines, tc.status, want)
			}
		})
	}
}

func TestATenantOfTheRequestCannotBreakALineOfTheLog(t *testing.T) {
	const doc = `{"type":"doc","operation":"read","resource":{}}`
	reg := registry(t, `{"policySets": [`+tenantSet("a", "true")+`]}`)
	for _, tc := range []struct {
		name, token, path, want string
	}{
		{"a check with a line feed", "m2m", "/access/v1/check/resource?tenant_id=x%0Ay",
			`debug: decision path=authorize tenant=x\ny decisions=1 denied=1 reason="no policies are published for tenant x\ny"`},
		{"a check with a carriage return, an escape sequence, a line separator, and a byte that is not UTF-8", "m2m",
			"/access/v1/check/resource?tenant_id=x%0D%1B[1m%E2%80%A8%FF",
			`debug: decision path=authorize tenant=x\r\x1b[1m\u2028\xff decisions=1 denied=1 ` +
				`reason="no policies are published for tenant x\r\x1b[1m\u2028\xff"`},
		{"a check with an accented letter, a quote, a backslash, and a replacement character", "m2m",
			"/access/v1/check/resource?tenant_id=%C3%A9%22%5C%EF%BF%BD",
			`debug: decision path=authorize tenant=é"\� decisions=1 denied=1 ` +
				`reason="no policies are published for tenant é\"\\�"`},
		{"a request refused before policy evaluation", "of-b", "/access/v1/check/resource?tenant_id=a%0Ab",
			`debug: request refused path=/access/v1/check/resource tenant=a\nb status=403 reason=CALLER_TENANT_MISMATCH`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reported := &levels{}
			app := newPublicAppOver(t, parityTokens, Options{Snapshots: reg, Log: escaping(reported)})

			call(t, app, http.MethodPost, tc.path, doc,
				map[string]string{"Authorization": "Bearer " + tc.token})

			if want := []string{tc.want}; !slices.Equal(reported.lines, want) {
				t.Errorf("lines = %q, want %q", reported.lines, want)
			}
		})
	}
}

func TestTheDebugLineQuotesFourDistinctReasonsAndCountsTheOthers(t *testing.T) {
	denied := func(reasons ...string) []snapshot.Result {
		out := []snapshot.Result{{Allowed: true}}
		for _, r := range reasons {
			out = append(out, snapshot.Result{Reason: r})
		}
		return out
	}
	for _, tc := range []struct {
		name    string
		results []snapshot.Result
		want    string
	}{
		{"one reason of two decisions", denied("a", "a"), `decisions=3 denied=2 reason="a"`},
		{"four reasons", denied("a", "b", "c", "d"), `decisions=5 denied=4 reason="a", "b", "c", "d"`},
		{"five reasons", denied("a", "b", "c", "d", "e"), `decisions=6 denied=5 reason="a", "b", "c", "d", and 1 more`},
		{"six reasons, one repeated", denied("a", "b", "c", "d", "e", "f", "f"), `decisions=8 denied=7 reason="a", "b", "c", "d", and 2 more`},
		{"a line break", denied("a\nb"), `decisions=2 denied=1 reason="a\nb"`},
		{"a reason over 512 bytes", denied(strings.Repeat("x", 600)),
			`decisions=2 denied=1 reason="` + strings.Repeat("x", 253) + " … " + strings.Repeat("x", 253) + `"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := decided(tc.results).String(); got != tc.want {
				t.Errorf("line = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestDecide_TheTenantComesFromTheQueryThenTheHeaderThenTheDefault(t *testing.T) {
	app := newDecideApp(t)
	const body = `{"type":"doc","operation":"read","resource":{}}`
	for _, tc := range []struct {
		name, query, header, want string
	}{
		{"the query parameter", "?tenant_id=a", "", "true"},
		{"the query parameter over the header", "?tenant_id=b", "a", "false"},
		{"the header", "", "a", "true"},
		{"an empty query parameter falls through to the header", "?tenant_id=", "a", "true"},
		{"a query parameter of spaces is a tenant of its own", "?tenant_id=%20", "a", "false"},
		{"a leading space names another tenant", "?tenant_id=%20a", "a", "false"},
		{"a trailing space names another tenant", "?tenant_id=a%20", "a", "false"},
		{"a header arrives without the spaces around it", "", " a ", "true"},
		{"the default tenant", "", "", "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{}
			for k, v := range admin {
				headers[k] = v
			}
			if tc.header != "" {
				headers["Tenant"] = tc.header
			}
			path := "/access/v1/check/resource" + tc.query
			code, got, _ := call(t, app, http.MethodPost, path, body, headers)
			if code != 200 || got != tc.want {
				t.Errorf("POST %s with Tenant %q = %d %s, want 200 %s", path, tc.header, code, got, tc.want)
			}
		})
	}
}

func TestDecide_ARepeatedTenantHeaderHasItsLastValue(t *testing.T) {
	app := newDecideApp(t)
	// tenant a allows every read, and tenant b, the default, none
	for _, tc := range []struct {
		name    string
		tenants []string
		want    string
	}{
		{"a then b", []string{"a", "b"}, "false"},
		{"b then a", []string{"b", "a"}, "true"},
		{"empty then a", []string{"", "a"}, "true"},
		{"a then empty", []string{"a", ""}, "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/access/v1/check/resource",
				strings.NewReader(`{"type":"doc","operation":"read","resource":{}}`))
			for k, v := range admin {
				req.Header.Set(k, v)
			}
			req.Header[http.CanonicalHeaderKey("Tenant")] = tc.tenants
			res, err := app.Test(req, -1)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			if res.StatusCode != 200 || string(got) != tc.want {
				t.Errorf("Tenant %q = %d %s, want 200 %s", tc.tenants, res.StatusCode, got, tc.want)
			}
		})
	}
}

// callerTokens are the tokens of callers that differ in their tenant and in the
// claims that make a token M2M. The subject of each is u1.
var callerTokens = tokenClaims{
	"PARITY_A":                 `{"sub": "u1", "tenant-id": "a"}`,
	"PARITY_UNKNOWN":           `{"sub": "u1", "tenant-id": "PARITY_UNKNOWN"}`,
	"PARITY_NONE":              `{"sub": "u1"}`,
	"PARITY_EMPTY":             `{"sub": "u1", "tenant-id": ""}`,
	"PARITY_NUMBER":            `{"sub": "u1", "tenant-id": 1}`,
	"PARITY_NULL":              `{"sub": "u1", "tenant-id": null}`,
	"PARITY_ROLE_M2M":          `{"sub": "u1", "tenant-id": "a", "realm_access": {"roles": ["ROLE_M2M"]}}`,
	"PARITY_ROLE_LOWER":        `{"sub": "u1", "tenant-id": "a", "realm_access": {"roles": ["role_m2m"]}}`,
	"PARITY_LEVEL_M2M":         `{"sub": "u1", "level": "M2M"}`,
	"PARITY_LEVEL_KEY_MANAGER": `{"sub": "u1", "level": "Key-Manager"}`,
}

func TestDecide_ACallerThatIsNotM2MReachesOnlyItsOwnTenant(t *testing.T) {
	reg := registry(t, `{"policySets": [`+tenantSet("a", "true")+`,`+tenantSet("b", "true")+`]}`)
	app := newPublicAppOver(t, callerTokens,
		Options{Snapshots: reg, DefaultTenant: func() string { return "a" }})
	const body = `{"type":"doc","operation":"read","resource":{}}`
	for _, tc := range []struct {
		name, token, query, header string
		status                     int
		want                       string
	}{
		{"a claim reaches its tenant", "PARITY_A", "?tenant_id=a", "", 200, "true"},
		{"a claim of a tenant without data is refused in the default tenant", "PARITY_UNKNOWN", "?tenant_id=a", "", 403, ""},
		{"a claim is refused in another tenant", "PARITY_A", "?tenant_id=b", "", 403, ""},
		{"a claim is refused in another tenant named by the header", "PARITY_A", "", "b", 403, ""},
		{"a claim is refused in its tenant spelled with a trailing space", "PARITY_A", "?tenant_id=a%20", "", 403, ""},
		{"no claim reaches the default tenant", "PARITY_NONE", "?tenant_id=a", "", 200, "true"},
		{"no claim is refused outside the default tenant", "PARITY_NONE", "?tenant_id=b", "", 403, ""},
		{"an empty claim reaches the default tenant", "PARITY_EMPTY", "?tenant_id=a", "", 200, "true"},
		{"an empty claim is refused outside the default tenant", "PARITY_EMPTY", "?tenant_id=b", "", 403, ""},
		{"a claim that is not a string is refused", "PARITY_NUMBER", "?tenant_id=a", "", 403, ""},
		{"a null claim reaches the default tenant", "PARITY_NULL", "?tenant_id=a", "", 200, "true"},
		{"ROLE_M2M reaches another tenant than its claim", "PARITY_ROLE_M2M", "?tenant_id=b", "", 200, "true"},
		{"role_m2m in lowercase is refused in another tenant than its claim", "PARITY_ROLE_LOWER", "?tenant_id=b", "", 403, ""},
		{"the level m2m in any case reaches a tenant outside the default", "PARITY_LEVEL_M2M", "?tenant_id=b", "", 200, "true"},
		{"the level key-manager in any case reaches a tenant outside the default", "PARITY_LEVEL_KEY_MANAGER", "?tenant_id=b", "", 200, "true"},
		{"a claim reaches the default tenant the request does not name", "PARITY_A", "", "", 200, "true"},
		{"a claim of another tenant is refused in the default tenant the request does not name", "PARITY_UNKNOWN", "", "", 403, ""},
		{"a claim that differs from the tenant only in case is refused", "PARITY_A", "?tenant_id=A", "", 403, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{"Authorization": "Bearer " + tc.token}
			if tc.header != "" {
				headers["Tenant"] = tc.header
			}
			path := "/access/v1/check/resource" + tc.query
			code, got, _ := call(t, app, http.MethodPost, path, body, headers)
			if code != tc.status || got != tc.want {
				t.Errorf("POST %s with Tenant %q as %s = %d %q, want %d %q", path, tc.header, tc.token, code, got, tc.status, tc.want)
			}
		})
	}
}

// A caller whose token is not M2M and has no tenant-id claim may ask only
// about the default tenant, so until tenant-manager resolves its name such a
// caller cannot be compared with any tenant, whichever the request names. A
// caller with a claim, and an M2M caller, which may ask about every tenant,
// get the 503 only for a request that names no tenant.
func TestDecide_ACallerWithoutATenantClaimGets503UntilTheDefaultTenantIsResolved(t *testing.T) {
	reg := registry(t, `{"policySets": [`+tenantSet("a", "true")+`,`+tenantSet("b", "true")+`]}`)
	resolved := false
	app := newPublicAppOver(t, callerTokens, Options{Snapshots: reg,
		DefaultTenant: func() string {
			if resolved {
				return "a"
			}
			return ""
		}})
	const body = `{"type":"doc","operation":"read","resource":{}}`
	for _, tc := range []struct {
		name, token, tenant string
		byHeader            bool
		resolved            bool
		status              int
		want, retryAfter    string
	}{
		{"no claim, unresolved, another tenant", "PARITY_NONE", "b", false, false, 503, "", "60"},
		{"no claim, unresolved, the default tenant by name", "PARITY_NONE", "a", false, false, 503, "", "60"},
		{"an empty claim, unresolved", "PARITY_EMPTY", "b", false, false, 503, "", "60"},
		{"a null claim, unresolved", "PARITY_NULL", "b", false, false, 503, "", "60"},
		{"a claim of another tenant, unresolved, no tenant named", "PARITY_UNKNOWN", "", false, false, 503, "", "60"},
		{"a claim, unresolved, its tenant", "PARITY_A", "a", false, false, 200, "true", ""},
		{"a claim, unresolved, another tenant", "PARITY_A", "b", false, false, 403, "", ""},
		{"a claim that is not a string, unresolved", "PARITY_NUMBER", "a", false, false, 403, "", ""},
		{"M2M without a claim, unresolved, another tenant", "PARITY_LEVEL_M2M", "b", false, false, 200, "true", ""},
		{"no claim, resolved, the default tenant", "PARITY_NONE", "a", false, true, 200, "true", ""},
		{"no claim, resolved, another tenant", "PARITY_NONE", "b", false, true, 403, "", ""},
		{"M2M, unresolved, no tenant named", "PARITY_LEVEL_M2M", "", false, false, 503, "", "60"},
		{"M2M, unresolved, a tenant by Tenant", "PARITY_LEVEL_M2M", "b", true, false, 200, "true", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved = tc.resolved
			path := "/access/v1/check/resource"
			headers := map[string]string{}
			switch {
			case tc.tenant != "" && tc.byHeader:
				headers["Tenant"] = tc.tenant
			case tc.tenant != "":
				path += "?tenant_id=" + tc.tenant
			}
			headers["Authorization"] = "Bearer " + tc.token
			code, got, header := callForHeaders(t, app, http.MethodPost, path, body, headers)
			if code != tc.status || got != tc.want || header.Get("Retry-After") != tc.retryAfter {
				t.Errorf("POST %s as %s = %d %q Retry-After %q, want %d %q Retry-After %q",
					path, tc.token, code, got, header.Get("Retry-After"), tc.status, tc.want, tc.retryAfter)
			}
		})
	}
}

// PARITY_A carries a tenant-id claim and none of the claims an M2M token is
// recognized by, so it stays a caller of tenant a alone however those
// rules change.
func TestDecide_ACallerOutsideItsTenantIsRefusedOnEveryRoute(t *testing.T) {
	reg := registry(t, `{"policySets": [`+tenantSet("a", "true")+`,`+tenantSet("b", "true")+`]}`)
	app := newPublicAppOver(t, callerTokens,
		Options{Snapshots: reg, DefaultTenant: func() string { return "a" }})
	headers := map[string]string{"Authorization": "Bearer PARITY_A"}
	for _, route := range []struct{ name, path, query, body string }{
		{"check/resource", "/access/v1/check/resource", "", `{"type":"doc","operation":"read","resource":{}}`},
		{"check/filter", "/access/v1/check/filter", "&resourceType=doc&operation=read", ""},
	} {
		t.Run(route.name+", another tenant", func(t *testing.T) {
			path := route.path + "?tenant_id=b" + route.query
			if code, got, _ := call(t, app, http.MethodPost, path, route.body, headers); code != 403 || got != "" {
				t.Errorf("POST %s as PARITY_A = %d %q, want 403 \"\"", path, code, got)
			}
		})
		t.Run(route.name+", its own tenant", func(t *testing.T) {
			path := route.path + "?tenant_id=a" + route.query
			if code, got, _ := call(t, app, http.MethodPost, path, route.body, headers); code != 200 {
				t.Errorf("POST %s as PARITY_A = %d %q, want 200", path, code, got)
			}
		})
	}
}

func TestDecide_BulkRoutesAnswerEachItem(t *testing.T) {
	app := newDecideApp(t)
	for _, tc := range []struct {
		name, path, body, want string
	}{
		{"bulk lists the allowed ids", "/access/v1/check/resource/bulk?tenant_id=a",
			`[{"id":"x","type":"doc","operation":"read"},{"id":"y","type":"doc","operation":"write"}]`, `["x"]`},
		{"bulk/operations groups the allowed ids by operation", "/access/v1/check/resource/bulk/operations?tenant_id=a",
			`[{"id":"x","type":"doc","operations":["read","write"]},{"id":"y","type":"doc","operations":["read"]}]`,
			`{"read":["x","y"],"write":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, got, _ := call(t, app, http.MethodPost, tc.path, tc.body, admin)
			if code != 200 || got != tc.want {
				t.Errorf("POST %s = %d %s, want 200 %s", tc.path, code, got, tc.want)
			}
		})
	}
}

// A type or an operation sent as a number or a boolean is compared with
// the policy's text literals as the text the request wrote, as legacy binds
// it, on every check route.
func TestDecide_ATypeOrOperationThatIsANumberOrABooleanIsItsText(t *testing.T) {
	set := func(id, typ, op string) string {
		return fmt.Sprintf(`{"policySetId": "s-%[1]s", "name": "s", "status": "ACTIVE", "tenantId": "a",
			"target": "resourceType == '%[2]s'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "a", "rules": [{"ruleId": "r", "target": "operation == '%[3]s'",
					"condition": "true", "effect": "ALLOW", "tenantId": "a"}]}]}`, id, typ, op)
	}
	reg := registry(t, `{"policySets": [`+set("n", "7501", "5")+`,`+set("b", "true", "false")+`]}`)
	app := newPublicAppOver(t, parityTokens,
		Options{Snapshots: reg, DefaultTenant: func() string { return "a" }})
	for _, tc := range []struct {
		name, path, body, want string
	}{
		{"check/resource with numbers", "/access/v1/check/resource", `{"type":7501,"operation":5}`, "true"},
		{"check/resource with booleans", "/access/v1/check/resource", `{"type":true,"operation":false}`, "true"},
		{"check/resource with another number", "/access/v1/check/resource", `{"type":7502,"operation":5}`, "false"},
		{"check/resource with a number written another way", "/access/v1/check/resource",
			`{"type":7501.0,"operation":5}`, "false"},
		{"bulk with a number beside its text", "/access/v1/check/resource/bulk",
			`[{"id":"odd","type":7501,"operation":5},{"id":"plain","type":"7501","operation":"5"}]`, `["odd","plain"]`},
		{"bulk/operations with numbers", "/access/v1/check/resource/bulk/operations",
			`[{"id":"x","type":7501,"operations":[5,6]}]`, `{"5":["x"],"6":[]}`},
		{"v2 bulk/operations with a boolean", "/access/v2/check/resource/bulk/operations",
			`{"type":true,"entries":[{"id":"x","operations":[false]}]}`, `{"decision":{"false":["x"]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, got, _ := call(t, app, http.MethodPost, tc.path, tc.body, admin)
			if code != 200 || got != tc.want {
				t.Errorf("POST %s %s = %d %s, want 200 %s", tc.path, tc.body, code, got, tc.want)
			}
		})
	}
}

// filterAnswer is the answer of /access/v1/check/filter that carries result and
// no condition.
func filterAnswer(result string) string {
	return `{"calculationResult":"` + result + `","filterCondition":null,"mongodbFilterCondition":null,` +
		`"rsqlFilterCondition":null,"sqlFilterCondition":null,"customFilterCondition":null}`
}

// Tenant a allows the read, and its rule reads a PIP, so an answer that came
// from the policies would allow it and call the PIP.
func TestDecide_ARefusedSubjectTokenDeniesEveryItemWithoutACallOfAPIP(t *testing.T) {
	var calls atomic.Int32
	pip := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, `["x"]`)
	}))
	defer pip.Close()
	reg := registryWithPIPs(t, `{"policySets": [`+tenantSet("a", "subject.g == 'x'")+`]}`,
		`{"pips": [{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": "`+pip.URL+`", "httpMethod": "GET"}]}`)
	app := newPublicAppOver(t, parityTokens, Options{Snapshots: reg})
	for _, tc := range []struct{ method, path, body, allowed, denied string }{
		{http.MethodPost, "/access/v1/check/resource", `{"type":"doc","operation":"read"}`, `true`, `false`},
		{http.MethodPost, "/access/v2/check/resource", `{"type":"doc","operation":"read"}`,
			`{"decision":true}`, `{"decision":false}`},
		{http.MethodPost, "/access/v1/check/resource/bulk",
			`[{"id":"x","type":"doc","operation":"read"},{"id":"y","type":"doc","operation":"read"}]`, `["x","y"]`, `[]`},
		{http.MethodPost, "/access/v1/check/resource/bulk/operations",
			`[{"id":"x","type":"doc","operations":["read"]}]`, `{"read":["x"]}`, `{"read":[]}`},
		{http.MethodPost, "/preview/v1/check/resource/bulk/operations",
			`[{"id":"x","type":"doc","operations":["read"]}]`, `{"read":["x"]}`, `{"read":[]}`},
		{http.MethodPost, "/access/v2/check/resource/bulk/operations",
			`{"type":"doc","entries":[{"id":"x","operations":["read"]}]}`, `{"decision":{"read":["x"]}}`, `{"decision":{"read":[]}}`},
		{http.MethodPost, "/preview/v2/check/resource/bulk/operations",
			`{"type":"doc","entries":[{"id":"x","operations":["read"]}]}`, `{"decision":{"read":["x"]}}`, `{"decision":{"read":[]}}`},
		{http.MethodGet, "/access/v1/check/filter?resourceType=doc&operation=read", "", filterAnswer("ALLOW"), filterAnswer("DENY")},
		{http.MethodGet, "/access/v2/check/filter?resourceType=doc&operation=read", "", filterAnswer("ALLOW"), filterAnswer("DENY")},
	} {
		t.Run(tc.path, func(t *testing.T) {
			for _, token := range []struct {
				name, want string
				calls      int32
			}{{"u1", tc.allowed, 1}, {"expired", tc.denied, 0}, {"odd-roles", tc.denied, 0}, {"odd-realm-access", tc.denied, 0}} {
				calls.Store(0)
				code, got, _ := call(t, app, tc.method, tc.path, tc.body,
					map[string]string{"Authorization": "Bearer m2m", "Incoming-Token": "Bearer " + token.name, "Tenant": "a"})
				if code != http.StatusOK || got != token.want || calls.Load() != token.calls {
					t.Errorf("the answer with the token %s = %d %s after %d calls of the PIP, want 200 %s after %d",
						token.name, code, got, calls.Load(), token.want, token.calls)
				}
			}
		})
	}
}

// countingVerifier counts the tokens it is given.
type countingVerifier struct {
	tokenVerifier
	verified []string
}

func (v *countingVerifier) Verify(ctx context.Context, raw string) (*verify.Token, error) {
	v.verified = append(v.verified, raw)
	return v.tokenVerifier.Verify(ctx, raw)
}

func TestDecide_ABulkRequestVerifiesEachOfItsTokensOnce(t *testing.T) {
	verifier := &countingVerifier{tokenVerifier: parityTokens.sign(t)}
	app := publicApp(verifier, Options{Snapshots: registry(t, `{"policySets": [`+tenantSet("a", "true")+`]}`)})
	var items []string
	for i := range 50 {
		items = append(items, fmt.Sprintf(`{"id":"x%d","type":"doc","operation":"read"}`, i))
	}

	code, got, _ := call(t, app, http.MethodPost, "/access/v1/check/resource/bulk?tenant_id=a", "["+strings.Join(items, ",")+"]", admin)

	if allowed := strings.Count(got, `"x`); code != http.StatusOK || allowed != 50 {
		t.Errorf("a bulk request of 50 items = %d with %d allowed, want 200 with 50: %s", code, allowed, got)
	}
	if want := []string{"m2m", "u1"}; !slices.Equal(verifier.verified, want) {
		t.Errorf("tokens verified = %q, want %q", verifier.verified, want)
	}
}

func TestDecide_TheBodyNamesNoSubject(t *testing.T) {
	const more = `"incoming-token": "Bearer admin", "Incoming-Token": "Bearer admin", "token": "Bearer admin",
		"subject": {"id": "admin", "marker": "of-the-body"}, "internalSubject": {"id": "admin"}, "allowInternalSubject": true`
	reg := registry(t, `{"policySets": [`+tenantSet("a", "subject.id == 'admin'")+`]}`)
	tokens := tokenClaims{"admin": `{"sub": "admin", "tenant-id": "a"}`, "u1": `{"sub": "u1", "tenant-id": "a"}`,
		"expired": `{"sub": "admin", "tenant-id": "a", "iat": 1, "exp": 2}`}
	for _, tc := range []struct{ name, method, path, body, allowed, denied string }{
		{"check", http.MethodPost, "/access/v1/check/resource", `{"type": "doc", "operation": "read", ` + more + `}`, `true`, `false`},
		{"bulk", http.MethodPost, "/access/v1/check/resource/bulk",
			`[{"id": "x", "type": "doc", "operation": "read", ` + more + `}]`, `["x"]`, `[]`},
		{"filter", http.MethodGet, "/access/v1/check/filter?resourceType=doc&operation=read", `{` + more + `}`,
			filterAnswer("ALLOW"), filterAnswer("DENY")},
	} {
		for _, c := range []struct {
			name    string
			headers map[string]string
			code    int
			want    string
		}{
			{"of the user admin", map[string]string{"Authorization": "Bearer admin", "Tenant": "a"}, http.StatusOK, tc.allowed},
			{"of the user u1", map[string]string{"Authorization": "Bearer u1", "Tenant": "a"}, http.StatusOK, tc.denied},
			{"without Authorization", map[string]string{"Tenant": "a"}, http.StatusUnauthorized, ""},
			{"with a refused Incoming-Token", map[string]string{"Authorization": "Bearer admin", "Incoming-Token": "Bearer expired", "Tenant": "a"},
				http.StatusOK, tc.denied},
		} {
			t.Run(tc.name+" "+c.name, func(t *testing.T) {
				reported := &levels{}
				app := newPublicAppOver(t, tokens, Options{Log: reported, Snapshots: reg})

				code, got, _ := call(t, app, tc.method, tc.path, tc.body, c.headers)

				if code != c.code || got != c.want {
					t.Errorf("answer = %d %q, want %d %q", code, got, c.code, c.want)
				}
				if len(reported.lines) == 0 {
					t.Error("the agent logged nothing, want a line about the request")
				}
				if out := got + strings.Join(reported.lines, "\n"); strings.Contains(out, "of-the-body") || strings.Contains(out, "Bearer") {
					t.Errorf("the answer or the log holds a member of the body: %s", out)
				}
			})
		}
	}
}

// While the name of the default tenant is not resolved, the policy data
// held under that name may be another tenant's, so a request that names no
// tenant is refused on every decision route, even from an M2M caller and
// although tenant default allows the read.
func TestDecide_TheDefaultTenantIsRefusedUntilItsNameIsResolved(t *testing.T) {
	reg := registry(t, `{"policySets": [`+tenantSet("default", "true")+`]}`)
	resolved := false
	app := newPublicAppOver(t, callerTokens, Options{Snapshots: reg,
		DefaultTenant: func() string {
			if resolved {
				return "default"
			}
			return ""
		}})
	m2m := map[string]string{"Authorization": "Bearer PARITY_ROLE_M2M"}
	const (
		read       = `{"type":"doc","operation":"read"}`
		bulk       = `[{"id":"x","type":"doc","operation":"read"}]`
		operations = `[{"id":"x","type":"doc","operations":["read"]}]`
		entries    = `{"type":"doc","entries":[{"id":"x","operations":["read"]}]}`
		filter     = "?resourceType=doc&operation=read"
	)
	for _, r := range []struct{ path, body string }{
		{"/access/v1/check/resource", read},
		{"/access/v1/check/resource/bulk", bulk},
		{"/access/v1/check/resource/bulk/operations", operations},
		{"/preview/v1/check/resource/bulk/operations", operations},
		{"/access/v1/check/filter" + filter, ""},
		{"/access/v2/check/resource", read},
		{"/access/v2/check/resource/bulk/operations", entries},
		{"/preview/v2/check/resource/bulk/operations", entries},
		{"/access/v2/check/filter" + filter, ""},
	} {
		t.Run(r.path, func(t *testing.T) {
			code, got, header := callForHeaders(t, app, http.MethodPost, r.path, r.body, m2m)
			if code != 503 || got != "" || header.Get("Retry-After") != "60" {
				t.Errorf("unresolved: POST %s = %d %q Retry-After %q, want 503 \"\" Retry-After \"60\"",
					r.path, code, got, header.Get("Retry-After"))
			}
		})
	}
	for _, tc := range []struct {
		name, query string
		header      map[string]string
		resolved    bool
	}{
		{"unresolved, the query parameter names the tenant", "?tenant_id=default", nil, false},
		{"unresolved, the header names the tenant", "", map[string]string{"Tenant": "default"}, false},
		{"resolved, no tenant named", "", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved = tc.resolved
			headers := maps.Clone(m2m)
			maps.Copy(headers, tc.header)
			path := "/access/v1/check/resource" + tc.query
			if code, got, _ := call(t, app, http.MethodPost, path, read, headers); code != 200 || got != "true" {
				t.Errorf("POST %s with %v = %d %q, want 200 \"true\"", path, tc.header, code, got)
			}
		})
	}
}

// A caller without a tenant claim needs the default tenant twice: as the
// tenant of the request and as the only tenant the caller may ask about. Both
// have to come from one read, whichever moment tenant-manager answers.
func TestDecide_ARequestThatSawTheNameUnresolvedIsRefusedWhenItResolvesMidway(t *testing.T) {
	reg := registry(t, `{"policySets": [`+tenantSet("default", "true")+`]}`)
	reads := 0
	app := newPublicAppOver(t, callerTokens, Options{Snapshots: reg,
		DefaultTenant: func() string {
			reads++
			if reads == 1 {
				return ""
			}
			return "default"
		}})
	const path = "/access/v1/check/resource"
	code, got, header := callForHeaders(t, app, http.MethodPost, path, `{"type":"doc","operation":"read"}`,
		map[string]string{"Authorization": "Bearer PARITY_NONE"})
	if code != 503 || got != "" || header.Get("Retry-After") != "60" {
		t.Errorf("POST %s = %d %q Retry-After %q, want 503 \"\" Retry-After \"60\"",
			path, code, got, header.Get("Retry-After"))
	}
}

// spellings is a list of n strings that spell 0 differently: on the left of
// IS SUBSET, a lookup among 16 of them is over the limit, and among 15 it is
// not.
func spellings(n int) string {
	elems := make([]string, n)
	for i := range elems {
		elems[i] = fmt.Sprintf(`"0e%d"`, i)
	}
	return "[" + strings.Join(elems, ",") + "]"
}

// A claim of the subject's token that is the left of IS SUBSET against the
// resource, and that holds 16 spellings of one number, would need a lookup of
// more than 16 steps. It is the caller's error: the route answers 400 and
// logs no error, and a bulk request is refused whole.
func TestDecide_AValueTooBigToLookUpIsRefusedAsABadRequest(t *testing.T) {
	const (
		inClaims  = "subject.b IS SUBSET resource.a"
		claimPIPs = `{"pips": [{"tenantId": "a", "name": "subject.b", "pipType": "TOKEN", "claim": "b"}]}`
	)
	for _, tc := range []struct {
		name, path, body string
	}{
		{"check/resource", "/access/v1/check/resource?tenant_id=a",
			`{"type":"doc","operation":"read","resource":{"a":[0]}}`},
		{"bulk", "/access/v1/check/resource/bulk?tenant_id=a",
			`[{"id":"x","type":"doc","operation":"read","resource":{"a":[0]}},` +
				`{"id":"y","type":"doc","operation":"read","resource":{"a":[1]}}]`},
		{"check/resource v2", "/access/v2/check/resource?tenant_id=a",
			`{"type":"doc","operation":"read","resource":{"a":[0]}}`},
		{"bulk/operations", "/access/v1/check/resource/bulk/operations?tenant_id=a",
			`[{"id":"x","type":"doc","operations":["read"],"resource":{"a":[0]}}]`},
		{"bulk/operations v2", "/access/v2/check/resource/bulk/operations?tenant_id=a",
			`{"type":"doc","entries":[{"id":"x","operations":["read"],"resource":{"a":[0]}}]}`},
	} {
		app := func(b string) (*fiber.App, *levels) {
			reported := &levels{}
			return newPublicAppOver(t, subjectToken(`{"sub": "u1", "b": `+b+`}`),
				Options{Log: reported, Snapshots: registryWithPIPs(t, `{"policySets": [`+tenantSet("a", inClaims)+`]}`,
					claimPIPs), DefaultTenant: func() string { return "a" }}), reported
		}
		t.Run(tc.name+", 16 spellings", func(t *testing.T) {
			a, reported := app(spellings(16))
			code, got, _ := call(t, a, http.MethodPost, tc.path, tc.body, admin)
			if lines := reported.at("error"); len(lines) != 0 {
				t.Errorf("POST %s logged at error: %q, want no line", tc.path, lines)
			}
			const prefix = `{"message":"the value of subject.b, whose elements `
			const limit = "so looking a value up among its elements would take more than 16 steps"
			if code != http.StatusBadRequest || !strings.HasPrefix(got, prefix) || !strings.Contains(got, limit) {
				t.Errorf("POST %s = %d %s, want 400 with a message that starts with %q and holds %q", tc.path, code,
					got, prefix, limit)
			}
			var refused []string
			for _, line := range reported.at("debug") {
				if strings.Contains(line, "rejected") && strings.Contains(line, limit) {
					refused = append(refused, line)
				}
			}
			if len(refused) != 1 {
				t.Errorf("POST %s logged at debug %q, want one line that the request was rejected for %q",
					tc.path, reported.at("debug"), limit)
			}
		})
		t.Run(tc.name+", 15 spellings", func(t *testing.T) {
			a, _ := app(spellings(15))
			if code, got, _ := call(t, a, http.MethodPost, tc.path, tc.body, admin); code != http.StatusOK {
				t.Errorf("POST %s = %d %s, want 200", tc.path, code, got)
			}
		})
	}
}

// The lookup limit on a shared claim does not apply when each bulk item
// supplies its own list.
func TestDecide_ABulkItemCanCompareSixteenSpellingsOfTheSameValue(t *testing.T) {
	const path = "/access/v1/check/resource/bulk?tenant_id=a"
	sets := `{"policySets":[` + tenantSet("a", "resource.b IS SUBSET resource.a") + `]}`
	reported := &levels{}
	app := newPublicAppOver(t, parityTokens,
		Options{Log: reported, Snapshots: registry(t, sets), DefaultTenant: func() string { return "a" }})
	for _, n := range []int{15, 16} {
		body := `[{"id":"x","type":"doc","operation":"read","resource":{"a":[0],"b":` + spellings(n) + `}}]`
		code, got, _ := call(t, app, http.MethodPost, path, body, admin)
		if code != http.StatusOK || got != `["x"]` {
			t.Errorf("POST %s with %d spellings = %d %s, want 200 [\"x\"]", path, n, code, got)
		}
	}
	if lines := reported.at("error"); len(lines) != 0 {
		t.Errorf("POST %s logged at error: %q, want no line", path, lines)
	}
}

// A claim of 16 spellings of 0 on the left of IS SUBSET is the caller's error
// in a filter request too, whether the right is the resource, which a filter
// request does not hold, or the operation, which it names.
func TestDecide_AFilterRefusesAValueTooBigToLookUpAsABadRequest(t *testing.T) {
	pips := `{"pips": [{"tenantId": "a", "name": "subject.b", "pipType": "TOKEN", "claim": "b"}]}`
	const path = "/access/v1/check/filter?tenant_id=a&resourceType=doc&operation=read"
	for _, condition := range []string{"subject.b IS SUBSET resource.a", "subject.b IS SUBSET operation"} {
		for n, want := range map[int]int{15: http.StatusOK, 16: http.StatusBadRequest} {
			t.Run(fmt.Sprintf("%s, %d spellings", condition, n), func(t *testing.T) {
				app := newPublicAppOver(t, subjectToken(`{"sub": "u1", "b": `+spellings(n)+`}`),
					Options{Snapshots: registryWithPIPs(t, `{"policySets": [`+tenantSet("a", condition)+`]}`, pips),
						DefaultTenant: func() string { return "a" }})
				if code, got, _ := call(t, app, http.MethodPost, path, "", admin); code != want {
					t.Errorf("POST %s = %d %s, want %d", path, code, got, want)
				}
			})
		}
	}
}

// A permission too big to compare that the tenant's mapping tables grant is
// not the caller's error: the request sent only a role. It reads as the
// failure of its source, as an answer of a GENERAL PIP over the limit does:
// the items of a bulk request that depend on it are denied, the others are
// decided as usual, and nothing is logged at error.
func TestDecide_AMappedPermissionTooBigToLookUpFailsItsSource(t *testing.T) {
	// app is the public surface over tenant a, whose mapping table grants
	// the role r of every subject the permissions perms, and which allows a
	// read of a doc whose b is "y" or whose a holds every permission.
	app := func(perms string) (*fiber.App, *levels) {
		reported := &levels{}
		pips := `{"pips": [{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING",
			"customMapping": {"subject.roles": {"r": ` + perms + `}}}]}`
		reg := registryWithPIPs(t, `{"policySets": [`+
			tenantSet("a", "resource.b == 'y' OR subject.permissions IS SUBSET resource.a")+`]}`, pips)
		return newPublicAppOver(t, subjectToken(`{"sub": "u1", "realm_access": {"roles": ["r"]}}`),
			Options{Log: reported, Snapshots: reg, DefaultTenant: func() string { return "a" }}), reported
	}
	// x is allowed by the permissions alone, y by its b alone
	const (
		path  = "/access/v1/check/resource/bulk?tenant_id=a"
		items = `[{"id":"x","type":"doc","operation":"read","resource":{"a":[0],"b":"n"}},
			{"id":"y","type":"doc","operation":"read","resource":{"a":[],"b":"y"}}]`
	)
	for _, tc := range []struct {
		name, perms, want string
	}{
		{"16 spellings of 0", spellings(16), `["y"]`},
		{"15 spellings of 0", spellings(15), `["x","y"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, reported := app(tc.perms)
			if code, got, _ := call(t, a, http.MethodPost, path, items, admin); code != http.StatusOK || got != tc.want {
				t.Errorf("POST %s = %d %s, want 200 %s", path, code, got, tc.want)
			}
			if lines := reported.at("error"); len(lines) != 0 {
				t.Errorf("POST %s logged at error: %q, want no line", path, lines)
			}
		})
	}
}

// failed is the one place a decision or a filter error becomes a response, so
// it is driven directly: no input of the routes makes the registry fail
// other than with a value that is too big.
func TestFailed_AnErrorOfTheAgentIsAnInternalErrorLoggedAsAnError(t *testing.T) {
	reported := &levels{}
	srv := Register(fiber.New(), Options{Log: escaping(reported)})
	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Get("/agent", func(c *fiber.Ctx) error {
		return srv.failed(c, "decision", "a\nb", errors.New("tenant a: evaluate allow: boom"))
	})
	app.Get("/caller", func(c *fiber.Ctx) error {
		return srv.failed(c, "decision", "a", fmt.Errorf("tenant a: %w", &badrequest.Error{Message: "too big"}))
	})
	for _, tc := range []struct {
		path   string
		status int
		body   string
		errors int
	}{
		{"/agent", http.StatusInternalServerError, `{"code":"internal_error","message":"tenant a: evaluate allow: boom"}`, 1},
		{"/caller", http.StatusBadRequest, `{"message":"too big"}`, 0},
	} {
		t.Run(tc.path, func(t *testing.T) {
			reported.lines = nil
			resp, err := app.Test(httptest.NewRequest(http.MethodGet, tc.path, nil))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != tc.status || string(body) != tc.body {
				t.Errorf("GET %s = %d %s, want %d %s", tc.path, resp.StatusCode, body, tc.status, tc.body)
			}
			if got := len(reported.at("error")); got != tc.errors {
				t.Errorf("GET %s logged %d errors, want %d: %q", tc.path, got, tc.errors, reported.lines)
			}
			if strings.Contains(strings.Join(reported.lines, ""), "\n") {
				t.Errorf("GET %s logged %q, want no line break in a line", tc.path, reported.lines)
			}
		})
	}
}

func TestDecide_TheValueLimitNamesTheOriginalBulkItem(t *testing.T) {
	long := strings.Repeat("x", 65537)
	for _, op := range []string{"resource.b", "resource.b[0]"} {
		value := `"` + long + `"`
		if op == "resource.b[0]" {
			value = "[" + value + "]"
		}
		app := newPublicAppOver(t, parityTokens, Options{Snapshots: registry(t, `{"policySets":[`+tenantSet("a", op+" == 'x'")+`]}`), DefaultTenant: func() string { return "a" }})
		for _, tc := range []struct{ path, body, index string }{
			{"v1/check/resource/bulk", `[{"type":"doc","operation":"read","resource":{"b":` + value + `}}]`, "0"},
			{"v1/check/resource/bulk/operations", `[{"type":"doc","operations":["read"],"resource":{"b":` + value + `}}]`, "0"},
			{"v2/check/resource/bulk/operations", `{"type":"doc","entries":[{"operations":["read"],"resource":{"b":` + value + `}}]}`, "0"},
			{"v1/check/resource/bulk/operations", `[{"type":"doc","operations":["read","write"]},{"type":"doc","operations":["read"],"resource":{"b":` + value + `}}]`, "1"},
			{"v2/check/resource/bulk/operations", `{"type":"doc","entries":[{"operations":["read","write"]},{"operations":["read"],"resource":{"b":` + value + `}}]}`, "1"},
		} {
			code, got, _ := call(t, app, http.MethodPost, "/access/"+tc.path+"?tenant_id=a", tc.body, admin)
			var msg map[string]string
			if code != 400 || json.Unmarshal([]byte(got), &msg) != nil || len(msg) != 1 || !strings.HasPrefix(msg["message"], "bulk item "+tc.index+": the value of resource.b") {
				t.Errorf("%s over %s = %d %.240s, want a message naming item %s", tc.path, op, code, got, tc.index)
			}
		}
	}
}

func TestDecide_OnlyApplicableTargetsReadAnOversizedResourceField(t *testing.T) {
	for _, tc := range []struct {
		target string
		status int
	}{
		{"'doc' == resourceType", 200}, {"resourceType == 'doc'", 200}, {"resourceType != 'user'", 200}, {"resourceType == ''", 200}, {"false", 200},
		{"operation IS SUBSET 'write','remove'", 200}, {"operation IS SUBSET resourceType", 200},
		{"operation IS SUBSET 'read','remove'", 400}, {"operation IS NOT SUBSET resourceType", 400},
		{"'a' == 'b'", 200}, {"'a' != 'A'", 200}, {"operation == resourceType", 200}, {"operation != operation", 200}, {"resourceType != resourceType", 200},
		{"'a' == 'A'", 400}, {"operation != resourceType", 400}, {"resourceType == resourceType", 400},
		{"'user' == resourceType", 400}, {"resourceType != 'doc'", 400}, {"subject.id == 'u1' OR resourceType == 'doc'", 400}, {"resourceType == 'doc' OR subject.id == 'u1'", 400},
	} {
		set := strings.Replace(tenantSet("a", "resource.b == 'y'"), "resourceType == 'doc'", tc.target, 1)
		app := newPublicAppOver(t, parityTokens, Options{Snapshots: registryWithPIPs(t, `{"policySets":[`+set+`]}`, `{"pips":[]}`), DefaultTenant: func() string { return "a" }})
		body := `{"type":"user","operation":"read","resource":{"b":"` + strings.Repeat("x", 65537) + `"}}`
		code, got, _ := call(t, app, http.MethodPost, "/access/v1/check/resource?tenant_id=a", body, admin)
		if code != tc.status {
			t.Errorf("%s: check = %d %s, want %d", tc.target, code, got, tc.status)
		}
	}
}
