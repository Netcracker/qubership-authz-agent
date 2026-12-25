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

package access

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/netcracker/qubership-core-lib-go/v3/configloader"
	"github.com/netcracker/qubership-core-lib-go/v3/logging"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/valyala/fasthttp"

	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/namespaces"
	"authz-agent/internal/token/tokentest"
	"authz-agent/internal/token/verify"
)

type testLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *testLogger) Warnf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *testLogger) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.lines)
}

func (l *testLogger) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = nil
}

type staticDefaultTenant struct {
	id atomic.Pointer[string]
}

func newStaticDefaultTenant(id string) *staticDefaultTenant {
	s := &staticDefaultTenant{}
	s.set(id)
	return s
}

func (s *staticDefaultTenant) set(id string) {
	s.id.Store(&id)
}

func (s *staticDefaultTenant) ID() string {
	if p := s.id.Load(); p != nil {
		return *p
	}
	return ""
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(t time.Time) *testClock {
	return &testClock{now: t}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type multiKeyFinder struct {
	finders []verify.KeyFinder
}

func (m multiKeyFinder) Lookup(q keys.Query) ([]keys.Key, error) {
	for _, f := range m.finders {
		ks, err := f.Lookup(q)
		if !errors.Is(err, keys.ErrIssuerUnknown) {
			return ks, err
		}
	}
	return nil, keys.ErrIssuerUnknown
}

func (m multiKeyFinder) LookupOrReload(ctx context.Context, q keys.Query) ([]keys.Key, error) {
	for _, f := range m.finders {
		ks, err := f.LookupOrReload(ctx, q)
		if !errors.Is(err, keys.ErrIssuerUnknown) {
			return ks, err
		}
	}
	return nil, keys.ErrIssuerUnknown
}

type rawKeyFinder struct {
	issuer string
	key    keys.Key
}

func (r rawKeyFinder) Lookup(q keys.Query) ([]keys.Key, error) {
	if q.Issuer != r.issuer {
		return nil, keys.ErrIssuerUnknown
	}
	if q.KID != r.key.ID {
		return nil, keys.ErrKeyUnknown
	}
	return []keys.Key{r.key}, nil
}

func (r rawKeyFinder) LookupOrReload(_ context.Context, q keys.Query) ([]keys.Key, error) {
	return r.Lookup(q)
}

// testEnv builds a real keys.Set + verify.Verifier + Guard + Fiber app backed
// by tokentest issuers for both identity-provider and kubernetes tokens.
type testEnv struct {
	idp          *tokentest.Issuer
	k8s          *tokentest.Issuer
	idpRawIssuer string
	k8sRawIssuer string
	defaultTen   *staticDefaultTenant
	clock        *testClock
	refusalLog   *testLogger
	auditLog     *testLogger
	cefLog       *testLogger
	registry     *prometheus.Registry
	guard        *Guard
	app          *fiber.App
	idpRawSigner func(t *testing.T, rawPayload []byte) string
	k8sRawSigner func(t *testing.T, rawPayload []byte) string
}

type envOpts struct {
	defaultTenant      string
	tenantAdminRole    string
	policyManagerRoles []string
	verifier           TokenVerifier
	reqID              func() string
}

func newTestEnv(t *testing.T, opts envOpts) *testEnv {
	t.Helper()
	idp := tokentest.NewIssuer()
	t.Cleanup(idp.Close)
	k8s := tokentest.NewIssuer()
	t.Cleanup(k8s.Close)

	idpSet, err := keys.New(idp.RealmConfig(), keys.Options{})
	if err != nil {
		t.Fatalf("keys.New(idp) error = %v", err)
	}
	if err := idpSet.Refresh(t.Context()); err != nil {
		t.Fatalf("idpSet.Refresh() error = %v", err)
	}

	// Build raw RSA key finders so tests can sign arbitrary raw JSON payloads
	// (such as invalid UTF-8 bytes or lone UTF-16 surrogates) without json.Marshal.
	const idpRawIss = "https://idp-raw.example/realms/raw-realm"
	const k8sRawIss = "https://k8s-raw.example"
	idpRawPriv, idpRawPub := makeRawRSAKey(t, "idp-raw")
	k8sRawPriv, k8sRawPub := makeRawRSAKey(t, "k8s-raw")
	idpRawProv := keys.Provider{
		ID:       keys.IdentityProviderID,
		Type:     keys.Single,
		Issuer:   idpRawIss,
		JWKSURI:  "https://idp-raw.example/jwks",
		Audience: keys.Audience{Mode: keys.Ignore},
	}
	k8sRawProv := keys.Provider{
		ID:      keys.KubernetesID,
		Type:    keys.Single,
		Issuer:  k8sRawIss,
		JWKSURI: "https://kubernetes.default.svc/openid/v1/jwks",
	}

	finder := multiKeyFinder{finders: []verify.KeyFinder{
		idpSet,
		k8s.KubernetesKeys(),
		rawKeyFinder{issuer: idpRawIss, key: keys.Key{Source: keys.Source{Provider: &idpRawProv, Realm: "raw-realm"}, ID: "idp-raw", JWK: idpRawPub}},
		rawKeyFinder{issuer: k8sRawIss, key: keys.Key{Source: keys.Source{Provider: &k8sRawProv}, ID: "k8s-raw", JWK: k8sRawPub}},
	}}

	allowlist := namespaces.New(namespaces.Options{Namespace: "authz-ns"})

	verifier := opts.verifier
	if verifier == nil {
		verifier = verify.New(finder, verify.Options{
			Admit: allowlist.Admit,
		})
	}

	defTen := newStaticDefaultTenant(opts.defaultTenant)
	clock := newTestClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	refusalLog := &testLogger{}
	auditLog := &testLogger{}
	cefLog := &testLogger{}
	reg := prometheus.NewRegistry()

	reqSeq := atomic.Int64{}
	reqIDFn := opts.reqID
	if reqIDFn == nil {
		reqIDFn = func() string {
			return fmt.Sprintf("req-%d", reqSeq.Add(1))
		}
	}

	guard, err := New(Config{
		Verifier:           verifier,
		DefaultTenant:      defTen,
		TenantAdminRole:    opts.tenantAdminRole,
		PolicyManagerRoles: opts.policyManagerRoles,
		RefusalLog:         refusalLog,
		AuditLog:           auditLog,
		CEFLog:             cefLog,
		Registerer:         reg,
		Now:                clock.Now,
		NewRequestID:       reqIDFn,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	app := fiber.New()
	app.Get("/api-version", func(c fiber.Ctx) error {
		return c.Status(http.StatusOK).SendString(`{"specs":[]}`)
	})
	app.Use("/access", guard.Authenticate)
	app.Get("/access/v3/config/policySets", guard.Authorize(ClassDistribution, func(c fiber.Ctx) error {
		return c.Status(http.StatusOK).SendString("dist")
	}))
	app.Get("/access/v1/simplifiedPolicies/allDomains", guard.Authorize(ClassSimplifiedRead, func(c fiber.Ctx) error {
		ten, _ := TenantFromContext(c)
		return c.Status(http.StatusOK).SendString("simplified:" + ten)
	}))
	app.Get("/access/v1/technical/defaultTenant", guard.Authorize(ClassDefaultTenant, func(c fiber.Ctx) error {
		return c.Status(http.StatusOK).SendString("default:" + defTen.ID())
	}))
	app.Put("/access/v1/simplifiedPolicies/domainPolicies/:domain", guard.Authorize(ClassAdmin, func(c fiber.Ctx) error {
		ten, _ := TenantFromContext(c)
		return c.Status(http.StatusOK).SendString("admin:" + ten)
	}))
	app.Get("/access/v1/config/export", guard.Authorize(ClassAdmin, func(c fiber.Ctx) error {
		ten, _ := TenantFromContext(c)
		return c.Status(http.StatusOK).SendString("export:" + ten)
	}))

	return &testEnv{
		idp:          idp,
		k8s:          k8s,
		idpRawIssuer: idpRawIss,
		k8sRawIssuer: k8sRawIss,
		defaultTen:   defTen,
		clock:        clock,
		refusalLog:   refusalLog,
		auditLog:     auditLog,
		cefLog:       cefLog,
		registry:     reg,
		guard:        guard,
		app:          app,
		idpRawSigner: func(t *testing.T, rawPayload []byte) string {
			return signRawPayload(t, idpRawPriv, "idp-raw", rawPayload)
		},
		k8sRawSigner: func(t *testing.T, rawPayload []byte) string {
			return signRawPayload(t, k8sRawPriv, "k8s-raw", rawPayload)
		},
	}
}

func makeRawRSAKey(t *testing.T, kid string) (jwk.Key, jwk.Key) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.Import(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := key.Set(jwk.KeyIDKey, kid); err != nil {
		t.Fatal(err)
	}
	if err := key.Set(jwk.KeyUsageKey, "sig"); err != nil {
		t.Fatal(err)
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.RS256()); err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.PublicKeyOf(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pub
}

func signRawPayload(t *testing.T, key jwk.Key, kid string, rawPayload []byte) string {
	t.Helper()
	hdr := jws.NewHeaders()
	if err := hdr.Set(jws.KeyIDKey, kid); err != nil {
		t.Fatal(err)
	}
	signed, err := jws.Sign(rawPayload, jws.WithKey(jwa.RS256(), key, jws.WithProtectedHeaders(hdr)))
	if err != nil {
		t.Fatalf("jws.Sign() error = %v", err)
	}
	return string(signed)
}

func (e *testEnv) signIdP(t *testing.T, claims map[string]any) string {
	t.Helper()
	m := e.idp.Claims()
	m["iss"] = e.idp.RealmURL()
	for k, v := range claims {
		m[k] = v
	}
	return e.idp.Sign(m)
}

func (e *testEnv) signK8s(t *testing.T, namespace, saName string, extra map[string]any) string {
	t.Helper()
	m := e.k8s.Claims()
	m["sub"] = fmt.Sprintf("system:serviceaccount:%s:%s", namespace, saName)
	m["aud"] = []string{tokentest.Audience}
	m["kubernetes.io"] = map[string]any{
		"namespace": namespace,
		"serviceaccount": map[string]any{
			"name": saName,
		},
	}
	for k, v := range extra {
		m[k] = v
	}
	return e.k8s.Sign(m)
}

func (e *testEnv) do(t *testing.T, method, target string, headers map[string][]string) (*http.Response, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	resp, err := e.app.Test(req)
	if err != nil {
		t.Fatalf("app.Test(%s %s) error = %v", method, target, err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read body error = %v", err)
	}
	return resp, string(body)
}

func gatheredRefusalCount(t *testing.T, gatherer prometheus.Gatherer, code string) float64 {
	t.Helper()
	families, err := gatherer.Gather()
	if err != nil {
		t.Fatalf("Gather() error = %v", err)
	}
	for _, fam := range families {
		if fam.GetName() != "authz_policy_admin_refusals_total" {
			continue
		}
		if fam.GetHelp() == "" {
			t.Fatal("authz_policy_admin_refusals_total Help is empty, want non-empty")
		}
		for _, m := range fam.GetMetric() {
			labels := m.GetLabel()
			if len(labels) != 1 || labels[0].GetName() != "reason_code" {
				t.Fatalf("authz_policy_admin_refusals_total labels = %v, want strictly [reason_code]", labels)
			}
			if labels[0].GetValue() == code {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func (e *testEnv) refusalCount(t *testing.T, code string) float64 {
	t.Helper()
	return gatheredRefusalCount(t, e.registry, code)
}

func (e *testEnv) totalRefusals(t *testing.T) float64 {
	t.Helper()
	fams, err := e.registry.Gather()
	if err != nil {
		t.Fatalf("Gather() error = %v", err)
	}
	var sum float64
	for _, fam := range fams {
		if fam.GetName() != "authz_policy_admin_refusals_total" {
			continue
		}
		if fam.GetHelp() == "" {
			t.Fatal("authz_policy_admin_refusals_total Help is empty, want non-empty")
		}
		for _, m := range fam.GetMetric() {
			sum += m.GetCounter().GetValue()
		}
	}
	return sum
}

func assertRefusalResponse(t *testing.T, resp *http.Response, body string, wantStatus int, wantWWWAuth string, wantRetryAfter string) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Errorf("status = %d, want %d (body=%q)", resp.StatusCode, wantStatus, body)
	}
	if body != "" {
		t.Errorf("refusal body = %q, want empty", body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		t.Errorf("refusal Content-Type = %q, want absent", ct)
	}
	if rid := resp.Header.Get("X-Request-Id"); rid == "" {
		t.Errorf("refusal X-Request-Id is empty, want non-empty")
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != wantWWWAuth {
		t.Errorf("WWW-Authenticate = %q, want %q", got, wantWWWAuth)
	}
	if got := resp.Header.Get("Retry-After"); got != wantRetryAfter {
		t.Errorf("Retry-After = %q, want %q", got, wantRetryAfter)
	}
}

func TestNew_ValidationAndHelpers(t *testing.T) {
	t.Run("nil verifier fails", func(t *testing.T) {
		if _, err := New(Config{DefaultTenant: newStaticDefaultTenant("d")}); err == nil {
			t.Fatal("New() with nil Verifier returned nil error")
		}
	})
	t.Run("nil default tenant fails", func(t *testing.T) {
		idp := tokentest.NewIssuer()
		t.Cleanup(idp.Close)
		set, err := keys.New(idp.Config(), keys.Options{})
		if err != nil {
			t.Fatal(err)
		}
		v := verify.New(set, verify.Options{})
		if _, err := New(Config{Verifier: v}); err == nil {
			t.Fatal("New() with nil DefaultTenant returned nil error")
		}
	})
	t.Run("duplicate metric registration fails", func(t *testing.T) {
		idp := tokentest.NewIssuer()
		t.Cleanup(idp.Close)
		set, err := keys.New(idp.Config(), keys.Options{})
		if err != nil {
			t.Fatal(err)
		}
		v := verify.New(set, verify.Options{})
		reg := prometheus.NewRegistry()
		cfg := Config{Verifier: v, DefaultTenant: newStaticDefaultTenant("d"), Registerer: reg}
		if _, err := New(cfg); err != nil {
			t.Fatalf("first New() error = %v", err)
		}
		if _, err := New(cfg); err == nil {
			t.Fatal("second New() on same Registerer returned nil error")
		}
	})
	t.Run("nil registerer defaults to prometheus.DefaultRegisterer", func(t *testing.T) {
		idp := tokentest.NewIssuer()
		t.Cleanup(idp.Close)
		set, err := keys.New(idp.Config(), keys.Options{})
		if err != nil {
			t.Fatal(err)
		}
		v := verify.New(set, verify.Options{})
		g, err := New(Config{
			Verifier:      v,
			DefaultTenant: newStaticDefaultTenant("d"),
			RefusalLog:    &testLogger{},
			AuditLog:      &testLogger{},
			CEFLog:        &testLogger{},
		})
		if err != nil {
			t.Fatalf("New() with nil Registerer error = %v", err)
		}
		t.Cleanup(func() { prometheus.DefaultRegisterer.Unregister(g.refusalsTotal) })

		app := fiber.New()
		app.Use("/access", g.Authenticate)
		app.Get("/access/x", g.Authorize(ClassDistribution, func(c fiber.Ctx) error { return c.SendStatus(200) }))
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/access/x", nil))
		if err != nil {
			t.Fatalf("app.Test() error = %v", err)
		}
		_ = resp.Body.Close()
		if got := gatheredRefusalCount(t, prometheus.DefaultGatherer, ReasonTokenMissing); got != 1 {
			t.Errorf("DefaultGatherer refusal count(%s) = %v, want 1", ReasonTokenMissing, got)
		}
	})

	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"", DefaultTenantAdminRole},
		{"   \t\n ", DefaultTenantAdminRole},
		{"ROLE_CUSTOM", "ROLE_CUSTOM"},
		{" ROLE_WITH_SPACES ", " ROLE_WITH_SPACES "},
	} {
		if got := NormalizeTenantAdminRole(tc.raw); got != tc.want {
			t.Errorf("NormalizeTenantAdminRole(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	for _, tc := range []struct {
		raw  string
		want []string
	}{
		{"", nil},
		{" , , ", nil},
		{"ROLE_A, ROLE_B , ROLE_A, , custom", []string{"ROLE_A", "ROLE_B", "custom"}},
	} {
		if got := ParsePolicyManagerRoles(tc.raw); !slices.Equal(got, tc.want) {
			t.Errorf("ParsePolicyManagerRoles(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestAuthenticate_PrefixBoundaryAndAuthorizationHeaderParsing(t *testing.T) {
	env := newTestEnv(t, envOpts{defaultTenant: "t-default"})

	// Unauthenticated GET /api-version succeeds; /accessfoo is outside /access prefix.
	resp, body := env.do(t, http.MethodGet, "/api-version", nil)
	if resp.StatusCode != http.StatusOK || body != `{"specs":[]}` {
		t.Fatalf("GET /api-version = %d %q, want 200", resp.StatusCode, body)
	}
	resp, _ = env.do(t, http.MethodGet, "/accessfoo", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /accessfoo = %d, want 404 outside /access middleware", resp.StatusCode)
	}

	// Unauthenticated unknown path and wrong method under /access fail with 401 before 404/405.
	for _, target := range []string{"/access/does-not-exist", "/access/v1/technical/defaultTenant"} {
		resp, body := env.do(t, http.MethodPost, target, nil)
		assertRefusalResponse(t, resp, body, http.StatusUnauthorized, "Bearer", "")
	}

	// Header parsing matrix (ADR-0092 R1).
	badHeaders := []struct {
		name       string
		values     []string
		wantReason string
	}{
		{"absent header", nil, ReasonTokenMissing},
		{"empty header", []string{""}, ReasonTokenMissing},
		{"spaces and tabs only", []string{" \t  "}, ReasonTokenMissing},
		{"two Authorization headers", []string{"Bearer a", "Bearer b"}, ReasonTokenSchemeInvalid},
		{"wrong scheme Basic", []string{"Basic dXNlcjpwYXNz"}, ReasonTokenSchemeInvalid},
		{"Bearer without space", []string{"Bearer"}, ReasonTokenSchemeInvalid},
		{"Bearer with only spaces", []string{"Bearer   "}, ReasonTokenSchemeInvalid},
		{"Bearer followed by tab", []string{"Bearer\tabc"}, ReasonTokenSchemeInvalid},
		{"Bearer space then tab", []string{"Bearer \tabc"}, ReasonTokenSchemeInvalid},
		{"whitespace inside credentials", []string{"Bearer tok1 tok2"}, ReasonTokenSchemeInvalid},
	}
	for _, tc := range badHeaders {
		t.Run(tc.name, func(t *testing.T) {
			before := env.refusalCount(t, tc.wantReason)
			var hdrs map[string][]string
			if tc.values != nil {
				hdrs = map[string][]string{"Authorization": tc.values}
			}
			resp, body := env.do(t, http.MethodGet, "/access/v3/config/policySets", hdrs)
			assertRefusalResponse(t, resp, body, http.StatusUnauthorized, "Bearer", "")
			if got := env.refusalCount(t, tc.wantReason); got != before+1 {
				t.Errorf("refusal metric(%s) = %v, want %v", tc.wantReason, got, before+1)
			}
		})
	}

	// Case-insensitive Bearer with outer OWS and multiple spaces succeeds.
	m2mTok := env.signIdP(t, map[string]any{"realm_access": map[string]any{"roles": []string{"ROLE_M2M"}}})
	resp, body = env.do(t, http.MethodGet, "/access/v3/config/policySets", map[string][]string{
		"Authorization": {" \t bEaReR   " + m2mTok + " \t "},
	})
	if resp.StatusCode != http.StatusOK || body != "dist" {
		t.Errorf("valid case-insensitive Bearer = %d %q, want 200 dist", resp.StatusCode, body)
	}

	// Literal contract reason codes for TOKEN_MISSING and TOKEN_SCHEME_INVALID
	// across Prometheus metric, application refusal log, audit record, and CEF event.
	t.Run("TOKEN_MISSING and TOKEN_SCHEME_INVALID emit exact literal reason codes across all sinks", func(t *testing.T) {
		litEnv := newTestEnv(t, envOpts{defaultTenant: "t-default"})
		for _, tc := range []struct {
			name     string
			auth     string
			wantCode string
		}{
			{"missing Authorization header", "", "TOKEN_MISSING"},
			{"invalid Basic scheme", "Basic dXNlcjpwYXNz", "TOKEN_SCHEME_INVALID"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				litEnv.refusalLog.reset()
				litEnv.auditLog.reset()
				litEnv.cefLog.reset()
				before := litEnv.refusalCount(t, tc.wantCode)
				var hdrs map[string][]string
				if tc.auth != "" {
					hdrs = map[string][]string{"Authorization": {tc.auth}}
				}
				resp, body := litEnv.do(t, http.MethodGet, "/access/v3/config/policySets", hdrs)
				assertRefusalResponse(t, resp, body, http.StatusUnauthorized, "Bearer", "")
				if got := litEnv.refusalCount(t, tc.wantCode); got != before+1 {
					t.Errorf("refusalCount(%q) = %v, want %v", tc.wantCode, got, before+1)
				}
				refLogs := litEnv.refusalLog.all()
				audLogs := litEnv.auditLog.all()
				cefLogs := litEnv.cefLog.all()
				if len(refLogs) != 1 || len(audLogs) != 1 || len(cefLogs) != 1 {
					t.Fatalf("emitted counts = (%d, %d, %d), want (1, 1, 1)", len(refLogs), len(audLogs), len(cefLogs))
				}
				for sinkName, line := range map[string]string{"refusal": refLogs[0], "audit": audLogs[0]} {
					if !strings.Contains(line, "reason_code="+tc.wantCode) {
						t.Errorf("%s line %q missing reason_code=%s", sinkName, line, tc.wantCode)
					}
				}
				if !strings.Contains(cefLogs[0], "|"+tc.wantCode+"|Request refused|5|") || !strings.Contains(cefLogs[0], "reason="+tc.wantCode) {
					t.Errorf("CEF %q missing literal code %q", cefLogs[0], tc.wantCode)
				}
			})
		}
	})

	// Authenticated routing failures under /access propagate Fiber's 404/405
	// (including Allow header) without emitting any ADR-0095 authentication refusal.
	t.Run("authenticated unknown path and wrong method propagate 404 and 405 without refusals", func(t *testing.T) {
		routeEnv := newTestEnv(t, envOpts{defaultTenant: "t-default"})
		tok := routeEnv.signIdP(t, map[string]any{"realm_access": map[string]any{"roles": []string{"ROLE_M2M"}}})

		resp, _ := routeEnv.do(t, http.MethodGet, "/access/v1/does-not-exist", map[string][]string{
			"Authorization": {"Bearer " + tok},
		})
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("authenticated unknown path status = %d, want 404", resp.StatusCode)
		}
		if got := resp.Header.Get("WWW-Authenticate"); got != "" {
			t.Errorf("404 WWW-Authenticate = %q, want empty", got)
		}

		resp, _ = routeEnv.do(t, http.MethodDelete, "/access/v3/config/policySets", map[string][]string{
			"Authorization": {"Bearer " + tok},
		})
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("authenticated wrong method status = %d, want 405", resp.StatusCode)
		}
		if got := resp.Header.Get("Allow"); !strings.Contains(got, http.MethodGet) {
			t.Errorf("405 Allow = %q, want to contain %q", got, http.MethodGet)
		}
		if got := resp.Header.Get("WWW-Authenticate"); got != "" {
			t.Errorf("405 WWW-Authenticate = %q, want empty", got)
		}

		if got := routeEnv.totalRefusals(t); got != 0 {
			t.Errorf("total refusal metric = %v, want 0", got)
		}
		if len(routeEnv.refusalLog.all()) != 0 || len(routeEnv.auditLog.all()) != 0 || len(routeEnv.cefLog.all()) != 0 {
			t.Errorf("unexpected refusal logs on 404/405: refusal=%v audit=%v cef=%v", routeEnv.refusalLog.all(), routeEnv.auditLog.all(), routeEnv.cefLog.all())
		}
	})
}

func TestParseBearerHeader_RawWhitespace(t *testing.T) {
	cases := []struct {
		name       string
		values     [][]byte
		wantToken  string
		wantReason string
	}{
		{"nil header list", nil, "", ReasonTokenMissing},
		{"empty header list", [][]byte{}, "", ReasonTokenMissing},
		{"empty value", [][]byte{[]byte("")}, "", ReasonTokenMissing},
		{"spaces and tab only", [][]byte{[]byte(" \t ")}, "", ReasonTokenMissing},
		{"single tab only", [][]byte{[]byte("\t")}, "", ReasonTokenMissing},
		{"plain Bearer token", [][]byte{[]byte("Bearer tok")}, "tok", ""},
		{"outer SP and HTAB around Bearer", [][]byte{[]byte(" \t Bearer tok \t ")}, "tok", ""},
		{"outer tabs and mixed case with multiple spaces", [][]byte{[]byte("\t\tbEaReR   tok\t ")}, "tok", ""},
		{"tab between scheme and token", [][]byte{[]byte("Bearer\ttok")}, "", ReasonTokenSchemeInvalid},
		{"Bearer with trailing spaces only", [][]byte{[]byte("Bearer   ")}, "", ReasonTokenSchemeInvalid},
		{"Bearer with trailing tab only", [][]byte{[]byte("Bearer \t ")}, "", ReasonTokenSchemeInvalid},
		{"tab inside credentials", [][]byte{[]byte("Bearer tok1\ttok2")}, "", ReasonTokenSchemeInvalid},
		{"carriage return inside credentials", [][]byte{[]byte("Bearer tok1\rtok2")}, "", ReasonTokenSchemeInvalid},
		{"newline inside credentials", [][]byte{[]byte("Bearer tok1\ntok2")}, "", ReasonTokenSchemeInvalid},
		{"space inside credentials", [][]byte{[]byte("Bearer tok1 tok2")}, "", ReasonTokenSchemeInvalid},
		{"non-Bearer scheme", [][]byte{[]byte("Basic abc")}, "", ReasonTokenSchemeInvalid},
		{"multiple headers", [][]byte{[]byte("Bearer a"), []byte("Bearer b")}, "", ReasonTokenSchemeInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotTok, gotReason := parseBearerHeader(tc.values)
			if gotTok != tc.wantToken || gotReason != tc.wantReason {
				t.Errorf("parseBearerHeader(%q) = (%q, %q), want (%q, %q)", tc.values, gotTok, gotReason, tc.wantToken, tc.wantReason)
			}
		})
	}
}

func TestAuthenticate_SkipsFiberProtocolErrorReplay(t *testing.T) {
	env := newTestEnv(t, envOpts{
		defaultTenant:      "t-default",
		policyManagerRoles: []string{"ROLE_PM"},
	})
	app := fiber.New(fiber.Config{BodyLimit: 16})
	app.Use("/access", env.guard.Authenticate)
	app.Use("/access", func(c fiber.Ctx) error {
		c.Set("X-Downstream-Ran", "1")
		return c.Next()
	})
	app.Post("/access/v1/simplifiedPolicies/domainPolicies/d1", env.guard.Authorize(ClassAdmin, func(c fiber.Ctx) error {
		return c.SendString("ok")
	}))

	// Serve over a real loopback listener because app.Test discards the 413
	// response whenever fasthttp.Server.ServeConn returns ErrBodyTooLarge.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true})
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = app.Shutdown()
		<-serveDone
	})
	baseURL := "http://" + ln.Addr().String()
	client := &http.Client{}

	doPost := func(t *testing.T, bodyStr, authHeader string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/access/v1/simplifiedPolicies/domainPolicies/d1", strings.NewReader(bodyStr))
		if err != nil {
			t.Fatalf("NewRequest() error = %v", err)
		}
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("client.Do() error = %v", err)
		}
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("ReadAll() error = %v", err)
		}
		return resp, string(b)
	}

	oversized := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name string
		auth string
	}{
		{"oversized POST without Authorization", ""},
		{"oversized POST with invalid Bearer", "Bearer bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env.refusalLog.reset()
			env.auditLog.reset()
			env.cefLog.reset()
			before := env.totalRefusals(t)

			resp, _ := doPost(t, oversized, tc.auth)
			if resp.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d, want 413", resp.StatusCode)
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != "" {
				t.Errorf("WWW-Authenticate = %q, want empty on 413 protocol error", got)
			}
			if got := resp.Header.Get("X-Downstream-Ran"); got != "1" {
				t.Errorf("X-Downstream-Ran = %q, want \"1\" (Authenticate must call c.Next() on replay)", got)
			}
			if got := env.totalRefusals(t); got != before {
				t.Errorf("total refusal metric = %v, want %v (no refusal on 413)", got, before)
			}
			if len(env.refusalLog.all()) != 0 || len(env.auditLog.all()) != 0 || len(env.cefLog.all()) != 0 {
				t.Errorf("unexpected logs on 413: refusal=%v audit=%v cef=%v", env.refusalLog.all(), env.auditLog.all(), env.cefLog.all())
			}
		})
	}

	t.Run("within-limit POST without Authorization still returns 401 TOKEN_MISSING", func(t *testing.T) {
		env.refusalLog.reset()
		env.auditLog.reset()
		env.cefLog.reset()
		before := env.refusalCount(t, ReasonTokenMissing)

		resp, body := doPost(t, "ok", "")
		assertRefusalResponse(t, resp, body, http.StatusUnauthorized, "Bearer", "")
		if got := env.refusalCount(t, ReasonTokenMissing); got != before+1 {
			t.Errorf("refusalCount(TOKEN_MISSING) = %v, want %v", got, before+1)
		}
		if len(env.refusalLog.all()) != 1 || len(env.auditLog.all()) != 1 || len(env.cefLog.all()) != 1 {
			t.Errorf("log counts = (%d, %d, %d), want (1, 1, 1)", len(env.refusalLog.all()), len(env.auditLog.all()), len(env.cefLog.all()))
		}
	})

	t.Run("within-limit POST with valid policy manager token succeeds", func(t *testing.T) {
		pmTok := env.signIdP(t, map[string]any{"realm_access": map[string]any{"roles": []string{"ROLE_M2M", "ROLE_PM"}}})
		resp, body := doPost(t, "ok", "Bearer "+pmTok)
		if resp.StatusCode != http.StatusOK || body != "ok" {
			t.Errorf("valid POST = %d %q, want 200 ok", resp.StatusCode, body)
		}
	})

	t.Run("exact 400 status from prior middleware bypasses Authenticate and runs downstream", func(t *testing.T) {
		env400 := newTestEnv(t, envOpts{defaultTenant: "t-default"})
		app400 := fiber.New()
		app400.Use("/access", func(c fiber.Ctx) error {
			c.Status(http.StatusBadRequest)
			return c.Next()
		})
		app400.Use("/access", env400.guard.Authenticate)
		app400.Use("/access", func(c fiber.Ctx) error {
			c.Set("X-After-Auth", "1")
			return nil
		})
		req := httptest.NewRequest(http.MethodGet, "/access/v3/config/policySets", nil)
		resp, err := app400.Test(req)
		if err != nil {
			t.Fatalf("app400.Test() error = %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", resp.StatusCode)
		}
		if got := resp.Header.Get("WWW-Authenticate"); got != "" {
			t.Errorf("WWW-Authenticate = %q, want empty on seeded 400", got)
		}
		if got := resp.Header.Get("X-After-Auth"); got != "1" {
			t.Errorf("X-After-Auth = %q, want \"1\"", got)
		}
		if got := env400.totalRefusals(t); got != 0 {
			t.Errorf("totalRefusals = %v, want 0", got)
		}
	})
}

type stubVerifier struct {
	fn func(ctx context.Context, raw string) (*verify.Token, error)
}

func (s stubVerifier) Verify(ctx context.Context, raw string) (*verify.Token, error) {
	return s.fn(ctx, raw)
}

func TestAuthenticate_CapturesReceivedAtBeforeVerifyAndHandlesNonVerifyErrors(t *testing.T) {
	t.Run("receivedAt recorded before verifier executes", func(t *testing.T) {
		var clock *testClock
		var captured time.Time
		idp := tokentest.NewIssuer()
		t.Cleanup(idp.Close)
		set, err := keys.New(idp.Config(), keys.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := set.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		realVerifier := verify.New(set, verify.Options{})

		env := newTestEnv(t, envOpts{
			defaultTenant: "t-default",
			verifier: stubVerifier{fn: func(ctx context.Context, raw string) (*verify.Token, error) {
				clock.Advance(2 * time.Second)
				return realVerifier.Verify(ctx, raw)
			}},
		})
		clock = env.clock
		startTime := clock.Now()
		var capturedOK, tokOK, tenantOK bool
		env.app.Get("/access/check-time", env.guard.Authorize(ClassSimplifiedRead, func(c fiber.Ctx) error {
			captured, capturedOK = ReceivedAtFromContext(c)
			_, tokOK = TokenFromContext(c)
			_, tenantOK = TenantFromContext(c)
			return c.SendStatus(http.StatusOK)
		}))

		claims := idp.Claims()
		claims["realm_access"] = map[string]any{"roles": []string{"ROLE_M2M"}}
		tok := idp.Sign(claims)
		resp, _ := env.do(t, http.MethodGet, "/access/check-time", map[string][]string{"Authorization": {"Bearer " + tok}})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if !capturedOK || !captured.Equal(startTime) {
			t.Errorf("ReceivedAtFromContext() = (%v, %v), want (%v, true)", captured, capturedOK, startTime)
		}
		if !tokOK || !tenantOK {
			t.Errorf("TokenFromContext ok=%v TenantFromContext ok=%v, want both true", tokOK, tenantOK)
		}
	})

	t.Run("context accessors return false when absent, nil, empty, or zero", func(t *testing.T) {
		app := fiber.New()
		app.Get("/absent", func(c fiber.Ctx) error {
			if _, ok := TokenFromContext(c); ok {
				t.Error("TokenFromContext(absent) ok = true, want false")
			}
			if _, ok := TenantFromContext(c); ok {
				t.Error("TenantFromContext(absent) ok = true, want false")
			}
			if _, ok := ReceivedAtFromContext(c); ok {
				t.Error("ReceivedAtFromContext(absent) ok = true, want false")
			}
			c.Locals(tokenLocalKey, (*verify.Token)(nil))
			c.Locals(tenantLocalKey, "")
			c.Locals(receivedAtLocalKey, time.Time{})
			if _, ok := TokenFromContext(c); ok {
				t.Error("TokenFromContext(nil *verify.Token) ok = true, want false")
			}
			if _, ok := TenantFromContext(c); ok {
				t.Error("TenantFromContext(empty) ok = true, want false")
			}
			if _, ok := ReceivedAtFromContext(c); ok {
				t.Error("ReceivedAtFromContext(zero time) ok = true, want false")
			}
			return c.SendStatus(http.StatusOK)
		})
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/absent", nil))
		if err != nil {
			t.Fatalf("app.Test() error = %v", err)
		}
		_ = resp.Body.Close()
	})

	t.Run("unexpected non-verify error fails closed 500 without leaking internals", func(t *testing.T) {
		env := newTestEnv(t, envOpts{
			defaultTenant: "t-default",
			verifier: stubVerifier{fn: func(context.Context, string) (*verify.Token, error) {
				return nil, errors.New("secret internal failure")
			}},
		})
		resp, body := env.do(t, http.MethodGet, "/access/v3/config/policySets", map[string][]string{"Authorization": {"Bearer any"}})
		if resp.StatusCode != http.StatusInternalServerError || body != "" {
			t.Errorf("unexpected error response = %d %q, want 500 empty", resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			t.Errorf("500 Content-Type = %q, want empty", ct)
		}
	})

	t.Run("TOKEN_ISSUER_UNKNOWN with empty detail omits detail field from refusal log", func(t *testing.T) {
		env := newTestEnv(t, envOpts{
			defaultTenant: "t-default",
			verifier: stubVerifier{fn: func(context.Context, string) (*verify.Token, error) {
				return nil, &verify.Error{Code: verify.CodeIssuerUnknown, Detail: ""}
			}},
		})
		resp, body := env.do(t, http.MethodGet, "/access/v3/config/policySets", map[string][]string{"Authorization": {"Bearer any"}})
		assertRefusalResponse(t, resp, body, http.StatusUnauthorized, `Bearer error="invalid_token"`, "")
		lines := env.refusalLog.all()
		if len(lines) != 1 || strings.Contains(lines[0], "detail=") {
			t.Errorf("refusalLog = %q, want 1 line without detail=", lines)
		}
	})

	t.Run("TOKEN_KEYS_UNAVAILABLE yields 503 with Retry-After 60", func(t *testing.T) {
		env := newTestEnv(t, envOpts{
			defaultTenant: "t-default",
			verifier: stubVerifier{fn: func(context.Context, string) (*verify.Token, error) {
				return nil, &verify.Error{Code: verify.CodeKeysUnavailable, Detail: "jwks unreachable"}
			}},
		})
		resp, body := env.do(t, http.MethodGet, "/access/v3/config/policySets", map[string][]string{"Authorization": {"Bearer any"}})
		assertRefusalResponse(t, resp, body, http.StatusServiceUnavailable, "", "60")
		if got := env.refusalCount(t, ReasonTokenKeysUnavailable); got != 1 {
			t.Errorf("refusalCount(TOKEN_KEYS_UNAVAILABLE) = %v, want 1", got)
		}
	})

	t.Run("Authorize without Authenticate fails closed 500", func(t *testing.T) {
		env := newTestEnv(t, envOpts{defaultTenant: "t-default"})
		env.app.Get("/direct-no-auth", env.guard.Authorize(ClassAdmin, func(c fiber.Ctx) error {
			return c.SendStatus(http.StatusOK)
		}))
		resp, body := env.do(t, http.MethodGet, "/direct-no-auth", nil)
		if resp.StatusCode != http.StatusInternalServerError || body != "" {
			t.Errorf("unauthenticated Authorize = %d %q, want 500 empty", resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			t.Errorf("500 Content-Type = %q, want empty", ct)
		}
	})
}

func TestAuthorize_StrictTenantIDClaimValidation(t *testing.T) {
	env := newTestEnv(t, envOpts{defaultTenant: "t-default"})
	now := time.Now().Unix()

	// Invalid present tenant-id claims must return 401 TOKEN_FORMAT_INVALID
	// even if the request also carries an invalid query tenant_id (Step 2a before 2b).
	invalidPayloads := []struct {
		name string
		raw  []byte
	}{
		{"null", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":null,"realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"number", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":42,"realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"boolean", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":true,"realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"array", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":["t1"],"realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"empty string", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"spaces only", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"   ","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"whitespace with controls", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":" \t\n ","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"129 bytes", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":%q,"realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300, strings.Repeat("a", 129)))},
		{"130 bytes multibyte (65 runes)", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":%q,"realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300, strings.Repeat("\u00e9", 65)))},
		{"NUL byte escape", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"a\u0000b","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"control char 0x1f", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"a\u001fb","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"invalid raw UTF-8 byte", append(append([]byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"a`, env.idpRawIssuer, now-10, now+300)), 0xff), []byte(`b","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`)...)},
		{"lone high surrogate", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"a\uD800b","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"lone low surrogate", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"a\uDC00b","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
		{"two high surrogates", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"a\uD800\uD801b","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300))},
	}
	for _, tc := range invalidPayloads {
		t.Run("reject "+tc.name, func(t *testing.T) {
			env.clock.Advance(time.Second)
			env.auditLog.reset()
			before := env.refusalCount(t, ReasonTokenFormatInvalid)
			tok := env.idpRawSigner(t, tc.raw)
			// Also include an invalid 129-byte query tenant_id to verify Step 2a beats Step 2b.
			resp, body := env.do(t, http.MethodGet, "/access/v1/config/export?tenant_id="+strings.Repeat("x", 129), map[string][]string{
				"Authorization": {"Bearer " + tok},
			})
			assertRefusalResponse(t, resp, body, http.StatusUnauthorized, `Bearer error="invalid_token"`, "")
			if got := env.refusalCount(t, ReasonTokenFormatInvalid); got != before+1 {
				t.Errorf("refusalCount(TOKEN_FORMAT_INVALID) = %v, want %v", got, before+1)
			}
			// Signature verified, so audit record names provider and realm.
			audits := env.auditLog.all()
			if len(audits) == 0 || !strings.Contains(audits[0], `provider="identity-provider"`) || !strings.Contains(audits[0], `realm="raw-realm"`) {
				t.Errorf("audit = %q, want verified provider and realm attribution", audits)
			}
		})
	}

	// Legitimate U+FFFD (escaped and literal), valid surrogate pair, 128-byte boundary,
	// escaped backslash before literal uD800, and untrimmed surrounding spaces are accepted.
	validPayloads := []struct {
		name string
		raw  []byte
		want string
	}{
		{"128 bytes boundary", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":%q,"realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300, strings.Repeat("a", 128))), strings.Repeat("a", 128)},
		{"128 bytes multibyte boundary (64 runes)", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":%q,"realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300, strings.Repeat("\u00e9", 64))), strings.Repeat("\u00e9", 64)},
		{"escaped U+FFFD", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"a\uFFFDb","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300)), "a\uFFFDb"},
		{"literal UTF-8 U+FFFD", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"a`+"\xef\xbf\xbd"+`b","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300)), "a\uFFFDb"},
		{"valid surrogate pair", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"a\uD83D\uDE00b","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300)), "a\U0001F600b"},
		{"escaped backslash before uD800", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"a\\uD800b","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300)), `a\uD800b`},
		{"verbatim surrounding spaces", []byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":" t1 ","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`, env.idpRawIssuer, now-10, now+300)), " t1 "},
	}
	for _, tc := range validPayloads {
		t.Run("accept "+tc.name, func(t *testing.T) {
			tok := env.idpRawSigner(t, tc.raw)
			resp, body := env.do(t, http.MethodGet, "/access/v1/config/export", map[string][]string{
				"Authorization": {"Bearer " + tok},
			})
			if resp.StatusCode != http.StatusOK || body != "export:"+tc.want {
				t.Errorf("response = %d %q, want 200 %q", resp.StatusCode, body, "export:"+tc.want)
			}
		})
	}

	// M2M token with invalid tenant-id claim ignores tenant-id completely.
	m2mBadClaim := env.idpRawSigner(t, []byte(fmt.Sprintf(
		`{"iss":%q,"sub":"svc","iat":%d,"exp":%d,"tenant-id":123,"realm_access":{"roles":["ROLE_M2M"]}}`,
		env.idpRawIssuer, now-10, now+300,
	)))
	resp, body := env.do(t, http.MethodGet, "/access/v1/simplifiedPolicies/allDomains", map[string][]string{
		"Authorization": {"Bearer " + m2mBadClaim},
	})
	if resp.StatusCode != http.StatusOK || body != "simplified:t-default" {
		t.Errorf("M2M with non-string tenant-id = %d %q, want 200 simplified:t-default", resp.StatusCode, body)
	}

	// M2M policy-manager token carrying a valid string tenant-id claim distinct
	// from default and explicit selectors must ignore the claim completely (ADR-0111 R3).
	t.Run("M2M ignores valid string tenant-id claim with and without selectors", func(t *testing.T) {
		pmEnv := newTestEnv(t, envOpts{
			defaultTenant:      "t-default",
			policyManagerRoles: []string{"ROLE_PM"},
		})
		m2mWithValidTenantClaim := pmEnv.signIdP(t, map[string]any{
			"tenant-id":    "t-claim",
			"realm_access": map[string]any{"roles": []string{"ROLE_M2M", "ROLE_PM"}},
		})
		cases := []struct {
			name     string
			target   string
			headers  map[string][]string
			wantBody string
		}{
			{"simplified read without selector uses default", "/access/v1/simplifiedPolicies/allDomains", nil, "simplified:t-default"},
			{"admin route without selector uses default", "/access/v1/config/export", nil, "export:t-default"},
			{"admin route with query selector uses query", "/access/v1/config/export?tenant_id=t-query", nil, "export:t-query"},
			{"admin route with Tenant header uses header", "/access/v1/config/export", map[string][]string{"Tenant": {"t-header"}}, "export:t-header"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				hdrs := map[string][]string{"Authorization": {"Bearer " + m2mWithValidTenantClaim}}
				for k, v := range tc.headers {
					hdrs[k] = v
				}
				resp, body := pmEnv.do(t, http.MethodGet, tc.target, hdrs)
				if resp.StatusCode != http.StatusOK || body != tc.wantBody {
					t.Errorf("response = %d %q, want 200 %q", resp.StatusCode, body, tc.wantBody)
				}
			})
		}
	})
}

func TestAuthorize_R2SelectorChecksAndMismatch(t *testing.T) {
	env := newTestEnv(t, envOpts{
		defaultTenant:      "t-default",
		policyManagerRoles: []string{"ROLE_PM"},
	})
	pmTok := env.signIdP(t, map[string]any{"realm_access": map[string]any{"roles": []string{"ROLE_M2M", "ROLE_PM"}}})
	adminTok := env.signIdP(t, map[string]any{
		"tenant-id":    "t-own",
		"realm_access": map[string]any{"roles": []string{"ROLE_TENANT-ADMIN"}},
	})
	nonAdminTok := env.signIdP(t, map[string]any{"tenant-id": "t-own"})

	// Independent wire-schema assertion for ADR-0111 R9 400 responses (does not
	// reuse production badRequestBody struct tags or model constants).
	assertBadRequestWireSchema := func(t *testing.T, resp *http.Response, body string, wantCount int) {
		t.Helper()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400 (body=%q)", resp.StatusCode, body)
		}
		if got := resp.Header.Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Errorf("Content-Type = %q, want %q", got, "application/json; charset=utf-8")
		}
		if got := resp.Header.Get("Retry-After"); got != "" {
			t.Errorf("Retry-After = %q, want empty on 400", got)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatalf("unmarshal 400 body %q: %v", body, err)
		}
		if len(doc) != 2 {
			t.Errorf("top-level keys = %v, want exact keys [message errors]", doc)
		}
		msg, ok := doc["message"].(string)
		if !ok || strings.TrimSpace(msg) == "" {
			t.Errorf("message = %#v, want non-empty string", doc["message"])
		}
		rawErrs, ok := doc["errors"].([]any)
		if !ok {
			t.Fatalf("errors = %#v, want JSON array", doc["errors"])
		}
		if wantCount > 0 && len(rawErrs) != wantCount {
			t.Errorf("errors count = %d (%v), want %d", len(rawErrs), rawErrs, wantCount)
		}
		if len(rawErrs) == 0 {
			t.Fatalf("errors array is empty, want at least 1 entry")
		}
		for i, item := range rawErrs {
			obj, ok := item.(map[string]any)
			if !ok {
				t.Fatalf("errors[%d] = %#v, want JSON object", i, item)
			}
			for k := range obj {
				if k != "code" && k != "text" && k != "element" {
					t.Errorf("errors[%d] has unexpected field %q", i, k)
				}
			}
			if code, _ := obj["code"].(string); code != "FORMAT_INVALID" {
				t.Errorf("errors[%d].code = %#v, want \"FORMAT_INVALID\"", i, obj["code"])
			}
			if text, _ := obj["text"].(string); strings.TrimSpace(text) == "" {
				t.Errorf("errors[%d].text = %#v, want non-empty string", i, obj["text"])
			}
		}
	}

	// R2 selector 400 errors across read and write routes (including Tenant validated even when tenant_id is valid).
	badSelectors := []struct {
		name      string
		method    string
		target    string
		headers   map[string][]string
		wantCount int
	}{
		{"conflicting query tenant_id on read route", http.MethodGet, "/access/v1/config/export?tenant_id=a&tenant_id=b", nil, 1},
		{"conflicting query tenant_id on write route", http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1?tenant_id=a&tenant_id=b", nil, 1},
		{"conflicting header Tenant on read route", http.MethodGet, "/access/v1/config/export", map[string][]string{"Tenant": {"a", "b"}}, 1},
		{"conflicting header Tenant on write route", http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1", map[string][]string{"Tenant": {"a", "b"}}, 1},
		{"129-byte query tenant_id", http.MethodGet, "/access/v1/config/export?tenant_id=" + strings.Repeat("a", 129), nil, 1},
		{"130-byte multibyte query tenant_id (65 runes)", http.MethodGet, "/access/v1/config/export?tenant_id=" + url.QueryEscape(strings.Repeat("\u00e9", 65)), nil, 1},
		{"valid query with 129-byte Tenant header", http.MethodGet, "/access/v1/config/export?tenant_id=q", map[string][]string{"Tenant": {strings.Repeat("h", 129)}}, 1},
		{"130-byte multibyte Tenant header (65 runes)", http.MethodGet, "/access/v1/config/export", map[string][]string{"Tenant": {strings.Repeat("\u00e9", 65)}}, 1},
		{"both query and header invalid", http.MethodGet, "/access/v1/config/export?tenant_id=a&tenant_id=b", map[string][]string{"Tenant": {"x\u0085y"}}, 2},
		{"control char in query on defaultTenant", http.MethodGet, "/access/v1/technical/defaultTenant?tenant_id=a%00b", nil, 1},
		{"invalid UTF-8 in query", http.MethodGet, "/access/v1/config/export?tenant_id=%ff", nil, 1},
	}
	for _, tc := range badSelectors {
		t.Run(tc.name, func(t *testing.T) {
			hdrs := map[string][]string{"Authorization": {"Bearer " + pmTok}}
			for k, v := range tc.headers {
				hdrs[k] = v
			}
			resp, body := env.do(t, tc.method, tc.target, hdrs)
			assertBadRequestWireSchema(t, resp, body, tc.wantCount)
		})
	}

	// Repeated identical non-empty + empty selectors succeed; tenant_id wins over valid Tenant for M2M.
	resp, body := env.do(t, http.MethodGet, "/access/v1/config/export?tenant_id=&tenant_id=q&tenant_id=q", map[string][]string{
		"Authorization": {"Bearer " + pmTok},
		"Tenant":        {"", "h", "h"},
	})
	if resp.StatusCode != http.StatusOK || body != "export:q" {
		t.Errorf("M2M repeated valid selectors = %d %q, want 200 export:q", resp.StatusCode, body)
	}
	resp, body = env.do(t, http.MethodGet, "/access/v1/config/export", map[string][]string{
		"Authorization": {"Bearer " + pmTok},
		"Tenant":        {"h"},
	})
	if resp.StatusCode != http.StatusOK || body != "export:h" {
		t.Errorf("M2M Tenant header fallback = %d %q, want 200 export:h", resp.StatusCode, body)
	}
	// Exact 128-byte multibyte (64 runes) tenant selector succeeds in query and header.
	mb128 := strings.Repeat("\u00e9", 64)
	resp, body = env.do(t, http.MethodGet, "/access/v1/config/export?tenant_id="+url.QueryEscape(mb128), map[string][]string{
		"Authorization": {"Bearer " + pmTok},
	})
	if resp.StatusCode != http.StatusOK || body != "export:"+mb128 {
		t.Errorf("M2M 128-byte multibyte query selector = %d %q, want 200 export:<128B>", resp.StatusCode, body)
	}
	resp, body = env.do(t, http.MethodGet, "/access/v1/config/export", map[string][]string{
		"Authorization": {"Bearer " + pmTok},
		"Tenant":        {mb128},
	})
	if resp.StatusCode != http.StatusOK || body != "export:"+mb128 {
		t.Errorf("M2M 128-byte multibyte header selector = %d %q, want 200 export:<128B>", resp.StatusCode, body)
	}

	// M2M on ClassDistribution ignores conflicting/oversized selectors (no R2 400).
	resp, body = env.do(t, http.MethodGet, "/access/v3/config/policySets?tenant_id=a&tenant_id=b", map[string][]string{
		"Authorization": {"Bearer " + pmTok},
		"Tenant":        {strings.Repeat("z", 129)},
	})
	if resp.StatusCode != http.StatusOK || body != "dist" {
		t.Errorf("M2M on distribution with bad selectors = %d %q, want 200 dist", resp.StatusCode, body)
	}

	// User token selector mismatch returns 403 CALLER_TENANT_MISMATCH on R2 and R3,
	// even for a non-admin user (Step 2c before Step 3), when Tenant differs while
	// tenant_id matches, and when a later selector differs on ClassDistribution.
	defaultAdminTok := env.signIdP(t, map[string]any{
		"tenant-id":    "t-default",
		"realm_access": map[string]any{"roles": []string{"ROLE_TENANT-ADMIN"}},
	})
	mismatchCases := []struct {
		name    string
		token   string
		target  string
		headers map[string][]string
	}{
		{"admin R2 query mismatch", adminTok, "/access/v1/config/export?tenant_id=other", nil},
		{"admin R2 header mismatch while query matches", adminTok, "/access/v1/config/export?tenant_id=t-own", map[string][]string{"Tenant": {"other"}}},
		{"non-admin R3 query mismatch beats CALLER_NOT_ALLOWED", nonAdminTok, "/access/v3/config/policySets?tenant_id=other", nil},
		{"non-admin R3 header mismatch beats CALLER_NOT_ALLOWED", nonAdminTok, "/access/v3/config/policySets", map[string][]string{"Tenant": {"other"}}},
		{"R3 later query mismatch after matching first value", defaultAdminTok, "/access/v3/config/policySets?tenant_id=t-default&tenant_id=other", nil},
		{"R3 later query mismatch after empty and matching values", defaultAdminTok, "/access/v3/config/policySets?tenant_id=&tenant_id=t-default&tenant_id=other", nil},
		{"R3 later Tenant header mismatch after matching first value", defaultAdminTok, "/access/v3/config/policySets", map[string][]string{"Tenant": {"t-default", "other"}}},
	}
	for _, tc := range mismatchCases {
		t.Run(tc.name, func(t *testing.T) {
			before := env.refusalCount(t, ReasonCallerTenantMismatch)
			hdrs := map[string][]string{"Authorization": {"Bearer " + tc.token}}
			for k, v := range tc.headers {
				hdrs[k] = v
			}
			resp, body := env.do(t, http.MethodGet, tc.target, hdrs)
			assertRefusalResponse(t, resp, body, http.StatusForbidden, "", "")
			if got := env.refusalCount(t, ReasonCallerTenantMismatch); got != before+1 {
				t.Errorf("refusalCount(CALLER_TENANT_MISMATCH) = %v, want %v", got, before+1)
			}
		})
	}

	// Control on R3: repeated empty and matching query/header values succeed for default-tenant admin.
	resp, body = env.do(t, http.MethodGet, "/access/v3/config/policySets?tenant_id=&tenant_id=t-default&tenant_id=", map[string][]string{
		"Authorization": {"Bearer " + defaultAdminTok},
		"Tenant":        {"", "t-default", ""},
	})
	if resp.StatusCode != http.StatusOK || body != "dist" {
		t.Errorf("default admin R3 empty+matching selectors = %d %q, want 200 dist", resp.StatusCode, body)
	}

	// Matching selector on R2 succeeds for tenant admin.
	resp, body = env.do(t, http.MethodGet, "/access/v1/config/export?tenant_id=t-own", map[string][]string{
		"Authorization": {"Bearer " + adminTok},
		"Tenant":        {"t-own"},
	})
	if resp.StatusCode != http.StatusOK || body != "export:t-own" {
		t.Errorf("admin matching selectors = %d %q, want 200 export:t-own", resp.StatusCode, body)
	}

	// ADR-0111 R3/R5/R9 ordering: ADR-0108 R2 selector syntax checks (400 FORMAT_INVALID)
	// run before selector mismatch (403 CALLER_TENANT_MISMATCH), caller authorization
	// (403 CALLER_NOT_ALLOWED), and default-tenant readiness (503 DEFAULT_TENANT_NOT_TRANSLATED).
	claimlessUserTok := env.signIdP(t, map[string]any{
		"realm_access": map[string]any{"roles": []string{"ROLE_VIEWER"}},
	})
	readonlyM2MTok := env.signIdP(t, map[string]any{
		"realm_access": map[string]any{"roles": []string{"ROLE_M2M"}},
	})

	assertFormatInvalid400 := func(t *testing.T, method, token, target string, extraHeaders map[string][]string, unchangedReasons ...string) {
		t.Helper()
		before := make(map[string]float64, len(unchangedReasons))
		for _, r := range unchangedReasons {
			before[r] = env.refusalCount(t, r)
		}
		hdrs := map[string][]string{"Authorization": {"Bearer " + token}}
		for k, v := range extraHeaders {
			hdrs[k] = v
		}
		resp, body := env.do(t, method, target, hdrs)
		assertBadRequestWireSchema(t, resp, body, 1)
		for _, r := range unchangedReasons {
			if got := env.refusalCount(t, r); got != before[r] {
				t.Errorf("refusalCount(%s) = %v, want unchanged %v", r, got, before[r])
			}
		}
	}

	t.Run("conflicting query selector beats CALLER_TENANT_MISMATCH", func(t *testing.T) {
		assertFormatInvalid400(t, http.MethodGet, adminTok, "/access/v1/config/export?tenant_id=other&tenant_id=bad", nil, ReasonCallerTenantMismatch)
	})
	t.Run("oversized query selector beats CALLER_TENANT_MISMATCH", func(t *testing.T) {
		assertFormatInvalid400(t, http.MethodPut, adminTok, "/access/v1/simplifiedPolicies/domainPolicies/d1?tenant_id="+strings.Repeat("x", 129), nil, ReasonCallerTenantMismatch)
	})
	t.Run("oversized query selector beats CALLER_NOT_ALLOWED for claimless user", func(t *testing.T) {
		assertFormatInvalid400(t, http.MethodGet, claimlessUserTok, "/access/v1/config/export?tenant_id="+strings.Repeat("x", 129), nil, ReasonCallerNotAllowed)
	})
	t.Run("conflicting Tenant header beats CALLER_NOT_ALLOWED for claimless user", func(t *testing.T) {
		assertFormatInvalid400(t, http.MethodPut, claimlessUserTok, "/access/v1/simplifiedPolicies/domainPolicies/d1", map[string][]string{"Tenant": {"a", "b"}}, ReasonCallerNotAllowed)
	})
	t.Run("oversized query selector beats CALLER_NOT_ALLOWED for readonly M2M on ClassAdmin", func(t *testing.T) {
		assertFormatInvalid400(t, http.MethodGet, readonlyM2MTok, "/access/v1/config/export?tenant_id="+strings.Repeat("x", 129), nil, ReasonCallerNotAllowed)
	})
	t.Run("conflicting Tenant header beats CALLER_NOT_ALLOWED for readonly M2M on ClassAdmin", func(t *testing.T) {
		assertFormatInvalid400(t, http.MethodPut, readonlyM2MTok, "/access/v1/simplifiedPolicies/domainPolicies/d1", map[string][]string{"Tenant": {"a", "b"}}, ReasonCallerNotAllowed)
	})
	t.Run("disallowed callers without invalid selector return 403 CALLER_NOT_ALLOWED", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			tok  string
		}{
			{"claimless user", claimlessUserTok},
			{"readonly M2M", readonlyM2MTok},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before := env.refusalCount(t, ReasonCallerNotAllowed)
				resp, body := env.do(t, http.MethodGet, "/access/v1/config/export", map[string][]string{"Authorization": {"Bearer " + tc.tok}})
				assertRefusalResponse(t, resp, body, http.StatusForbidden, "", "")
				if got := env.refusalCount(t, ReasonCallerNotAllowed); got != before+1 {
					t.Errorf("refusalCount(CALLER_NOT_ALLOWED) = %v, want %v", got, before+1)
				}
			})
		}
	})

	t.Run("claimless user with valid query selector gets 403 CALLER_NOT_ALLOWED not CALLER_TENANT_MISMATCH", func(t *testing.T) {
		beforeNotAllowed := env.refusalCount(t, "CALLER_NOT_ALLOWED")
		beforeMismatch := env.refusalCount(t, "CALLER_TENANT_MISMATCH")
		resp, body := env.do(t, http.MethodGet, "/access/v1/config/export?tenant_id=some-tenant", map[string][]string{
			"Authorization": {"Bearer " + claimlessUserTok},
		})
		assertRefusalResponse(t, resp, body, http.StatusForbidden, "", "")
		if got := env.refusalCount(t, "CALLER_NOT_ALLOWED"); got != beforeNotAllowed+1 {
			t.Errorf("refusalCount(CALLER_NOT_ALLOWED) = %v, want %v", got, beforeNotAllowed+1)
		}
		if got := env.refusalCount(t, "CALLER_TENANT_MISMATCH"); got != beforeMismatch {
			t.Errorf("refusalCount(CALLER_TENANT_MISMATCH) = %v, want unchanged %v", got, beforeMismatch)
		}
	})

	t.Run("sendBadRequestJSON disables HTML escaping for angle brackets and ampersands", func(t *testing.T) {
		app := fiber.New()
		app.Get("/bad", func(c fiber.Ctx) error {
			return sendBadRequestJSON(c, "a < b & c > d", nil)
		})
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/bad", nil))
		if err != nil {
			t.Fatalf("app.Test() error = %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.Contains(string(b), `"a < b & c > d"`) {
			t.Errorf("sendBadRequestJSON body = %q, want unescaped \"a < b & c > d\"", string(b))
		}
	})

	env.defaultTen.set("")
	defer env.defaultTen.set("t-default")
	t.Run("conflicting query selector beats DEFAULT_TENANT_NOT_TRANSLATED for M2M on defaultTenant", func(t *testing.T) {
		assertFormatInvalid400(t, http.MethodGet, pmTok, "/access/v1/technical/defaultTenant?tenant_id=a&tenant_id=b", nil, ReasonDefaultTenantNotResolved)
	})
	t.Run("control-char query selector beats DEFAULT_TENANT_NOT_TRANSLATED for tenant admin on defaultTenant", func(t *testing.T) {
		assertFormatInvalid400(t, http.MethodGet, adminTok, "/access/v1/technical/defaultTenant?tenant_id=a%00b", nil, ReasonDefaultTenantNotResolved)
	})
	t.Run("valid request on defaultTenant before readiness returns 503", func(t *testing.T) {
		before := env.refusalCount(t, ReasonDefaultTenantNotResolved)
		resp, body := env.do(t, http.MethodGet, "/access/v1/technical/defaultTenant", map[string][]string{"Authorization": {"Bearer " + pmTok}})
		assertRefusalResponse(t, resp, body, http.StatusServiceUnavailable, "", "60")
		if got := env.refusalCount(t, ReasonDefaultTenantNotResolved); got != before+1 {
			t.Errorf("refusalCount(DEFAULT_TENANT_NOT_TRANSLATED) = %v, want %v", got, before+1)
		}
	})
}

func TestAuthorize_CallerMatrixAndDefaultTenantReadiness(t *testing.T) {
	env := newTestEnv(t, envOpts{
		defaultTenant:      "t-default",
		policyManagerRoles: append([]string{""}, ParsePolicyManagerRoles("ROLE_PM, ROLE_ops-sa, bare-no-prefix, ROLE_")...),
	})

	defaultAdmin := env.signIdP(t, map[string]any{
		"tenant-id":    "t-default",
		"realm_access": map[string]any{"roles": []any{123, nil, "ROLE_TENANT-ADMIN"}},
	})
	otherAdmin := env.signIdP(t, map[string]any{
		"tenant-id":    "t-other",
		"realm_access": map[string]any{"roles": []string{"ROLE_TENANT-ADMIN"}},
	})
	claimlessAdmin := env.signIdP(t, map[string]any{
		"realm_access": map[string]any{"roles": []string{"ROLE_TENANT-ADMIN"}},
	})
	nonAdminUser := env.signIdP(t, map[string]any{
		"tenant-id":    "t-default",
		"realm_access": map[string]any{"roles": []string{"ROLE_VIEWER"}},
	})
	// Non-M2M user tokens carrying a configured policy-manager role must never
	// gain policy-manager privileges (ADR-0111 R7 requires M2M eligibility).
	nonM2MUserWithPMRoleAndTenant := env.signIdP(t, map[string]any{
		"tenant-id":    "t-default",
		"realm_access": map[string]any{"roles": []string{"ROLE_PM"}},
	})
	nonM2MUserWithPMRoleClaimless := env.signIdP(t, map[string]any{
		"realm_access": map[string]any{"roles": []string{"ROLE_PM"}},
	})
	idpM2MReadonly := env.signIdP(t, map[string]any{"level": "m2m"})
	idpM2MWithUserTenantAndAdminRole := env.signIdP(t, map[string]any{
		"level":        "m2m",
		"tenant-id":    "t-other",
		"realm_access": map[string]any{"roles": []string{"ROLE_TENANT-ADMIN"}},
	})
	idpKeyManager := env.signIdP(t, map[string]any{"level": "KEY-MANAGER"})
	idpPM := env.signIdP(t, map[string]any{
		"realm_access": map[string]any{"roles": []string{"ROLE_M2M", "bare-no-prefix"}},
	})
	k8sReadonly := env.signK8s(t, "authz-ns", "other-sa", nil)
	k8sNoPrefixRole := env.signK8s(t, "authz-ns", "bare-no-prefix", nil)
	k8sEmptySAName := env.signK8s(t, "authz-ns", "", nil)
	k8sPM := env.signK8s(t, "authz-ns", "ops-sa", nil)
	// Token-kind-specific policy-manager evidence negative and decoupling controls (ADR-0111 R7).
	idpM2MWithK8sSAClaim := env.signIdP(t, map[string]any{
		"realm_access":  map[string]any{"roles": []string{"ROLE_M2M"}},
		"kubernetes.io": map[string]any{"namespace": "authz-ns", "serviceaccount": map[string]any{"name": "ops-sa"}},
	})
	k8sWithRealmPMRoles := env.signK8s(t, "authz-ns", "other-sa", map[string]any{
		"realm_access": map[string]any{"roles": []string{"ROLE_PM", "ROLE_ops-sa"}},
	})
	k8sMatchingSubNonMatchingSAName := env.signK8s(t, "authz-ns", "other-sa", map[string]any{
		"sub": "system:serviceaccount:authz-ns:ops-sa",
	})
	k8sNonMatchingSubMatchingSAName := env.signK8s(t, "authz-ns", "ops-sa", map[string]any{
		"sub": "system:serviceaccount:authz-ns:other-sa",
	})

	routes := []struct {
		name   string
		method string
		path   string
	}{
		{"dist", http.MethodGet, "/access/v3/config/policySets"},
		{"simplified", http.MethodGet, "/access/v1/simplifiedPolicies/allDomains"},
		{"defaultTenant", http.MethodGet, "/access/v1/technical/defaultTenant"},
		{"adminWrite", http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1"},
	}

	matrix := []struct {
		caller string
		token  string
		want   [4]int // dist, simplified, defaultTenant, adminWrite
	}{
		{"default-tenant admin", defaultAdmin, [4]int{200, 200, 200, 200}},
		{"non-default-tenant admin", otherAdmin, [4]int{403, 200, 200, 200}},
		{"claimless user with admin role", claimlessAdmin, [4]int{403, 403, 403, 403}},
		{"non-admin user with default tenant-id", nonAdminUser, [4]int{403, 403, 403, 403}},
		{"non-M2M user with PM role and tenant-id", nonM2MUserWithPMRoleAndTenant, [4]int{403, 403, 403, 403}},
		{"non-M2M user with PM role without tenant-id", nonM2MUserWithPMRoleClaimless, [4]int{403, 403, 403, 403}},
		{"IdP M2M readonly (level=m2m)", idpM2MReadonly, [4]int{200, 200, 200, 403}},
		{"IdP M2M carrying non-default tenant-id and ROLE_TENANT-ADMIN stays readonly M2M", idpM2MWithUserTenantAndAdminRole, [4]int{200, 200, 200, 403}},
		{"IdP M2M readonly (level=KEY-MANAGER)", idpKeyManager, [4]int{200, 200, 200, 403}},
		{"IdP M2M with K8s SA claim only stays readonly", idpM2MWithK8sSAClaim, [4]int{200, 200, 200, 403}},
		{"IdP M2M policy manager", idpPM, [4]int{200, 200, 200, 200}},
		{"K8s SA readonly", k8sReadonly, [4]int{200, 200, 200, 403}},
		{"K8s SA with realm PM roles only stays readonly", k8sWithRealmPMRoles, [4]int{200, 200, 200, 403}},
		{"K8s SA matching sub suffix but non-matching sa name stays readonly", k8sMatchingSubNonMatchingSAName, [4]int{200, 200, 200, 403}},
		{"K8s SA non-matching sub suffix but matching sa name is policy manager", k8sNonMatchingSubMatchingSAName, [4]int{200, 200, 200, 200}},
		{"K8s SA matching non-ROLE_ entry stays readonly", k8sNoPrefixRole, [4]int{200, 200, 200, 403}},
		{"K8s SA with empty name never matches bare ROLE_", k8sEmptySAName, [4]int{200, 200, 200, 403}},
		{"K8s SA policy manager", k8sPM, [4]int{200, 200, 200, 200}},
	}

	for _, row := range matrix {
		for i, r := range routes {
			t.Run(row.caller+"/"+r.name, func(t *testing.T) {
				before := env.refusalCount(t, ReasonCallerNotAllowed)
				resp, body := env.do(t, r.method, r.path, map[string][]string{"Authorization": {"Bearer " + row.token}})
				if row.want[i] == http.StatusOK {
					if resp.StatusCode != http.StatusOK {
						t.Errorf("status = %d, want 200 (body=%q)", resp.StatusCode, body)
					}
					return
				}
				assertRefusalResponse(t, resp, body, row.want[i], "", "")
				if got := env.refusalCount(t, ReasonCallerNotAllowed); got != before+1 {
					t.Errorf("refusalCount(CALLER_NOT_ALLOWED) = %v, want %v", got, before+1)
				}
			})
		}
	}

	// M2M callers carrying a tenant-id claim are not subject to user-token selector
	// matching and resolve the caller-supplied selector instead (ADR-0111 R3).
	t.Run("IdP M2M carrying tenant-id ignores user mismatch check and uses query selector", func(t *testing.T) {
		resp, body := env.do(t, http.MethodGet, "/access/v1/simplifiedPolicies/allDomains?tenant_id=t-different", map[string][]string{
			"Authorization": {"Bearer " + idpM2MWithUserTenantAndAdminRole},
		})
		if resp.StatusCode != http.StatusOK || body != "simplified:t-different" {
			t.Errorf("GET simplifiedPolicies with M2M carrying tenant-id = (%d, %q), want (200, %q)", resp.StatusCode, body, "simplified:t-different")
		}
	})

	// Default empty PolicyManagerRoles denies all M2M callers on ClassAdmin while
	// still admitting them on ClassDistribution and ClassSimplifiedRead (ADR-0111 R7).
	t.Run("default empty PolicyManagerRoles denies all M2M writes", func(t *testing.T) {
		emptyEnv := newTestEnv(t, envOpts{defaultTenant: "t-default"})
		// Positive-control Guard backed by the exact same verifier and default tenant
		// with PolicyManagerRoles configured, exercising the exact same token strings.
		configuredGuard, err := New(Config{
			Verifier:           emptyEnv.guard.verifier,
			DefaultTenant:      emptyEnv.defaultTen,
			PolicyManagerRoles: []string{"ROLE_PM", "ROLE_ops-sa"},
			RefusalLog:         &testLogger{},
			AuditLog:           &testLogger{},
			CEFLog:             &testLogger{},
			Registerer:         prometheus.NewRegistry(),
			Now:                emptyEnv.clock.Now,
		})
		if err != nil {
			t.Fatalf("New(configuredGuard) error = %v", err)
		}
		configuredApp := fiber.New()
		configuredApp.Use("/access", configuredGuard.Authenticate)
		configuredApp.Put("/access/v1/simplifiedPolicies/domainPolicies/d1", configuredGuard.Authorize(ClassAdmin, func(c fiber.Ctx) error {
			return c.SendString("admin-ok")
		}))

		idpM2MWithRole := emptyEnv.signIdP(t, map[string]any{
			"realm_access": map[string]any{"roles": []string{"ROLE_M2M", "ROLE_PM"}},
		})
		k8sSA := emptyEnv.signK8s(t, "authz-ns", "ops-sa", nil)

		for _, tc := range []struct {
			name string
			tok  string
		}{
			{"IdP M2M with ROLE_PM", idpM2MWithRole},
			{"K8s SA ops-sa", k8sSA},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before := emptyEnv.refusalCount(t, ReasonCallerNotAllowed)
				resp, body := emptyEnv.do(t, http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1", map[string][]string{
					"Authorization": {"Bearer " + tc.tok},
				})
				assertRefusalResponse(t, resp, body, http.StatusForbidden, "", "")
				if got := emptyEnv.refusalCount(t, ReasonCallerNotAllowed); got != before+1 {
					t.Errorf("refusalCount(CALLER_NOT_ALLOWED) = %v, want %v", got, before+1)
				}
				for _, allowedPath := range []string{"/access/v3/config/policySets", "/access/v1/simplifiedPolicies/allDomains"} {
					resp, body := emptyEnv.do(t, http.MethodGet, allowedPath, map[string][]string{
						"Authorization": {"Bearer " + tc.tok},
					})
					if resp.StatusCode != http.StatusOK {
						t.Errorf("GET %s = %d %q, want 200", allowedPath, resp.StatusCode, body)
					}
				}
				// Positive control: the exact same token succeeds on ClassAdmin when configured.
				req := httptest.NewRequest(http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1", nil)
				req.Header.Set("Authorization", "Bearer "+tc.tok)
				ctrlResp, err := configuredApp.Test(req)
				if err != nil {
					t.Fatalf("configuredApp.Test() error = %v", err)
				}
				ctrlBody, _ := io.ReadAll(ctrlResp.Body)
				_ = ctrlResp.Body.Close()
				if ctrlResp.StatusCode != http.StatusOK || string(ctrlBody) != "admin-ok" {
					t.Errorf("positive control PUT ClassAdmin = %d %q, want 200 admin-ok", ctrlResp.StatusCode, string(ctrlBody))
				}
			})
		}
	})

	// HEAD parity on both admitted and refused GET routes.
	for _, tc := range []struct {
		name   string
		token  string
		target string
		want   int
	}{
		{"HEAD admitted", defaultAdmin, "/access/v3/config/policySets", 200},
		{"HEAD refused 403", otherAdmin, "/access/v3/config/policySets", 403},
		{"HEAD refused 401", "", "/access/v3/config/policySets", 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hdrs map[string][]string
			if tc.token != "" {
				hdrs = map[string][]string{"Authorization": {"Bearer " + tc.token}}
			}
			resp, body := env.do(t, http.MethodHead, tc.target, hdrs)
			if resp.StatusCode != tc.want || body != "" {
				t.Errorf("HEAD %s = %d %q, want %d empty", tc.target, resp.StatusCode, body, tc.want)
			}
		})
	}

	// Pre-readiness (defaultTenant.ID() == ""): ADR-0111 R5 vs R8 ordering.
	env.defaultTen.set("")
	preReady := []struct {
		name       string
		method     string
		target     string
		headers    map[string][]string
		token      string
		wantStatus int
		wantBody   string
		wantReason string
	}{
		{"M2M on distribution does not need default tenant", http.MethodGet, "/access/v3/config/policySets", nil, idpM2MReadonly, 200, "dist", ""},
		{"M2M on simplified read without selector gets 503", http.MethodGet, "/access/v1/simplifiedPolicies/allDomains", nil, idpM2MReadonly, 503, "", ReasonDefaultTenantNotResolved},
		{"M2M on simplified read with query tenant_id succeeds", http.MethodGet, "/access/v1/simplifiedPolicies/allDomains?tenant_id=t-q", nil, idpM2MReadonly, 200, "simplified:t-q", ""},
		{"M2M on simplified read with Tenant header only succeeds", http.MethodGet, "/access/v1/simplifiedPolicies/allDomains", map[string][]string{"Tenant": {"t-h"}}, idpM2MReadonly, 200, "simplified:t-h", ""},
		{"tenant admin on simplified read without selector succeeds", http.MethodGet, "/access/v1/simplifiedPolicies/allDomains", nil, otherAdmin, 200, "simplified:t-other", ""},
		{"non-admin user on simplified read gets 403 before R5", http.MethodGet, "/access/v1/simplifiedPolicies/allDomains", nil, nonAdminUser, 403, "", ReasonCallerNotAllowed},
		{"M2M on admin write with query tenant_id succeeds", http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1?tenant_id=t1", nil, idpPM, 200, "admin:t1", ""},
		{"M2M on admin write with Tenant header only succeeds", http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1", map[string][]string{"Tenant": {"t-h"}}, idpPM, 200, "admin:t-h", ""},
		{"M2M on admin write without tenant gets 503", http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1", nil, idpPM, 503, "", ReasonDefaultTenantNotResolved},
		{"readonly M2M on admin write without tenant gets 403 before R5", http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1", nil, idpM2MReadonly, 403, "", ReasonCallerNotAllowed},
		{"tenant admin on distribution gets 503", http.MethodGet, "/access/v3/config/policySets", nil, defaultAdmin, 503, "", ReasonDefaultTenantNotResolved},
		{"non-admin user on distribution gets 403 before R5", http.MethodGet, "/access/v3/config/policySets", nil, nonAdminUser, 403, "", ReasonCallerNotAllowed},
		{"tenant admin on own R2 admin route succeeds without default tenant", http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1", nil, otherAdmin, 200, "admin:t-other", ""},
		{"M2M on defaultTenant gets 503", http.MethodGet, "/access/v1/technical/defaultTenant", nil, idpM2MReadonly, 503, "", ReasonDefaultTenantNotResolved},
		{"M2M on defaultTenant with valid query tenant_id still gets 503", http.MethodGet, "/access/v1/technical/defaultTenant?tenant_id=t-explicit", nil, idpM2MReadonly, 503, "", ReasonDefaultTenantNotResolved},
		{"tenant admin on defaultTenant gets 503", http.MethodGet, "/access/v1/technical/defaultTenant", nil, otherAdmin, 503, "", ReasonDefaultTenantNotResolved},
		{"tenant admin on defaultTenant with matching Tenant header still gets 503", http.MethodGet, "/access/v1/technical/defaultTenant", map[string][]string{"Tenant": {"t-other"}}, otherAdmin, 503, "", ReasonDefaultTenantNotResolved},
		{"claimless user on defaultTenant gets 403 before R5", http.MethodGet, "/access/v1/technical/defaultTenant", nil, claimlessAdmin, 403, "", ReasonCallerNotAllowed},
	}
	for _, tc := range preReady {
		t.Run("pre-readiness/"+tc.name, func(t *testing.T) {
			before := 0.0
			if tc.wantReason != "" {
				before = env.refusalCount(t, tc.wantReason)
			}
			hdrs := map[string][]string{"Authorization": {"Bearer " + tc.token}}
			for k, v := range tc.headers {
				hdrs[k] = v
			}
			resp, body := env.do(t, tc.method, tc.target, hdrs)
			if tc.wantStatus == http.StatusOK {
				if resp.StatusCode != http.StatusOK || body != tc.wantBody {
					t.Errorf("response = %d %q, want 200 %q", resp.StatusCode, body, tc.wantBody)
				}
				return
			}
			retryAfter := ""
			if tc.wantStatus == http.StatusServiceUnavailable {
				retryAfter = "60"
			}
			assertRefusalResponse(t, resp, body, tc.wantStatus, "", retryAfter)
			if got := env.refusalCount(t, tc.wantReason); got != before+1 {
				t.Errorf("refusalCount(%s) = %v, want %v", tc.wantReason, got, before+1)
			}
		})
	}
}

func TestAuthorize_Layer2RefusalsAttributeVerifiedTokenSource(t *testing.T) {
	env := newTestEnv(t, envOpts{defaultTenant: "t-default"})
	env.app.Get("/access/unknown-class", env.guard.Authorize(RouteClass(99), func(c fiber.Ctx) error {
		return c.SendStatus(http.StatusOK)
	}))

	now := time.Now().Unix()
	badTenantClaimTok := env.idpRawSigner(t, []byte(fmt.Sprintf(
		`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"","realm_access":{"roles":["ROLE_TENANT-ADMIN"]}}`,
		env.idpRawIssuer, now-10, now+300,
	)))
	otherAdminTok := env.signIdP(t, map[string]any{
		"tenant-id":    "t-other",
		"realm_access": map[string]any{"roles": []string{"ROLE_TENANT-ADMIN"}},
	})
	nonAdminTok := env.signIdP(t, map[string]any{
		"tenant-id":    "t-default",
		"realm_access": map[string]any{"roles": []string{"ROLE_VIEWER"}},
	})

	// Use literal contract reason codes independent of package Reason* constants.
	cases := []struct {
		name           string
		defaultTenant  string
		token          string
		target         string
		wantStatus     int
		wantWWWAuth    string
		wantRetryAfter string
		wantReason     string
		wantRealm      string
		wantCEFSever   string
	}{
		{"invalid tenant-id claim TOKEN_FORMAT_INVALID", "t-default", badTenantClaimTok, "/access/v1/config/export", http.StatusUnauthorized, `Bearer error="invalid_token"`, "", "TOKEN_FORMAT_INVALID", "raw-realm", "|5|"},
		{"selector mismatch CALLER_TENANT_MISMATCH", "t-default", otherAdminTok, "/access/v1/config/export?tenant_id=wrong", http.StatusForbidden, "", "", "CALLER_TENANT_MISMATCH", tokentest.Realm, "|5|"},
		{"non-admin on ClassSimplifiedRead CALLER_NOT_ALLOWED", "t-default", nonAdminTok, "/access/v1/simplifiedPolicies/allDomains", http.StatusForbidden, "", "", "CALLER_NOT_ALLOWED", tokentest.Realm, "|5|"},
		{"non-admin on ClassAdmin CALLER_NOT_ALLOWED", "t-default", nonAdminTok, "/access/v1/config/export", http.StatusForbidden, "", "", "CALLER_NOT_ALLOWED", tokentest.Realm, "|5|"},
		{"unknown RouteClass CALLER_NOT_ALLOWED", "t-default", otherAdminTok, "/access/unknown-class", http.StatusForbidden, "", "", "CALLER_NOT_ALLOWED", tokentest.Realm, "|5|"},
		{"default-tenant readiness DEFAULT_TENANT_NOT_TRANSLATED", "", otherAdminTok, "/access/v3/config/policySets", http.StatusServiceUnavailable, "", "60", "DEFAULT_TENANT_NOT_TRANSLATED", tokentest.Realm, "|7|"},
		{"non-default admin on distribution CALLER_NOT_ALLOWED", "t-default", otherAdminTok, "/access/v3/config/policySets", http.StatusForbidden, "", "", "CALLER_NOT_ALLOWED", tokentest.Realm, "|5|"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env.defaultTen.set(tc.defaultTenant)
			env.clock.Advance(time.Second)
			env.refusalLog.reset()
			env.auditLog.reset()
			env.cefLog.reset()
			before := env.refusalCount(t, tc.wantReason)

			resp, body := env.do(t, http.MethodGet, tc.target, map[string][]string{
				"Authorization": {"Bearer " + tc.token},
			})
			assertRefusalResponse(t, resp, body, tc.wantStatus, tc.wantWWWAuth, tc.wantRetryAfter)
			if got := env.refusalCount(t, tc.wantReason); got != before+1 {
				t.Errorf("refusalCount(%q) = %v, want %v", tc.wantReason, got, before+1)
			}

			refLogs := env.refusalLog.all()
			audLogs := env.auditLog.all()
			cefLogs := env.cefLog.all()
			if len(refLogs) != 1 || len(audLogs) != 1 || len(cefLogs) != 1 {
				t.Fatalf("emitted counts = (%d, %d, %d), want (1, 1, 1)", len(refLogs), len(audLogs), len(cefLogs))
			}
			wantProv := fmt.Sprintf("provider=%q", keys.IdentityProviderID)
			wantRealm := fmt.Sprintf("realm=%q", tc.wantRealm)
			wantReasonKV := "reason_code=" + tc.wantReason
			for sinkName, line := range map[string]string{"refusal": refLogs[0], "audit": audLogs[0]} {
				if !strings.Contains(line, wantReasonKV) || !strings.Contains(line, wantProv) || !strings.Contains(line, wantRealm) {
					t.Errorf("%s line %q missing %s / %s / %s", sinkName, line, wantReasonKV, wantProv, wantRealm)
				}
			}
			wantCEFHeader := "|" + tc.wantReason + "|Request refused" + tc.wantCEFSever
			wantCEFReason := "reason=" + tc.wantReason
			wantCS1 := fmt.Sprintf("cs1=%s/%s cs1Label=tokenSource", keys.IdentityProviderID, tc.wantRealm)
			if !strings.Contains(cefLogs[0], wantCEFHeader) || !strings.Contains(cefLogs[0], wantCEFReason) || !strings.Contains(cefLogs[0], wantCS1) {
				t.Errorf("CEF %q missing %q, %q, or %q", cefLogs[0], wantCEFHeader, wantCEFReason, wantCS1)
			}
		})
	}
}

func TestAuthorize_StrictRawRoleAndServiceAccountComparisons(t *testing.T) {
	// Configure roles containing a genuine U+FFFD replacement character so we
	// prove malformed UTF-8 / lone UTF-16 surrogates in JWT claims never match it.
	env := newTestEnv(t, envOpts{
		defaultTenant:      "t-default",
		tenantAdminRole:    "ROLE_ADMIN_\uFFFD",
		policyManagerRoles: []string{"ROLE_PM_\uFFFD", "ROLE_SA_\uFFFD"},
	})
	now := time.Now().Unix()

	// Genuine U+FFFD matches for tenant admin, IdP PM, and K8s PM.
	genAdmin := env.idpRawSigner(t, []byte(fmt.Sprintf(
		`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"t1","realm_access":{"roles":["ROLE_ADMIN_\uFFFD"]}}`,
		env.idpRawIssuer, now-10, now+300,
	)))
	genIdPPM := env.idpRawSigner(t, []byte(fmt.Sprintf(
		`{"iss":%q,"sub":"s","iat":%d,"exp":%d,"realm_access":{"roles":["ROLE_M2M","ROLE_PM_\uFFFD"]}}`,
		env.idpRawIssuer, now-10, now+300,
	)))
	// Non-string and malformed string entries preceding a matching PM role must
	// be skipped rather than aborting hasAnyRealmRole.
	mixedIdPPM := env.idpRawSigner(t, []byte(fmt.Sprintf(
		`{"iss":%q,"sub":"s","iat":%d,"exp":%d,"realm_access":{"roles":[123,null,"bad\uD800","ROLE_M2M","ROLE_PM_\uFFFD"]}}`,
		env.idpRawIssuer, now-10, now+300,
	)))
	genK8sPM := env.k8sRawSigner(t, []byte(fmt.Sprintf(
		`{"iss":%q,"sub":"system:serviceaccount:authz-ns:SA_\uFFFD","aud":["netcracker"],"iat":%d,"exp":%d,"kubernetes.io":{"namespace":"authz-ns","serviceaccount":{"name":"SA_\uFFFD"}}}`,
		env.k8sRawIssuer, now-10, now+300,
	)))
	for _, tc := range []struct {
		name string
		tok  string
	}{
		{"genuine U+FFFD tenant admin", genAdmin},
		{"genuine U+FFFD IdP PM", genIdPPM},
		{"mixed non-string and malformed elements before matching IdP PM role", mixedIdPPM},
		{"genuine U+FFFD K8s SA PM", genK8sPM},
	} {
		t.Run("accept "+tc.name, func(t *testing.T) {
			resp, _ := env.do(t, http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1", map[string][]string{
				"Authorization": {"Bearer " + tc.tok},
			})
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status = %d, want 200", resp.StatusCode)
			}
		})
	}

	// Lone high surrogate or invalid UTF-8 byte in role or SA name must NOT match U+FFFD.
	malformedAdmin := env.idpRawSigner(t, []byte(fmt.Sprintf(
		`{"iss":%q,"sub":"u","iat":%d,"exp":%d,"tenant-id":"t1","realm_access":{"roles":["ROLE_ADMIN_\uD800"]}}`,
		env.idpRawIssuer, now-10, now+300,
	)))
	malformedIdPPM := env.idpRawSigner(t, append(append([]byte(fmt.Sprintf(
		`{"iss":%q,"sub":"s","iat":%d,"exp":%d,"realm_access":{"roles":["ROLE_M2M","ROLE_PM_`,
		env.idpRawIssuer, now-10, now+300,
	)), 0xff), []byte(`"]}}`)...))
	malformedK8sPM := env.k8sRawSigner(t, []byte(fmt.Sprintf(
		`{"iss":%q,"sub":"system:serviceaccount:authz-ns:bad","aud":["netcracker"],"iat":%d,"exp":%d,"kubernetes.io":{"namespace":"authz-ns","serviceaccount":{"name":"SA_\uD800"}}}`,
		env.k8sRawIssuer, now-10, now+300,
	)))
	for _, tc := range []struct {
		name string
		tok  string
	}{
		{"lone surrogate tenant admin role", malformedAdmin},
		{"invalid UTF-8 IdP PM role", malformedIdPPM},
		{"lone surrogate K8s SA name", malformedK8sPM},
	} {
		t.Run("reject "+tc.name, func(t *testing.T) {
			resp, body := env.do(t, http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1", map[string][]string{
				"Authorization": {"Bearer " + tc.tok},
			})
			assertRefusalResponse(t, resp, body, http.StatusForbidden, "", "")
		})
	}

	// Byte-for-byte policy-manager role matching: wrong case and surrounding
	// whitespace must be denied while the exact role succeeds (ADR-0111 R7).
	t.Run("near-matching policy-manager roles differing in case or whitespace are denied", func(t *testing.T) {
		exactEnv := newTestEnv(t, envOpts{
			defaultTenant:      "t-default",
			policyManagerRoles: []string{"ROLE_PM"},
		})
		for _, tc := range []struct {
			name       string
			role       string
			wantStatus int
		}{
			{"wrong case", "role_pm", http.StatusForbidden},
			{"surrounding spaces", " ROLE_PM ", http.StatusForbidden},
			{"exact matching ROLE_PM", "ROLE_PM", http.StatusOK},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tok := exactEnv.signIdP(t, map[string]any{
					"realm_access": map[string]any{"roles": []string{"ROLE_M2M", tc.role}},
				})
				before := exactEnv.refusalCount(t, "CALLER_NOT_ALLOWED")
				resp, body := exactEnv.do(t, http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/d1", map[string][]string{
					"Authorization": {"Bearer " + tok},
				})
				if tc.wantStatus == http.StatusOK {
					if resp.StatusCode != http.StatusOK {
						t.Errorf("exact match status = %d %q, want 200", resp.StatusCode, body)
					}
					return
				}
				assertRefusalResponse(t, resp, body, http.StatusForbidden, "", "")
				if got := exactEnv.refusalCount(t, "CALLER_NOT_ALLOWED"); got != before+1 {
					t.Errorf("refusalCount(CALLER_NOT_ALLOWED) = %v, want %v", got, before+1)
				}
			})
		}
	})
}

func TestRefusal_DefaultRequestIDGeneratesDistinctUUIDv4AcrossSinks(t *testing.T) {
	idp := tokentest.NewIssuer()
	t.Cleanup(idp.Close)
	set, err := keys.New(idp.RealmConfig(), keys.Options{})
	if err != nil {
		t.Fatal(err)
	}
	refLog := &testLogger{}
	audLog := &testLogger{}
	cefLog := &testLogger{}
	guard, err := New(Config{
		Verifier:      verify.New(set, verify.Options{}),
		DefaultTenant: newStaticDefaultTenant("t-default"),
		RefusalLog:    refLog,
		AuditLog:      audLog,
		CEFLog:        cefLog,
		Registerer:    prometheus.NewRegistry(),
		Now:           newTestClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)).Now,
		// NewRequestID intentionally nil to test production uuid.NewString default.
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	app := fiber.New()
	app.Use("/access", guard.Authenticate)

	sendNoID := func() string {
		req := httptest.NewRequest(http.MethodGet, "/access/v3/config/policySets", nil)
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("app.Test() error = %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
		id := resp.Header.Get("X-Request-Id")
		parsed, err := uuid.Parse(id)
		if err != nil || parsed.Version() != 4 {
			t.Fatalf("response X-Request-Id = %q (err=%v, ver=%v), want valid UUIDv4", id, err, parsed.Version())
		}
		return id
	}

	id1 := sendNoID()
	id2 := sendNoID()
	if id1 == id2 {
		t.Fatalf("generated request IDs are not distinct: %q == %q", id1, id2)
	}

	refLines := refLog.all()
	audLines := audLog.all()
	cefLines := cefLog.all()
	if len(refLines) != 2 || len(audLines) != 2 || len(cefLines) != 2 {
		t.Fatalf("emitted counts = (%d, %d, %d), want (2, 2, 2)", len(refLines), len(audLines), len(cefLines))
	}
	for i, id := range []string{id1, id2} {
		quoted := fmt.Sprintf("request_id=%q", id)
		if !strings.Contains(refLines[i], quoted) {
			t.Errorf("refusal[%d] %q missing %s", i, refLines[i], quoted)
		}
		if !strings.Contains(audLines[i], quoted) {
			t.Errorf("audit[%d] %q missing %s", i, audLines[i], quoted)
		}
		if !strings.Contains(cefLines[i], "requestId="+id+" ") {
			t.Errorf("cef[%d] %q missing requestId=%s", i, cefLines[i], id)
		}
	}
}

func TestRefusal_RateLimitingIssuerUnknownLoggingCEFAndMetrics(t *testing.T) {
	env := newTestEnv(t, envOpts{defaultTenant: "t-default"})

	// Build an untrusted-issuer JWT so verify returns TOKEN_ISSUER_UNKNOWN with
	// unverified iss in Detail and empty ProviderID/Realm.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k1"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://evil.example/realm","sub":"x","exp":9999999999,"iat":1}`))
	unknownTok := hdr + "." + pay + ".c2ln"

	// Send refusalAuditBurst + 3 requests at the same timestamp:
	// first 10 are within limit (audit, CEF, and iss detail in app log),
	// remaining 3 are rate-limited (no audit/CEF, no iss in app log, but app log and metric still fire).
	total := refusalAuditBurst + 3
	for range total {
		resp, body := env.do(t, http.MethodGet, "/access/v3/config/policySets", map[string][]string{
			"Authorization": {"Bearer " + unknownTok},
			"X-Request-Id":  {"fixed-req-id"},
		})
		assertRefusalResponse(t, resp, body, http.StatusUnauthorized, `Bearer error="invalid_token"`, "")
		if got := resp.Header.Get("X-Request-Id"); got != "fixed-req-id" {
			t.Fatalf("X-Request-Id = %q, want fixed-req-id", got)
		}
	}

	if got := env.refusalCount(t, ReasonTokenIssuerUnknown); got != float64(total) {
		t.Errorf("metric count = %v, want %d (counted even when rate-limited)", got, total)
	}
	if got := len(env.auditLog.all()); got != refusalAuditBurst {
		t.Errorf("audit records = %d, want %d", got, refusalAuditBurst)
	}
	if got := len(env.cefLog.all()); got != refusalAuditBurst {
		t.Errorf("CEF events = %d, want %d", got, refusalAuditBurst)
	}
	refusals := env.refusalLog.all()
	if len(refusals) != total {
		t.Fatalf("refusal log lines = %d, want %d", len(refusals), total)
	}
	for i, line := range refusals {
		if strings.Contains(line, unknownTok) {
			t.Errorf("refusal line %d leaked raw token", i)
		}
		if strings.Contains(line, "provider=") {
			t.Errorf("refusal line %d named provider for unverified token: %s", i, line)
		}
		hasIss := strings.Contains(line, "https://evil.example/realm")
		if i < refusalAuditBurst && !hasIss {
			t.Errorf("within-limit refusal line %d missing iss detail: %s", i, line)
		}
		if i >= refusalAuditBurst && hasIss {
			t.Errorf("rate-limited refusal line %d leaked unverified iss: %s", i, line)
		}
	}

	// Advancing clock by 1s refills 5 tokens and permits audit/CEF again.
	env.clock.Advance(time.Second)
	env.auditLog.reset()
	resp, body := env.do(t, http.MethodGet, "/access/v3/config/policySets", map[string][]string{
		"Authorization": {"Bearer " + unknownTok},
	})
	assertRefusalResponse(t, resp, body, http.StatusUnauthorized, `Bearer error="invalid_token"`, "")
	if got := len(env.auditLog.all()); got != 1 {
		t.Errorf("audit records after 1s refill = %d, want 1", got)
	}

	// CEF escaping and verified-source attribution.
	ev := RefusalEvent{
		RequestID:  "id=1\\2\r\n3",
		Method:     "GET",
		Path:       "/access/a|b=c\\d\r\ne",
		ClientIP:   "10.0.0.1",
		Status:     http.StatusServiceUnavailable,
		ReasonCode: ReasonDefaultTenantNotResolved,
		ProviderID: "identity-provider",
		Realm:      "tenant-a",
	}
	cef := FormatCEFEvent(ev)
	for _, want := range []string{
		"CEF:0|Netcracker|authz-policy-admin|1.0|DEFAULT_TENANT_NOT_TRANSLATED|Request refused|7|",
		`requestId=id\=1\\2\r\n3`,
		`request=/access/a|b\=c\\d\r\ne`,
		`cs1=identity-provider/tenant-a cs1Label=tokenSource`,
	} {
		if !strings.Contains(cef, want) {
			t.Errorf("CEF %q missing %q", cef, want)
		}
	}
	audit := FormatAuditRecord(ev)
	for _, want := range []string{
		`event=authz_refusal`,
		`status=503`,
		`reason_code=DEFAULT_TENANT_NOT_TRANSLATED`,
		`provider="identity-provider"`,
		`realm="tenant-a"`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit %q missing %q", audit, want)
		}
	}

	// CEF escaping preserves valid UTF-8 for invalid bytes and keeps valid Unicode intact.
	malformedEv := RefusalEvent{
		RequestID:  "bad-\xff-\xc3-id",
		Method:     "GET",
		Path:       "/access/p-\xff/ok-\u00e9-\U0001F600-\uFFFD",
		ClientIP:   "10.0.0.1",
		Status:     http.StatusUnauthorized,
		ReasonCode: "BAD|\xff",
	}
	malformedCEF := FormatCEFEvent(malformedEv)
	if !utf8.ValidString(malformedCEF) {
		t.Fatalf("FormatCEFEvent produced invalid UTF-8: %q", malformedCEF)
	}
	for _, want := range []string{
		`BAD\|\\xff`,
		`requestId=bad-\\xff-\\xc3-id`,
		"request=/access/p-\\\\xff/ok-\u00e9-\U0001F600-\uFFFD",
	} {
		if !strings.Contains(malformedCEF, want) {
			t.Errorf("malformed CEF %q missing %q", malformedCEF, want)
		}
	}

	// End-to-end HTTP refusal with invalid UTF-8 byte in X-Request-Id emits valid UTF-8 CEF.
	t.Run("invalid UTF-8 byte in X-Request-Id emits valid UTF-8 CEF", func(t *testing.T) {
		utf8Env := newTestEnv(t, envOpts{defaultTenant: "t-default"})
		resp, body := utf8Env.do(t, http.MethodGet, "/access/v3/config/policySets", map[string][]string{
			"X-Request-Id": {"req-\xff-bad"},
		})
		assertRefusalResponse(t, resp, body, http.StatusUnauthorized, "Bearer", "")
		cefLines := utf8Env.cefLog.all()
		if len(cefLines) != 1 {
			t.Fatalf("CEF lines = %d, want 1", len(cefLines))
		}
		if !utf8.ValidString(cefLines[0]) {
			t.Errorf("emitted CEF is not valid UTF-8: %q", cefLines[0])
		}
		if !strings.Contains(cefLines[0], `requestId=req-\\xff-bad`) {
			t.Errorf("emitted CEF %q missing escaped invalid byte sequence", cefLines[0])
		}
	})

	// Path truncation and query exclusion through Guard.refuse across all three sinks.
	t.Run("path truncation and query omission through refusal emitter", func(t *testing.T) {
		pathEnv := newTestEnv(t, envOpts{defaultTenant: "t-default"})

		longPath := "/access/" + strings.Repeat("p", 260) + "/TRAILING_PATH_SECRET"
		wantBounded := longPath[:maxLogPathBytes] + "..."
		resp, body := pathEnv.do(t, http.MethodGet, longPath+"?token=QUERY_SECRET_VALUE", nil)
		assertRefusalResponse(t, resp, body, http.StatusUnauthorized, "Bearer", "")
		for sinkName, lines := range map[string][]string{
			"refusal": pathEnv.refusalLog.all(),
			"audit":   pathEnv.auditLog.all(),
			"cef":     pathEnv.cefLog.all(),
		} {
			if len(lines) != 1 {
				t.Fatalf("long-path %s lines = %d, want 1", sinkName, len(lines))
			}
			if !strings.Contains(lines[0], wantBounded) {
				t.Errorf("long-path %s line %q missing bounded path %q", sinkName, lines[0], wantBounded)
			}
			for _, forbidden := range []string{"TRAILING_PATH_SECRET", "QUERY_SECRET_VALUE"} {
				if strings.Contains(lines[0], forbidden) {
					t.Errorf("long-path %s line %q leaked %q", sinkName, lines[0], forbidden)
				}
			}
		}

		// Short path + query (total URI <= 256 bytes) proves query exclusion is
		// enforced by c.Path() rather than masked by 256-byte path truncation.
		pathEnv.refusalLog.reset()
		pathEnv.auditLog.reset()
		pathEnv.cefLog.reset()
		resp, body = pathEnv.do(t, http.MethodGet, "/access/short-path?token=QUERY_SECRET_VALUE", nil)
		assertRefusalResponse(t, resp, body, http.StatusUnauthorized, "Bearer", "")
		for sinkName, lines := range map[string][]string{
			"refusal": pathEnv.refusalLog.all(),
			"audit":   pathEnv.auditLog.all(),
			"cef":     pathEnv.cefLog.all(),
		} {
			if len(lines) != 1 {
				t.Fatalf("short-path %s lines = %d, want 1", sinkName, len(lines))
			}
			if !strings.Contains(lines[0], "/access/short-path") {
				t.Errorf("short-path %s line %q missing /access/short-path", sinkName, lines[0])
			}
			if strings.Contains(lines[0], "QUERY_SECRET_VALUE") || strings.Contains(lines[0], "?") {
				t.Errorf("short-path %s line %q leaked query string", sinkName, lines[0])
			}
		}
	})

	// boundText preserves exact-limit strings, valid UTF-8 boundaries, and invalid-UTF-8 prefix fallback.
	if got := boundText("abcde", 5); got != "abcde" {
		t.Errorf("boundText(exact 5, 5) = %q, want %q", got, "abcde")
	}
	longUTF8 := strings.Repeat("\u00e9", 200) // 400 bytes, 2 bytes per rune
	bounded := boundText(longUTF8, 5)
	if bounded != "\u00e9\u00e9..." {
		t.Errorf("boundText(multibyte, 5) = %q, want %q", bounded, "\u00e9\u00e9...")
	}
	if got := boundText("\x80\x80\x80\x80\x80\x80", 5); got != "..." {
		t.Errorf("boundText(continuation bytes, 5) = %q, want \"...\"", got)
	}

	// HTTP refusal-emitter isolation: exhausting (10.0.0.1, TOKEN_ISSUER_UNKNOWN)
	// must not suppress audit/CEF for a different reason on 10.0.0.1 or for
	// TOKEN_ISSUER_UNKNOWN from a different client IP at the same timestamp.
	t.Run("HTTP refusal emitter isolates buckets by clientIP and reasonCode", func(t *testing.T) {
		isoEnv := newTestEnv(t, envOpts{defaultTenant: "t-default"})
		proxyApp := fiber.New(fiber.Config{
			TrustProxy:  true,
			ProxyHeader: fiber.HeaderXForwardedFor,
			TrustProxyConfig: fiber.TrustProxyConfig{
				Proxies: []string{"0.0.0.0/0"},
			},
		})
		proxyApp.Use("/access", isoEnv.guard.Authenticate)
		proxyApp.Get("/access/v3/config/policySets", isoEnv.guard.Authorize(ClassDistribution, func(c fiber.Ctx) error {
			return c.SendString("dist")
		}))

		doProxy := func(t *testing.T, ip, auth string) {
			t.Helper()
			req := httptest.NewRequest(http.MethodGet, "/access/v3/config/policySets", nil)
			req.Header.Set("X-Forwarded-For", ip)
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			resp, err := proxyApp.Test(req)
			if err != nil {
				t.Fatalf("app.Test() error = %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
		}

		// Exhaust (10.0.0.1, TOKEN_ISSUER_UNKNOWN) burst of 10.
		for range 10 {
			doProxy(t, "10.0.0.1", "Bearer "+unknownTok)
		}
		isoEnv.refusalLog.reset()
		isoEnv.auditLog.reset()
		isoEnv.cefLog.reset()
		doProxy(t, "10.0.0.1", "Bearer "+unknownTok)
		if len(isoEnv.auditLog.all()) != 0 || len(isoEnv.cefLog.all()) != 0 {
			t.Fatalf("exhausted bucket still emitted audit=%v cef=%v", isoEnv.auditLog.all(), isoEnv.cefLog.all())
		}
		if lines := isoEnv.refusalLog.all(); len(lines) != 1 || strings.Contains(lines[0], "https://evil.example/realm") {
			t.Errorf("exhausted refusal log = %q, want 1 line without unverified iss", lines)
		}

		// Same timestamp, same client IP (10.0.0.1), different reason (TOKEN_MISSING): must emit audit and CEF.
		isoEnv.auditLog.reset()
		isoEnv.cefLog.reset()
		doProxy(t, "10.0.0.1", "")
		if len(isoEnv.auditLog.all()) != 1 || len(isoEnv.cefLog.all()) != 1 {
			t.Errorf("different reason on same IP emitted audit=%d cef=%d, want (1, 1)", len(isoEnv.auditLog.all()), len(isoEnv.cefLog.all()))
		}

		// Same timestamp, different client IP (10.0.0.2), same reason (TOKEN_ISSUER_UNKNOWN): must emit audit, CEF, and iss detail.
		isoEnv.refusalLog.reset()
		isoEnv.auditLog.reset()
		isoEnv.cefLog.reset()
		doProxy(t, "10.0.0.2", "Bearer "+unknownTok)
		if len(isoEnv.auditLog.all()) != 1 || len(isoEnv.cefLog.all()) != 1 {
			t.Errorf("different IP on same reason emitted audit=%d cef=%d, want (1, 1)", len(isoEnv.auditLog.all()), len(isoEnv.cefLog.all()))
		}
		if lines := isoEnv.refusalLog.all(); len(lines) != 1 || !strings.Contains(lines[0], "https://evil.example/realm") {
			t.Errorf("different IP refusal log = %q, want 1 line with unverified iss detail", lines)
		}
	})
}

func TestRefusal_CopiesFiberStringsAcrossReusedRequestBuffers(t *testing.T) {
	idp := tokentest.NewIssuer()
	t.Cleanup(idp.Close)
	set, err := keys.New(idp.RealmConfig(), keys.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	loopbackAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}

	t.Run("request X-Request-Id, Path, and ClientIP survive fasthttp buffer reuse", func(t *testing.T) {
		sink := &recordingAuditSink{}
		clock := newTestClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
		guard, err := New(Config{
			Verifier:      verify.New(set, verify.Options{}),
			DefaultTenant: newStaticDefaultTenant("t-default"),
			RefusalLog:    &testLogger{},
			AuditSink:     sink,
			Registerer:    prometheus.NewRegistry(),
			Now:           clock.Now,
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		app := fiber.New(fiber.Config{
			Immutable:   false,
			TrustProxy:  true,
			ProxyHeader: fiber.HeaderXForwardedFor,
			TrustProxyConfig: fiber.TrustProxyConfig{
				Loopback: true,
			},
		})
		app.Use("/access", guard.Authenticate)
		handler := app.Handler()

		var fctx fasthttp.RequestCtx
		runReq := func(method, uri, reqID, xff string) {
			fctx.Request.Reset()
			fctx.Response.Reset()
			fctx.SetRemoteAddr(loopbackAddr)
			fctx.Request.Header.SetMethod(method)
			fctx.Request.SetRequestURI(uri)
			fctx.Request.Header.Set(fiber.HeaderXRequestID, reqID)
			fctx.Request.Header.Set(fiber.HeaderXForwardedFor, xff)
			handler(&fctx)
			if fctx.Response.StatusCode() != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", fctx.Response.StatusCode())
			}
		}

		// Equal-length inputs force fasthttp to overwrite backing slices in place.
		runReq(http.MethodGet, "/access/path-1111", "req-11111111", "10.0.0.1")
		runReq(http.MethodPut, "/access/path-2222", "req-22222222", "10.0.0.2")

		events := sink.take()
		if len(events) != 2 {
			t.Fatalf("recorded events = %d, want 2", len(events))
		}
		ev1, ev2 := events[0], events[1]
		if ev1.RequestID != "req-11111111" || ev1.Method != http.MethodGet || ev1.Path != "/access/path-1111" || ev1.ClientIP != "10.0.0.1" {
			t.Errorf("ev1 = {RequestID:%q Method:%q Path:%q ClientIP:%q}, want {RequestID:\"req-11111111\" Method:\"GET\" Path:\"/access/path-1111\" ClientIP:\"10.0.0.1\"}",
				ev1.RequestID, ev1.Method, ev1.Path, ev1.ClientIP)
		}
		if ev2.RequestID != "req-22222222" || ev2.Method != http.MethodPut || ev2.Path != "/access/path-2222" || ev2.ClientIP != "10.0.0.2" {
			t.Errorf("ev2 = {RequestID:%q Method:%q Path:%q ClientIP:%q}, want {RequestID:\"req-22222222\" Method:\"PUT\" Path:\"/access/path-2222\" ClientIP:\"10.0.0.2\"}",
				ev2.RequestID, ev2.Method, ev2.Path, ev2.ClientIP)
		}
		if got := guard.limiter.entries.Len(); got != 2 {
			t.Fatalf("limiter entries.Len() = %d, want 2 distinct keys", got)
		}
		k1 := limiterKey{clientIP: "10.0.0.1", reasonCode: ReasonTokenMissing}
		k2 := limiterKey{clientIP: "10.0.0.2", reasonCode: ReasonTokenMissing}
		if !guard.limiter.entries.Contains(k1) || !guard.limiter.entries.Contains(k2) {
			t.Errorf("limiter keys = %v, want both %+v and %+v", guard.limiter.entries.Keys(), k1, k2)
		}
		if !guard.limiter.entries.Remove(k1) || !guard.limiter.entries.Remove(k2) || guard.limiter.entries.Len() != 0 {
			t.Errorf("limiter keys could not be cleanly evicted/removed; remaining=%d", guard.limiter.entries.Len())
		}
	})

	t.Run("response X-Request-Id from prior middleware survives fasthttp buffer reuse", func(t *testing.T) {
		sink := &recordingAuditSink{}
		clock := newTestClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
		guard, err := New(Config{
			Verifier:      verify.New(set, verify.Options{}),
			DefaultTenant: newStaticDefaultTenant("t-default"),
			RefusalLog:    &testLogger{},
			AuditSink:     sink,
			Registerer:    prometheus.NewRegistry(),
			Now:           clock.Now,
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		app := fiber.New(fiber.Config{
			Immutable:   false,
			TrustProxy:  true,
			ProxyHeader: fiber.HeaderXForwardedFor,
			TrustProxyConfig: fiber.TrustProxyConfig{
				Loopback: true,
			},
		})
		// Prior middleware seeds response X-Request-Id so ensureRequestID takes
		// the c.GetRespHeader branch rather than c.Get.
		app.Use(func(c fiber.Ctx) error {
			c.Set(fiber.HeaderXRequestID, c.Get("X-Seed-Req-Id"))
			return c.Next()
		})
		app.Use("/access", guard.Authenticate)
		handler := app.Handler()

		var fctx fasthttp.RequestCtx
		runReq := func(uri, seedID, xff string) {
			fctx.Request.Reset()
			fctx.Response.Reset()
			fctx.SetRemoteAddr(loopbackAddr)
			fctx.Request.Header.SetMethod(http.MethodGet)
			fctx.Request.SetRequestURI(uri)
			fctx.Request.Header.Set("X-Seed-Req-Id", seedID)
			fctx.Request.Header.Set(fiber.HeaderXForwardedFor, xff)
			handler(&fctx)
			if fctx.Response.StatusCode() != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", fctx.Response.StatusCode())
			}
		}

		runReq("/access/resp-1111", "resp-11111111", "10.0.0.3")
		runReq("/access/resp-2222", "resp-22222222", "10.0.0.4")

		events := sink.take()
		if len(events) != 2 {
			t.Fatalf("recorded events = %d, want 2", len(events))
		}
		ev1, ev2 := events[0], events[1]
		if ev1.RequestID != "resp-11111111" || ev1.Path != "/access/resp-1111" || ev1.ClientIP != "10.0.0.3" {
			t.Errorf("ev1 = {RequestID:%q Path:%q ClientIP:%q}, want {RequestID:\"resp-11111111\" Path:\"/access/resp-1111\" ClientIP:\"10.0.0.3\"}",
				ev1.RequestID, ev1.Path, ev1.ClientIP)
		}
		if ev2.RequestID != "resp-22222222" || ev2.Path != "/access/resp-2222" || ev2.ClientIP != "10.0.0.4" {
			t.Errorf("ev2 = {RequestID:%q Path:%q ClientIP:%q}, want {RequestID:\"resp-22222222\" Path:\"/access/resp-2222\" ClientIP:\"10.0.0.4\"}",
				ev2.RequestID, ev2.Path, ev2.ClientIP)
		}
	})
}

type recordingAuditSink struct {
	mu     sync.Mutex
	events []RefusalEvent
}

func (s *recordingAuditSink) RecordRefusal(ev RefusalEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

func (s *recordingAuditSink) take() []RefusalEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.events)
	s.events = nil
	return out
}

func TestRefusal_CustomAuditSinkExcludesUnverifiedDetail(t *testing.T) {
	sink := &recordingAuditSink{}
	refLog := &testLogger{}
	idp := tokentest.NewIssuer()
	t.Cleanup(idp.Close)
	wrongIssuer := tokentest.NewIssuer()
	t.Cleanup(wrongIssuer.Close)

	set, err := keys.New(idp.RealmConfig(), keys.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	clock := newTestClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	guard, err := New(Config{
		Verifier:      verify.New(set, verify.Options{}),
		DefaultTenant: newStaticDefaultTenant("t-default"),
		RefusalLog:    refLog,
		AuditSink:     sink,
		Registerer:    prometheus.NewRegistry(),
		Now:           clock.Now,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	app := fiber.New()
	app.Use("/access", guard.Authenticate)
	app.Get("/access/v3/config/policySets", guard.Authorize(ClassDistribution, func(c fiber.Ctx) error {
		return c.SendStatus(http.StatusOK)
	}))

	send := func(t *testing.T, tok string) *http.Response {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/access/v3/config/policySets", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("app.Test() error = %v", err)
		}
		_ = resp.Body.Close()
		return resp
	}

	t.Run("TOKEN_SIGNATURE_INVALID omits claimed issuer from custom AuditSink and refusal log", func(t *testing.T) {
		refLog.reset()
		claims := idp.Claims()
		claims["iss"] = idp.RealmURL()
		wrongSigTok := wrongIssuer.Sign(claims)

		resp := send(t, wrongSigTok)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
		events := sink.take()
		if len(events) != 1 {
			t.Fatalf("audit sink events = %d, want 1", len(events))
		}
		ev := events[0]
		if ev.ReasonCode != string(verify.CodeSignatureInvalid) || ev.ProviderID != "" || ev.Realm != "" {
			t.Errorf("event = %+v, want ReasonCode=TOKEN_SIGNATURE_INVALID and empty ProviderID/Realm", ev)
		}
		if strings.Contains(fmt.Sprintf("%+v", ev), idp.RealmURL()) {
			t.Errorf("audit event %+v leaked unverified claimed issuer %q", ev, idp.RealmURL())
		}
		lines := refLog.all()
		if len(lines) != 1 || strings.Contains(lines[0], "detail=") || strings.Contains(lines[0], idp.RealmURL()) {
			t.Errorf("refusal log = %q, want single line without unverified detail/issuer", lines)
		}
	})

	t.Run("TOKEN_ISSUER_UNKNOWN excludes unverified issuer from custom AuditSink while keeping it in refusal log", func(t *testing.T) {
		refLog.reset()
		const untrustedIss = "https://untrusted-sink.example/realm"
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"k1"}`))
		pay := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"iss":%q,"sub":"u","iat":1,"exp":9999999999}`, untrustedIss)))
		tok := hdr + "." + pay + ".c2ln"

		resp := send(t, tok)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
		events := sink.take()
		if len(events) != 1 {
			t.Fatalf("audit sink events = %d, want 1", len(events))
		}
		ev := events[0]
		if ev.ReasonCode != ReasonTokenIssuerUnknown || ev.ProviderID != "" || ev.Realm != "" {
			t.Errorf("event = %+v, want ReasonCode=TOKEN_ISSUER_UNKNOWN and empty ProviderID/Realm", ev)
		}
		if strings.Contains(fmt.Sprintf("%+v", ev), untrustedIss) {
			t.Errorf("audit event %+v leaked unverified issuer %q", ev, untrustedIss)
		}
		lines := refLog.all()
		if len(lines) != 1 || !strings.Contains(lines[0], untrustedIss) {
			t.Errorf("refusal log = %q, want within-limit untrusted issuer detail %q", lines, untrustedIss)
		}
	})

	t.Run("post-signature failure delivers verified ProviderID and Realm to custom AuditSink", func(t *testing.T) {
		refLog.reset()
		now := time.Now()
		expired := idp.Claims()
		expired["iss"] = idp.RealmURL()
		expired["iat"] = now.Add(-2 * time.Hour).Unix()
		expired["exp"] = now.Add(-time.Hour).Unix()

		resp := send(t, idp.Sign(expired))
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
		events := sink.take()
		if len(events) != 1 {
			t.Fatalf("audit sink events = %d, want 1", len(events))
		}
		ev := events[0]
		if ev.ReasonCode != string(verify.CodeExpired) || ev.ProviderID != keys.IdentityProviderID || ev.Realm != tokentest.Realm {
			t.Errorf("event = %+v, want ReasonCode=TOKEN_EXPIRED ProviderID=%q Realm=%q", ev, keys.IdentityProviderID, tokentest.Realm)
		}
	})
}

func TestRefusalLimiter_IsolationRefillBurstAndCapacity(t *testing.T) {
	// Exercise Guard's real wired limiter against literal planned bounds
	// (burst=10, refill=5/s, capacity=4096) rather than reusing package constants.
	env := newTestEnv(t, envOpts{defaultTenant: "t-default"})
	lim := env.guard.limiter
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	// Exhaust exact burst of 10 for (ip1, REASON_A).
	for i := range 10 {
		if !lim.allow("10.0.0.1", "REASON_A", now) {
			t.Fatalf("allow(ip1, REASON_A) attempt %d = false, want true", i+1)
		}
	}
	if lim.allow("10.0.0.1", "REASON_A", now) {
		t.Fatal("allow(ip1, REASON_A) 11th attempt = true, want false (burst=10)")
	}

	// Independent IP and independent reason code each retain their full burst of 10.
	for i := range 10 {
		if !lim.allow("10.0.0.2", "REASON_A", now) {
			t.Fatalf("allow(ip2, REASON_A) attempt %d = false, want true", i+1)
		}
		if !lim.allow("10.0.0.1", "REASON_B", now) {
			t.Fatalf("allow(ip1, REASON_B) attempt %d = false, want true", i+1)
		}
	}
	if lim.allow("10.0.0.2", "REASON_A", now) {
		t.Fatal("allow(\"10.0.0.2\", \"REASON_A\") past burst 10 = true, want false")
	}
	if lim.allow("10.0.0.1", "REASON_B", now) {
		t.Fatal("allow(\"10.0.0.1\", \"REASON_B\") past burst 10 = true, want false")
	}

	// Exact refill rate: 5 tokens/sec = 1 token per 200ms.
	if lim.allow("10.0.0.1", "REASON_A", now.Add(199*time.Millisecond)) {
		t.Fatal("allow after 199ms = true, want false")
	}
	if !lim.allow("10.0.0.1", "REASON_A", now.Add(200*time.Millisecond)) {
		t.Fatal("allow after 200ms = false, want true")
	}
	if lim.allow("10.0.0.1", "REASON_A", now.Add(200*time.Millisecond)) {
		t.Fatal("second allow at 200ms = true, want false")
	}

	// Ten repeated attempts spaced 20ms apart must replenish 1 exact token at 200ms
	// without floating-point rounding drift (9 denied at 20..180ms, 10th allowed at 200ms).
	stepBase := now.Add(200 * time.Millisecond)
	for step := 1; step < 10; step++ {
		if lim.allow("10.0.0.1", "REASON_A", stepBase.Add(time.Duration(step)*20*time.Millisecond)) {
			t.Fatalf("allow at %dms = true, want false", step*20)
		}
	}
	if !lim.allow("10.0.0.1", "REASON_A", stepBase.Add(200*time.Millisecond)) {
		t.Fatal("allow after ten 20ms increments (200ms total) = false, want true")
	}
	if lim.allow("10.0.0.1", "REASON_A", stepBase.Add(200*time.Millisecond)) {
		t.Fatal("extra allow immediately after ten 20ms increments = true, want false")
	}

	// Advancing 1s yields exactly 5 tokens.
	t1 := stepBase.Add(1200 * time.Millisecond)
	for i := range 5 {
		if !lim.allow("10.0.0.1", "REASON_A", t1) {
			t.Fatalf("allow after 1s refill token %d = false, want true", i+1)
		}
	}
	if lim.allow("10.0.0.1", "REASON_A", t1) {
		t.Fatal("allow past 5 tokens after 1s refill = true, want false")
	}

	// Long idle period (including a very large clock jump) caps refill at burst 10 without overflow.
	t2 := t1.Add(1000 * time.Hour)
	for i := range 10 {
		if !lim.allow("10.0.0.1", "REASON_A", t2) {
			t.Fatalf("allow after long idle token %d = false, want true", i+1)
		}
	}
	if lim.allow("10.0.0.1", "REASON_A", t2) {
		t.Fatal("allow past burst cap 10 after long idle = true, want false")
	}

	// Partial remaining credit plus exact maxCredit elapsed (2s) must still cap at burst 10 (not 11).
	t3 := t2.Add(10 * time.Second)
	for i := range 9 {
		if !lim.allow("10.0.0.1", "REASON_A", t3) {
			t.Fatalf("allow partial-credit setup %d = false, want true", i+1)
		}
	}
	t4 := t3.Add(2 * time.Second)
	for i := range 10 {
		if !lim.allow("10.0.0.1", "REASON_A", t4) {
			t.Fatalf("allow after 2s with partial credit token %d = false, want true", i+1)
		}
	}
	if lim.allow("10.0.0.1", "REASON_A", t4) {
		t.Fatal("allow 11th token after 2s with partial credit = true, want false (cap=10)")
	}

	// Exact LRU eviction order at capacity 4096 on a fresh Guard limiter:
	// fill 4096 buckets (oldest ip-0 and second-oldest ip-1 depleted), touch ip-0
	// to promote it to MRU, then insert 1 new key and verify ip-1 (LRU) is evicted
	// while ip-0 stays depleted (proving LRU rather than FIFO).
	lruEnv := newTestEnv(t, envOpts{defaultTenant: "t-default"})
	lruLim := lruEnv.guard.limiter
	for i := range 10 {
		if !lruLim.allow("10.0.0.0", "LRU", now) {
			t.Fatalf("allow(\"10.0.0.0\", \"LRU\") attempt %d = false, want true", i+1)
		}
		if !lruLim.allow("10.0.0.1", "LRU", now) {
			t.Fatalf("allow(\"10.0.0.1\", \"LRU\") attempt %d = false, want true", i+1)
		}
	}
	for i := 2; i < 4096; i++ {
		if !lruLim.allow(fmt.Sprintf("192.0.2.%d", i), "LRU", now) {
			t.Fatalf("inserting filler bucket %d failed", i)
		}
	}
	if got := lruLim.entries.Len(); got != 4096 {
		t.Fatalf("entries.Len() before eviction = %d, want 4096", got)
	}
	// Touch oldest key 10.0.0.0 (still depleted -> false, but promoted to MRU).
	if lruLim.allow("10.0.0.0", "LRU", now) {
		t.Fatal("depleted key 10.0.0.0 allowed before eviction")
	}
	// One more distinct key triggers eviction of the single LRU entry (10.0.0.1).
	if !lruLim.allow("192.0.2.4096", "LRU", now) {
		t.Fatal("new key 192.0.2.4096 denied")
	}
	if got := lruLim.entries.Len(); got != 4096 {
		t.Errorf("entries.Len() after eviction = %d, want 4096", got)
	}
	if lruLim.allow("10.0.0.0", "LRU", now) {
		t.Error("recently touched key 10.0.0.0 was evicted (FIFO instead of LRU)")
	}
	if !lruLim.allow("10.0.0.1", "LRU", now) {
		t.Error("least-recently-used key 10.0.0.1 was not evicted at capacity 4096")
	}
}

func TestNewRefusalLimiter_Validation(t *testing.T) {
	cases := []struct {
		name       string
		maxEntries int
		ratePerSec int
		burst      int
	}{
		{"zero rate", 10, 0, 5},
		{"negative rate", 10, -1, 5},
		{"zero burst", 10, 5, 0},
		{"negative burst", 10, 5, -2},
		{"rate not dividing 1s evenly", 10, 3, 5},
		{"zero maxEntries", 0, 5, 10},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newRefusalLimiter(tc.maxEntries, tc.ratePerSec, tc.burst); err == nil {
				t.Errorf("newRefusalLimiter(%d, %d, %d) error = nil, want error", tc.maxEntries, tc.ratePerSec, tc.burst)
			}
		})
	}
}

type unavailableKeyFinder struct {
	issuer string
}

func (u unavailableKeyFinder) Lookup(q keys.Query) ([]keys.Key, error) {
	if q.Issuer == u.issuer {
		return nil, keys.ErrKeysUnavailable
	}
	return nil, keys.ErrIssuerUnknown
}

func (u unavailableKeyFinder) LookupOrReload(_ context.Context, q keys.Query) ([]keys.Key, error) {
	return u.Lookup(q)
}

func TestVerifyFailureCodes_RefusalHeadersMetricsAndSourceAttribution(t *testing.T) {
	env := newTestEnv(t, envOpts{defaultTenant: "t-default"})
	wrongIssuer := tokentest.NewIssuer()
	t.Cleanup(wrongIssuer.Close)

	// Build a second Guard whose KeyFinder returns keys.ErrKeysUnavailable for a known issuer.
	const unavailIss = "https://unavail.example/realms/r1"
	unavailEnv := newTestEnv(t, envOpts{
		defaultTenant: "t-default",
		verifier:      verify.New(unavailableKeyFinder{issuer: unavailIss}, verify.Options{}),
	})

	now := time.Now()
	makeCompact := func(hdrJSON, payJSON string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(hdrJSON)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(payJSON)) + ".c2ln"
	}

	// Known issuer signed with a different issuer's key (same kid "test-key") -> TOKEN_SIGNATURE_INVALID.
	wrongSigClaims := env.idp.Claims()
	wrongSigClaims["iss"] = env.idp.RealmURL()
	wrongSigTok := wrongIssuer.Sign(wrongSigClaims)

	// Known issuer with unknown kid.
	unknownKIDTok := makeCompact(`{"alg":"ES256","kid":"missing-kid"}`, fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d}`, env.idp.RealmURL(), now.Unix()-10, now.Unix()+300))

	// Post-signature IdP failures.
	expiredClaims := env.idp.Claims()
	expiredClaims["iss"] = env.idp.RealmURL()
	expiredClaims["iat"] = now.Add(-2 * time.Hour).Unix()
	expiredClaims["exp"] = now.Add(-time.Hour).Unix()

	nbfClaims := env.idp.Claims()
	nbfClaims["iss"] = env.idp.RealmURL()
	nbfClaims["nbf"] = now.Add(time.Hour).Unix()

	noExpClaims := env.idp.Claims()
	noExpClaims["iss"] = env.idp.RealmURL()
	delete(noExpClaims, "exp")

	noIATClaims := env.idp.Claims()
	noIATClaims["iss"] = env.idp.RealmURL()
	delete(noIATClaims, "iat")

	iatAfterExpClaims := env.idp.Claims()
	iatAfterExpClaims["iss"] = env.idp.RealmURL()
	iatAfterExpClaims["iat"] = now.Add(2 * time.Hour).Unix()
	iatAfterExpClaims["exp"] = now.Add(time.Hour).Unix()

	// Post-signature Kubernetes failures.
	k8sNoAud := env.k8s.Claims()
	k8sNoAud["sub"] = "system:serviceaccount:authz-ns:sa1"
	k8sNoAud["kubernetes.io"] = map[string]any{"namespace": "authz-ns", "serviceaccount": map[string]any{"name": "sa1"}}

	k8sBadAud := env.k8s.Claims()
	k8sBadAud["sub"] = "system:serviceaccount:authz-ns:sa1"
	k8sBadAud["aud"] = []string{"other-audience"}
	k8sBadAud["kubernetes.io"] = map[string]any{"namespace": "authz-ns", "serviceaccount": map[string]any{"name": "sa1"}}

	k8sBadSub := env.k8s.Claims()
	k8sBadSub["sub"] = "not-a-serviceaccount"
	k8sBadSub["aud"] = []string{tokentest.Audience}
	k8sBadSub["kubernetes.io"] = map[string]any{"namespace": "authz-ns", "serviceaccount": map[string]any{"name": "sa1"}}

	// Post-signature TOKEN_FORMAT_INVALID: signed token with non-numeric exp.
	postSigBadExpTok := env.idpRawSigner(t, []byte(fmt.Sprintf(
		`{"iss":%q,"sub":"u","iat":%d,"exp":"not-a-number"}`,
		env.idpRawIssuer, now.Unix()-10,
	)))

	unavailTok := makeCompact(`{"alg":"ES256","kid":"k1"}`, fmt.Sprintf(`{"iss":%q,"sub":"u","iat":%d,"exp":%d}`, unavailIss, now.Unix()-10, now.Unix()+300))

	cases := []struct {
		name           string
		useEnv         *testEnv
		token          string
		wantCode       verify.Code
		wantStatus     int
		wantWWWAuth    string
		wantRetryAfter string
		wantProvider   string // empty means pre-signature: must NOT attribute provider/realm/cs1
		wantRealm      string
		wantCEFSever   string
	}{
		// Pre-signature verify codes (all 7).
		{"TOKEN_FORMAT_INVALID", env, "not-a-jwt", verify.CodeFormatInvalid, 401, `Bearer error="invalid_token"`, "", "", "", "|5|"},
		{"TOKEN_ALG_NOT_ALLOWED", env, makeCompact(`{"alg":"HS256","kid":"k1"}`, `{}`), verify.CodeAlgNotAllowed, 401, `Bearer error="invalid_token"`, "", "", "", "|5|"},
		{"TOKEN_KID_MISSING", env, makeCompact(`{"alg":"ES256"}`, `{}`), verify.CodeKIDMissing, 401, `Bearer error="invalid_token"`, "", "", "", "|5|"},
		{"TOKEN_KID_UNKNOWN", env, unknownKIDTok, verify.CodeKIDUnknown, 401, `Bearer error="invalid_token"`, "", "", "", "|5|"},
		{"TOKEN_ISSUER_UNKNOWN", env, makeCompact(`{"alg":"ES256","kid":"k1"}`, `{"iss":"https://untrusted.example"}`), verify.CodeIssuerUnknown, 401, `Bearer error="invalid_token"`, "", "", "", "|5|"},
		{"TOKEN_SIGNATURE_INVALID on known issuer", env, wrongSigTok, verify.CodeSignatureInvalid, 401, `Bearer error="invalid_token"`, "", "", "", "|5|"},
		{"TOKEN_KEYS_UNAVAILABLE on known issuer", unavailEnv, unavailTok, verify.CodeKeysUnavailable, 503, "", "60", "", "", "|7|"},

		// Post-signature verify codes (all 10, including post-signature TOKEN_FORMAT_INVALID).
		{"TOKEN_FORMAT_INVALID post-signature non-numeric exp", env, postSigBadExpTok, verify.CodeFormatInvalid, 401, `Bearer error="invalid_token"`, "", keys.IdentityProviderID, "raw-realm", "|5|"},
		{"TOKEN_EXPIRED", env, env.idp.Sign(expiredClaims), verify.CodeExpired, 401, `Bearer error="invalid_token"`, "", keys.IdentityProviderID, tokentest.Realm, "|5|"},
		{"TOKEN_NOT_YET_VALID", env, env.idp.Sign(nbfClaims), verify.CodeNotYetValid, 401, `Bearer error="invalid_token"`, "", keys.IdentityProviderID, tokentest.Realm, "|5|"},
		{"TOKEN_EXP_MISSING", env, env.idp.Sign(noExpClaims), verify.CodeExpMissing, 401, `Bearer error="invalid_token"`, "", keys.IdentityProviderID, tokentest.Realm, "|5|"},
		{"TOKEN_IAT_MISSING", env, env.idp.Sign(noIATClaims), verify.CodeIATMissing, 401, `Bearer error="invalid_token"`, "", keys.IdentityProviderID, tokentest.Realm, "|5|"},
		{"TOKEN_IAT_INVALID", env, env.idp.Sign(iatAfterExpClaims), verify.CodeIATInvalid, 401, `Bearer error="invalid_token"`, "", keys.IdentityProviderID, tokentest.Realm, "|5|"},
		{"TOKEN_AUDIENCE_MISSING", env, env.k8s.Sign(k8sNoAud), verify.CodeAudienceMissing, 401, `Bearer error="invalid_token"`, "", keys.KubernetesID, "", "|5|"},
		{"TOKEN_AUDIENCE_INVALID", env, env.k8s.Sign(k8sBadAud), verify.CodeAudienceInvalid, 401, `Bearer error="invalid_token"`, "", keys.KubernetesID, "", "|5|"},
		{"TOKEN_SUBJECT_INVALID", env, env.k8s.Sign(k8sBadSub), verify.CodeSubjectInvalid, 401, `Bearer error="invalid_token"`, "", keys.KubernetesID, "", "|5|"},
		{"TOKEN_NAMESPACE_NOT_ALLOWED", env, env.signK8s(t, "other-ns", "sa1", nil), verify.CodeNamespaceNotAllowed, 401, `Bearer error="invalid_token"`, "", keys.KubernetesID, "", "|5|"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.useEnv.clock.Advance(time.Second)
			tc.useEnv.refusalLog.reset()
			tc.useEnv.auditLog.reset()
			tc.useEnv.cefLog.reset()
			before := tc.useEnv.refusalCount(t, string(tc.wantCode))

			resp, body := tc.useEnv.do(t, http.MethodGet, "/access/v3/config/policySets", map[string][]string{
				"Authorization": {"Bearer " + tc.token},
			})
			assertRefusalResponse(t, resp, body, tc.wantStatus, tc.wantWWWAuth, tc.wantRetryAfter)
			if got := tc.useEnv.refusalCount(t, string(tc.wantCode)); got != before+1 {
				t.Errorf("refusalCount(%s) = %v, want %v", tc.wantCode, got, before+1)
			}

			refLogs := tc.useEnv.refusalLog.all()
			audLogs := tc.useEnv.auditLog.all()
			cefLogs := tc.useEnv.cefLog.all()
			if len(refLogs) != 1 || len(audLogs) != 1 || len(cefLogs) != 1 {
				t.Fatalf("emitted counts (refusal=%d, audit=%d, cef=%d), want (1, 1, 1)", len(refLogs), len(audLogs), len(cefLogs))
			}
			if !strings.Contains(cefLogs[0], tc.wantCEFSever) {
				t.Errorf("CEF %q missing severity %q", cefLogs[0], tc.wantCEFSever)
			}

			if tc.wantProvider == "" {
				for name, line := range map[string]string{"refusal": refLogs[0], "audit": audLogs[0], "cef": cefLogs[0]} {
					for _, forbidden := range []string{"provider=", "realm=", "cs1="} {
						if strings.Contains(line, forbidden) {
							t.Errorf("pre-signature %s line %q unexpectedly attributed %q", name, line, forbidden)
						}
					}
				}
				return
			}

			wantProv := fmt.Sprintf("provider=%q", tc.wantProvider)
			wantCS1 := "cs1=" + tc.wantProvider
			if tc.wantRealm != "" {
				wantCS1 += "/" + tc.wantRealm
			}
			for name, line := range map[string]string{"refusal": refLogs[0], "audit": audLogs[0]} {
				if !strings.Contains(line, wantProv) {
					t.Errorf("post-signature %s line %q missing %q", name, line, wantProv)
				}
				if tc.wantRealm != "" && !strings.Contains(line, fmt.Sprintf("realm=%q", tc.wantRealm)) {
					t.Errorf("post-signature %s line %q missing realm %q", name, line, tc.wantRealm)
				}
			}
			if !strings.Contains(cefLogs[0], wantCS1+" cs1Label=tokenSource") {
				t.Errorf("post-signature CEF %q missing %q", cefLogs[0], wantCS1)
			}
		})
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() {
		os.Stdout = orig
	}()
	fn()
	_ = w.Close()
	os.Stdout = orig
	out := <-done
	_ = r.Close()
	return out
}

type refreshSubscriber struct {
	count  atomic.Int64
	notify chan struct{}
}

func subscribeRefreshes(t *testing.T) *refreshSubscriber {
	t.Helper()
	// Ensure logging.watch() has already registered as sub-0-... before any test
	// subscriber runs; configloader generates IDs from len(registry)+second, so
	// unsubscribing sub-0 could let a later subscribe overwrite logging.watch().
	_ = logging.GetLogger(RefusalLoggerName)
	sub := &refreshSubscriber{notify: make(chan struct{}, 1)}
	id, err := configloader.Subscribe(func(e configloader.Event) error {
		if e.Type != configloader.RefreshedEventT {
			return nil
		}
		sub.count.Add(1)
		select {
		case sub.notify <- struct{}{}:
		default:
		}
		return nil
	})
	if err != nil {
		t.Fatalf("configloader.Subscribe() error = %v", err)
	}
	t.Cleanup(func() {
		_ = configloader.Unsubscribe(id)
	})
	return sub
}

func (s *refreshSubscriber) wait(target int64) {
	for s.count.Load() < target {
		<-s.notify
	}
}

// syncConfigloaderReload triggers a Refresh followed by a trailing barrier
// Refresh and waits for both RefreshedEventT callbacks. Because configloader's
// listener goroutine drains notifyCh FIFO, all subscribers (including
// logging.watch) have finished the first Refresh once our subscriber sees the
// second.
func syncConfigloaderReload(t *testing.T) {
	t.Helper()
	sub := subscribeRefreshes(t)
	before := sub.count.Load()
	if err := configloader.Refresh(); err != nil {
		t.Fatalf("configloader.Refresh() error = %v", err)
	}
	if err := configloader.Refresh(); err != nil {
		t.Fatalf("barrier configloader.Refresh() error = %v", err)
	}
	sub.wait(before + 2)
}

func TestGuard_DefaultPlatformLoggersEmitUnderFatalLogLevel(t *testing.T) {
	t.Setenv("LOG_LEVEL", "fatal")
	t.Setenv("LOGGING_LEVEL_ROOT", "fatal")
	configloader.Init(configloader.EnvPropertySource())

	idp := tokentest.NewIssuer()
	t.Cleanup(idp.Close)
	set, err := keys.New(idp.Config(), keys.Options{})
	if err != nil {
		t.Fatal(err)
	}
	clock := newTestClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	reg := prometheus.NewRegistry()
	guard, err := New(Config{
		Verifier:      verify.New(set, verify.Options{}),
		DefaultTenant: newStaticDefaultTenant("t-default"),
		Registerer:    reg,
		Now:           clock.Now,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	app := fiber.New()
	app.Use("/access", guard.Authenticate)
	app.Get("/access/v3/config/policySets", guard.Authorize(ClassDistribution, func(c fiber.Ctx) error {
		return c.SendStatus(http.StatusOK)
	}))

	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k1"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://fatal-test.example/realm","sub":"x","exp":9999999999,"iat":1}`))
	unknownTok := hdr + "." + pay + ".c2ln"

	sendUnknown := func(reqID string) {
		req := httptest.NewRequest(http.MethodGet, "/access/v3/config/policySets", nil)
		req.Header.Set("Authorization", "Bearer "+unknownTok)
		req.Header.Set("X-Request-Id", reqID)
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("app.Test() error = %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
	}

	// Step 1: within-limit refusal under LOG_LEVEL=fatal emits platform-formatted
	// refusal log (with iss), audit record, and CEF event.
	withinOut := captureStdout(t, func() {
		sendUnknown("fatal-within-1")
	})
	for _, want := range []string{
		"[WARN]",
		"[class=" + RefusalLoggerName + "]",
		"[class=" + AuditLoggerName + "]",
		"[class=" + CEFLoggerName + "]",
		"request refused:",
		"fatal-within-1",
		"https://fatal-test.example/realm",
		"event=authz_refusal",
		"CEF:0|Netcracker|authz-policy-admin|1.0|TOKEN_ISSUER_UNKNOWN|",
	} {
		if !strings.Contains(withinOut, want) {
			t.Errorf("within-limit stdout under LOG_LEVEL=fatal missing %q:\n%s", want, withinOut)
		}
	}

	// Exhaust remaining burst at the same timestamp, then check an over-limit request.
	captureStdout(t, func() {
		for i := 1; i < refusalAuditBurst; i++ {
			sendUnknown(fmt.Sprintf("fatal-burst-%d", i))
		}
	})
	overOut := captureStdout(t, func() {
		sendUnknown("fatal-over-1")
	})
	if !strings.Contains(overOut, "request refused:") || !strings.Contains(overOut, "fatal-over-1") {
		t.Errorf("over-limit stdout under LOG_LEVEL=fatal missing refusal log:\n%s", overOut)
	}
	for _, forbidden := range []string{"https://fatal-test.example/realm", "event=authz_refusal", "CEF:0|"} {
		if strings.Contains(overOut, forbidden) {
			t.Errorf("over-limit stdout unexpectedly contained %q:\n%s", forbidden, overOut)
		}
	}

	// Step 2: level-independence check. Pre-register the three platform logger
	// names at non-fatal LvlInfo, synchronize a fatal configloader.Refresh() so
	// logging.watch() lowers them to LvlCrit, emit through Guard, and verify both
	// full emission and that the registered loggers stay untouched at LvlCrit.
	loggerNames := []string{RefusalLoggerName, AuditLoggerName, CEFLoggerName}
	for _, name := range loggerNames {
		logging.GetLogger(name).SetLevel(logging.LvlInfo)
	}
	syncConfigloaderReload(t)
	for _, name := range loggerNames {
		if got := logging.GetLogger(name).GetLevel(); got != logging.LvlCrit {
			t.Fatalf("precondition: registered logger %q level after fatal reload = %v, want %v", name, got, logging.LvlCrit)
		}
	}

	clock.Advance(time.Second)
	afterReloadOut := captureStdout(t, func() {
		sendUnknown("fatal-after-reload")
	})
	for _, want := range []string{
		"request refused:",
		"fatal-after-reload",
		"https://fatal-test.example/realm",
		"event=authz_refusal",
		"CEF:0|Netcracker|authz-policy-admin|1.0|TOKEN_ISSUER_UNKNOWN|",
	} {
		if !strings.Contains(afterReloadOut, want) {
			t.Errorf("post-reload stdout missing %q:\n%s", want, afterReloadOut)
		}
	}
	for _, name := range loggerNames {
		if got := logging.GetLogger(name).GetLevel(); got != logging.LvlCrit {
			t.Errorf("registered logger %q level after refusal = %v, want %v (independent of logging level map)", name, got, logging.LvlCrit)
		}
	}

	// Step 3: concurrent configloader.Refresh() reloads overlapping Guard refusal
	// emission under LOG_LEVEL=fatal emit 100% of refusal, audit, and CEF lines
	// with zero drops and drain notifyCh completely before returning.
	const concurrentRequests = 20
	sub := subscribeRefreshes(t)
	beforeRefreshes := sub.count.Load()
	var refreshErr, reqErr atomic.Value
	concurrentOut := captureStdout(t, func() {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range concurrentRequests {
				if err := configloader.Refresh(); err != nil {
					refreshErr.Store(err)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for i := range concurrentRequests {
				clock.Advance(time.Second)
				req := httptest.NewRequest(http.MethodGet, "/access/v3/config/policySets", nil)
				req.Header.Set("Authorization", "Bearer "+unknownTok)
				req.Header.Set("X-Request-Id", fmt.Sprintf("fatal-concurrent-%02d", i))
				resp, err := app.Test(req)
				if err != nil {
					reqErr.Store(fmt.Errorf("request %02d app.Test() error: %w", i, err))
					return
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusUnauthorized {
					reqErr.Store(fmt.Errorf("request %02d status = %d, want 401", i, resp.StatusCode))
					return
				}
			}
		}()
		wg.Wait()
	})
	if err, ok := refreshErr.Load().(error); ok && err != nil {
		t.Fatalf("concurrent configloader.Refresh() error = %v", err)
	}
	if err, ok := reqErr.Load().(error); ok && err != nil {
		t.Fatalf("concurrent refusal request error = %v", err)
	}
	if err := configloader.Refresh(); err != nil {
		t.Fatalf("trailing barrier configloader.Refresh() error = %v", err)
	}
	sub.wait(beforeRefreshes + concurrentRequests + 1)

	for i := range concurrentRequests {
		reqID := fmt.Sprintf("fatal-concurrent-%02d", i)
		quotedID := fmt.Sprintf("request_id=%q", reqID)
		cefID := "requestId=" + reqID + " "
		var refFound, audFound, cefFound bool
		for line := range strings.SplitSeq(concurrentOut, "\n") {
			if strings.Contains(line, quotedID) {
				if strings.Contains(line, "request refused:") && strings.Contains(line, "https://fatal-test.example/realm") {
					refFound = true
				}
				if strings.Contains(line, "event=authz_refusal") {
					audFound = true
				}
			}
			if strings.Contains(line, cefID) && strings.Contains(line, "CEF:0|Netcracker|authz-policy-admin|1.0|TOKEN_ISSUER_UNKNOWN|") {
				cefFound = true
			}
		}
		if !refFound || !audFound || !cefFound {
			t.Errorf("request %s dropped lines during concurrent reload (refusal=%v audit=%v cef=%v)", reqID, refFound, audFound, cefFound)
		}
	}
}

func TestNewDirectPlatformLogger_PreservesRegisteredDebugLevelAndEmptyName(t *testing.T) {
	t.Setenv("LOG_LEVEL", "debug")
	t.Setenv("LOGGING_LEVEL_ROOT", "debug")
	configloader.Init(configloader.EnvPropertySource())
	syncConfigloaderReload(t)

	const debugName = "authz-policy-admin.debug-control"
	regLogger := logging.GetLogger(debugName)
	regLogger.SetLevel(logging.LvlDebug)

	p := NewDirectPlatformLogger(debugName)
	out := captureStdout(t, func() {
		p.Warnf("probe %d", 1)
	})
	for _, want := range []string{"[WARN]", "[class=" + debugName + "]", "probe 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout = %q, want %q", out, want)
		}
	}
	if got := regLogger.GetLevel(); got != logging.LvlDebug {
		t.Errorf("registered logger %q level = %v, want %v (must not be lowered)", debugName, got, logging.LvlDebug)
	}

	var buf bytes.Buffer
	fixedNow := func() time.Time { return time.Date(2026, 12, 25, 12, 34, 56, 789_000_000, time.UTC) }
	newPlatformLogger("", &buf, fixedNow).Warnf("empty class check")
	gotLine := buf.String()
	wantLine := "[2026-12-25T12:34:56.789] [WARN] [request_id=-] [tenant_id=-] [thread=-] [class=Default] [x_channel_request_id=-] empty class check\n"
	if gotLine != wantLine {
		t.Errorf("empty-name platform log = %q, want %q", gotLine, wantLine)
	}

	buf.Reset()
	newPlatformLogger("clock-default", &buf, nil).Warnf("default clock check")
	if got := buf.String(); !strings.Contains(got, "[class=clock-default]") || !strings.Contains(got, "default clock check") {
		t.Errorf("nil-now platform log = %q, want [class=clock-default] and message", got)
	}
}
