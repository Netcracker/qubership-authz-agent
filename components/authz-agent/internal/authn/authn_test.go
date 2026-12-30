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

package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"authz-agent/components/authz-agent/internal/tenantmanager"
)

// store records every Put.
type store struct {
	mu   sync.Mutex
	puts []put
}

type put struct {
	path  []string
	value any
}

func (s *store) Put(_ context.Context, path []string, value any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts = append(s.puts, put{path: path, value: value})
	return nil
}

func (s *store) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.puts)
}

// last decodes the last published document through JSON, as the engine
// stores it.
func (s *store) last(t *testing.T) document {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.puts) == 0 {
		t.Fatal("nothing was published")
	}
	raw, err := json.Marshal(s.puts[len(s.puts)-1].value)
	if err != nil {
		t.Fatal(err)
	}
	var doc document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// document is the shape of data.authn.
type document struct {
	TrustedProviders struct {
		ByID map[string]map[string]any `json:"byId"`
	} `json:"trustedProviders"`
	JwksByKid map[string][]struct {
		ProviderID string `json:"providerId"`
		Alg        string `json:"alg"`
		Kty        string `json:"kty"`
		JWKSJSON   string `json:"jwksJson"`
	} `json:"jwksByKid"`
}

type quiet struct{}

func (quiet) Infof(string, ...any) {}
func (quiet) Warnf(string, ...any) {}

type recordingLogger struct {
	mu    sync.Mutex
	warns []string
}

func (l *recordingLogger) Infof(string, ...any) {}

func (l *recordingLogger) Warnf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.warns = append(l.warns, fmt.Sprintf(format, args...))
}

func (l *recordingLogger) warnings() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.warns...)
}

// idp serves OIDC discovery and a JWKS for the realms it knows: realm a
// with its signing key k1, and realm b with k2. Realm a also lists a key
// without a kid and an encryption key, which no index may carry. Both come
// before k1, so an index that stops at either of them loses k1.
func idp(t *testing.T) *httptest.Server {
	t.Helper()
	keys := map[string][]map[string]any{
		"a": {
			{"kty": "RSA", "n": "n3", "e": "AQAB"},
			{"kid": "enc1", "kty": "RSA", "use": "enc", "n": "n2", "e": "AQAB"},
			{"kid": "k1", "kty": "RSA", "alg": "RS256", "use": "sig", "n": "n1", "e": "AQAB"},
		},
		"b": {{"kid": "k2", "kty": "EC", "alg": "ES256", "crv": "P-256"}},
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var realm, rest string
		if _, after, ok := strings.Cut(r.URL.Path, "/realms/"); ok {
			realm, rest, _ = strings.Cut(after, "/")
		}
		if _, known := keys[realm]; !known {
			http.NotFound(w, r)
			return
		}
		switch rest {
		case ".well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"jwks_uri": srv.URL + "/realms/" + realm + "/keys"})
		case "keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys[realm]})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func providersFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "trusted-providers.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newManager(t *testing.T, file string, required bool, tenantManager string) (*Manager, *store) {
	t.Helper()
	st := &store{}
	m := New(Config{File: file, Required: required, HTTPTimeout: 2 * time.Second, HTTPRetries: 1, TenantManagerURL: tenantManager}, st, quiet{})
	return m, st
}

// TestBootstrap_PublishesTheKeysByKid: every provider's signing keys land
// under their kid with the provider they came from, one single-key JWKS
// each; keys without a kid and encryption keys are left out; the providers
// are indexed by id without their fetch address.
func TestBootstrap_PublishesTheKeysByKid(t *testing.T) {
	srv := idp(t)
	jwksFile := filepath.Join(t.TempDir(), "b.json")
	if err := os.WriteFile(jwksFile, []byte(`{"keys":[{"kid":"k2","kty":"EC","alg":"ES256"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	file := providersFile(t, fmt.Sprintf(`{"providers":[
		{"id":"a","issuer":"%s/realms/a","audiences":["x"],"required":true,"allowMissingAud":true},
		{"id":"b","jwksUri":"file://%s"}]}`, srv.URL, jwksFile))
	m, st := newManager(t, file, true, "")

	status := m.Bootstrap(context.Background())
	want := Status{Mode: "strict", ConfiguredCount: 2, SuccessCount: 2, Providers: []ProviderResult{
		{ID: "a", Result: "success", Required: true}, {ID: "b", Result: "success"}}}
	status.CompletedAt = ""
	if !reflect.DeepEqual(status, want) {
		t.Errorf("Bootstrap() status = %+v, want %+v", status, want)
	}
	if got := m.Status(); got.CompletedAt == "" {
		t.Errorf("Status().CompletedAt = %q, want a timestamp", got.CompletedAt)
	}
	doc := st.last(t)
	wantByID := map[string]map[string]any{
		"a": {"id": "a", "audiences": []any{"x"}, "required": true, "allowMissingAud": true},
		"b": {"id": "b"},
	}
	if !reflect.DeepEqual(doc.TrustedProviders.ByID, wantByID) {
		t.Errorf("trustedProviders.byId = %v, want %v", doc.TrustedProviders.ByID, wantByID)
	}
	if kids := keysOf(doc.JwksByKid); !reflect.DeepEqual(kids, []string{"k1", "k2"}) {
		t.Fatalf("jwksByKid kids = %v, want [k1 k2]", kids)
	}
	k1 := doc.JwksByKid["k1"]
	if len(k1) != 1 || k1[0].ProviderID != "a" || k1[0].Alg != "RS256" || k1[0].Kty != "RSA" {
		t.Errorf("jwksByKid.k1 = %+v, want one RS256 RSA candidate of provider a", k1)
	}
	var single struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(k1[0].JWKSJSON), &single); err != nil || len(single.Keys) != 1 || single.Keys[0]["kid"] != "k1" {
		t.Errorf("jwksByKid.k1 jwksJson = %s, want a JWKS with the one key k1", k1[0].JWKSJSON)
	}
	if k2 := doc.JwksByKid["k2"]; len(k2) != 1 || k2[0].ProviderID != "b" {
		t.Errorf("jwksByKid.k2 = %+v, want one candidate of provider b", k2)
	}
}

// TestBootstrap_AFailedProviderKeepsTheOthers: a provider that cannot be
// fetched is recorded as a failure with its reason, and the keys of the
// others are published all the same.
func TestBootstrap_AFailedProviderKeepsTheOthers(t *testing.T) {
	srv := idp(t)
	file := providersFile(t, fmt.Sprintf(`{"providers":[
		{"id":"down","issuer":"%s/realms/down"},
		{"id":"a","issuer":"%s/realms/a"}]}`, srv.URL, srv.URL))
	m, st := newManager(t, file, false, "")

	status := m.Bootstrap(context.Background())
	if status.SuccessCount != 1 || status.FailureCount != 1 || status.ConfiguredCount != 2 || status.Mode != "permissive" {
		t.Errorf("Bootstrap() counts = %+v, want 1 success and 1 failure of 2 in permissive mode", status)
	}
	if down := status.Providers[0]; down.ID != "down" || down.Result != "failure" || !strings.Contains(down.FailureReason, "unable to fetch OIDC discovery document") {
		t.Errorf("the result of down = %+v, want a failure with the discovery reason", down)
	}
	if kids := keysOf(st.last(t).JwksByKid); !reflect.DeepEqual(kids, []string{"k1"}) {
		t.Errorf("jwksByKid kids = %v, want [k1]", kids)
	}
}

// TestBootstrap_AJWKSWithoutAUsableKeyFailsItsProvider: a provider whose
// JWKS lists no key, or only keys the index leaves out (here an encryption
// key and a key without a kid), is recorded as a failure whose reason says
// the JWKS has no usable signing key. Provider a is the control and
// bootstraps beside them.
func TestBootstrap_AJWKSWithoutAUsableKeyFailsItsProvider(t *testing.T) {
	srv := idp(t)
	dir := t.TempDir()
	emptyFile := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(emptyFile, []byte(`{"keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	unusableFile := filepath.Join(dir, "unusable.json")
	if err := os.WriteFile(unusableFile, []byte(`{"keys":[
		{"kid":"enc2","kty":"RSA","use":"enc","n":"n4","e":"AQAB"},
		{"kty":"EC","alg":"ES256","crv":"P-256"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	file := providersFile(t, fmt.Sprintf(`{"providers":[
		{"id":"empty","jwksUri":"file://%s"},
		{"id":"unusable","jwksUri":"file://%s"},
		{"id":"a","issuer":"%s/realms/a"}]}`, emptyFile, unusableFile, srv.URL))
	m, st := newManager(t, file, false, "")

	status := m.Bootstrap(context.Background())
	if status.SuccessCount != 1 || status.FailureCount != 2 {
		t.Errorf("Bootstrap() counts = %+v, want 1 success and 2 failures", status)
	}
	for i, id := range []string{"empty", "unusable"} {
		if got := status.Providers[i]; got.ID != id || got.Result != "failure" || !strings.Contains(got.FailureReason, "no usable signing key") {
			t.Errorf("the result of %s = %+v, want a failure with the no-usable-signing-key reason", id, got)
		}
	}
	if kids := keysOf(st.last(t).JwksByKid); !reflect.DeepEqual(kids, []string{"k1"}) {
		t.Errorf("jwksByKid kids = %v, want [k1]", kids)
	}
}

// TestBootstrap_InvalidEntries: an entry with both forms, or with none, or
// without an id fails on its own with the reason, and the other entries
// still bootstrap.
func TestBootstrap_InvalidEntries(t *testing.T) {
	srv := idp(t)
	file := providersFile(t, fmt.Sprintf(`{"providers":[
		{"id":"both","issuer":"%s/realms/a","jwksUri":"file:///x"},
		{"id":"neither"},
		{"issuer":"%s/realms/a"},
		{"id":"a","issuer":"%s/realms/a"}]}`, srv.URL, srv.URL, srv.URL))
	m, _ := newManager(t, file, false, "")

	status := m.Bootstrap(context.Background())
	if status.SuccessCount != 1 || status.FailureCount != 3 {
		t.Fatalf("Bootstrap() counts = %+v, want 1 success and 3 failures", status)
	}
	reasons := map[string]string{}
	for _, p := range status.Providers {
		reasons[p.ID] = p.FailureReason
	}
	for id, want := range map[string]string{"both": "sets both", "neither": "sets neither", "provider-2": "missing required field 'id'"} {
		if !strings.Contains(reasons[id], want) {
			t.Errorf("failure reason of %s = %q, want it to contain %q", id, reasons[id], want)
		}
	}
}

// TestBootstrap_ConfigErrors: a file that is missing, carries an unknown
// field, or names an id twice is a configuration error that publishes
// nothing.
func TestBootstrap_ConfigErrors(t *testing.T) {
	cases := []struct {
		name, content, want string
	}{
		{"an unknown field", `{"providers":[{"id":"a","issuer":"http://x","algorithms":["RS256"]}]}`, "failed to parse"},
		{"an id used twice", `{"providers":[{"id":"a","issuer":"http://x"},{"id":"a","issuer":"http://y"}]}`, "more than once"},
		{"a missing file", "", "missing file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "absent.json")
			if tc.content != "" {
				file = providersFile(t, tc.content)
			}
			m, st := newManager(t, file, true, "")
			status := m.Bootstrap(context.Background())
			if !strings.Contains(status.ConfigError, tc.want) || status.Mode != "strict" || status.Providers == nil {
				t.Errorf("Bootstrap() = %+v, want a strict status whose configError contains %q and an empty providers list", status, tc.want)
			}
			if st.count() != 0 {
				t.Errorf("published %d documents, want none", st.count())
			}
		})
	}
}

// TestBootstrap_NoProviders: an empty list publishes an empty index, so a
// token verifies against nothing.
func TestBootstrap_NoProviders(t *testing.T) {
	m, st := newManager(t, providersFile(t, `{"providers":[]}`), true, "")
	status := m.Bootstrap(context.Background())
	if status.ConfiguredCount != 0 || status.ConfigError != "" || status.SuccessCount != 0 {
		t.Errorf("Bootstrap() = %+v, want zero counts and no error", status)
	}
	doc := st.last(t)
	if len(doc.TrustedProviders.ByID) != 0 || len(doc.JwksByKid) != 0 {
		t.Errorf("published %+v, want empty indexes", doc)
	}
}

// TestBootstrap_ResolvesTheRealmDisplayName: an issuer that ends in a
// tenant's display name is retried under the realm name tenant-manager
// answers, after discovery under the display name failed.
func TestBootstrap_ResolvesTheRealmDisplayName(t *testing.T) {
	srv := idp(t)
	tenantManager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == tenantmanager.LookupPath && r.URL.Query().Get("dns") == "default" {
			_, _ = w.Write([]byte("a\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer tenantManager.Close()
	file := providersFile(t, fmt.Sprintf(`{"providers":[{"id":"default","issuer":"%s/realms/default"}]}`, srv.URL))
	m, st := newManager(t, file, true, tenantManager.URL)

	status := m.Bootstrap(context.Background())
	if status.SuccessCount != 1 {
		t.Fatalf("Bootstrap() = %+v, want the provider bootstrapped through the resolved realm", status)
	}
	if kids := keysOf(st.last(t).JwksByKid); !reflect.DeepEqual(kids, []string{"k1"}) {
		t.Errorf("jwksByKid kids = %v, want [k1]", kids)
	}
}

// The Docker end-to-end job mounts a providers file of its own, so this test
// is the only check that the agent accepts the file the Compose example of
// deploy/docker ships.
func TestLoad_AcceptsTheComposeExampleProvidersFile(t *testing.T) {
	const path = "../../../../deploy/docker/authz/trusted-providers.json"

	doc, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%q) error = %v", path, err)
	}
	if len(doc.Providers) == 0 {
		t.Fatalf("Load(%q) = no providers, want the example's entries", path)
	}
	for i, p := range doc.Providers {
		if err := p.validate(i); err != nil {
			t.Errorf("Load(%q): provider %d: %v", path, i, err)
		}
	}
}

// TestNewRealmResolver_LooksUpOnlyWithAnAddress: an empty or blank address
// gives no resolver, and any other address gives one.
func TestNewRealmResolver_LooksUpOnlyWithAnAddress(t *testing.T) {
	for _, tt := range []struct {
		name, address string
		want          bool
	}{
		{"empty", "", false},
		{"blank", "  ", false},
		{"an address", "http://tm:8080", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := newRealmResolver(tt.address, 2*time.Second, quiet{}) != nil; got != tt.want {
				t.Errorf("newRealmResolver(%q) returned a resolver: %t, want %t", tt.address, got, tt.want)
			}
		})
	}
}

func TestIssuerRealm(t *testing.T) {
	for _, tt := range []struct {
		name, issuer, prefix, segment string
		ok                            bool
	}{
		{"a realm path", "https://kc.example.com/auth/realms/default", "https://kc.example.com/auth/realms", "default", true},
		{"a realm path with a trailing slash", "https://kc.example.com/auth/realms/default/", "https://kc.example.com/auth/realms", "default", true},
		{"a bare host", "https://login.example.com", "", "", false},
		{"a bare host with a trailing slash", "https://login.example.com/", "", "", false},
		{"a path of one segment", "https://kc.example.com/default", "https://kc.example.com", "default", true},
		{"no slash", "idp", "", "", false},
		{"a URL that does not parse", "http://[::1/realms/default", "", "", false},
		{"a query", "https://kc.example.com/realms/a?next=/b", "", "", false},
		{"an empty query", "https://kc.example.com/realms/a?", "", "", false},
		{"a fragment", "https://kc.example.com/realms/a#/b", "", "", false},
		{"a last segment that is no realm name", "https://kc.example.com/realms/de fault", "", "", false},
		{"a last segment with a dot among letters", "https://login.microsoftonline.com/tid/v2.0", "https://login.microsoftonline.com/tid", "v2.0", true},
		{"a last segment of dots and a hyphen", "https://kc.example.com/realms/.-.", "https://kc.example.com/realms", ".-.", true},
		{"a last segment of dots and an underscore", "https://kc.example.com/realms/._.", "https://kc.example.com/realms", "._.", true},
		{"a last segment of one dot", "https://kc.example.com/realms/.", "", "", false},
		{"a last segment of two dots", "https://kc.example.com/realms/..", "", "", false},
		{"a last segment of three dots", "https://kc.example.com/realms/...", "", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			prefix, segment, ok := issuerRealm(tt.issuer)
			if prefix != tt.prefix || segment != tt.segment || ok != tt.ok {
				t.Errorf("issuerRealm(%q) = %q, %q, %t, want %q, %q, %t", tt.issuer, prefix, segment, ok, tt.prefix, tt.segment, tt.ok)
			}
		})
	}
}

// TestResolveIssuer_LooksUpOnlyAPathSegment: an issuer with no path is
// returned as configured and tenant-manager is not asked about its host.
func TestResolveIssuer_LooksUpOnlyAPathSegment(t *testing.T) {
	for _, tt := range []struct {
		name, issuer, want string
		resolved           bool
		asked              []string
	}{
		{"a bare host", "https://login.example.com", "https://login.example.com", false, nil},
		{"a realm path", "https://kc.example.com/realms/default", "https://kc.example.com/realms/a", true, []string{"default"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var asked []string
			tenantManager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				asked = append(asked, r.URL.Query().Get("dns"))
				_, _ = w.Write([]byte("a\n"))
			}))
			defer tenantManager.Close()
			got, resolved := newRealmResolver(tenantManager.URL, 2*time.Second, quiet{}).resolveIssuer(tt.issuer)
			if got != tt.want || resolved != tt.resolved {
				t.Errorf("resolveIssuer(%q) = %q, %t, want %q, %t", tt.issuer, got, resolved, tt.want, tt.resolved)
			}
			if !reflect.DeepEqual(asked, tt.asked) {
				t.Errorf("resolveIssuer(%q) asked tenant-manager for %q, want %q", tt.issuer, asked, tt.asked)
			}
		})
	}
}

// TestResolveIssuer_RefusesAnAnswerOfOnlyDots: an answer of . or .. from
// tenant-manager leaves the issuer as configured.
func TestResolveIssuer_RefusesAnAnswerOfOnlyDots(t *testing.T) {
	for _, tt := range []struct {
		name, answer, want string
		resolved           bool
	}{
		{"two dots", "..", "https://kc.example.com/realms/default", false},
		{"one dot", ".", "https://kc.example.com/realms/default", false},
		{"a realm name with a dot", "a.b", "https://kc.example.com/realms/a.b", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tenantManager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tt.answer + "\n"))
			}))
			defer tenantManager.Close()
			got, resolved := newRealmResolver(tenantManager.URL, 2*time.Second, quiet{}).resolveIssuer("https://kc.example.com/realms/default")
			if got != tt.want || resolved != tt.resolved {
				t.Errorf("resolveIssuer() with the answer %q = %q, %t, want %q, %t", tt.answer, got, resolved, tt.want, tt.resolved)
			}
		})
	}
}

// TestBootstrap_NamesTheEmptyTenantManagerURLInTheDiscoveryFailure: with
// no address of tenant-manager, a discovery failure for an issuer whose last
// path segment has the shape of a realm name ends with what to set if the
// segment is a tenant display name; with an address, or with no such segment,
// the failure says nothing of it.
func TestBootstrap_NamesTheEmptyTenantManagerURLInTheDiscoveryFailure(t *testing.T) {
	srv := idp(t)
	tenantManager := httptest.NewServer(http.NotFoundHandler())
	defer tenantManager.Close()
	for _, tt := range []struct {
		name, issuer, address, want string
	}{
		{"no address", srv.URL + "/realms/default", "",
			`unable to fetch OIDC discovery document for provider 'p' from ` + srv.URL + `/realms/default/.well-known/openid-configuration: "HTTP 404"` +
				`; if 'default' is a tenant display name, set AUTHZ_TENANT_MANAGER_URL to the address of tenant-manager so that the agent can look up its realm name`},
		{"an address", srv.URL + "/realms/default", tenantManager.URL,
			`unable to fetch OIDC discovery document for provider 'p' from ` + srv.URL + `/realms/default/.well-known/openid-configuration: "HTTP 404"`},
		{"no address and a last segment that is no realm name", srv.URL + "/realms/de fault", "",
			`unable to fetch OIDC discovery document for provider 'p' from ` + srv.URL + `/realms/de fault/.well-known/openid-configuration: "HTTP 404"`},
		{"no address and an issuer with no slash", "idp", "",
			`unable to fetch OIDC discovery document for provider 'p' from idp/.well-known/openid-configuration: "unsupported protocol scheme \"\""`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := newManager(t, providersFile(t, fmt.Sprintf(`{"providers":[{"id":"p","issuer":%q}]}`, tt.issuer)), false, tt.address)
			status := m.Bootstrap(context.Background())
			if len(status.Providers) != 1 {
				t.Fatalf("Bootstrap() providers = %+v, want one", status.Providers)
			}
			if got := status.Providers[0].FailureReason; got != tt.want {
				t.Errorf("failureReason for the issuer %q and the address %q = %q, want %q", tt.issuer, tt.address, got, tt.want)
			}
		})
	}
}

// TestBootstrap_LogsTheFetchErrorWithoutTheResponseBody: failed discovery and
// JWKS fetches include the provider, fetch address, and quoted cause of the
// last attempt (HTTP status, connection error, TLS verification error, or file
// read error) in both the warning log and FailureReason. A non-2xx response
// read without error reports "HTTP <code>" alone without response body text.
func TestBootstrap_LogsTheFetchErrorWithoutTheResponseBody(t *testing.T) {
	const secretBody = "RESPONSE-BODY-SENTINEL"
	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(secretBody))
	}))
	defer notFound.Close()

	untrustedTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer untrustedTLS.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	missingJWKSFile := filepath.Join(t.TempDir(), "missing-jwks.json")

	file := providersFile(t, fmt.Sprintf(`{"providers":[
		{"id":"not-found","jwksUri":"%s/certs"},
		{"id":"down","jwksUri":"http://%s/certs"},
		{"id":"private-ca","jwksUri":"%s/certs"},
		{"id":"private-ca-issuer","issuer":"%s/realms/a"},
		{"id":"not-found-issuer","issuer":"%s/realms/a"},
		{"id":"missing-file","jwksUri":"file://%s"}
	]}`, notFound.URL, closedAddr, untrustedTLS.URL, untrustedTLS.URL, notFound.URL, missingJWKSFile))

	log := &recordingLogger{}
	m := New(Config{File: file, Required: false, HTTPTimeout: 2 * time.Second, HTTPRetries: 1}, &store{}, log)
	status := m.Bootstrap(context.Background())

	if status.FailureCount != 6 || len(status.Providers) != 6 {
		t.Fatalf("Bootstrap() = %+v, want 6 failures", status)
	}
	warns := log.warnings()
	if len(warns) != 6 {
		t.Fatalf("warnings = %q (len %d), want 6", warns, len(warns))
	}

	wantSubstrings := []struct {
		id   string
		want []string
	}{
		{"not-found", []string{"unable to fetch JWKS", "provider 'not-found'", notFound.URL + "/certs", "HTTP 404"}},
		{"down", []string{"unable to fetch JWKS", "provider 'down'", "http://" + closedAddr + "/certs", "connection refused"}},
		{"private-ca", []string{"unable to fetch JWKS", "provider 'private-ca'", untrustedTLS.URL + "/certs", "certificate signed by unknown authority"}},
		{"private-ca-issuer", []string{"unable to fetch OIDC discovery document", "provider 'private-ca-issuer'", untrustedTLS.URL + "/realms/a/.well-known/openid-configuration", "certificate signed by unknown authority", "AUTHZ_TENANT_MANAGER_URL"}},
		{"not-found-issuer", []string{"unable to fetch OIDC discovery document", "provider 'not-found-issuer'", notFound.URL + "/realms/a/.well-known/openid-configuration", "HTTP 404", "AUTHZ_TENANT_MANAGER_URL"}},
		{"missing-file", []string{"unable to fetch JWKS", "provider 'missing-file'", "file://" + missingJWKSFile, "no such file or directory"}},
	}
	for i, tc := range wantSubstrings {
		reason := status.Providers[i].FailureReason
		warn := warns[i]
		for _, sub := range tc.want {
			if !strings.Contains(reason, sub) {
				t.Errorf("provider %s FailureReason = %q, want it to contain %q", tc.id, reason, sub)
			}
			if !strings.Contains(warn, sub) {
				t.Errorf("provider %s warning = %q, want it to contain %q", tc.id, warn, sub)
			}
		}
		if strings.Contains(reason, secretBody) || strings.Contains(warn, secretBody) {
			t.Errorf("provider %s leaked response body %q into reason=%q or warn=%q", tc.id, secretBody, reason, warn)
		}
	}

	t.Run("logs error of last retry attempt", func(t *testing.T) {
		var attempts int
		flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts++
			if attempts == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(secretBody))
		}))
		defer flaky.Close()

		retryFile := providersFile(t, fmt.Sprintf(`{"providers":[{"id":"retry-jwks","jwksUri":"%s/certs"}]}`, flaky.URL))
		retryLog := &recordingLogger{}
		rm := New(Config{File: retryFile, Required: false, HTTPTimeout: 2 * time.Second, HTTPRetries: 2}, &store{}, retryLog)
		rs := rm.Bootstrap(context.Background())

		if attempts != 2 || len(rs.Providers) != 1 || len(retryLog.warnings()) != 1 {
			t.Fatalf("attempts=%d status=%+v warnings=%q, want 2 attempts and 1 failure", attempts, rs, retryLog.warnings())
		}
		reason := rs.Providers[0].FailureReason
		warn := retryLog.warnings()[0]
		for _, got := range []string{reason, warn} {
			if !strings.Contains(got, flaky.URL+"/certs") || !strings.Contains(got, "HTTP 404") {
				t.Errorf("got %q, want address %q and last attempt error %q", got, flaky.URL+"/certs", "HTTP 404")
			}
			if strings.Contains(got, "HTTP 503") || strings.Contains(got, secretBody) {
				t.Errorf("got %q, must not include first attempt error or response body", got)
			}
		}
	})

	t.Run("logs resolved discovery URL and retry error after tenant-manager resolution", func(t *testing.T) {
		idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/realms/resolved-realm/") {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(secretBody))
				return
			}
			http.NotFound(w, r)
		}))
		defer idpSrv.Close()
		tm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tenantmanager.LookupPath && r.URL.Query().Get("dns") == "display-name" {
				_, _ = w.Write([]byte("resolved-realm\n"))
				return
			}
			http.NotFound(w, r)
		}))
		defer tm.Close()

		tmFile := providersFile(t, fmt.Sprintf(`{"providers":[{"id":"tenant-p","issuer":"%s/realms/display-name"}]}`, idpSrv.URL))
		tmLog := &recordingLogger{}
		tmMgr := New(Config{File: tmFile, Required: false, HTTPTimeout: 2 * time.Second, HTTPRetries: 1, TenantManagerURL: tm.URL}, &store{}, tmLog)
		ts := tmMgr.Bootstrap(context.Background())

		if len(ts.Providers) != 1 || len(tmLog.warnings()) != 1 {
			t.Fatalf("status=%+v warnings=%q, want 1 failure", ts, tmLog.warnings())
		}
		resolvedDiscovery := idpSrv.URL + "/realms/resolved-realm/.well-known/openid-configuration"
		for _, got := range []string{ts.Providers[0].FailureReason, tmLog.warnings()[0]} {
			if !strings.Contains(got, resolvedDiscovery) || !strings.Contains(got, `"HTTP 503"`) {
				t.Errorf("got %q, want resolved discovery URL %q and retry error %q", got, resolvedDiscovery, `"HTTP 503"`)
			}
			if strings.Contains(got, "HTTP 404") || strings.Contains(got, secretBody) {
				t.Errorf("got %q, must not report stale display-name 404 or response body", got)
			}
		}
	})
}

// TestBootstrap_BoundsAndQuotesFetchErrors: peer-controlled transport errors
// (such as an oversized non-HTTP status line or a TLS certificate DNS name
// containing a line break) are quoted and cut to maxCauseRunes runes in both
// the warning log and FailureReason, so peer output cannot inflate or split
// log records.
func TestBootstrap_BoundsAndQuotesFetchErrors(t *testing.T) {
	t.Run("cuts oversized non-HTTP response line to the same bounded length", func(t *testing.T) {
		runPeer := func(payloadLen int) (string, string) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			go func() {
				for {
					c, acceptErr := ln.Accept()
					if acceptErr != nil {
						return
					}
					_, _ = c.Read(make([]byte, 4096))
					_, _ = c.Write([]byte("SECRET-BANNER-" + strings.Repeat("A", payloadLen) + "\r\n\r\n"))
					_ = c.Close()
				}
			}()
			addr := fmt.Sprintf("http://%s/certs", ln.Addr())
			file := providersFile(t, fmt.Sprintf(`{"providers":[{"id":"p","jwksUri":"%s"}]}`, addr))
			log := &recordingLogger{}
			status := New(Config{File: file, HTTPTimeout: 2 * time.Second, HTTPRetries: 1}, &store{}, log).Bootstrap(context.Background())
			if len(status.Providers) != 1 || len(log.warnings()) != 1 {
				t.Fatalf("status=%+v warnings=%q, want 1 failure", status, log.warnings())
			}
			prefix := fmt.Sprintf("unable to fetch JWKS for provider 'p' from %s: ", addr)
			reasonTail, ok := strings.CutPrefix(status.Providers[0].FailureReason, prefix)
			if !ok {
				t.Fatalf("FailureReason = %q, want prefix %q", status.Providers[0].FailureReason, prefix)
			}
			warnTail, ok := strings.CutPrefix(log.warnings()[0], "trusted providers: "+prefix)
			if !ok {
				t.Fatalf("warning = %q, want prefix %q", log.warnings()[0], "trusted providers: "+prefix)
			}
			return warnTail, reasonTail
		}

		shortWarn, shortReason := runPeer(1_000)
		longWarn, longReason := runPeer(100_000)
		if len(longWarn) > len(shortWarn) || len(longReason) > len(shortReason) {
			t.Errorf("100000-byte peer error tail (warn=%d, reason=%d) grew past 1000-byte tail (warn=%d, reason=%d)",
				len(longWarn), len(longReason), len(shortWarn), len(shortReason))
		}
		for _, tail := range []string{shortWarn, shortReason, longWarn, longReason} {
			if strings.ContainsAny(tail, "\r\n") {
				t.Errorf("error tail %q contains a line break", tail)
			}
			if !strings.HasSuffix(tail, `"...`) {
				t.Errorf("error tail %q does not end with truncated quote suffix", tail)
			}
		}
	})

	t.Run("quotes newline in TLS certificate DNS name onto one line", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "bad-dns"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
			DNSNames:              []string{"wrong.example\n[INFO] forged"},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"keys":[]}`))
		}))
		srv.TLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{der},
				PrivateKey:  key,
			}},
		}
		srv.StartTLS()
		defer srv.Close()

		_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(cert)

		file := providersFile(t, fmt.Sprintf(`{"providers":[{"id":"p","jwksUri":"https://localhost:%s/certs"}]}`, port))
		log := &recordingLogger{}
		m := New(Config{File: file, HTTPTimeout: 2 * time.Second, HTTPRetries: 1}, &store{}, log)
		m.client = &http.Client{
			Timeout: 2 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    pool,
				},
			},
		}
		status := m.Bootstrap(context.Background())
		if len(status.Providers) != 1 || len(log.warnings()) != 1 {
			t.Fatalf("status=%+v warnings=%q, want 1 failure", status, log.warnings())
		}
		for _, got := range []string{status.Providers[0].FailureReason, log.warnings()[0]} {
			if strings.ContainsAny(got, "\r\n") {
				t.Errorf("got %q, want a single line with escaped certificate DNS name", got)
			}
			if !strings.Contains(got, `wrong.example\n[INFO] forged`) {
				t.Errorf("got %q, want escaped DNS name mismatch cause", got)
			}
		}
	})

	t.Run("Bootstrap keeps exact 200-rune cause whole and cuts 201-rune multi-byte cause", func(t *testing.T) {
		exact := strings.Repeat("a", 200)
		kept := "\u00e9" + strings.Repeat("a", 199)
		cases := []struct {
			name      string
			cause     string
			wantQuote string
		}{
			{"200 runes uncut", exact, `"` + exact + `"`},
			{"201 runes cut at 200", kept + "z", `"` + kept + `"...`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				const addr = "http://idp.example/certs"
				file := providersFile(t, fmt.Sprintf(`{"providers":[{"id":"p","jwksUri":"%s"}]}`, addr))
				log := &recordingLogger{}
				m := New(Config{File: file, HTTPTimeout: 2 * time.Second, HTTPRetries: 1}, &store{}, log)
				m.client = &http.Client{
					Timeout: 2 * time.Second,
					Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
						return nil, errors.New(tc.cause)
					}),
				}
				status := m.Bootstrap(context.Background())
				if len(status.Providers) != 1 || len(log.warnings()) != 1 {
					t.Fatalf("status=%+v warnings=%q, want 1 failure", status, log.warnings())
				}
				want := fmt.Sprintf("unable to fetch JWKS for provider 'p' from %s: %s", addr, tc.wantQuote)
				if got := status.Providers[0].FailureReason; got != want {
					t.Errorf("FailureReason = %q, want %q", got, want)
				}
				if got := log.warnings()[0]; got != "trusted providers: "+want {
					t.Errorf("warning = %q, want %q", got, "trusted providers: "+want)
				}
			})
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestBootstrap_LogsParseErrorWithAddress: non-JSON 200 answers for OIDC
// discovery (including after tenant-manager realm resolution) and JWKS report
// the fetched URL and quoted parse error in both the warning log and
// FailureReason.
func TestBootstrap_LogsParseErrorWithAddress(t *testing.T) {
	html := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>login</html>"))
	}))
	defer html.Close()

	disc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/realms/resolved-realm/") {
			_, _ = w.Write([]byte("<html>login</html>"))
			return
		}
		if strings.Contains(r.URL.Path, "/realms/a/") {
			_, _ = fmt.Fprintf(w, `{"jwks_uri":"%s/elsewhere/certs"}`, html.URL)
			return
		}
		http.NotFound(w, r)
	}))
	defer disc.Close()

	tm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == tenantmanager.LookupPath && r.URL.Query().Get("dns") == "display-name" {
			_, _ = w.Write([]byte("resolved-realm\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer tm.Close()

	file := providersFile(t, fmt.Sprintf(`{"providers":[
		{"id":"jwks-html","issuer":"%s/realms/a"},
		{"id":"disc-html","issuer":"%s/realms/display-name"}
	]}`, disc.URL, disc.URL))
	log := &recordingLogger{}
	status := New(Config{
		File:             file,
		HTTPTimeout:      2 * time.Second,
		HTTPRetries:      1,
		TenantManagerURL: tm.URL,
	}, &store{}, log).Bootstrap(context.Background())

	if len(status.Providers) != 2 || len(log.warnings()) != 2 {
		t.Fatalf("status=%+v warnings=%q, want 2 failures", status, log.warnings())
	}
	wantJWKS := fmt.Sprintf(
		`unable to validate JWKS document for provider 'jwks-html' from %s/elsewhere/certs: "invalid character '<' looking for beginning of value"`,
		html.URL,
	)
	if got := status.Providers[0].FailureReason; got != wantJWKS {
		t.Errorf("jwks-html FailureReason = %q, want %q", got, wantJWKS)
	}
	if got := log.warnings()[0]; got != "trusted providers: "+wantJWKS {
		t.Errorf("jwks-html warning = %q, want %q", got, "trusted providers: "+wantJWKS)
	}
	wantDisc := fmt.Sprintf(
		`OIDC discovery document for provider 'disc-html' from %s/realms/resolved-realm/.well-known/openid-configuration is not valid JSON: "invalid character '<' looking for beginning of value"`,
		disc.URL,
	)
	if got := status.Providers[1].FailureReason; got != wantDisc {
		t.Errorf("disc-html FailureReason = %q, want %q", got, wantDisc)
	}
	if got := log.warnings()[1]; got != "trusted providers: "+wantDisc {
		t.Errorf("disc-html warning = %q, want %q", got, "trusted providers: "+wantDisc)
	}
}

// TestReload: an unchanged file publishes nothing; a change that meets the
// threshold is published and recorded; a change that does not meet it, or
// leaves a required provider out, is refused and leaves the previous keys
// and status in place.
func TestReload(t *testing.T) {
	srv := idp(t)
	only := func(ids ...string) string {
		var entries []string
		for _, id := range ids {
			entries = append(entries, fmt.Sprintf(`{"id":%q,"issuer":"%s/realms/%s"}`, id, srv.URL, strings.TrimSuffix(id, "!")))
		}
		return `{"providers":[` + strings.Join(entries, ",") + `]}`
	}
	file := providersFile(t, only("a"))
	m, st := newManager(t, file, true, "")
	m.Bootstrap(context.Background())

	if changed, err := m.Reload(context.Background()); changed || err != nil {
		t.Fatalf("Reload() on an unchanged file = %v, %v; want false, nil", changed, err)
	}
	if err := os.WriteFile(file, []byte(only("a", "down")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reload(context.Background()); err == nil || !strings.Contains(err.Error(), "strict mode requires 2") {
		t.Fatalf("Reload() in strict mode with a provider down = %v, want the threshold error", err)
	}
	if st.count() != 1 || m.Status().ConfiguredCount != 1 {
		t.Errorf("after the refused reload: %d documents published and status %+v; want the bootstrap's document and status", st.count(), m.Status())
	}

	permissive, st2 := newManager(t, file, false, "")
	permissive.Bootstrap(context.Background())
	if err := os.WriteFile(file, []byte(only("a", "b")), 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, err := permissive.Reload(context.Background()); !changed || err != nil {
		t.Fatalf("Reload() with a good change = %v, %v; want true, nil", changed, err)
	}
	if kids := keysOf(st2.last(t).JwksByKid); !reflect.DeepEqual(kids, []string{"k1", "k2"}) || permissive.Status().SuccessCount != 2 {
		t.Errorf("after the reload: kids %v and status %+v; want [k1 k2] and 2 successes", kids, permissive.Status())
	}
	requiredDown := fmt.Sprintf(`{"providers":[{"id":"a","issuer":"%s/realms/a"},{"id":"down","issuer":"%s/realms/down","required":true}]}`, srv.URL, srv.URL)
	if err := os.WriteFile(file, []byte(requiredDown), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := permissive.Reload(context.Background()); err == nil || !strings.Contains(err.Error(), "required providers down did not bootstrap") {
		t.Fatalf("Reload() with a required provider down = %v, want the required error", err)
	}
	if st2.count() != 2 {
		t.Errorf("published %d documents after the refused reload, want 2", st2.count())
	}
}

func TestEvaluate(t *testing.T) {
	cases := []struct {
		name    string
		status  Status
		healthy bool
		message string
		missing []string
	}{
		{"a configuration error", Status{Mode: "strict", ConfigError: "missing file"}, false, "trusted providers configuration is invalid", nil},
		{"strict with every provider", Status{Mode: "strict", ConfiguredCount: 2, SuccessCount: 2}, true, "", nil},
		{"strict with one of two", Status{Mode: "strict", ConfiguredCount: 2, SuccessCount: 1}, false, "bootstrap threshold not met", nil},
		{"permissive with one of four", Status{Mode: "permissive", ConfiguredCount: 4, SuccessCount: 1}, true, "", nil},
		{"permissive with none", Status{Mode: "permissive", ConfiguredCount: 4, SuccessCount: 0}, false, "bootstrap threshold not met", nil},
		{"permissive with a required provider missing", Status{Mode: "permissive", ConfiguredCount: 2, SuccessCount: 1,
			Providers: []ProviderResult{{ID: "cloud-common", Result: "failure", Required: true}, {ID: "x", Result: "success"}}},
			false, "required identity providers did not bootstrap", []string{"cloud-common"}},
		{"permissive with the required provider up and an optional one down", Status{Mode: "permissive", ConfiguredCount: 2, SuccessCount: 1,
			Providers: []ProviderResult{{ID: "cloud-common", Result: "success", Required: true}, {ID: "x", Result: "failure"}}},
			true, "", nil},
		{"strict names the required provider before the threshold", Status{Mode: "strict", ConfiguredCount: 2, SuccessCount: 1,
			Providers: []ProviderResult{{ID: "cloud-common", Result: "failure", Required: true}, {ID: "x", Result: "success"}}},
			false, "required identity providers did not bootstrap", []string{"cloud-common"}},
		{"no providers in permissive mode", Status{Mode: "permissive"}, true, "", nil},
		{"no providers in strict mode", Status{Mode: "strict"}, true, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			healthy, message, _, details := Evaluate(tc.status)
			if healthy != tc.healthy || message != tc.message {
				t.Errorf("Evaluate(%+v) = %v %q, want %v %q", tc.status, healthy, message, tc.healthy, tc.message)
			}
			var missing []string
			if details != nil {
				missing = details.MissingRequired
			}
			if !reflect.DeepEqual(missing, tc.missing) {
				t.Errorf("Evaluate(%+v) missing = %v, want %v", tc.status, missing, tc.missing)
			}
		})
	}
}

func keysOf[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}
