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
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"authz-agent/internal/token/outbound"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestSameOrigin(t *testing.T) {
	httpTarget, err := url.Parse("http://Tenant-Manager:80/base")
	if err != nil {
		t.Fatal(err)
	}
	httpsTarget, err := url.Parse("https://tm.example.com")
	if err != nil {
		t.Fatal(err)
	}
	customPortTarget, err := url.Parse("http://tenant-manager:8080")
	if err != nil {
		t.Fatal(err)
	}
	ipv6Target, err := url.Parse("http://[::1]:65535")
	if err != nil {
		t.Fatal(err)
	}
	minPortTarget, err := url.Parse("http://tenant-manager:1")
	if err != nil {
		t.Fatal(err)
	}
	badPort080Target, err := url.Parse("http://tenant-manager:080")
	if err != nil {
		t.Fatal(err)
	}
	badPort99999Target, err := url.Parse("http://tenant-manager:99999")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		target *url.URL
		reqURL string
		want   bool
	}{
		{"http default port omitted matches :80", httpTarget, "http://tenant-manager/api/v4", true},
		{"http host and scheme case-insensitive", httpTarget, "HTTP://TENANT-MANAGER:80/api", true},
		{"http different port rejected", httpTarget, "http://tenant-manager:8080/api", false},
		{"http leading-zero port :080 rejected", httpTarget, "http://tenant-manager:080/api", false},
		{"http port :0 rejected", httpTarget, "http://tenant-manager:0/api", false},
		{"http out-of-range port :65536 rejected", httpTarget, "http://tenant-manager:65536/api", false},
		{"http out-of-range port :99999 rejected", httpTarget, "http://tenant-manager:99999/api", false},
		{"http empty trailing colon rejected", httpTarget, "http://tenant-manager:/api", false},
		{"invalid target port :080 rejects matching request", badPort080Target, "http://tenant-manager:080/api", false},
		{"invalid target port :99999 rejects matching request", badPort99999Target, "http://tenant-manager:99999/api", false},
		{"https scheme mismatch rejected", httpTarget, "https://tenant-manager/api", false},
		{"subdomain rejected", httpTarget, "http://sub.tenant-manager/api", false},
		{"https explicit :443 matches omitted port", httpsTarget, "https://TM.EXAMPLE.COM:443/path", true},
		{"https leading-zero :0443 rejected", httpsTarget, "https://tm.example.com:0443/path", false},
		{"https non-443 rejected", httpsTarget, "https://tm.example.com:8443/path", false},
		{"custom port exact match", customPortTarget, "http://tenant-manager:8080/api", true},
		{"same explicit port different scheme rejected", customPortTarget, "https://tenant-manager:8080/api", false},
		{"custom port default port rejected", customPortTarget, "http://tenant-manager/api", false},
		{"ipv6 max port 65535 matches", ipv6Target, "http://[::1]:65535/api", true},
		{"min port 1 matches", minPortTarget, "http://tenant-manager:1/api", true},
		{"non-http scheme rejected", customPortTarget, "ftp://tenant-manager:8080/api", false},
		{"nil target rejects everything", nil, "http://tenant-manager:8080/api", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.reqURL)
			if err != nil {
				t.Fatal(err)
			}
			if got := SameOrigin(tc.target)(u); got != tc.want {
				t.Errorf("SameOrigin(%v)(%q) = %v, want %v", tc.target, tc.reqURL, got, tc.want)
			}
		})
	}
	if SameOrigin(httpTarget)(nil) {
		t.Error("SameOrigin(httpTarget)(nil) = true, want false")
	}
	noHost, _ := url.Parse("http:///path")
	if SameOrigin(noHost)(httpTarget) {
		t.Error("SameOrigin(noHost)(httpTarget) = true, want false")
	}
	if SameOrigin(noHost)(noHost) {
		t.Error("SameOrigin(noHost)(noHost) = true, want false")
	}
}

func TestNewTenantManagerTransport(t *testing.T) {
	t.Run("rejects invalid inputs", func(t *testing.T) {
		if _, err := NewTenantManagerTransport(nil, "http://tenant-manager:8080", nil); err == nil {
			t.Error("nil token func returned nil error")
		}
		for _, bad := range []string{
			"",
			"ftp://tm:8080",
			"http:///nohost",
			"http://user:pass@tm:8080",
			"http://tm:8080?q=1",
			"http://tm:8080#frag",
			"http://tm:0",
			"http://tm:65536",
			"http://tm:99999",
			"http://tm:080",
			"https://tm:0443",
			"http://tm:",
		} {
			if _, err := NewTenantManagerTransport(nil, bad, func() string { return "tok" }); err == nil {
				t.Errorf("NewTenantManagerTransport(%q) returned nil error", bad)
			}
		}
		for _, good := range []string{"http://tm:1", "https://tm:65535", "http://[::1]:8080"} {
			if _, err := NewTenantManagerTransport(nil, good, func() string { return "tok" }); err != nil {
				t.Errorf("NewTenantManagerTransport(%q) error = %v, want nil", good, err)
			}
		}
	})

	t.Run("attaches bearer token only to matching origin", func(t *testing.T) {
		var tmAuth, otherAuth string
		tmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tmAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
		}))
		defer tmSrv.Close()
		otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			otherAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
		}))
		defer otherSrv.Close()

		rt, err := NewTenantManagerTransport(nil, tmSrv.URL, func() string { return "m2m-secret" })
		if err != nil {
			t.Fatalf("NewTenantManagerTransport() error = %v", err)
		}
		client := &http.Client{Transport: rt}

		resp, err := client.Get(tmSrv.URL + "/api/v4/tenant-manager/registration/tenants?dns=default")
		if err != nil {
			t.Fatalf("GET tenant-manager error = %v", err)
		}
		_ = resp.Body.Close()
		if tmAuth != "Bearer m2m-secret" {
			t.Errorf("tenant-manager Authorization = %q, want %q", tmAuth, "Bearer m2m-secret")
		}

		resp, err = client.Get(otherSrv.URL + "/other")
		if err != nil {
			t.Fatalf("GET other error = %v", err)
		}
		_ = resp.Body.Close()
		if otherAuth != "" {
			t.Errorf("other host Authorization = %q, want empty", otherAuth)
		}
	})

	t.Run("uses non-nil custom base RoundTripper and scopes token to target origin", func(t *testing.T) {
		var calls int
		var seenAuth []string
		customBase := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			seenAuth = append(seenAuth, req.Header.Get("Authorization"))
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
		})

		rt, err := NewTenantManagerTransport(customBase, "http://tenant-manager:8080", func() string { return "custom-secret" })
		if err != nil {
			t.Fatalf("NewTenantManagerTransport(customBase) error = %v", err)
		}
		client := &http.Client{Transport: rt}

		resp, err := client.Get("http://tenant-manager:8080/api/v4/tenants")
		if err != nil {
			t.Fatalf("GET matching origin error = %v", err)
		}
		_ = resp.Body.Close()

		resp, err = client.Get("http://other-host:8080/api/v4/tenants")
		if err != nil {
			t.Fatalf("GET other origin error = %v", err)
		}
		_ = resp.Body.Close()

		if calls != 2 {
			t.Fatalf("custom base RoundTrip calls = %d, want 2", calls)
		}
		if seenAuth[0] != "Bearer custom-secret" {
			t.Errorf("matching origin Authorization = %q, want %q", seenAuth[0], "Bearer custom-secret")
		}
		if seenAuth[1] != "" {
			t.Errorf("other origin Authorization = %q, want empty", seenAuth[1])
		}
	})

	t.Run("fails with ErrNoToken when token is not yet available", func(t *testing.T) {
		tmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			t.Error("request should not reach server without a token")
			w.WriteHeader(http.StatusOK)
		}))
		defer tmSrv.Close()

		rt, err := NewTenantManagerTransport(nil, tmSrv.URL, func() string { return "" })
		if err != nil {
			t.Fatalf("NewTenantManagerTransport() error = %v", err)
		}
		client := &http.Client{Transport: rt}
		if _, err := client.Get(tmSrv.URL); !errors.Is(err, outbound.ErrNoToken) {
			t.Errorf("GET without token error = %v, want %v", err, outbound.ErrNoToken)
		}
	})
}
