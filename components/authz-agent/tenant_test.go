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
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"authz-agent/components/authz-agent/internal/authn"
	"authz-agent/internal/tenant"
)

// agentToken is a token source that holds its token from the start.
type agentToken string

func (a agentToken) Bearer() (string, error) { return string(a), nil }

func (a agentToken) Ready() <-chan struct{} {
	ready := make(chan struct{})
	close(ready)
	return ready
}

// acmeTenant returns the default tenant acme with the tenant-manager at
// managerURL.
func acmeTenant(t *testing.T, managerURL string) *tenant.Default {
	t.Helper()
	return acmeTenantLogging(t, managerURL, quiet{})
}

func acmeTenantLogging(t *testing.T, managerURL string, log tenant.Logger) *tenant.Default {
	t.Helper()
	d, err := newDefaultTenant(config{DefaultTenant: "acme", Authn: authn.Config{TenantManagerURL: managerURL}}, agentToken("agent-token"), log)
	if err != nil {
		t.Fatalf("newDefaultTenant() error = %v", err)
	}
	return d
}

func TestDefaultTenant_IsAskedForWithTheAgentsToken(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.String()+" "+r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, "0b9e-acme")
	}))
	defer srv.Close()
	d := acmeTenant(t, srv.URL)
	if name := unresolvedTenant("acme", d); name != "acme" {
		t.Errorf("before Run: unresolvedTenant() = %q, want %q", name, "acme")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	d.Run(ctx)

	if name := unresolvedTenant("acme", d); name != "" || d.ID() != "0b9e-acme" {
		t.Errorf("after Run: unresolvedTenant() = %q, ID() = %q, want %q, %q", name, d.ID(), "", "0b9e-acme")
	}
	srv.Close() // so that no handler writes got any more
	if want := []string{"/api/v4/tenant-manager/registration/tenants?dns=acme Bearer agent-token"}; !slices.Equal(got, want) {
		t.Errorf("requests = %q, want %q", got, want)
	}
}

func TestDefaultTenant_LogsToTheLoggerOfTheAgent(t *testing.T) {
	log := &tenantLog{}
	acmeTenantLogging(t, "", log)

	want := []string{`info: default tenant: "acme", used as given, because no tenant-manager URL is set`}
	if !slices.Equal(log.lines, want) {
		t.Errorf("lines = %q, want %q", log.lines, want)
	}
}

// tenantLog keeps each line with its level.
type tenantLog struct{ lines []string }

func (l *tenantLog) Infof(format string, args ...any) {
	l.lines = append(l.lines, "info: "+fmt.Sprintf(format, args...))
}

func (l *tenantLog) Warnf(format string, args ...any) {
	l.lines = append(l.lines, "warn: "+fmt.Sprintf(format, args...))
}

func TestDefaultTenant_WithoutTenantManagerIsTheNameAtOnce(t *testing.T) {
	d := acmeTenant(t, "")

	if name := unresolvedTenant("acme", d); name != "" || d.ID() != "acme" {
		t.Errorf("unresolvedTenant() = %q, ID() = %q, want %q, %q", name, d.ID(), "", "acme")
	}
}
