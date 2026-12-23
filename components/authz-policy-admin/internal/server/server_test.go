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
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// /health answers 200 whether the replica is ready or not; /ready answers
// 200 only once it is.
func TestInternalRoutes_AnswerWhileTheProcessServes(t *testing.T) {
	for _, tt := range []struct {
		ready      bool
		path       string
		wantStatus int
		wantBody   string
	}{
		{false, "/health", http.StatusOK, "{\"status\":\"healthy\"}\n"},
		{false, "/ready", http.StatusServiceUnavailable, "{\"status\":\"starting\"}\n"},
		{true, "/health", http.StatusOK, "{\"status\":\"healthy\"}\n"},
		{true, "/ready", http.StatusOK, "{\"status\":\"ready\"}\n"},
	} {
		t.Run(fmt.Sprintf("%s when ready is %v", tt.path, tt.ready), func(t *testing.T) {
			rec := do(t, Mux(InternalRoutes(func() bool { return tt.ready })), http.MethodGet, tt.path, "")
			if rec.Code != tt.wantStatus || rec.Body.String() != tt.wantBody {
				t.Errorf("GET %s = %d %q, want %d %q", tt.path, rec.Code, rec.Body.String(), tt.wantStatus, tt.wantBody)
			}
		})
	}
}

func TestInternalRoutes_ServeTheMetricsOfTheProcess(t *testing.T) {
	rec := do(t, Mux(InternalRoutes(func() bool { return true })), http.MethodGet, "/prometheus", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "go_goroutines ") {
		t.Errorf("GET /prometheus = %d, want 200 with the metric go_goroutines; body:\n%.500s", rec.Code, rec.Body.String())
	}
}

// The key is sent as plain text whatever it looks like, so a client reads a
// key that begins like an HTML document as text.
func TestPublicRoutes_ServeTheDefaultTenantAsPlainText(t *testing.T) {
	const key = "<!DOCTYPE html>"
	rec := do(t, Mux(New(nil, discardLog{}, key).PublicRoutes()), http.MethodGet, defaultTenantPath, "")
	if got := rec.Header().Get("Content-Type"); rec.Code != http.StatusOK || got != "text/plain; charset=utf-8" || rec.Body.String() != key {
		t.Errorf("GET %s = %d, Content-Type %q, body %q, want 200, %q, %q",
			defaultTenantPath, rec.Code, got, rec.Body.String(), "text/plain; charset=utf-8", key)
	}
}
