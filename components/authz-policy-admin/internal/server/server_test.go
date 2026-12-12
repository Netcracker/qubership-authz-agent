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
	"net/http"
	"strings"
	"testing"
)

func TestInternalRoutes_AnswerWhileTheProcessServes(t *testing.T) {
	mux := Mux(InternalRoutes())
	for _, tt := range []struct {
		path string
		want string
	}{
		{"/health", "{\"status\":\"healthy\"}\n"},
		{"/ready", "{\"status\":\"ready\"}\n"},
	} {
		t.Run(tt.path, func(t *testing.T) {
			rec := do(t, mux, http.MethodGet, tt.path, "")
			if rec.Code != http.StatusOK || rec.Body.String() != tt.want {
				t.Errorf("GET %s = %d %q, want 200 %q", tt.path, rec.Code, rec.Body.String(), tt.want)
			}
		})
	}
}

func TestInternalRoutes_ServeTheMetricsOfTheProcess(t *testing.T) {
	rec := do(t, Mux(InternalRoutes()), http.MethodGet, "/prometheus", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "go_goroutines ") {
		t.Errorf("GET /prometheus = %d, want 200 with the metric go_goroutines; body:\n%.500s", rec.Code, rec.Body.String())
	}
}
