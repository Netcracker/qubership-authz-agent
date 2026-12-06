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

// Package server holds the routes of authz-policy-admin and the store the
// public routes read and write.
package server

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Logger is the part of the platform logger that the routes and the store
// write to.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// Route is one registration on the [http.ServeMux] of a port: a pattern in the
// syntax of ServeMux, with or without a method, and its handler.
type Route struct {
	Pattern string
	Handler http.HandlerFunc
}

// Mux returns a new ServeMux with routes registered on it.
func Mux(routes []Route) *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range routes {
		mux.HandleFunc(r.Pattern, r.Handler)
	}
	return mux
}

// InternalRoutes returns the routes of the internal port: GET /health, which
// answers 200 while the process serves; GET /ready, which answers 200 once
// ready returns true and 503 until then; and GET /prometheus, the metrics of
// the default Prometheus registry.
func InternalRoutes(ready func() bool) []Route {
	metrics := promhttp.Handler()
	return []Route{
		{"GET /health", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]string{"status": "healthy"})
		}},
		{"GET /ready", func(w http.ResponseWriter, _ *http.Request) {
			if !ready() {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "starting"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
		}},
		{"GET /prometheus", metrics.ServeHTTP},
	}
}
