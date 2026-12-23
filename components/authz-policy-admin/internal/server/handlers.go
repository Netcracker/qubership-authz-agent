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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// maxBodyBytes caps an upload.
const maxBodyBytes = 10 << 20

// Server serves the routes of the public port over one store.
//
// The paths are access-control's own, prefix included: this stub stands in for
// access-control, so the endpoints it supports have to be reachable at the URLs
// access-control serves them at (authz-agent-ADR-0073). Nothing here is
// authenticated, which is why the stub is limited to development and test
// namespaces.
type Server struct {
	st *store
	// defaultTenant is the key of the policy data of the default tenant.
	defaultTenant string
}

// New returns the server whose store runs its queries on the pool that open
// returns, and which serves defaultTenant as the key of the policy data of the
// default tenant.
func New(open Open, log Logger, defaultTenant string) *Server {
	return &Server{st: &store{open: open, log: log}, defaultTenant: defaultTenant}
}

// PublicRoutes returns the routes of the public port.
func (s *Server) PublicRoutes() []Route {
	return []Route{
		// Simplified-policy API — access-control's northbound config surface.
		// GET and PUT are what this stub supports; access-control also serves
		// POST / PATCH / DELETE on the PIP path, and those answer 405 here rather
		// than pretending to work.
		{"GET /access/v1/simplifiedPolicies/domainPolicies/{domainName}", s.handleGetDomainPolicies},
		{"PUT /access/v1/simplifiedPolicies/domainPolicies/{domainName}", s.handlePutDomainPolicies},
		{"/access/v1/simplifiedPolicies/domainPolicies/{domainName}", methodNotAllowed("GET, PUT")},
		{"GET /access/v1/simplifiedPolicies/domainPIPs/{domainName}", s.handleGetDomainPIPs},
		{"PUT /access/v1/simplifiedPolicies/domainPIPs/{domainName}", s.handlePutDomainPIPs},
		{"/access/v1/simplifiedPolicies/domainPIPs/{domainName}", methodNotAllowed("GET, PUT")},

		// v3 config export — what the agent's PolicyPuller reads. Serves the union
		// of every domain.
		{"GET /access/v3/config/policySets", s.handleV3PolicySets},
		{"GET /access/v3/config/pips", s.handleV3PIPs},

		// The key of the policy data of the default tenant. The route checks no
		// token.
		{"GET /access/v1/technical/defaultTenant", s.handleDefaultTenant},
		{"/access/v1/technical/defaultTenant", methodNotAllowed("GET")},

		// The status of the store: its hashes, revision and domains. It carries no
		// policy content.
		{"GET /authz-policy-admin/hash", s.handleHash},

		{"/", handleNotFound},
	}
}

// ── Simplified-policy API ─────────────────────────────────────────────────────

func (s *Server) handleGetDomainPolicies(w http.ResponseWriter, r *http.Request) {
	handleGetDomain[simplifiedPolicy](s, kindPolicies, w, r)
}

func (s *Server) handlePutDomainPolicies(w http.ResponseWriter, r *http.Request) {
	handlePutDomain[simplifiedPolicy](s, kindPolicies, w, r)
}

func (s *Server) handleGetDomainPIPs(w http.ResponseWriter, r *http.Request) {
	handleGetDomain[simplifiedPIP](s, kindPIPs, w, r)
}

func (s *Server) handlePutDomainPIPs(w http.ResponseWriter, r *http.Request) {
	handlePutDomain[simplifiedPIP](s, kindPIPs, w, r)
}

func handleGetDomain[T any](s *Server, kind string, w http.ResponseWriter, r *http.Request) {
	domain, ok := pathDomain(w, r)
	if !ok {
		return
	}
	items, err := domainItems[T](r.Context(), s.st, kind, domain)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

// handlePutDomain answers 200 only once the transaction that stored the body
// has committed.
func handlePutDomain[T any](s *Server, kind string, w http.ResponseWriter, r *http.Request) {
	domain, ok := pathDomain(w, r)
	if !ok {
		return
	}
	raw, ok := readBody(w, r)
	if !ok {
		return
	}
	var items []T
	if err := json.Unmarshal(raw, &items); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusBadRequest)
		return
	}
	hash, revision, err := put[T](r.Context(), s.st, kind, domain, raw)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "updated", "domain": domain, "count": len(items),
		"hash": hash, "revision": revision,
	})
}

// ── v3 config export ──────────────────────────────────────────────────────────

func (s *Server) handleV3PolicySets(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, `{"error":"missing Authorization header"}`, http.StatusUnauthorized)
		return
	}
	policies, hash, err := export[simplifiedPolicy](r.Context(), s.st, kindPolicies)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v3PolicySetsResponse{
		Hash:                      hash,
		LastModificationTimestamp: timestamp(),
		PolicySets:                toV3PolicySets(policies),
	})
}

func (s *Server) handleV3PIPs(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, `{"error":"missing Authorization header"}`, http.StatusUnauthorized)
		return
	}
	pips, hash, err := export[simplifiedPIP](r.Context(), s.st, kindPIPs)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v3PIPsResponse{
		Hash:                      hash,
		LastModificationTimestamp: timestamp(),
		PIPs:                      toV3PIPs(pips),
	})
}

// ── Default tenant ────────────────────────────────────────────────────────────

func (s *Server) handleDefaultTenant(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, s.defaultTenant)
}

// ── Status ────────────────────────────────────────────────────────────────────

func (s *Server) handleHash(w http.ResponseWriter, r *http.Request) {
	st, err := s.st.status(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		// `hash` is kept for callers written against the single-counter version
		// of this stub.
		"hash":         st.policiesHash,
		"policiesHash": st.policiesHash,
		"pipsHash":     st.pipsHash,
		"revision":     st.revision,
		"domains":      st.domains,
	})
}

// internalError logs err and answers 500 with a body that carries none of its
// text, so no detail of the database reaches the caller.
func (s *Server) internalError(w http.ResponseWriter, err error) {
	s.st.log.Errorf("answering 500: %v", err)
	http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
}

func handleNotFound(w http.ResponseWriter, r *http.Request) {
	http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
}

func methodNotAllowed(allow string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", allow)
		http.Error(w, fmt.Sprintf(`{"error":"method not allowed, supported: %s"}`, allow), http.StatusMethodNotAllowed)
	}
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// pathDomain returns `{domainName}` of the request, or answers 400 when the
// name does not match domainPattern.
func pathDomain(w http.ResponseWriter, r *http.Request) (string, bool) {
	domain := r.PathValue("domainName")
	if !validDomain(domain) {
		http.Error(w, `{"error":"invalid domain name: allowed characters are letters, digits, dot, underscore and dash"}`, http.StatusBadRequest)
		return "", false
	}
	return domain, true
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
		return nil, false
	}
	return raw, true
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func timestamp() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000")
}
