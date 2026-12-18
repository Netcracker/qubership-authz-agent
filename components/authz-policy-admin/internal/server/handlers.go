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
}

// New opens the store under dataDir and returns the server over it. An empty
// dataDir keeps the policies in memory. New returns an error when dataDir
// cannot be created or written to.
func New(dataDir string, log Logger) (*Server, error) {
	st, err := newStore(dataDir, log)
	if err != nil {
		return nil, err
	}
	return &Server{st: st}, nil
}

// Domains returns, sorted, every domain that policies or PIPs were uploaded
// for, including an upload of an empty array.
func (s *Server) Domains() []string {
	return s.st.Domains()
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

		// The status of the store: its hashes, revision and domains. It carries no
		// policy content.
		{"GET /authz-policy-admin/hash", s.handleHash},

		{"/", handleNotFound},
	}
}

// ── Simplified-policy API ─────────────────────────────────────────────────────

func (s *Server) handleGetDomainPolicies(w http.ResponseWriter, r *http.Request) {
	domain, ok := pathDomain(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.st.DomainPolicies(domain))
}

func (s *Server) handlePutDomainPolicies(w http.ResponseWriter, r *http.Request) {
	domain, ok := pathDomain(w, r)
	if !ok {
		return
	}
	raw, ok := readBody(w, r)
	if !ok {
		return
	}
	var items []simplifiedPolicy
	if err := json.Unmarshal(raw, &items); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusBadRequest)
		return
	}
	if err := s.st.SetDomainPolicies(domain, items, raw); err != nil {
		// The upload did not reach disk, so it is not committed in memory
		// either. Telling the caller beats a 200 that quietly evaporates on
		// the next restart.
		s.st.log.Errorf("policy upload for domain %q rejected: %v", domain, err)
		http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusInternalServerError)
		return
	}
	policiesHash, _, revision := s.st.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "updated", "domain": domain, "count": len(items),
		"hash": policiesHash, "revision": revision,
	})
}

func (s *Server) handleGetDomainPIPs(w http.ResponseWriter, r *http.Request) {
	domain, ok := pathDomain(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.st.DomainPIPs(domain))
}

func (s *Server) handlePutDomainPIPs(w http.ResponseWriter, r *http.Request) {
	domain, ok := pathDomain(w, r)
	if !ok {
		return
	}
	raw, ok := readBody(w, r)
	if !ok {
		return
	}
	var items []simplifiedPIP
	if err := json.Unmarshal(raw, &items); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusBadRequest)
		return
	}
	if err := s.st.SetDomainPIPs(domain, items, raw); err != nil {
		s.st.log.Errorf("PIP upload for domain %q rejected: %v", domain, err)
		http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusInternalServerError)
		return
	}
	_, pipsHash, revision := s.st.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "updated", "domain": domain, "count": len(items),
		"hash": pipsHash, "revision": revision,
	})
}

// ── v3 config export ──────────────────────────────────────────────────────────

func (s *Server) handleV3PolicySets(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, `{"error":"missing Authorization header"}`, http.StatusUnauthorized)
		return
	}
	policies, hash := s.st.Policies()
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
	pips, hash := s.st.PIPs()
	writeJSON(w, http.StatusOK, v3PIPsResponse{
		Hash:                      hash,
		LastModificationTimestamp: timestamp(),
		PIPs:                      toV3PIPs(pips),
	})
}

// ── Status ────────────────────────────────────────────────────────────────────

func (s *Server) handleHash(w http.ResponseWriter, r *http.Request) {
	policiesHash, pipsHash, revision := s.st.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		// `hash` is kept for callers written against the single-counter version
		// of this stub.
		"hash":         policiesHash,
		"policiesHash": policiesHash,
		"pipsHash":     pipsHash,
		"revision":     revision,
		"domains":      s.st.Domains(),
	})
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

// pathDomain extracts and validates `{domainName}`. The value ends up in a file
// name, so anything outside the allowed character set is refused instead of
// being sanitised into a different domain than the caller named.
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
