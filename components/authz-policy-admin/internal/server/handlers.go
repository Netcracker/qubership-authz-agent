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
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
)

// maxBodyBytes is the largest body, in bytes, that the public port accepts.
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

// Paths of the public routes that hold a parameter.
const (
	domainPoliciesPath = "/access/v1/simplifiedPolicies/domainPolicies/:domainName"
	domainPIPsPath     = "/access/v1/simplifiedPolicies/domainPIPs/:domainName"
)

// PublicPort returns the public port: its routes, and a body of at most
// [maxBodyBytes].
func (s *Server) PublicPort() Port {
	return Port{Routes: s.PublicRoutes(), BodyLimit: maxBodyBytes}
}

// PublicRoutes returns the routes of the public port.
func (s *Server) PublicRoutes() []Route {
	return []Route{
		// Simplified-policy API — access-control's northbound config surface.
		// GET and PUT are what this stub supports; access-control also serves
		// POST / PATCH / DELETE on the PIP path, and those answer 405 here rather
		// than pretending to work.
		{http.MethodGet, domainPoliciesPath, s.handleGetDomainPolicies},
		{http.MethodPut, domainPoliciesPath, s.handlePutDomainPolicies},
		{http.MethodGet, domainPIPsPath, s.handleGetDomainPIPs},
		{http.MethodPut, domainPIPsPath, s.handlePutDomainPIPs},

		// v3 config export — what the agent's PolicyPuller reads. Serves the union
		// of every domain.
		{http.MethodGet, "/access/v3/config/policySets", s.handleV3PolicySets},
		{http.MethodGet, "/access/v3/config/pips", s.handleV3PIPs},

		// The key of the policy data of the default tenant. The route checks no
		// token.
		{http.MethodGet, "/access/v1/technical/defaultTenant", s.handleDefaultTenant},

		// The status of the store: its hashes, revision and domains. It carries no
		// policy content.
		{http.MethodGet, "/authz-policy-admin/hash", s.handleHash},
	}
}

// ── Simplified-policy API ─────────────────────────────────────────────────────

func (s *Server) handleGetDomainPolicies(c fiber.Ctx) error {
	return handleGetDomain[simplifiedPolicy](s, kindPolicies, c)
}

func (s *Server) handlePutDomainPolicies(c fiber.Ctx) error {
	return handlePutDomain[simplifiedPolicy](s, kindPolicies, c)
}

func (s *Server) handleGetDomainPIPs(c fiber.Ctx) error {
	return handleGetDomain[simplifiedPIP](s, kindPIPs, c)
}

func (s *Server) handlePutDomainPIPs(c fiber.Ctx) error {
	return handlePutDomain[simplifiedPIP](s, kindPIPs, c)
}

func handleGetDomain[T any](s *Server, kind string, c fiber.Ctx) error {
	domain, ok := pathDomain(c)
	if !ok {
		return refuse(c, http.StatusBadRequest, invalidDomainMessage)
	}
	items, err := domainItems[T](c.Context(), s.st, kind, domain)
	if err != nil {
		return s.internalError(c, err)
	}
	return c.Status(http.StatusOK).JSON(items)
}

// handlePutDomain answers 200 only once the transaction that stored the body
// has committed.
func handlePutDomain[T any](s *Server, kind string, c fiber.Ctx) error {
	domain, ok := pathDomain(c)
	if !ok {
		return refuse(c, http.StatusBadRequest, invalidDomainMessage)
	}
	if !identityEncoded(c) {
		return refuse(c, http.StatusUnsupportedMediaType, "a Content-Encoding other than identity is not supported")
	}
	// BodyRaw, not Body: Body decodes a Content-Encoding and answers a decoded
	// body over the limit itself.
	raw := c.BodyRaw()
	var items []T
	if err := json.Unmarshal(raw, &items); err != nil {
		return refuse(c, http.StatusBadRequest, "the body is not a JSON array of the request format: "+err.Error())
	}
	hash, revision, err := put[T](c.Context(), s.st, kind, domain, raw)
	if err != nil {
		return s.internalError(c, err)
	}
	return c.Status(http.StatusOK).JSON(map[string]any{
		"status": "updated", "domain": domain, "count": len(items),
		"hash": hash, "revision": revision,
	})
}

// identityEncoded reports whether every coding that the request of c names in
// Content-Encoding is empty or identity. It reads each Content-Encoding line,
// and each comma-separated value in it.
func identityEncoded(c fiber.Ctx) bool {
	for _, line := range c.Request().Header.PeekAll(fiber.HeaderContentEncoding) {
		for coding := range strings.SplitSeq(string(line), ",") {
			coding = strings.TrimSpace(coding)
			if coding != "" && !strings.EqualFold(coding, "identity") {
				return false
			}
		}
	}
	return true
}

// ── v3 config export ──────────────────────────────────────────────────────────

func (s *Server) handleV3PolicySets(c fiber.Ctx) error {
	if c.Get(fiber.HeaderAuthorization) == "" {
		return refuse(c, http.StatusUnauthorized, "missing Authorization header")
	}
	policies, hash, err := export[simplifiedPolicy](c.Context(), s.st, kindPolicies)
	if err != nil {
		return s.internalError(c, err)
	}
	return c.Status(http.StatusOK).JSON(v3PolicySetsResponse{
		Hash:                      hash,
		LastModificationTimestamp: timestamp(),
		PolicySets:                toV3PolicySets(policies),
	})
}

func (s *Server) handleV3PIPs(c fiber.Ctx) error {
	if c.Get(fiber.HeaderAuthorization) == "" {
		return refuse(c, http.StatusUnauthorized, "missing Authorization header")
	}
	pips, hash, err := export[simplifiedPIP](c.Context(), s.st, kindPIPs)
	if err != nil {
		return s.internalError(c, err)
	}
	return c.Status(http.StatusOK).JSON(v3PIPsResponse{
		Hash:                      hash,
		LastModificationTimestamp: timestamp(),
		PIPs:                      toV3PIPs(pips),
	})
}

// ── Default tenant ────────────────────────────────────────────────────────────

// handleDefaultTenant answers the key as text/plain, the content type that
// SendString sets.
func (s *Server) handleDefaultTenant(c fiber.Ctx) error {
	return c.SendString(s.defaultTenant)
}

// ── Status ────────────────────────────────────────────────────────────────────

func (s *Server) handleHash(c fiber.Ctx) error {
	st, err := s.st.status(c.Context())
	if err != nil {
		return s.internalError(c, err)
	}
	return c.Status(http.StatusOK).JSON(map[string]any{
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
func (s *Server) internalError(c fiber.Ctx, err error) error {
	s.st.log.Errorf("answering 500: %v", err)
	return refuse(c, http.StatusInternalServerError, "internal error")
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const invalidDomainMessage = "invalid domain name: allowed characters are letters, digits, dot, underscore and dash"

// pathDomain returns `:domainName` of the request of c, and whether it
// matches domainPattern.
func pathDomain(c fiber.Ctx) (string, bool) {
	domain := c.Params("domainName")
	return domain, validDomain(domain)
}

func timestamp() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000")
}
