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
	"errors"
	"net/http"
	"slices"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/utils"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/baseproviders/xrequestid"
	"github.com/netcracker/qubership-core-lib-go/v3/context-propagation/ctxmanager"

	"authz-agent/components/authz-agent/internal/legacy"
	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/badrequest"
	"authz-agent/internal/token/verify"
)

// errUserID refuses a request that names a user ([namesUser]).
var errUserID = &badrequest.Error{Message: "The userId query parameter is not supported yet. " +
	"To get the decision for another user, send that user's token in the Incoming-Token header."}

// errNoResourceType refuses a check/filter request without a resourceType
// query parameter (ADR-0095 R22).
var errNoResourceType = &badrequest.Error{Message: "The resourceType query parameter is missing. " +
	"Send the type of the resources to filter, as in ?resourceType=ORDER."}

// namesUser reports whether a userId query parameter of c has a non-empty
// value, whichever of a repeated one has it.
//
// The legacy service decides such a request for the named user. The agent does
// not support that yet, so it refuses the request rather than answer for the
// user of the token
// (https://github.com/Netcracker/qubership-authz-agent/issues/397).
func namesUser(c *fiber.Ctx) bool {
	return slices.ContainsFunc(c.Context().QueryArgs().PeekMulti("userId"),
		func(value []byte) bool { return len(value) > 0 })
}

// RegisterPublic adds the public routes to app: the routes of the legacy
// check API translated by package legacy, /api-version,
// /health, and 404 {"message":"not found"} for every other path. Each
// answers as the Envoy container answered it. A route accepts any method, as
// the Envoy path matches did; the check routes then read the body, and the
// filter routes the query, whatever the method. The check routes alone
// decode the body ([Server.withBody]). verifier verifies the tokens of the
// check routes, the one in Authorization before the rest of the request is
// read ([admission.route]).
func (s *Server) RegisterPublic(app *fiber.App, verifier tokenVerifier) {
	s.admission = &admission{verifier: verifier, defaultTenant: s.opts.DefaultTenant, log: s.opts.Log}
	app.Use(s.recoverPanic("public"))
	app.Use(s.requestID)
	check := func(path string, handle checkHandler) { app.All(path, s.admission.route(handle)) }
	check("/access/v1/check/resource/bulk/operations", s.withBody(s.checkResourceBulkOperations(false)))
	check("/preview/v1/check/resource/bulk/operations", s.withBody(s.checkResourceBulkOperations(false)))
	check("/access/v1/check/resource/bulk", s.withBody(s.checkResourceBulk))
	check("/access/v1/check/resource", s.withBody(s.checkResource(false)))
	check("/access/v1/check/filter", s.checkFilter)
	check("/access/v2/check/resource/bulk/operations", s.withBody(s.checkResourceBulkOperations(true)))
	check("/preview/v2/check/resource/bulk/operations", s.withBody(s.checkResourceBulkOperations(true)))
	check("/access/v2/check/resource", s.withBody(s.checkResource(true)))
	check("/access/v2/check/filter", s.checkFilter)
	app.All("/api-version", apiVersion)
	app.All("/health", s.publicHealth)
	app.Use(s.notFound)
}

// requestID gives a request without an X-Request-Id one, as Envoy did. The
// propagated context built an id of its own from the same missing header, so
// the generated id replaces it and the response header it was propagated
// into: the calls to PIPs, the log lines, and the response of one request
// carry one id.
func (s *Server) requestID(c *fiber.Ctx) error {
	if c.Get(fiber.HeaderXRequestID) != "" {
		return c.Next()
	}
	id := utils.UUIDv4()
	c.Request().Header.Set(fiber.HeaderXRequestID, id)
	c.Response().Header.Set(fiber.HeaderXRequestID, id)
	// A process whose context providers were never registered has no
	// propagated id for the generated one to disagree with, and the header
	// carries it there on its own; the platform's Fiber builder registers
	// them before any route runs.
	ctx, err := ctxmanager.SetContextObject(c.UserContext(), xrequestid.X_REQUEST_ID_COTEXT_NAME,
		xrequestid.NewXRequestIdContextObject(id))
	if err == nil {
		c.SetUserContext(ctx)
	}
	return c.Next()
}

func (s *Server) notFound(c *fiber.Ctx) error {
	s.opts.Log.DebugC(c.UserContext(), "no route for %s %s", c.Method(), c.Path())
	return c.Status(http.StatusNotFound).JSON(fiber.Map{"message": "not found"})
}

// PublicHealthResponse is the body of the public GET /health. It names no
// tenant, set, PIP, or reason: those are for the operator, on the internal
// /health.
type PublicHealthResponse struct {
	Status string `json:"status"`
	*TenantCounts
}

// TenantCounts counts the tenants of [snapshot.Health].
type TenantCounts struct {
	// Tenants counts every tenant the registry knows.
	Tenants int `json:"tenants"`
	// Served counts the tenants with a published snapshot.
	Served int `json:"served"`
	// Rejected counts the tenants whose latest candidate was rejected.
	Rejected int `json:"rejected"`
	// Failing counts the tenants whose published snapshot has a part that
	// the agent cannot evaluate, as the internal /health lists under failures.
	Failing int `json:"failing"`
}

// publicHealth is the public surface's /health: the status and the tenant
// counts for GET, always 200, and 405 {"message":"method not allowed"} for any
// other method.
func (s *Server) publicHealth(c *fiber.Ctx) error {
	if c.Method() != fiber.MethodGet {
		return c.Status(http.StatusMethodNotAllowed).JSON(fiber.Map{"message": "method not allowed"})
	}
	if s.opts.Health == nil {
		return c.JSON(PublicHealthResponse{Status: "healthy"})
	}
	return c.JSON(PublicHealthResponse{Status: "healthy", TenantCounts: countTenants(s.opts.Health().Snapshots)})
}

// countTenants counts the tenants of h, nil without a registry.
func countTenants(h *snapshot.Health) *TenantCounts {
	if h == nil {
		return nil
	}
	n := &TenantCounts{Tenants: len(h.Tenants)}
	for _, t := range h.Tenants {
		if t.Ready {
			n.Served++
		}
		if t.Rejected != nil {
			n.Rejected++
		}
		if len(t.Failures) > 0 {
			n.Failing++
		}
	}
	return n
}

func (s *Server) checkResource(v2 bool) bodyHandler {
	return func(c *fiber.Ctx, caller *verify.Token, body []byte) error {
		entries, err := legacy.CheckResource(body)
		if err != nil {
			return s.refuse(c, err)
		}
		return s.decide(c, caller, snapshot.Request{Entries: entries}, func(result any) []byte {
			return legacy.CheckResourceResponse(result, v2)
		})
	}
}

func (s *Server) checkResourceBulk(c *fiber.Ctx, caller *verify.Token, body []byte) error {
	entries, ids, err := legacy.CheckResourceBulk(body)
	if err != nil {
		return s.refuse(c, err)
	}
	return s.decide(c, caller, snapshot.Request{Entries: entries, Bulk: true}, func(result any) []byte {
		return legacy.CheckResourceBulkResponse(result, ids)
	})
}

// checkResourceBulkOperations serves the v1 or v2 bulk/operations routes.
func (s *Server) checkResourceBulkOperations(v2 bool) bodyHandler {
	parse := legacy.CheckResourceBulkOperations
	if v2 {
		parse = legacy.CheckResourceBulkOperationsV2
	}
	return func(c *fiber.Ctx, caller *verify.Token, body []byte) error {
		entries, asked, err := parse(body)
		if err != nil {
			return s.refuse(c, err)
		}
		return s.decide(c, caller, snapshot.Request{Entries: entries, Bulk: true}, func(result any) []byte {
			return legacy.CheckResourceBulkOperationsResponse(result, asked, v2)
		})
	}
}

func (s *Server) checkFilter(c *fiber.Ctx, caller *verify.Token) error {
	resourceType, named := lastQuery(c, "resourceType")
	if !named {
		return s.refuse(c, errNoResourceType)
	}
	operation, _ := lastQuery(c, "operation")
	return s.filter(c, caller, legacy.CheckFilter(resourceType, operation))
}

// lastQuery is the value of the last query parameter named key. named is
// false when there is none, and true for a parameter with an empty value.
func lastQuery(c *fiber.Ctx, key string) (value string, named bool) {
	for k, v := range c.Context().QueryArgs().All() {
		if string(k) == key {
			value, named = string(v), true
		}
	}
	return value, named
}

// refuse answers c with a 400, as [answerMalformed] does.
func (s *Server) refuse(c *fiber.Ctx, err error) error { return answerMalformed(c, s.opts.Log, err) }

// answerMalformed answers c with a 400 whose message is that of the first
// [badrequest.Error] in err, and logs the whole wrapped error at debug.
func answerMalformed(c *fiber.Ctx, log Logger, err error) error {
	message := err.Error()
	if re, ok := errors.AsType[*badrequest.Error](err); ok {
		message = re.Message
	}
	log.DebugC(c.UserContext(), "legacy request rejected path=%s: %s", c.Path(), err)
	return c.Status(http.StatusBadRequest).JSON(fiber.Map{"message": message})
}

func sendJSON(c *fiber.Ctx, status int, body []byte) error {
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	return c.Status(status).Send(body)
}
