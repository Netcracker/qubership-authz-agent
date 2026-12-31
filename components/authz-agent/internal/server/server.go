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

// Package server registers the HTTP routes of the agent on Fiber apps: the
// public surface the clients call, which [Server.RegisterPublic] adds, and
// the internal surface the probes read, which [Register] adds.
package server

import (
	"context"
	"net/http"
	"strings"
	"sync"

	"github.com/gofiber/fiber/v2"
	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/components/authz-agent/internal/panics"
	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/logline"
)

// LegacyAPIVersion is the body of GET /api-version: the specification
// versions the legacy service announces, kept byte for byte.
const LegacyAPIVersion = `{"specs":[{"specRootUrl":"/access","major":3,"minor":0,"supportedMajors":[1,2,3]},{"specRootUrl":"/api","major":1,"minor":1,"supportedMajors":[1]},{"specRootUrl":"/template","major":1,"minor":0,"supportedMajors":[1]},{"specRootUrl":"/preview","major":2,"minor":0,"supportedMajors":[1,2]}]}`

// Logger receives what the request path has to report. Every method takes
// the request's context, which carries the id the platform log format prints
// as request_id, so a line here can be matched with the caller's own line for
// the same request.
//
// A line about a decision carries its outcome and not its input, which holds
// the claims of the subject.
type Logger interface {
	DebugC(ctx context.Context, format string, args ...any)
	WarnC(ctx context.Context, format string, args ...any)
	ErrorC(ctx context.Context, format string, args ...any)
}

// discardLogger is the logger a caller that passes none gets.
type discardLogger struct{}

func (discardLogger) DebugC(context.Context, string, ...any) {
	// Deliberately empty: a caller that passes no logger wants no line.
}
func (discardLogger) WarnC(context.Context, string, ...any) {
	// Deliberately empty: a caller that passes no logger wants no line.
}
func (discardLogger) ErrorC(context.Context, string, ...any) {
	// Deliberately empty: a caller that passes no logger wants no line.
}

// Options tune the routes.
type Options struct {
	// Health reports the state of the loops the service runs; nil means
	// the service is ready as long as it answers.
	Health func() Report
	// Log receives the diagnostics of the request path; nil discards them.
	// They hold text of the request as it was sent, which a [logline.Logger]
	// escapes.
	Log Logger
	// PullNow loads the policies from their source and returns once they
	// are stored. Only a build with the paritytest tag routes a request to
	// it.
	PullNow func(ctx context.Context) error
	// Snapshots answers check/resource, its bulk routes, and check/filter
	// with the generated policies of the request's tenant; nil denies every
	// item as in a tenant without policies, and check/filter answers DENY.
	Snapshots *snapshot.Registry
	// DefaultTenant returns the ID of the tenant of a request where neither
	// the tenant-id claim of a user in Incoming-Token, the query parameter
	// tenant_id, nor the header Tenant names one, and "" while the ID is not
	// known. Until it is, a request that needs the default tenant is refused
	// with 503 ([defaultTenantNotTranslated]).
	// A nil DefaultTenant never knows it.
	DefaultTenant func() string
}

// Server owns the handlers.
type Server struct {
	opts Options
	// admission checks the tokens of the check requests; set by
	// [Server.RegisterPublic].
	admission *admission
	// panics counts the panics recoverPanic answered, by surface and route.
	panics *prometheus.CounterVec
	// panicSites holds the [panics.Recovered.Site] of every panic whose
	// stack recoverPanic has logged.
	panicSites sync.Map
}

// panicsName is the counter of the panics a handler raised and the server
// answered with 500. It answers whether a defect fails requests, and on
// which route: the log holds one stack per place in the code that panics,
// so the alert reads this counter rather than the log lines.
const panicsName = "authz_agent_handler_panics_total"

// Register adds the routes of the internal surface to app: /health,
// /ready, and /api-version, and in a build with the paritytest tag
// POST /internal/v1/pull when [Options.PullNow] is set.
func Register(app *fiber.App, opts Options) *Server {
	if opts.Log == nil {
		opts.Log = discardLogger{}
	}
	if opts.DefaultTenant == nil {
		opts.DefaultTenant = func() string { return "" }
	}
	s := &Server{opts: opts, panics: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: panicsName,
		Help: "Panics of a request handler, which the server answered with 500, by surface (internal or public) " +
			"and the route pattern the request matched.",
	}, []string{"surface", "route"})}
	app.Use(s.recoverPanic("internal"))
	app.Get("/health", s.health)
	app.Get("/ready", s.ready)
	app.Get("/api-version", apiVersion)
	registerTestRoutes(app, s)
	return s
}

// Report is the state of the service as its loops see it.
type Report struct {
	// Unready names each condition the service still waits for before it is
	// ready, and is empty once it is.
	Unready []string
	// Snapshots is the state of every tenant's generated policies, nil
	// without a registry.
	Snapshots *snapshot.Health
}

// HealthResponse is the body of GET /health.
type HealthResponse struct {
	Status    string           `json:"status"`
	Snapshots *snapshot.Health `json:"snapshots,omitempty"`
}

// UnreadyResponse is the body of a 503 GET /ready.
type UnreadyResponse struct {
	Message string          `json:"message"`
	Details *UnreadyDetails `json:"details,omitempty"`
}

// UnreadyDetails is the state of the policies behind a 503 GET /ready.
type UnreadyDetails struct {
	Snapshots *snapshot.Health `json:"snapshots,omitempty"`
}

// health answers 200 with the state of every tenant's generated policies. It
// reports that the process serves requests, and nothing that a restart cannot
// repair: a missing key, a policy source that does not answer, and a rejected
// candidate leave it at 200 (ADR-0091 R18). /ready carries what the service
// waits for.
func (s *Server) health(c *fiber.Ctx) error {
	if s.opts.Health == nil {
		return c.JSON(HealthResponse{Status: "healthy"})
	}
	return c.JSON(HealthResponse{Status: "healthy", Snapshots: s.opts.Health().Snapshots})
}

// ready is the readiness answer: 200 {"status":"ready"} once [Report.Unready]
// is empty, and until then 503 with its conditions, separated by "; ".
func (s *Server) ready(c *fiber.Ctx) error {
	if s.opts.Health == nil {
		return c.JSON(fiber.Map{"status": "ready"})
	}
	report := s.opts.Health()
	if len(report.Unready) == 0 {
		return c.JSON(fiber.Map{"status": "ready"})
	}
	return c.Status(http.StatusServiceUnavailable).JSON(UnreadyResponse{Message: strings.Join(report.Unready, "; "),
		Details: &UnreadyDetails{Snapshots: report.Snapshots}})
}

func apiVersion(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	return c.SendString(LegacyAPIVersion)
}

// Collector exports the counter authz_agent_handler_panics_total, for a
// Prometheus registry.
func (s *Server) Collector() prometheus.Collector { return s.panics }

// recoverPanic returns the middleware of the surface named surface that
// answers 500 to a request whose handler panicked, so that one request
// cannot stop the process and the checks of every tenant with it. It counts
// the panic by surface and route, logs the stack at error on the first panic
// raised at its place in the code, and the later ones at debug without a
// stack, since a policy that panics does so on every request of its tenant.
func (s *Server) recoverPanic(surface string) fiber.Handler {
	return func(c *fiber.Ctx) (err error) {
		defer func() {
			if r := recover(); r != nil {
				p := panics.Catch(r)
				route := c.Route().Path
				s.panics.WithLabelValues(surface, route).Inc()
				if _, seen := s.panicSites.LoadOrStore(p.Site, true); seen && p.Site != "" {
					s.opts.Log.DebugC(c.UserContext(), "%s %s panicked again at %s, answered 500: %v",
						c.Method(), c.Path(), p.Site, p.Value)
				} else {
					s.opts.Log.ErrorC(c.UserContext(), "%s %s panicked at %s, answered 500: %v; later panics there "+
						"are counted in %s{surface=%q,route=%q} and logged at debug without a stack\n%s",
						c.Method(), c.Path(), p.Site, p.Value, panicsName, surface, route, logline.Stack(p.Stack))
				}
				err = opaError(c, http.StatusInternalServerError, "internal_error", "internal error")
			}
		}()
		return c.Next()
	}
}

// opaError writes an error body in the shape of OPA's REST API.
func opaError(c *fiber.Ctx, status int, code, message string) error {
	return c.Status(status).JSON(fiber.Map{"code": code, "message": message})
}
