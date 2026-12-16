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

// Command authz-policy-admin is a stand-in for the access-control v3 config API
// (GET /access/v3/config/policySets and GET /access/v3/config/pips).
//
// It accepts simplified policies and PIPs on access-control's own upload paths
// and serves them back in v3 export shape — the same shape the real access-control serves
// and the PolicyPuller pulls. This means the converter under test is the real
// production one, not a shortcut.
//
// It has two consumers:
//
//   - the automated test suites: testify and parity run it on kind, SVT in
//     Docker Compose, and all three seed it over the same upload paths;
//   - its own Helm chart, helm-templates/authz-policy-admin, installed beside
//     the agent's, which lets a team with no other policy source load
//     policies into authz-agent through the same pull path production uses
//     (authz-agent-ADR-0073).
//
// The simplified-policy API — access-control's own paths, prefix included, so a
// caller that loaded policies into access-control keeps working unchanged:
//
//	GET  /access/v1/simplifiedPolicies/domainPolicies/{domainName}
//	PUT  /access/v1/simplifiedPolicies/domainPolicies/{domainName}  — replace a domain
//	GET  /access/v1/simplifiedPolicies/domainPIPs/{domainName}
//	PUT  /access/v1/simplifiedPolicies/domainPIPs/{domainName}      — replace a domain
//
// access-control also serves POST / PATCH / DELETE on the PIP path; this stub
// answers 405 there rather than pretending. Nothing is authenticated, which is
// exactly why the stub is limited to development and test namespaces (ADR-0073).
//
// The v3 API surface (pap-client puller → stub) serves the union of all
// domains:
//
//	GET  /access/v3/config/policySets   — v3 policy-set export envelope
//	GET  /access/v3/config/pips         — v3 PIP export envelope
//
// The key of the policy data of the default tenant, the tenant of a request
// that names none, as AUTHZ_DEFAULT_TENANT gives it:
//
//	GET  /access/v1/technical/defaultTenant  — the key, as plain text
//
// One stub-specific route remains:
//
//	GET  /authz-policy-admin/hash       — current hashes, revision and known domains
//
// The routes above are on the public port, AUTHZ_POLICY_ADMIN_PORT. The
// internal port, 8181, serves the probes and the metrics:
//
//	GET  /health                        — liveness
//	GET  /ready                         — readiness
//	GET  /prometheus                    — metrics in the Prometheus text format
//
// The policies and PIPs are kept in a PostgreSQL database that the command
// reaches through the DBaaS client. A start serves the internal port first,
// with /ready answering 503, then applies the schema migrations, and only
// then serves the public port and answers /ready with 200.
//
// Hash semantics: each collection's hash is a content hash (see
// internal/server/store.go), so the puller re-fetches when the data actually
// changed, and every replica over one database serves the same hash.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/netcracker/qubership-core-lib-go-fiber-server-utils/v3/security"
	"github.com/netcracker/qubership-core-lib-go/v3/configloader"
	"github.com/netcracker/qubership-core-lib-go/v3/logging"
	"github.com/netcracker/qubership-core-lib-go/v3/serviceloader"

	"authz-agent/components/authz-policy-admin/internal/server"
)

// logSink is the part of the platform logger this command uses.
// The narrow type is what lets a test record what a run reported.
type logSink interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// logger is shared by every file of the command.
var logger logSink

func init() {
	loadConfig()
	// The applications of the ports are built by the platform's Fiber
	// builder, which needs a security middleware. The routes check no token
	// yet, so the one that lets every request through stands in.
	serviceloader.Register(1, &security.DummyFiberServerSecurityMiddleware{})
	logger = logging.GetLogger("authz-policy-admin")
}

// loadConfig loads the properties of the platform libraries from the
// environment, as authz-agent does: the image ships no application.yaml, and
// the chart configures the command through the variables of the README's
// table. The properties of [dbaasProperties] are loaded after the environment
// and win over it.
func loadConfig() {
	configloader.Init(configloader.EnvPropertySource(), &configloader.PropertySource{Provider: dbaasProperties{}})
}

func main() {
	// Stated on every start, whatever else the start does, because whoever
	// reads these logs should know it: the upload API accepts policies from
	// anyone who can reach it.
	logger.Warnf("the simplified-policy API is unauthenticated — deploy this only in development and test namespaces")
	cfg, err := readSettings(os.Environ())
	if err != nil {
		logStop("%v", err)
		os.Exit(1)
	}
	logger.Infof("default tenant: %q, used as given", cfg.defaultTenant)
	db, err := openDatabase()
	if err != nil {
		logStop("%v", err)
		os.Exit(1)
	}
	ready := &atomic.Bool{}
	logStop("%v", start(context.Background(), build(db.store, cfg, ready.Load), db.migrate, ready))
	os.Exit(1)
}

// internalPort is the port of the probes and the metrics. It is fixed, as the
// probes of the chart name it.
const internalPort = "8181"

// port is one listener of the command: the address it binds and how the
// application that serves it there is built.
type port struct {
	name string
	addr string
	spec server.Port
}

// build returns the ports of the command: the public port on the port of cfg,
// whose store runs its queries on the pool that open returns and which serves
// the default tenant of cfg, then the internal port, whose /ready answers what
// ready returns.
func build(open server.Open, cfg settings, ready func() bool) []port {
	return []port{
		{name: "public", addr: "0.0.0.0:" + cfg.publicPort, spec: server.New(open, logger, cfg.defaultTenant).PublicPort()},
		{name: "internal", addr: "0.0.0.0:" + internalPort, spec: server.Port{Routes: server.InternalRoutes(ready), Metrics: true}},
	}
}

// start builds the applications of both ports of ports, then serves the
// internal port, runs migrate, then serves the public port and sets ready. It
// returns the first error: the one of a port it could not build or bind, the
// one of migrate, the one that ended a port it served, or the end of ctx. No
// port is bound before both applications are built, and no route of the
// public port is served before migrate returns nil. The request contexts of
// the routes derive from ctx. When it returns, the ports it bound stop
// accepting and are shut down as [served.stop] does.
func start(ctx context.Context, ports []port, migrate func(context.Context) error, ready *atomic.Bool) error {
	public, internal := ports[0], ports[1]
	internalApp, err := buildApp(ctx, internal)
	if err != nil {
		return err
	}
	publicApp, err := buildApp(ctx, public)
	if err != nil {
		return err
	}
	failed := make(chan error, len(ports))
	internalServed, err := serve(internalApp, internal, failed)
	if err != nil {
		return err
	}
	defer internalServed.stop()
	if err := migrate(ctx); err != nil {
		return fmt.Errorf("preparing the database: %w", err)
	}
	publicServed, err := serve(publicApp, public, failed)
	if err != nil {
		return err
	}
	defer publicServed.stop()
	ready.Store(true)
	logger.Infof("authz-policy-admin is ready")
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// buildApp returns the application of p, whose request contexts derive from
// ctx. Building an application of the platform writes state that the
// requests of an application already serving read, so every application is
// built before the first port is bound.
func buildApp(ctx context.Context, p port) (*fiber.App, error) {
	app, err := server.App(ctx, p.spec, logger)
	if err != nil {
		return nil, fmt.Errorf("building the %s port: %w", p.name, err)
	}
	return app, nil
}

// served is a port that [serve] serves: its application and its listener.
type served struct {
	app      *fiber.App
	listener net.Listener
}

// serve binds p and serves app, the application of p, until the listener
// fails, then sends the error to failed. It returns what it serves, or the
// error of the bind.
func serve(app *fiber.App, p port, failed chan<- error) (served, error) {
	l, err := net.Listen("tcp", p.addr)
	if err != nil {
		return served{}, fmt.Errorf("listening on %s: %w", p.addr, err)
	}
	logger.Infof("authz-policy-admin serves the %s port on %s", p.name, p.addr)
	go func() {
		failed <- fmt.Errorf("serving %s: %w", p.addr, app.Listener(l, fiber.ListenConfig{DisableStartupMessage: true}))
	}()
	return served{app: app, listener: l}, nil
}

// shutdownTimeout is the drain deadline [served.stop] allows for in-flight
// handlers after stopping acceptance before logging a warning.
const shutdownTimeout = time.Second

// stop shuts the application down: it stops accepting, closes the idle
// connections, and waits up to [shutdownTimeout] for the requests still in its
// handlers, warning when the timeout passes; then it closes the listener. A
// request still in a handler after that keeps its connection until the
// handler returns. The shutdown does nothing for an application still on its
// way to serving the listener, so closing the listener is what ends that one.
func (s served) stop() {
	if err := s.app.ShutdownWithTimeout(shutdownTimeout); err != nil {
		logger.Warnf("shutting a port down: %v", err)
	}
	_ = s.listener.Close()
}

// logStop writes the line after which main exits with status 1 to stderr,
// in the format of a record of the platform logger at the level error. It
// writes past the logger, so the line appears whatever the level, fatal
// included. The lines of a message of several lines are joined with "; ".
func logStop(format string, args ...any) {
	message := strings.ReplaceAll(fmt.Sprintf(format, args...), "\n", "; ")
	fmt.Fprintf(os.Stderr, "[%s] [ERROR] [request_id=-] [tenant_id=-] [thread=-] [class=authz-policy-admin] "+
		"[x_channel_request_id=-] %s\n", time.Now().Format(logging.TimeFormat), message)
}
