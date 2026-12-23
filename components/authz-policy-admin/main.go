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

// Command authz-policy-admin keeps the policy sets, PIP declarations, and
// obligations of each tenant in PostgreSQL, takes them over the
// simplified-policy, policy-set, PIP, obligations, and permissions APIs, and
// serves them to authz-agent and evaluators over the v1/v3/v4 distribution
// APIs and /api-version.
//
// The paths are those of the existing service, prefix included, so a caller
// that loads policies there keeps working unchanged. On the public port,
// AUTHZ_POLICY_ADMIN_PORT:
//
//	GET    /access/v1/simplifiedPolicies/domainPolicies/{domainName}
//	PUT    /access/v1/simplifiedPolicies/domainPolicies/{domainName}  - replace the policies of a domain
//	GET    /access/v1/simplifiedPolicies/domainPIPs/{domainName}
//	PUT    /access/v1/simplifiedPolicies/domainPIPs/{domainName}      - replace the PIPs of a domain
//	POST   /access/v1/simplifiedPolicies/domainPIPs/{domainName}      - create the PIPs of an empty domain
//	DELETE /access/v1/simplifiedPolicies/domainPIPs/{domainName}      - delete the PIPs of a domain
//	GET    /access/v1/simplifiedPolicies/allDomains                   - export simplified policies and PIPs of a tenant
//	PUT    /access/v1/simplifiedPolicies/allDomains                   - replace simplified policies and PIPs across domains
//	POST   /access/v1/config/import                                   - import policy sets
//	GET    /access/v1/config/export                                   - export every policy set of a tenant
//	POST   /access/v1/config/clear                                    - delete every policy set of a tenant
//	POST   /access/v1/policySets                                      - create a top-level policy set
//	GET    /access/v1/policySets/{id}                                 - fetch one policy set of a tenant
//	PATCH  /access/v1/policySets/{id}                                 - update mutable fields or status of a policy set
//	POST   /access/v1/policySets/{id}                                 - create a child policy set
//	DELETE /access/v1/policySets/{id}                                 - delete one policy set of a tenant
//	PATCH  /access/v1/policySets/{id}/activate                        - transition a policy set to ACTIVE
//	PATCH  /access/v1/policySets/{id}/deactivate                      - transition a policy set to INACTIVE
//	PATCH  /access/v1/policySets/{id}/draft                           - transition a policy set to DRAFT
//	PATCH  /access/v1/policySets/{id}/archive                         - transition a policy set to ARCHIVED
//	POST   /access/v1/pip/import                                      - import PIP declarations
//	GET    /access/v1/pip/export                                      - export every PIP declaration of a tenant
//	PUT    /access/v1/pip/replaceAll                                  - replace every PIP declaration of a tenant
//	DELETE /access/v1/pip/delete/{name}                               - delete one PIP declaration of a tenant
//	PUT    /access/v2/obligations/domainObligations/{domainName}      - replace the obligations of a domain
//	GET    /access/v1/permissions/list                                - list permissions used in ACTIVE policy sets
//	GET    /access/v1/permissions/list/{role}                         - list permissions assigned to a role
//	POST   /access/v1/permissions/assign                              - assign or unassign permissions for a role
//	GET    /access/v3/config/policySets                               - the ACTIVE policy sets of every tenant (v3 role form)
//	GET    /access/v4/config/policySets                               - the ACTIVE policy sets of every tenant (stored expressions)
//	GET    /access/v3/config/pips                                     - the PIP declarations of every tenant
//	GET    /access/v3/config/obligations                              - the merged obligations of every tenant
//	GET    /access/v3/config/polling                                  - long-poll for collection hash changes
//	GET    /access/v1/config/export/all/active                        - bare JSON array of ACTIVE policy sets (v3 role form)
//	GET    /access/v1/pip/export/all                                  - bare JSON array of PIP declarations
//	GET    /api-version                                               - supported API major versions
//	GET    /access/v1/technical/defaultTenant                         - the default tenant, as plain text
//
// The tenant administration routes (simplified policies, policy sets, PIPs,
// domain obligations, and permissions) read and write the tenant that the query
// parameter tenant_id or the header Tenant selects, or the default tenant,
// AUTHZ_DEFAULT_TENANT, where neither does. The collection distribution routes
// (v1/v3/v4 policy-set exports, v1/v3 PIP exports, and v3 obligations export)
// and GET /access/v3/config/polling ignore tenant selectors and serve every
// tenant (ADR-0109 R6, ADR-0114 R5). Nothing is authenticated: the collection
// distribution routes and GET /access/v3/config/polling check only that
// Authorization is not empty, and /api-version checks no token.
//
// The internal port, 8181, serves the probes and the metrics:
//
//	GET  /health                        - liveness
//	GET  /ready                         - readiness
//	GET  /prometheus                    - metrics in the Prometheus text format
//
// The command reaches its database through the DBaaS client. A start serves
// the internal port first, with /ready answering 503, then applies the schema
// migrations, and only then serves the public port and answers /ready with
// 200. Every replica over one database serves the same answers: each v3/v4
// collection carries the SHA-256 hex digest of its canonical distributed
// content and the timestamp of the last write that changed the collection.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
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
	os.Exit(runWithSignals(openDatabase, "0.0.0.0:"+internalPort, nil))
}

// runWithSignals runs authz-policy-admin until SIGINT, SIGTERM, or a fatal
// error ends it, returning 0 on a signal-driven shutdown and 1 otherwise.
func runWithSignals(openDB func() (database, error), internalAddr string, onPublicServer func(*server.Server)) int {
	// Stated on every start, whatever else the start does, because whoever
	// reads these logs should know it: the upload API accepts policies from
	// anyone who can reach it.
	logger.Warnf("the simplified-policy API is unauthenticated — deploy this only in development and test namespaces")
	cfg, err := readSettings(os.Environ())
	if err != nil {
		logStop("%v", err)
		return 1
	}
	logger.Infof("default tenant: %q, used as given", cfg.defaultTenant)
	db, err := openDB()
	if err != nil {
		logStop("%v", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ready := &atomic.Bool{}
	ports := buildWithServer(db.store, db.poll, cfg, ready.Load, internalAddr, onPublicServer)
	err = start(ctx, ports, db.migrate, ready)
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		logger.Infof("authz-policy-admin stopped")
		return 0
	}
	logStop("%v", err)
	return 1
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
	return buildWithServer(open, nil, cfg, ready, "0.0.0.0:"+internalPort, nil)
}

func buildWithServer(open, pollOpen server.Open, cfg settings, ready func() bool, internalAddr string, onPublicServer func(*server.Server)) []port {
	srv := server.New(open, logger, cfg.defaultTenant)
	if pollOpen != nil {
		srv.SetPollOpen(pollOpen)
	}
	if onPublicServer != nil {
		onPublicServer(srv)
	}
	return []port{
		{name: "public", addr: "0.0.0.0:" + cfg.publicPort, spec: srv.PublicPort()},
		{name: "internal", addr: internalAddr, spec: server.Port{Routes: server.InternalRoutes(ready), Metrics: true}},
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
	defer ready.Store(false)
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
