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
// The paths are those of the existing service, prefix included. On the public
// port, AUTHZ_POLICY_ADMIN_PORT:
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
// Every route under /access requires a verified Bearer JWT from the trusted
// providers configured in /etc/authz/providers and passes ADR-0111 caller-class
// and tenant-selector checks before reaching a handler; GET /api-version needs
// no token. Refusals under ADR-0111 R1, R3, R5, and R8 take the empty-body
// ADR-0095 wire format with WWW-Authenticate (401), Retry-After: 60 (503), and
// X-Request-Id, and emit rate-limited audit/CEF records and refusal metrics.
//
// The internal port, 8181, serves the probes and the metrics:
//
//	GET  /health                        - liveness
//	GET  /ready                         - readiness
//	GET  /prometheus                    - metrics in the Prometheus text format
//
// The command reaches its database through the DBaaS client. A start serves
// the internal port first, with /ready answering 503 listing unmet readiness
// conditions (database migrations, public listener, required JWKS sources, and
// default-tenant translation), applies the schema migrations, serves the public
// port, and latches /ready to 200 once every required condition holds.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/netcracker/qubership-core-lib-go-fiber-server-utils/v3/security"
	"github.com/netcracker/qubership-core-lib-go/v3/configloader"
	"github.com/netcracker/qubership-core-lib-go/v3/logging"
	"github.com/netcracker/qubership-core-lib-go/v3/serviceloader"
	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/components/authz-policy-admin/internal/access"
	"authz-agent/components/authz-policy-admin/internal/server"
	"authz-agent/internal/tenant"
	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/m2m"
	"authz-agent/internal/token/namespaces"
	"authz-agent/internal/token/verify"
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

// authDiagLoggerName is the platform log class for mandatory auth, JWKS,
// topology, M2M, and default-tenant diagnostics that must remain visible even
// under restrictive LOG_LEVEL settings.
const authDiagLoggerName = "authz-policy-admin.auth"

// readinessPollInterval bounds how long the startup readiness watcher waits
// between re-checking keys.Set.Unmet() and defaultTenant.ID() before latching
// /ready to 200 (ADR-0091 R14, R17, R20).
const readinessPollInterval = 100 * time.Millisecond

func init() {
	loadConfig()
	// The platform Fiber builder requires a FiberServerSecurityMiddleware in
	// serviceloader; real JWT verification and authorization run in
	// components/authz-policy-admin/internal/access.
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

// startPaths holds the fixed filesystem paths read at startup. Production
// main always uses defaultStartPaths; tests pass temp fixture paths.
type startPaths struct {
	providersDir string
	topologyFile string
	tokenFile    string
}

var defaultStartPaths = startPaths{
	providersDir: keys.Dir,
	topologyFile: namespaces.DefaultTopologyFile,
	tokenFile:    m2m.DefaultTokenFile,
}

// runDeps supplies the external dependencies of [runWithSignals].
type runDeps struct {
	openDB                  func() (database, error)
	internalAddr            string
	paths                   startPaths
	registerer              prometheus.Registerer
	diagLog                 *directDiagLogger
	onPublicServer          func(*server.Server)
	m2mWatchInterval        time.Duration
	topologyRefreshInterval time.Duration
}

func main() {
	os.Exit(runWithSignals(runDeps{
		openDB:       openDatabase,
		internalAddr: "0.0.0.0:" + internalPort,
		paths:        defaultStartPaths,
		registerer:   prometheus.DefaultRegisterer,
	}))
}

// runWithSignals runs authz-policy-admin until SIGINT, SIGTERM, or a fatal
// error ends it, returning 0 on a signal-driven shutdown and 1 otherwise.
func runWithSignals(deps runDeps) int {
	paths := deps.paths
	if paths.providersDir == "" {
		paths.providersDir = defaultStartPaths.providersDir
	}
	if paths.topologyFile == "" {
		paths.topologyFile = defaultStartPaths.topologyFile
	}
	if paths.tokenFile == "" {
		paths.tokenFile = defaultStartPaths.tokenFile
	}
	reg := deps.registerer
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	diagLog := deps.diagLog
	if diagLog == nil {
		diagLog = newDirectDiagLogger(authDiagLoggerName, nil, time.Now)
	}

	cfg, err := readSettingsWithTokenFile(os.Environ(), paths.tokenFile)
	if err != nil {
		logStop("%v", err)
		return 1
	}

	providersCfg, err := keys.ReadDir(paths.providersDir)
	if err != nil {
		logStop("trusted providers: %v", err)
		return 1
	}
	keysSet, err := keys.New(providersCfg, keys.Options{Log: diagLog})
	if err != nil {
		logStop("trusted providers: %v", err)
		return 1
	}

	allowlist := namespaces.New(namespaces.Options{
		Namespace:       cfg.namespace,
		TopologyFile:    paths.topologyFile,
		RefreshInterval: deps.topologyRefreshInterval,
		Log:             diagLog,
	})

	verifier := verify.New(keysSet, verify.Options{Admit: allowlist.Admit})

	defaultReadyGauge, translationFailures, err := registerDefaultTenantMetrics(reg)
	if err != nil {
		logStop("default-tenant metrics: %v", err)
		return 1
	}

	var m2mSrc *m2m.Source
	var tenantTransport http.RoundTripper
	if cfg.managerURL != "" {
		if deps.m2mWatchInterval > 0 {
			cfg.m2m.WatchInterval = deps.m2mWatchInterval
		}
		if choice := cfg.tokenChoice(); choice != "" {
			diagLog.Infof("authz-policy-admin: %s", choice)
		}
		m2mSrc = m2m.New(cfg.m2m, nil, diagLog)
		tenantTransport, err = access.NewTenantManagerTransport(nil, cfg.managerURL, m2mSrc.Token)
		if err != nil {
			logStop("tenant-manager transport: %v", err)
			return 1
		}
	}

	tenantLog := &tenantMetricLogger{base: diagLog, failures: translationFailures}
	defaultTenant, err := tenant.NewDefault(tenant.Config{
		Name:       cfg.defaultTenantName,
		ManagerURL: cfg.managerURL,
		Transport:  tenantTransport,
		Log:        tenantLog,
	})
	if err != nil {
		logStop("default tenant: %v", err)
		return 1
	}
	if defaultTenant.ID() != "" {
		defaultReadyGauge.Set(1)
	}

	guard, err := access.New(access.Config{
		Verifier:           verifier,
		DefaultTenant:      defaultTenant,
		TenantAdminRole:    cfg.tenantAdminRole,
		PolicyManagerRoles: cfg.policyManagerRoles,
		Registerer:         reg,
	})
	if err != nil {
		logStop("access guard: %v", err)
		return 1
	}

	db, err := deps.openDB()
	if err != nil {
		logStop("%v", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tracker := &readinessTracker{
		keysSet:       keysSet,
		defaultTenant: defaultTenant,
		readyGauge:    defaultReadyGauge,
	}
	ports := buildWithServer(db.store, db.poll, cfg, guard, defaultTenant, tracker.status, deps.internalAddr, deps.onPublicServer)
	runBG := func(bgCtx context.Context, wg *sync.WaitGroup) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			keysSet.Run(bgCtx)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			allowlist.Run(bgCtx)
		}()
		if m2mSrc != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				m2mSrc.Run(bgCtx)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if m2mSrc != nil {
				select {
				case <-m2mSrc.Ready():
				case <-bgCtx.Done():
					return
				}
			}
			defaultTenant.Run(bgCtx)
		}()
	}

	err = start(ctx, ports, db.migrate, tracker, defaultTenant.Ready(), runBG)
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

// build returns the ports of the command: the public port on the port of cfg
// enforced by guard, then the internal port whose /ready answers what ready
// returns.
func build(open server.Open, cfg settings, guard *access.Guard, defaultTenant access.DefaultTenantProvider, ready func() server.ReadyStatus) []port {
	return buildWithServer(open, nil, cfg, guard, defaultTenant, ready, "0.0.0.0:"+internalPort, nil)
}

func buildWithServer(open, pollOpen server.Open, cfg settings, guard *access.Guard, defaultTenant access.DefaultTenantProvider, ready func() server.ReadyStatus, internalAddr string, onPublicServer func(*server.Server)) []port {
	srv := server.New(open, logger, guard, defaultTenant)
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

// readinessTracker tracks the one-way readiness latch and unmet startup
// conditions for GET /ready (ADR-0091 R14, R17, R20; ADR-0109 R14, R15;
// ADR-0111 R5).
type readinessTracker struct {
	dbMigrated      atomic.Bool
	publicListening atomic.Bool
	becameReady     atomic.Bool
	shuttingDown    atomic.Bool
	stopCtx         atomic.Pointer[context.Context]
	keysSet         *keys.Set
	defaultTenant   access.DefaultTenantProvider
	readyGauge      prometheus.Gauge
}

func (r *readinessTracker) isStopping() bool {
	if r.shuttingDown.Load() {
		return true
	}
	if p := r.stopCtx.Load(); p != nil && (*p).Err() != nil {
		return true
	}
	return false
}

func (r *readinessTracker) status() server.ReadyStatus {
	if r.isStopping() {
		return server.ReadyStatus{Stopping: true}
	}
	if r.becameReady.Load() {
		return server.ReadyStatus{Ready: true}
	}
	var unmet []string
	if !r.dbMigrated.Load() {
		unmet = append(unmet, "database migrations")
	}
	if !r.publicListening.Load() {
		unmet = append(unmet, "public listener")
	}
	if r.keysSet != nil {
		for _, src := range r.keysSet.Unmet() {
			if src.Provider != nil && src.Provider.Type == keys.Single {
				unmet = append(unmet, src.Provider.ID)
			} else {
				unmet = append(unmet, src.Realm)
			}
		}
	}
	if r.defaultTenant != nil && r.defaultTenant.ID() == "" {
		unmet = append(unmet, "default tenant")
	} else if r.readyGauge != nil {
		r.readyGauge.Set(1)
	}
	if len(unmet) == 0 {
		if r.isStopping() {
			return server.ReadyStatus{Stopping: true}
		}
		if r.becameReady.CompareAndSwap(false, true) {
			if r.readyGauge != nil {
				r.readyGauge.Set(1)
			}
			logger.Infof("authz-policy-admin is ready")
		}
		return server.ReadyStatus{Ready: true}
	}
	return server.ReadyStatus{Ready: false, Unmet: unmet}
}

// watchReadiness polls tracker until readiness latches true or ctx ends, also
// reacting once when tenantReady closes so default-tenant readiness updates
// immediately without spinning on a closed channel.
func watchReadiness(ctx context.Context, tracker *readinessTracker, tenantReady <-chan struct{}) {
	if tracker == nil {
		return
	}
	if tracker.status().Ready {
		return
	}
	ticker := time.NewTicker(readinessPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tenantReady:
			tenantReady = nil
			if tracker.readyGauge != nil {
				tracker.readyGauge.Set(1)
			}
			if tracker.status().Ready {
				return
			}
		case <-ticker.C:
			if tracker.status().Ready {
				return
			}
		}
	}
}

// start builds the applications of both ports of ports, serves the internal
// port, starts optional background workers, runs migrate, then serves the
// public port and lets tracker latch ready once every condition holds. When
// start returns, shutdown runs in LIFO order: /ready switches to stopping, the
// public port drains and stops, background workers cancel and join, and the
// internal port drains and stops.
func start(
	ctx context.Context,
	ports []port,
	migrate func(context.Context) error,
	tracker *readinessTracker,
	tenantReady <-chan struct{},
	runBackground func(context.Context, *sync.WaitGroup),
) error {
	if tracker == nil {
		tracker = &readinessTracker{}
	}
	tracker.stopCtx.Store(&ctx)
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

	stopMark := context.AfterFunc(ctx, func() {
		tracker.shuttingDown.Store(true)
	})
	defer stopMark()

	// Decouple background workers from ctx so LIFO defers drain the public port
	// before canceling and joining keys, allowlist, m2m, and tenant workers.
	bgCtx, bgCancel := context.WithCancel(context.Background())
	var bgWg sync.WaitGroup
	defer func() {
		tracker.shuttingDown.Store(true)
		bgCancel()
		bgWg.Wait()
	}()
	if runBackground != nil {
		runBackground(bgCtx, &bgWg)
	}
	bgWg.Add(1)
	go func() {
		defer bgWg.Done()
		watchReadiness(bgCtx, tracker, tenantReady)
	}()

	if err := migrate(ctx); err != nil {
		return fmt.Errorf("preparing the database: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tracker.dbMigrated.Store(true)

	publicServed, err := serve(publicApp, public, failed)
	if err != nil {
		return err
	}
	defer publicServed.stop()
	if err := ctx.Err(); err != nil {
		return err
	}

	tracker.publicListening.Store(true)
	defer tracker.shuttingDown.Store(true)
	tracker.status()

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

// directDiagLogger writes single-line INFO and WARN records directly to out
// (defaulting to os.Stdout) in the platform log format without reading or
// mutating qubership-core-lib-go's global level map, so LOG_LEVEL=error or
// LOG_LEVEL=fatal never suppresses mandatory ADR-0104 R29, ADR-0091 R19/R81,
// ADR-0096 R21/R22, and ADR-0093 R12 diagnostics.
type directDiagLogger struct {
	name string
	mu   sync.Mutex
	out  io.Writer
	now  func() time.Time
}

func newDirectDiagLogger(name string, out io.Writer, now func() time.Time) *directDiagLogger {
	if now == nil {
		now = time.Now
	}
	return &directDiagLogger{name: name, out: out, now: now}
}

func (l *directDiagLogger) Infof(format string, args ...any) {
	l.write("INFO", logging.LvlInfo, format, args...)
}

func (l *directDiagLogger) Warnf(format string, args ...any) {
	l.write("WARN", logging.LvlWarn, format, args...)
}

func (l *directDiagLogger) write(level string, lvl logging.Lvl, format string, args ...any) {
	msg := strings.ReplaceAll(fmt.Sprintf(format, args...), "\n", "; ")
	rec := &logging.Record{
		PackageName: l.name,
		Time:        l.now(),
		Lvl:         lvl,
		Message:     msg,
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "[%s] [%s] [request_id=-] [tenant_id=-] [thread=-] [class=%s] [x_channel_request_id=-] %s\n",
		rec.Time.Format(logging.TimeFormat),
		level,
		logging.ConstructCallerValueByRecord(rec),
		logging.JoinStringsWithSpace(logging.AssembleDefaultCustomLogFields(context.Background()), rec.Message),
	)
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.out
	if w == nil {
		w = os.Stdout
	}
	_, _ = w.Write(b.Bytes())
}

// tenantMetricLogger wraps a diagnostic logger for [tenant.Default] and
// increments failures on each retry warning (ADR-0093 R12).
type tenantMetricLogger struct {
	base     tenant.Logger
	failures prometheus.Counter
}

func (l *tenantMetricLogger) Infof(format string, args ...any) {
	l.base.Infof(format, args...)
}

func (l *tenantMetricLogger) Warnf(format string, args ...any) {
	if l.failures != nil {
		l.failures.Inc()
	}
	l.base.Warnf(format, args...)
}

// registerDefaultTenantMetrics registers the default-tenant readiness gauge
// and translation-failure counter on reg (ADR-0093 R12). They answer whether a
// replica is still waiting on tenant-manager and how often translation
// attempts have failed.
func registerDefaultTenantMetrics(reg prometheus.Registerer) (prometheus.Gauge, prometheus.Counter, error) {
	readyGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "authz_policy_admin_default_tenant_ready",
		Help: "Whether authz-policy-admin has resolved its default tenant (1 when ready, 0 while waiting).",
	})
	failures := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "authz_policy_admin_default_tenant_translation_failures_total",
		Help: "Total number of failed default-tenant translation attempts against tenant-manager.",
	})
	if err := reg.Register(readyGauge); err != nil {
		var already prometheus.AlreadyRegisteredError
		if errors.As(err, &already) {
			if existing, ok := already.ExistingCollector.(prometheus.Gauge); ok {
				readyGauge = existing
			} else {
				return nil, nil, err
			}
		} else {
			return nil, nil, err
		}
	}
	if err := reg.Register(failures); err != nil {
		var already prometheus.AlreadyRegisteredError
		if errors.As(err, &already) {
			if existing, ok := already.ExistingCollector.(prometheus.Counter); ok {
				failures = existing
			} else {
				return nil, nil, err
			}
		} else {
			return nil, nil, err
		}
	}
	readyGauge.Set(0)
	return readyGauge, failures, nil
}
