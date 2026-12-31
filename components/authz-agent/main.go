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

// authz-agent is the authorization agent as one service: the HTTP surface
// the clients call, and the loops that feed it with the trusted providers'
// keys, the policies and PIPs, and the agent's own token.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v2"
	fiberserver "github.com/netcracker/qubership-core-lib-go-fiber-server-utils/v2"
	"github.com/netcracker/qubership-core-lib-go-fiber-server-utils/v2/security"
	"github.com/netcracker/qubership-core-lib-go/v3/configloader"
	"github.com/netcracker/qubership-core-lib-go/v3/logging"
	// memlimit sets the Go memory limit from the container's cgroup limit in
	// its init function; importing it is the whole configuration.
	_ "github.com/netcracker/qubership-core-lib-go/v3/memlimit"
	"github.com/netcracker/qubership-core-lib-go/v3/serviceloader"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/valyala/fasthttp"

	"authz-agent/components/authz-agent/internal/m2m"
	"authz-agent/components/authz-agent/internal/pull"
	"authz-agent/components/authz-agent/internal/server"
	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/httpclient"
	"authz-agent/internal/logline"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
	"authz-agent/internal/token/keys"
)

var logger logline.Logger

// maxRequestBody is the largest body of a request to either surface on the
// wire, 4 MiB (4194304 bytes), and of a request to a public check route after
// each decoding step. The server answers a longer one with 413 before parsing
// the JSON. The agent decodes the whole body before it reads a value, which
// takes up to about 60 times its size for a body of many small objects.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxRequestBody = 4 << 20

// requestReadTimeout is how long a request to either surface may take to
// arrive, its headers and its body together. The server answers a slower one
// with 408 and closes the connection. The body takes up to [maxRequestBody]
// of memory from the end of the headers on, before any token is checked. The
// timeout is shorter than [shutdownTimeout], so a stopping agent does not
// spend its whole wait on a request that never arrives.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const requestReadTimeout = 5 * time.Second

// connectionIdleTimeout is how long a connection to either surface stays open
// between two requests. It is longer than the 90 seconds after which
// [net/http.DefaultTransport] drops an idle connection, so that such a client
// closes the connection first and sends no request on one the agent is
// closing.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const connectionIdleTimeout = 120 * time.Second

// responseWriteTimeout is how long a client of either surface may take to
// read an answer, counted from the moment the answer is ready. The server
// closes the connection of a slower one. The timeout is shorter than
// [shutdownTimeout], so an unread answer does not take up the whole wait of a
// stopping agent.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const responseWriteTimeout = 5 * time.Second

// internalConfig is the configuration of the server of the internal port.
// Immutable: strings handed out by the request context must not alias the
// buffer the server reuses for the next request.
func internalConfig() fiber.Config {
	return fiber.Config{
		Immutable:             true,
		BodyLimit:             maxRequestBody,
		ReadTimeout:           requestReadTimeout,
		IdleTimeout:           connectionIdleTimeout,
		WriteTimeout:          responseWriteTimeout,
		DisableStartupMessage: true,
	}
}

// publicConfig is the configuration of the server of the public port, as
// [internalConfig], with the public routes matched the way Envoy's path
// matches did: exact, case-sensitive, and without a trailing slash.
func publicConfig() fiber.Config {
	cfg := internalConfig()
	cfg.StrictRouting, cfg.CaseSensitive = true, true
	return cfg
}

// newInternalServer returns the server of the internal port, which serves the
// default Prometheus registry on /prometheus.
func newInternalServer() (*fiber.App, error) {
	return newServer(fiberserver.New(internalConfig()).WithPrometheus("/prometheus"))
}

// newPublicServer returns the server of the public port.
func newPublicServer() (*fiber.App, error) {
	return newServer(fiberserver.New(publicConfig()))
}

// newServer returns the server that b describes, with [responseWriteTimeout]
// started for each answer the server writes.
//
// fasthttp starts its write timeout only when a handler returns, and keeps
// that deadline until the next handler returns. An error answer, such as a
// 408 or a 413, and "100 Continue" are written without a handler, so the
// hooks that fasthttp calls right before those writes start the timeout anew.
func newServer(b *fiberserver.Builder) (*fiber.App, error) {
	app, err := b.Process()
	if err != nil {
		return nil, err
	}
	// ctx.SetWriteDeadline would turn off the timeout after the handler. A
	// connection that takes no deadline is closed, and the write fails too.
	startWriteTimeout := func(ctx *fasthttp.RequestCtx) {
		_ = ctx.Conn().SetWriteDeadline(time.Now().Add(responseWriteTimeout))
	}
	srv := app.Server()
	answerError := srv.ErrorHandler
	srv.ErrorHandler = func(ctx *fasthttp.RequestCtx, err error) {
		startWriteTimeout(ctx)
		answerError(ctx, err)
	}
	srv.ExpectHandler = func(ctx *fasthttp.RequestCtx) int {
		startWriteTimeout(ctx)
		return fasthttp.StatusContinue
	}
	return app, nil
}

func init() {
	// The environment is the only property source: the image ships no
	// application.yaml, and the chart configures the service through
	// environment variables.
	configloader.Init(configloader.EnvPropertySource())
	serviceloader.Register(1, &security.DummyFiberServerSecurityMiddleware{})
	logger = logline.Get("authz-agent")
}

func main() {
	os.Exit(run(os.Environ(), m2m.DefaultTokenFile, keys.Dir))
}

// run runs the agent with the settings in environ, its token file, and the
// provider directory providersDir until a signal stops it or a surface fails,
// and returns the exit status of the process. It logs why the agent stops
// where that status is not 0.
//
// The surfaces listen before the keys, the policies, and the default tenant
// arrive: what is missing keeps /ready at 503 and never ends the process.
func run(environ []string, tokenFile, providersDir string) int {
	cfg, err := loadConfig(environ, tokenFile)
	if err != nil {
		logStop("configuration: %v", err)
		return 1
	}
	if choice := cfg.tokenChoice(); choice != "" {
		logger.Infof("authz-agent: %s", choice)
	}
	check, err := newTokenCheck(providersDir, cfg.Namespace, logger)
	if err != nil {
		logStop("trusted providers: %v", err)
		return 1
	}
	tokens := m2m.New(cfg.M2M, logger)
	table, err := regogen.DefaultTable()
	if err != nil {
		logStop("specification table: %v", err)
		return 1
	}
	pipLog := regobuiltins.NewPIPLog(logger)
	snapshots := snapshot.New(snapshot.Config{
		HTTP:         sourceHTTP(tokens.Bearer, cfg.PIPTimeout, pipLog),
		Entitlements: cfg.EntitlementsURL,
	}, table, logger)
	cfg.Pull.Snapshots = snapshots
	defaultTenant, err := newDefaultTenant(cfg, tokens, logger)
	if err != nil {
		logStop("configuration of AUTHZ_TENANT_MANAGER_URL: %v", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	puller := newPuller(ctx, cfg.Pull, tokens)
	ready := &readiness{keys: check.keys, policies: puller.Status, defaultTenant: defaultTenant.ID, defaultTenantName: cfg.DefaultTenant}
	opts := server.Options{
		Log:     logger,
		PullNow: puller.PullNow,
		Health: func() server.Report {
			h := snapshots.Health()
			return server.Report{Unready: ready.unmet(), Snapshots: &h}
		},
		Snapshots:     snapshots,
		DefaultTenant: defaultTenant.ID,
	}

	internal, err := newInternalServer()
	if err != nil {
		logStop("fiber: %v", err)
		return 1
	}
	public, err := newPublicServer()
	if err != nil {
		logStop("fiber: %v", err)
		return 1
	}
	srv := server.Register(internal, opts)
	// /prometheus serves the default registry
	registerMetrics(prometheus.DefaultRegisterer, snapshots, puller, pipLog, srv)
	srv.RegisterPublic(public, check.verifier)

	go puller.Run(ctx)
	go defaultTenant.Run(ctx)
	check.run(ctx)
	if serve(ctx, stop, cfg, public, internal) {
		return 1
	}
	return 0
}

// sourceHTTP returns what makes the calls of the sources of a decision
// request: each presents token and takes up to timeout, and so does the
// connection attempt and the TLS handshake of the transport they share.
func sourceHTTP(token func() (string, error), timeout time.Duration, log *regobuiltins.PIPLog) *regobuiltins.HTTP {
	return &regobuiltins.HTTP{Token: token, Timeout: timeout, TimeoutSetting: "AUTHZ_PIP_TIMEOUT",
		Transport: httpclient.SourceTransport(timeout), Log: log}
}

// newPuller starts the token source shared by the puller and the PIPs.
// The caller starts the puller.
func newPuller(ctx context.Context, cfg pull.Config, tokens *m2m.Source) *pull.Puller {
	go tokens.Run(ctx)
	return pull.New(cfg, tokens, logger)
}

// registerMetrics registers on reg the metrics of the snapshots, the policy
// pull, the PIP calls, and the handler panics of srv.
func registerMetrics(reg prometheus.Registerer, snapshots *snapshot.Registry, puller *pull.Puller,
	pipLog *regobuiltins.PIPLog, srv *server.Server) {
	reg.MustRegister(snapshot.NewCollector(snapshots), puller, pipLog, srv.Collector())
}

// serve binds the sockets of the public and the internal surface, logs the
// startup line, and runs both surfaces through [serveUntilShutdown]. It
// reports whether the service failed: a socket that could not be bound, or a
// surface that ended on its own.
//
// Both sockets are bound before either surface serves, so an address
// already in use fails the start rather than leaving one surface up; the
// public socket is closed again when the internal one cannot be bound.
func serve(ctx context.Context, stop func(), cfg config, public, internal *fiber.App) bool {
	publicSocket, err := net.Listen("tcp", cfg.PublicAddr)
	if err != nil {
		logStop("public listener on AUTHZ_PUBLIC_ADDR=%q: %v", cfg.PublicAddr, err)
		return true
	}
	internalSocket, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		_ = publicSocket.Close()
		logStop("internal listener on AUTHZ_HTTP_ADDR=%q: %v", cfg.Addr, err)
		return true
	}
	logger.Infof("authz-agent: public surface on %s, internal surface on %s", cfg.PublicAddr, cfg.Addr)
	return serveUntilShutdown(ctx, stop, []surface{
		{"public", public, publicSocket},
		{"internal", internal, internalSocket},
	})
}

// surface is one of the service's two HTTP surfaces: the app, the socket it
// serves, and the name the logs call it.
type surface struct {
	name   string
	app    *fiber.App
	socket net.Listener
}

// shutdownTimeout is how long a stopping agent waits for the requests still in
// flight on all surfaces together. ADR-0101 R31 has the agent finish each
// request that ends within it, and exit within it.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const shutdownTimeout = 10 * time.Second

// serveUntilShutdown runs the surfaces until ctx ends and shuts them down
// together, so that each stops accepting connections at once and the requests
// still in the handlers of all of them share [shutdownTimeout]. It reports
// whether a surface ended on its own, which is a failed start rather than a
// shutdown; stop ends ctx for the rest of the process when one does.
func serveUntilShutdown(ctx context.Context, stop func(), surfaces []surface) bool {
	// A surface that ends on its own cancels the signal context, and the
	// caller then ends the other one and the loops; one that ends because
	// the shutdown closed its socket is not that failure.
	var failed atomic.Bool
	var servers sync.WaitGroup
	for _, s := range surfaces {
		servers.Add(1)
		go func() {
			defer servers.Done()
			if err := s.app.Listener(s.socket); err != nil && ctx.Err() == nil {
				logStop("%s server on %s: %v", s.name, s.socket.Addr(), err)
				failed.Store(true)
				stop()
			}
		}()
	}
	<-ctx.Done()
	drain, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var shutdowns sync.WaitGroup
	for _, s := range surfaces {
		shutdowns.Go(func() {
			if err := s.app.ShutdownWithContext(drain); err != nil {
				logger.Warnf("shutdown: %v", err)
			}
		})
	}
	shutdowns.Wait()
	// The shutdown above does nothing for a server still on its way to
	// Serve, so the sockets are closed as well; one already closed by its
	// own shutdown returns the error this ignores.
	for _, s := range surfaces {
		_ = s.socket.Close()
	}
	servers.Wait()
	return failed.Load()
}

// logStop writes an error line after which the agent exits with status 1, in
// the platform log format and without checking or changing the level of
// [logger]. The goroutine of [configloader.Init] resets every registered
// logger to the configured level asynchronously, so calling SetLevel and
// Errorf on [logger] at LOG_LEVEL=fatal races with that reset and can drop
// the line. Leaving [logger] untouched also preserves the configured level for
// shutdown warnings after a runtime failure.
func logStop(format string, args ...any) {
	_, _ = fmt.Fprintf(os.Stdout,
		"[%s] [ERROR] [request_id=-] [tenant_id=-] [thread=-] [class=authz-agent] [x_channel_request_id=-] %s\n",
		time.Now().Format(logging.TimeFormat), fmt.Sprintf(format, args...))
}
