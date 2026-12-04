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
//     the agent's, which lets a team with no access-control installation load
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
// Hash semantics: each collection's hash is a content hash (see
// internal/server/store.go), so the puller re-fetches when the data actually
// changed and a restart that reloads the same data keeps serving the same hash.
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/netcracker/qubership-core-lib-go/v3/configloader"
	"github.com/netcracker/qubership-core-lib-go/v3/logging"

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
	// The environment is the only property source, as in authz-agent: the
	// image ships no application.yaml, and the chart configures the stub
	// through the variables of the README's table.
	configloader.Init(configloader.EnvPropertySource())
	logger = logging.GetLogger("authz-policy-admin")
}

func main() {
	cfg, err := readSettings(os.Environ())
	if err != nil {
		logStop("%v", err)
		os.Exit(1)
	}
	ports, err := build(cfg.dataDir, cfg.publicPort)
	if err != nil {
		logStop("%v", err)
		os.Exit(1)
	}
	logStop("%v", serve(ports))
	os.Exit(1)
}

// internalPort is the port of the probes and the metrics. It is fixed, as the
// probes of the chart name it.
const internalPort = "8181"

// port is one listener of the command: the address it binds and the routes it
// serves there.
type port struct {
	name   string
	addr   string
	routes []server.Route
}

// build opens the store under dataDir and returns the ports of the command:
// the public port on publicPort, then the internal port. An empty dataDir
// keeps the policies in memory, which the run reports, as it reports that the
// upload API is open to whoever can reach it.
func build(dataDir, publicPort string) ([]port, error) {
	srv, err := server.New(dataDir, logger)
	if err != nil {
		return nil, fmt.Errorf("store under %s: %w", envDataDir, err)
	}
	if dataDir == "" {
		logger.Warnf("persistence disabled: AUTHZ_POLICY_ADMIN_DATA_DIR not set, policies live in memory only and are lost on restart")
	} else {
		logger.Infof("persisting policies and PIPs under %s", dataDir)
	}
	// Stated on every start, because whoever reads these logs should know it:
	// the upload API accepts policies from anyone who can reach it.
	logger.Warnf("the simplified-policy API is unauthenticated — deploy this only in development and test namespaces")
	if ds := srv.Domains(); len(ds) > 0 {
		logger.Infof("domains with uploads: %v", ds)
	}
	return []port{
		{name: "public", addr: "0.0.0.0:" + publicPort, routes: srv.PublicRoutes()},
		{name: "internal", addr: "0.0.0.0:" + internalPort, routes: server.InternalRoutes()},
	}, nil
}

// serve binds every port in the order given, then serves each one, and
// returns the first error: the one of a port it could not bind, or the one
// that ended a port it served.
func serve(ports []port) error {
	listeners := make([]net.Listener, 0, len(ports))
	for _, p := range ports {
		l, err := net.Listen("tcp", p.addr)
		if err != nil {
			for _, bound := range listeners {
				_ = bound.Close()
			}
			return fmt.Errorf("listening on %s: %w", p.addr, err)
		}
		listeners = append(listeners, l)
	}
	failed := make(chan error, len(ports))
	for i, p := range ports {
		logger.Infof("authz-policy-admin serves the %s port on %s", p.name, p.addr)
		go func() {
			failed <- fmt.Errorf("serving %s: %w", p.addr, http.Serve(listeners[i], server.Mux(p.routes)))
		}()
	}
	return <-failed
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
