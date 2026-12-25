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

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	basemodel "github.com/netcracker/qubership-core-lib-go-dbaas-base-client/v3/model"
	"github.com/netcracker/qubership-core-lib-go-dbaas-base-client/v3/model/rest"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/server"
)

// TestMain runs main instead of the tests when POLICY_ADMIN_TEST_RUN_MAIN is
// 1, which is how [runMain] starts the command as a child process, or runs the
// signal-shutdown harness when POLICY_ADMIN_TEST_RUN_MAIN is "signal".
// Otherwise it runs the tests beside a PostgreSQL container.
func TestMain(m *testing.M) {
	switch os.Getenv("POLICY_ADMIN_TEST_RUN_MAIN") {
	case "1":
		main()
		os.Exit(0)
	case "signal":
		os.Exit(runSignalHarness())
	}
	pgtest.Main(m)
}

func runSignalHarness() int {
	dbURL := os.Getenv("POLICY_ADMIN_TEST_DB_URL")
	internalAddr := os.Getenv("POLICY_ADMIN_TEST_INTERNAL_ADDR")
	heldFile := os.Getenv("POLICY_ADMIN_TEST_POLL_HELD_FILE")
	cfg, err := pgx.ParseConfig(dbURL)
	if err != nil {
		logStop("parse POLICY_ADMIN_TEST_DB_URL: %v", err)
		return 1
	}
	openDB := func() (database, error) {
		return dbaasDatabase(newDbaaSPool(containerSecret{config: cfg}))
	}
	var onServer func(*server.Server)
	if heldFile != "" {
		onServer = func(srv *server.Server) {
			go func() {
				for srv.HeldPolls() == 0 {
					time.Sleep(5 * time.Millisecond)
				}
				tmp := heldFile + ".tmp"
				if err := os.WriteFile(tmp, []byte("held\n"), 0o600); err == nil {
					_ = os.Rename(tmp, heldFile)
				}
			}()
		}
	}
	return runWithSignals(openDB, internalAddr, onServer)
}

// reported keeps the level and the text of every line a run wrote.
type reported struct {
	mu    chan struct{}
	lines []string
}

func (r *reported) record(level, format string, args ...any) {
	r.mu <- struct{}{}
	defer func() { <-r.mu }()
	r.lines = append(r.lines, level+": "+fmt.Sprintf(format, args...))
}

func (r *reported) Infof(format string, args ...any)  { r.record("info", format, args...) }
func (r *reported) Warnf(format string, args ...any)  { r.record("warn", format, args...) }
func (r *reported) Errorf(format string, args ...any) { r.record("error", format, args...) }

// contains reports whether any line at level holds substring.
func (r *reported) contains(level, substring string) bool {
	return r.count(level, substring) > 0
}

// count returns the number of lines at level that hold substring.
func (r *reported) count(level, substring string) int {
	r.mu <- struct{}{}
	defer func() { <-r.mu }()
	n := 0
	for _, line := range r.lines {
		if strings.HasPrefix(line, level+": ") && strings.Contains(line, substring) {
			n++
		}
	}
	return n
}

// records swaps the command's logger for the run of one test.
func records(t *testing.T) *reported {
	t.Helper()
	rec := &reported{mu: make(chan struct{}, 1)}
	previous := logger
	logger = rec
	t.Cleanup(func() { logger = previous })
	return rec
}

// chartEnvironment sets the identity of the service, MICROSERVICE_NAME and
// MICROSERVICE_NAMESPACE, with M2M_AUTH_MODE unset, and points the DBaaS client at a server that fails the
// test on any request, then reloads the configuration of the client.
func chartEnvironment(t *testing.T) {
	t.Helper()
	dbaas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the DBaaS client sent %s %s, want no request to DBaaS", r.Method, r.URL)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(dbaas.Close)
	t.Setenv("MICROSERVICE_NAME", "authz-policy-admin")
	t.Setenv("MICROSERVICE_NAMESPACE", "authz-test")
	t.Setenv("M2M_AUTH_MODE", "")
	t.Setenv("DBAAS_AGENT", dbaas.URL)
	loadConfig()
}

// containerSecret is a provider of the DBaaS client that answers every lookup
// with the connection properties of one database of the test container, as a
// mounted secret would, with the values of set in place of the property of
// the same name, and without a property whose value in set is nil. A nil
// config finds nothing.
type containerSecret struct {
	config *pgx.ConnConfig
	set    map[string]any
}

func (c containerSecret) properties() map[string]interface{} {
	if c.config == nil {
		return nil
	}
	properties := map[string]interface{}{
		"url":      fmt.Sprintf("postgresql://%s:%d/%s?sslmode=disable", c.config.Host, c.config.Port, c.config.Database),
		"username": c.config.User,
		"password": c.config.Password,
		"role":     "admin",
	}
	for name, value := range c.set {
		if value == nil {
			delete(properties, name)
		} else {
			properties[name] = value
		}
	}
	return properties
}

func (c containerSecret) GetOrCreateDb(dbType string, classifier map[string]interface{}, _ rest.BaseDbParams) (*basemodel.LogicalDb, error) {
	if c.config == nil {
		return nil, nil
	}
	return &basemodel.LogicalDb{Type: dbType, Classifier: classifier, ConnectionProperties: c.properties()}, nil
}

func (c containerSecret) GetConnection(string, map[string]interface{}, rest.BaseDbParams) (map[string]interface{}, error) {
	return c.properties(), nil
}

// containerDatabase returns the database of a new database of the test
// container, reached through the DBaaS client, with the schema migrated.
func containerDatabase(t *testing.T) database {
	t.Helper()
	chartEnvironment(t)
	db, err := dbaasDatabase(newDbaaSPool(containerSecret{config: pgtest.Database(t)}))
	if err != nil {
		t.Fatalf("dbaasDatabase: %v", err)
	}
	if err := db.migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// testPorts returns the ports of build over open, on loopback addresses no
// socket held a moment ago, with a registry of their own for the metrics of
// the internal port until t ends.
func testPorts(t *testing.T, open server.Open, ready *atomic.Bool) []port {
	t.Helper()
	freshRegistry(t)
	ports := build(open, settings{publicPort: "18090", defaultTenant: "default"}, ready.Load)
	for i := range ports {
		ports[i].addr = freeAddress(t)
	}
	return ports
}

// startInBackground runs start in a goroutine until the test ends, then ends
// its context and fails the test unless start returns that end within 10s.
// Called after [records], its cleanup runs before the logger is put back.
func startInBackground(t *testing.T, ports []port, migrate func(context.Context) error, ready *atomic.Bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- start(ctx, ports, migrate, ready) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("start = %v after its context ended, want the end of the context", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("start did not return within 10s after its context ended")
		}
	})
}

// A replica serves its internal port while the database is out of reach:
// /health answers 200 and /ready 503, and the public port accepts no
// connection. Once the database is prepared the public port serves and
// /ready answers 200.
func TestStart_ServesTheInternalPortWhileTheDatabaseIsUnreachable(t *testing.T) {
	records(t)
	db := containerDatabase(t)
	ready := &atomic.Bool{}
	ports := testPorts(t, db.store, ready)
	reachable := make(chan struct{})
	startInBackground(t, ports, func(ctx context.Context) error {
		select {
		case <-reachable:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, ready)
	public, internal := "http://"+ports[0].addr, "http://"+ports[1].addr

	for path, want := range map[string]int{"/health": http.StatusOK, "/ready": http.StatusServiceUnavailable} {
		if got, err := getWithin(internal+path, 5*time.Second); err != nil || got != want {
			t.Errorf("GET %s while the database is unreachable = %d, %v, want %d", path, got, err, want)
		}
	}
	if conn, err := net.Dial("tcp", ports[0].addr); err == nil {
		_ = conn.Close()
		t.Errorf("the public port %s accepted a connection before the database was prepared", ports[0].addr)
	}

	close(reachable)
	for _, url := range []string{internal + "/ready", public + "/access/v1/simplifiedPolicies/domainPolicies/billing"} {
		if got, err := getWithin(url, 5*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
			t.Errorf("GET %s once the database is prepared = %d, %v, want 200", url, got, err)
		}
	}
}

// A database that cannot be prepared stops the start with the error that
// names the step, and the public port is never bound.
func TestStart_StopsWhenTheDatabaseCannotBePrepared(t *testing.T) {
	records(t)
	ready := &atomic.Bool{}
	ports := testPorts(t, nil, ready)
	err := start(context.Background(), ports, func(context.Context) error {
		return errors.New("migrate: 20261204000001_stub_tables: up: test failure")
	}, ready)
	if err == nil || !strings.Contains(err.Error(), "preparing the database: migrate: 20261204000001_stub_tables") {
		t.Errorf("start = %v, want the error of the migration", err)
	}
	if ready.Load() {
		t.Error("the replica reported ready after a failed migration")
	}
	if conn, err := net.Dial("tcp", ports[0].addr); err == nil {
		_ = conn.Close()
		t.Errorf("the public port %s accepted a connection after a failed migration", ports[0].addr)
	}
}

// The end of the context while the database is prepared ends the start
// with that error and closes the internal port.
func TestStart_ReturnsWhenItsContextEndsWhilePreparingTheDatabase(t *testing.T) {
	records(t)
	ready := &atomic.Bool{}
	ports := testPorts(t, nil, ready)
	ctx, cancel := context.WithCancel(context.Background())
	migrating := make(chan struct{})
	go func() {
		<-migrating
		cancel()
	}()
	err := start(ctx, ports, func(ctx context.Context) error {
		close(migrating)
		<-ctx.Done()
		return ctx.Err()
	}, ready)
	if !errors.Is(err, context.Canceled) || !strings.HasPrefix(err.Error(), "preparing the database: ") {
		t.Errorf("start = %v, want the end of its context while preparing the database", err)
	}
	if conn, err := net.Dial("tcp", ports[1].addr); err == nil {
		_ = conn.Close()
		t.Errorf("the internal port %s accepted a connection after start returned", ports[1].addr)
	}
}

// A port whose application cannot be built stops the start with the name of
// the port and the cause: here the metrics of the internal port, registered
// before the start.
func TestStart_StopsWhenAPortCannotBeBuilt(t *testing.T) {
	records(t)
	ready := &atomic.Bool{}
	ports := testPorts(t, nil, ready)
	if _, err := server.App(context.Background(), ports[1].spec, logger); err != nil {
		t.Fatalf("building the internal port before the start: %v", err)
	}
	err := start(context.Background(), ports, func(context.Context) error { return nil }, ready)
	var registered prometheus.AlreadyRegisteredError
	if !errors.As(err, &registered) || !strings.HasPrefix(err.Error(), "building the internal port: ") {
		t.Errorf("start = %v, want a prometheus.AlreadyRegisteredError in an error naming the internal port", err)
	}
}

// The start builds the application of the public port before it binds any
// port: a public port that cannot be built stops the start before the
// internal port is bound and before migrate runs. Building an application
// writes state that the requests of a port already serving read. The test
// holds the internal address, so a start that binds it first stops with the
// bind error instead.
func TestStart_BuildsBothPortsBeforeServingEither(t *testing.T) {
	records(t)
	ready := &atomic.Bool{}
	ports := testPorts(t, nil, ready)
	ports[0].spec.Metrics = true
	held, err := net.Listen("tcp", ports[1].addr)
	if err != nil {
		t.Fatalf("holding the internal address %s: %v", ports[1].addr, err)
	}
	t.Cleanup(func() { _ = held.Close() })
	migrated := false
	err = start(context.Background(), ports, func(context.Context) error {
		migrated = true
		return nil
	}, ready)
	var registered prometheus.AlreadyRegisteredError
	if !errors.As(err, &registered) || !strings.HasPrefix(err.Error(), "building the public port: ") {
		t.Errorf("start = %v, want a prometheus.AlreadyRegisteredError in an error naming the public port", err)
	}
	if migrated {
		t.Errorf("start ran migrate, want the start stopped before migrate")
	}
}

// A request still in a route a second after the start ends keeps its
// connection until the route returns, and the start warns that the port did
// not shut down in time.
func TestStart_WarnsWhenARequestOutlastsTheShutdown(t *testing.T) {
	rep := records(t)
	entered, released := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	var once sync.Once
	ready := &atomic.Bool{}
	ports := testPorts(t, func(context.Context) (*bun.DB, error) {
		once.Do(func() { close(entered) })
		<-released
		return nil, errors.New("released at the end of the test")
	}, ready)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- start(ctx, ports, func(context.Context) error { return nil }, ready) }()
	if got, err := getWithin("http://"+ports[1].addr+"/ready", 5*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
		cancel()
		t.Fatalf("GET /ready = %d, %v, want 200", got, err)
	}
	answered := make(chan int, 1)
	go func() {
		resp, err := http.Get("http://" + ports[0].addr + "/access/v1/simplifiedPolicies/domainPolicies/billing")
		if err != nil {
			answered <- 0
			return
		}
		_ = resp.Body.Close()
		answered <- resp.StatusCode
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("GET domainPolicies did not reach the store within 5s")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("start = %v after its context ended, want the end of the context", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("start did not return within 10s after its context ended")
	}
	if !rep.contains("warn", "shutting a port down") {
		t.Errorf("logged %q, want a warning that a port did not shut down in time", rep.lines)
	}
	release()
	select {
	case got := <-answered:
		if got != http.StatusInternalServerError {
			t.Errorf("GET domainPolicies once its route returned = %d, want 500 on the connection it was sent on", got)
		}
	case <-time.After(5 * time.Second):
		t.Error("GET domainPolicies got no answer within 5s of its route returning")
	}
}

// A start that ends with no request in a route shuts its ports down without
// a warning.
func TestStart_ShutsDownWithoutAWarningWhenNoRequestIsInARoute(t *testing.T) {
	rep := records(t)
	ready := &atomic.Bool{}
	ports := testPorts(t, nil, ready)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- start(ctx, ports, func(context.Context) error { return nil }, ready) }()
	if got, err := getWithin("http://"+ports[1].addr+"/ready", 5*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
		cancel()
		t.Fatalf("GET /ready = %d, %v, want 200", got, err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("start = %v after its context ended, want the end of the context", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("start did not return within 10s after its context ended")
	}
	if n := rep.count("warn", "shutting a port down"); n != 0 {
		t.Errorf("logged %d warnings that a port did not shut down in time, want none: %q", n, rep.lines)
	}
}

// Every line that the start writes to stdout is a record of the platform
// logger, which a log collector parses line by line, so Fiber's startup
// banner stays off.
func TestStart_PrintsNoStartupBanner(t *testing.T) {
	records(t)
	ready := &atomic.Bool{}
	ports := testPorts(t, nil, ready)
	stdout := captureStdout(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- start(ctx, ports, func(context.Context) error { return nil }, ready) }()
	if got, err := getWithin("http://"+ports[1].addr+"/ready", 5*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
		cancel()
		t.Fatalf("GET /ready = %d, %v, want 200", got, err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("start = %v after its context ended, want the end of the context", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("start did not return within 10s after its context ended")
	}
	out := stdout()
	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		if !platformRecord.MatchString(line) {
			t.Errorf("stdout while both ports served has the line %q, want only records of the platform logger; stdout:\n%s", line, out)
			break
		}
	}
}

// platformRecord matches the start of a record of the platform logger: the
// time and the level in brackets.
var platformRecord = regexp.MustCompile(`^\[\d{4}-\d{2}-\d{2}T[\d:.]+\] \[[A-Z]+\] `)

// captureStdout points os.Stdout at a pipe until the returned function is
// called or the test ends. The function returns what was written meanwhile.
func captureStdout(t *testing.T) func() string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	saved := os.Stdout
	os.Stdout = w
	var written strings.Builder
	copied := make(chan struct{})
	go func() {
		_, _ = io.Copy(&written, r)
		close(copied)
	}()
	var once sync.Once
	stop := func() string {
		once.Do(func() {
			os.Stdout = saved
			_ = w.Close()
			<-copied
			_ = r.Close()
		})
		return written.String()
	}
	t.Cleanup(func() { stop() })
	return stop
}

// A port in use stops the start with its address. The internal port is bound
// before the database is reached, the public port after it.
func TestStart_RefusesAPortInUse(t *testing.T) {
	records(t)
	for i, name := range []string{"public", "internal"} {
		t.Run(name, func(t *testing.T) {
			ready := &atomic.Bool{}
			ports := testPorts(t, nil, ready)
			held := "0.0.0.0:" + heldPort(t)
			ports[i].addr = held
			var migrated bool
			err := start(context.Background(), ports, func(context.Context) error { migrated = true; return nil }, ready)
			if !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), "listening on "+held+": ") {
				t.Errorf("start with the %s port in use = %v, want EADDRINUSE in an error naming %s", name, err, held)
			}
			if wantMigrated := name == "public"; migrated != wantMigrated {
				t.Errorf("with the %s port in use the database was prepared: %v, want %v", name, migrated, wantMigrated)
			}
		})
	}
}

// With the identity of the service set and M2M_AUTH_MODE unset, the DBaaS
// client finds the database through its providers, the start applies the migrations, and
// the public port stores and serves policies, with no request to DBaaS.
func TestDbaasDatabase_ServesThroughTheDBaaSClient(t *testing.T) {
	rec := records(t)
	chartEnvironment(t)
	db, err := dbaasDatabase(newDbaaSPool(containerSecret{config: pgtest.Database(t)}))
	if err != nil {
		t.Fatalf("dbaasDatabase: %v", err)
	}
	ready := &atomic.Bool{}
	ports := testPorts(t, db.store, ready)
	startInBackground(t, ports, db.migrate, ready)

	public := "http://" + ports[0].addr
	if got, err := getWithin("http://"+ports[1].addr+"/ready", 30*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
		t.Fatalf("GET /ready = %d, %v, want 200; the run reported %v", got, err, rec.lines)
	}
	policies := `[{"component":"SALES","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`
	req, _ := http.NewRequest(http.MethodPut, public+"/access/v1/simplifiedPolicies/domainPolicies/SALES", strings.NewReader(policies))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT = %v, %v, want 200", resp, err)
	}
	_ = resp.Body.Close()
	if !rec.contains("info", "map[microserviceName:authz-policy-admin namespace:authz-test scope:service]") {
		t.Errorf("the run reported %v, want the classifier it looks the database up by", rec.lines)
	}
}

// Without a secret for its classifier, the DBaaS client turns to DBaaS, and
// the request fails on the missing token before it is sent: under
// M2M_AUTH_MODE unset, and under hybrid where no Kubernetes token is mounted,
// as on the machine that runs this test. The replica keeps trying and warns
// once in 30s with the classifier and that error.
func TestDbaasDatabase_WithoutASecretWarnsAndKeepsTrying(t *testing.T) {
	for _, mode := range []string{"", "hybrid"} {
		t.Run("M2M_AUTH_MODE="+mode, func(t *testing.T) {
			rec := records(t)
			chartEnvironment(t)
			t.Setenv("M2M_AUTH_MODE", mode)
			db, err := dbaasDatabase(newDbaaSPool(containerSecret{}))
			if err != nil {
				t.Fatalf("dbaasDatabase: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			err = db.migrate(ctx)
			if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(fmt.Sprint(err), errNoM2MToken.Error()) {
				t.Errorf("migrate = %v, want the end of the context and the token error", err)
			}
			if rec.count("warn", "the database of the classifier map[microserviceName:authz-policy-admin") != 1 ||
				!rec.contains("warn", errNoM2MToken.Error()) {
				t.Errorf("the run reported %v, want one warning, with the classifier and the token error", rec.lines)
			}
		})
	}
}

// A secret whose connection properties the DBaaS client cannot read makes it
// panic, and a secret that names a database that refuses the connection makes
// it fail. Either way the start warns with the error and keeps trying, and a
// request of the store gets the same error.
func TestDbaasDatabase_AnUnusableSecretWarnsAndKeepsTrying(t *testing.T) {
	const panicked = "the DBaaS client failed while getting the connection to the database: "
	for _, tt := range []struct {
		name string
		set  func(t *testing.T) map[string]any
		want string
	}{
		{"no role", func(*testing.T) map[string]any { return map[string]any{"role": nil} }, panicked},
		{"a url that is a number", func(*testing.T) map[string]any { return map[string]any{"url": 5432} }, panicked},
		{"a database that refuses the connection", func(t *testing.T) map[string]any {
			return map[string]any{"url": "postgresql://" + freeAddress(t) + "/db?sslmode=disable"}
		}, "connection refused"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := records(t)
			chartEnvironment(t)
			db, err := dbaasDatabase(newDbaaSPool(containerSecret{pgtest.Database(t), tt.set(t)}))
			if err != nil {
				t.Fatalf("dbaasDatabase: %v", err)
			}
			want := tt.want
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			if err := db.migrate(ctx); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(fmt.Sprint(err), want) {
				t.Errorf("migrate = %v, want the end of the context and %q", err, want)
			}
			if !rec.contains("warn", want) {
				t.Errorf("the run reported %v, want a warning with %q", rec.lines, want)
			}
			if _, err := db.store(context.Background()); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("the store's pool = %v, want an error with %q", err, want)
			}
		})
	}
}

// A replica waits for the advisory lock another replica holds, under the key
// that every version of the command takes, and tries it about once a second
// rather than without a pause. Until the lock is taken it creates no table.
func TestDbaasDatabase_WaitsForTheLockAnotherReplicaHolds(t *testing.T) {
	records(t)
	chartEnvironment(t)
	config := pgtest.Database(t)
	holder := pgtest.Connect(t, config)
	if _, err := holder.Exec(context.Background(), "SELECT pg_advisory_lock(27432215570444385)"); err != nil {
		t.Fatalf("hold the lock: %v", err)
	}
	db, err := dbaasDatabase(newDbaaSPool(containerSecret{config: config}))
	if err != nil {
		t.Fatalf("dbaasDatabase: %v", err)
	}
	stats := pgtest.Connect(t, config)
	if _, err := stats.Exec(context.Background(), "SET stats_fetch_consistency = none"); err != nil {
		t.Fatalf("read the statistics as they are: %v", err)
	}
	commits := func() int64 {
		t.Helper()
		var n int64
		if err := stats.QueryRow(context.Background(),
			"SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()").Scan(&n); err != nil {
			t.Fatalf("read the committed transactions: %v", err)
		}
		return n
	}

	before := commits()
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	err = db.migrate(ctx)
	tries := commits() - before

	if err == nil || !strings.Contains(err.Error(), "advisory lock 27432215570444385") ||
		!errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("migrate = %v, want the end of the context while waiting for advisory lock 27432215570444385", err)
	}
	if tries >= 25 {
		t.Errorf("the database committed %d transactions in 2.5s of waiting, want fewer than 25", tries)
	}
	var created bool
	if err := holder.QueryRow(context.Background(), "SELECT to_regclass('stub_state') IS NOT NULL").Scan(&created); err != nil {
		t.Fatalf("look up stub_state: %v", err)
	}
	if created {
		t.Error("table stub_state exists, want no migration without the lock")
	}
}

// runMain runs the command as a child process of this test binary with the
// variables env added to [childEnvironment], and returns what it wrote to
// stdout and to stderr and how it ended.
func runMain(t *testing.T, env ...string) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^$")
	command.Env = append(childEnvironment(), append(env, "POLICY_ADMIN_TEST_RUN_MAIN=1")...)
	var out, errOut strings.Builder
	command.Stdout, command.Stderr = &out, &errOut
	err = command.Run()
	return out.String(), errOut.String(), err
}

// heldPort returns a port that a socket of this test holds until the test
// ends.
func heldPort(t *testing.T) string {
	t.Helper()
	socket, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	_, port, _ := net.SplitHostPort(socket.Addr().String())
	return port
}

// identity is the pair of variables every start needs before it reaches the
// database.
var identity = []string{"MICROSERVICE_NAME=authz-policy-admin", "MICROSERVICE_NAMESPACE=authz-test"}

// holdInternalPort holds the internal port, 8181, until the test ends, unless
// another process holds it already, so that a start run by [runMain] stops
// before it reaches the database.
func holdInternalPort(t *testing.T) {
	t.Helper()
	switch internal, err := net.Listen("tcp", "0.0.0.0:"+internalPort); {
	case errors.Is(err, syscall.EADDRINUSE):
	case err != nil:
		t.Fatalf("hold the internal port: %v", err)
	default:
		t.Cleanup(func() { _ = internal.Close() })
	}
}

// The platform logger writes to stdout, so stderr holds only what logStop
// writes.
func TestStart_WritesOneLineThatSaysWhyItStopped(t *testing.T) {
	holdInternalPort(t)
	for _, tt := range []struct {
		name string
		env  []string
		want string
	}{
		{"a port that is not a number", append([]string{"AUTHZ_POLICY_ADMIN_PORT=http"}, identity...),
			"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535"},
		{"no service name", []string{"MICROSERVICE_NAMESPACE=authz-test"},
			"MICROSERVICE_NAME is not set; the DBaaS client puts it in the classifier of the database it looks for"},
		{"a tenant-manager URL", append([]string{"AUTHZ_TENANT_MANAGER_URL=http://tenant-manager:8080"}, identity...),
			"AUTHZ_TENANT_MANAGER_URL is set, and authz-policy-admin does not translate the default tenant through " +
				"tenant-manager yet; leave it empty, and set AUTHZ_DEFAULT_TENANT to the key of the policy data of the " +
				"default tenant"},
		{"an M2M_AUTH_MODE the DBaaS client refuses", append([]string{"M2M_AUTH_MODE=bogus"}, identity...),
			`the DBaaS client refused to start: M2M_AUTH_MODE has unsupported value "bogus"`},
		{"two refused variables", []string{"AUTHZ_POLICY_ADMIN_PORT=http", "AUTHZ_POLICY_ADMIN_DATA_DIR=/data"},
			"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535 other than 8181, which the internal port takes; " +
				"MICROSERVICE_NAME is not set; the DBaaS client puts it in the classifier of the database it looks for; " +
				"MICROSERVICE_NAMESPACE is not set; the DBaaS client puts it in the classifier of the database it looks for; " +
				"AUTHZ_POLICY_ADMIN_DATA_DIR is not a variable of authz-policy-admin"},
		{"the internal port in use", identity, "listening on 0.0.0.0:8181: "},
	} {
		for _, level := range []string{"fatal", "info"} {
			t.Run(tt.name+" at the level "+level, func(t *testing.T) {
				_, stderr, err := runMain(t, append(tt.env, "LOG_LEVEL="+level)...)
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 {
					t.Errorf("authz-policy-admin with %q at LOG_LEVEL=%s ended with %v, want exit status 1", tt.env, level, err)
				}
				lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
				if len(lines) != 1 || !strings.Contains(lines[0], "[ERROR]") || !strings.Contains(lines[0], tt.want) {
					t.Errorf("stderr of authz-policy-admin with %q at LOG_LEVEL=%s:\n%s\nwant one line at the level error with %q",
						tt.env, level, stderr, tt.want)
				}
			})
		}
	}
}

// A start that has read its settings reports the default tenant it serves
// before it reaches the database.
func TestStart_ReportsTheDefaultTenant(t *testing.T) {
	holdInternalPort(t)
	stdout, _, _ := runMain(t, append([]string{"AUTHZ_DEFAULT_TENANT=acme", "LOG_LEVEL=info"}, identity...)...)
	if want := `default tenant: "acme", used as given`; !strings.Contains(stdout, want) {
		t.Errorf("stdout of authz-policy-admin with AUTHZ_DEFAULT_TENANT=acme:\n%s\nwant a line with %q", stdout, want)
	}
}

// Every start warns that the upload API is unauthenticated before it reads
// its settings, so the warning shows whether LOG_LEVEL reached the logger. The
// refused port ends the start right after the warning.
func TestStart_LogLevelSetsTheLevelOfTheLog(t *testing.T) {
	for _, tt := range []struct {
		level string
		want  bool
	}{
		{"warn", true},
		{"error", false},
	} {
		t.Run(tt.level, func(t *testing.T) {
			stdout, _, _ := runMain(t, append([]string{"AUTHZ_POLICY_ADMIN_PORT=http", "LOG_LEVEL=" + tt.level}, identity...)...)
			if got := strings.Contains(stdout, "unauthenticated"); got != tt.want {
				t.Errorf("stdout of authz-policy-admin at LOG_LEVEL=%s holds the warning: %v, want %v; stdout:\n%s",
					tt.level, got, tt.want, stdout)
			}
		})
	}
}

// childEnvironment is the environment of this test process without the
// variables that the command reads or refuses and without the ones that set
// the level of the platform logger: every name that, in upper case, begins
// with AUTHZ_POLICY_ADMIN_ or MICROSERVICE_ or is M2M_AUTH_MODE,
// AUTHZ_DEFAULT_TENANT, or AUTHZ_TENANT_MANAGER_URL, and every
// name that begins with log.level or logging.level once folded as
// configloader folds it, to lower case with dots for underscores.
func childEnvironment() []string {
	var kept []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		upper := strings.ToUpper(name)
		key := strings.ReplaceAll(strings.ToLower(name), "_", ".")
		if strings.HasPrefix(upper, "AUTHZ_POLICY_ADMIN_") || strings.HasPrefix(upper, "MICROSERVICE_") || upper == "M2M_AUTH_MODE" ||
			upper == "AUTHZ_DEFAULT_TENANT" || upper == "AUTHZ_TENANT_MANAGER_URL" ||
			strings.HasPrefix(key, "log.level") || strings.HasPrefix(key, "logging.level") {
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}

// freeAddress returns a loopback address with a port that no socket held a
// moment ago.
func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// getWithin repeats GET url until it answers one of want, or any status when
// want is empty, or until timeout passes, and returns the last status or
// error.
func getWithin(url string, timeout time.Duration, want ...int) (int, error) {
	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(timeout)
	for {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if len(want) == 0 || slices.Contains(want, resp.StatusCode) || time.Now().After(deadline) {
				return resp.StatusCode, nil
			}
		} else if time.Now().After(deadline) {
			return 0, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func fetchCollectionHashes(t *testing.T, publicURL string) (psHash, pipHash, oblHash string) {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	hashOf := func(path string) string {
		req, err := http.NewRequest(http.MethodGet, publicURL+path, nil)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		req.Header.Set("Authorization", "Bearer test")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d %s, want 200", path, resp.StatusCode, body)
		}
		m := regexp.MustCompile(`"hash":"([0-9a-f]{64})"`).FindSubmatch(body)
		if m == nil {
			t.Fatalf("GET %s body %s missing 64-char hash", path, body)
		}
		return string(m[1])
	}
	return hashOf("/access/v3/config/policySets"),
		hashOf("/access/v3/config/pips"),
		hashOf("/access/v3/config/obligations")
}

// Held polls drain immediately with 204 and Connection: close during start()
// shutdown even when a recheck enters an Open call that blocks indefinitely
// ignoring context cancellation, and the internal port (OnShutdown == nil)
// shuts down cleanly without warning or panic.
func TestStart_DrainsHeldPollWith204EvenWhenReopenBlocks(t *testing.T) {
	rec := records(t)
	db := containerDatabase(t)
	ready := &atomic.Bool{}

	reopenEntered := make(chan struct{})
	releaseReopen := make(chan struct{})
	t.Cleanup(func() { close(releaseReopen) })
	var pollOpenCalls atomic.Int64
	var firstDB atomic.Pointer[bun.DB]

	pollOpen := func(ctx context.Context) (*bun.DB, error) {
		n := pollOpenCalls.Add(1)
		if n == 1 {
			d, err := db.poll(ctx)
			if err == nil {
				firstDB.Store(d)
			}
			return d, err
		}
		if n == 2 {
			close(reopenEntered)
		}
		// Deliberately ignore ctx cancellation to simulate a non-context-aware
		// DBaaS cache lock.
		<-releaseReopen
		return nil, errors.New("reopen released after test")
	}

	var pubSrv *server.Server
	freshRegistry(t)
	ports := buildWithServer(db.store, pollOpen, settings{publicPort: "18090", defaultTenant: "default"},
		ready.Load, freeAddress(t), func(s *server.Server) { pubSrv = s })
	ports[0].addr = freeAddress(t)

	ctx, cancel := context.WithCancel(context.Background())
	var startErr error
	startExited := make(chan struct{})
	go func() {
		startErr = start(ctx, ports, func(context.Context) error { return nil }, ready)
		close(startExited)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-startExited:
		case <-time.After(5 * time.Second):
		}
	})

	internalURL := "http://" + ports[1].addr
	publicURL := "http://" + ports[0].addr
	if got, err := getWithin(internalURL+"/ready", 5*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
		t.Fatalf("GET /ready = %d, %v, want 200", got, err)
	}

	psHash, pipHash, oblHash := fetchCollectionHashes(t, publicURL)
	pollURL := fmt.Sprintf("%s/access/v3/config/polling?policy_sets_hash=%s&pips_hash=%s&obligations_hash=%s&timeout=25",
		publicURL, psHash, pipHash, oblHash)

	type pollResult struct {
		status int
		close  bool
		body   string
		err    error
	}
	pollRes := make(chan pollResult, 1)
	go func() {
		client := &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: false},
		}
		defer client.CloseIdleConnections()
		req, err := http.NewRequest(http.MethodGet, pollURL, nil)
		if err != nil {
			pollRes <- pollResult{err: err}
			return
		}
		req.Header.Set("Authorization", "Bearer test")
		resp, err := client.Do(req)
		if err != nil {
			pollRes <- pollResult{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		pollRes <- pollResult{status: resp.StatusCode, close: resp.Close, body: string(b), err: err}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for pubSrv.HeldPolls() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("poll did not acquire a held slot within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Close the cached polling DB handle so the local write wakeup clears
	// pollDB and enters the blocked second Open call.
	if d := firstDB.Load(); d != nil {
		_ = d.Close()
	}
	putReq, err := http.NewRequest(http.MethodPut, publicURL+"/access/v1/simplifiedPolicies/domainPolicies/billing",
		strings.NewReader(`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`))
	if err != nil {
		t.Fatalf("build PUT: %v", err)
	}
	putReq.Header.Set("Authorization", "Bearer test")
	putReq.Header.Set("Content-Type", "application/json")
	putClient := &http.Client{Timeout: 10 * time.Second}
	defer putClient.CloseIdleConnections()
	putResp, err := putClient.Do(putReq)
	if err != nil {
		t.Fatalf("PUT domainPolicies: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT domainPolicies = %d, want 200", putResp.StatusCode)
	}

	select {
	case <-reopenEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("held poll recheck did not enter blocked reopen within 5s")
	}

	cancel()

	select {
	case r := <-pollRes:
		if r.err != nil {
			t.Fatalf("held poll failed during shutdown: %v", r.err)
		}
		if r.status != http.StatusNoContent || r.body != "" {
			t.Errorf("held poll on shutdown = %d %q, want 204 empty", r.status, r.body)
		}
		if !r.close {
			t.Errorf("held poll Close = false, want true (Connection: close)")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("held poll did not complete within 5s of shutdown")
	}

	select {
	case <-startExited:
		if !errors.Is(startErr, context.Canceled) {
			t.Errorf("start() = %v, want context.Canceled", startErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("start() did not exit within 5s")
	}

	if ready.Load() {
		t.Error("ready remained true after start() returned")
	}
	if rec.contains("warn", "shutting a port down") {
		t.Errorf("start() logged shutdown timeout warning: %v", rec.lines)
	}
}

// PublicPort's OnPreShutdown hook drains held polls with 204 and Connection:
// close even when the parent context passed to server.App stays live.
func TestOnPreShutdown_DrainsHeldPollWhileParentContextLive(t *testing.T) {
	db := containerDatabase(t)
	srv := server.New(db.store, logger, "default")
	srv.SetPollOpen(db.poll)
	app, err := server.App(context.Background(), srv.PublicPort(), logger)
	if err != nil {
		t.Fatalf("server.App: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	var serveErr error
	serveExited := make(chan struct{})
	go func() {
		serveErr = app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true})
		close(serveExited)
	}()
	t.Cleanup(func() {
		select {
		case <-serveExited:
			return
		default:
		}
		_ = app.ShutdownWithTimeout(time.Second)
		_ = ln.Close()
		select {
		case <-serveExited:
		case <-time.After(5 * time.Second):
		}
	})
	publicURL := "http://" + ln.Addr().String()
	psHash, pipHash, oblHash := fetchCollectionHashes(t, publicURL)
	pollURL := fmt.Sprintf("%s/access/v3/config/polling?policy_sets_hash=%s&pips_hash=%s&obligations_hash=%s&timeout=25",
		publicURL, psHash, pipHash, oblHash)

	type pollResult struct {
		status int
		close  bool
		err    error
	}
	resCh := make(chan pollResult, 1)
	go func() {
		pollClient := &http.Client{Timeout: 30 * time.Second}
		defer pollClient.CloseIdleConnections()
		req, err := http.NewRequest(http.MethodGet, pollURL, nil)
		if err != nil {
			resCh <- pollResult{err: err}
			return
		}
		req.Header.Set("Authorization", "Bearer test")
		resp, err := pollClient.Do(req)
		if err != nil {
			resCh <- pollResult{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
		resCh <- pollResult{status: resp.StatusCode, close: resp.Close}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for srv.HeldPolls() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("poll did not enter held state within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := app.ShutdownWithTimeout(time.Second); err != nil {
		t.Errorf("app.ShutdownWithTimeout = %v, want nil", err)
	}
	_ = ln.Close()
	select {
	case <-serveExited:
		if serveErr != nil {
			t.Errorf("app.Listener returned %v, want nil", serveErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("app.Listener did not exit within 5s")
	}

	select {
	case r := <-resCh:
		if r.err != nil {
			t.Fatalf("poll request error: %v", r.err)
		}
		if r.status != http.StatusNoContent {
			t.Errorf("poll status on OnPreShutdown = %d, want 204", r.status)
		}
		if !r.close {
			t.Errorf("poll Close = false, want true (Connection: close)")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("poll did not return after app.ShutdownWithTimeout")
	}
}

type signalChildProcess struct {
	cmd         *exec.Cmd
	stdout      *strings.Builder
	stderr      *strings.Builder
	waitDone    chan struct{}
	waitErr     *error
	stopAndJoin func()
}

// startSignalChild launches this test binary in POLICY_ADMIN_TEST_RUN_MAIN=signal
// mode against dbURL with a single goroutine owning cmd.Wait() and registers
// bounded stop-and-join cleanup on t.
func startSignalChild(t *testing.T, dbURL, publicPort, internalAddr, heldFile string) signalChildProcess {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe)
	env := append(childEnvironment(),
		"POLICY_ADMIN_TEST_RUN_MAIN=signal",
		"POLICY_ADMIN_TEST_DB_URL="+dbURL,
		"POLICY_ADMIN_TEST_INTERNAL_ADDR="+internalAddr,
		"AUTHZ_POLICY_ADMIN_PORT="+publicPort,
		"LOG_LEVEL=info",
	)
	if heldFile != "" {
		env = append(env, "POLICY_ADMIN_TEST_POLL_HELD_FILE="+heldFile)
	}
	cmd.Env = append(env, identity...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	var waitErr error
	waitDone := make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		close(waitDone)
	}()
	stopAndJoin := func() {
		select {
		case <-waitDone:
			return
		default:
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-waitDone
	}
	t.Cleanup(stopAndJoin)
	return signalChildProcess{
		cmd:         cmd,
		stdout:      &stdout,
		stderr:      &stderr,
		waitDone:    waitDone,
		waitErr:     &waitErr,
		stopAndJoin: stopAndJoin,
	}
}

// Sending SIGTERM or SIGINT to a running process drains held polls with 204
// and Connection: close before exiting with status 0 (ADR-0110 R12).
func TestMain_SignalShutdownDrainsHeldPollsAndExitsZero(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(sig.String(), func(t *testing.T) {
			pgCfg := pgtest.Database(t)
			dbURL := fmt.Sprintf("postgresql://%s:%s@%s:%d/%s?sslmode=disable",
				pgCfg.User, pgCfg.Password, pgCfg.Host, pgCfg.Port, pgCfg.Database)
			publicAddr := freeAddress(t)
			_, publicPort, _ := net.SplitHostPort(publicAddr)
			internalAddr := freeAddress(t)
			heldFile := t.TempDir() + "/poll.held"

			child := startSignalChild(t, dbURL, publicPort, internalAddr, heldFile)

			internalURL := "http://" + internalAddr
			publicURL := "http://127.0.0.1:" + publicPort
			if got, err := getWithin(internalURL+"/ready", 15*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
				child.stopAndJoin()
				t.Fatalf("child /ready = %d, %v (stdout:\n%s\nstderr:\n%s)", got, err, child.stdout.String(), child.stderr.String())
			}

			psHash, pipHash, oblHash := fetchCollectionHashes(t, publicURL)
			pollURL := fmt.Sprintf("%s/access/v3/config/polling?policy_sets_hash=%s&pips_hash=%s&obligations_hash=%s&timeout=25",
				publicURL, psHash, pipHash, oblHash)

			type pollResult struct {
				status int
				close  bool
				body   string
				err    error
			}
			pollCh := make(chan pollResult, 1)
			go func() {
				pollClient := &http.Client{Timeout: 30 * time.Second}
				defer pollClient.CloseIdleConnections()
				req, err := http.NewRequest(http.MethodGet, pollURL, nil)
				if err != nil {
					pollCh <- pollResult{err: err}
					return
				}
				req.Header.Set("Authorization", "Bearer test")
				resp, err := pollClient.Do(req)
				if err != nil {
					pollCh <- pollResult{err: err}
					return
				}
				defer func() { _ = resp.Body.Close() }()
				b, err := io.ReadAll(resp.Body)
				pollCh <- pollResult{status: resp.StatusCode, close: resp.Close, body: string(b), err: err}
			}()

			deadline := time.Now().Add(10 * time.Second)
			for {
				if _, err := os.Stat(heldFile); err == nil {
					break
				}
				if time.Now().After(deadline) {
					child.stopAndJoin()
					t.Fatalf("held poll marker %s not created within 10s (stdout:\n%s\nstderr:\n%s)",
						heldFile, child.stdout.String(), child.stderr.String())
				}
				time.Sleep(10 * time.Millisecond)
			}

			if err := child.cmd.Process.Signal(sig); err != nil {
				t.Fatalf("signal %s: %v", sig, err)
			}

			select {
			case r := <-pollCh:
				if r.err != nil {
					t.Fatalf("held poll error on %s: %v", sig, r.err)
				}
				if r.status != http.StatusNoContent || r.body != "" {
					t.Errorf("held poll on %s = %d %q, want 204 empty", sig, r.status, r.body)
				}
				if !r.close {
					t.Errorf("held poll Close on %s = false, want true (Connection: close)", sig)
				}
			case <-time.After(10 * time.Second):
				child.stopAndJoin()
				t.Fatalf("held poll did not answer within 10s after %s (stdout:\n%s\nstderr:\n%s)",
					sig, child.stdout.String(), child.stderr.String())
			}

			select {
			case <-child.waitDone:
				if *child.waitErr != nil {
					t.Errorf("child exit on %s = %v, want status 0 (stdout:\n%s\nstderr:\n%s)",
						sig, *child.waitErr, child.stdout.String(), child.stderr.String())
				}
			case <-time.After(10 * time.Second):
				child.stopAndJoin()
				t.Fatalf("child did not exit within 10s after %s (stdout:\n%s\nstderr:\n%s)",
					sig, child.stdout.String(), child.stderr.String())
			}
			if child.stderr.Len() != 0 {
				t.Errorf("child stderr on clean %s = %q, want empty", sig, child.stderr.String())
			}
		})
	}
}

// Sending SIGTERM while start is blocked waiting for the PostgreSQL migration
// advisory lock exits with status 0 (errors.Is matching wrapped context.Canceled)
// without opening the public port.
func TestMain_SignalShutdownDuringMigrationExitsZero(t *testing.T) {
	pgCfg := pgtest.Database(t)
	holder := pgtest.Connect(t, pgCfg)
	if _, err := holder.Exec(context.Background(), "SELECT pg_advisory_lock(27432215570444385)"); err != nil {
		t.Fatalf("hold migration advisory lock: %v", err)
	}

	dbURL := fmt.Sprintf("postgresql://%s:%s@%s:%d/%s?sslmode=disable",
		pgCfg.User, pgCfg.Password, pgCfg.Host, pgCfg.Port, pgCfg.Database)
	publicAddr := freeAddress(t)
	_, publicPort, _ := net.SplitHostPort(publicAddr)
	internalAddr := freeAddress(t)

	child := startSignalChild(t, dbURL, publicPort, internalAddr, "")

	internalURL := "http://" + internalAddr
	if got, err := getWithin(internalURL+"/health", 15*time.Second, http.StatusOK); err != nil || got != http.StatusOK {
		child.stopAndJoin()
		t.Fatalf("child /health = %d, %v (stdout:\n%s\nstderr:\n%s)", got, err, child.stdout.String(), child.stderr.String())
	}

	readyClient := &http.Client{Timeout: 5 * time.Second}
	defer readyClient.CloseIdleConnections()
	readyResp, err := readyClient.Get(internalURL + "/ready")
	if err != nil {
		child.stopAndJoin()
		t.Fatalf("GET /ready during migration: %v", err)
	}
	_ = readyResp.Body.Close()
	if readyResp.StatusCode != http.StatusServiceUnavailable {
		child.stopAndJoin()
		t.Fatalf("child /ready while migration lock is held = %d, want 503", readyResp.StatusCode)
	}

	if conn, dialErr := net.DialTimeout("tcp", "127.0.0.1:"+publicPort, 200*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		child.stopAndJoin()
		t.Fatal("public port accepted connection while migration lock is still held")
	}

	if err := child.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal SIGTERM: %v", err)
	}

	select {
	case <-child.waitDone:
		if *child.waitErr != nil {
			t.Errorf("child exit on SIGTERM during migration = %v, want status 0 (stdout:\n%s\nstderr:\n%s)",
				*child.waitErr, child.stdout.String(), child.stderr.String())
		}
	case <-time.After(10 * time.Second):
		child.stopAndJoin()
		t.Fatalf("child did not exit within 10s after SIGTERM during migration (stdout:\n%s\nstderr:\n%s)",
			child.stdout.String(), child.stderr.String())
	}
	if child.stderr.Len() != 0 {
		t.Errorf("child stderr on clean SIGTERM during migration = %q, want empty", child.stderr.String())
	}
}
