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
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/netcracker/qubership-core-lib-go/v3/logging"
)

// reported keeps the level and the text of every line a run wrote.
type reported struct{ lines []string }

func (r *reported) record(level, format string, args ...any) {
	r.lines = append(r.lines, level+": "+fmt.Sprintf(format, args...))
}

func (r *reported) Infof(format string, args ...any)  { r.record("info", format, args...) }
func (r *reported) Warnf(format string, args ...any)  { r.record("warn", format, args...) }
func (r *reported) Errorf(format string, args ...any) { r.record("error", format, args...) }

// reported keeps a line at every level, so it reports the most verbose level
// and ignores a new one.
func (r *reported) GetLevel() logging.Lvl { return logging.LvlDebug }
func (r *reported) SetLevel(logging.Lvl)  {}

// contains reports whether any line at level holds substring.
func (r *reported) contains(level, substring string) bool {
	for _, line := range r.lines {
		if strings.HasPrefix(line, level+": ") && strings.Contains(line, substring) {
			return true
		}
	}
	return false
}

// records swaps the command's logger for the run of one test.
func records(t *testing.T) *reported {
	t.Helper()
	rec := &reported{}
	previous := logger
	logger = rec
	t.Cleanup(func() { logger = previous })
	return rec
}

// The stub takes policies from anyone who can reach it, so every start says
// so: whoever reads the log of a namespace it was installed in is the person
// who has to decide whether that is acceptable there. A start that keeps the
// policies in memory says that too, because the next restart serves nothing.
func TestBuild_ReportsWhatTheRunIs(t *testing.T) {
	// The directory carries a domain from an earlier run, which the start
	// names: a restart that silently served nothing would look the same in
	// the log as one that loaded everything.
	seeded := t.TempDir()
	if err := os.WriteFile(filepath.Join(seeded, scopeFileName(policiesFilePrefix, defaultTenant, "PARITY_A")), []byte(parityAPolicies), 0o644); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	for name, dataDir := range map[string]string{"with a data directory": seeded, "with none": ""} {
		t.Run(name, func(t *testing.T) {
			rec := records(t)
			mux, addr, err := build(dataDir, "18090", defaultTenant, "false")
			if err != nil {
				t.Fatalf("build(%q) = %v", dataDir, err)
			}
			assertServes(t, mux, addr)
			assertReportsTheRun(t, rec, dataDir)
		})
	}
}

// assertServes fails unless build returned routes and the address its port
// makes.
func assertServes(t *testing.T, mux *http.ServeMux, addr string) {
	t.Helper()
	if mux == nil {
		t.Fatal("build returned no routes")
	}
	if addr != "0.0.0.0:18090" {
		t.Errorf("build listens on %q, want 0.0.0.0:18090", addr)
	}
}

// assertReportsTheRun fails unless the start reported that the upload API is
// open, and where the policies are kept or that they are kept nowhere.
func assertReportsTheRun(t *testing.T, rec *reported, dataDir string) {
	t.Helper()
	if !rec.contains("warn", "unauthenticated") {
		t.Errorf("the run reported %v, want a warning that the API is unauthenticated", rec.lines)
	}
	if dataDir == "" {
		if !rec.contains("warn", "persistence disabled") {
			t.Errorf("the run reported %v, want a warning that nothing is persisted", rec.lines)
		}
		return
	}
	if !rec.contains("info", dataDir) {
		t.Errorf("the run reported %v, want the directory the policies are kept in", rec.lines)
	}
	if !rec.contains("info", "PARITY_A") {
		t.Errorf("the run reported %v, want the domain it loaded from that directory", rec.lines)
	}
}

// A data directory the stub cannot write to is a failed start, not a run that
// drops every upload: build names the store and main exits on it.
func TestBuild_RefusesADataDirectoryItCannotWrite(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	records(t)
	dir := filepath.Join(t.TempDir(), "read-only")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	_, _, err := build(dir, "18090", defaultTenant, "false")
	if err == nil {
		t.Fatal("build over an unwritable data directory = nil, want an error")
	}
	if !strings.Contains(err.Error(), "store") {
		t.Errorf("build reported %q, want an error naming the store", err)
	}
}

// The command runs as a child process of this test binary, which calls main
// when AUTHZ_POLICY_ADMIN_TEST_RUN_MAIN is 1. Every child gets a port that a
// socket of this test holds, so a start that gets past the store fails on the
// listener instead of serving.
func TestStart_LogsWhyItFailed(t *testing.T) {
	if os.Getenv("AUTHZ_POLICY_ADMIN_TEST_RUN_MAIN") == "1" {
		main()
		return
	}
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	socket, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	_, port, _ := net.SplitHostPort(socket.Addr().String())

	for _, tt := range []struct {
		name    string
		level   string
		dataDir string
		want    string
	}{
		{"a data directory that is a file at the level fatal", "fatal", file, "store: create data dir " + file + " "},
		{"a data directory that is a file at the level info", "info", file, "store: create data dir " + file + " "},
		{"a port in use at the level fatal", "fatal", "", "listening on 0.0.0.0:" + port + ": "},
		{"a port in use at the level info", "info", "", "listening on 0.0.0.0:" + port + ": "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStart_LogsWhyItFailed$")
			command.Env = append(childEnvironment(), "AUTHZ_POLICY_ADMIN_TEST_RUN_MAIN=1", "LOGGING_LEVEL_ROOT="+tt.level,
				"AUTHZ_POLICY_ADMIN_DATA_DIR="+tt.dataDir, "AUTHZ_POLICY_ADMIN_PORT="+port)
			out, err := command.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Errorf("authz-policy-admin at LOGGING_LEVEL_ROOT=%s ended with %v, want exit status 1", tt.level, err)
			}
			if !strings.Contains(string(out), tt.want) {
				t.Errorf("the output of authz-policy-admin at LOGGING_LEVEL_ROOT=%s lacks %q:\n%s", tt.level, tt.want, out)
			}
		})
	}
}

// loggersAfterInit holds the names of the loggers registered when TestMain
// starts.
var loggersAfterInit []string

// TestMain runs the probe of [TestStart_TheLevelLogStopRaisesStaysRaised] when
// AUTHZ_POLICY_ADMIN_TEST_LEVEL_PROBE is 1, and otherwise records the loggers
// registered when the package's init has returned. Both happen before any test
// and as close to the end of the package's init as a test can get.
func TestMain(m *testing.M) {
	if os.Getenv("AUTHZ_POLICY_ADMIN_TEST_LEVEL_PROBE") == "1" {
		logStop("level probe")
		time.Sleep(100 * time.Millisecond)
		fmt.Printf("level after logStop: %v\n", logger.GetLevel())
		os.Exit(0)
	}
	levels := logging.GetLogLevels()
	// GetLogLevels lists the root level under ROOT beside the loggers.
	delete(levels, "ROOT")
	for name := range levels {
		loggersAfterInit = append(loggersAfterInit, name)
	}
	slices.Sort(loggersAfterInit)
	os.Exit(m.Run())
}

// init creates only the command's own logger, after loadConfig, so any other
// logger registered when init returns was created before loadConfig, by a
// package that the command imports, during that package's initialization.
func TestInit_OnlyTheCommandsLoggerExists(t *testing.T) {
	want := []string{"authz-policy-admin"}
	if !slices.Equal(loggersAfterInit, want) {
		t.Errorf("loggers registered when init returns = %q, want %q; a logger created before loadConfig subscribes "+
			"the platform logger to the init event of configloader, which at LOGGING_LEVEL_ROOT=fatal can then undo "+
			"the level that logStop raises (see loadConfig). Keep the package that creates it out of the imports, or "+
			"keep the level that logStop raises another way; adding its name to want lets the init event undo it again",
			loggersAfterInit, want)
	}
}

// The platform logger sets every logger it knows to the configured level when
// configloader delivers its init event, from a goroutine of configloader. If
// the event is delivered after logStop has raised the level, the logger drops
// the line logStop writes. Each child calls logStop right after the package's
// init and reads the level again 100 ms later. If an init event is still
// pending when init returns, at least one of five children reads fatal in
// nearly every run.
func TestStart_TheLevelLogStopRaisesStaysRaised(t *testing.T) {
	const children = 5
	for child := 1; child <= children; child++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^$")
		command.Env = append(childEnvironment(), "AUTHZ_POLICY_ADMIN_TEST_LEVEL_PROBE=1", "LOGGING_LEVEL_ROOT=fatal")
		out, err := command.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("level probe %d of %d: %v\n%s", child, children, err, out)
		}
		if !strings.Contains(string(out), "level after logStop: error\n") {
			t.Errorf("level probe %d of %d at LOGGING_LEVEL_ROOT=fatal, output:\n%s\nwant the line \"level after logStop: error\"",
				child, children, out)
		}
	}
}

// childEnvironment is the environment of this test process without every
// variable whose name starts with log.level or logging.level once folded as
// configloader folds it, to lower case with dots for underscores. Such a
// variable can set a level the platform logger reads, as LOG_LEVEL does, or
// hide LOGGING_LEVEL_ROOT from it, as LOGGING_LEVEL_ROOT_X does.
func childEnvironment() []string {
	var kept []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		key := strings.ReplaceAll(strings.ToLower(name), "_", ".")
		if strings.HasPrefix(key, "log.level") || strings.HasPrefix(key, "logging.level") {
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}

func TestLogStop_RaisesOnlyTheLevelFatal(t *testing.T) {
	saved := logger.GetLevel()
	t.Cleanup(func() { logger.SetLevel(saved) })
	for _, tt := range []struct {
		name      string
		level     logging.Lvl
		wantLevel logging.Lvl
	}{
		{"fatal is raised to error", logging.LvlCrit, logging.LvlError},
		{"error stays error", logging.LvlError, logging.LvlError},
		{"debug stays debug", logging.LvlDebug, logging.LvlDebug},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logger.SetLevel(tt.level)
			logStop("logStop test line")
			if got := logger.GetLevel(); got != tt.wantLevel {
				t.Errorf("logger level after logStop() at %v = %v, want %v", tt.level, got, tt.wantLevel)
			}
		})
	}
}

// The routes build serves are the stub's own: the export the agent pulls
// answers before anything has been uploaded.
func TestBuild_ServesTheExport(t *testing.T) {
	records(t)
	mux, _, err := build(t.TempDir(), "18090", defaultTenant, "false")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	do(t, mux, http.MethodGet, "/access/v3/config/policySets", "", http.StatusOK)
}

// The chart always sets the port, and `docker run` of this image without one
// has to keep working, so an unset and an empty variable both take the
// fallback.
func TestEnvOr(t *testing.T) {
	const key = "AUTHZ_POLICY_ADMIN_PORT"
	for name, set := range map[string]string{"a value": "19000", "an empty value": ""} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(key, set)
			want := set
			if set == "" {
				want = "18090"
			}
			if got := envOr(key, "18090"); got != want {
				t.Errorf("envOr(%q) = %q with the variable set to %q, want %q", key, got, set, want)
			}
		})
	}
	t.Run("the variable is not set", func(t *testing.T) {
		if got := envOr("AUTHZ_POLICY_ADMIN_PORT_UNSET", "18090"); got != "18090" {
			t.Errorf("envOr on an unset variable = %q, want the fallback 18090", got)
		}
	})
}

// AUTHZ_POLICY_ADMIN_REQUIRE_DECLARED_PIPS reaches the policy upload in every
// spelling the agent accepts for a boolean setting, and any other value stops
// the start with a message that lists those spellings.
func TestBuild_RequiresDeclaredPIPsWhenAsked(t *testing.T) {
	records(t)
	const body = `[{"component":"BILLING","resourceType":"INVOICE","operation":"READ","roles":["R"],` +
		`"condition":"subject.dept == 'x'"}]`
	for value, want := range map[string]int{
		"true": http.StatusBadRequest, "TRUE": http.StatusBadRequest, " yes ": http.StatusBadRequest,
		"on": http.StatusBadRequest, "1": http.StatusBadRequest,
		"false": http.StatusOK, "No": http.StatusOK, "off": http.StatusOK, "0": http.StatusOK,
	} {
		mux, _, err := build("", "18090", defaultTenant, value)
		if err != nil {
			t.Fatalf("build(%q) = %v", value, err)
		}
		if rec := serve(mux, http.MethodPut, policiesPath+"billing", body, ""); rec.Code != want {
			t.Errorf("with %q, PUT of a policy reading an undeclared PIP = %d %s, want %d", value, rec.Code, rec.Body, want)
		}
	}
	for _, value := range []string{"sometimes", "t", "F"} {
		want := fmt.Sprintf("AUTHZ_POLICY_ADMIN_REQUIRE_DECLARED_PIPS %q: expected one of true, false, yes, no, on, off, 1, 0", value)
		if _, _, err := build("", "18090", defaultTenant, value); err == nil || err.Error() != want {
			t.Errorf(`build with %q = %v, want the error %q`, value, err, want)
		}
	}
	const blank = `AUTHZ_POLICY_ADMIN_REQUIRE_DECLARED_PIPS "": expected one of true, false, yes, no, on, off, 1, 0`
	if _, _, err := build("", "18090", defaultTenant, " "); err == nil || err.Error() != blank {
		t.Errorf(`build with the boolean " " = %v, want the error %q`, err, blank)
	}
	if _, _, err := build("", "18090", " ", "false"); err == nil ||
		!strings.Contains(err.Error(), "AUTHZ_POLICY_ADMIN_DEFAULT_TENANT_ID") {
		t.Errorf(`build with the default tenant ID " " = %v, want an error naming AUTHZ_POLICY_ADMIN_DEFAULT_TENANT_ID`, err)
	}
	if _, _, err := build("", "18090", " "+defaultTenant+" ", "false"); err != nil {
		t.Errorf("build with the default tenant ID padded with spaces = %v, want no error", err)
	}
}

// A default tenant ID names data files, so an ID that is not a legal tenant
// stops the start.
func TestBuild_RefusesADefaultTenantIDThatIsNotATenant(t *testing.T) {
	records(t)
	for _, id := range []string{"a/b", ".", "..", strings.Repeat("a", 65)} {
		_, _, err := build("", "18090", id, "false")
		const rule = `expected 1 to 64 ASCII letters, digits, dots, underscores, and dashes, other than "." and ".."`
		if err == nil || !strings.Contains(err.Error(), "AUTHZ_POLICY_ADMIN_DEFAULT_TENANT_ID") ||
			!strings.Contains(err.Error(), rule) {
			t.Errorf("build with the default tenant ID %q = %v, want an error naming the variable and %q", id, err, rule)
		}
	}
	if _, _, err := build("", "18090", strings.Repeat("a", 64), "false"); err != nil {
		t.Errorf("build with a default tenant ID of 64 letters = %v, want no error", err)
	}
}
