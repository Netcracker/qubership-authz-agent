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
)

// reported keeps the level and the text of every line a run wrote.
type reported struct{ lines []string }

func (r *reported) record(level, format string, args ...any) {
	r.lines = append(r.lines, level+": "+fmt.Sprintf(format, args...))
}

func (r *reported) Infof(format string, args ...any)  { r.record("info", format, args...) }
func (r *reported) Warnf(format string, args ...any)  { r.record("warn", format, args...) }
func (r *reported) Errorf(format string, args ...any) { r.record("error", format, args...) }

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
	policies := `[{"component":"SALES","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`
	if err := os.WriteFile(filepath.Join(seeded, "policies-SALES.json"), []byte(policies), 0o644); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	for name, dataDir := range map[string]string{"with a data directory": seeded, "with none": ""} {
		t.Run(name, func(t *testing.T) {
			rec := records(t)
			ports, err := build(dataDir, "18090")
			if err != nil {
				t.Fatalf("build(%q) = %v", dataDir, err)
			}
			assertServes(t, ports)
			assertReportsTheRun(t, rec, dataDir)
		})
	}
}

// assertServes fails unless build returned the public port on the address
// its port makes and the internal port on 8181.
func assertServes(t *testing.T, ports []port) {
	t.Helper()
	var got []string
	for _, p := range ports {
		got = append(got, p.name+" "+p.addr)
	}
	want := []string{"public 0.0.0.0:18090", "internal 0.0.0.0:8181"}
	if !slices.Equal(got, want) {
		t.Errorf("build returned the ports %q, want %q", got, want)
	}
}

// assertReportsTheRun fails unless the start reported that the upload API is
// open, and where the policies are kept or that they are kept nowhere. With a
// data directory it also requires the line naming the domains loaded from it;
// without one it requires that no such line appears.
func assertReportsTheRun(t *testing.T, rec *reported, dataDir string) {
	t.Helper()
	if !rec.contains("warn", "unauthenticated") {
		t.Errorf("the run reported %v, want a warning that the API is unauthenticated", rec.lines)
	}
	if dataDir == "" {
		if !rec.contains("warn", "persistence disabled") {
			t.Errorf("the run reported %v, want a warning that nothing is persisted", rec.lines)
		}
		if rec.contains("info", "domains with uploads") {
			t.Errorf("the run reported %v, want no domains from an empty store", rec.lines)
		}
		return
	}
	if !rec.contains("info", dataDir) {
		t.Errorf("the run reported %v, want the directory the policies are kept in", rec.lines)
	}
	if !rec.contains("info", "domains with uploads: [SALES]") {
		t.Errorf("the run reported %v, want the domains it loaded from that directory", rec.lines)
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

	_, err := build(dir, "18090")
	if err == nil {
		t.Fatal("build over an unwritable data directory = nil, want an error")
	}
	if !strings.Contains(err.Error(), "store under AUTHZ_POLICY_ADMIN_DATA_DIR") {
		t.Errorf("build reported %q, want an error naming the store and AUTHZ_POLICY_ADMIN_DATA_DIR", err)
	}
}

// TestMain runs main instead of the tests when POLICY_ADMIN_TEST_RUN_MAIN is
// 1, which is how [runMain] starts the command as a child process.
func TestMain(m *testing.M) {
	if os.Getenv("POLICY_ADMIN_TEST_RUN_MAIN") == "1" {
		main()
	}
	os.Exit(m.Run())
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
// ends, so a start that gets past the store fails on the listener instead of
// serving.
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

// The platform logger writes to stdout, so stderr holds only what logStop
// writes.
func TestStart_WritesOneLineThatSaysWhyItStopped(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	port := heldPort(t)
	for _, tt := range []struct {
		name string
		env  []string
		want string
	}{
		{"a port that is not a number", []string{"AUTHZ_POLICY_ADMIN_PORT=http"}, "AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535"},
		{"a data directory that is a file", []string{"AUTHZ_POLICY_ADMIN_PORT=" + port, "AUTHZ_POLICY_ADMIN_DATA_DIR=" + file}, "store under AUTHZ_POLICY_ADMIN_DATA_DIR: create data dir " + file + " "},
		{"a port in use", []string{"AUTHZ_POLICY_ADMIN_PORT=" + port}, "listening on 0.0.0.0:" + port + ": "},
		{"two refused variables", []string{"AUTHZ_POLICY_ADMIN_PORT=http", "AUTHZ_POLICY_ADMIN_DATADIR=x"},
			"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535 other than 8181, which the internal port takes; " +
				"AUTHZ_POLICY_ADMIN_DATADIR is not a variable of authz-policy-admin"},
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

// Every start warns that the upload API is unauthenticated, so the warning
// shows whether LOG_LEVEL reached the logger.
func TestStart_LogLevelSetsTheLevelOfTheLog(t *testing.T) {
	port := heldPort(t)
	for _, tt := range []struct {
		level string
		want  bool
	}{
		{"warn", true},
		{"error", false},
	} {
		t.Run(tt.level, func(t *testing.T) {
			stdout, _, _ := runMain(t, "AUTHZ_POLICY_ADMIN_PORT="+port, "LOG_LEVEL="+tt.level)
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
// with AUTHZ_POLICY_ADMIN_, and every name that begins with log.level or
// logging.level once folded as configloader folds it, to lower case with dots
// for underscores.
func childEnvironment() []string {
	var kept []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		key := strings.ReplaceAll(strings.ToLower(name), "_", ".")
		if strings.HasPrefix(strings.ToUpper(name), "AUTHZ_POLICY_ADMIN_") ||
			strings.HasPrefix(key, "log.level") || strings.HasPrefix(key, "logging.level") {
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}

// The routes build serves are the stub's own: the export the agent pulls
// answers before anything has been uploaded.
func TestBuild_ServesTheExport(t *testing.T) {
	records(t)
	ports, err := build(t.TempDir(), "18090")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if rec := request(ports[0], http.MethodGet, "/access/v3/config/policySets"); rec.Code != http.StatusOK {
		t.Errorf("GET /access/v3/config/policySets = %d, want 200", rec.Code)
	}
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

// A start that cannot bind one of its ports releases the ports it bound
// before it, so a restart of the process can bind them again.
func TestServe_RefusesAPortInUseAndReleasesTheOthers(t *testing.T) {
	first, second := freeAddress(t), freeAddress(t)
	held := "0.0.0.0:" + heldPort(t)
	err := serve([]port{{name: "first", addr: first}, {name: "second", addr: second}, {name: "third", addr: held}})
	if err == nil || !strings.Contains(err.Error(), "listening on "+held+": ") {
		t.Fatalf("serve with %s in use = %v, want an error naming %s", held, err, held)
	}
	for _, addr := range []string{first, second} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Errorf("listen on %s after serve returned: %v, want the port released", addr, err)
			continue
		}
		_ = l.Close()
	}
}

// serve keeps every port it bound serving its own routes. The ports keep
// serving until the test binary exits.
func TestServe_ServesEveryPort(t *testing.T) {
	records(t)
	ports, err := build("", "18090")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	ports[0].addr, ports[1].addr = freeAddress(t), freeAddress(t)
	returned := make(chan error, 1)
	go func() { returned <- serve(ports) }()

	for _, probe := range []string{"http://" + ports[0].addr + "/authz-policy-admin/hash", "http://" + ports[1].addr + "/ready"} {
		status, err := getWithin(probe, 5*time.Second)
		if err != nil || status != http.StatusOK {
			t.Errorf("GET %s = %d, %v, want 200", probe, status, err)
		}
	}
	select {
	case err := <-returned:
		t.Errorf("serve returned %v while its ports were serving, want it to keep serving", err)
	default:
	}
}

// getWithin repeats GET url until it gets a response or timeout passes, and
// returns the status of the response or the last error.
func getWithin(url string, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			return resp.StatusCode, nil
		}
		if time.Now().After(deadline) {
			return 0, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}
