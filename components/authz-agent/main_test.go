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
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/netcracker/qubership-core-lib-go/v3/logging"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/valyala/fasthttp"

	"authz-agent/components/authz-agent/internal/m2m"
	"authz-agent/components/authz-agent/internal/pull"
	"authz-agent/components/authz-agent/internal/server"
	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/token/tokentest"
	"authz-agent/internal/token/verify"
)

type quiet struct{}

func (quiet) Debugf(string, ...any) {}
func (quiet) Infof(string, ...any)  {}
func (quiet) Warnf(string, ...any)  {}

// TestNewPuller_ReturnsWhileTheTokenSourceRunsUntilCtxEnds: the token source
// is observed through Bearer(). While ctx lasts, a change of the
// file reaches it within one WatchInterval; a change made after ctx ended
// does not.
func TestNewPuller_ReturnsWhileTheTokenSourceRunsUntilCtxEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "token")
		writeToken(t, file, "first")
		cfg := config{M2M: m2m.Config{Origin: m2m.FromFile, TokenFile: file, WatchInterval: time.Second}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		tokens := m2m.New(cfg.M2M, logger)
		returned := make(chan struct{})
		go func() {
			newPuller(ctx, cfg.Pull, tokens)
			close(returned)
		}()
		synctest.Wait()
		select {
		case <-returned:
		default:
			t.Fatal("newPuller has not returned with the token source running")
		}
		if got, _ := tokens.Bearer(); got != "first" {
			t.Errorf("Bearer() after newPuller = %q, want %q", got, "first")
		}

		writeToken(t, file, "second")
		time.Sleep(time.Second)
		synctest.Wait()
		if got, _ := tokens.Bearer(); got != "second" {
			t.Errorf("Bearer() one interval after the file changed = %q, want %q", got, "second")
		}

		cancel()
		synctest.Wait()
		writeToken(t, file, "third")
		time.Sleep(time.Second)
		synctest.Wait()
		if got, _ := tokens.Bearer(); got != "second" {
			t.Errorf("Bearer() one interval after ctx ended and the file changed = %q, want %q", got, "second")
		}
	})
}

// TestNewPuller_FetchesWithTheTokenFromTheFile: the first pull of
// [pull.Puller.Run] waits up to 15 seconds for the source's first token, so
// the test needs no wait of its own. The 20 seconds the test allows outlast
// that wait, so a puller whose source never delivers a token fails on the
// Authorization header rather than on the time limit.
func TestNewPuller_FetchesWithTheTokenFromTheFile(t *testing.T) {
	authorization := make(chan string, 1)
	policySource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/access/v3/config/policySets" {
			select {
			case authorization <- r.Header.Get("Authorization"):
			default:
			}
		}
		_, _ = w.Write([]byte("[]"))
	}))
	defer policySource.Close()
	file := filepath.Join(t.TempDir(), "token")
	writeToken(t, file, "agent-token")
	cfg := config{
		Pull: pull.Config{SourceURL: policySource.URL, Interval: time.Hour},
		M2M:  m2m.Config{Origin: m2m.FromFile, TokenFile: file},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	puller := newPuller(ctx, cfg.Pull, m2m.New(cfg.M2M, logger))
	go puller.Run(ctx)
	select {
	case got := <-authorization:
		if got != "Bearer agent-token" {
			t.Errorf("Authorization of the policy sets request = %q, want %q", got, "Bearer agent-token")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no request for the policy sets reached the policy source within 20 seconds")
	}
}

// writeToken writes token to file, replacing what the file held.
func writeToken(t *testing.T, file, token string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
}

// runAsAgent runs the agent and ends the process where this process is the
// child of a test. TEST_PROVIDERS_DIR, which [childOf] sets, is then the
// provider directory of the agent.
func runAsAgent() {
	if dir := os.Getenv("TEST_PROVIDERS_DIR"); dir != "" {
		os.Exit(run(os.Environ(), m2m.DefaultTokenFile, dir))
	}
}

// childOf is the environment of a child process that runs the agent through
// [runAsAgent], with a provider whose keys nothing serves and with free listen
// addresses. The caller adds what lets the agent choose a token.
func childOf(t *testing.T) []string {
	t.Helper()
	providers := filepath.Dir(writeFile(t, "identity-provider.json", `{"providers": {"identity-provider": {"type": "single",
		"issuer": "http://127.0.0.1:1", "jwksUri": "http://127.0.0.1:1/jwks", "audience": {"mode": "ignore"}}}}`))
	return append(childEnvironment(), "TEST_PROVIDERS_DIR="+providers, "AUTHZ_HTTP_ADDR=127.0.0.1:0",
		"AUTHZ_PUBLIC_ADDR=127.0.0.1:0")
}

func TestStart_StopsAndNamesTheFault(t *testing.T) {
	runAsAgent()
	busy := busyAddress(t)
	for _, tt := range []struct {
		name  string
		env   []string
		level string
		want  string
	}{
		{"an invalid value at the default log level", []string{"AUTHZ_PAP_CLIENT_PULL_INTERVAL=2s"}, "",
			`configuration: AUTHZ_PAP_CLIENT_PULL_INTERVAL="2s": expected an integer number of seconds from 0 to 9223372036`},
		{"an invalid value at the log level fatal", []string{"AUTHZ_PAP_CLIENT_PULL_INTERVAL=2s"}, "fatal",
			`configuration: AUTHZ_PAP_CLIENT_PULL_INTERVAL="2s": expected an integer number of seconds from 0 to 9223372036`},
		{"a setting in lower case", []string{"authz_pap_client_pull_interval=2s"}, "",
			`configuration: authz_pap_client_pull_interval is set, but the agent has no setting of this name: expected AUTHZ_PAP_CLIENT_PULL_INTERVAL`},
		{"a setting in lower case at the log level fatal", []string{"authz_pap_client_pull_interval=2s"}, "fatal",
			`configuration: authz_pap_client_pull_interval is set, but the agent has no setting of this name: expected AUTHZ_PAP_CLIENT_PULL_INTERVAL`},
		{"a public address in use at the default log level", []string{"AUTHZ_PUBLIC_ADDR=" + busy}, "",
			`public listener on AUTHZ_PUBLIC_ADDR="` + busy + `": `},
		{"a public address in use at the log level fatal", []string{"AUTHZ_PUBLIC_ADDR=" + busy}, "fatal",
			`public listener on AUTHZ_PUBLIC_ADDR="` + busy + `": `},
		{"a provider directory without a provider at the log level fatal", []string{"TEST_PROVIDERS_DIR=" + t.TempDir()}, "fatal",
			"trusted providers: provider directory "},
		{"an internal address in use at the log level fatal", []string{"AUTHZ_HTTP_ADDR=" + busy}, "fatal",
			`internal listener on AUTHZ_HTTP_ADDR="` + busy + `": `},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			agent := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStart_StopsAndNamesTheFault$")
			agent.Env = append(childOf(t), "LOG_LEVEL="+tt.level)
			agent.Env = append(agent.Env, tt.env...)
			agent.Env = append(agent.Env, environ(clientCredentials(t))...)
			out, err := agent.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Errorf("the agent with %v ended with %v, want exit status 1", tt.env, err)
			}
			if !strings.Contains(string(out), tt.want) {
				t.Errorf("the agent's output lacks %q:\n%s", tt.want, out)
			}
		})
	}
}

// The agent runs with a token endpoint that issues the token client-credentials-token. A test
// on the host cannot write the agent's token file without root, so the modes
// that send its content run end to end elsewhere or nowhere: k8s only in the
// SVT stand, whose workflow runs when someone starts it by hand, and hybrid
// with the file present nowhere. The tests of loadConfig cover the choice of
// the file, and those of package m2m its reads.
func TestStart_SendsTheClientCredentialsTokenOnThePolicyPull(t *testing.T) {
	runAsAgent()
	for _, mode := range []string{"legacy", "hybrid"} {
		t.Run(mode, func(t *testing.T) {
			authorization, output := runAgent(t, "^TestStart_SendsTheClientCredentialsTokenOnThePolicyPull$", "M2M_AUTH_MODE="+mode)
			if want := "Bearer client-credentials-token"; authorization != want {
				t.Errorf("Authorization of the policy pull with M2M_AUTH_MODE=%s = %q, want %q; the agent's output:\n%s",
					mode, authorization, want, output)
			}
		})
	}
}

// In hybrid nothing in the deployment shows which token the agent sends, so
// the agent logs its choice once at the start.
func TestStart_LogsTheTokenThatHybridChooses(t *testing.T) {
	runAsAgent()
	_, output := runAgent(t, "^TestStart_LogsTheTokenThatHybridChooses$", "M2M_AUTH_MODE=hybrid")
	want := "M2M_AUTH_MODE is hybrid and no file is present at /var/run/secrets/tokens/netcracker/token, " +
		"so the agent sends its client credentials token from "
	if !strings.Contains(output, want) {
		t.Errorf("the agent's output with M2M_AUTH_MODE=hybrid lacks %q:\n%s", want, output)
	}
}

// runAgent runs the agent in a child process of the test that run names, with env
// added to its environment, free listen addresses, a policy source that
// records Authorization, and the client credentials of a token endpoint that
// issues client-credentials-token. It stops the child at the first request for
// the policy sets, or after 20 seconds, and returns the Authorization of that
// request, "" where none arrived, and the child's output. A file at the agent's
// token file would make hybrid send its content, so runAgent skips the test
// where one is present.
func runAgent(t *testing.T, run string, env ...string) (authorization, output string) {
	t.Helper()
	if present, _ := m2m.Present(m2m.DefaultTokenFile); present {
		t.Skipf("%s is present on this host, so the agent would read it", m2m.DefaultTokenFile)
	}
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"client-credentials-token","expires_in":300}`))
	}))
	defer idp.Close()
	pulled := make(chan string, 1)
	policySource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/access/v3/config/policySets" {
			select {
			case pulled <- r.Header.Get("Authorization"):
			default:
			}
		}
		_, _ = w.Write([]byte("[]"))
	}))
	defer policySource.Close()
	credentials := clientCredentials(t)
	credentials["AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL"] = idp.URL

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := exec.CommandContext(ctx, os.Args[0], "-test.run="+run)
	agent.Env = append(childOf(t), "AUTHZ_PAP_CLIENT_SOURCE_URL="+policySource.URL)
	agent.Env = append(agent.Env, env...)
	agent.Env = append(agent.Env, environ(credentials)...)
	var out bytes.Buffer
	agent.Stdout, agent.Stderr = &out, &out
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case authorization = <-pulled:
	case <-time.After(20 * time.Second):
	}
	cancel()
	_ = agent.Wait()
	return authorization, out.String()
}

// childEnvironment is the environment of this test process without the
// variables that the agent or the platform logger can read: every variable
// whose name starts with authz., log.level, or logging.level once folded as
// configloader folds it, to lower case with dots for underscores, and
// M2M_AUTH_MODE and POD_NAMESPACE in any case.
func childEnvironment() []string {
	var kept []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		key := strings.ReplaceAll(strings.ToLower(name), "_", ".")
		if strings.HasPrefix(key, "authz.") || strings.HasPrefix(key, "log.level") || strings.HasPrefix(key, "logging.level") ||
			key == "m2m.auth.mode" || key == "pod.namespace" {
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}

func runLogStopChild(t *testing.T, testName string, env ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+testName+"$")
	child.Env = append(childEnvironment(), env...)
	var stdout, stderr bytes.Buffer
	child.Stdout = &stdout
	child.Stderr = &stderr
	if err := child.Run(); err != nil {
		t.Fatalf("%s child (%s) failed: %v\nstdout:\n%s\nstderr:\n%s",
			testName, strings.Join(env, " "), err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

// Each level case runs in a child process whose LOG_LEVEL matches the level
// under test, so the asynchronous reset of configloader.Init writes the same
// level instead of racing with SetLevel. Calling logStop twice catches a level
// change even if the single init event arrives between the first call and its
// check.
func TestLogStop_LeavesTheLoggerLevelUnchanged(t *testing.T) {
	levels := map[string]logging.Lvl{
		"fatal": logging.LvlCrit,
		"error": logging.LvlError,
		"debug": logging.LvlDebug,
	}
	if levelName := os.Getenv("TEST_LOG_STOP_LEVEL"); levelName != "" {
		want, ok := levels[levelName]
		if !ok {
			t.Fatalf("unknown TEST_LOG_STOP_LEVEL %q", levelName)
		}
		for call := 1; call <= 2; call++ {
			logStop("logStop test line")
			if got := logging.GetLogger("authz-agent").GetLevel(); got != want {
				t.Errorf("logger level after logStop() call %d at LOG_LEVEL=%s = %v, want %v",
					call, levelName, got, want)
			}
		}
		return
	}
	for _, levelName := range []string{"fatal", "error", "debug"} {
		t.Run(levelName+" stays "+levelName, func(t *testing.T) {
			runLogStopChild(t, "TestLogStop_LeavesTheLoggerLevelUnchanged",
				"TEST_LOG_STOP_LEVEL="+levelName, "LOG_LEVEL="+levelName)
		})
	}
}

func TestLogStop_WritesTheLineOfTheLogger(t *testing.T) {
	if os.Getenv("TEST_LOG_STOP_FORMAT") == "1" {
		logStop("format %s", "probe")
		logging.GetLogger("authz-agent").Errorf("format %s", "probe")
		return
	}
	out := runLogStopChild(t, "TestLogStop_WritesTheLineOfTheLogger",
		"TEST_LOG_STOP_FORMAT=1", "LOG_LEVEL=error")
	var lines []string
	for line := range strings.SplitSeq(out, "\n") {
		if _, rest, ok := strings.Cut(line, "] "); ok && strings.HasSuffix(line, "format probe") {
			lines = append(lines, rest)
		}
	}
	if len(lines) != 2 {
		t.Fatalf("log lines matching \"format probe\" = %q, want 2 (logStop and logger.Errorf)\nstdout:\n%s", lines, out)
	}
	if lines[0] != lines[1] {
		t.Errorf("logStop line without the time = %q, want logger.Errorf line %q", lines[0], lines[1])
	}
}

// The goroutine of configloader.Init resets every registered logger to the
// configured level asynchronously. Calling logStop at LOG_LEVEL=fatal while
// another goroutine keeps resetting logger to fatal reproduces that window:
// every call must still write a platform-formatted ERROR line.
func TestLogStop_WritesEveryLineWhileLoggerResetsToFatal(t *testing.T) {
	const calls = 5000
	if os.Getenv("TEST_LOG_STOP_RESET_PROBE") == "1" {
		logging.GetLogger("authz-agent").SetLevel(logging.LvlCrit)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					logging.GetLogger("authz-agent").SetLevel(logging.LvlCrit)
				}
			}
		}()
		for range calls {
			logStop("reset probe %s", "line")
		}
		close(stop)
		wg.Wait()
		return
	}
	out := runLogStopChild(t, "TestLogStop_WritesEveryLineWhileLoggerResetsToFatal",
		"TEST_LOG_STOP_RESET_PROBE=1", "LOG_LEVEL=fatal")
	const wantSuffix = "] [ERROR] [request_id=-] [tenant_id=-] [thread=-] [class=authz-agent] [x_channel_request_id=-] reset probe line"
	var matched int
	for line := range strings.SplitSeq(out, "\n") {
		if !strings.HasSuffix(line, wantSuffix) {
			continue
		}
		ts, ok := strings.CutPrefix(strings.TrimSuffix(line, wantSuffix), "[")
		if !ok {
			t.Errorf("logStop line %q lacks leading '['", line)
			continue
		}
		if _, err := time.Parse(logging.TimeFormat, ts); err != nil {
			t.Errorf("logStop line %q has timestamp %q that does not match %q: %v", line, ts, logging.TimeFormat, err)
			continue
		}
		matched++
	}
	if matched != calls {
		t.Errorf("platform-formatted ERROR lines written by %d logStop calls during concurrent resets to fatal = %d, want %d",
			calls, matched, calls)
	}
}

// TestServeUntilShutdown_WaitsForARequestInItsHandler: the shutdown gives a
// handler still running ten seconds to return, the time ADR-0101 R31 sets, so
// a rolling restart does not cut off a check that waits for slow PIPs.
func TestServeUntilShutdown_WaitsForARequestInItsHandler(t *testing.T) {
	t.Parallel()
	var finished atomic.Bool
	handling := make(chan struct{})
	app := fiber.New()
	app.Get("/slow", func(c *fiber.Ctx) error {
		close(handling)
		// Still in the handler when the shutdown starts, as a check that
		// waits for four PIP calls in turn would be.
		time.Sleep(7 * time.Second)
		finished.Store(true)
		return c.SendString("ok")
	})
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- serveUntilShutdown(ctx, cancel, []surface{{"public", app, socket}}) }()
	requested := make(chan struct{})
	go func() {
		defer close(requested)
		resp, err := http.Get("http://" + socket.Addr().String() + "/slow")
		if err != nil {
			t.Errorf("GET /slow: %v", err)
			return
		}
		_ = resp.Body.Close()
	}()

	<-handling
	cancel()
	select {
	case failed := <-done:
		if failed {
			t.Error("serveUntilShutdown() = true, want the shutdown rather than a failed surface")
		}
		if !finished.Load() {
			t.Error("serveUntilShutdown returned with the request still in its handler")
		}
	case <-time.After(13 * time.Second):
		t.Fatal("serveUntilShutdown has not returned thirteen seconds after the shutdown")
	}
	<-requested
}

// The surfaces share the ten seconds: one that waits for its own ten after the
// other's would keep the process for twenty.
func TestServeUntilShutdown_ReturnsAfterTenSecondsWithARequestHangingOnEachSurface(t *testing.T) {
	t.Parallel()
	hanging := serveHanging(t)
	hanging.shutdown()
	select {
	case <-hanging.done:
	case <-time.After(13 * time.Second):
		t.Fatal("serveUntilShutdown has not returned thirteen seconds after the shutdown")
	}
}

// Each surface stops accepting connections while the requests of both are
// still in their handlers: one that closes only after the other has drained
// keeps accepting requests for as long as the other's last one takes.
func TestServeUntilShutdown_ClosesBothSurfacesWithARequestHangingOnEach(t *testing.T) {
	t.Parallel()
	hanging := serveHanging(t)
	hanging.shutdown()
	// well inside shutdownTimeout, which ends the drain of the hanging requests
	deadline := time.Now().Add(5 * time.Second)
	for _, address := range hanging.addresses {
		for {
			conn, err := net.DialTimeout("tcp", address, time.Second)
			if err != nil {
				break
			}
			_ = conn.Close()
			if time.Now().After(deadline) {
				t.Fatalf("%s still accepts connections five seconds after the shutdown", address)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// hangingServer is serveUntilShutdown over a public and an internal surface,
// each with a request held in its handler until the test ends.
type hangingServer struct {
	// addresses are those of the public and the internal surface.
	addresses []string
	// shutdown ends the context serveUntilShutdown runs under.
	shutdown context.CancelFunc
	// done receives what serveUntilShutdown returns.
	done <-chan bool
}

// serveHanging starts a [hangingServer] and returns once both requests are in
// their handlers.
func serveHanging(t *testing.T) hangingServer {
	t.Helper()
	release := make(chan struct{})
	var handling sync.WaitGroup
	var surfaces []surface
	var addresses []string
	for _, name := range []string{"public", "internal"} {
		app := fiber.New()
		handling.Add(1)
		app.Get("/stuck", func(c *fiber.Ctx) error {
			handling.Done()
			<-release
			return nil
		})
		socket, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		surfaces = append(surfaces, surface{name, app, socket})
		addresses = append(addresses, socket.Addr().String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- serveUntilShutdown(ctx, cancel, surfaces) }()
	var requests sync.WaitGroup
	for _, address := range addresses {
		requests.Go(func() {
			if resp, err := http.Get("http://" + address + "/stuck"); err == nil {
				_ = resp.Body.Close()
			}
		})
	}
	// the handlers return and the clients finish
	t.Cleanup(func() {
		close(release)
		requests.Wait()
	})

	handling.Wait()
	return hangingServer{addresses: addresses, shutdown: cancel, done: done}
}

// freeAddress returns a loopback address that no socket holds when it
// returns.
func freeAddress(t *testing.T) string {
	t.Helper()
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := socket.Addr().String()
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

// busyAddress returns a loopback address that a socket holds until the test
// ends.
func busyAddress(t *testing.T) string {
	t.Helper()
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	return socket.Addr().String()
}

// TestServe_FailsOnAnAddressInUse: an address already in use fails the start
// before either surface serves, whichever surface it belongs to, and the
// other address is free again afterwards.
func TestServe_FailsOnAnAddressInUse(t *testing.T) {
	for _, tc := range []struct {
		name       string
		publicBusy bool
	}{
		{"the public address is in use", true},
		{"the internal address is in use", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config{PublicAddr: freeAddress(t), Addr: busyAddress(t)}
			other := cfg.PublicAddr
			if tc.publicBusy {
				cfg.PublicAddr, cfg.Addr = cfg.Addr, cfg.PublicAddr
				other = cfg.Addr
			}
			// A serve that went on to serve would return only at the
			// deadline, and report the shutdown rather than the failure.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if !serve(ctx, cancel, cfg, fiber.New(), fiber.New()) {
				t.Errorf("serve(public %s, internal %s) = false, want the failed start", cfg.PublicAddr, cfg.Addr)
			}
			socket, err := net.Listen("tcp", other)
			if err != nil {
				t.Fatalf("binding %s after the failed start: %v, want the address free", other, err)
			}
			_ = socket.Close()
		})
	}
}

// TestServe_ServesBothSurfacesUntilShutdown: each app answers on the address
// of its own surface, and the end of ctx is a shutdown, not a failure.
func TestServe_ServesBothSurfacesUntilShutdown(t *testing.T) {
	apps := map[string]*fiber.App{"public": fiber.New(), "internal": fiber.New()}
	for name, app := range apps {
		app.Get("/surface", func(c *fiber.Ctx) error { return c.SendString(name) })
	}
	cfg := config{PublicAddr: freeAddress(t), Addr: freeAddress(t)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan bool, 1)
	go func() {
		done <- serve(ctx, cancel, cfg, apps["public"], apps["internal"])
	}()

	for name, address := range map[string]string{"public": cfg.PublicAddr, "internal": cfg.Addr} {
		if got := waitForBody(t, "http://"+address+"/surface"); got != name {
			t.Errorf("GET http://%s/surface = %q, want %q", address, got, name)
		}
	}
	cancel()
	select {
	case failed := <-done:
		if failed {
			t.Error("serve() = true, want the shutdown rather than a failed surface")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve has not returned ten seconds after the shutdown")
	}
}

// waitForBody polls url until it answers 200 and returns the body. It fails
// the test with the last error when five seconds pass without an answer.
func waitForBody(t *testing.T, url string) string {
	t.Helper()
	var last error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		resp, err := http.Get(url)
		if err != nil {
			last = err
			continue
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err == nil && resp.StatusCode == http.StatusOK {
			return string(body)
		}
		last = fmt.Errorf("status %d, read error %v", resp.StatusCode, err)
	}
	t.Fatalf("GET %s did not answer 200 within five seconds; last: %v", url, last)
	return ""
}

// recordingRegisterer keeps the collectors registered on it.
type recordingRegisterer struct {
	collectors []prometheus.Collector
}

func (r *recordingRegisterer) Register(c prometheus.Collector) error {
	r.collectors = append(r.collectors, c)
	return nil
}

func (r *recordingRegisterer) MustRegister(cs ...prometheus.Collector) {
	r.collectors = append(r.collectors, cs...)
}

func (r *recordingRegisterer) Unregister(prometheus.Collector) bool { return false }

// The metrics the README promises on /prometheus are registered by the
// wiring main runs, not only defined by their packages.
func TestRegisterMetrics_RegistersEveryFamilyTheREADMENames(t *testing.T) {
	reg := &recordingRegisterer{}
	srv := server.Register(fiber.New(), server.Options{Log: logger})
	registerMetrics(reg, snapshot.New(snapshot.Config{}, nil, quiet{}), pull.New(pull.Config{}, nil, quiet{}),
		regobuiltins.NewPIPLog(quiet{}), srv)

	descs := make(chan *prometheus.Desc, 64)
	for _, c := range reg.collectors {
		c.Describe(descs)
	}
	close(descs)
	var got []string
	for d := range descs {
		// a Desc shows its name only in its String form: Desc{fqName: "x", ...}
		_, rest, _ := strings.Cut(d.String(), `fqName: "`)
		name, _, _ := strings.Cut(rest, `"`)
		got = append(got, name)
	}
	slices.Sort(got)
	want := []string{
		"authz_agent_filters_refused_total",
		"authz_agent_handler_panics_total",
		"authz_agent_pip_answers_refused_total",
		"authz_agent_pip_calls_total",
		"authz_agent_pip_redirects_total",
		"authz_agent_policy_last_successful_pull_timestamp_seconds",
		"authz_agent_policy_tenants",
		"authz_agent_policy_tenants_failing",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("registered families = %q, want %q", got, want)
	}
}

// A request to either port with a body of 4 MiB reaches its handler, and one
// byte more gets 413.
func TestBothPortsAnswerABodyOverMaxRequestBodyWith413(t *testing.T) {
	for name, newServer := range ports {
		for _, tc := range []struct {
			size int
			want int
		}{{maxRequestBody, http.StatusOK}, {maxRequestBody + 1, http.StatusRequestEntityTooLarge}} {
			t.Run(fmt.Sprintf("%s, %d bytes", name, tc.size), func(t *testing.T) {
				app := newPort(t, newServer)
				app.Post("/echo", func(c *fiber.Ctx) error { return c.SendString(fmt.Sprint(len(c.Body()))) })
				socket, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				go func() { _ = app.Listener(socket) }()
				t.Cleanup(func() { _ = app.Shutdown() })
				conn, err := net.Dial("tcp", socket.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				// the server may answer 413 and close before it reads the
				// body, so the body is written apart from the answer read
				go func() {
					_, _ = fmt.Fprintf(conn, "POST /echo HTTP/1.1\r\nHost: agent\r\nContent-Length: %d\r\n\r\n%s",
						tc.size, strings.Repeat("a", tc.size))
				}()
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = resp.Body.Close() })
				if resp.StatusCode != tc.want {
					t.Errorf("status of a body of %d bytes = %d, want %d", tc.size, resp.StatusCode, tc.want)
				}
			})
		}
	}
}

// ports holds the functions that make the servers of the two ports in
// production.
var ports = map[string]func() (*fiber.App, error){"internal": newInternalServer, "public": newPublicServer}

// newPort returns the server that newServer makes. The internal one registers
// its request metrics on a registry of its own, since the default one takes
// them once per process.
func newPort(t *testing.T, newServer func() (*fiber.App, error)) *fiber.App {
	t.Helper()
	registerer := prometheus.DefaultRegisterer
	prometheus.DefaultRegisterer = prometheus.NewRegistry()
	defer func() { prometheus.DefaultRegisterer = registerer }()
	app, err := newServer()
	if err != nil {
		t.Fatal(err)
	}
	return app
}

// Metrics that the registry already holds stand for any fault of the server
// library while it builds the server.
func TestNewInternalServer_ReturnsTheErrorOfARegistryThatRefusesItsMetrics(t *testing.T) {
	registerer := prometheus.DefaultRegisterer
	prometheus.DefaultRegisterer = prometheus.NewRegistry()
	defer func() { prometheus.DefaultRegisterer = registerer }()
	if _, err := newInternalServer(); err != nil {
		t.Fatal(err)
	}
	app, err := newInternalServer()
	var registered prometheus.AlreadyRegisteredError
	if app != nil || !errors.As(err, &registered) {
		t.Errorf("newInternalServer() = %v, %v, want no server and an AlreadyRegisteredError", app, err)
	}
}

// connectToPort opens an in-memory connection to a server of newServer, served
// as one a client opened over TCP, and returns the client's end and a channel
// that is closed once the server is done with the connection. The client's
// reads and writes fail after an hour, so a server that never ends a wait
// fails the test rather than blocking it. Call it in a synctest bubble, after
// [startServerClocks].
func connectToPort(t *testing.T, newServer func() (*fiber.App, error), handler fiber.Handler) (net.Conn, <-chan struct{}) {
	t.Helper()
	app := newPort(t, newServer)
	app.All("/", handler)
	app.Handler() // completes the routes, as Listener does
	client, conn := net.Pipe()
	if err := client.SetDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = app.Server().ServeConn(conn)
	}()
	t.Cleanup(func() {
		_ = client.Close()
		<-closed
	})
	return client, closed
}

// startServerClocks has fiber and fasthttp start the goroutines that keep
// their clocks, which never end and so cannot start in a synctest bubble.
func startServerClocks(t *testing.T) {
	t.Helper()
	resp, err := fiber.New().Test(httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

// waitForClose returns once closed is closed, and fails the test where that
// takes over an hour.
func waitForClose(t *testing.T, closed <-chan struct{}) {
	t.Helper()
	select {
	case <-closed:
	case <-time.After(time.Hour):
		t.Fatal("the server still holds the connection after an hour")
	}
}

// send writes text to conn in full.
func send(t *testing.T, conn net.Conn, text string) {
	t.Helper()
	if _, err := io.WriteString(conn, text); err != nil {
		t.Fatalf("send %q: %v", text, err)
	}
}

// receive reads one answer from r and returns its status and its body.
func receive(t *testing.T, r *bufio.Reader) (int, string) {
	t.Helper()
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the body of the answer: %v", err)
	}
	return resp.StatusCode, string(body)
}

func answerOK(c *fiber.Ctx) error { return c.SendString("ok") }

func TestBothPortsAnswerARequestThatStopsArrivingWith408AfterFiveSeconds(t *testing.T) {
	startServerClocks(t)
	for port, newServer := range ports {
		for _, tc := range []struct {
			name string
			send func(t *testing.T, conn net.Conn)
		}{
			{"nothing sent", func(*testing.T, net.Conn) {}},
			{"part of the headers", func(t *testing.T, conn net.Conn) {
				send(t, conn, "POST / HTTP/1.1\r\nHost: agent\r\n")
			}},
			{"the headers of a 4 MiB body", func(t *testing.T, conn net.Conn) {
				send(t, conn, "POST / HTTP/1.1\r\nHost: agent\r\nContent-Length: 4194304\r\n\r\n")
			}},
			{"a byte of the body each second", func(t *testing.T, conn net.Conn) {
				send(t, conn, "POST / HTTP/1.1\r\nHost: agent\r\nContent-Length: 4194304\r\n\r\n")
				// the last byte is on its way half a second before the limit
				time.Sleep(500 * time.Millisecond)
				for range 4 {
					send(t, conn, "a")
					time.Sleep(time.Second)
				}
				send(t, conn, "a")
			}},
		} {
			t.Run(port+", "+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					start := time.Now()
					conn, closed := connectToPort(t, newServer, answerOK)
					tc.send(t, conn)
					status, body := receive(t, bufio.NewReader(conn))
					if status != http.StatusRequestTimeout || body != "Request Timeout" {
						t.Errorf("answer = %d %q, want 408 \"Request Timeout\"", status, body)
					}
					waitForClose(t, closed)
					if got := time.Since(start); got != 5*time.Second {
						t.Errorf("connection closed after %s, want 5s", got)
					}
				})
			})
		}
	}
}

// The client reads its first answer as late as it may, and the second request
// begins just before the idle time ends.
func TestASecondRequestGetsItsAnswerAfterTheLongestPause(t *testing.T) {
	startServerClocks(t)
	for port, newServer := range ports {
		for _, tc := range []struct {
			name    string
			request string
			// body is sent once the server asks for it with 100 Continue
			body string
			want int
			// after is the time from the second request to its answer, and to
			// the end of the connection where closes is set
			after  time.Duration
			closes bool
		}{
			{"a body announced with Expect", "Expect: 100-continue\r\nContent-Length: 2\r\n", "[]", http.StatusOK, 0, false},
			{"a body over 4 MiB", "Content-Length: 4194305\r\n", "", http.StatusRequestEntityTooLarge, 0, true},
			{"a body that never arrives", "Content-Length: 2\r\n", "", http.StatusRequestTimeout, 5 * time.Second, true},
		} {
			t.Run(port+", "+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					conn, closed := connectToPort(t, newServer, answerOK)
					answers := bufio.NewReader(conn)
					send(t, conn, "GET / HTTP/1.1\r\nHost: agent\r\n\r\n")
					time.Sleep(5*time.Second - time.Millisecond)
					if status, _ := receive(t, answers); status != http.StatusOK {
						t.Fatalf("status of the first request = %d, want 200", status)
					}
					time.Sleep(2*time.Minute - time.Millisecond)
					start := time.Now()
					send(t, conn, "POST / HTTP/1.1\r\nHost: agent\r\n"+tc.request+"\r\n")
					if tc.body != "" {
						if status, _ := receive(t, answers); status != http.StatusContinue {
							t.Fatalf("status before the body is sent = %d, want 100", status)
						}
						send(t, conn, tc.body)
					}
					if status, _ := receive(t, answers); status != tc.want {
						t.Errorf("status of the second request = %d, want %d", status, tc.want)
					}
					if tc.closes {
						waitForClose(t, closed)
					}
					if got := time.Since(start); got != tc.after {
						t.Errorf("second request ended after %s, want %s", got, tc.after)
					}
				})
			})
		}
	}
}

// The connection has no buffer, so each write of the server waits for the
// client to read.
func TestBothPortsCloseTheConnectionOfAClientThatNeverReadsWithinFiveSecondsOfTheAnswer(t *testing.T) {
	startServerClocks(t)
	for port, newServer := range ports {
		for _, tc := range []struct {
			name, headers string
			want          time.Duration
		}{
			{"200", "", 5 * time.Second},
			{"408, due after 5 seconds", "Content-Length: 4194304\r\n", 10 * time.Second},
			{"413", "Content-Length: 4194305\r\n", 5 * time.Second},
			{"100 Continue", "Expect: 100-continue\r\nContent-Length: 4194304\r\n", 5 * time.Second},
		} {
			t.Run(port+", "+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					conn, closed := connectToPort(t, newServer, answerOK)
					start := time.Now()
					send(t, conn, "POST / HTTP/1.1\r\nHost: agent\r\n"+tc.headers+"\r\n")
					waitForClose(t, closed)
					if got := time.Since(start); got != tc.want {
						t.Errorf("connection held for %s after the headers, want %s", got, tc.want)
					}
				})
			})
		}
	}
}

func TestBothPortsServeARequestThatArrivesWithinFiveSeconds(t *testing.T) {
	startServerClocks(t)
	for port, newServer := range ports {
		t.Run(port, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, _ := connectToPort(t, newServer, func(c *fiber.Ctx) error { return c.Send(c.Body()) })
				send(t, conn, "POST / HTTP/1.1\r\nHost: agent\r\n")
				time.Sleep(2 * time.Second)
				send(t, conn, "Content-Length: 2\r\n\r\n[")
				time.Sleep(3*time.Second - time.Millisecond)
				send(t, conn, "]")
				if status, body := receive(t, bufio.NewReader(conn)); status != http.StatusOK || body != "[]" {
					t.Errorf("answer = %d %q, want 200 \"[]\"", status, body)
				}
			})
		})
	}
}

// A bulk request may wait longer for its PIPs than the client may take to
// send it or to read the answer.
func TestTheTimeOfTheHandlerCountsTowardNoTimeoutOfTheConnection(t *testing.T) {
	startServerClocks(t)
	for port, newServer := range ports {
		t.Run(port, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, _ := connectToPort(t, newServer, func(c *fiber.Ctx) error {
					time.Sleep(10 * time.Minute)
					return answerOK(c)
				})
				answers := bufio.NewReader(conn)
				for _, request := range []string{"first", "second"} {
					// 100 Continue starts the write timeout before the handler
					send(t, conn, "POST / HTTP/1.1\r\nHost: agent\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n")
					if status, _ := receive(t, answers); status != http.StatusContinue {
						t.Fatalf("status before the body of the %s request is sent = %d, want 100", request, status)
					}
					send(t, conn, "[]")
					if status, body := receive(t, answers); status != http.StatusOK || body != "ok" {
						t.Errorf("answer to the %s request with Expect = %d %q, want 200 \"ok\"", request, status, body)
					}
					send(t, conn, "GET / HTTP/1.1\r\nHost: agent\r\n\r\n")
					if status, body := receive(t, answers); status != http.StatusOK || body != "ok" {
						t.Errorf("answer to the %s request = %d %q, want 200 \"ok\"", request, status, body)
					}
				}
			})
		})
	}
}

func TestBothPortsCloseAConnectionIdleForTwoMinutes(t *testing.T) {
	startServerClocks(t)
	for port, newServer := range ports {
		t.Run(port, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, closed := connectToPort(t, newServer, answerOK)
				answers := bufio.NewReader(conn)
				// the second request arrives just before the idle time ends
				for _, pause := range []time.Duration{0, 2*time.Minute - time.Millisecond} {
					time.Sleep(pause)
					send(t, conn, "GET / HTTP/1.1\r\nHost: agent\r\n\r\n")
					if status, _ := receive(t, answers); status != http.StatusOK {
						t.Fatalf("status of a request after a pause of %s = %d, want 200", pause, status)
					}
				}
				start := time.Now()
				if rest, err := io.ReadAll(answers); err != nil || len(rest) != 0 {
					t.Errorf("read on the idle connection = %q, %v, want its end without an answer", rest, err)
				}
				waitForClose(t, closed)
				if got := time.Since(start); got != 2*time.Minute {
					t.Errorf("connection closed after %s idle, want 2m0s", got)
				}
			})
		})
	}
}

// publicPort is the public port of a service without policies, and the
// headers of a request it answers: the token of a service account and a tenant.
func publicPort(t *testing.T) (*fiber.App, map[string]string) {
	t.Helper()
	cluster := tokentest.NewIssuer()
	t.Cleanup(cluster.Close)
	claims := cluster.Claims()
	claims["sub"], claims["aud"] = "system:serviceaccount:ns:app", []string{tokentest.Audience}
	verifier := verify.New(cluster.KubernetesKeys(), verify.Options{Admit: func(*verify.Token) *verify.Error { return nil }})
	app := fiber.New(publicConfig())
	server.Register(fiber.New(internalConfig()), server.Options{}).RegisterPublic(app, verifier)
	return app, map[string]string{"Authorization": "Bearer " + cluster.Sign(claims), "Tenant": "a"}
}

func TestThePublicPortLimitsTheBodyAfterEachDecoding(t *testing.T) {
	public, headers := publicPort(t)
	for _, tc := range []struct {
		encoding string
		encode   func([]byte, []byte) []byte
	}{
		{"gzip", fasthttp.AppendGzipBytes},
		{"deflate", fasthttp.AppendDeflateBytes},
		{"br", fasthttp.AppendBrotliBytes},
		{"brotli", fasthttp.AppendBrotliBytes},
		{"gzip, deflate", func(dst, src []byte) []byte {
			return fasthttp.AppendDeflateBytes(dst, fasthttp.AppendGzipBytes(nil, src))
		}},
		{"gzip, gzip", func(dst, src []byte) []byte {
			return fasthttp.AppendGzipBytes(dst, fasthttp.AppendGzipBytes(nil, src))
		}},
	} {
		for _, size := range []int{maxRequestBody, maxRequestBody + 1} {
			payload := tc.encode(nil, []byte("[]"+strings.Repeat(" ", size-2)))
			t.Run(fmt.Sprintf("%s %d bytes", tc.encoding, size), func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "/access/v1/check/resource/bulk/operations", bytes.NewReader(payload))
				for name, value := range headers {
					req.Header.Set(name, value)
				}
				req.Header.Set("Content-Encoding", tc.encoding)
				resp, err := public.Test(req, 5000)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				want := http.StatusOK
				if size > maxRequestBody {
					want = http.StatusRequestEntityTooLarge
				}
				if resp.StatusCode != want {
					t.Errorf("POST = %d, want %d", resp.StatusCode, want)
				}
			})
		}
	}
}

func TestAnOversizedIntermediateBodyIsRefusedBeforeTheNextDecoding(t *testing.T) {
	app, headers := publicPort(t)
	for _, tc := range []struct {
		name    string
		payload []byte
		want    int
	}{
		{"a second encoding that cannot be read", []byte("[]"), http.StatusBadRequest},
		{"a body too large to decode again", bytes.Repeat([]byte(" "), maxRequestBody+1), http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fasthttp.AppendGzipBytes(nil, tc.payload)
			req := httptest.NewRequest(http.MethodPost, "/access/v1/check/resource/bulk/operations", bytes.NewReader(body))
			for name, value := range headers {
				req.Header.Set(name, value)
			}
			req.Header.Set("Content-Encoding", "gzip, gzip")
			resp, err := app.Test(req, 5000)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != tc.want {
				t.Errorf("POST with a second gzip step = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestThePublicPortMatchesTheExactPath(t *testing.T) {
	app := fiber.New(publicConfig())
	server.Register(fiber.New(internalConfig()), server.Options{}).RegisterPublic(app, nil)
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api-version", http.StatusOK},
		{"/API-version", http.StatusNotFound},
		{"/api-version/", http.StatusNotFound},
	} {
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, tc.path, nil))
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("GET %s = %d, want %d", tc.path, resp.StatusCode, tc.want)
		}
	}
}

func TestBothPortsSetTheRequestLimitsAndBufferOwnership(t *testing.T) {
	for port, newServer := range ports {
		cfg := newPort(t, newServer).Config()
		if cfg.BodyLimit != maxRequestBody {
			t.Errorf("%s port has BodyLimit=%d, want %d", port, cfg.BodyLimit, maxRequestBody)
		}
		if !cfg.Immutable {
			t.Errorf("%s port has Immutable=false, want true so request data outlives the Fiber buffer", port)
		}
	}
}

// The calls of the sources get the timeout of AUTHZ_PIP_TIMEOUT, not the
// limits of the default transport, which ends a TLS handshake after 10
// seconds and keeps 2 idle connections per host.
func TestSourceHTTP_GivesTheTransportTheTimeoutOfTheCalls(t *testing.T) {
	log := regobuiltins.NewPIPLog(nil)

	h := sourceHTTP(nil, 61*time.Second, log)

	tr, ok := h.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport = %T, want *http.Transport", h.Transport)
	}
	if h.Timeout != 61*time.Second || tr.TLSHandshakeTimeout != 61*time.Second {
		t.Errorf("Timeout = %s and TLSHandshakeTimeout = %s, want 61s for both", h.Timeout, tr.TLSHandshakeTimeout)
	}
	if tr.MaxIdleConnsPerHost != tr.MaxIdleConns {
		t.Errorf("MaxIdleConnsPerHost = %d, want MaxIdleConns = %d", tr.MaxIdleConnsPerHost, tr.MaxIdleConns)
	}
	if h.Log != log || h.TimeoutSetting != "AUTHZ_PIP_TIMEOUT" {
		t.Errorf("Log = %p and TimeoutSetting = %q, want %p and AUTHZ_PIP_TIMEOUT", h.Log, h.TimeoutSetting, log)
	}
}
