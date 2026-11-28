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

//go:build integration

package paritysuite

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// runIsolatedCasesAgainstStub runs cases through runIsolatedCases on the
// authz-agent profile, against one server that stands in for both
// authz-policy-admin and the agent, and returns the requests the server
// received. The server answers the n-th PUT to domainPoliciesPath or
// domainPIPsPath, counted from 1 over the whole run, with refuse[n] when that
// is set, a check with false, and everything else with 200. With pulls not
// nil, the suite asks the server to pull, and the server answers the n-th pull
// with pulls[n] when that is set, else with 204; a pulls[n] of dropConnection
// closes the connection with no answer, as an agent that stops does.
// uploadGoldens holds the upload golden of each case that has one.
func runIsolatedCasesAgainstStub(t *testing.T, refuse, pulls map[int]int, uploadGoldens map[string]int, cases ...isolatedCase) []string {
	t.Helper()
	var pull func(n int) int
	if pulls != nil {
		pull = func(n int) int {
			if status, ok := pulls[n]; ok {
				return status
			}
			return http.StatusNoContent
		}
	}
	stub := newIsolatedStub(t, refuse, pull, uploadGoldens)
	stub.run("run", cases...)
	return stub.requests()
}

// An isolatedStub is the server and the suite of runIsolatedCasesAgainstStub,
// kept across several runs of runIsolatedCases, one per case file.
type isolatedStub struct {
	t    *testing.T
	s    *ParitySuite
	mu   sync.Mutex
	sent []string
}

// newIsolatedStub starts the server of runIsolatedCasesAgainstStub. With pull
// not nil, the suite asks the server to pull, and the server answers the n-th
// pull, counted from 1 over every run, with pull(n).
func newIsolatedStub(t *testing.T, refuse map[int]int, pull func(n int) int, uploadGoldens map[string]int) *isolatedStub {
	t.Helper()
	t.Setenv("PARITY_PULL_SETTLE_SECONDS", "0")
	t.Setenv("PARITY_AGENT_PULL_URL", "")
	stub := &isolatedStub{t: t}
	domainPUTs, pullsSeen := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stub.mu.Lock()
		defer stub.mu.Unlock()
		stub.sent = append(stub.sent, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case agentPullPath:
			pullsSeen++
			status := pull(pullsSeen)
			if status == dropConnection {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Errorf("hijack pull %d: %v", pullsSeen, err)
					return
				}
				_ = conn.Close()
				return
			}
			w.WriteHeader(status)
			return
		case domainPoliciesPath, domainPIPsPath:
			domainPUTs++
			if status, ok := refuse[domainPUTs]; ok {
				w.WriteHeader(status)
			}
		case "/access/v1/check/resource":
			_, _ = w.Write([]byte("false"))
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	if pull != nil {
		t.Setenv("PARITY_AGENT_PULL_URL", srv.URL+agentPullPath)
	}

	goldenRoot := t.TempDir()
	for id, status := range uploadGoldens {
		writeGolden(t, goldenRoot, "load-simplified-policies-v1/isolated/"+id, fmt.Sprintf(`{"status": %d}`, status))
	}

	cfg := Config{ACBaseURL: srv.URL, ACStubBaseURL: srv.URL, TenantID: "t", Profile: "authz-agent"}
	s := &ParitySuite{
		cfg:        cfg,
		tokens:     &TokenFactory{cfg: cfg, cache: map[string]tokenEntry{"m2m": {accessToken: "m2m-token", expiresAt: time.Now().Add(time.Hour)}}},
		comparator: &GoldenComparator{goldenRoot: goldenRoot},
	}
	s.SetS(s)
	stub.s = s
	return stub
}

// run runs cases through runIsolatedCases as one case file, in the subtest
// name.
func (stub *isolatedStub) run(name string, cases ...isolatedCase) {
	stub.t.Run(name, func(t *testing.T) {
		stub.s.SetT(t)
		stub.s.runIsolatedCases(cases)
	})
}

// requests returns the requests the server received so far.
func (stub *isolatedStub) requests() []string {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	return slices.Clone(stub.sent)
}

// A case that authz-policy-admin refuses, as the PAP did, passes its upload
// golden and sends no request; the next case runs in full.
func TestRunIsolatedCases_AStubRefusalTheGoldenRecordsEndsOnlyItsOwnCase(t *testing.T) {
	refused := isolatedCase{id: "refused", resourceType: "RT", condition: "x", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
	next := isolatedCase{id: "next", resourceType: "RT", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
	want := []string{
		"PUT " + domainPoliciesPath,
		"PUT " + domainPIPsPath,
		"PUT " + domainPoliciesPath,
		"PUT " + domainPoliciesPath,
		"PUT " + domainPIPsPath,
		"PUT " + domainPoliciesPath,
		"POST /access/v1/check/resource",
		// the cleanup of the test
		"PUT " + domainPoliciesPath,
		"PUT " + domainPIPsPath,
		"PUT " + domainPoliciesPath,
	}
	got := runIsolatedCasesAgainstStub(t,
		map[int]int{3: http.StatusBadRequest}, nil,
		map[string]int{"refused": http.StatusBadRequest, "next": http.StatusOK},
		refused, next)
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("requests with the first case refused mismatch (-want +got):\n%s", diff)
	}
}

const agentPullPath = "/internal/v1/pull"

// dropConnection, as a pull status of runIsolatedCasesAgainstStub, closes the
// connection of that pull with no answer.
const dropConnection = -1

// pullsAfter returns pulls whose pulls from..to (1-based) are answered with
// status.
func pullsAfter(from, to, status int) map[int]int {
	pulls := map[int]int{}
	for n := from; n <= to; n++ {
		pulls[n] = status
	}
	return pulls
}

// A case whose upload stops the agent fails its subtest "setup" with a report
// that says so. Where the agent answers the pull again within
// agentRestartWait, the empty domain is loaded and the next case runs; where it
// does not, or where it answers with an error, the next case is a broken
// setup that names the case before it. Pull 1 is the upload of the case,
// pull 2 onward the emptying of its domain. The test reads that output from a
// child run of itself, since the child fails on purpose.
func TestRunIsolatedCases_WaitsForTheAgentOnlyWhenItStopsAnswering(t *testing.T) {
	if os.Getenv(brokenSetupChild) == "1" {
		crashing := isolatedCase{id: "crashing", resourceType: "RT", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
		next := isolatedCase{id: "next", resourceType: "RT", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
		goldens := map[string]int{"crashing": http.StatusOK, "next": http.StatusOK}
		agentRestartWait = 5 * time.Second
		for _, tc := range []struct {
			name  string
			pulls map[int]int
		}{
			{"answers-again", pullsAfter(1, 3, dropConnection)},
			{"never-answers", pullsAfter(1, 100, dropConnection)},
			{"answers-an-error", map[int]int{1: dropConnection, 2: dropConnection, 3: http.StatusBadGateway}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				start := time.Now()
				sent := runIsolatedCasesAgainstStub(t, nil, tc.pulls, goldens, crashing, next)
				joined := strings.Join(sent, "\n")
				t.Logf("checks sent: %d, pulls: %d, in %s", strings.Count(joined, "/access/v1/check/resource"),
					strings.Count(joined, agentPullPath), time.Since(start).Round(time.Second))
			})
		}
		return
	}
	name := regexp.QuoteMeta(t.Name())
	out := childOutput(t)
	if strings.Contains(out, "did not load: "+setupBrokenPrefix) {
		t.Errorf("the child run's output repeats %s inside a report:\n%s", setupBrokenPrefix, out)
	}
	requireOutput(t, out,
		`=== RUN   `+name+`/answers-again/run/crashing/setup\n.*: SETUP BROKEN: the agent stopped answering after the upload of case crashing: .*EOF`,
		`--- FAIL: `+name+`/answers-again/run/crashing/setup `,
		`: the agent stopped answering after case crashing and loaded the empty domain PARITY_ISOLATED .* later\n`,
		`--- PASS: `+name+`/answers-again/run/next/upload `,
		`=== NAME  `+name+`/answers-again\n.*: checks sent: 1, `,
		`=== RUN   `+name+`/never-answers/run/next/setup\n.*: SETUP BROKEN: empty domain PARITY_ISOLATED after case crashing, `+
			`which the agent did not load: the agent did not answer the pull route within 5s after it stopped answering; the last pull: .*EOF`,
		`--- SKIP: `+name+`/never-answers/run/next/read `,
		`=== RUN   `+name+`/answers-an-error/run/next/setup\n.*: SETUP BROKEN: empty domain PARITY_ISOLATED after case crashing, `+
			`which the agent did not load: the agent answered again after it stopped answering, but did not load the policies: .*HTTP 502`,
		`--- SKIP: `+name+`/answers-an-error/run/next/read `)
}

// Once a wait for a stopped agent runs out (file-1), the next case file whose
// upload finds the agent not answering is a broken setup at once, without
// another wait (file-2), and an upload refused before it, which makes no pull,
// does not change that (a-refused-upload). The agent never answers again here;
// TestRunIsolatedCases_WaitsAgainForADeadAgentOnceItAnswersAnyPull shows it
// answering. Each case file is a run of runIsolatedCases on one suite. The
// test reads that output from a child run of itself, since the child fails on
// purpose.
func TestRunIsolatedCases_DoesNotWaitAgainForAnAgentThatDidNotComeBack(t *testing.T) {
	if os.Getenv(brokenSetupChild) == "1" {
		agentRestartWait = 3 * time.Second
		read := []isolatedRequest{{name: "read", m2mOnly: true}}
		goldens := map[string]int{"crashing": http.StatusOK, "next": http.StatusOK, "refused": http.StatusBadRequest}
		refuse := map[int]int{}
		stub := newIsolatedStub(t, refuse, func(int) int { return dropConnection }, goldens)
		for _, file := range []string{"file-1", "file-2"} {
			start := time.Now()
			stub.run(file, isolatedCase{id: "crashing", resourceType: "RT", requests: read}, isolatedCase{id: "next", resourceType: "RT", requests: read})
			t.Logf("%s waited for the agent: %t", file, time.Since(start) >= agentRestartWait)
		}
		// the third domain PUT of the next upload, the one with the policies, is refused
		puts := 0
		for _, request := range stub.requests() {
			if request == "PUT "+domainPoliciesPath || request == "PUT "+domainPIPsPath {
				puts++
			}
		}
		refuse[puts+3] = http.StatusBadRequest
		start := time.Now()
		stub.run("a-refused-upload", isolatedCase{id: "refused", resourceType: "RT", condition: "x", requests: read},
			isolatedCase{id: "crashing", resourceType: "RT", requests: read})
		t.Logf("a-refused-upload waited for the agent: %t", time.Since(start) >= agentRestartPoll)
		return
	}
	name := regexp.QuoteMeta(t.Name())
	requireOutput(t, childOutput(t),
		`: file-1 waited for the agent: true\n`,
		`=== RUN   `+name+`/file-2/crashing/setup\n.*: SETUP BROKEN: the agent stopped answering after the upload of case crashing: `,
		`=== RUN   `+name+`/file-2/next/setup\n.*: SETUP BROKEN: empty domain PARITY_ISOLATED after case crashing, which the agent did not load: `+
			`the agent has not answered a pull since an earlier wait for it ran out: the agent did not answer the pull route within 3s`,
		`: file-2 waited for the agent: false\n`,
		`--- PASS: `+name+`/a-refused-upload/refused/upload `,
		`=== RUN   `+name+`/a-refused-upload/crashing/setup\n.*: SETUP BROKEN: the agent stopped answering after the upload of case crashing: `,
		`: a-refused-upload waited for the agent: false\n`)
}

// An agent whose wait ran out and that then answers a pull, whoever makes it,
// is waited for again when the next case stops it, and the case after that
// one runs. Each subtest starts from a suite whose wait for the agent ran out
// in the case file gone (deadAgentStub), and then the agent answers: the
// upload of a case in the same file (a-loaded-upload), a pull made outside
// runIsolatedCases, as the seeding of the main domain makes, with 204
// (a-pull-of-the-seeding) or 502 (a-pull-answered-502), or nothing at all
// (no-pull), where the next stop of the agent ends the file without a wait.
// The test reads that output from a child run of itself, since the child
// fails on purpose.
func TestRunIsolatedCases_WaitsAgainForADeadAgentOnceItAnswersAnyPull(t *testing.T) {
	if os.Getenv(brokenSetupChild) == "1" {
		agentRestartWait = time.Second
		read := []isolatedRequest{{name: "read", m2mOnly: true}}
		crashing := isolatedCase{id: "crashing", resourceType: "RT", requests: read}
		next := isolatedCase{id: "next", resourceType: "RT", requests: read}
		loaded := isolatedCase{id: "loaded", resourceType: "RT", requests: read}
		goldens := map[string]int{"crashing": http.StatusOK, "next": http.StatusOK, "loaded": http.StatusOK}
		t.Run("no-pull", func(t *testing.T) {
			stub, script := deadAgentStub(t, goldens)
			script(dropConnection, dropConnection, dropConnection)
			stub.run("again", crashing, next)
		})
		t.Run("a-loaded-upload", func(t *testing.T) {
			stub, script := deadAgentStub(t, goldens)
			script(http.StatusNoContent, dropConnection, dropConnection, dropConnection)
			stub.run("again", loaded, crashing, next)
		})
		t.Run("a-pull-of-the-seeding", func(t *testing.T) {
			stub, script := deadAgentStub(t, goldens)
			// SeedDomain and WipeDomain end with this call
			if err := awaitPull(context.Background()); err != nil {
				t.Fatalf("awaitPull() = %v, want nil", err)
			}
			script(dropConnection, dropConnection, dropConnection)
			stub.run("again", crashing, next)
		})
		t.Run("a-pull-answered-502", func(t *testing.T) {
			stub, script := deadAgentStub(t, goldens)
			script(http.StatusBadGateway, dropConnection, dropConnection, dropConnection)
			var refused *pullStatusError
			if err := awaitPull(context.Background()); !errors.As(err, &refused) || refused.status != http.StatusBadGateway {
				t.Fatalf("awaitPull() = %v, want a *pullStatusError of 502", err)
			}
			stub.run("again", crashing, next)
		})
		return
	}
	name := regexp.QuoteMeta(t.Name())
	requireOutput(t, childOutput(t),
		`=== RUN   `+name+`/no-pull/again/next/setup\n.*: SETUP BROKEN: empty domain PARITY_ISOLATED after case crashing, which the agent did not load: `+
			`the agent has not answered a pull since an earlier wait for it ran out: the agent did not answer the pull route within 1s`,
		`--- PASS: `+name+`/a-loaded-upload/again/next/upload `,
		`--- PASS: `+name+`/a-pull-of-the-seeding/again/next/upload `,
		`--- PASS: `+name+`/a-pull-answered-502/again/next/upload `)
}

// deadAgentStub returns an isolatedStub whose agent answers one pull, then
// stops answering in the case file gone, on the upload of a case named
// crashing, and does not answer until the wait for it has run out and the file
// has ended. Each later pull is
// answered with the next status the script function was last given, and with
// 204 once those run out.
func deadAgentStub(t *testing.T, uploadGoldens map[string]int) (*isolatedStub, func(statuses ...int)) {
	t.Helper()
	down := false
	var script []int
	stub := newIsolatedStub(t, nil, func(int) int {
		if down {
			return dropConnection
		}
		if len(script) > 0 {
			status := script[0]
			script = script[1:]
			return status
		}
		return http.StatusNoContent
	}, uploadGoldens)
	// the record of the wait then holds an answer count other than 0
	if err := awaitPull(context.Background()); err != nil {
		t.Fatalf("awaitPull() before the agent stops = %v, want nil", err)
	}
	stub.mu.Lock()
	down = true
	stub.mu.Unlock()
	read := []isolatedRequest{{name: "read", m2mOnly: true}}
	stub.run("gone", isolatedCase{id: "crashing", resourceType: "RT", requests: read})
	stub.mu.Lock()
	down = false
	stub.mu.Unlock()
	return stub, func(statuses ...int) {
		stub.mu.Lock()
		defer stub.mu.Unlock()
		script = statuses
	}
}

// An answer of the agent other than a load, here 502, ends the emptying at
// once: the next case is a broken setup after the two pulls of the case and
// of the emptying, and the cleanup's two pulls, with no wait for a restart.
func TestRunIsolatedCases_AnAgentThatAnswersAnErrorIsNotWaitedFor(t *testing.T) {
	if os.Getenv(brokenSetupChild) == "1" {
		agentRestartWait = 2 * time.Second
		refused := isolatedCase{id: "refused", resourceType: "RT", condition: "x", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
		next := isolatedCase{id: "next", resourceType: "RT", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
		sent := runIsolatedCasesAgainstStub(t, nil, map[int]int{1: http.StatusBadGateway, 2: http.StatusBadGateway},
			map[string]int{"refused": http.StatusBadRequest, "next": http.StatusOK}, refused, next)
		t.Logf("pulls: %d", strings.Count(strings.Join(sent, "\n"), agentPullPath))
		return
	}
	run := regexp.QuoteMeta(t.Name() + "/run/")
	requireOutput(t, childOutput(t),
		`=== RUN   `+run+`next/setup\n.*: SETUP BROKEN: empty domain PARITY_ISOLATED after case refused, `+
			`which the agent did not load: the agent did not load the policies: POST .*: HTTP 502`,
		`pulls: 3\n`)
}

// An upload legacy refused, which authz-policy-admin accepts and the agent
// does not load, matches its golden: the agent refused it too. The case sends
// no request, as on legacy.
func TestRunIsolatedCases_AnUploadLegacyRefusedAndTheAgentDidNotLoadMatches(t *testing.T) {
	refused := isolatedCase{id: "refused", resourceType: "RT", condition: "x", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
	next := isolatedCase{id: "next", resourceType: "RT", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
	want := []string{
		"PUT " + domainPoliciesPath,
		"PUT " + domainPIPsPath,
		"PUT " + domainPoliciesPath,
		"POST " + agentPullPath,
		// the domain emptied after the upload the agent did not load
		"PUT " + domainPoliciesPath,
		"PUT " + domainPIPsPath,
		"PUT " + domainPoliciesPath,
		"POST " + agentPullPath,
		"PUT " + domainPoliciesPath,
		"PUT " + domainPIPsPath,
		"PUT " + domainPoliciesPath,
		"POST " + agentPullPath,
		"POST /access/v1/check/resource",
		// the cleanup of the test
		"PUT " + domainPoliciesPath,
		"PUT " + domainPIPsPath,
		"PUT " + domainPoliciesPath,
		"POST " + agentPullPath,
	}
	got := runIsolatedCasesAgainstStub(t, nil,
		map[int]int{1: http.StatusBadGateway},
		map[string]int{"refused": http.StatusBadRequest, "next": http.StatusOK},
		refused, next)
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("requests with the first upload not loaded mismatch (-want +got):\n%s", diff)
	}
}

// An upload the agent did not load would otherwise stay in the configuration
// every later pull reads, whatever domain the later case uploads into. The
// domain of that upload is therefore emptied before the next case, which here
// uploads into a domain of its own.
func TestRunIsolatedCases_EmptiesTheDomainOfAnUploadTheAgentDidNotLoad(t *testing.T) {
	refused := isolatedCase{id: "refused", resourceType: "RT", condition: "x", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
	next := isolatedCase{id: "next", domain: "PARITY_OWN", resourceType: "RT", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
	own := []string{
		"PUT /access/v1/simplifiedPolicies/domainPolicies/PARITY_OWN",
		"PUT /access/v1/simplifiedPolicies/domainPIPs/PARITY_OWN",
		"PUT /access/v1/simplifiedPolicies/domainPolicies/PARITY_OWN",
		"POST " + agentPullPath,
	}
	want := []string{
		"PUT " + domainPoliciesPath,
		"PUT " + domainPIPsPath,
		"PUT " + domainPoliciesPath,
		"POST " + agentPullPath,
		// the domain emptied after the upload the agent did not load
		"PUT " + domainPoliciesPath,
		"PUT " + domainPIPsPath,
		"PUT " + domainPoliciesPath,
		"POST " + agentPullPath,
	}
	want = append(want, own...)
	want = append(want, "POST /access/v1/check/resource")
	// the cleanup of the test
	want = append(want, "PUT "+domainPoliciesPath, "PUT "+domainPIPsPath, "PUT "+domainPoliciesPath, "POST "+agentPullPath)
	want = append(want, own...)
	got := runIsolatedCasesAgainstStub(t, nil,
		map[int]int{1: http.StatusBadGateway},
		map[string]int{"refused": http.StatusBadRequest, "next": http.StatusOK},
		refused, next)
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("requests mismatch (-want +got):\n%s", diff)
	}
}

// When emptying the domain fails, the upload the agent did not load stays in
// the stand, so a later case uploads nothing: its subtest "setup" fails with
// SETUP BROKEN and its requests are skipped. Emptying fails when its pull is
// refused, or when authz-policy-admin refuses one of its uploads. The test
// reads that output from a child run of itself, since the child fails on
// purpose.
func TestRunIsolatedCases_AfterADomainTheAgentDidNotEmptyTheLaterCasesAreABrokenSetup(t *testing.T) {
	if os.Getenv(brokenSetupChild) == "1" {
		refused := isolatedCase{id: "refused", resourceType: "RT", condition: "x", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
		next := isolatedCase{id: "next", domain: "PARITY_OWN", resourceType: "RT", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
		goldens := map[string]int{"refused": http.StatusBadRequest, "next": http.StatusOK}
		for _, tc := range []struct {
			name          string
			refuse, pulls map[int]int
		}{
			{"pull-refused", nil, map[int]int{1: http.StatusBadGateway, 2: http.StatusBadGateway}},
			// the uploads 1 to 3 are the case's, 4 to 6 empty the domain
			{"upload-refused", map[int]int{5: http.StatusInternalServerError}, map[int]int{1: http.StatusBadGateway}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sent := runIsolatedCasesAgainstStub(t, tc.refuse, tc.pulls, goldens, refused, next)
				t.Logf("uploads into PARITY_OWN: %d", strings.Count(strings.Join(sent, "\n"), "/PARITY_OWN"))
			})
		}
		return
	}
	name := regexp.QuoteMeta(t.Name())
	out := childOutput(t)
	if strings.Contains(out, "did not load: "+setupBrokenPrefix) {
		t.Errorf("the child run's output repeats %s inside a report:\n%s", setupBrokenPrefix, out)
	}
	requireOutput(t, out,
		`--- PASS: `+name+`/pull-refused/run/refused/upload `,
		`=== RUN   `+name+`/pull-refused/run/next/setup\n.*: SETUP BROKEN: empty domain PARITY_ISOLATED after case refused, `+
			`which the agent did not load: .*HTTP 502`,
		`--- FAIL: `+name+`/pull-refused/run/next/setup `,
		`--- SKIP: `+name+`/pull-refused/run/next/read `,
		`=== RUN   `+name+`/upload-refused/run/next/setup\n.*: SETUP BROKEN: empty domain PARITY_ISOLATED after case refused, `+
			`which the agent did not load: HTTP 500\n`,
		`--- SKIP: `+name+`/upload-refused/run/next/read `,
		// the cleanup of the test empties PARITY_OWN; the case uploaded nothing
		`(?s)pull-refused.*uploads into PARITY_OWN: 3\n.*upload-refused.*uploads into PARITY_OWN: 3\n`)
}

// brokenSetupChild selects the child run of a test that reads the go test
// output of a run that fails on purpose (childOutput).
const brokenSetupChild = "PARITY_TEST_BROKEN_SETUP_CHILD"

// childOutput runs the test t again in a child process with brokenSetupChild
// set, and returns its verbose output. The test does its work only in the
// child, where os.Getenv(brokenSetupChild) is "1".
func childOutput(t *testing.T) string {
	t.Helper()
	return childOutputRun(t, "^"+t.Name()+"$")
}

// childOutputRun is childOutput with the child's -test.run pattern run.
func childOutputRun(t *testing.T, run string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run="+run, "-test.v")
	cmd.Env = append(os.Environ(), brokenSetupChild+"=1")
	raw, _ := cmd.CombinedOutput()
	return string(raw)
}

// requireOutput reports each pattern of wants that out does not match.
func requireOutput(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("the child run's output does not match %q:\n%s", want, out)
		}
	}
}

// An upload legacy accepted, which the agent does not load, fails the subtest
// "setup" of its case with SETUP BROKEN and skips its requests with the same
// report, so the go test output tells it from a wrong answer. The next case,
// which the agent loads, sends its request. The test reads that output from a child
// run of itself, since the child fails on purpose.
func TestRunIsolatedCases_AnUploadLegacyAcceptedAndTheAgentDidNotLoadIsABrokenSetup(t *testing.T) {
	if os.Getenv(brokenSetupChild) == "1" {
		accepted := isolatedCase{id: "accepted", resourceType: "RT", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
		next := isolatedCase{id: "next", resourceType: "RT", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
		sent := runIsolatedCasesAgainstStub(t, nil,
			map[int]int{1: http.StatusBadGateway},
			map[string]int{"accepted": http.StatusOK, "next": http.StatusOK},
			accepted, next)
		t.Logf("checks sent: %d", strings.Count(strings.Join(sent, "\n"), "/access/v1/check/resource"))
		return
	}
	run := regexp.QuoteMeta(t.Name() + "/run/")
	requireOutput(t, childOutput(t),
		`--- PASS: `+run+`accepted/upload `,
		`=== RUN   `+run+`accepted/setup\n.*: SETUP BROKEN: the agent did not load the policies: POST .*: HTTP 502`,
		`--- FAIL: `+run+`accepted/setup `,
		`=== RUN   `+run+`accepted/read\n.*: SETUP BROKEN: .*; not compared`,
		`--- SKIP: `+run+`accepted/read `,
		`--- PASS: `+run+`next/upload `,
		`checks sent: 1\n`)
}

// Only a pull the agent refused (502) is a refusal that can match a refused
// upload of legacy. A pull that failed otherwise, here with 500, says nothing
// about the upload, so the case is a broken setup even where the golden
// records a refusal.
func TestRunIsolatedCases_AnUploadLegacyRefusedThatTheAgentFailedToPullIsABrokenSetup(t *testing.T) {
	if os.Getenv(brokenSetupChild) == "1" {
		refused := isolatedCase{id: "refused", resourceType: "RT", condition: "x", requests: []isolatedRequest{{name: "read", m2mOnly: true}}}
		runIsolatedCasesAgainstStub(t, nil,
			map[int]int{1: http.StatusInternalServerError},
			map[string]int{"refused": http.StatusBadRequest},
			refused)
		return
	}
	run := regexp.QuoteMeta(t.Name() + "/run/")
	requireOutput(t, childOutput(t),
		`=== RUN   `+run+`refused/setup\n.*: SETUP BROKEN: the agent did not load the policies: POST .*: HTTP 500`,
		`--- FAIL: `+run+`refused/setup `,
		`--- SKIP: `+run+`refused/read `)
}

// A -run pattern that selects a check and not the setup it waits on leaves the
// setup unrun: the check is skipped with a report that names the setup, and its
// parent fails. The setup here stops with t.Fatal, which would end the parent
// before the check if the setup ran there. The test reads the go test output
// from a child run of itself, since the child fails on purpose.
func TestRunSetup_SkipsTheChecksOfASetupThatRunLeavesOut(t *testing.T) {
	if os.Getenv(brokenSetupChild) == "1" {
		t.Run("point", func(t *testing.T) {
			broken := runSetup(t, func(t *testing.T) error {
				t.Fatal("the setup ran")
				return nil
			})
			t.Run("decision", func(t *testing.T) { skipIfBroken(t, broken) })
		})
		return
	}
	name := regexp.QuoteMeta(t.Name())
	out := childOutputRun(t, "^"+t.Name()+"$/^point$/^decision$")
	if strings.Contains(out, "the setup ran") {
		t.Errorf("the child run ran the setup that -run leaves out:\n%s", out)
	}
	requireOutput(t, out,
		`=== RUN   `+name+`/point\n.*: SETUP BROKEN: -run or -skip left out the subtest setup this check waits on; `+
			`select it too\n`,
		`=== RUN   `+name+`/point/decision\n.*: SETUP BROKEN: -run or -skip left out the subtest setup .*; not compared\n`,
		`--- SKIP: `+name+`/point/decision `,
		`--- FAIL: `+name+`/point `)
}

// runSetup reports a setup that returned an error, and one that stopped its
// subtest with t.Fatal, both as a broken setup, and the check after it is
// skipped with that report.
func TestRunSetup_BreaksTheChecksAfterAFailedSetup(t *testing.T) {
	if os.Getenv(brokenSetupChild) == "1" {
		t.Run("returned", func(t *testing.T) {
			broken := runSetup(t, func(*testing.T) error { return errors.New("HTTP 502") })
			t.Run("decision", func(t *testing.T) { skipIfBroken(t, broken) })
		})
		t.Run("fatal", func(t *testing.T) {
			broken := runSetup(t, func(t *testing.T) error {
				t.Fatal("pip-mock is unreachable")
				return nil
			})
			t.Run("decision", func(t *testing.T) { skipIfBroken(t, broken) })
		})
		t.Run("loaded", func(t *testing.T) {
			broken := runSetup(t, func(*testing.T) error { return nil })
			t.Run("decision", func(t *testing.T) { skipIfBroken(t, broken) })
		})
		return
	}
	name := regexp.QuoteMeta(t.Name())
	requireOutput(t, childOutput(t),
		`=== RUN   `+name+`/returned/setup\n.*: SETUP BROKEN: HTTP 502\n`,
		`=== RUN   `+name+`/returned/decision\n.*: SETUP BROKEN: HTTP 502; not compared\n`,
		`--- SKIP: `+name+`/returned/decision `,
		`--- FAIL: `+name+`/fatal/setup `,
		`=== RUN   `+name+`/fatal/decision\n.*: SETUP BROKEN: the setup subtest failed, see its output; not compared\n`,
		`--- PASS: `+name+`/loaded/setup `,
		`--- PASS: `+name+`/loaded/decision `)
}
