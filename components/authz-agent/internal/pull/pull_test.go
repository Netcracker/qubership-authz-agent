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

package pull

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"authz-agent/components/authz-agent/internal/urltext"

	"authz-agent/internal/httpclient"
)

// policySets is a v3 policy-sets response; the puller hands it on as sent.
const policySets = `{
  "hash": "hash-ps-v1",
  "lastModificationTimestamp": "2026-01-01T00:00:00",
  "policySets": [
    {
      "policySetId": "ps-1", "name": "Test PS", "type": "SIMPLIFIED", "domain": "TestDomain", "status": "ACTIVE",
      "target": "resourceType == 'TestResource'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "default",
      "policies": [{
        "policyId": "pol-1", "target": "subject.roles CONTAINS 'ROLE_TEST'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
        "rules": [{"ruleId": "rule-1", "target": "operation == 'READ'", "condition": null, "effect": "ALLOW"}]
      }]
    },
    {
      "policySetId": "ps-default", "name": "Default type PS", "type": "DEFAULT", "domain": "OtherDomain", "status": "ACTIVE",
      "target": "resourceType == 'Other'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "default", "policies": []
    }
  ]
}`

// pipsResponse is a v3 PIPs response; the puller hands it on as sent.
const pipsResponse = `{
  "hash": "hash-pip-v1",
  "lastModificationTimestamp": "2026-01-01T00:00:00",
  "pips": [
    {"name": "subject.azp", "pipType": "TOKEN", "claim": "azp", "domain": "TestDomain", "tenantId": "default"},
    {"name": "subject.filtered", "pipType": "FILTERED", "domain": "TestDomain", "tenantId": "default"}
  ]
}`

// loader records the documents of every load; err, when set, is what
// every load returns.
type loader struct {
	mu    sync.Mutex
	loads [][2]string
	err   error
}

func (l *loader) LoadSnapshots(_ context.Context, policySets, pips []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.loads = append(l.loads, [2]string{string(policySets), string(pips)})
	return l.err
}

func (l *loader) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.loads)
}

type tokens struct {
	token string
	// err, when set, is what Bearer returns instead of the token.
	err   error
	ready chan struct{}
}

func readyTokens(token string) *tokens {
	ready := make(chan struct{})
	close(ready)
	return &tokens{token: token, ready: ready}
}

func (t *tokens) Bearer() (string, error) { return t.token, t.err }
func (t *tokens) Ready() <-chan struct{}  { return t.ready }

type quiet struct{}

func (quiet) Debugf(string, ...any) {}
func (quiet) Infof(string, ...any)  {}
func (quiet) Warnf(string, ...any)  {}

// recorder keeps the level and the text of every line, for a test whose
// subject is what the puller reports rather than what it stores.
type recorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *recorder) record(level, format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, level+": "+fmt.Sprintf(format, args...))
}

func (r *recorder) Debugf(format string, args ...any) { r.record("debug", format, args...) }
func (r *recorder) Infof(format string, args ...any)  { r.record("info", format, args...) }
func (r *recorder) Warnf(format string, args ...any)  { r.record("warn", format, args...) }

// snapshot returns a copy of the lines.
func (r *recorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.lines)
}

// updates returns the lines reported for a completed load, oldest first.
func (r *recorder) updates() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, line := range r.lines {
		if strings.Contains(line, "policies: updated") {
			out = append(out, line)
		}
	}
	return out
}

// source serves the v3 responses and records the Authorization header of
// the last request.
func source(t *testing.T, status int) (*httptest.Server, *string) {
	t.Helper()
	var authorization string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q, want application/json", r.Header.Get("Accept"))
		}
		w.WriteHeader(status)
		switch r.URL.Path {
		case "/access/v3/config/policySets":
			_, _ = w.Write([]byte(policySets))
		case "/access/v3/config/pips":
			_, _ = w.Write([]byte(pipsResponse))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &authorization
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after 3s waiting for %s", what)
}

// TestRun_LoadsTheSource: the first pull fetches both documents with the
// bearer token, hands them to the snapshots as the source sent them, and
// reports the policies loaded.
func TestRun_LoadsTheSource(t *testing.T) {
	srv, authorization := source(t, http.StatusOK)
	snaps := &loader{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, readyTokens("tok"), quiet{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Run(ctx)

	waitFor(t, "the first load", func() bool { return p.Status().PoliciesLoaded })
	if status := p.Status(); status.FirstSuccessAt == "" || status.Reason != "" {
		t.Errorf("Status() = %+v, want a first success time and no reason", status)
	}
	if *authorization != "Bearer tok" {
		t.Errorf("Authorization sent = %q, want Bearer tok", *authorization)
	}
	snaps.mu.Lock()
	defer snaps.mu.Unlock()
	if len(snaps.loads) == 0 || snaps.loads[0] != [2]string{policySets, pipsResponse} {
		t.Errorf("loads = %q, want the two documents as sent", snaps.loads)
	}
}

// TestRun_ReportsTheFirstLoadAtInfoAndTheRestAtDebug: every tick loads the
// source again, changed or not, so the loads after the first one repeat what
// the first one said. Only the first is reported at info; at the default
// interval of 30 seconds the rest would be 2880 identical lines a day.
func TestRun_ReportsTheFirstLoadAtInfoAndTheRestAtDebug(t *testing.T) {
	srv, _ := source(t, http.StatusOK)
	rec := &recorder{}
	p := New(Config{SourceURL: srv.URL, Interval: 20 * time.Millisecond}, nil, rec)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Run(ctx)

	waitFor(t, "three loads", func() bool { return len(rec.updates()) >= 3 })
	got := rec.updates()
	if !strings.HasPrefix(got[0], "info: ") {
		t.Errorf("the first load reported %q, want an info line", got[0])
	}
	for i, line := range got[1:] {
		if !strings.HasPrefix(line, "debug: ") {
			t.Errorf("load %d reported %q, want a debug line", i+2, line)
		}
	}
}

// TestPullOnce_LoadsNothingOnFailure: a source that fails hands nothing to
// the snapshots and returns the error.
func TestPullOnce_LoadsNothingOnFailure(t *testing.T) {
	failing, _ := source(t, http.StatusInternalServerError)
	snaps := &loader{}
	p := New(Config{SourceURL: failing.URL, Interval: time.Hour, Snapshots: snaps}, nil, quiet{})
	if err := p.PullOnce(context.Background()); err == nil {
		t.Fatal("PullOnce() = nil, want an error")
	}
	if snaps.count() != 0 || p.Status().PoliciesLoaded {
		t.Errorf("after the failure: %d loads, status %+v; want none and not loaded", snaps.count(), p.Status())
	}
}

// TestPull_KeepsTheLoadedPoliciesWhenALaterPullFails: once a pull has loaded
// the source, a pull that fails loads nothing, and the status that /health
// and /ready read stays as the successful pull set it.
func TestPull_KeepsTheLoadedPoliciesWhenALaterPullFails(t *testing.T) {
	healthy, _ := source(t, http.StatusOK)
	failing, _ := source(t, http.StatusInternalServerError)
	snaps := &loader{}
	p := New(Config{SourceURL: healthy.URL, Interval: time.Hour, Snapshots: snaps}, nil, quiet{})
	p.pull(context.Background())
	loaded := p.Status()
	if !loaded.PoliciesLoaded || snaps.count() != 1 {
		t.Fatalf("after the first pull: %d loads, status %+v; want one load and loaded", snaps.count(), loaded)
	}

	p.cfg.SourceURL = failing.URL
	p.pull(context.Background())
	if got := p.Status(); !reflect.DeepEqual(got, loaded) {
		t.Errorf("Status() after the failed pull = %+v, want %+v", got, loaded)
	}
	if snaps.count() != 1 {
		t.Errorf("loads after the failed pull = %d, want the one from the first pull", snaps.count())
	}
}

// TestPullOnce_SendsNothingWithoutACurrentToken: a token source that has no
// current token, such as one whose token expired after a failed refresh,
// fails the pull before any request, with the source's error.
func TestPullOnce_SendsNothingWithoutACurrentToken(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
	}))
	defer srv.Close()
	expired := readyTokens("old")
	expired.err = errors.New("m2m token: expired at 2026-11-04T12:00:00Z")
	snaps := &loader{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, expired, quiet{})

	err := p.PullOnce(context.Background())

	if err == nil || !strings.Contains(err.Error(), "no token to present: m2m token: expired") {
		t.Errorf("PullOnce() = %v, want the error of the token source", err)
	}
	if n := requests.Load(); n != 0 || snaps.count() != 0 {
		t.Errorf("requests at the source = %d, loads = %d; want 0 and 0", n, snaps.count())
	}
}

// TestPullOnce_WithoutTokens: with no token source the fetch carries no
// Authorization header.
func TestPullOnce_WithoutTokens(t *testing.T) {
	srv, authorization := source(t, http.StatusOK)
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour}, nil, quiet{})
	if err := p.PullOnce(context.Background()); err != nil {
		t.Fatalf("PullOnce() = %v", err)
	}
	if *authorization != "" {
		t.Errorf("Authorization sent = %q, want none", *authorization)
	}
}

// TestRun_Disabled: without a source, or with a zero interval, the status
// reports the policies as loaded with the reason, so readiness does not wait.
func TestRun_Disabled(t *testing.T) {
	cases := []struct {
		name   string
		cfg    Config
		reason string
	}{
		{"no source", Config{Interval: time.Second}, "pull disabled: source URL empty"},
		{"a zero interval", Config{SourceURL: "http://source", Interval: 0}, "pull disabled: interval is 0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snaps := &loader{}
			tc.cfg.Snapshots = snaps
			p := New(tc.cfg, nil, quiet{})
			p.Run(context.Background())
			if status := p.Status(); !status.PoliciesLoaded || status.Reason != tc.reason {
				t.Errorf("Status() = %+v, want loaded with reason %q", status, tc.reason)
			}
			if snaps.count() != 0 {
				t.Errorf("loads = %d, want none", snaps.count())
			}
		})
	}
}

// TestPullOnce_ReportsAFailedLoad: documents the snapshots cannot read fail
// the pull with the snapshots' error, and the policies are not loaded.
func TestPullOnce_ReportsAFailedLoad(t *testing.T) {
	srv, _ := source(t, http.StatusOK)
	snaps := &loader{err: errors.New("the export names no tenant")}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, nil, quiet{})
	p.pull(context.Background())

	err := p.PullOnce(context.Background())

	if err == nil || !strings.Contains(err.Error(), "load snapshots: the export names no tenant") {
		t.Errorf("PullOnce() = %v, want the error of the snapshots", err)
	}
	if p.Status().PoliciesLoaded {
		t.Errorf("Status() = %+v, want not loaded", p.Status())
	}
}

// TestPullNow_LoadsTheSnapshotsOfALaterChangeLast: a load that fetched the
// policy sets before a change at the source is still running when PullNow is
// called; PullNow waits for it, and the policies fetched after the change
// are loaded last.
func TestPullNow_LoadsTheSnapshotsOfALaterChangeLast(t *testing.T) {
	var role atomic.Value
	role.Store("ROLE_V1")
	fetched := make(chan struct{})
	release := make(chan struct{})
	var held atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/access/v3/config/policySets":
			body := strings.ReplaceAll(policySets, "ROLE_TEST", role.Load().(string))
			if held.CompareAndSwap(false, true) {
				close(fetched)
				<-release
			}
			_, _ = w.Write([]byte(body))
		case "/access/v3/config/pips":
			_, _ = w.Write([]byte(pipsResponse))
		default:
			http.NotFound(w, r)
		}
	}))
	var releaseOnce sync.Once
	defer srv.Close()
	defer releaseOnce.Do(func() { close(release) })
	snaps := &loader{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, nil, quiet{})

	earlier := make(chan error, 1)
	go func() { earlier <- p.PullOnce(context.Background()) }()
	<-fetched
	role.Store("ROLE_V2")
	now := make(chan error, 1)
	go func() { now <- p.PullNow(context.Background()) }()
	// A PullNow that does not wait for the earlier load returns here, before
	// the earlier load hands on the policy sets it fetched first.
	select {
	case err := <-now:
		now <- err
	case <-time.After(100 * time.Millisecond):
	}
	releaseOnce.Do(func() { close(release) })

	if err := <-earlier; err != nil {
		t.Fatalf("the earlier PullOnce() = %v", err)
	}
	if err := <-now; err != nil {
		t.Fatalf("PullNow() = %v", err)
	}
	if got, want := loadedRoles(snaps), []string{"ROLE_V1", "ROLE_V2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("roles of the loaded policy sets, in load order = %q, want %q", got, want)
	}
}

// loadedRoles returns, for every policy-sets document loaded in load order,
// which of ROLE_V1 and ROLE_V2 it names.
func loadedRoles(l *loader) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var roles []string
	for _, load := range l.loads {
		switch {
		case strings.Contains(load[0], "ROLE_V1"):
			roles = append(roles, "ROLE_V1")
		case strings.Contains(load[0], "ROLE_V2"):
			roles = append(roles, "ROLE_V2")
		default:
			roles = append(roles, "neither: "+load[0])
		}
	}
	return roles
}

func TestPullNow_WithoutASourceURLLoadsNothing(t *testing.T) {
	snaps := &loader{}
	p := New(Config{Interval: time.Hour, Snapshots: snaps}, nil, quiet{})

	err := p.PullNow(context.Background())

	if err == nil || !strings.Contains(err.Error(), "source URL empty") || snaps.count() != 0 || p.Status().PoliciesLoaded {
		t.Errorf("PullNow() = %v, %d loads, Status() = %+v; want the empty source URL reported, nothing loaded, not loaded",
			err, snaps.count(), p.Status())
	}
}

// refusal is the error of a load that refused the tenants of refused; those
// of unserved have no previous snapshot.
type refusal struct{ refused, unserved []string }

func (e refusal) Error() string      { return "refused: " + strings.Join(e.refused, ", ") }
func (e refusal) Rejected() []string { return e.refused }
func (e refusal) Unserved() []string { return e.unserved }

// kept is a refusal of tenants that keep their previous snapshot.
func kept(tenants ...string) refusal { return refusal{refused: tenants} }

// unserved is a refusal of tenants that have no snapshot.
func unserved(tenants ...string) refusal { return refusal{refused: tenants, unserved: tenants} }

// TestPull_APartialLoadMarksThePoliciesLoaded: a load that refused a tenant
// which keeps its previous snapshot releases readiness, and PullOnce still
// returns the refusal to its caller.
func TestPull_APartialLoadMarksThePoliciesLoaded(t *testing.T) {
	srv, _ := source(t, http.StatusOK)
	snaps := &loader{err: kept("a")}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, nil, quiet{})

	p.pull(context.Background())

	if !p.Status().PoliciesLoaded {
		t.Errorf("Status() after a partial load = %+v, want loaded", p.Status())
	}
	var partial PartialLoad
	if err := p.PullOnce(context.Background()); !errors.As(err, &partial) {
		t.Errorf("PullOnce() = %v, want the partial load of the snapshots", err)
	}
}

func TestPullNow_ATenantWithoutASnapshotKeepsThePoliciesNotLoaded(t *testing.T) {
	srv, _ := source(t, http.StatusOK)
	snaps := &loader{err: unserved("a")}
	rec := &recorder{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, nil, rec)

	err := p.PullNow(context.Background())

	if err != nil {
		t.Errorf("PullNow() = %v, want nil for a load that published the other tenants", err)
	}
	if got := p.Status(); got.PoliciesLoaded || !reflect.DeepEqual(got.Waiting, []string{"a"}) {
		t.Errorf("Status() = %+v, want not loaded and waiting for [a]", got)
	}
	want := []string{"warn: policies: pulled from " + srv.URL + "; tenants rejected: 1; these tenants have no snapshot and deny every request: a"}
	if !reflect.DeepEqual(rec.lines, want) {
		t.Errorf("lines =\n%s\nwant\n%s", strings.Join(rec.lines, "\n"), strings.Join(want, "\n"))
	}
}

// TestPullNow_ASnapshotOfTheLastWaitingTenantMarksThePoliciesLoaded: once a
// load gives the tenant it waited for a snapshot, the policies are loaded and
// nothing is waited for.
func TestPullNow_ASnapshotOfTheLastWaitingTenantMarksThePoliciesLoaded(t *testing.T) {
	srv, _ := source(t, http.StatusOK)
	snaps := &loader{err: unserved("a")}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, nil, quiet{})
	if err := p.PullNow(context.Background()); err != nil {
		t.Fatalf("the refused PullNow() = %v", err)
	}
	snaps.mu.Lock()
	snaps.err = nil
	snaps.mu.Unlock()

	if err := p.PullNow(context.Background()); err != nil {
		t.Errorf("PullNow() = %v, want nil", err)
	}

	if got := p.Status(); !got.PoliciesLoaded || got.Waiting != nil {
		t.Errorf("Status() = %+v, want loaded and waiting for nothing", got)
	}
}

func TestPullNow_ATenantThatALaterLoadRefusesWithoutASnapshotIsWaitedFor(t *testing.T) {
	srv, _ := source(t, http.StatusOK)
	snaps := &loader{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, nil, quiet{})
	if err := p.PullNow(context.Background()); err != nil {
		t.Fatalf("the first PullNow() = %v", err)
	}
	snaps.mu.Lock()
	snaps.err = unserved("b")
	snaps.mu.Unlock()

	if err := p.PullNow(context.Background()); err != nil {
		t.Errorf("PullNow() = %v, want nil", err)
	}

	if got := p.Status(); got.PoliciesLoaded || !reflect.DeepEqual(got.Waiting, []string{"b"}) {
		t.Errorf("Status() = %+v, want not loaded and waiting for [b]", got)
	}
}

// sequence is a loader whose load number i, from 0, returns errs[i], and
// nil after the last one.
type sequence struct {
	mu   sync.Mutex
	n    int
	errs []error
}

func (l *sequence) LoadSnapshots(context.Context, []byte, []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n++
	if l.n <= len(l.errs) {
		return l.errs[l.n-1]
	}
	return nil
}

// answers is the transport of a source that serves the v3 responses without a
// connection, so that a synctest bubble holds no goroutine of one.
type answers struct{}

func (answers) RoundTrip(r *http.Request) (*http.Response, error) {
	body := policySets
	if strings.HasSuffix(r.URL.Path, "/pips") {
		body = pipsResponse
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestPullNow_TheSuccessTimesAreThoseOfTheLoadsThatLeaveNoTenantWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		loads := &sequence{errs: []error{unserved("a"), nil, unserved("b"), kept("b")}}
		p := New(Config{SourceURL: "http://source", Interval: time.Hour, Snapshots: loads}, nil, quiet{})
		p.client = httpclient.New(time.Second, answers{}, nil)
		type times struct{ first, last string }
		// the clock of the bubble starts at 2000-01-01T00:00:00Z
		for _, load := range []struct {
			outcome string
			want    times
		}{
			{"a has no snapshot", times{}},
			{"every tenant is published", times{"2000-01-01T00:01:00Z", "2000-01-01T00:01:00Z"}},
			{"b has no snapshot", times{"2000-01-01T00:01:00Z", "2000-01-01T00:01:00Z"}},
			{"b keeps its snapshot", times{"2000-01-01T00:01:00Z", "2000-01-01T00:03:00Z"}},
		} {
			if err := p.PullNow(t.Context()); err != nil {
				t.Fatalf("PullNow() of the load where %s = %v", load.outcome, err)
			}
			status := p.Status()
			if got := (times{status.FirstSuccessAt, status.LastSuccessAt}); got != load.want {
				t.Errorf("first and last success after the load where %s = %q, want %q", load.outcome, got, load.want)
			}
			time.Sleep(time.Minute)
		}
	})
}

func TestPullNow_ALoadClearsTheReasonOfADisabledPull(t *testing.T) {
	srv, _ := source(t, http.StatusOK)
	p := New(Config{SourceURL: srv.URL, Interval: 0, Snapshots: &loader{}}, nil, quiet{})
	p.Run(context.Background())

	if err := p.PullNow(context.Background()); err != nil {
		t.Fatalf("PullNow() = %v", err)
	}

	if got := p.Status(); !got.PoliciesLoaded || got.Reason != "" {
		t.Errorf("Status() = %+v, want loaded without a reason", got)
	}
}

// Two concurrent PullNow calls record their outcomes in the order of their
// loads: the second call, whose load gives the waiting tenant a a snapshot,
// is reported after the first, whose load left a without one, however long
// the first takes to record. The first call waits up to a second for the
// second to return before it records.
func TestPullNow_ConcurrentCallsRecordTheirOutcomesInTheOrderOfTheirLoads(t *testing.T) {
	srv, _ := source(t, http.StatusOK)
	rec := &recorder{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: &sequence{errs: []error{unserved("a")}}}, nil, rec)
	second := make(chan error, 1)
	var started atomic.Bool
	p.beforeRecord = func() {
		if !started.CompareAndSwap(false, true) {
			return
		}
		go func() { second <- p.PullNow(context.Background()) }()
		select {
		case err := <-second:
			second <- err
		case <-time.After(time.Second):
		}
	}

	if err := p.PullNow(context.Background()); err != nil {
		t.Fatalf("the first PullNow() = %v", err)
	}
	if err := <-second; err != nil {
		t.Fatalf("the second PullNow() = %v", err)
	}

	if got := p.Status(); !got.PoliciesLoaded || got.Waiting != nil {
		t.Errorf("Status() = %+v, want loaded and waiting for nothing", got)
	}
	want := []string{
		"warn: policies: pulled from " + srv.URL + "; tenants rejected: 1; these tenants have no snapshot and deny every request: a",
		"info: policies: pulled from " + srv.URL + ", and every tenant is updated",
	}
	if got := pulledLines(rec); !reflect.DeepEqual(got, want) {
		t.Errorf("lines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// pulledLines returns the lines of rec that report a pull.
func pulledLines(r *recorder) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, l := range r.lines {
		if strings.Contains(l, "policies: pulled from") {
			out = append(out, l)
		}
	}
	return out
}

// TestPull_ReportsARefusalWhenItChanges: a partial load is reported at warn
// on the pull where the number of refused tenants or the unserved tenants
// change, and not on a pull that repeats them. A pull that refuses other
// tenants, as many as before, is not reported either: the loader warns of
// each of those tenants. The pull that ends the partial load is reported at
// info.
func TestPull_ReportsARefusalWhenItChanges(t *testing.T) {
	srv, _ := source(t, http.StatusOK)
	snaps := &loader{}
	rec := &recorder{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, nil, rec)
	for _, err := range []error{
		kept("a"),
		kept("a"),
		errors.New("source unreachable"),
		kept("a"),
		kept("b"),
		kept("a", "b"),
		refusal{refused: []string{"a", "b"}, unserved: []string{"b"}},
		nil,
		nil,
	} {
		snaps.mu.Lock()
		snaps.err = err
		snaps.mu.Unlock()
		p.pull(context.Background())
	}

	var got []string
	for _, line := range rec.lines {
		if !strings.Contains(line, "policies: updated") && !strings.Contains(line, "pull failed") &&
			!strings.Contains(line, "again after") {
			got = append(got, line)
		}
	}
	want := []string{
		"warn: policies: pulled from " + srv.URL + "; tenants rejected: 1, each keeps its previous snapshot",
		"warn: policies: pulled from " + srv.URL + "; tenants rejected: 2, each keeps its previous snapshot",
		"warn: policies: pulled from " + srv.URL + "; tenants rejected: 2; these tenants have no snapshot and deny every request: b",
		"info: policies: pulled from " + srv.URL + ", and every tenant is updated",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("lines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestRun_WithoutATokenSendsNothing: a token source that publishes no token
// within the wait is reported as failing every pull, and the source receives
// no request.
func TestRun_WithoutATokenSendsNothing(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	rec := &recorder{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour}, &tokens{err: errors.New("no token yet"), ready: make(chan struct{})}, rec)
	p.tokenWait = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.Run(ctx)
	}()
	for deadline := time.Now().Add(10 * time.Second); !slices.ContainsFunc(rec.snapshot(),
		func(l string) bool { return strings.Contains(l, "pull failed") }); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("no failed pull reported within 10s; lines =\n%s", strings.Join(rec.snapshot(), "\n"))
		}
	}
	cancel()
	<-done

	want := []string{
		"info: policies: pulling from " + srv.URL + " every 1h0m0s",
		"warn: policies: no m2m token after 1ms; each pull fails until the token source publishes one",
		"warn: policies: pull failed, keeping the previous snapshots: fetch policySets: no token to present: no token yet",
	}
	if got := rec.snapshot(); !slices.Equal(got, want) || requests.Load() != 0 {
		t.Errorf("lines =\n%s\nwant\n%s\nrequests to the source = %d, want 0",
			strings.Join(got, "\n"), strings.Join(want, "\n"), requests.Load())
	}
}

// TestPull_LogsTheSourceURLWithoutItsPassword: the source URL may carry
// Basic credentials in its user info. The pull sends them, and every line it
// logs, the start line, a failed fetch, and a partial load, masks the
// password.
func TestPull_LogsTheSourceURLWithoutItsPassword(t *testing.T) {
	var authorization atomic.Value
	var status atomic.Int32
	status.Store(http.StatusInternalServerError)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization.Store(r.Header.Get("Authorization"))
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	withUser := strings.Replace(srv.URL, "http://", "http://reader:s3cret@", 1)
	snaps := &loader{err: kept("a")}
	rec := &recorder{}
	p := New(Config{SourceURL: withUser, Interval: time.Hour, Snapshots: snaps}, nil, rec)
	ctx, cancel := context.WithCancel(context.Background())
	go p.Run(ctx)
	waitFor(t, "the failed fetch", func() bool { return len(rec.snapshot()) >= 2 })
	cancel()
	status.Store(http.StatusOK)
	p.pull(context.Background())

	if got, want := authorization.Load(), "Basic cmVhZGVyOnMzY3JldA=="; got != want {
		t.Errorf("Authorization sent = %q, want %q (reader:s3cret)", got, want)
	}
	lines := rec.snapshot()
	shown := strings.Replace(srv.URL, "http://", "http://xxxxx:xxxxx@", 1)
	var named int
	for _, line := range lines {
		if strings.Contains(line, "s3cret") || strings.Contains(line, "reader") {
			t.Errorf("a logged line holds user information: %q", line)
		}
		if strings.Contains(line, shown) {
			named++
		}
	}
	if named < 3 {
		t.Errorf("lines naming %s: %d, want the start line, the failed fetch, and the partial load:\n%s",
			shown, named, strings.Join(lines, "\n"))
	}
}

// A fetch that fails names the URL it failed at as the log does, without a
// password: the source URL, or the URL that answered with a redirect the
// fetch refuses.
func TestPull_FetchErrorsNameTheURLWithoutItsPassword(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://other:pw2@"+dead+"/moved", http.StatusFound)
	}))
	t.Cleanup(redirecting.Close)
	for _, tc := range []struct{ name, source, want string }{
		{"a source that does not answer", "http://reader:s3cret@" + dead, "Get http://xxxxx:xxxxx@" + dead + "/x: "},
		{"a refused redirect to a Location with a password",
			strings.Replace(redirecting.URL, "http://", "http://reader:s3cret@", 1),
			strings.Replace(redirecting.URL, "http://", "http://xxxxx:xxxxx@", 1) + "/x answered 302 with a redirect to http://" +
				dead + ", which is not followed: "},
		{"a source URL that does not parse", "http://reader:s3cret@h:port/",
			"get /x from the source: the source URL does not parse"},
		{"a password that starts with #", "http://reader:#s3cret@" + dead, "Get " + urltext.Hidden + ": "},
		{"a password that starts with /", "http://reader:/s3cret@" + dead, "Get " + urltext.Hidden + ": "},
		{"a password that starts with ?", "http://reader:?s3cret@" + dead, "Get " + urltext.Hidden + ": "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New(Config{SourceURL: tc.source, Interval: time.Hour, HTTPTimeout: 2 * time.Second}, nil, &recorder{})
			_, err := p.fetch(context.Background(), "/x", "")
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("fetch from %s: %v, want an error that starts with %q", tc.source, err, tc.want)
			}
			if err != nil && (strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "pw2")) {
				t.Errorf("fetch from %s: %v, which holds a password", tc.source, err)
			}
			if strings.Contains(p.shownURL, "s3cret") {
				t.Errorf("New(%s).shownURL = %q, which holds the password", tc.source, p.shownURL)
			}
		})
	}
}

// An answer other than 2xx puts the start of its body into the error,
// quoted, so a long body or a newline in it does not reach the log as it is.
func TestPull_AFailedAnswerQuotesTheStartOfItsBody(t *testing.T) {
	long := "line one\nline two\n" + strings.Repeat("x", 1<<20)
	exact := strings.Repeat("x", maxErrorBody)
	for _, tc := range []struct {
		name, body, want string
	}{
		{"a body of 1 MiB", long, strconv.Quote(long[:maxErrorBody]) + " and more"},
		{"a body of exactly the quoted length", exact, strconv.Quote(exact)},
		{"a body one byte longer", exact + "y", strconv.Quote(exact) + " and more"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			p := New(Config{SourceURL: srv.URL, Interval: time.Hour}, nil, &recorder{})
			_, err := p.fetch(context.Background(), "/x", "")
			want := srv.URL + "/x: HTTP 500: " + tc.want
			if err == nil || err.Error() != want {
				t.Errorf("fetch of a 500: %.400v, want %.400q", err, want)
			}
		})
	}
}

// A 2xx answer longer than the limit fails the fetch with an error that
// names the limit, rather than a cut document that fails to parse; an answer
// of exactly the limit is read whole.
func TestPull_AnAnswerOverTheLimitFailsTheFetch(t *testing.T) {
	const limit = 1 << 20
	for _, path := range []string{"/access/v3/config/policySets", "/access/v3/config/pips"} {
		for _, tc := range []struct {
			size    int
			wantErr bool
		}{{limit, false}, {limit + 1, true}} {
			t.Run(fmt.Sprintf("%s of %d bytes", path, tc.size), func(t *testing.T) {
				body := strings.Repeat("x", tc.size)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == path {
						_, _ = w.Write([]byte(body))
						return
					}
					_, _ = w.Write([]byte("{}"))
				}))
				t.Cleanup(srv.Close)
				snaps := &loader{}
				p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, nil, quiet{})
				p.maxBody = limit
				err := p.PullOnce(context.Background())
				name := strings.TrimPrefix(path, "/access/v3/config/")
				want := fmt.Sprintf("fetch %s: %s%s: the response body exceeds 1 MiB (1048576 bytes), the limit of "+
					"one policy source response. The limit bounds the memory one pull holds for one document, and no "+
					"setting raises it. Report to the maintainers of the agent that the %s of all tenants together "+
					"exceed it", name, srv.URL, path, name)
				if tc.wantErr {
					if err == nil || err.Error() != want || snaps.count() != 0 {
						t.Errorf("PullOnce() = %v, %d loads; want %q and no load", err, snaps.count(), want)
					}
					return
				}
				if err != nil || snaps.count() != 1 {
					t.Errorf("PullOnce() = %v, %d loads; want nil and one load", err, snaps.count())
				}
			})
		}
	}
}

// A run of failed pulls writes a warning when it starts and when its cause
// changes, a debug line for each repeat, and an info line with its length
// for the pull that ends it.
func TestPull_ReportsARunOfFailuresWhenItStartsChangesAndEnds(t *testing.T) {
	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	rec := &recorder{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: &loader{}}, nil, rec)
	for _, code := range []int{200, 500, 500, 500, 503, 200, 200} {
		status.Store(int32(code))
		p.pull(context.Background())
	}

	failed := func(code int) string {
		return fmt.Sprintf("fetch policySets: %s/access/v3/config/policySets: HTTP %d: \"{}\"", srv.URL, code)
	}
	want := []string{
		"info: policies: updated from " + srv.URL,
		"warn: policies: pull failed, keeping the previous snapshots: " + failed(500),
		"debug: policies: pull failed again, 2 failed pulls in a row, keeping the previous snapshots: " + failed(500),
		"debug: policies: pull failed again, 3 failed pulls in a row, keeping the previous snapshots: " + failed(500),
		"warn: policies: pull failed with another cause, 4 failed pulls over <duration>, keeping the previous " +
			"snapshots: " + failed(503),
		"debug: policies: updated from " + srv.URL,
		"info: policies: pulled from " + srv.URL + " again after 4 failed pulls over <duration>",
		"debug: policies: updated from " + srv.URL,
	}
	got := withoutDurations(rec.snapshot())
	if !reflect.DeepEqual(got, want) {
		t.Errorf("lines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// withoutDurations returns lines with the duration after "failed pulls
// over " replaced by <duration>.
func withoutDurations(lines []string) []string {
	duration := regexp.MustCompile(`( failed pulls? over )[0-9.a-zµ]+`)
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = duration.ReplaceAllString(line, "${1}<duration>")
	}
	return out
}

// A pull that fails with another cause than the first failure warns with
// the count of failed pulls so far, 2 on the second failure.
func TestPull_WarnsOfACauseChangeOnTheSecondFailureWithTheCount2(t *testing.T) {
	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	rec := &recorder{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: &loader{}}, nil, rec)
	for _, code := range []int{500, 503} {
		status.Store(int32(code))
		p.pull(context.Background())
	}

	want := []string{
		fmt.Sprintf("warn: policies: pull failed, keeping the previous snapshots: fetch policySets: "+
			"%s/access/v3/config/policySets: HTTP 500: \"{}\"", srv.URL),
		fmt.Sprintf("warn: policies: pull failed with another cause, 2 failed pulls over <duration>, keeping the "+
			"previous snapshots: fetch policySets: %s/access/v3/config/policySets: HTTP 503: \"{}\"", srv.URL),
	}
	if got := withoutDurations(rec.snapshot()); !reflect.DeepEqual(got, want) {
		t.Errorf("lines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A fetch follows a redirect on the origin of the source with the token,
// and an error of the answer or of the transport names the origin of the
// redirect target, whose path the server wrote; a redirect to
// another port of the host gets no request, so the token stays with the
// source, and its error names the url that redirected and the setting to
// change.
func TestPull_FetchFollowsARedirectOnlyOnTheOriginOfTheSource(t *testing.T) {
	var elsewhere []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere = append(elsewhere, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(other.Close)
	for _, tc := range []struct {
		name     string
		location func(src *httptest.Server) string
		want     string   // the start of the error
		wantAuth []string // the Authorization the routes of the source other than /x received
	}{
		{"a route of the source that answers 500", func(src *httptest.Server) string { return src.URL + "/moved" },
			`the redirect target on <src> (from <src>/x): HTTP 500: "boom"`, []string{"Bearer agent-token"}},
		{"a route of the source whose answer breaks off", func(src *httptest.Server) string { return src.URL + "/short" },
			"read response from the redirect target on <src> (from <src>/x): unexpected EOF", []string{"Bearer agent-token"}},
		{"a route of the source that answers no HTTP", func(src *httptest.Server) string { return src.URL + "/garbled" },
			"Get the redirect target on <src> (from <src>/x): net/http: HTTP/1.x transport connection broken: malformed HTTP response", []string{"Bearer agent-token"}},
		{"another port of the host", func(*httptest.Server) string { return other.URL + "/moved" },
			"<src>/x answered 302 with a redirect to " + other.URL + ", which is not followed: another port; " +
				"set AUTHZ_PAP_CLIENT_SOURCE_URL to a base url whose routes answer without a redirect", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var auth []string
			var src *httptest.Server
			src = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/x" {
					http.Redirect(w, r, tc.location(src), http.StatusFound)
					return
				}
				auth = append(auth, r.Header.Get("Authorization"))
				if r.URL.Path == "/short" {
					w.Header().Set("Content-Length", "100")
					_, _ = w.Write([]byte("{"))
					return
				}
				if r.URL.Path == "/garbled" {
					if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
						_, _ = conn.Write([]byte("garbled\r\n\r\n"))
						_ = conn.Close()
					}
					return
				}
				http.Error(w, "boom", http.StatusInternalServerError)
			}))
			t.Cleanup(src.Close)
			want := strings.ReplaceAll(tc.want, "<src>", src.URL)
			p := New(Config{SourceURL: src.URL, Interval: time.Hour, HTTPTimeout: 2 * time.Second}, nil, &recorder{})

			_, err := p.fetch(context.Background(), "/x", "agent-token")

			if err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("fetch redirected to %s: %v, want an error that starts with %q", tc.location(src), err, want)
			}
			if len(elsewhere) != 0 {
				t.Errorf("fetch redirected to %s: the other port received Authorization %q, want no request",
					tc.location(src), elsewhere)
			}
			if !slices.Equal(auth, tc.wantAuth) {
				t.Errorf("fetch redirected to %s: the source's other routes received Authorization %q, want %q",
					tc.location(src), auth, tc.wantAuth)
			}
		})
	}
}

// When a read fails at a hidden URL, the error identifies the kind of
// failure. Its original text could expose the address and port parsed
// from a password. This applies both after a redirect and when a slash
// in a configured password puts the @ outside the user information.
func TestPull_FetchNamesABrokenAnswerAtAHiddenURLByTheKindOfItsCause(t *testing.T) {
	reset := &net.OpError{Op: "read", Net: "tcp",
		Source: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 40000},
		Addr:   &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 123},
		Err:    &os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET}}
	for _, tc := range []struct {
		name, source, redirect string
	}{
		{"a url a redirect made", "http://pap:8080", "/m@x"},
		{"a configured url with an @ outside the user information", "http://u:123/ss@pap:8080", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New(Config{SourceURL: tc.source, Interval: time.Hour}, nil, &recorder{})
			p.client = httpclient.New(2*time.Second, roundTripper(func(r *http.Request) (*http.Response, error) {
				if tc.redirect != "" && strings.HasSuffix(r.URL.Path, "/x") {
					return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {tc.redirect}},
						Body: http.NoBody, Request: r}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(failingReader{reset}), Request: r}, nil
			}), nil)

			_, err := p.fetch(context.Background(), "/x", "agent-token")

			at := httpclient.HiddenURL
			if tc.redirect != "" {
				at = "the redirect target on " + httpclient.HiddenURL + " (from " + tc.source + "/x)"
			}
			want := "read response from " + at + ": connection reset by peer"
			if err == nil || err.Error() != want {
				t.Errorf("fetch of an answer that breaks off at %s%s: %v, want %q", tc.source, tc.redirect, err, want)
			}
		})
	}
}

// roundTripper is an [http.RoundTripper] that answers every request with f.
type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// failingReader is a body whose every read fails with err.
type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// Two failures have one cause when they fail at one step for one class of
// cause, whatever the source wrote in its body: a 503 whose body carries a
// fresh request id is one cause, a 503 after a refused connection another.
func TestPull_ComparesFailuresByTheirCauseNotTheirText(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, `{"requestId": "%d"}`, requests.Add(1))
	}))
	t.Cleanup(srv.Close)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	rec := &recorder{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: &loader{}}, nil, rec)
	for _, source := range []string{srv.URL, srv.URL, srv.URL, closed.URL, closed.URL, srv.URL} {
		p.cfg.SourceURL = source
		p.pull(context.Background())
	}

	var levels []string
	for _, line := range rec.snapshot() {
		level, _, _ := strings.Cut(line, ":")
		levels = append(levels, level)
	}
	want := []string{"warn", "debug", "debug", "warn", "debug", "warn"}
	if !reflect.DeepEqual(levels, want) {
		t.Errorf("levels = %q, want %q; lines:\n%s", levels, want, strings.Join(rec.snapshot(), "\n"))
	}
}

// A load that fails for another reason than the previous one warns again,
// and a redirect to a fresh query on the origin of the source is one cause.
func TestPull_WarnsForEachLoadCauseAndKeysAnAnswerByItsOrigin(t *testing.T) {
	srv, _ := source(t, http.StatusOK)
	snaps := &loader{}
	rec := &recorder{}
	p := New(Config{SourceURL: srv.URL, Interval: time.Hour, Snapshots: snaps}, nil, rec)
	for _, err := range []error{errors.New("no policySets array"), errors.New("no pips array"), errors.New("no pips array")} {
		snaps.mu.Lock()
		snaps.err = err
		snaps.mu.Unlock()
		p.pull(context.Background())
	}

	var requests atomic.Int32
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/answer" {
			http.Redirect(w, r, fmt.Sprintf("/answer?request=%d", requests.Add(1)), http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(redirecting.Close)
	p.cfg.SourceURL = redirecting.URL
	for range 3 {
		p.pull(context.Background())
	}

	var levels []string
	for _, line := range rec.snapshot() {
		level, _, _ := strings.Cut(line, ":")
		levels = append(levels, level)
	}
	want := []string{"warn", "warn", "debug", "warn", "debug", "debug"}
	if !reflect.DeepEqual(levels, want) {
		t.Errorf("levels = %q, want %q; lines:\n%s", levels, want, strings.Join(rec.snapshot(), "\n"))
	}
}

// A connection closed before the answer and a malformed answer are two
// causes, and so are an answer cut short and a broken chunk; two malformed
// answers that differ in their first bytes are one.
func TestPull_TellsBrokenAnswersApartByTheirCause(t *testing.T) {
	cut := "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{"
	chunked := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"
	rec := &recorder{}
	p := New(Config{Interval: time.Hour, Snapshots: &loader{}}, nil, rec)
	for _, reply := range []string{"", "garbage\r\n\r\n", "rubbish\r\n\r\n", cut, chunked} {
		p.cfg.SourceURL = rawServer(t, reply)
		p.pull(context.Background())
	}

	var levels []string
	for _, line := range rec.snapshot() {
		level, _, _ := strings.Cut(line, ":")
		levels = append(levels, level)
	}
	want := []string{"warn", "warn", "debug", "warn", "warn"}
	if !reflect.DeepEqual(levels, want) {
		t.Errorf("levels = %q, want %q; lines:\n%s", levels, want, strings.Join(rec.snapshot(), "\n"))
	}
}

// rawServer is the url of a TCP server that reads the head of each request,
// writes reply as it is, and closes the connection.
func rawServer(t *testing.T, reply string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = http.ReadRequest(bufio.NewReader(conn))
			_, _ = io.WriteString(conn, reply)
			_ = conn.Close()
		}
	}()
	return "http://" + ln.Addr().String()
}

// Two failures of one cause give one key however the source spells them: a
// syntax error at another byte of the export, and an origin with another
// case or with its default port written out. A syntax error in the other
// document is another cause.
func TestFailureKeyIgnoresHowTheSourceSpellsOneCause(t *testing.T) {
	syntaxIn := func(export, doc string) error {
		var v any
		return fmt.Errorf("load snapshots: %s: %w", export, json.Unmarshal([]byte(doc), &v))
	}
	syntax := func(doc string) error { return syntaxIn("policy sets export", doc) }
	if a, b := failureKey(syntax(`{"a": x}`)), failureKey(syntax(`{"a": y}`)); a != b {
		t.Errorf("failureKey of two syntax errors = %q and %q, want one key", a, b)
	}
	if a, b := failureKey(syntax(`{"a": x}`)), failureKey(errors.New("load snapshots: PIP export: no pips array")); a == b {
		t.Errorf("failureKey of a syntax error and a missing array = %q for both, want two keys", a)
	}
	if a, b := failureKey(syntax(`{"a": x}`)), failureKey(syntaxIn("PIP export", `{"a": x}`)); a == b {
		t.Errorf("failureKey of syntax errors in the two exports = %q for both, want two keys", a)
	}
	for _, raw := range []string{"http://Source.example", "HTTP://source.example:80"} {
		u, _ := url.Parse(raw)
		if got, want := origin(u), "http://source.example:80"; got != want {
			t.Errorf("origin(%s) = %q, want %q", raw, got, want)
		}
	}
}
