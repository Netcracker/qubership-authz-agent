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

package regobuiltins

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"authz-agent/internal/httpclient"
)

// stoppedClock sets the clock of r to a time that moves only when the
// returned function adds to it.
func stoppedClock(r *PIPLog) func(time.Duration) {
	at := time.Unix(0, 0)
	r.now = func() time.Time { return at }
	return func(d time.Duration) { at = at.Add(d) }
}

// A PIP that keeps switching between failing and answering writes at most
// one warning per way of failing and one informational record per
// recordInterval, however many calls it gets; a state that changed inside
// the interval is recorded by the first call after it.
func TestPIPLog_BoundsTheRecordsOfAPIPThatSwitchesState(t *testing.T) {
	var log records
	r := NewPIPLog(&log)
	advance := stoppedClock(r)
	a := source{pip: "subject.a"}
	at := httpclient.At{URL: mustURL(t, "http://pip.example/a")}

	for range 1000 {
		r.status(a, http.StatusNotFound, at)
		r.ok(a)
		r.failed(a, codeTimeout, "timeout http://pip.example", func() string { return "timeout" })
	}
	advance(recordInterval)
	r.status(a, http.StatusNotFound, at)

	notFound := `warn: PIP "subject.a": http://pip.example/a answered 404, and the agent reads only 200, so the PIP ` +
		`fails; make the service answer 200, or set the url of the PIP to an address that does`
	want := records{
		notFound,
		`info: PIP "subject.a": a call succeeded, so the PIP answers again after the failure logged earlier`,
		"warn: timeout",
		notFound,
	}
	if !slices.Equal(log, want) {
		t.Errorf("records of 3000 calls in a minute and one after it =\n%s\nwant\n%s",
			strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
	if got := testutil.ToFloat64(r.calls.WithLabelValues("", "subject.a", outcomeStatus)); got != 1001 {
		t.Errorf("authz_agent_pip_calls_total{pip=\"subject.a\", outcome=\"status\"} = %v, want 1001", got)
	}
}

// Two tenants' PIPs of one name have a state and counters each: a PIP that
// fails for one tenant and answers for the other writes one warning and no
// informational record.
func TestPIPLog_KeepsTheStateOfEachTenantApart(t *testing.T) {
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/forbidden" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`1`))
	})
	var log records
	r := NewPIPLog(&log)
	h := &HTTP{Token: ownToken, Log: r}
	tenantA := WithTenant(h.Context(context.Background()), "A")
	tenantB := WithTenant(h.Context(context.Background()), "B")

	for range 3 {
		_, _ = sendEval(t, tenantA, `nc.http.send({"url": "`+srv.URL+`/forbidden", "pip": "subject.a", "raise_error": false})`)
		_, _ = sendEval(t, tenantB, `nc.http.send({"url": "`+srv.URL+`/ok", "pip": "subject.a", "raise_error": false})`)
	}

	want := records{`warn: PIP "subject.a" of tenant "A": ` + srv.URL + `/forbidden answered 403, and the agent reads ` +
		`only 200, so the PIP fails; make the service answer 200, or set the url of the PIP to an address that does`}
	if !slices.Equal(log, want) {
		t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range []struct{ tenant, outcome string }{{"A", outcomeStatus}, {"B", outcomeOK}} {
		if got := testutil.ToFloat64(r.calls.WithLabelValues(c.tenant, "subject.a", c.outcome)); got != 3 {
			t.Errorf("authz_agent_pip_calls_total{tenant=%q, pip=\"subject.a\", outcome=%q} = %v, want 3",
				c.tenant, c.outcome, got)
		}
	}
}

// An answer of 200 whose body ReadAnswer does not read fails the PIP: it is
// counted with the outcome body and warns, and a PIP that failed before
// gets no record that it answers again.
func TestPIPLog_A200WithABodyThatIsNotJSONFails(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"a page", `<html>login</html>`},
		{"truncated JSON", `{"a":`},
		{"white space", "  \n"},
		{"a string of invalid UTF-8", "[\"v\", \"\xff\"]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/500" {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				_, _ = w.Write([]byte(tc.body))
			})
			var log records
			r := NewPIPLog(&log)
			ctx := WithCalls((&HTTP{Token: ownToken, Log: r}).Context(context.Background()))

			for _, path := range []string{"/500", "/body"} {
				_, _ = sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+path+`", "pip": "subject.a", "raise_error": false})`)
			}

			for outcome, want := range map[string]float64{outcomeOK: 0, outcomeBody: 1} {
				if got := testutil.ToFloat64(r.calls.WithLabelValues("", "subject.a", outcome)); got != want {
					t.Errorf("authz_agent_pip_calls_total{pip=\"subject.a\", outcome=%q} = %v, want %v", outcome, got, want)
				}
			}
			want := `warn: PIP "subject.a": ` + srv.URL + `/body answered 200 with a body that is not JSON in UTF-8, so the ` +
				`PIP fails; make the service answer JSON in UTF-8, or set the url of the PIP to an address that does`
			if len(log) != 2 || log[1] != want {
				t.Errorf("records =\n%s\nwant the warning of the 500, then\n%s", strings.Join(log, "\n"), want)
			}
			if got := FailedPIPs(ctx); !slices.Equal(got, []string{"subject.a"}) {
				t.Errorf("FailedPIPs = %q, want [subject.a]", got)
			}
		})
	}
}

// An empty body and a JSON value answered with 200 count as ok.
func TestPIPLog_A200WithAnEmptyOrJSONBodyCountsOK(t *testing.T) {
	for _, body := range []string{"", `1`, ` {"a": [1]} `} {
		srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
		r := NewPIPLog(&records{})
		ctx := (&HTTP{Token: ownToken, Log: r}).Context(context.Background())
		_, _ = sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+`", "pip": "subject.a", "raise_error": false})`)
		if got := testutil.ToFloat64(r.calls.WithLabelValues("", "subject.a", outcomeOK)); got != 1 {
			t.Errorf("authz_agent_pip_calls_total{outcome=\"ok\"} after a 200 with body %q = %v, want 1", body, got)
		}
	}
}

// The counters reach /prometheus only through the PIPLog registered as a
// collector, so a registry that gathers it holds all three families.
func TestPIPLog_CollectsCallsRedirectsAndRefusals(t *testing.T) {
	r := NewPIPLog(nil)
	a := source{tenant: "A", pip: "subject.a"}
	r.ok(a)
	r.refused(a, RefusedTooBigValue, "too many elements")
	r.record(a, nil, mustURL(t, "http://pip.example/a"),
		httpclient.At{URL: mustURL(t, "http://pip.example/b"), Redirected: true, OriginShown: true})
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatalf("Register(PIPLog): %v", err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	var names []string
	for _, f := range families {
		names = append(names, f.GetName())
		switch f.GetName() {
		case "authz_agent_pip_answers_refused_total":
			if !strings.Contains(f.GetHelp(), "strings, member keys and numbers") {
				t.Errorf("help does not say which bytes count: %q", f.GetHelp())
			}
		case "authz_agent_pip_calls_total":
			if !strings.Contains(f.GetHelp(), "too many policies") {
				t.Errorf("help does not say what limits a scope: %q", f.GetHelp())
			}
		}
	}
	if want := []string{"authz_agent_pip_answers_refused_total", "authz_agent_pip_calls_total", "authz_agent_pip_redirects_total"}; !slices.Equal(names, want) {
		t.Errorf("families gathered from PIPLog = %q, want %q", names, want)
	}
}

// A record waits a whole recordInterval: a warning of the same way and the
// record that the PIP answers again are not written a nanosecond before it,
// and the first call after it writes the one that is due.
func TestPIPLog_WritesARecordDueInsideTheIntervalAtTheFirstCallAfterIt(t *testing.T) {
	var log records
	r := NewPIPLog(&log)
	advance := stoppedClock(r)
	a := source{pip: "subject.a"}
	at := httpclient.At{URL: mustURL(t, "http://pip.example/a")}

	r.status(a, http.StatusNotFound, at)
	r.ok(a)
	r.failed(a, codeTimeout, "timeout http://pip.example", func() string { return "timeout" })
	advance(recordInterval - time.Nanosecond)
	r.ok(a)
	r.status(a, http.StatusNotFound, at)
	r.ok(a)
	if len(log) != 3 {
		t.Errorf("records a nanosecond before the interval ends =\n%s\nwant the 3 written at its start",
			strings.Join(log, "\n"))
	}
	advance(time.Nanosecond)
	r.status(a, http.StatusNotFound, at)
	r.ok(a)

	answers := `info: PIP "subject.a": a call succeeded, so the PIP answers again after the failure logged earlier`
	notFound := `warn: PIP "subject.a": http://pip.example/a answered 404, and the agent reads only 200, so the PIP ` +
		`fails; make the service answer 200, or set the url of the PIP to an address that does`
	if want := (records{notFound, answers, "warn: timeout", notFound, answers}); !slices.Equal(log, want) {
		t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
}

// A source that fails in more than maxWays ways inside one interval warns
// once for each of the first maxWays and once for all the others together.
func TestPIPLog_SharesOneIntervalAmongTheWaysPastMaxWays(t *testing.T) {
	var log records
	r := NewPIPLog(&log)
	advance := stoppedClock(r)
	a := source{pip: "subject.a"}
	fail := func(i int) {
		way := "transport http://pip" + strconv.Itoa(i) + ".example"
		r.failed(a, codeTransport, way, func() string { return way })
	}

	for i := range maxWays + 2 {
		fail(i)
	}
	if got := len(log); got != maxWays+1 {
		t.Errorf("warnings of %d ways in one interval = %d, want %d:\n%s", maxWays+2, got, maxWays+1,
			strings.Join(log, "\n"))
	}
	advance(recordInterval)
	fail(maxWays + 1)
	if got := len(log); got != maxWays+2 {
		t.Errorf("warnings after the interval = %d, want %d", got, maxWays+2)
	}
}

// Past maxWarned sources a new source writes no warning, and its calls are
// still counted.
func TestPIPLog_WarnsForNoNewSourcePastMaxWarned(t *testing.T) {
	var log records
	r := NewPIPLog(&log)
	stoppedClock(r)
	at := httpclient.At{URL: mustURL(t, "http://pip.example/a")}
	for i := range maxWarned + 1 {
		r.status(source{pip: "subject.p" + strconv.Itoa(i)}, http.StatusNotFound, at)
	}

	if got := len(log); got != maxWarned {
		t.Errorf("warnings of %d failing sources = %d, want %d", maxWarned+1, got, maxWarned)
	}
	last := "subject.p" + strconv.Itoa(maxWarned)
	if got := testutil.ToFloat64(r.calls.WithLabelValues("", last, outcomeStatus)); got != 1 {
		t.Errorf("authz_agent_pip_calls_total{pip=%q, outcome=\"status\"} = %v, want 1", last, got)
	}
}

// A value the agent refuses after its call counted ok counts under its
// reason each time, warns at most once per recordInterval for each reason,
// and leaves the state of the PIP alone: the next ok call writes no record
// that the PIP answers again.
func TestPIPLog_CountsARefusedAnswerAndWarnsOncePerIntervalAndReason(t *testing.T) {
	var log records
	r := NewPIPLog(&log)
	advance := stoppedClock(r)
	a := source{pip: "subject.permissionScope"}

	for range 100 {
		r.ok(a)
		r.refused(a, RefusedIndex, "a list too big to look up")
		r.refused(a, RefusedTooBigRecord, "records past the limit")
	}
	advance(recordInterval)
	r.ok(a)
	r.refused(a, RefusedIndex, "a list too big to look up")

	want := records{
		`warn: PIP "subject.permissionScope": a list too big to look up`,
		`warn: PIP "subject.permissionScope": records past the limit`,
		`warn: PIP "subject.permissionScope": a list too big to look up`,
	}
	if !slices.Equal(log, want) {
		t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
	for reason, want := range map[string]float64{RefusedIndex: 101, RefusedTooBigRecord: 100} {
		if got := testutil.ToFloat64(r.refusals.WithLabelValues("", a.pip, reason)); got != want {
			t.Errorf(`authz_agent_pip_answers_refused_total{reason=%q} = %v, want %v`, reason, got, want)
		}
	}
	if got := testutil.CollectAndCount(r.calls); got != 1 {
		t.Errorf("series of authz_agent_pip_calls_total = %d, want 1 (outcome ok)", got)
	}
}

func TestPIPLog_RecoveryFollowsTheWarningOfItsSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log records
		r := NewPIPLog(&log)
		a := source{tenant: "a", pip: "subject.g"}
		release := make(chan struct{})
		go r.failed(a, "status", "status 500", func() string {
			<-release
			return "tenant a failed"
		})
		synctest.Wait()
		go r.ok(a)
		synctest.Wait()
		r.failed(source{tenant: "b", pip: a.pip}, "status", "status 500", func() string { return "tenant b failed" })
		close(release)
		synctest.Wait()
		if len(log) != 3 || log[0] != "warn: tenant b failed" || log[1] != "warn: tenant a failed" ||
			!strings.HasPrefix(log[2], `info: PIP "subject.g" of tenant "a"`) {
			t.Errorf("records = %q, want b's warning, a's warning and a's recovery in that order", log)
		}
	})
}

func TestPIPLog_AnUnreadAnswerNamesItsOriginAndRedirect(t *testing.T) {
	for _, tc := range []struct {
		reason, outcome string
		large           bool
	}{
		{"shape", "body", false},
		{"policies", "too_big", true},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			var log records
			events := NewPIPLog(&log)
			h := &HTTP{Token: ownToken, Log: events, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/start" {
					return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/private"}}, Body: http.NoBody, Request: r}, nil
				}
				return answer(r, "{}"), nil
			})}
			ctx := WithAnswerCheck(h.Context(t.Context()), func(Answer) *Unread {
				return &Unread{Way: tc.reason, Why: "unreadable scope", TooBig: tc.large}
			})
			const pip = "subject.permissionScope"
			for _, url := range []string{"http://scope.test/a", "http://scope.test/b", "http://scope.test:8080/start"} {
				sendAt(t, ctx, url, pip)
			}
			if n := testutil.ToFloat64(events.calls.WithLabelValues("", pip, tc.outcome)); n != 3 {
				t.Errorf("outcome %s = %v, want 3", tc.outcome, n)
			}
			var unread []string
			for _, line := range log {
				if strings.Contains(line, "unreadable scope") {
					unread = append(unread, line)
				}
			}
			if len(unread) != 2 || !strings.Contains(unread[0], "http://scope.test/a") ||
				!strings.Contains(unread[1], "http://scope.test:8080/start") || !strings.Contains(unread[1], "redirect") ||
				strings.Contains(unread[1], "/private") {
				t.Errorf("warnings = %q, want the direct URL and the redirect from the other origin", unread)
			}
		})
	}
}

// Each warning that tells the operator to move a source names the setting
// that source takes its address from. The entitlements service and the
// permission scope service take a base url there, so their warnings ask for
// one rather than for the address that answered.
func TestPIPLog_NamesTheSettingTheAddressOfASourceComesFrom(t *testing.T) {
	for _, tc := range []struct{ pip, unusable, refused, followed string }{
		{"subject.a",
			"set the url of the PIP to an address that does",
			"set the url of the PIP to the address that answers",
			"set the url of the PIP to the final Location that a call of http://pip.example/a gets with the PIP's " +
				"configured HTTP method, the agent's token and the same query and body"},
		{EntitlementsPIP,
			"set AUTHZ_ENTITLEMENTS_URL to the base URL of a service that does",
			"set AUTHZ_ENTITLEMENTS_URL to a base URL whose routes answer without a redirect",
			"set AUTHZ_ENTITLEMENTS_URL to a base URL whose routes answer without a redirect; the final Location " +
				"that a call of http://pip.example/a gets with the agent's token shows where the service answers"},
		{ScopePIP,
			"set the url of the PERMISSION_SCOPE PIP to the base URL of a service that does",
			"set the url of the PERMISSION_SCOPE PIP to a base URL whose routes answer without a redirect",
			"set the url of the PERMISSION_SCOPE PIP to a base URL whose routes answer without a redirect; the " +
				"final Location that a call of http://pip.example/a gets with the agent's token shows where the " +
				"service answers"},
	} {
		t.Run(tc.pip, func(t *testing.T) {
			var log records
			r := NewPIPLog(&log)
			src := source{pip: tc.pip}
			from := mustURL(t, "http://pip.example/a")
			at := httpclient.At{URL: from}
			to := httpclient.At{URL: mustURL(t, "http://pip.example/b"), Redirected: true, OriginShown: true}
			refused := &httpclient.RedirectError{Refusal: httpclient.Refusal{Why: "another port", Outcome: "another_port"},
				From: at, Status: http.StatusFound, Location: to}

			r.status(src, http.StatusNotFound, at)
			r.body(src, at)
			r.record(src, refused, from, to)
			r.record(src, nil, from, to)

			want := []string{tc.unusable, tc.unusable, tc.refused, tc.followed}
			if len(log) != len(want) {
				t.Fatalf("warnings of 4 failures and redirects =\n%s\nwant %d", strings.Join(log, "\n"), len(want))
			}
			for i, remedy := range want {
				if !strings.HasSuffix(log[i], remedy) {
					t.Errorf("warning %d = %q, want one that ends %q", i+1, log[i], remedy)
				}
			}
		})
	}
}
