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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/internal/httpclient"
)

// Outcomes of a call of a PIP, the outcome label of the calls counter of
// [PIPLog]. Each but outcomeOK fails the source the call is made for.
const (
	// outcomeOK is an answer of status 200 whose body [ReadAnswer] reads:
	// empty, or one JSON value.
	outcomeOK = "ok"
	// outcomeStatus is an answer of a status other than 200.
	outcomeStatus = "status"
	// outcomeBody is an answer of status 200 whose body is not one JSON
	// value, such as the page of a proxy, or one whose caller cannot read
	// its shape ([Unread]).
	outcomeBody = "body"
	// outcomeTooBig is an answer whose body is over [maxResponseBody], or
	// would take the answers of its decision request past
	// [maxRequestDecoded], or one that holds more than its caller reads
	// ([Unread.TooBig]).
	outcomeTooBig = "too_big"
	// outcomeURL is a call not made because its url is refused: a value
	// of a placeholder the url may not hold, or a url [CheckURL] refuses.
	outcomeURL = "url"
	// outcomeAttributes is a call not made because its requestAttributes
	// read a value the agent cannot read: one that a limit refuses, or that
	// the declarations of the tenant fail.
	outcomeAttributes = "request_attributes"
)

// Reasons the agent refuses a value of a source, after a call that counted
// under the outcome ok or after a lookup in the mapping tables, which makes no
// call: the reason label of the refusals counter of [PIPLog]
// ([NoteRefusedAnswer]). Each fails the source for the decision request, except
// that RefusedIndex fails a source other than [ScopePIP] only for the decisions
// that look a value up in it.
const (
	// RefusedTooBigRecord is a record that would take what the decision
	// request keeps past [maxRequestDecoded] ([Charge]).
	RefusedTooBigRecord = "too_big_record"
	// RefusedIndex is a value whose index is too big to look up in linear
	// time.
	RefusedIndex = "index"
	// RefusedTooBigValue is a value over a limit on its elements, on the
	// length of each of its texts, or on its texts together, or an answer in
	// which the selection of a jsonPath stopped at its work limit.
	RefusedTooBigValue = "too_big_value"
)

// Names of the sources that are not a PIP a policy names: a call of one goes
// by its name in the records and counters of [PIPLog] and in the reason of a
// denial.
const (
	// EntitlementsPIP is the entitlements service.
	EntitlementsPIP = "subject.entitledResources"
	// ScopePIP is the permission scope service.
	ScopePIP = "subject.permissionScope"
)

// Logger writes the records of [PIPLog] to the log of the service.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
}

// maxWarned bounds each of the two sets of keys [PIPLog] remembers: the
// PIPs whose failures and recoveries it records, and the warnings it writes
// once for the life of the process. Past either bound a key it has not seen
// gets no record, and the counters still count.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxWarned = 1024

// recordInterval is the shortest time between two warnings of one PIP that
// fails in the same way, and between two records that it answers again.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const recordInterval = time.Minute

// maxWays bounds how many ways of failing of one source get a rate limit of
// their own; any further way shares a single one.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxWays = 8

// source is a PIP of a tenant, the key of the state and the records of
// [PIPLog]: two tenants may declare PIPs of one name.
type source struct {
	tenant, pip string
}

// String names s in a record.
func (s source) String() string {
	if s.tenant == "" {
		return "PIP " + strconv.Quote(s.pip)
	}
	return "PIP " + strconv.Quote(s.pip) + " of tenant " + strconv.Quote(s.tenant)
}

// addressSetting returns the setting the url of a call of s comes from, and
// whether the agent appends a path of its own to it, so that the setting
// takes a base url rather than the url of the call.
func (s source) addressSetting() (setting string, base bool) {
	switch s.pip {
	case EntitlementsPIP:
		return "AUTHZ_ENTITLEMENTS_URL", true
	case ScopePIP:
		return "the url of the PERMISSION_SCOPE PIP", true
	}
	return "the url of the PIP", false
}

// serveElsewhere is the remedy for a source whose answer the agent cannot
// use: to point it at a service that answers as the agent reads.
func (s source) serveElsewhere() string {
	setting, base := s.addressSetting()
	if base {
		return "set " + setting + " to the base URL of a service that does"
	}
	return "set " + setting + " to an address that does"
}

// withoutRedirect is the remedy for a redirect the agent does not follow.
func (s source) withoutRedirect() string {
	setting, base := s.addressSetting()
	if base {
		return "set " + setting + " to a base URL whose routes answer without a redirect"
	}
	return "set " + setting + " to the address that answers"
}

// afterRedirect is the remedy for a redirect of a call of from that the
// agent follows. The warning names only the origin of the Location, so the
// remedy also says how to read the whole of it.
func (s source) afterRedirect(from string) string {
	setting, base := s.addressSetting()
	if base {
		return s.withoutRedirect() + "; the final Location that a call of " + from +
			" gets with the agent's token shows where the service answers"
	}
	return "set " + setting + " to the final Location that a call of " + from +
		" gets with the PIP's configured HTTP method, the agent's token and the same query and body"
}

// sourceOf returns the PIP pip of the tenant ctx carries ([WithTenant]).
func sourceOf(ctx context.Context, pip string) source {
	tenant, _ := ctx.Value(tenantKey{}).(string)
	return source{tenant: tenant, pip: pip}
}

type tenantKey struct{}

// WithTenant returns a copy of ctx in which the calls of nc.http.send are
// counted and logged as calls of the PIPs of tenant.
func WithTenant(ctx context.Context, tenant string) context.Context {
	return context.WithValue(ctx, tenantKey{}, tenant)
}

// sourceState is what [PIPLog] remembers of one source.
type sourceState struct {
	// written closes after the most recently scheduled record is written.
	written chan struct{}
	// reported is the way of failing the last record of the source
	// reported, "" where the last record was a recovery or there is none.
	reported string
	// warned holds when each way of failing was last warned about.
	warned map[string]time.Time
	// recovered is when the last record that the source answers again was
	// written.
	recovered time.Time
}

// PIPLog counts source calls, redirects and values refused after a
// successful call or a mapping lookup. Its warnings can name the URL
// of a call. The internal reason for a denial omits it.
// Each PIP is told apart by its name and the tenant of the decision request
// that calls it.
//
// A failed call is a state of its PIP. A failure in another way than the
// one the last record reported (another status or origin, a timeout after a
// status) is a warning, and a call that succeeds after a warning is an
// informational record; a call with no token to present writes neither. A
// PIP writes at most one warning per way of failing and one informational
// record per [recordInterval], so a PIP that keeps switching between failing
// and answering writes a bounded number of records. A change of state that
// falls inside that interval is recorded by the next call of the PIP after
// it, where the state still differs from the last record.
//
// Two warnings are written once for the life of the process: of a redirect
// the call follows, per PIP and origin, and of a call that is not made
// because of the values in its url or its requestAttributes, per PIP and
// kind of reason.
//
// A PIPLog is a [prometheus.Collector]; a nil *PIPLog records nothing.
type PIPLog struct {
	calls     *prometheus.CounterVec
	refusals  *prometheus.CounterVec
	redirects *prometheus.CounterVec
	log       Logger
	// now is [time.Now] outside tests.
	now func() time.Time

	mu      sync.Mutex
	sources map[source]*sourceState
	warned  map[warnedKey]bool
}

// warnedKey is a warning [PIPLog] writes once: of src, of a kind, for a
// detail such as an origin.
type warnedKey struct {
	src          source
	kind, detail string
}

// NewPIPLog returns a PIPLog that writes its records to log.
func NewPIPLog(log Logger) *PIPLog {
	return &PIPLog{
		calls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_agent_pip_calls_total",
			Help: "Calls of a PIP, the entitlements service, or the permission scope service, by tenant, PIP, and " +
				"outcome, to find a source that stopped answering: ok (status 200 with an empty body or one JSON " +
				"value), status (any other status), body (status 200 with a body that is not JSON in UTF-8, or a " +
				"permission scope of a shape the agent cannot read), timeout, transport (no connection or a broken response), " +
				"too_big (a body over its size limit, an answer over the memory budget of the decision request, " +
				"or a permission scope with too many policies), redirect (a redirect not followed), " +
				"no_token (the agent has no token to present), url (no call made, for a url or a value in it the " +
				"agent refuses), or request_attributes (no call made, because requestAttributes read a " +
				"value that a limit refuses or that the tenant's PIP declarations fail). Every outcome but ok fails " +
				"the source; what the agent refuses of an ok answer " +
				"is counted in authz_agent_pip_answers_refused_total. Equal calls of one decision request count " +
				"once; a call whose decision request ended first, cancelled or past its deadline, is not counted.",
		}, []string{"tenant", "pip", "outcome"}),
		refusals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_agent_pip_answers_refused_total",
			Help: "Values refused after a successful call or a mapping lookup, by tenant, PIP and reason. " +
				"Reasons are too_big_record (a derived record would exceed the memory budget of the request), index " +
				"(a list of equal elements written differently is too big to look up in linear time), or " +
				"too_big_value (too many elements or too many bytes in strings, member keys and numbers, " +
				"individually or in total, or an answer in which the jsonPath of the PIP stopped at its work limit). " +
				"A refusal fails the source for the decision request, except that index fails a source other than " +
				"the permission scope only for the decisions that need this lookup, which a list on the left of " +
				"IS SUBSET or IS NOT SUBSET can need.",
		}, []string{"tenant", "pip", "reason"}),
		redirects: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_agent_pip_redirects_total",
			Help: "Redirects in answers of a PIP, the entitlements service, or the permission scope service, by " +
				"tenant, PIP, and outcome: followed, or refused because the Location names another host " +
				"(another_host), another port (another_port), or another scheme (another_scheme), is not a 303 of a " +
				"request other than GET (method), or exceeds the redirect limit of the call (too_many). " +
				"A source with any such redirect has a url the operator should replace: the url of the PIP, or, for " +
				"the entitlements service and the permission scope service, a base url, AUTHZ_ENTITLEMENTS_URL " +
				"and the url of the PERMISSION_SCOPE PIP, whose routes answer without a redirect.",
		}, []string{"tenant", "pip", "outcome"}),
		log:     log,
		now:     time.Now,
		sources: map[source]*sourceState{},
		warned:  map[warnedKey]bool{},
	}
}

// Describe implements [prometheus.Collector].
func (r *PIPLog) Describe(ch chan<- *prometheus.Desc) {
	r.calls.Describe(ch)
	r.refusals.Describe(ch)
	r.redirects.Describe(ch)
}

// Collect implements [prometheus.Collector].
func (r *PIPLog) Collect(ch chan<- prometheus.Metric) {
	r.calls.Collect(ch)
	r.refusals.Collect(ch)
	r.redirects.Collect(ch)
}

// count counts a call of src that ended in outcome.
func (r *PIPLog) count(src source, outcome string) {
	r.calls.WithLabelValues(src.tenant, src.pip, outcome).Inc()
}

// first reports whether key is new, and remembers it while fewer than
// maxWarned keys are.
func (r *PIPLog) first(key warnedKey) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.warned[key] || len(r.warned) >= maxWarned {
		return false
	}
	r.warned[key] = true
	return true
}

// state returns what r remembers of src, nil where it remembers nothing and
// create is false or maxWarned sources are remembered. r.mu is held.
func (r *PIPLog) state(src source, create bool) *sourceState {
	st := r.sources[src]
	if st == nil && create && len(r.sources) < maxWarned {
		st = &sourceState{warned: map[string]time.Time{}}
		r.sources[src] = st
	}
	return st
}

// schedule orders the writes of this source by their state transitions.
// The caller holds the log mutex here and releases it before running the
// returned function, so another source can log while this one waits.
func (st *sourceState) schedule(write func()) func() {
	previous, done := st.written, make(chan struct{})
	st.written = done
	return func() {
		defer close(done)
		if previous != nil {
			<-previous
		}
		write()
	}
}

// ok counts a call of src that succeeded, and writes an informational
// record where the last record of src reported a failure, at most once per
// recordInterval.
func (r *PIPLog) ok(src source) {
	if r == nil {
		return
	}
	r.count(src, outcomeOK)
	if r.log == nil {
		return
	}
	r.mu.Lock()
	st := r.state(src, false)
	now := r.now()
	if st == nil || st.reported == "" || now.Sub(st.recovered) < recordInterval {
		r.mu.Unlock()
		return
	}
	st.reported, st.recovered = "", now
	write := st.schedule(func() {
		r.log.Infof("%s: a call succeeded, so the PIP answers again after the failure logged earlier", src)
	})
	r.mu.Unlock()
	write()
}

// failed counts a call of src that ended in outcome, and writes the warning
// of warn where the last record of src did not report way, the key of the
// failure, at most once per recordInterval for each way. Past maxWarned
// sources a new one gets no warning. A nil warn only counts the call.
func (r *PIPLog) failed(src source, outcome, way string, warn func() string) {
	if r == nil {
		return
	}
	r.count(src, outcome)
	if warn == nil || r.log == nil {
		return
	}
	r.warn(src, way, true, func() { r.log.Warnf("%s", warn()) })
}

// warn writes a warning of src about way when due. A failed call
// (report true) also changes the state that a recovery clears.
func (r *PIPLog) warn(src source, way string, report bool, log func()) {
	r.mu.Lock()
	st := r.state(src, true)
	if st == nil || report && st.reported == way {
		r.mu.Unlock()
		return
	}
	timed := way
	if _, ok := st.warned[way]; !ok && len(st.warned) >= maxWays {
		timed = ""
	}
	now := r.now()
	if last, ok := st.warned[timed]; ok && now.Sub(last) < recordInterval {
		r.mu.Unlock()
		return
	}
	st.warned[timed] = now
	if report {
		st.reported = way
	}
	write := st.schedule(log)
	r.mu.Unlock()
	write()
}

// refused counts a value of src that the agent refused for reason, and warns
// of why at most once per recordInterval for each reason ([PIPLog.warn]). The
// count of the call that brought the value, where one did, stays ok, and what
// the last record of src reported stays as it is: the next ok call is not a
// recovery, since the call that brought a refused value was ok too.
func (r *PIPLog) refused(src source, reason, why string) {
	if r == nil {
		return
	}
	r.refusals.WithLabelValues(src.tenant, src.pip, reason).Inc()
	if r.log != nil {
		r.warn(src, "refused "+reason, false, func() { r.log.Warnf("%s: %s", src, why) })
	}
}

// Unread says why the caller of a call cannot read the answer of status 200
// that [ReadAnswer] reads: TooBig where the answer holds more than the caller
// reads, counted under the outcome too_big, and otherwise a shape the caller
// cannot read, counted under body. Way names the kind of reason and is one of
// a few fixed texts; Why is the warning after the name of the source, with
// what the operator can change.
type Unread struct {
	Way, Why string
	TooBig   bool
}

// answerCheckKey is the key of the check [WithAnswerCheck] puts in a ctx.
type answerCheckKey struct{}

// WithAnswerCheck returns ctx under which [Send] gives the answer of status
// 200 that [ReadAnswer] reads to check before it counts the call. Where check
// returns an [Unread], the call counts under too_big or body rather than ok,
// fails its source, and warns as any failed call does ([PIPLog.failed]).
// A call that the cache of ctx answers from an equal call is not sent again,
// and check does not see it.
func WithAnswerCheck(ctx context.Context, check func(Answer) *Unread) context.Context {
	return context.WithValue(ctx, answerCheckKey{}, check)
}

// unread counts a call of src whose answer of status 200 its caller cannot
// read, as u says, and warns.
func (r *PIPLog) unread(src source, at httpclient.At, u Unread) {
	outcome := outcomeBody
	if u.TooBig {
		outcome = outcomeTooBig
	}
	r.failed(src, outcome, "unread "+u.Way+" "+httpclient.Origin(at.URL), func() string {
		return src.String() + ": " + at.RequestText(httpclient.ShownURL) + ": " + u.Why
	})
}

// NoteRefusedAnswer notes under ctx that the caller refused, for reason
// ([RefusedTooBigRecord], [RefusedIndex], [RefusedTooBigValue]), a value it
// read from pip, so the caller fails pip for the decision request: the
// [PIPLog] of the [HTTP] in ctx counts it and warns, at most once per recordInterval for each pip
// and reason. why is the warning after the name of the source, with what the
// operator can change. A call that brought the value stays counted under the
// outcome ok, as [Send] counted it; a value of the mapping tables has no
// call.
func NoteRefusedAnswer(ctx context.Context, pip, reason, why string) {
	if h, ok := ctx.Value(httpKey{}).(*HTTP); ok {
		h.Log.refused(sourceOf(ctx, pip), reason, why)
	}
}

// record counts a redirect of the call of src from the url from, the url
// of the PIP, to the Location to, followed where refused is nil. A followed
// redirect warns the first time src redirects to the origin of to, and says
// where to read the address it redirects to; a refused one fails the call
// ([PIPLog.failed]), and its warning names the url that answered with it,
// refused.From, which is from only for the first redirect. A url a
// redirect made is shown as [httpclient.At.RequestText] shows it.
func (r *PIPLog) record(src source, refused *httpclient.RedirectError, from *url.URL, to httpclient.At) {
	if r == nil {
		return
	}
	if refused != nil {
		r.redirects.WithLabelValues(src.tenant, src.pip, refused.Outcome).Inc()
		r.failed(src, codeRedirect, "redirect "+httpclient.Origin(to.URL)+" "+refused.Why, func() string {
			return src.String() + ": " + refused.From.RequestText(httpclient.ShownURL) + " answered " +
				strconv.Itoa(refused.Status) + " with a redirect to " + to.Text(httpclient.ShownURL) +
				", and the agent does not follow it (" + refused.Why + "), so the PIP fails; " +
				src.withoutRedirect()
		})
		return
	}
	r.redirects.WithLabelValues(src.tenant, src.pip, redirectFollowed).Inc()
	if r.log == nil || !r.first(warnedKey{src, "redirect", httpclient.Origin(to.URL)}) {
		return
	}
	shown := httpclient.ShownURL(from)
	r.log.Warnf("%s: %s redirects to a url on %s, and the agent follows it; %s", src, shown,
		to.Text(httpclient.ShownURL), src.afterRedirect(shown))
}

// status records a call of src answered with code by at, a
// status other than 200 ([PIPLog.failed]).
func (r *PIPLog) status(src source, code int, at httpclient.At) {
	if r == nil {
		return
	}
	r.failed(src, outcomeStatus, "status "+strconv.Itoa(code)+" "+httpclient.Origin(at.URL), func() string {
		return src.String() + ": " + at.RequestText(httpclient.ShownURL) + " answered " + strconv.Itoa(code) +
			", and the agent reads only 200, so the PIP fails; make the service answer 200, or " + src.serveElsewhere()
	})
}

// body records a call of src answered by at with status 200
// and a body that is not one JSON value in valid UTF-8 ([PIPLog.failed]).
func (r *PIPLog) body(src source, at httpclient.At) {
	if r == nil {
		return
	}
	r.failed(src, outcomeBody, "body "+httpclient.Origin(at.URL), func() string {
		return src.String() + ": " + at.RequestText(httpclient.ShownURL) + " answered 200 with a body that is not JSON in UTF-8, so " +
			"the PIP fails; make the service answer JSON in UTF-8, or " + src.serveElsewhere()
	})
}

// notMade counts a call of src not made for why, in outcome, and warns the
// first time it sees src refused in outcome for kind. For [outcomeURL], why
// quotes at most one character of the value, which comes from the caller, or
// the whole value where it is . or ..; of the url, it quotes what [CheckURL]
// does. For [outcomeAttributes], why quotes no value.
func (r *PIPLog) notMade(src source, outcome, kind, why string) {
	if r == nil {
		return
	}
	r.count(src, outcome)
	if r.log == nil || !r.first(warnedKey{src, outcome, kind}) {
		return
	}
	r.log.Warnf("%s: call not made (%s), so the PIP fails", src, why)
}

// NoteRefused notes under ctx that call, a call of pip, was not made
// because its url, or a value put into it, is refused for why: [FailedPIPs]
// names pip, and the [PIPLog] of the [HTTP] in ctx counts the call and warns
// about it. Each rule of the generated module that reads the call notes it,
// and so does the substitution of check/filter for a call it does not make;
// under the cache of [WithCalls] a call equal to one noted before is
// counted once, as a call made is.
// For two refused calls to differ where the calls they stand for differ,
// call carries their [CallDigest].
func NoteRefused(ctx context.Context, call *ast.Term, pip, why string) {
	noteRefused(ctx, call, pip, outcomeURL, urlKind(why), why)
}

// urlKind returns the kind of the refusal why of a url: why up to its first
// quote. A quoted part is a character of the caller's value, and remembering
// a warning for each would let callers fill the bound on remembered warnings.
func urlKind(why string) string {
	kind, _, _ := strings.Cut(why, `"`)
	return kind
}

// NoteRefusedBody is [NoteRefused] for a call not made because its
// requestAttributes read a value the agent cannot read, as why says. It warns
// once per pip and kind of refusal, one of a closed set.
func NoteRefusedBody(ctx context.Context, call *ast.Term, pip, kind, why string) {
	noteRefused(ctx, call, pip, outcomeAttributes, kind, why)
}

func noteRefused(ctx context.Context, call *ast.Term, pip, outcome, kind, why string) {
	c, ok := ctx.Value(callsKey{}).(*calls)
	if ok && pip != "" {
		// a refused call is not one its query abandons, so it names its PIP
		// even after the query ended, as a url that do refuses does
		c.fail(pip, "")
	}
	if ok && !c.firstRefusal(call) {
		return
	}
	if h, ok := ctx.Value(httpKey{}).(*HTTP); ok {
		h.Log.notMade(sourceOf(ctx, pip), outcome, kind, why)
	}
}

// callKey is the key of [CallDigest], drawn once per process.
var callKey = func() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}()

// CallDigest returns a digest that tells apart the calls parts identify,
// such as the value put into a url and the body, in hex. It is keyed by a
// secret of the process, so a digest of a short value, such as a subject
// id, cannot be matched against the digests of guessed values.
func CallDigest(parts ...string) string {
	m := hmac.New(sha256.New, callKey)
	for _, p := range parts {
		_, _ = fmt.Fprintf(m, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(m.Sum(nil))
}
