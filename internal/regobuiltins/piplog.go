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
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// Outcomes of a call of a PIP, the outcome label of the calls counter of
// [PIPLog]. Each but outcomeOK fails the source the call is made for.
const (
	// outcomeOK is an answer of status 200 whose body was read.
	outcomeOK = "ok"
	// outcomeStatus is an answer of a status other than 200.
	outcomeStatus = "status"
	// outcomeTooBig is an answer whose body exceeds 8 MiB.
	outcomeTooBig = "too_big"
	// outcomeURL is a call not made because its url is refused: a value
	// of a placeholder the url may not hold, or a url [CheckURL] refuses.
	outcomeURL = "url"
)

// Logger writes the records of [PIPLog] to the log of the service.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
}

// maxWarned bounds the keys [PIPLog] remembers: the PIPs it holds as
// failing, and the pairs of a PIP and a redirect origin or a refused url it
// has warned about. Past the bound a key it has not seen gets no record, and
// the counters still count.
const maxWarned = 1024

// PIPLog counts the calls of PIPs and their redirects, and writes the
// records of the agent's log about them. The records carry the urls, which
// the reason of a denial leaves out since it reaches the caller of the API.
//
// A failed call is a state of its PIP: the first failure of a PIP, and each
// failure in another way than the last (another status or origin, a
// timeout after a status), is a warning, except a call with no token to
// present, which writes none; the next call of the PIP that succeeds is an
// informational record, after which the next failure warns again. A
// redirect the call follows, and a url refused for the value of a
// placeholder, warn once per PIP and origin, or per PIP and kind of reason,
// for the life of the process.
//
// A PIPLog is a [prometheus.Collector]; a nil *PIPLog records nothing.
type PIPLog struct {
	calls     *prometheus.CounterVec
	redirects *prometheus.CounterVec
	log       Logger

	mu sync.Mutex
	// failing holds the way each failing PIP last failed in.
	failing map[string]string
	warned  map[[3]string]bool
}

// NewPIPLog returns a PIPLog that writes its records to log.
func NewPIPLog(log Logger) *PIPLog {
	return &PIPLog{
		calls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_agent_pip_calls_total",
			Help: "Calls of a PIP, the entitlements service, or the permission scope service, by PIP and outcome, " +
				"to tell a source that stops answering: ok (status 200), status (any other status), timeout, " +
				"transport (no connection or a broken response), too_big (a body over 8 MiB), redirect " +
				"(a redirect not followed), no_token (the agent has no token to present), or url (no call " +
				"made, for a url or a value in it the agent refuses). Every outcome but ok fails the source.",
		}, []string{"pip", "outcome"}),
		redirects: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_agent_pip_redirects_total",
			Help: "Redirects in answers of a PIP, the entitlements service, or the permission scope service, by " +
				"PIP and outcome: followed, or refused because the Location names another host (another_host), " +
				"another port (another_port), or another scheme (another_scheme), or is past the 5th redirect " +
				"of a call (too_many). " +
				"A PIP with any such redirect has a url the operator should replace with the address that answers.",
		}, []string{"pip", "outcome"}),
		log:     log,
		failing: map[string]string{},
		warned:  map[[3]string]bool{},
	}
}

// Describe implements [prometheus.Collector].
func (r *PIPLog) Describe(ch chan<- *prometheus.Desc) {
	r.calls.Describe(ch)
	r.redirects.Describe(ch)
}

// Collect implements [prometheus.Collector].
func (r *PIPLog) Collect(ch chan<- prometheus.Metric) {
	r.calls.Collect(ch)
	r.redirects.Collect(ch)
}

// first reports whether key is new, and remembers it while fewer than
// maxWarned keys are.
func (r *PIPLog) first(key [3]string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.warned[key] || len(r.warned) >= maxWarned {
		return false
	}
	r.warned[key] = true
	return true
}

// origin returns the scheme, the host, and the port of u, [clip]ped.
func origin(u *url.URL) string {
	return clip(u.Scheme + "://" + u.Host)
}

// ok counts a call of pip that succeeded, and writes an informational
// record where pip was failing.
func (r *PIPLog) ok(pip string) {
	if r == nil {
		return
	}
	r.calls.WithLabelValues(pip, outcomeOK).Inc()
	r.mu.Lock()
	_, failing := r.failing[pip]
	delete(r.failing, pip)
	r.mu.Unlock()
	if failing && r.log != nil {
		r.log.Infof("PIP %q: a call succeeded, so the PIP answers again after the failure warned about before", pip)
	}
}

// failed counts a call of pip that ended in outcome, and writes the warning
// of warn where pip was not failing in way, the key of the failure. A nil
// warn only counts the call.
func (r *PIPLog) failed(pip, outcome, way string, warn func() string) {
	if r == nil {
		return
	}
	r.calls.WithLabelValues(pip, outcome).Inc()
	if warn == nil || r.log == nil {
		return
	}
	r.mu.Lock()
	last, failing := r.failing[pip]
	changed := !failing && len(r.failing) < maxWarned || failing && last != way
	if changed {
		r.failing[pip] = way
	}
	r.mu.Unlock()
	if changed {
		r.log.Warnf("%s", warn())
	}
}

// record counts a redirect of the call of pip from the url from to the
// Location to, followed where refused is nil. A followed redirect warns
// the first time pip redirects to the origin of to; a refused one fails
// the call ([PIPLog.failed]).
func (r *PIPLog) record(pip string, refused *RedirectError, from, to *url.URL) {
	if r == nil {
		return
	}
	if refused != nil {
		r.redirects.WithLabelValues(pip, refused.outcome).Inc()
		r.failed(pip, codeRedirect, "redirect "+origin(to)+" "+refused.Why, func() string {
			return "PIP " + strconv.Quote(pip) + ": " + withoutQuery(from) + " redirects to " + withoutQuery(to) +
				", and the agent does not follow it (" + refused.Why + "), so the PIP fails; set the url " +
				"of the PIP to the address that answers"
		})
		return
	}
	r.redirects.WithLabelValues(pip, redirectFollowed).Inc()
	if r.log == nil || !r.first([3]string{pip, "redirect", origin(to)}) {
		return
	}
	r.log.Warnf("PIP %q: %s redirects to %s, and the agent follows it; set the url of the PIP to the address "+
		"that answers", pip, withoutQuery(from), withoutQuery(to))
}

// status records a call of pip answered with code by at, a status other
// than 200 ([PIPLog.failed]).
func (r *PIPLog) status(pip string, code int, at *url.URL) {
	if r == nil {
		return
	}
	r.failed(pip, outcomeStatus, "status "+strconv.Itoa(code)+" "+origin(at), func() string {
		return "PIP " + strconv.Quote(pip) + ": " + withoutQuery(at) + " answered " + strconv.Itoa(code) +
			", and the agent reads only 200, so the PIP fails; make the service answer 200, or set the url of " +
			"the PIP to an address that does"
	})
}

// refusedURL counts a call of pip not made because its url, or a value put
// into it, is refused for why, and warns the first time it sees pip refused
// for a reason of that kind, whatever character of the value it quotes. why
// quotes at most one character of the value, which comes from the caller,
// or the whole value where it is . or ..
func (r *PIPLog) refusedURL(pip, why string) {
	if r == nil {
		return
	}
	r.calls.WithLabelValues(pip, outcomeURL).Inc()
	// the warning is remembered by why up to its first quote: a quoted part
	// is a character of the caller's value, and remembering each would let
	// callers fill the bound on remembered warnings
	class, _, _ := strings.Cut(why, `"`)
	if r.log == nil || !r.first([3]string{pip, outcomeURL, class}) {
		return
	}
	r.log.Warnf("PIP %q: call not made: %s, so the PIP fails", pip, why)
}

// NoteRefused records under ctx that the call of pip was not made because
// its url, or a value put into it, is refused for why: [FailedPIPs] names
// pip, and the [PIPLog] of the HTTP of ctx counts the call and warns about
// it.
func NoteRefused(ctx context.Context, pip, why string) {
	NoteFailed(ctx, pip)
	if h, ok := ctx.Value(httpKey{}).(*HTTP); ok {
		h.Log.refusedURL(pip, why)
	}
}
