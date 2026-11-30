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
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// maxRedirects is the most redirects one call of nc.http.send follows.
const maxRedirects = 5

// Outcomes of a redirect, the outcome label of [PIPLog].
const (
	redirectFollowed    = "followed"
	redirectAnotherHost = "another_host"
	redirectAnotherPort = "another_port"
	redirectScheme      = "another_scheme"
	redirectTooMany     = "too_many"
)

// RedirectError is the failure of a call whose answer redirects where the
// call does not follow: to another host than the url of the request names,
// to another port or scheme, or past the 5th redirect of the call.
type RedirectError struct {
	// Origin is the scheme, the host, and the port, where it names one, of
	// the Location of the redirect.
	Origin string
	// Why names the condition the redirect breaks, in words that hold no
	// part of the Location.
	Why string

	outcome string
}

func (e *RedirectError) Error() string {
	return "redirect to " + e.Origin + " not followed: " + e.Why
}

// checkRedirect returns the error of a call that is about to follow a
// redirect to to after the requests via, the first of which is the request
// of the call; nil when the call follows it. The call follows a redirect
// that stays on the host of the first request, is at most the 5th of the
// call, and either keeps the scheme and the port of the request it answers
// or moves from http to https on port 443.
func checkRedirect(to *url.URL, via []*http.Request) *RedirectError {
	from, prev := via[0].URL, via[len(via)-1].URL
	refuse := func(why, outcome string) *RedirectError {
		return &RedirectError{Origin: origin(to), Why: why, outcome: outcome}
	}
	upgrade := prev.Scheme == "http" && to.Scheme == "https"
	switch {
	case !asciiEqualFold(to.Hostname(), from.Hostname()):
		return refuse("another host", redirectAnotherHost)
	case to.Scheme != prev.Scheme && !upgrade:
		return refuse("another scheme", redirectScheme)
	case upgrade && port(to) != "443":
		return refuse("http to https on a port other than 443", redirectAnotherPort)
	case !upgrade && port(to) != port(prev):
		return refuse("another port", redirectAnotherPort)
	case len(via) > maxRedirects:
		return refuse("more than 5 redirects", redirectTooMany)
	}
	return nil
}

// asciiEqualFold reports whether a and b are equal with ASCII letters
// compared ignoring case. Host names are compared so, not with Unicode
// case folding, since two names that fold to one, such as σ.example and
// ς.example, are two hosts in DNS.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// port returns the port u names, or the standard port of its scheme.
func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// withoutQuery returns u without its user information, query, and
// fragment, for a message: the query and the user information of a PIP's
// url may carry values of the subject or a credential. The result is
// [clip]ped, since a Location of any length comes from the PIP.
func withoutQuery(u *url.URL) string {
	c := *u
	c.User = nil
	c.RawQuery, c.ForceQuery = "", false
	c.Fragment, c.RawFragment = "", ""
	return clip(c.String())
}

// maxURLText is the most bytes of a url that an error, a warning, or a
// remembered warning keeps.
const maxURLText = 256

// clip returns s cut to maxURLText bytes, with "..." in place of the rest,
// so the bytes a PIP puts in a Location cannot grow an error, a warning,
// or the memory of [PIPLog] past a bound.
func clip(s string) string {
	if len(s) <= maxURLText {
		return s
	}
	return strings.ToValidUTF8(s[:maxURLText], "") + "..."
}

// Warner writes a warning to the log of the service.
type Warner interface {
	Warnf(format string, args ...any)
}

// maxWarned bounds the keys [PIPLog] remembers having warned about: a
// pair of a PIP and the origin it redirects to, or a PIP, a status, and
// the origin that answered it. The origins of one PIP are few, so the
// bound is met only by a PIP that answers from many hosts or ports; past
// it, a key it has not seen gets no warning, and the counter still counts
// a redirect.
const maxWarned = 1024

// PIPLog counts the redirects that calls of nc.http.send follow and
// refuse, and writes a warning for each pair of a PIP and the origin of
// the Location it redirects to, and for each PIP, status other than 200,
// and origin that answered with it. The key holds the origin, not the
// whole url, since the path of a scope or entitlements call names the
// subject. The warnings, and not the reason of a denial, carry the urls:
// the reason reaches the caller of the API. A PIPLog is a
// [prometheus.Collector]; a nil *PIPLog records nothing.
type PIPLog struct {
	total *prometheus.CounterVec
	log   Warner

	mu     sync.Mutex
	warned map[[3]string]bool
}

// NewPIPLog returns a PIPLog that writes its warnings to log.
func NewPIPLog(log Warner) *PIPLog {
	return &PIPLog{
		total: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_agent_pip_redirects_total",
			Help: "Redirects in answers of a PIP, the entitlements service, or the permission scope service, by " +
				"PIP and outcome: followed, or refused because the Location names another host (another_host), " +
				"another port (another_port), or another scheme than http to https (another_scheme), or is past " +
				"the 5th redirect of a call (too_many). " +
				"A PIP with any such redirect has a url the operator should replace with the address that answers.",
		}, []string{"pip", "outcome"}),
		log:    log,
		warned: map[[3]string]bool{},
	}
}

// Describe implements [prometheus.Collector].
func (r *PIPLog) Describe(ch chan<- *prometheus.Desc) { r.total.Describe(ch) }

// Collect implements [prometheus.Collector].
func (r *PIPLog) Collect(ch chan<- prometheus.Metric) { r.total.Collect(ch) }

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

// record counts a redirect of the call of pip from the url from to the
// Location to, followed where refused is nil, and warns about it the first
// time it sees pip redirect to the origin of to.
func (r *PIPLog) record(pip string, refused *RedirectError, from, to *url.URL) {
	if r == nil {
		return
	}
	outcome := redirectFollowed
	if refused != nil {
		outcome = refused.outcome
	}
	r.total.WithLabelValues(pip, outcome).Inc()
	if r.log == nil || !r.first([3]string{pip, "redirect", origin(to)}) {
		return
	}
	if refused == nil {
		r.log.Warnf("PIP %q: %s redirects to %s, and the agent follows it; set the url of the PIP to the address "+
			"that answers", pip, withoutQuery(from), withoutQuery(to))
		return
	}
	r.log.Warnf("PIP %q: %s redirects to %s, and the agent does not follow it (%s), so the PIP fails; set the url "+
		"of the PIP to the address that answers", pip, withoutQuery(from), withoutQuery(to), refused.Why)
}

// status warns, the first time it sees pip answered with code from the
// origin of at, that the call of pip to at failed for its status.
func (r *PIPLog) status(pip string, code int, at *url.URL) {
	if r == nil || r.log == nil || !r.first([3]string{pip, strconv.Itoa(code), origin(at)}) {
		return
	}
	r.log.Warnf("PIP %q: %s answered %d, and the agent reads only 200, so the PIP fails; make the service answer "+
		"200, or set the url of the PIP to an address that does", pip, withoutQuery(at), code)
}
