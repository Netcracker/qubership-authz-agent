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
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// maxRedirects is the most redirects one call of nc.http.send follows.
const maxRedirects = 5

// Outcomes of a redirect, the outcome label of [Redirects].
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
	// Why names the condition the redirect breaks.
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
		return &RedirectError{Origin: clip(to.Scheme + "://" + to.Host), Why: clip(why), outcome: outcome}
	}
	upgrade := prev.Scheme == "http" && to.Scheme == "https"
	switch {
	case !asciiEqualFold(to.Hostname(), from.Hostname()):
		return refuse("another host", redirectAnotherHost)
	case to.Scheme != prev.Scheme && !upgrade:
		return refuse("from "+prev.Scheme+" to "+to.Scheme, redirectScheme)
	case upgrade && port(to) != "443":
		return refuse("from http to https on port "+port(to)+", not 443", redirectAnotherPort)
	case !upgrade && port(to) != port(prev):
		return refuse("from port "+port(prev)+" to port "+port(to), redirectAnotherPort)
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

// maxURLText is the most bytes of a url a message, a failure cause, or a
// remembered warning keeps.
const maxURLText = 256

// clip returns s cut to maxURLText bytes, with "..." in place of the rest,
// so the bytes a PIP puts in a Location cannot grow a denial reason, a
// warning, or the memory of [Redirects] past a bound.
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

// maxWarnedRedirects bounds the pairs of a PIP and an origin that
// [Redirects] remembers having warned about. The origins of one PIP are
// few, so the bound is met only by a PIP that redirects to many hosts or
// ports; past it, a pair it has not seen gets no warning, and the counter
// still counts it.
const maxWarnedRedirects = 1024

// Redirects counts the redirects that calls of nc.http.send follow and
// refuse, and writes one warning for each pair of a PIP and the origin of
// the Location it redirects to, not of the whole Location: the path of a
// scope or entitlements call names the subject. It is a [prometheus.Collector]; a nil
// *Redirects records nothing.
type Redirects struct {
	total *prometheus.CounterVec
	log   Warner

	mu     sync.Mutex
	warned map[[2]string]bool
}

// NewRedirects returns a Redirects that writes its warnings to log.
func NewRedirects(log Warner) *Redirects {
	return &Redirects{
		total: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_agent_pip_redirects_total",
			Help: "Redirects in answers of a PIP, the entitlements service, or the permission scope service, by " +
				"PIP and outcome: followed, or refused because the Location names another host (another_host), " +
				"another port (another_port), or another scheme than http to https (another_scheme), or is past " +
				"the 5th redirect of a call (too_many). " +
				"A PIP with any such redirect has a url the operator should replace with the address that answers.",
		}, []string{"pip", "outcome"}),
		log:    log,
		warned: map[[2]string]bool{},
	}
}

// Describe implements [prometheus.Collector].
func (r *Redirects) Describe(ch chan<- *prometheus.Desc) { r.total.Describe(ch) }

// Collect implements [prometheus.Collector].
func (r *Redirects) Collect(ch chan<- prometheus.Metric) { r.total.Collect(ch) }

// record counts a redirect of the call of pip from the url from to the
// Location to, followed where refused is nil, and warns about it the first
// time it sees pip redirect to the origin of to.
func (r *Redirects) record(pip string, refused *RedirectError, from, to *url.URL) {
	if r == nil {
		return
	}
	outcome := redirectFollowed
	if refused != nil {
		outcome = refused.outcome
	}
	r.total.WithLabelValues(pip, outcome).Inc()
	loc := withoutQuery(to)
	key := [2]string{pip, clip(to.Scheme + "://" + to.Host)}
	r.mu.Lock()
	warn := !r.warned[key] && len(r.warned) < maxWarnedRedirects
	if warn {
		r.warned[key] = true
	}
	r.mu.Unlock()
	if !warn || r.log == nil {
		return
	}
	if refused == nil {
		r.log.Warnf("PIP %q: %s redirects to %s, and the agent follows it; set the url of the PIP to the address "+
			"that answers", pip, withoutQuery(from), loc)
		return
	}
	r.log.Warnf("PIP %q: %s redirects to %s, and the agent does not follow it (%s), so the PIP fails; set the url "+
		"of the PIP to the address that answers", pip, withoutQuery(from), loc, refused.Why)
}
