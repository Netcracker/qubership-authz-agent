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

// Package httpclient builds the HTTP clients the agent sends its own
// requests with, and sends them. Every client [New] builds follows the
// redirects [Check] admits (ADR-0098 R17) and fails on any other, and [Do]
// returns the [At] of the request that produced the answer or the error, a
// redirect target included. A message shows that url through [At.Text],
// which hides a url that may hold a password and shows a url a redirect
// made by its origin alone, and shows the cause of a failure through
// [Cause], which names only the kind of failure beside a hidden url.
//
// [Do] accepts only a [Client] of [New], so a request sent through Do
// follows that policy whatever [net/http.Client] the caller may hold.
// Outside this package and the token packages it leaves out, a ruleguard
// rule in tools/ruleguard/redirect reports a send through net/http itself,
// called or taken as a method value; a send through an interface, a method
// promoted through a struct that embeds a client, or a library handed a
// net/http.Client is not reported.
package httpclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// MaxRedirects is the most redirects one request follows.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const MaxRedirects = 5

// Outcomes of a refused redirect, the values of [Refusal.Outcome].
const (
	OutcomeAnotherHost = "another_host"
	OutcomeAnotherPort = "another_port"
	OutcomeScheme      = "another_scheme"
	OutcomeTooMany     = "too_many"
	OutcomeMethod      = "method"
)

// Refusal is a redirect that a client of [New] does not follow.
type Refusal struct {
	// Why names the condition the redirect breaks, in words that hold no
	// part of the Location.
	Why string
	// Outcome is one of the Outcome constants, a label of a metric.
	Outcome string
}

// Check returns why a request does not follow a redirect with status to the
// url to after the requests via, the first of which is the request the
// caller sent; nil when it follows it. A request follows a redirect whose
// Location keeps the scheme, the host, and the port of the first request,
// and that is at most the 5th it follows. An http url moved to https is
// another scheme: port 443 of the host may be another service than the port
// the url names, and the agent's token goes with the redirect.
//
// A redirect of a request that is not a GET is followed only on 303, as a
// GET; on 301, 302, 307, and 308 it is refused. The method is read from the
// last request of via, so a GET that a 303 made follows the redirects a GET
// follows.
func Check(to *url.URL, status int, via []*http.Request) *Refusal {
	from := via[0].URL
	method := via[len(via)-1].Method
	if method == "" {
		method = http.MethodGet
	}
	switch {
	case !asciiEqualFold(to.Hostname(), from.Hostname()):
		return &Refusal{"another host", OutcomeAnotherHost}
	case to.Scheme != from.Scheme:
		return &Refusal{"another scheme", OutcomeScheme}
	case port(to) != port(from):
		return &Refusal{"another port", OutcomeAnotherPort}
	case method != http.MethodGet && status != http.StatusSeeOther:
		return &Refusal{fmt.Sprintf("only a 303 of a %s is followed", method), OutcomeMethod}
	case len(via) > MaxRedirects:
		return &Refusal{fmt.Sprintf("more than %d redirects", MaxRedirects), OutcomeTooMany}
	}
	return nil
}

// Hook sees each redirect a client of [New] meets. next is the request the
// redirect makes, and via holds the requests before it, the first of which
// is the request [Do] sent. to is the At of next. refused is the error Do
// returns for the redirect, or nil where the client follows it. On a
// redirect the client follows, a Hook may set headers of next, such as a
// token that changes between requests. Concurrent calls to [Do] on one
// client can invoke the hook concurrently.
type Hook func(next *http.Request, via []*http.Request, to At, refused *RedirectError)

// RedirectError is the error of [Do] for a redirect its client refuses.
type RedirectError struct {
	Refusal
	// From is the url of the request that got the redirect: the url of the
	// request [Do] sent, or the Location of a redirect it followed.
	From At
	// Status is the status of the answer that redirected.
	Status int
	// Location is the url the refused redirect names, resolved against From.
	Location At
}

// Error returns [RedirectError.Text] with [ShownURL] for a url the caller
// sent.
func (e *RedirectError) Error() string {
	return e.Text(ShownURL)
}

// Text names From as [At.RequestText] shows it and Location as [At.Text]
// shows it, with sent for a url the caller sent, then the status and why the
// redirect is not followed. A
// caller that shows the urls it is configured with by a rule of its own
// passes that rule, so that a refused redirect names its url as the
// caller's other errors do.
func (e *RedirectError) Text(sent func(*url.URL) string) string {
	return e.From.RequestText(sent) + " answered " + strconv.Itoa(e.Status) + " with a redirect to " +
		e.Location.Text(sent) + ", which is not followed: " + e.Why
}

// At is the url of a request that [Do] sent or that a redirect made, with
// how a message may show it. A client of [New] builds every At of a
// redirect; the zero OriginShown hides the url.
type At struct {
	// URL is the url of the request: for a request a redirect made, its
	// Location resolved against the url that got the redirect, which
	// net/http does with the dot segments of the path removed.
	URL *url.URL
	// Redirected is set where a redirect made the request, so that the
	// server that answered with the redirect wrote URL.
	Redirected bool
	// OriginShown is set on a url a redirect made where no url of the chain
	// that led to it needs hiding, as [chainAt] decides; [At.Text] then shows
	// its origin.
	OriginShown bool
	// start is the URL the caller sent before following a redirect.
	start *url.URL
}

// Text returns a as a message shows it. A url the caller sent is shown as
// sent shows it, so each caller keeps the rule it has for the urls it is
// configured with. A url a redirect made is shown by its [Origin] alone,
// where OriginShown is set: the server that redirected wrote the rest, and
// its path may hold a value such as a session. Any other url a redirect
// made is shown as [HiddenURL].
func (a At) Text(sent func(*url.URL) string) string {
	switch {
	case !a.Redirected:
		return sent(a.URL)
	case a.OriginShown:
		return Origin(a.URL)
	}
	return HiddenURL
}

// RequestText identifies the request that got an answer or an error.
// After a redirect it shows both the target as [At.Text] shows it and
// the original URL as sent shows it.
func (a At) RequestText(sent func(*url.URL) string) string {
	if a.start == nil {
		return a.Text(sent)
	}
	return "the redirect target on " + a.Text(sent) + " (from " + sent(a.start) + ")"
}

// chainAt returns the At of the last request in chain. It hides the
// origin if the initial URL or any Location needs hiding ([Hidden]) or
// fails to parse. It checks each Location both as sent and as resolved,
// since net/http can drop a dot segment containing an @ during resolution.
//
// Once a URL needs hiding, later requests can still carry its host, which
// may contain part of a password. Even a refused Location on another host
// may copy that host. A client of [New] remembers the decision for each
// redirect it follows in case the transport reuses a response and changes
// its Location.
func chainAt(chain []*http.Request) At {
	last := chain[len(chain)-1]
	if len(chain) == 1 {
		return At{URL: last.URL}
	}
	shown := !Hidden(chain[0].URL)
	for _, r := range chain[1:] {
		raw, err := url.Parse(r.Response.Header.Get("Location"))
		shown = shown && err == nil && !Hidden(raw) && !Hidden(r.URL)
	}
	return At{URL: last.URL, Redirected: true, OriginShown: shown, start: chain[0].URL}
}

// locationError is the error of a redirect whose Location does not parse. Its
// text quotes none of the Location.
type locationError struct {
	status int
}

func (e locationError) Error() string {
	return "answered " + strconv.Itoa(e.status) + " with a Location that does not parse"
}

// HiddenURL is the text that stands for a url [ShownURL] or [At.Text] does
// not show.
const HiddenURL = "<hidden: may hold a password>"

// hidden reports whether a.Text(sent) shows a as [HiddenURL].
func (a At) hidden(sent func(*url.URL) string) bool {
	return a.Text(sent) == HiddenURL
}

// Cause returns err, the cause of a failure of a request at a, or of reading
// its answer, as a message shows it beside a.Text(sent): err itself where a
// is shown, and [HiddenCause] of err where a is hidden.
func Cause(err error, a At, sent func(*url.URL) string) error {
	if !a.hidden(sent) {
		return err
	}
	return HiddenCause(err)
}

// HiddenCause returns an error that wraps err and whose text names the kind
// of failure alone, for a message that shows the url of the request as
// [HiddenURL]: the text of a dial, DNS, or TLS error names the host and the
// port, which may then hold part of a password. The kinds are a url that
// does not parse, a Location that does not parse, a timeout, a DNS lookup,
// a system call error such as connection refused, a TLS handshake, and an
// answer cut short; any other error is named by its type.
func HiddenCause(err error) error {
	return &hiddenCause{kind: causeKind(err), err: err}
}

// IsTimeout reports whether a deadline or a timeout in the transport
// ended the request, including a read of its response body.
func IsTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	for ; err != nil; err = errors.Unwrap(err) {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return true
		}
	}
	return false
}

func causeKind(err error) string {
	if ue, ok := errors.AsType[*url.Error](err); ok && ue.Op == "parse" {
		return "the url does not parse"
	}
	if le, ok := errors.AsType[locationError](err); ok {
		return le.Error()
	}
	if IsTimeout(err) {
		return "timeout"
	}
	if dns, ok := errors.AsType[*net.DNSError](err); ok {
		if dns.IsNotFound {
			return "the host name did not resolve"
		}
		return "the DNS lookup failed"
	}
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		return errno.Error()
	}
	if tlsFailed(err) {
		return "the TLS handshake failed"
	}
	for _, eof := range []error{io.ErrUnexpectedEOF, io.EOF} {
		if errors.Is(err, eof) {
			return eof.Error()
		}
	}
	for next := errors.Unwrap(err); next != nil; next = errors.Unwrap(err) {
		err = next
	}
	return fmt.Sprintf("the request failed (%T)", err)
}

func tlsFailed(err error) bool {
	_, verify := errors.AsType[*tls.CertificateVerificationError](err)
	_, record := errors.AsType[tls.RecordHeaderError](err)
	_, alert := errors.AsType[tls.AlertError](err)
	_, host := errors.AsType[x509.HostnameError](err)
	_, authority := errors.AsType[x509.UnknownAuthorityError](err)
	_, invalid := errors.AsType[x509.CertificateInvalidError](err)
	return verify || record || alert || host || authority || invalid
}

// hiddenCause is the error [HiddenCause] returns.
type hiddenCause struct {
	kind string
	err  error
}

func (e *hiddenCause) Error() string { return e.kind }

func (e *hiddenCause) Unwrap() error { return e.err }

// ShownURL returns u without its user information, query, and fragment,
// shortened by [Clip]. The query and the user information may carry
// a value of the caller or a credential. It returns [HiddenURL] where
// [Hidden] reports u: where u holds an @ outside its user information, in
// the path, the query, or the fragment, since such a url may hold a
// password that [url.Parse] read as a host, as in http://reader:123/x@host,
// whose host is reader:123; and where u holds user information under a
// scheme other than http and https, which this rule does not parse.
func ShownURL(u *url.URL) string {
	if Hidden(u) {
		return HiddenURL
	}
	c := *u
	c.User = nil
	c.RawQuery, c.ForceQuery = "", false
	c.Fragment, c.RawFragment = "", ""
	return Clip(c.String())
}

// Hidden reports whether [ShownURL] shows u as [HiddenURL]: u holds an @
// outside its user information ([atOutsideUserinfo]), or has user
// information and a scheme other than http and https. Such a url may hold a
// password outside the password field. In http://reader:123/x@host,
// [url.Parse] reads reader:123 as the host. In reader:s3cret@host/x it
// reads s3cret@host/x as the opaque part. In reader://s3cret@host/x it
// reads s3cret as the user name. When Hidden reports true, messages
// show no part of u, even its scheme. The same rule applies to URLs in
// settings and to requests that use them.
func Hidden(u *url.URL) bool {
	return atOutsideUserinfo(u) || u.User != nil && u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https"
}

// atOutsideUserinfo reports whether u holds an @ that does not belong to
// its user information, as u.String writes it. The host never holds one:
// url.Parse ends the user information at the last @ of the authority.
func atOutsideUserinfo(u *url.URL) bool {
	c := *u
	c.User = nil
	return strings.Contains(c.String(), "@")
}

// Origin returns the scheme, host and port of u, shortened by [Clip],
// as a key for grouping URLs of one server. It does not hide a host that
// may hold part of a password. Use [ShownURL] or [At.Text] in messages.
// At.Text shows the origin of a redirect target only when the entire
// chain, including the target, passes the checks in [chainAt].
func Origin(u *url.URL) string {
	return Clip(u.Scheme + "://" + u.Host)
}

// MaxURLText is the most bytes of a url that [Clip] keeps.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const MaxURLText = 256

// Clip returns s cut to [MaxURLText] bytes, with "..." in place of the
// rest, so a url that a server writes, such as a Location, cannot grow a
// message, or the memory that remembers one, past a bound.
func Clip(s string) string {
	if len(s) <= MaxURLText {
		return s
	}
	return strings.ToValidUTF8(s[:MaxURLText], "") + "..."
}

// SourceTransport returns a transport for calls that a timer of timeout
// bounds from the connection attempt to the end of the response, such as the
// calls of the sources of a decision request. It is [http.DefaultTransport]
// without the limits that would end such a call sooner or make it pay again
// for a connection: the connection attempt and the TLS handshake take up to
// timeout, and every idle connection may be to one host, so that calls made
// side by side find the connections the last ones left.
//
// The attempt and the handshake outlive the call that started them, so they
// have timeout as their own bound.
func SourceTransport(timeout time.Duration) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	// the keep-alive is the one of the default transport
	t.DialContext = (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext
	t.TLSHandshakeTimeout = timeout
	t.MaxIdleConnsPerHost = t.MaxIdleConns
	return t
}

// New returns a client that sends through transport, the default transport
// where it is nil, gives up on a request after timeout, none where it is
// zero, and follows the redirects [Check] admits. A request a redirect
// makes carries the body and the Content-Type of the first request, also
// where a 303 turns a POST into a GET; Authorization goes with it as
// net/http copies it, to the same host. hook, where not nil, sees every
// redirect before the client acts on it.
func New(timeout time.Duration, transport http.RoundTripper, hook Hook) *Client {
	if transport == nil {
		transport = http.DefaultTransport
	}
	return &Client{&http.Client{
		Transport: refusingUnparsedLocation{transport},
		Timeout:   timeout,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			l, _ := next.Context().Value(lastKey{}).(*last)
			from, to := chainAt(via), chainAt(append(via[:len(via):len(via)], next))
			if l != nil && l.at != nil {
				// the decision of the step before, which a header the
				// transport rewrote since cannot undo
				from = *l.at
				to.OriginShown = to.OriginShown && from.OriginShown
			}
			var refused *RedirectError
			if r := Check(next.URL, next.Response.StatusCode, via); r != nil {
				refused = &RedirectError{Refusal: *r, From: from,
					Status: next.Response.StatusCode, Location: to}
			}
			if hook != nil {
				hook(next, via, to, refused)
			}
			if refused != nil {
				return refused
			}
			// before keepBody, so that a body next cannot get fails at next
			if l != nil {
				l.at = &to
			}
			return keepBody(next, via[0])
		},
	}}
}

// refusingUnparsedLocation sends through rt and fails a redirect whose
// Location does not parse before net/http fails it with the Location in the
// text of its error.
type refusingUnparsedLocation struct {
	rt http.RoundTripper
}

func (t refusingUnparsedLocation) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.rt.RoundTrip(req)
	if err == nil && resp != nil && redirects(resp) {
		if loc := resp.Header.Get("Location"); loc != "" {
			if _, perr := req.URL.Parse(loc); perr != nil {
				// net/http would fail the same way, with the Location in
				// the text of its error
				if resp.Body != nil {
					_ = resp.Body.Close()
				}
				return nil, locationError{resp.StatusCode}
			}
		}
	}
	return resp, err
}

// redirects reports whether resp is a redirect: a 301, 302, 303, 307, or
// 308. net/http returns a 307 or 308 of a request whose body it cannot
// send again as an answer; where the Location of such an answer does not
// parse, the call fails here all the same.
func redirects(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// CancelRequest passes the cancellation of req to rt where rt has a
// CancelRequest method, which net/http calls on a timeout: a transport that
// watches neither the context of req nor req.Cancel stops only through it.
func (t refusingUnparsedLocation) CancelRequest(req *http.Request) {
	if c, ok := t.rt.(interface{ CancelRequest(*http.Request) }); ok {
		c.CancelRequest(req)
	}
}

// Client is an HTTP client that follows only the redirects [Check] admits.
// Callers may use [Do] concurrently on one Client if the transport and
// hook passed to [New] are safe for concurrent use.
type Client struct {
	c *http.Client
}

// keepBody gives next the body of first where net/http dropped it.
func keepBody(next, first *http.Request) error {
	if first.GetBody == nil || next.Body != nil && next.Body != http.NoBody {
		return nil
	}
	body, err := first.GetBody()
	if err != nil {
		return err
	}
	next.Body, next.GetBody, next.ContentLength = body, first.GetBody, first.ContentLength
	if ct := first.Header.Get("Content-Type"); ct != "" {
		next.Header.Set("Content-Type", ct)
	}
	return nil
}

// Do sends req with c and returns the answer and the url of the request
// that produced it, or the error and the url of the request that failed:
// after a redirect, the Location, not the url of req. A redirect c refuses
// fails with a [*RedirectError]; any other error is the *url.Error of the
// net/http client. Its text holds a url, which may be one a server wrote,
// so a message shows at through [At.Text] in its place, and the cause of
// the *url.Error through [Cause]: beside a hidden at, the text of a dial or
// DNS error names the host and the port, which may hold part of a
// password. A redirect whose Location does not parse fails with an error
// whose text does not quote the Location.
func Do(c *Client, req *http.Request) (resp *http.Response, at At, err error) {
	l := &last{}
	resp, err = c.c.Do(req.WithContext(context.WithValue(req.Context(), lastKey{}, l)))
	at = At{URL: req.URL}
	if l.at != nil {
		// the At CheckRedirect recorded for the last redirect it followed,
		// decided over the whole chain
		at = *l.at
	}
	if err == nil {
		return resp, at, nil
	}
	if re, ok := errors.AsType[*RedirectError](err); ok {
		return nil, re.Location, re
	}
	return nil, at, err
}

// lastKey is the context key of the [last] of a call of [Do].
type lastKey struct{}

// last holds the At of the last request that the client of a call of [Do]
// made for a redirect it follows, nil before one. net/http makes those
// requests one after another, each with the context of the request Do
// sent.
type last struct {
	at *At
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
