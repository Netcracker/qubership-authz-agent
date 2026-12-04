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
// returns the url of the request that produced the answer or the error, so
// a message about a failed request names the address that failed, a
// redirect target included.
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
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// MaxRedirects is the most redirects one request follows.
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
		return &Refusal{fmt.Sprintf("%s answered %d, and only a 303 of a request other than GET is followed",
			method, status), OutcomeMethod}
	case len(via) > MaxRedirects:
		return &Refusal{"more than 5 redirects", OutcomeTooMany}
	}
	return nil
}

// Hook sees each redirect a client of [New] meets: next is the request the
// redirect makes, via the requests before it, and refused the error [Do]
// returns for the redirect, nil where the client follows it. On a redirect
// the client follows, a Hook may set headers of next, such as a token that
// changes between requests.
type Hook func(next *http.Request, via []*http.Request, refused *RedirectError)

// RedirectError is the error of [Do] for a redirect its client refuses.
type RedirectError struct {
	Refusal
	// From is the url of the request that got the redirect: the url of the
	// request [Do] sent, or the Location of a redirect it followed.
	From *url.URL
	// Status is the status of the answer that redirected.
	Status int
	// Location is the url the refused redirect names, resolved against From.
	Location *url.URL
}

// Error names From as [ShownURL] shows it, the status, the [Origin] of
// Location, and why the redirect is not followed. No other part of
// Location is named: the server that redirected writes it, and it may hold
// values or a credential. A Location that ShownURL hides is named as
// [HiddenURL], its origin included.
func (e *RedirectError) Error() string {
	to := HiddenURL
	if !atOutsideUserinfo(e.Location) {
		to = Origin(e.Location)
	}
	return ShownURL(e.From) + " answered " + strconv.Itoa(e.Status) + " with a redirect to " + to +
		", which is not followed: " + e.Why
}

// HiddenURL is the text that stands for a url [ShownURL] does not show.
const HiddenURL = "<hidden: may hold a password>"

// ShownURL returns u without its user information, query, and fragment,
// [Clip]ped, for a message: the query and the user information may carry
// a value of the caller or a credential. It returns [HiddenURL] where u
// holds an @ outside its user information, in the path, the query, or the
// fragment: such a url may hold a password that [url.Parse] read as a
// host, as in http://reader:123/x@host, whose host is reader:123.
func ShownURL(u *url.URL) string {
	if atOutsideUserinfo(u) {
		return HiddenURL
	}
	c := *u
	c.User = nil
	c.RawQuery, c.ForceQuery = "", false
	c.Fragment, c.RawFragment = "", ""
	return Clip(c.String())
}

// atOutsideUserinfo reports whether u holds an @ that does not belong to
// its user information. The host never holds one: url.Parse ends the user
// information at the last @ of the authority.
func atOutsideUserinfo(u *url.URL) bool {
	c := *u
	c.User = nil
	return strings.Contains(c.String(), "@")
}

// Origin returns the scheme, the host, and the port of u, [Clip]ped, as a
// key, such as the way a PIP fails in internal/regobuiltins, which no
// message prints. A message shows a url through [ShownURL]: where u holds
// an @ outside its user information, the host may hold part of a password,
// and Origin does not hide it. [RedirectError.Error] alone prints Origin,
// for a Location that ShownURL would not hide.
func Origin(u *url.URL) string {
	return Clip(u.Scheme + "://" + u.Host)
}

// MaxURLText is the most bytes of a url that [Clip] keeps.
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
		Transport: answeredBy{transport},
		Timeout:   timeout,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			var refused *RedirectError
			if r := Check(next.URL, next.Response.StatusCode, via); r != nil {
				refused = &RedirectError{Refusal: *r, From: via[len(via)-1].URL,
					Status: next.Response.StatusCode, Location: next.URL}
			}
			if hook != nil {
				hook(next, via, refused)
			}
			if refused != nil {
				return refused
			}
			return keepBody(next, via[0])
		},
	}}
}

// answeredBy sends through rt and, where rt leaves the Request of a response
// nil, as an [http.RoundTripper] other than [http.Transport] may, returns a
// copy of the response whose Request is the request that got it: [Do] names
// the url that answered from it. The copy keeps a response that rt returns
// for more than one request from naming the first of them.
type answeredBy struct {
	rt http.RoundTripper
}

func (t answeredBy) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.rt.RoundTrip(req)
	if resp != nil && resp.Request == nil {
		answered := *resp
		answered.Request = req
		resp = &answered
	}
	return resp, err
}

// CancelRequest passes the cancellation of req to rt where rt has a
// CancelRequest method, which net/http calls on a timeout: a transport that
// watches neither the context of req nor req.Cancel stops only through it.
func (t answeredBy) CancelRequest(req *http.Request) {
	if c, ok := t.rt.(interface{ CancelRequest(*http.Request) }); ok {
		c.CancelRequest(req)
	}
}

// Client is an HTTP client that follows only the redirects [Check] admits.
// [New] builds it and [Do] alone sends with it.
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
// after a redirect, the Location, not the url of req. at is never nil. A
// redirect c refuses fails with a [*RedirectError]; any other error is the
// *url.Error of the net/http client, whose text holds the url that failed
// with its password masked.
func Do(c *Client, req *http.Request) (resp *http.Response, at *url.URL, err error) {
	resp, err = c.c.Do(req)
	if err == nil {
		return resp, resp.Request.URL, nil
	}
	// on a refused redirect, net/http returns the redirect itself, with its
	// body closed, beside the error, and names the Location header as it
	// came, relative or with a password, in the *url.Error
	if re, ok := errors.AsType[*RedirectError](err); ok {
		return nil, re.Location, re
	}
	at = req.URL
	if ue, ok := errors.AsType[*url.Error](err); ok {
		if u, perr := url.Parse(ue.URL); perr == nil {
			at = u
		}
	}
	return nil, at, err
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
