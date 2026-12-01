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
	"fmt"
	"net/http"
	"net/url"
	"strings"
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
	redirectMethod      = "method"
)

// RedirectError is the failure of a call whose answer redirects where the
// call does not follow: to another host than the url of the request names,
// to another port or scheme, a redirect other than 303 of a request that is
// not a GET, or past the 5th redirect of the call.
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
// redirect with status to to after the requests via, the first of which is
// the request of the call; nil when the call follows it. The call follows a
// redirect whose Location keeps the scheme, the host, and the port of the
// first request, and that is at most the 5th of the call. An http url moved
// to https is another scheme: port 443 of the host may be another service
// than the port the url names, and the agent's token goes with the redirect.
//
// A redirect of a request that is not a GET is followed only on 303, as a
// GET without a body (ADR-0098 R17): on 301, 302, 307, and 308 the call
// fails. The request is the last of via, so
// a GET that a 303 made follows the redirects a GET follows.
func checkRedirect(to *url.URL, status int, via []*http.Request) *RedirectError {
	from := via[0].URL
	method := via[len(via)-1].Method
	if method == "" {
		method = http.MethodGet
	}
	refuse := func(why, outcome string) *RedirectError {
		return &RedirectError{Origin: origin(to), Why: why, outcome: outcome}
	}
	switch {
	case !asciiEqualFold(to.Hostname(), from.Hostname()):
		return refuse("another host", redirectAnotherHost)
	case to.Scheme != from.Scheme:
		return refuse("another scheme", redirectScheme)
	case port(to) != port(from):
		return refuse("another port", redirectAnotherPort)
	case method != http.MethodGet && status != http.StatusSeeOther:
		return refuse(fmt.Sprintf("%s answered %d, and only a 303 of a request other than GET is followed",
			method, status), redirectMethod)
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

// shownURL returns the url s of a request for the text of an error:
// [withoutQuery] of s, or [hiddenURL] where s does not parse.
func shownURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return hiddenURL
	}
	return withoutQuery(u)
}

// hiddenURL stands for a url that does not parse, whose user information
// cannot be told from the rest of it.
const hiddenURL = "<hidden: may hold a password>"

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
