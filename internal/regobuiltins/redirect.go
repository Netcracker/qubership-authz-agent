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
	"net/url"
	"strings"

	"authz-agent/internal/httpclient"
)

// redirectFollowed is the outcome label of [PIPLog] for a redirect a call
// follows; a refused one is labeled with its [httpclient.Refusal.Outcome].
const redirectFollowed = "followed"

// RedirectError is the failure of a call whose answer redirects where the
// call does not follow, by the rule of [httpclient.Check].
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

// redirectError returns the RedirectError of a redirect to to that r
// refuses.
func redirectError(r *httpclient.Refusal, to *url.URL) *RedirectError {
	return &RedirectError{Origin: origin(to), Why: r.Why, outcome: r.Outcome}
}

// shownPIPURL returns u without its user information, query, and
// fragment, for a message: the query and the user information of a PIP's
// url may carry values of the subject or a credential. The result is
// [clip]ped, since a Location of any length comes from the PIP.
func shownPIPURL(u *url.URL) string {
	c := *u
	c.User = nil
	c.RawQuery, c.ForceQuery = "", false
	c.Fragment, c.RawFragment = "", ""
	return clip(c.String())
}

// shownURL returns the url s of a request for the text of an error:
// [shownPIPURL] of s, or [hiddenURL] where s does not parse.
func shownURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return hiddenURL
	}
	return shownPIPURL(u)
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
