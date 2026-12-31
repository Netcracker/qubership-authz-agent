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

// Package urltext shows a URL of the agent's configuration in a log line or
// an error without the user name or password it may hold. A log line or an
// error about the policy source or the token endpoint of the client
// credentials takes the URL from [Text] or [AtText], and an error of a request
// there from [Error] or [ErrorAt]. The refusal of a URL setting at the start
// names the setting and the rule the URL breaks, not the URL, and does not use
// this package. Two packages show URLs under rules of their own:
// internal/tenant the URL of tenant-manager, and internal/regobuiltins the
// URLs of PIP calls, the entitlements service's included.
package urltext

import (
	"fmt"
	"net/url"

	"authz-agent/internal/httpclient"
)

// Hidden is the text that stands for a URL [Text] does not show. It is not
// quoted where it stands, so a reader does not take it for the value. It is
// [httpclient.HiddenURL], so [httpclient.Cause] tells a url AtText hides.
const Hidden = httpclient.HiddenURL

// Text returns raw as a log line or an error may show it. It masks the user
// name and password as xxxxx, even where there is only a user name. It
// returns [Hidden] where raw does not parse, holds an @ outside that user
// information, or has user information and a scheme, one other than http
// and https. Such a value may hold a password url.Parse does not read as
// one: in the host, the path, the query, or the fragment, as in
// http://reader:#s3cret@host, where the password starts with #, or in the
// user name, as in reader://s3cret@host, where reader: was meant as the
// user.
func Text(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return Hidden
	}
	return text(u, raw)
}

// text returns [Text] of raw, which u is parsed from.
func text(u *url.URL, raw string) string {
	if httpclient.Hidden(u) {
		return Hidden
	}
	if u.User == nil {
		return raw
	}
	masked := *u
	if _, ok := u.User.Password(); ok {
		masked.User = url.UserPassword("xxxxx", "xxxxx")
	} else {
		masked.User = url.User("xxxxx")
	}
	return masked.String()
}

// AtText returns at as a log line or an error may show it: a url the agent
// sent as [Text] shows it, and a url a redirect made as
// [httpclient.At.RequestText] shows it.
func AtText(at httpclient.At) string {
	return at.RequestText(sentText)
}

func sentText(u *url.URL) string {
	return text(u, u.String())
}

// CauseAt returns err, the cause of a failure at at, as a message shows it
// beside [AtText] of at: see [httpclient.Cause].
func CauseAt(err error, at httpclient.At) error {
	return httpclient.Cause(err, at, sentText)
}

// ErrorAt returns the text of err, an error that [httpclient.Do] returned
// with at, for a log line or an error that wraps it: a [*url.Error] names
// at as [AtText] shows it, in place of the url it holds, which may be one
// a server wrote, and its cause as [CauseAt] shows it. A
// [*httpclient.RedirectError] gives [httpclient.RedirectError.Text], so that
// it shows a url the agent sent as the other errors of the call do, and the
// returned error wraps it. Any other error is returned as it is.
func ErrorAt(err error, at httpclient.At) error {
	if re, ok := err.(*httpclient.RedirectError); ok {
		return &redirectError{re: re, text: re.Text(sentText)}
	}
	ue, ok := err.(*url.Error)
	if !ok {
		return err
	}
	return fmt.Errorf("%s %s: %w", ue.Op, AtText(at), CauseAt(ue.Err, at))
}

// redirectError is the error [ErrorAt] returns for a refused redirect.
type redirectError struct {
	re   *httpclient.RedirectError
	text string
}

func (e *redirectError) Error() string { return e.text }

func (e *redirectError) Unwrap() error { return e.re }

// Error returns the text of err, an error of an [net/http.Client] call, for a
// log line or an error that wraps it: a [*url.Error] names its URL as
// [Text] shows it, without quotes, and where Text hides it, a cause that
// [httpclient.HiddenCause] names, since the cause of a url that does not
// parse may quote part of it. Any other error is returned as it is.
func Error(err error) error {
	ue, ok := err.(*url.Error)
	if !ok {
		return err
	}
	shown := Text(ue.URL)
	cause := ue.Err
	if shown == Hidden {
		cause = httpclient.HiddenCause(ue)
	}
	return fmt.Errorf("%s %s: %w", ue.Op, shown, cause)
}
