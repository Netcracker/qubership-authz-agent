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
// an error without the user name or password it may hold. The settings the agent refuses
// at start, the pull from the policy source, and the lookups at
// tenant-manager take their text from [Shown]. The URLs of PIP calls, the
// entitlements service's included, are shown by internal/regobuiltins under
// rules of its own.
package urltext

import (
	"fmt"
	"net/url"

	"authz-agent/internal/httpclient"
)

// Hidden is the text that stands for a URL [Shown] does not show. It is not
// quoted where it stands, so a reader does not take it for the value. It is
// [httpclient.HiddenURL], so [httpclient.Cause] tells a url AtText hides.
const Hidden = httpclient.HiddenURL

// Reason says why [Shown] hid a URL; the zero value means it did not.
type Reason int

// The reasons [Shown] hides a URL for.
const (
	// NotHidden is the reason of a URL that Shown shows.
	NotHidden Reason = iota
	// DoesNotParse hides a URL that [url.Parse] refuses.
	DoesNotParse
	// AtOutsideUserinfo hides a URL that holds an @ outside the user
	// information url.Parse finds ([httpclient.AtOutsideUserinfo]).
	AtOutsideUserinfo
	// UserUnderOtherScheme hides a URL with user information and a scheme
	// other than http and https.
	UserUnderOtherScheme
)

// Shown returns raw as a log line or an error may show it, with the reason
// [NotHidden]. It masks the user name and password as xxxxx, even where
// there is only a user name. It returns [Hidden] and the
// reason it hid raw where raw does not parse, holds an @ outside that user
// information, or has user information and a scheme, one other than http
// and https. Such a value may hold a password url.Parse does not read as
// one: in the host, the path, the query, or the fragment, as in
// http://reader:#s3cret@host, where the password starts with #, or in the
// user name, as in reader://s3cret@host, where reader: was meant as the
// user.
func Shown(raw string) (shown string, hidden Reason) {
	u, err := url.Parse(raw)
	if err != nil {
		return Hidden, DoesNotParse
	}
	return shownURL(u, raw)
}

func shownURL(u *url.URL, raw string) (string, Reason) {
	switch {
	case httpclient.AtOutsideUserinfo(u):
		return Hidden, AtOutsideUserinfo
	case httpclient.Hidden(u):
		return Hidden, UserUnderOtherScheme
	}
	if u.User == nil {
		return raw, NotHidden
	}
	masked := *u
	if _, ok := u.User.Password(); ok {
		masked.User = url.UserPassword("xxxxx", "xxxxx")
	} else {
		masked.User = url.User("xxxxx")
	}
	return masked.String(), NotHidden
}

// Text returns raw as [Shown] shows it.
func Text(raw string) string {
	shown, _ := Shown(raw)
	return shown
}

// AtText returns at as a log line or an error may show it: a url the agent
// sent as [Text] shows it, and a url a redirect made as
// [httpclient.At.RequestText] shows it.
func AtText(at httpclient.At) string {
	return at.RequestText(sentText)
}

func sentText(u *url.URL) string {
	shown, _ := shownURL(u, u.String())
	return shown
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
// [*httpclient.RedirectError] names the url that redirected and the
// Location as [httpclient.At.Text] shows it. A refused redirect names the url the
// agent sent as the other errors of the call do; the error wraps it. Any
// other error is returned as it is.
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
// [Shown] shows it, without quotes, and where Shown hides it, a cause that
// [httpclient.HiddenCause] names, since the cause of a url that does not
// parse may quote part of it. Any other error is returned as it is.
func Error(err error) error {
	ue, ok := err.(*url.Error)
	if !ok {
		return err
	}
	shown, hidden := Shown(ue.URL)
	cause := ue.Err
	if hidden != NotHidden {
		cause = httpclient.HiddenCause(ue)
	}
	return fmt.Errorf("%s %s: %w", ue.Op, shown, cause)
}
