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
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"authz-agent/internal/httpclient"
)

// urlRefused holds the printable ASCII characters java.net.URI refuses
// anywhere in a url, so the legacy service fails a call of such a url before
// it is made; [javaURIRefuses] adds the other characters, and [CheckURL] the
// characters it refuses in one part of a url alone.
const urlRefused = " \"<>\\^`{|}"

// javaURIRefuses reports whether java.net.URI of JDK 21 refuses the
// character r, apart from those of [urlRefused]: a control below U+0020 or
// from U+007F to U+009F (Character.isISOControl), or a Unicode space above
// U+007F (categories Zs, Zl, and Zp, as Character.isSpaceChar reads them).
// Every other character above U+007F it takes as written.
func javaURIRefuses(r rune) bool {
	return r < 0x20 || r >= 0x7f && r <= 0x9f || r > 0x7f && unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp)
}

// openEscapes reports whether s holds a % that two hex digits do not follow.
func openEscapes(s string) bool {
	for i := strings.IndexByte(s, '%'); i >= 0; i = strings.IndexByte(s, '%') {
		if len(s) < i+3 || !IsHex(s[i+1]) || !IsHex(s[i+2]) {
			return true
		}
		s = s[i+3:]
	}
	return false
}

// IsHex reports whether c is a hex digit.
func IsHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// bracketError returns why a [ or ] of the url s, which names a host, stands
// where java.net.URI does not take it, nil where none does. It takes them in
// the query, in the fragment, and around an IP address that is the whole
// host.
func bracketError(s string) error {
	_, rest, _ := strings.Cut(s, "//")
	authority, path := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if i := strings.IndexAny(path, "[]"); i >= 0 {
		return fmt.Errorf("the url holds %q in its path, where a url may not hold it", path[i:i+1])
	}
	user, host := "", authority
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		user, host = authority[:i], authority[i+1:]
	}
	address, port, closed := strings.Cut(host, "]")
	whole := closed && strings.HasPrefix(address, "[") && strings.Count(address, "[") == 1 &&
		(port == "" || strings.HasPrefix(port, ":") && !strings.ContainsAny(port, "[]"))
	if strings.ContainsAny(user, "[]") || strings.ContainsAny(host, "[]") && !whole {
		return errors.New("the url holds [ or ] before its path, other than around the whole host")
	}
	return nil
}

// CheckURL returns why nc.http.send does not call the url s, nil for a url it
// calls: s holds a space, ", <, >, \, ^, `, {, |, or }, a control, a Unicode
// space, a second #, or a % that two hex digits do not follow; package
// net/url does not parse it; its scheme is other than http and https; it
// names no host; its port exceeds 65535; or it holds [ or ] in its path, or
// before its path other than around the whole host. The load checks the same
// rules, so such a url fails at load. The error names no more of s than its
// scheme, the character it refuses, or the part package net/url quotes where
// it does not parse s. Where s holds an @ and does not parse, the error
// names the kind of failure alone, as [httpclient.HiddenCause] does: the
// part quoted, such as the port in http://reader:s3cret/x@host, may be part
// of a password. Where s parses and [httpclient.Hidden] hides it, the error
// does not name the scheme either, which in reader:s3cret@host/x and in
// reader://s3cret@host/x is the user. A url Hidden does not hide, such as
// ftp://g/x, keeps its scheme in the error, as [httpclient.ShownURL] keeps
// it.
func CheckURL(s string) error {
	if i := strings.IndexAny(s, urlRefused); i >= 0 {
		return fmt.Errorf("the url holds %q, which a url may not hold", s[i:i+1])
	}
	for _, r := range s {
		if javaURIRefuses(r) {
			return fmt.Errorf("the url holds %q, which a url may not hold", string(r))
		}
	}
	if strings.Count(s, "#") > 1 {
		return errors.New("the url holds a second #")
	}
	if openEscapes(s) {
		return errors.New("the url holds a % that two hex digits do not follow")
	}
	u, err := url.Parse(s)
	if err != nil && strings.Contains(s, "@") {
		return httpclient.HiddenCause(err)
	}
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return fmt.Errorf("the url does not parse: %w", err)
	}
	switch {
	case u.Scheme == "":
		return errors.New("the url has no scheme; a call is made over http or https")
	case u.Scheme != "http" && u.Scheme != "https" && httpclient.Hidden(u):
		return errors.New("the url has a scheme other than http and https")
	case u.Scheme != "http" && u.Scheme != "https":
		return fmt.Errorf("the url has the scheme %s; a call is made over http or https", httpclient.Clip(u.Scheme))
	case u.Hostname() == "":
		return errors.New("the url names no host")
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return errors.New("the url names a port above 65535")
		}
	}
	return bracketError(s)
}
