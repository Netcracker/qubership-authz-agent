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

// urlRefused holds the ASCII characters java.net.URI refuses in a url that
// package net/url accepts, so the legacy service fails a call of such a url
// before it is made; [javaURIRefuses] adds the characters above U+007F, and
// [CheckURL] a second #.
const urlRefused = " \"<>\\^`{|}"

// javaURIRefuses reports whether r is a character above U+007F that
// java.net.URI of JDK 21 refuses in a url: a Unicode space (categories Zs, Zl, and
// Zp, as Character.isSpaceChar reads them) or a control from U+0080 to
// U+009F (Character.isISOControl). Every other character above U+007F it
// takes as written.
func javaURIRefuses(r rune) bool {
	return r > 0x7f && (r <= 0x9f || unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp))
}

// CheckURL returns why nc.http.send does not call the url s, nil for a url it
// calls: s holds a space, ", <, >, \, ^, `, {, |, or }, a Unicode space or
// a control from U+0080 to U+009F, or a second #; package net/url does not
// parse it; its scheme is other than http and https; it names no host; or
// its port exceeds 65535. The load checks the same rules, so such a url fails at
// load. The error names no more of s than its scheme, the character it
// refuses, or the part package net/url quotes where it does not parse s,
// such as an escape. Where s holds an @ and does not parse, the error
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
	return nil
}
