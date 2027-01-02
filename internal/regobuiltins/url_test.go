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

import "testing"

// CheckURL refuses what java.net.URI of JDK 21 refuses in a url, among it
// every control, every Unicode space, a % without two hex digits, and a [ or ]
// in the path, and takes any other character above U+007F as written.
func TestCheckURL_RefusesAURLNoCallCanReach(t *testing.T) {
	for _, tc := range []struct{ name, url, want string }{
		{"an http url", "http://g/x", ""},
		{"an https url with a port, a query, and a fragment", "https://g:8443/x?a=1#f", ""},
		{"the highest port", "https://g:65535/x", ""},
		{"a zero-padded port", "http://g:0000080/x", ""},
		{"one past the highest port", "http://g:65536/x", "the url names a port above 65535"},
		{"an IPv6 host and a port above the limit", "https://[::1]:80800/x", "the url names a port above 65535"},
		{"the scheme in capitals", "HTTP://g/x", ""},
		{"the scheme ftp", "ftp://g/x", "the url has the scheme ftp; a call is made over http or https"},
		{"no scheme", "/x", "the url has no scheme; a call is made over http or https"},
		{"no host", "http:///x", "the url names no host"},
		{"a port and no host", "http://:8080/x", "the url names no host"},
		{"a space", "http://g/a b", `the url holds " ", which a url may not hold`},
		{"a brace", "http://g/${x}", `the url holds "{", which a url may not hold`},
		{"a closing brace", "http://g/a}b", `the url holds "}", which a url may not hold`},
		{"a double quote", `http://g/a"b`, `the url holds "\"", which a url may not hold`},
		{"a less-than sign", "http://g/a<b", `the url holds "<", which a url may not hold`},
		{"a greater-than sign", "http://g/a>b", `the url holds ">", which a url may not hold`},
		{"a backslash", `http://g/a\b`, `the url holds "\\", which a url may not hold`},
		{"a caret", "http://g/a^b", `the url holds "^", which a url may not hold`},
		{"a backtick", "http://g/a`b", "the url holds \"`\", which a url may not hold"},
		{"a pipe", "http://g/a|b", `the url holds "|", which a url may not hold`},
		{"a second #", "http://g/x#a#b", "the url holds a second #"},
		{"a % that starts no escape", "http://g/50%", "the url holds a % that two hex digits do not follow"},
		{"a % that starts no escape in the query", "http://g/x?q=50%", "the url holds a % that two hex digits do not follow"},
		{"a % with one hex digit in the query", "http://g/x?q=%4z", "the url holds a % that two hex digits do not follow"},
		{"escapes in the path and the query", "http://g/%5B0%5D?q=%41", ""},
		{"brackets in the path", "http://g/a[0]", `the url holds "[" in its path, where a url may not hold it`},
		{"a closing bracket in the path", "http://g/a]", `the url holds "]" in its path, where a url may not hold it`},
		{"a second escape with no hex digits, right after an escape", "http://g/%41%zz", "the url holds a % that two hex digits do not follow"},
		{"a % whose first digit alone is not hex", "http://g/%z1", "the url holds a % that two hex digits do not follow"},
		{"brackets in the query and the fragment", "http://g/x?q=a[0]#[1]", ""},
		{"brackets in the query of a url with no path", "http://g?q=a[0]", ""},
		{"an @ with no user before an IPv6 host", "http://@[::1]/x", ""},
		{"a closing bracket at the end of a host name", "http://a]/x",
			"the url holds [ or ] before its path, other than around the whole host"},
		{"a closing bracket in a host name, before a port", "http://g]:80/x",
			"the url holds [ or ] before its path, other than around the whole host"},
		{"an IPv6 host", "http://[::1]/x", ""},
		{"brackets in the user information", "http://[a]@g/x", "the url does not parse"},
		{"the ends of the hex ranges", "http://g/%09%AF%af", ""},
		{"the character before 0", "http://g/x?q=%/0", "the url holds a % that two hex digits do not follow"},
		{"the character after 9", "http://g/x?q=%:0", "the url holds a % that two hex digits do not follow"},
		{"the character before A", "http://g/x?q=%@0", "the url holds a % that two hex digits do not follow"},
		{"the character after F", "http://g/x?q=%G0", "the url holds a % that two hex digits do not follow"},
		{"a character past the hex digits", "http://g/%g0", "the url holds a % that two hex digits do not follow"},
		{"an IPv6 host with a port", "http://reader@[::1]:8080/x", ""},
		{"a closing bracket in a host name", "http://a]b/x",
			"the url holds [ or ] before its path, other than around the whole host"},
		{"a control in the fragment", "http://g/x#a\x01", `the url holds "\x01", which a url may not hold`},
		{"the DEL control in the fragment", "http://g/x#\x7f", `the url holds "\x7f", which a url may not hold`},
		{"a port that does not parse", "http://g:port/x", `the url does not parse: invalid port ":port" after host`},
		{"a password read as a port, which does not parse", "http://reader:s3cret/x@host", "the url does not parse"},
		{"an @ and a % that starts no escape", "http://reader@g/50%", "the url holds a % that two hex digits do not follow"},
		{"a user and a password with no scheme, read as the scheme and an opaque part", "reader:s3cret@host/x",
			"the url has a scheme other than http and https"},
		{"a scheme other than http with user information", "ftp://reader@g/x",
			"the url has a scheme other than http and https"},
		{"a user written as the scheme, its password as the user", "reader://s3cret@host/x",
			"the url has a scheme other than http and https"},
		{"a no-break space, Zs", "http://g/a\u00a0b", `the url holds "\u00a0", which a url may not hold`},
		{"an ideographic space in the query, Zs", "http://g/a?x=\u3000", `the url holds "\u3000", which a url may not hold`},
		{"a line separator, Zl", "http://g/a\u2028b", `the url holds "\u2028", which a url may not hold`},
		{"a paragraph separator, Zp", "http://g/a\u2029b", `the url holds "\u2029", which a url may not hold`},
		{"the first control above U+007F", "http://g/a\u0080b", `the url holds "\u0080", which a url may not hold`},
		{"a next-line control", "http://g/a\u0085b", `the url holds "\u0085", which a url may not hold`},
		{"the last control above U+007F", "http://g/a\u009fb", `the url holds "\u009f", which a url may not hold`},
		{"the first visible character past the controls", "http://g/a\u00a1b", ""},
		{"a letter with an accent", "http://g/\u00e9", ""},
		{"a zero-width space, which is a format character, not a space", "http://g/a\u200bb", ""},
		{"a character outside the BMP", "http://g/a\U0001f600b", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			if err := CheckURL(tc.url); err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Errorf("CheckURL(%q) = %q, want %q", tc.url, got, tc.want)
			}
		})
	}
}
