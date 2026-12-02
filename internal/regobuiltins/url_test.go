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

func TestCheckURL_RefusesAURLNoCallCanReach(t *testing.T) {
	for _, tc := range []struct{ name, url, want string }{
		{"an http url", "http://g/x", ""},
		{"an https url with a port, a query, and a fragment", "https://g:8443/x?a=1#f", ""},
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
		{"a % that starts no escape", "http://g/50%", `the url does not parse: invalid URL escape "%"`},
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
