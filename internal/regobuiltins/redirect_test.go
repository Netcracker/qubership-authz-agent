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
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// checkRedirect compares host names by their bytes, ASCII letters ignoring
// case, and names the condition a refusal breaks without the Location,
// however long the Location is.
func TestCheckRedirect_ComparesHostsByteWise(t *testing.T) {
	longPort := strings.Repeat("9", 1000)
	for _, tc := range []struct {
		name, from, to string
		why            string // the condition, "" for a redirect the call follows
	}{
		{"the host in other ASCII case", "http://Pip.Example:8080/a", "http://pip.example:8080/b", ""},
		{"a host that folds to the declared one in Unicode alone", "http://σ.example/a", "http://ς.example/b",
			"another host"},
		{"a port of 1000 digits", "http://pip.example/a", "http://pip.example:" + longPort + "/b", "another port"},
		{"a host that is a prefix of the declared one", "http://pip.example.com/a", "http://pip.example/b",
			"another host"},
		{"a host that extends the declared one", "http://pip.example/a", "http://pip.example.com/b", "another host"},
		{"the host in capitals up to Z", "http://pip.examplez/a", "http://PIP.EXAMPLEZ/b", ""},
		{"the declared host in capitals up to Z", "http://PIP.EXAMPLEZ/a", "http://pip.examplez/b", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			from, to := mustURL(t, tc.from), mustURL(t, tc.to)

			got := ""
			if err := checkRedirect(to, http.StatusFound, []*http.Request{{URL: from}}); err != nil {
				got = err.Why
				if len(err.Origin) > maxURLText+3 {
					t.Errorf("the origin is %d bytes, want at most %d", len(err.Origin), maxURLText+3)
				}
			}

			if got != tc.why {
				t.Errorf("checkRedirect(%s after %s) refuses for %q, want %q", tc.to, tc.from, got, tc.why)
			}
		})
	}
}

// Each refusal of checkRedirect carries the outcome that the counter of
// [PIPLog] labels it with.
func TestCheckRedirect_LabelsEachRefusalWithItsOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		hops           int
		method         string
		want           string
	}{
		{"another host", "http://pip.example/a", "http://other.example/b", 1, "", redirectAnotherHost},
		{"another port", "http://pip.example/a", "http://pip.example:8080/b", 1, "", redirectAnotherPort},
		{"http to https on port 443", "http://pip.example/a", "https://pip.example/b", 1, "", redirectScheme},
		{"http to https on a port other than 443", "http://pip.example/a", "https://pip.example:8443/b", 1, "",
			redirectScheme},
		{"https to http", "https://pip.example/a", "http://pip.example/b", 1, "", redirectScheme},
		{"the 6th redirect", "http://pip.example/a", "http://pip.example/b", 6, "", redirectTooMany},
		{"a 302 of a POST", "http://pip.example/a", "http://pip.example/b", 1, http.MethodPost, redirectMethod},
	} {
		t.Run(tc.name, func(t *testing.T) {
			via := make([]*http.Request, tc.hops)
			for i := range via {
				via[i] = &http.Request{Method: tc.method, URL: mustURL(t, tc.from)}
			}

			err := checkRedirect(mustURL(t, tc.to), http.StatusFound, via)

			if err == nil || err.outcome != tc.want {
				t.Errorf("checkRedirect(%s after %d requests to %s) = %v, want the outcome %s", tc.to, tc.hops,
					tc.from, err, tc.want)
			}
		})
	}
}

// clip keeps a text of 256 bytes, cuts one of 257, and drops a character
// that the cut would split.
func TestClip_CutsPast256BytesOnACharacter(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"256 bytes", strings.Repeat("a", 256), strings.Repeat("a", 256)},
		{"257 bytes", strings.Repeat("a", 257), strings.Repeat("a", 256) + "..."},
		{"a 2-byte character across byte 256", strings.Repeat("a", 255) + "é", strings.Repeat("a", 255) + "..."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := clip(tc.in); got != tc.want {
				t.Errorf("clip(%d bytes) = %q, want %q", len(tc.in), got, tc.want)
			}
		})
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
