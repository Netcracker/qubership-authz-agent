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

package urltext

import (
	"errors"
	"math/rand/v2"
	"net"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	"authz-agent/internal/httpclient"
)

func TestShown(t *testing.T) {
	for _, tc := range []struct {
		name, raw, want string
		hidden          Reason
	}{
		{"a password is masked", "http://reader:s3cret@h:8080/p?q=1", "http://xxxxx:xxxxx@h:8080/p?q=1", NotHidden},
		{"a password under https is masked", "https://reader:s3cret@h/p", "https://xxxxx:xxxxx@h/p", NotHidden},
		{"a user without a password is masked", "http://reader@h/p", "http://xxxxx@h/p", NotHidden},
		{"a url without a user is kept as written", "http://h:8080/p#f", "http://h:8080/p#f", NotHidden},
		{"a url with no host is kept as written", "http://", "http://", NotHidden},
		{"a password in a url with no scheme is masked", "//reader:s3cret@h/p", "//xxxxx:xxxxx@h/p", NotHidden},
		{"an @ in the user information is masked with the password", "http://reader:s3@cret@h/p",
			"http://xxxxx:xxxxx@h/p", NotHidden},
		{"a password that starts with # is hidden", "http://reader:#s3cret@h:8080", Hidden, AtOutsideUserinfo},
		{"a password that starts with / is hidden", "http://reader:/s3cret@h:8080", Hidden, AtOutsideUserinfo},
		{"a password that starts with ? is hidden", "http://reader:?s3cret@h:8080", Hidden, AtOutsideUserinfo},
		{"an @ in the path after a user is hidden", "HTTP://reader:s3cret@h/a@b", Hidden, AtOutsideUserinfo},
		{"an @ with no scheme separator is hidden", "http:/reader:s3cret@h", Hidden, AtOutsideUserinfo},
		{"an @ with no scheme is hidden", "reader:s3cret@h:8080", Hidden, AtOutsideUserinfo},
		{"a url that does not parse is hidden", "http://reader:s3cret@h:port", Hidden, DoesNotParse},
		{"a user under another scheme is hidden", "reader://s3cret@h/p", Hidden, UserUnderOtherScheme},
		{"a url under another scheme without a user is kept", "ftp://h/p", "ftp://h/p", NotHidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, hidden := Shown(tc.raw); got != tc.want || hidden != tc.hidden {
				t.Errorf("Shown(%q) = %q, %v; want %q, %v", tc.raw, got, hidden, tc.want, tc.hidden)
			}
		})
	}
}

// A setting and a url a request sent are hidden by one rule: Shown hides a
// url exactly where [httpclient.ShownURL] does, including where only the url
// String writes holds an @, as for an @ escaped as %40 in a fragment that
// holds a second #.
func TestShown_HidesAURLWhereShownURLHidesIt(t *testing.T) {
	for _, raw := range []string{
		"%2F/reader @host",
		"/%2F; %23\\",
		"http##%40/",
		"a#%40%25%25#",
		"http://reader:123/x@host",
		"reader:s3cret@host/x",
		"reader://s3cret@host/x",
		"http://h/a%40b",
		"http://reader:s3cret@h/p",
		"ftp://h/p",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		_, hidden := Shown(raw)
		at := httpclient.At{URL: u}
		if shown := AtText(at); (hidden != NotHidden) != (shown == Hidden) {
			t.Errorf("Shown(%q) hides it: %v, AtText gives %q", raw, hidden != NotHidden, shown)
		}
		if shown := httpclient.ShownURL(u); (hidden != NotHidden) != (shown == httpclient.HiddenURL) {
			t.Errorf("Shown(%q) hides it: %v; httpclient.ShownURL gives %q", raw, hidden != NotHidden, shown)
		}
	}
}

// passwordChars are the characters a generated password draws from around
// its marker: the ones that end an authority, an @, and others a user may
// leave unencoded.
const passwordChars = "#/?@:%[]!$&'()*+,;=-._~aZ09"

// TestShown_NeverShowsAPassword writes passwords whose characters, unencoded,
// end the authority or the user information where url.Parse reads them, and
// checks that no text Shown or Error returns holds the password's marker.
func TestShown_NeverShowsAPassword(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	r := rand.New(rand.NewPCG(seed, 0))
	piece := func() string {
		b := make([]byte, r.IntN(4))
		for i := range b {
			b[i] = passwordChars[r.IntN(len(passwordChars))]
		}
		return string(b)
	}
	for range 20000 {
		raw := []string{"http://", "https://", "//", "http:/", ""}[r.IntN(5)] + "reader" + piece() + ":" +
			piece() + "S3CRET" + piece() + "@policy-source" + []string{"", ":8080"}[r.IntN(2)] +
			[]string{"", "/p", "/p@q", "?q=a@b", "#f"}[r.IntN(5)]
		shown, _ := Shown(raw)
		failed := Error(&url.Error{Op: "Get", URL: raw, Err: errors.New("connection refused")}).Error()
		if strings.Contains(shown, "S3CRET") || strings.Contains(failed, "S3CRET") {
			t.Fatalf("Shown(%q) = %q, Error gives %q; want neither to hold S3CRET (seed %d)", raw, shown, failed, seed)
		}
	}
}

func TestError(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 123},
		Err: syscall.ECONNREFUSED}
	// the error url.Parse returns for this url
	unparsed := &url.Error{Op: "parse", URL: "http://h:s3cret/x", Err: errors.New(`invalid port ":s3cret" after host`)}
	for _, tc := range []struct {
		name  string
		err   error
		cause error
		want  string
	}{
		{"the url of a failed request is shown with its password masked and its cause whole",
			&url.Error{Op: "Get", URL: "http://reader:***@h/x", Err: refused}, refused,
			"Get http://xxxxx:xxxxx@h/x: dial tcp 127.0.0.1:123: connection refused"},
		{"a url that may hold a password is hidden, and its cause names the kind of failure alone",
			&url.Error{Op: "Get", URL: "http://reader:123/x@h", Err: refused}, refused,
			"Get " + Hidden + ": connection refused"},
		{"a url that does not parse is hidden, and its cause quotes none of it", unparsed, unparsed,
			"parse " + Hidden + ": the url does not parse"},
		{"an error that is not a url.Error is kept", refused, refused, "dial tcp 127.0.0.1:123: connection refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Error(tc.err)
			if got.Error() != tc.want {
				t.Errorf("Error(%v) = %q, want %q", tc.err, got, tc.want)
			}
			if !errors.Is(got, tc.cause) {
				t.Errorf("Error(%v) = %v, which does not wrap %v", tc.err, got, tc.cause)
			}
		})
	}
}

// ErrorAt and CauseAt name the kind of a failure alone beside a url AtText
// hides, a url the agent sent or one a redirect made, and keep the cause
// whole beside a url it shows.
func TestErrorAt_NamesTheKindOfFailureAloneBesideAHiddenURL(t *testing.T) {
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 123}
	refused := &net.OpError{Op: "dial", Net: "tcp", Addr: addr, Err: syscall.ECONNREFUSED}
	reset := &net.OpError{Op: "read", Net: "tcp", Addr: addr, Err: syscall.ECONNRESET}
	dns := &net.DNSError{Err: "no such host", Name: "reader", IsNotFound: true}
	at := func(raw string, redirected, shown bool) httpclient.At {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return httpclient.At{URL: u, Redirected: redirected, OriginShown: shown}
	}
	for _, tc := range []struct {
		name  string
		at    httpclient.At
		cause error
		want  string // ErrorAt of a GET that failed with cause, then CauseAt of cause
	}{
		{"a url the agent sent with an @ in its path", at("http://reader:123/x@host", false, false), refused,
			"Get " + Hidden + ": connection refused\nconnection refused"},
		{"a url a redirect made after a url with an @", at("http://reader:123/next", true, false), dns,
			"Get " + Hidden + ": the host name did not resolve\nthe host name did not resolve"},
		{"a read of the answer at a url a redirect made after a url with an @", at("http://reader:123/next", true, false),
			reset, "Get " + Hidden + ": connection reset by peer\nconnection reset by peer"},
		{"a url the agent sent with its password masked", at("http://reader:s3cret@h/x", false, false), refused,
			"Get http://xxxxx:xxxxx@h/x: dial tcp 127.0.0.1:123: connection refused\n" +
				"dial tcp 127.0.0.1:123: connection refused"},
		{"a url a redirect made that is shown by its origin", at("http://pip.test/next", true, true), dns,
			"Get http://pip.test: lookup reader: no such host\nlookup reader: no such host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failed := ErrorAt(&url.Error{Op: "Get", URL: tc.at.URL.String(), Err: tc.cause}, tc.at)
			cause := CauseAt(tc.cause, tc.at)

			if got := failed.Error() + "\n" + cause.Error(); got != tc.want {
				t.Errorf("ErrorAt and CauseAt of %v at %s =\n%s\nwant\n%s", tc.cause, tc.at.URL, got, tc.want)
			}
			if !errors.Is(failed, tc.cause) || !errors.Is(cause, tc.cause) {
				t.Errorf("ErrorAt = %v, CauseAt = %v; want both to wrap %v", failed, cause, tc.cause)
			}
		})
	}
}
