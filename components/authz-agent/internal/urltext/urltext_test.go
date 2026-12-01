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
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestShown(t *testing.T) {
	for _, tc := range []struct {
		name, raw, want string
		ok              bool
	}{
		{"a password is masked", "http://reader:s3cret@h:8080/p?q=1", "http://reader:xxxxx@h:8080/p?q=1", true},
		{"a user without a password is kept", "http://reader@h/p", "http://reader@h/p", true},
		{"a url without a user is kept as written", "http://h:8080/p#f", "http://h:8080/p#f", true},
		{"a url with no host is kept as written", "http://", "http://", true},
		{"a password in a url with no scheme is masked", "//reader:s3cret@h/p", "//reader:xxxxx@h/p", true},
		{"an @ in the user information is masked with the password", "http://reader:s3@cret@h/p",
			"http://reader:xxxxx@h/p", true},
		{"a password that starts with # is hidden", "http://reader:#s3cret@h:8080", Hidden, false},
		{"a password that starts with / is hidden", "http://reader:/s3cret@h:8080", Hidden, false},
		{"a password that starts with ? is hidden", "http://reader:?s3cret@h:8080", Hidden, false},
		{"an @ in the path after a user is hidden", "HTTP://reader:s3cret@h/a@b", Hidden, false},
		{"an @ with no scheme separator is hidden", "http:/reader:s3cret@h", Hidden, false},
		{"an @ with no scheme is hidden", "reader:s3cret@h:8080", Hidden, false},
		{"a url that does not parse is hidden", "http://reader:s3cret@h:port", Hidden, false},
		{"a user under another scheme is hidden", "reader://s3cret@h/p", Hidden, false},
		{"a url under another scheme without a user is kept", "ftp://h/p", "ftp://h/p", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := Shown(tc.raw); got != tc.want || ok != tc.ok {
				t.Errorf("Shown(%q) = %q, %v; want %q, %v", tc.raw, got, ok, tc.want, tc.ok)
			}
		})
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
	cause := errors.New("connection refused")
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"the url of a failed request is shown with its password masked",
			&url.Error{Op: "Get", URL: "http://reader:***@h/x", Err: cause}, "Get http://reader:xxxxx@h/x: connection refused"},
		{"a url that may hold a password is hidden",
			&url.Error{Op: "Get", URL: "http://reader:#s3cret@h/x", Err: cause}, "Get " + Hidden + ": connection refused"},
		{"an error that is not a url.Error is kept", cause, "connection refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Error(tc.err)
			if got.Error() != tc.want {
				t.Errorf("Error(%v) = %q, want %q", tc.err, got, tc.want)
			}
			if !errors.Is(got, cause) {
				t.Errorf("Error(%v) = %v, which does not wrap %v", tc.err, got, cause)
			}
		})
	}
}
