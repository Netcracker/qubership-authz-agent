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

package tenantmanager

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"authz-agent/components/authz-agent/internal/urltext"
	"authz-agent/internal/httpclient"
)

// A lookup takes an answer as an ID only where it can be one segment of a url
// path: "." and ".." name the path itself and its parent.
func TestLookup_TakesAnAnswerAsAnIDOnlyWhereItCanBeAPathSegment(t *testing.T) {
	for _, tc := range []struct {
		answer, id string
	}{
		{".", ""}, {"..", ""}, {"...", ""}, {"a/b", ""}, {"a.b", "a.b"}, {".a", ".a"}, {"a..", "a.."},
	} {
		t.Run(tc.answer, func(t *testing.T) {
			client := New("http://tenant-manager:8080", 2*time.Second, roundTripper(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.answer)), Request: r}, nil
			}))

			id, err := client.Lookup(context.Background(), "acme")

			ae, refused := errors.AsType[*AnswerError](err)
			if id != tc.id || refused != (tc.id == "") || refused && ae.State != NotAnID {
				t.Errorf("Lookup answered %q = %q, %v; want %q, and an AnswerError of state %q where that is empty",
					tc.answer, id, err, tc.id, NotAnID)
			}
		})
	}
}

// A lookup that fails names the URL of tenant-manager as the log does,
// without a password.
func TestLookup_ATransportErrorHoldsNoPassword(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	for _, tc := range []struct{ name, base, want string }{
		{"a user is masked", "http://reader@" + dead, "Get http://xxxxx@" + dead + LookupPath},
		{"a password is masked", "http://reader:s3cret@" + dead, "Get http://xxxxx:xxxxx@" + dead + LookupPath},
		{"a password that starts with / is hidden", "http://reader:/s3cret@" + dead, "Get " + urltext.Hidden + ": "},
		{"a url that does not parse is hidden", "http://reader:s3cret@h:port", "parse " + urltext.Hidden + ": the url does not parse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.base, 2*time.Second, nil).Lookup(context.Background(), "acme")
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) || strings.Contains(err.Error(), "s3cret") {
				t.Errorf("Lookup(%s): %v, want an error that starts with %q and holds no password", tc.base, err, tc.want)
			}
		})
	}
}

// When a read fails at a hidden URL, the error identifies the kind of
// failure. Its original text could expose the address and port parsed
// from a password. This applies both after a redirect and when a slash
// in a configured password puts the @ outside the user information.
func TestLookup_NamesABrokenAnswerAtAHiddenURLByTheKindOfItsCause(t *testing.T) {
	reset := &net.OpError{Op: "read", Net: "tcp",
		Source: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 40000},
		Addr:   &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 123},
		Err:    &os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET}}
	for _, tc := range []struct {
		name, base, redirect string
	}{
		{"a url a redirect made", "http://tenant-manager:8080", "/m@x"},
		{"a configured url with an @ outside the user information", "http://u:123/ss@tenant-manager:8080", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := New(tc.base, 2*time.Second, roundTripper(func(r *http.Request) (*http.Response, error) {
				if tc.redirect != "" && r.URL.Path == LookupPath {
					return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {tc.redirect}},
						Body: http.NoBody, Request: r}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(failingReader{reset}), Request: r}, nil
			}))

			id, err := client.Lookup(context.Background(), "acme")

			at := httpclient.HiddenURL
			if tc.redirect != "" {
				at = "the redirect target on " + httpclient.HiddenURL + " (from " + tc.base + LookupPath + "?dns=acme)"
			}
			want := at + ": read the answer: connection reset by peer"
			if err == nil || err.Error() != want {
				t.Errorf("Lookup of an answer that breaks off at %s%s = %q, %v; want %q", tc.base, tc.redirect, id, err, want)
			}
		})
	}
}

// roundTripper is an [http.RoundTripper] that answers every request with f.
type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// failingReader is a body whose every read fails with err.
type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// A lookup follows a redirect on the origin of the configured url, and its
// error names the url that answered, by its origin where a redirect made it;
// a redirect to another host or port gets no request and fails the lookup
// with an error that names the configured url that redirected.
func TestLookup_FollowsARedirectOnlyOnItsOriginAndNamesTheURLThatAnswered(t *testing.T) {
	var other atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		other.Add(1)
		_, _ = w.Write([]byte("0b9e-acme"))
	}))
	t.Cleanup(elsewhere.Close)
	for _, tc := range []struct {
		name     string
		location func(tm *httptest.Server) string
		want     string // the start of the error
	}{
		{"a route of its origin that answers 404", func(tm *httptest.Server) string { return tm.URL + "/moved" },
			"the redirect target on <tm> (from <tm>" + LookupPath + "?dns=acme): HTTP 404"},
		{"a route of its origin whose answer breaks off", func(tm *httptest.Server) string { return tm.URL + "/short" },
			"the redirect target on <tm> (from <tm>" + LookupPath + "?dns=acme): read the answer: unexpected EOF"},
		{"another port", func(*httptest.Server) string { return elsewhere.URL + "/moved" },
			"<tm>" + LookupPath + "?dns=acme answered 302 with a redirect to " + elsewhere.URL + ", which is not followed: another port; set AUTHZ_TENANT_MANAGER_URL to a base url whose routes answer without a redirect"},
		{"another host", func(*httptest.Server) string {
			return strings.Replace(elsewhere.URL, "127.0.0.1", "localhost", 1) + "/moved"
		}, "<tm>" + LookupPath + "?dns=acme answered 302 with a redirect to " + strings.Replace(elsewhere.URL, "127.0.0.1", "localhost", 1) +
			", which is not followed: another host; set AUTHZ_TENANT_MANAGER_URL to a base url whose routes answer without a redirect"},
		{"a route of its origin that answers no HTTP", func(tm *httptest.Server) string { return tm.URL + "/garbled" },
			"Get the redirect target on <tm> (from <tm>" + LookupPath + "?dns=acme): net/http: HTTP/1.x transport connection broken: malformed HTTP response"},
		{"a Location that does not parse", func(*httptest.Server) string { return "http://u:secret@x/%zz?credential=private" },
			"Get <tm>" + LookupPath + "?dns=acme: answered 302 with a Location that does not parse"},
		{"a route of its origin with an @ in the path that redirects to another port", func(tm *httptest.Server) string {
			return tm.URL + "/m@x"
		}, "the redirect target on " + httpclient.HiddenURL + " (from <tm>" + LookupPath + "?dns=acme) answered 302 with a redirect to " + httpclient.HiddenURL +
			", which is not followed: another port; set AUTHZ_TENANT_MANAGER_URL to a base url whose routes answer without a redirect"},
		{"another port with an @ in the path", func(*httptest.Server) string { return elsewhere.URL + "/m@x" },
			"<tm>" + LookupPath + "?dns=acme answered 302 with a redirect to " + httpclient.HiddenURL +
				", which is not followed: another port; set AUTHZ_TENANT_MANAGER_URL to a base url whose routes answer without a redirect"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tm *httptest.Server
			tm = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == LookupPath {
					http.Redirect(w, r, tc.location(tm), http.StatusFound)
					return
				}
				if r.URL.Path == "/garbled" {
					if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
						_, _ = conn.Write([]byte("garbled\r\n\r\n"))
						_ = conn.Close()
					}
					return
				}
				if r.URL.Path == "/m@x" {
					http.Redirect(w, r, elsewhere.URL+"/moved", http.StatusFound)
					return
				}
				if r.URL.Path == "/short" {
					w.Header().Set("Content-Length", "100")
					_, _ = w.Write([]byte("0b9e"))
					return
				}
				http.NotFound(w, r)
			}))
			t.Cleanup(tm.Close)
			want := strings.ReplaceAll(tc.want, "<tm>", tm.URL)

			id, err := New(tm.URL, 2*time.Second, nil).Lookup(context.Background(), "acme")

			if err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("Lookup redirected to %s = %q, %v; want an error that starts with %q", tc.location(tm), id, err, want)
			}
			if n := other.Load(); n != 0 {
				t.Errorf("Lookup redirected to %s: the server off the origin received %d requests, want 0", tc.location(tm), n)
			}
		})
	}
}

// A 200 answer over 4096 bytes is no ID, also where its first 4096 bytes
// hold one once the white space around it is gone.
func TestLookup_RefusesAnAnswerOver4096Bytes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer string
		id     string
	}{
		{"an ID after spaces at 4096 bytes", strings.Repeat(" ", 4096-len("tenant-1")) + "tenant-1", "tenant-1"},
		{"an ID after spaces at 4097 bytes", strings.Repeat(" ", 4097-len("tenant-1")) + "tenant-1", ""},
		{"an ID before line feeds and a text", "tenant-1" + strings.Repeat("\n", 4090) + "<html>", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := New("http://tenant-manager:8080", 2*time.Second, roundTripper(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.answer)), Request: r}, nil
			}))

			id, err := client.Lookup(context.Background(), "acme")

			ae, refused := errors.AsType[*AnswerError](err)
			if id != tc.id || refused != (tc.id == "") || refused && ae.State != NotAnID ||
				refused && !strings.Contains(err.Error(), "the answer is longer than 4096 bytes") {
				t.Errorf("Lookup = %q, %v; want %q, and an AnswerError of state %q where that is empty",
					id, err, tc.id, NotAnID)
			}
		})
	}
}

// The status of an answer says how the lookup failed, whatever becomes of its
// body; the body of a 200 answer that breaks off is a read failure.
func TestLookup_NamesTheStatusOfAnAnswerWhoseBodyBreaksOff(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{
		{http.StatusServiceUnavailable, "HTTP 503"},
		{http.StatusOK, ""},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			client := New("http://tenant-manager:8080", 2*time.Second, roundTripper(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(failingReader{io.ErrUnexpectedEOF}), Request: r}, nil
			}))

			_, err := client.Lookup(context.Background(), "acme")

			ae, answered := errors.AsType[*AnswerError](err)
			state := ""
			if answered {
				state = ae.State
			}
			if state != tc.want || err == nil {
				t.Errorf("Lookup answered %d with a body that breaks off = %v, want an AnswerError of state %q, "+
					"none where that is empty", tc.status, err, tc.want)
			}
		})
	}
}
