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

package httpclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// received is a request a test server got: its method, path, body, and
// Content-Type.
type received struct {
	method, path, body, contentType string
}

// server starts a server that answers /from with status and a Location of
// to(srv), where to is not nil, and records every other request, answering
// it 200. It returns the server and the requests it recorded.
func server(t *testing.T, status int, to func(srv *httptest.Server) string) (*httptest.Server, func() []received) {
	t.Helper()
	var mu sync.Mutex
	var got []received
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/from" && to != nil {
			w.Header().Set("Location", to(srv))
			w.WriteHeader(status)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, received{r.Method, r.URL.Path, string(b), r.Header.Get("Content-Type")})
		mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	return srv, func() []received {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// send sends method to url with body as JSON, where body is not empty,
// through a client of New.
func send(t *testing.T, method, url, body string) (*http.Response, *url.URL, error) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, at, err := Do(New(0, nil, nil), req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return resp, at.URL, err
}

const attributes = `{"requestAttributes":{"case":"x"}}`

// A redirect to the origin of the request is followed as a GET where the
// request is a GET or the status is 303, and carries the body of the
// request; a redirect of a POST on any other status is refused. The
// goldens of legacy access-control named in the messages record the same
// for a PIP: a POST answered 303 reaches the Location as a GET with its
// requestAttributes, and on 301, 302, 307, and 308 the Location is not
// called.
func TestNew_FollowsARedirectToTheSameOriginByMethodAndStatus(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		status int
		golden string
		want   []received // what /to receives; nil where the redirect is refused
	}{
		{"a GET answered 301", http.MethodGet, http.StatusMovedPermanently, "",
			[]received{{"GET", "/to", "", ""}}},
		{"a GET answered 302", http.MethodGet, http.StatusFound, "p75s-302-loc-get, p75c-302-loc",
			[]received{{"GET", "/to", "", ""}}},
		{"a GET answered 303", http.MethodGet, http.StatusSeeOther, "p75s-303-loc-get, p75c-303-loc",
			[]received{{"GET", "/to", "", ""}}},
		{"a GET answered 307", http.MethodGet, http.StatusTemporaryRedirect, "p75s-307-loc-get, p75c-307-loc",
			[]received{{"GET", "/to", "", ""}}},
		{"a GET answered 308", http.MethodGet, http.StatusPermanentRedirect, "",
			[]received{{"GET", "/to", "", ""}}},
		{"a POST answered 301", http.MethodPost, http.StatusMovedPermanently, "p75s-301-loc", nil},
		{"a POST answered 302", http.MethodPost, http.StatusFound, "p75s-302-loc", nil},
		{"a POST answered 303", http.MethodPost, http.StatusSeeOther, "p75s-303-loc",
			[]received{{"GET", "/to", attributes, "application/json"}}},
		{"a POST answered 307", http.MethodPost, http.StatusTemporaryRedirect, "p75s-307-loc", nil},
		{"a POST answered 308", http.MethodPost, http.StatusPermanentRedirect, "p75s-308-loc", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, got := server(t, tc.status, func(srv *httptest.Server) string { return srv.URL + "/to" })
			body := ""
			if tc.method == http.MethodPost {
				body = attributes
			}

			_, at, err := send(t, tc.method, srv.URL+"/from", body)

			if !slices.Equal(got(), tc.want) {
				t.Errorf("%s /from answered %d to /to: /to received %+v, want %+v (legacy: %s)",
					tc.method, tc.status, got(), tc.want, tc.golden)
			}
			wantAt := "/to"
			if tc.want == nil {
				var re *RedirectError
				if !errors.As(err, &re) || re.Outcome != OutcomeMethod {
					t.Errorf("%s /from answered %d: error %v, want a RedirectError of outcome %s",
						tc.method, tc.status, err, OutcomeMethod)
				}
				// the status is named once, by the text around Why
				if want := "only a 303 of a " + tc.method + " is followed"; re != nil && (re.Why != want ||
					strings.Count(re.Error(), " "+strconv.Itoa(tc.status)) != 1) {
					t.Errorf("%s /from answered %d: error %q, want one that names %d once and ends in %q",
						tc.method, tc.status, re, tc.status, want)
				}
			} else if err != nil {
				t.Errorf("%s /from answered %d: error %v, want none", tc.method, tc.status, err)
			}
			if at.Path != wantAt {
				t.Errorf("%s /from answered %d: at = %s, want the url of /to", tc.method, tc.status, at)
			}
		})
	}
}

// A redirect to another host, port, or scheme than the request names is
// refused on every redirect status, for a GET as for a POST, and its
// Location gets no request. Legacy follows such a redirect of the
// entitlements service (p75e-302-loc, p75e-303-loc, p75e-307-loc); the
// agent does not, since the agent's token would go with it.
func TestNew_RefusesARedirectOffTheOriginOnEveryStatus(t *testing.T) {
	other, otherGot := server(t, 0, nil)
	for _, tc := range []struct {
		name    string
		to      func(srv *httptest.Server) string
		outcome string
	}{
		{"another host", func(srv *httptest.Server) string {
			return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/to"
		}, OutcomeAnotherHost},
		{"another port", func(*httptest.Server) string { return other.URL + "/to" }, OutcomeAnotherPort},
		{"another scheme", func(srv *httptest.Server) string {
			return "https://" + srv.Listener.Addr().String() + "/to"
		}, OutcomeScheme},
	} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				t.Run(tc.name+"/"+method+" answered "+http.StatusText(status), func(t *testing.T) {
					srv, got := server(t, status, tc.to)

					_, at, err := send(t, method, srv.URL+"/from", "")

					var re *RedirectError
					if !errors.As(err, &re) || re.Outcome != tc.outcome {
						t.Errorf("%s /from answered %d to %s: error %v, want a RedirectError of outcome %s",
							method, status, tc.to(srv), err, tc.outcome)
					}
					if at.String() != tc.to(srv) {
						t.Errorf("%s /from answered %d: at = %s, want the Location %s", method, status, at, tc.to(srv))
					}
					if r := append(got(), otherGot()...); len(r) != 0 {
						t.Errorf("%s /from answered %d to %s: the Location received %+v, want nothing",
							method, status, tc.to(srv), r)
					}
				})
			}
		}
	}
}

// The method that decides whether a redirect is followed is the method of
// the last request, so the GET a 303 of a POST made follows a 302, and the
// body of the POST reaches the last Location.
func TestNew_AGETThatA303OfAPOSTMadeFollowsA302(t *testing.T) {
	var mu sync.Mutex
	var got []received
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/from":
			http.Redirect(w, r, "/mid", http.StatusSeeOther)
		case "/mid":
			http.Redirect(w, r, "/to", http.StatusFound)
		default:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			got = append(got, received{r.Method, r.URL.Path, string(b), r.Header.Get("Content-Type")})
			mu.Unlock()
		}
	}))
	t.Cleanup(srv.Close)

	_, at, err := send(t, http.MethodPost, srv.URL+"/from", attributes)

	if err != nil || at.Path != "/to" {
		t.Errorf("a POST answered 303 then 302: at = %v, error %v; want /to and no error", at, err)
	}
	if want := []received{{"GET", "/to", attributes, "application/json"}}; !slices.Equal(got, want) {
		t.Errorf("a POST answered 303 then 302: /to received %+v, want %+v", got, want)
	}
}

// A request follows its 5th redirect, answered by the 5th Location, and
// fails on the 6th.
func TestNew_FollowsAtMost5Redirects(t *testing.T) {
	// answers / with a redirect to /x, /x to /xx, and so on up to hops x's,
	// which answers 200
	serve := func(t *testing.T, hops int) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.URL.Path)-1 < hops {
				http.Redirect(w, r, r.URL.Path+"x", http.StatusFound)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	t.Run("5 redirects", func(t *testing.T) {
		srv := serve(t, 5)

		resp, at, err := send(t, http.MethodGet, srv.URL+"/", "")

		if err != nil || resp.StatusCode != http.StatusOK || at.Path != "/xxxxx" {
			t.Errorf("GET after 5 redirects: %v, at %v, error %v; want 200 from /xxxxx", resp, at, err)
		}
	})
	t.Run("6 redirects", func(t *testing.T) {
		srv := serve(t, 6)

		_, at, err := send(t, http.MethodGet, srv.URL+"/", "")

		if re, ok := errors.AsType[*RedirectError](err); !ok || re.Outcome != OutcomeTooMany || at.Path != "/xxxxxx" {
			t.Errorf("GET after 6 redirects: at %v, error %v; want a RedirectError of outcome %s for /xxxxxx",
				at, err, OutcomeTooMany)
		}
	})
}

// A status of 300 or 304 is not a redirect: the answer is returned and its
// Location is not called, as legacy does (p75s-300-loc, p75s-304-loc).
func TestNew_ReturnsA300Or304WithoutCallingItsLocation(t *testing.T) {
	for _, status := range []int{http.StatusMultipleChoices, http.StatusNotModified} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv, got := server(t, status, func(srv *httptest.Server) string { return srv.URL + "/to" })

			resp, at, err := send(t, http.MethodGet, srv.URL+"/from", "")

			if err != nil || resp.StatusCode != status || at.Path != "/from" {
				t.Errorf("GET /from answered %d: %v, at %v, error %v; want the answer of /from", status, resp, at, err)
			}
			if len(got()) != 0 {
				t.Errorf("GET /from answered %d: /to received %+v, want nothing", status, got())
			}
		})
	}
}

// Check compares host names by their bytes, ASCII letters ignoring case,
// and a port the url leaves out as the standard port of its scheme.
func TestCheck_ComparesTheOriginOfTheRequestAndTheLocation(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		why            string // the condition, "" for a redirect the request follows
	}{
		{"the host in other ASCII case", "http://Pip.Example:8080/a", "http://pip.example:8080/b", ""},
		{"a host that folds to the declared one in Unicode alone", "http://σ.example/a", "http://ς.example/b",
			"another host"},
		{"a host that is a prefix of the declared one", "http://pip.example.com/a", "http://pip.example/b",
			"another host"},
		{"a host that extends the declared one", "http://pip.example/a", "http://pip.example.com/b", "another host"},
		{"the host in capitals up to Z", "http://pip.examplez/a", "http://PIP.EXAMPLEZ/b", ""},
		{"the declared host in capitals up to Z", "http://PIP.EXAMPLEZ/a", "http://pip.examplez/b", ""},
		{"the standard https port written out", "https://pip.example/a", "https://pip.example:443/b", ""},
		{"the standard http port written out", "http://pip.example:80/a", "http://pip.example/b", ""},
		{"port 80 of an https url", "https://pip.example/a", "https://pip.example:80/b", "another port"},
		{"a port of 1000 digits", "http://pip.example/a", "http://pip.example:" + strings.Repeat("9", 1000) + "/b",
			"another port"},
		{"http to https on port 443", "http://pip.example/a", "https://pip.example/b", "another scheme"},
		{"https to http", "https://pip.example/a", "http://pip.example/b", "another scheme"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			if r := Check(mustURL(t, tc.to), http.StatusFound, []*http.Request{{URL: mustURL(t, tc.from)}}); r != nil {
				got = r.Why
			}

			if got != tc.why {
				t.Errorf("Check(%.60s after %s) refuses for %q, want %q", tc.to, tc.from, got, tc.why)
			}
		})
	}
}

// Do names the url that failed: the url of the request where it gets no
// answer, and the Location where the request follows a redirect to its own
// origin and the Location gets no answer.
func TestDo_NamesTheURLAtWhichTheRequestFailed(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL + "/gone"
	dead.Close()
	// redirects /from to /to, which closes the connection without an answer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/from" {
			http.Redirect(w, r, "/to", http.StatusFound)
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	for _, tc := range []struct{ name, url, want string }{
		{"a request with no answer", deadURL, deadURL},
		{"a followed redirect whose target gives no answer", srv.URL + "/from", srv.URL + "/to"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, at, err := send(t, http.MethodGet, tc.url, "")

			if _, refused := errors.AsType[*RedirectError](err); err == nil || refused || at.String() != tc.want {
				t.Errorf("GET %s: at = %v, error %v; want %s and an error other than a refused redirect",
					tc.url, at, err, tc.want)
			}
		})
	}
}

// The error of a refused redirect names the url that got the redirect, its
// status, and the origin of the Location, and Do returns the Location
// resolved against that url, where net/http names the Location header as
// it came, relative or with a password.
func TestDo_NamesTheRedirectingURLAndTheLocationOfARefusedRedirect(t *testing.T) {
	// a relative Location, refused as the 6th redirect
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/hop", http.StatusFound)
	}))
	t.Cleanup(loop.Close)
	// an absolute Location with a password, on another port
	other := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(other.Close)
	withPassword := strings.Replace(other.URL, "http://", "http://reader:s3cret@", 1) + "/to?tenant=a"
	moved, _ := server(t, http.StatusFound, func(*httptest.Server) string { return withPassword })
	for _, tc := range []struct{ name, url, wantErr, wantAt string }{
		{"a relative Location", loop.URL + "/from",
			"the redirect target on " + loop.URL + " (from " + loop.URL + "/from) answered 302 with a redirect to " + loop.URL + ", which is not followed: more than 5 redirects",
			loop.URL + "/hop"},
		{"a Location with a password", moved.URL + "/from",
			moved.URL + "/from answered 302 with a redirect to " + other.URL + ", which is not followed: another port",
			strings.Replace(other.URL, "http://", "http://reader:xxxxx@", 1) + "/to?tenant=a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, at, err := send(t, http.MethodGet, tc.url, "")

			if _, ok := errors.AsType[*RedirectError](err); !ok || err.Error() != tc.wantErr {
				t.Errorf("GET %s: error %v, want the *RedirectError %q", tc.url, err, tc.wantErr)
			}
			if at.Redacted() != tc.wantAt {
				t.Errorf("GET %s: at = %s, want %s", tc.url, at.Redacted(), tc.wantAt)
			}
		})
	}
}

// The text of a RedirectError keeps each url it names to 256 bytes and
// names neither the user information nor the query of the url that got the
// redirect, so a server's Location of any length cannot grow a message.
func TestRedirectError_ClipsTheURLsItNames(t *testing.T) {
	long := strings.Repeat("h", 10000)
	e := &RedirectError{Refusal: Refusal{Why: "another host", Outcome: OutcomeAnotherHost},
		From:     At{URL: mustURL(t, "http://reader:s3cret@pap:8080/"+strings.Repeat("p", 10000)+"?tenant=a")},
		Status:   http.StatusFound,
		Location: At{URL: mustURL(t, "http://"+long+"/to?x=1"), Redirected: true, OriginShown: true}}

	want := "http://pap:8080/" + strings.Repeat("p", MaxURLText-len("http://pap:8080/")) +
		"... answered 302 with a redirect to http://" + long[:MaxURLText-len("http://")] +
		"..., which is not followed: another host"
	if got := e.Error(); got != want {
		t.Errorf("Error() of a redirect from a 10000-byte path to a 10000-byte host =\n%.400s\nwant\n%.400s", got, want)
	}
}

func TestShownURL_HidesAURLWithAnAtOutsideItsUserInfo(t *testing.T) {
	for _, tc := range []struct{ name, url, want string }{
		{"an @ in the path", "http://reader:123/x@host", HiddenURL},
		{"an @ in the query", "http://reader:123?x@host", HiddenURL},
		{"an @ in the fragment", "http://reader:12#3@host", HiddenURL},
		{"an @ in an opaque url", "http:reader@host", HiddenURL},
		{"user information and an @ in the path", "http://u:p@host/a@b", HiddenURL},
		{"user information alone", "http://u:p@host/a?tenant=t#f", "http://host/a"},
		{"an @ inside the user information", "http://a@b:p@host/x", "http://host/x"},
		{"an @ escaped as %40 in the path", "http://host/x%40y", "http://host/x%40y"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShownURL(mustURL(t, tc.url)); got != tc.want {
				t.Errorf("ShownURL(%s) = %s, want %s", tc.url, got, tc.want)
			}
		})
	}
}

// Every url in the error of a refused redirect is hidden where a url of
// its chain holds an @ outside its user information, whether the agent
// sent it, a followed redirect reached it, or the refused redirect names
// it.
func TestDo_HidesEachURLOfARefusedRedirectThatHoldsAnAtOutsideItsUserInfo(t *testing.T) {
	other := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(other.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Location", "/p@x/next")
		case "/p@x/next":
			w.Header().Set("Location", other.URL+"/to")
		case "/to-at":
			w.Header().Set("Location", other.URL+"/x@y")
		case "/to-fragment":
			w.Header().Set("Location", "http://reader:12#3@host")
		}
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	for _, tc := range []struct{ name, url, want string }{
		{"the url the agent sent", srv.URL + "/p@x/next",
			HiddenURL + " answered 302 with a redirect to " + HiddenURL + ", which is not followed: another port"},
		{"the url a followed redirect reached", srv.URL + "/start",
			"the redirect target on " + HiddenURL + " (from " + srv.URL + "/start) answered 302 with a redirect to " + HiddenURL + ", which is not followed: another port"},
		{"a Location with an @ in the path", srv.URL + "/to-at",
			srv.URL + "/to-at answered 302 with a redirect to " + HiddenURL + ", which is not followed: another port"},
		{"a Location with an @ in the fragment", srv.URL + "/to-fragment",
			srv.URL + "/to-fragment answered 302 with a redirect to " + HiddenURL + ", which is not followed: another host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := send(t, http.MethodGet, tc.url, "")

			if _, ok := errors.AsType[*RedirectError](err); !ok || err.Error() != tc.want {
				t.Errorf("GET %s: error %v, want the *RedirectError %q", tc.url, err, tc.want)
			}
		})
	}
}

func TestChainAt_ShowsAURLARedirectMadeByItsOriginAlone(t *testing.T) {
	sent := func(u *url.URL) string { return "sent " + u.String() }
	for _, tc := range []struct{ name, location, resolved, want string }{
		{"a path", "/c?q=1", "http://h:8080/c?q=1", "http://h:8080"},
		{"an absolute Location with user information", "http://u:p@o/a", "http://u:p@o/a", "http://o"},
		{"an @ escaped as %40", "/x%40y", "http://h/x%40y", "http://h"},
		{"an @ in a dot segment resolving drops", "/x@y/../b", "http://h/b", HiddenURL},
		{"an @ in the path of an absolute Location resolving drops",
			"http://reader:123/x@y/../", "http://reader:123/", HiddenURL},
		{"an @ that resolving keeps", "/../d@e/./f", "http://h/d@e/f", HiddenURL},
		{"an @ the url that redirected brings to a relative Location", "next", "http://h/p@x/next", HiddenURL},
		{"a Location that does not parse", "http://h/%zz", "http://h/", HiddenURL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := &http.Request{URL: mustURL(t, "http://h/")}
			next := &http.Request{URL: mustURL(t, tc.resolved),
				Response: &http.Response{Header: http.Header{"Location": {tc.location}}}}
			if got := chainAt([]*http.Request{first, next}).Text(sent); got != tc.want {
				t.Errorf("Text() of %s, resolved from the Location %q = %s, want %s", tc.resolved, tc.location, got, tc.want)
			}
		})
	}
	first := &http.Request{URL: mustURL(t, "http://h/a?q=1")}
	if got, want := chainAt([]*http.Request{first}).Text(sent), "sent http://h/a?q=1"; got != want {
		t.Errorf("Text() of a url the caller sent = %s, want %s", got, want)
	}
}

// One url of a chain that needs hiding hides every url a redirect made
// after it, the refused Location on another host included.
func TestDo_HidesEveryURLOfAChainAfterOneThatNeedsHiding(t *testing.T) {
	locations := map[string]string{
		"/a@b": "/c1", "/q": "/c1", "/f": "/c1", "/c1": "/c2", "/c2": "http://other.test/x",
		"/d@e": "http://other.test/x", "/s@t": "/c3", "/clean": "/p@x", "/p@x": "/c3",
		"/plain": "/c2", "/ok": "/fine",
	}
	c := New(0, roundTrip(func(r *http.Request) (*http.Response, error) {
		if loc, ok := locations[r.URL.Path]; ok {
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {loc}}, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: http.NoBody}, nil
	}), nil)
	refused := func(from, to string) string {
		return from + " answered 302 with a redirect to " + to + ", which is not followed: another host"
	}
	for _, tc := range []struct{ name, url, wantErr, wantAt string }{
		{"an @ in the path of the url sent, then two followed redirects and a refused one", "http://pip.test/a@b",
			refused("the redirect target on "+HiddenURL+" (from "+HiddenURL+")", HiddenURL), HiddenURL},
		{"an @ in the query of the url sent", "http://pip.test/q?mail=a@b", refused("the redirect target on "+HiddenURL+" (from "+HiddenURL+")", HiddenURL), HiddenURL},
		{"an @ in the fragment of the url sent", "http://pip.test/f#a@b", refused("the redirect target on "+HiddenURL+" (from "+HiddenURL+")", HiddenURL), HiddenURL},
		{"an @ in the url sent, then a refused redirect to another host", "http://pip.test/d@e",
			refused(HiddenURL, HiddenURL), HiddenURL},
		{"an @ in the url sent, then a followed redirect that answers 404", "http://pip.test/s@t", "", HiddenURL},
		{"an @ in the Location of the first redirect, then another redirect", "http://pip.test/clean", "", HiddenURL},
		{"no @ in a chain that ends in a refused redirect", "http://pip.test/plain",
			refused("the redirect target on http://pip.test (from http://pip.test/plain)", "http://other.test"), "http://other.test"},
		{"no @ in a chain that ends in an answer", "http://pip.test/ok", "", "http://pip.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}

			resp, at, err := Do(c, req)

			if resp != nil {
				_ = resp.Body.Close()
			}
			if got := fmt.Sprint(err); tc.wantErr == "" && err != nil || tc.wantErr != "" && got != tc.wantErr {
				t.Errorf("GET %s: error %s, want %q", tc.url, got, tc.wantErr)
			}
			if got := at.Text(ShownURL); got != tc.wantAt {
				t.Errorf("GET %s: at.Text() = %s, want %s", tc.url, got, tc.wantAt)
			}
		})
	}
}

// The url that got a refused redirect is shown as the caller sent it, and
// by its origin once a followed redirect made it.
func TestDo_ShowsTheURLThatGotARefusedRedirectByItsOriginAfterAFollowedOne(t *testing.T) {
	other := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(other.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/two":
			w.Header().Set("Location", "/one")
		case "/one":
			w.Header().Set("Location", "/zero")
		case "/zero":
			w.Header().Set("Location", other.URL+"/to")
		case "/password":
			w.Header().Set("Location", "http://reader:123/x@y/../")
		}
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	for _, tc := range []struct{ name, path, want string }{
		{"no followed redirect", "/zero",
			srv.URL + "/zero answered 302 with a redirect to " + other.URL + ", which is not followed: another port"},
		{"one followed redirect", "/one",
			"the redirect target on " + srv.URL + " (from " + srv.URL + "/one) answered 302 with a redirect to " + other.URL + ", which is not followed: another port"},
		{"two followed redirects", "/two",
			"the redirect target on " + srv.URL + " (from " + srv.URL + "/two) answered 302 with a redirect to " + other.URL + ", which is not followed: another port"},
		{"a Location whose @ resolving drops", "/password",
			srv.URL + "/password answered 302 with a redirect to " + HiddenURL + ", which is not followed: another host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := send(t, http.MethodGet, srv.URL+tc.path, "")

			if _, ok := errors.AsType[*RedirectError](err); !ok || err.Error() != tc.want {
				t.Errorf("GET %s: error %v, want the *RedirectError %q", srv.URL+tc.path, err, tc.want)
			}
		})
	}
}

// A redirect whose body cannot be sent again fails at the request the
// redirect makes, which a redirect made.
func TestDo_FailsAtTheLocationWhoseRequestGetsNoBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/to", http.StatusSeeOther)
	}))
	t.Cleanup(srv.Close)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/from", strings.NewReader(attributes))
	if err != nil {
		t.Fatal(err)
	}
	req.GetBody = func() (io.ReadCloser, error) { return nil, errors.New("no body again") }

	_, at, err := Do(New(0, nil, nil), req)

	if err == nil || at.URL.String() != srv.URL+"/to" || !at.Redirected {
		t.Errorf("POST %s/from redirected by 303 to /to: at = %v, redirected %v, error %v; want %s/to, made by a redirect",
			srv.URL, at.URL, at.Redirected, err, srv.URL)
	}
}

// A redirect whose Location does not parse fails with an error that quotes
// none of it.
func TestDo_FailsARedirectWhoseLocationDoesNotParseWithoutQuotingIt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://u:secret@pip/%zz?credential=private")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	_, at, err := send(t, http.MethodGet, srv.URL+"/a", "")

	want := `Get "` + srv.URL + `/a": answered 302 with a Location that does not parse`
	if err == nil || err.Error() != want || at.String() != srv.URL+"/a" {
		t.Errorf("GET %s/a: at = %v, error %v; want %s and the error %q", srv.URL, at, err, srv.URL, want)
	}
}

// A transport whose answer net/http refuses fails the call, as net/http
// fails it, and a redirect of any status whose Location does not parse
// fails with an error that quotes none of it, for a GET and for a POST
// whose body net/http can send again.
func TestDo_FailsAnAnswerOfTheTransportThatNetHTTPRefuses(t *testing.T) {
	broken := func(status int) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{"Location": {"http://u:secret@h/%zz"}}}
	}
	for _, tc := range []struct {
		name, method string
		resp         *http.Response
		want         string
	}{
		{"no answer and no error", http.MethodGet, nil, "returned a nil *Response with a nil error"},
		{"a 301 of a GET whose Location does not parse", http.MethodGet, broken(http.StatusMovedPermanently),
			`Get "http://pdp.example/a": answered 301 with a Location that does not parse`},
		{"a 303 of a GET whose Location does not parse", http.MethodGet, broken(http.StatusSeeOther),
			`Get "http://pdp.example/a": answered 303 with a Location that does not parse`},
		{"a 302 of a GET whose Location does not parse", http.MethodGet, broken(http.StatusFound),
			`Get "http://pdp.example/a": answered 302 with a Location that does not parse`},
		{"a 307 of a GET whose Location does not parse", http.MethodGet, broken(http.StatusTemporaryRedirect),
			`Get "http://pdp.example/a": answered 307 with a Location that does not parse`},
		{"a 308 of a GET whose Location does not parse", http.MethodGet, broken(http.StatusPermanentRedirect),
			`Get "http://pdp.example/a": answered 308 with a Location that does not parse`},
		{"a 307 of a POST whose Location does not parse", http.MethodPost, broken(http.StatusTemporaryRedirect),
			`Post "http://pdp.example/a": answered 307 with a Location that does not parse`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(0, roundTrip(func(*http.Request) (*http.Response, error) { return tc.resp, nil }), nil)
			var body io.Reader
			if tc.method == http.MethodPost {
				// a body net/http can send again: NewRequest sets GetBody
				body = strings.NewReader(attributes)
			}
			req, err := http.NewRequest(tc.method, "http://pdp.example/a", body)
			if err != nil {
				t.Fatal(err)
			}

			_, _, err = Do(c, req)

			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "secret") {
				t.Errorf("%s http://pdp.example/a: error %v, want one that holds %q and no part of the Location",
					tc.method, err, tc.want)
			}
		})
	}
}

func TestDo_IgnoresLocationUnlessTheStatusRedirects(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusCreated, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			c := New(0, roundTrip(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: status, Header: http.Header{"Location": {"%zz"}}, Body: http.NoBody}, nil
			}), nil)
			req, err := http.NewRequest(http.MethodGet, "http://pdp.example/a", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, _, err := Do(c, req)
			if err != nil {
				t.Fatalf("Do with status %d and an unreadable Location: %v", status, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != status {
				t.Errorf("Do returned status %d, want %d", resp.StatusCode, status)
			}
		})
	}
}

// A url a followed redirect made stays one where the transport answers it
// with a Request that does not carry the redirect.
func TestDo_KnowsAURLARedirectMadeWhereTheTransportAnswersWithoutTheRedirect(t *testing.T) {
	c := New(0, roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/from" {
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/to/s3ss10n"}},
				Body: http.NoBody, Request: r}, nil
		}
		return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: http.NoBody,
			Request: &http.Request{Method: r.Method, URL: r.URL}}, nil
	}), nil)
	req, err := http.NewRequest(http.MethodGet, "http://pdp.example/from", nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, at, err := Do(c, req)

	if err != nil {
		t.Fatalf("GET http://pdp.example/from: %v", err)
	}
	_ = resp.Body.Close()
	if got := at.Text(ShownURL); got != "http://pdp.example" {
		t.Errorf("Text() of the url /from redirected to = %s, want http://pdp.example", got)
	}
}

// roundTrip is an [http.RoundTripper] made of a function.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// A transport may answer without setting the Request of the response, and
// Do still names the url that answered, before and after a redirect.
func TestDo_NamesTheURLThatAnsweredWhereTheTransportSetsNoRequest(t *testing.T) {
	// answers /from with a 302 to /to and anything else with 200, and sets
	// no Request on either response
	transport := roundTrip(func(req *http.Request) (*http.Response, error) {
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
		if req.URL.Path == "/from" {
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", "/to")
		}
		return resp, nil
	})
	c := New(0, transport, nil)
	for _, tc := range []struct{ name, url, want string }{
		{"a direct answer", "http://pdp.example/here", "http://pdp.example/here"},
		{"an answer after a redirect", "http://pdp.example/from", "http://pdp.example/to"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}

			resp, at, err := Do(c, req)

			if err != nil {
				t.Fatalf("GET %s: %v", tc.url, err)
			}
			_ = resp.Body.Close()
			if at.URL.String() != tc.want {
				t.Errorf("GET %s: at = %s, want %s", tc.url, at.URL, tc.want)
			}
		})
	}
}

// cancelOnly is a transport that ignores the context of a request and
// answers 200 after 10 s unless CancelRequest is called for it first.
type cancelOnly struct{ canceled chan struct{} }

func (t cancelOnly) RoundTrip(*http.Request) (*http.Response, error) {
	select {
	case <-t.canceled:
		return nil, errors.New("canceled")
	case <-time.After(10 * time.Second):
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
	}
}

func (t cancelOnly) CancelRequest(*http.Request) { close(t.canceled) }

// The timeout of New reaches a transport that stops a request only through
// its CancelRequest method.
func TestNew_CancelsThroughTheTransportsCancelRequestOnATimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := cancelOnly{canceled: make(chan struct{})}
		c := New(time.Millisecond, transport, nil)
		req, err := http.NewRequest(http.MethodGet, "http://pdp.example/slow", nil)
		if err != nil {
			t.Fatal(err)
		}

		_, _, err = Do(c, req)

		select {
		case <-transport.canceled:
		default:
			t.Errorf("GET with a 1 ms timeout: the transport's CancelRequest was not called")
		}
		if err == nil {
			t.Errorf("GET with a 1 ms timeout: no error, want the timeout")
		}
	})
}

// A transport that returns one response for every request still has each
// request named by the url it was sent to.
func TestDo_NamesEachURLWhereTheTransportReusesAResponse(t *testing.T) {
	shared := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
	c := New(0, roundTrip(func(*http.Request) (*http.Response, error) { return shared, nil }), nil)
	for _, u := range []string{"http://pdp.example/first", "http://pdp.example/second"} {
		req, err := http.NewRequest(http.MethodHead, u, nil)
		if err != nil {
			t.Fatal(err)
		}

		_, at, err := Do(c, req)

		if err != nil || at.URL.String() != u {
			t.Errorf("HEAD %s: at = %v, error %v; want %s", u, at.URL, err, u)
		}
	}
}

// Clip keeps a text of 256 bytes, cuts one of 257, and drops a character
// that the cut would split.
func TestClip_CutsPast256BytesOnACharacter(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"256 bytes", strings.Repeat("a", 256), strings.Repeat("a", 256)},
		{"257 bytes", strings.Repeat("a", 257), strings.Repeat("a", 256) + "..."},
		{"a 2-byte character across byte 256", strings.Repeat("a", 255) + "é", strings.Repeat("a", 255) + "..."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Clip(tc.in); got != tc.want {
				t.Errorf("Clip(%d bytes) = %q, want %q", len(tc.in), got, tc.want)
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

// A transport may answer every step of a chain with one *http.Response and
// rewrite its Location, so that the Location of an earlier step reads as
// the latest one. A url the client hid at a step stays hidden after it, in
// the hook, in the error of a refused redirect, and in the At of Do.
func TestDo_KeepsAURLHiddenWhereTheTransportAnswersEveryStepWithOneResponse(t *testing.T) {
	const off = "http://other.test/x"
	hidden := HiddenURL
	for _, tc := range []struct {
		name      string
		locations map[string]string // the Location of the answer to each path; none answers 404
		hook      []string          // to.Text of each call of the hook
		err       string            // the error of Do, none where its last answer is 404
	}{
		{"the first redirect hides",
			map[string]string{"/s": "/a@b/../c1", "/c1": "/c2", "/c2": off},
			[]string{hidden, hidden, hidden},
			"the redirect target on " + hidden + " (from http://pip.test/s) answered 302 with a redirect to " + hidden + ", which is not followed: another host"},
		{"a redirect in the middle hides",
			map[string]string{"/s": "/c1", "/c1": "/a@b/../c2", "/c2": "/c3", "/c3": off},
			[]string{"http://pip.test", hidden, hidden, hidden},
			"the redirect target on " + hidden + " (from http://pip.test/s) answered 302 with a redirect to " + hidden + ", which is not followed: another host"},
		{"the first redirect hides, and the chain ends in an answer",
			map[string]string{"/s": "/a@b/../c1", "/c1": "/c2"},
			[]string{hidden, hidden}, ""},
		{"no redirect hides",
			map[string]string{"/s": "/c1", "/c1": "/c2", "/c2": off},
			[]string{"http://pip.test", "http://pip.test", "http://other.test"},
			"the redirect target on http://pip.test (from http://pip.test/s) answered 302 with a redirect to http://other.test, which is not followed: another host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shared := &http.Response{StatusCode: http.StatusFound, Header: http.Header{}, Body: http.NoBody}
			var hooked []string
			c := New(0, roundTrip(func(r *http.Request) (*http.Response, error) {
				shared.Request = r
				loc, ok := tc.locations[r.URL.Path]
				shared.StatusCode = http.StatusFound
				if !ok {
					shared.StatusCode = http.StatusNotFound
				}
				shared.Header.Set("Location", loc)
				return shared, nil
			}), func(_ *http.Request, _ []*http.Request, to At, _ *RedirectError) {
				hooked = append(hooked, to.Text(ShownURL))
			})
			req, err := http.NewRequest(http.MethodGet, "http://pip.test/s", nil)
			if err != nil {
				t.Fatal(err)
			}

			resp, at, err := Do(c, req)

			if resp != nil {
				_ = resp.Body.Close()
			}
			if !slices.Equal(hooked, tc.hook) {
				t.Errorf("the hook saw %q, want %q", hooked, tc.hook)
			}
			if got := fmt.Sprint(err); tc.err == "" && err != nil || tc.err != "" && got != tc.err {
				t.Errorf("Do: %v, want %q", err, tc.err)
			}
			if want := tc.hook[len(tc.hook)-1]; at.Text(ShownURL) != want {
				t.Errorf("Do: at = %s, want %s", at.Text(ShownURL), want)
			}
		})
	}
}

// Beside a url a message hides, the cause of a failure names its kind
// alone: the text of a DNS or dial error names the host and the port, which
// url.Parse read from what may be a password, as in
// http://reader:123/x@host. Beside a url a message shows, the cause is
// kept whole, and the error Cause returns wraps the error it was given.
func TestCause_NamesTheKindOfFailureAloneBesideAHiddenURL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	_, port, _ := net.SplitHostPort(closed)
	at123 := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 123}
	c := New(0, roundTrip(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Hostname() == "127.0.0.1":
			return http.DefaultTransport.RoundTrip(r)
		case strings.HasPrefix(r.URL.Path, "/r"):
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/next"}},
				Body: http.NoBody, Request: r}, nil
		case strings.HasPrefix(r.URL.Path, "/odd-wrapped"):
			return nil, fmt.Errorf("send to %s: %w", r.URL.Host, oddError{r.URL.Host})
		case strings.HasPrefix(r.URL.Path, "/odd"):
			return nil, oddError{r.URL.Host}
		case strings.HasPrefix(r.URL.Path, "/timeout"):
			return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: at123, Err: os.ErrDeadlineExceeded}
		case strings.HasPrefix(r.URL.Path, "/deadline-wrapped"):
			return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: at123,
				Err: fmt.Errorf("connect: %w", context.DeadlineExceeded)}
		case strings.HasPrefix(r.URL.Path, "/deadline"):
			return nil, context.DeadlineExceeded
		case strings.HasPrefix(r.URL.Path, "/tls-alert"):
			return nil, fmt.Errorf("handshake with %s: %w", r.URL.Host, tls.AlertError(40))
		case strings.HasPrefix(r.URL.Path, "/tls-record"):
			return nil, tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}
		case strings.HasPrefix(r.URL.Path, "/tls-authority"):
			return nil, x509.UnknownAuthorityError{}
		case strings.HasPrefix(r.URL.Path, "/tls"):
			return nil, &tls.CertificateVerificationError{Err: x509.HostnameError{
				Certificate: &x509.Certificate{DNSNames: []string{"other.test"}}, Host: r.URL.Hostname()}}
		case strings.HasPrefix(r.URL.Path, "/lookup"):
			return nil, &net.DNSError{Err: "server misbehaving", Name: r.URL.Hostname(), Server: "10.0.0.1:53"}
		case strings.HasPrefix(r.URL.Path, "/eof"):
			return nil, fmt.Errorf("read from %s: %w", at123, io.EOF)
		case strings.HasPrefix(r.URL.Path, "/cut"):
			return nil, fmt.Errorf("read from %s: %w", at123, io.ErrUnexpectedEOF)
		case strings.HasPrefix(r.URL.Path, "/broken"):
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"http://h/%zz"}},
				Body: http.NoBody, Request: r}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: r.URL.Hostname(), IsNotFound: true}
	}), nil)
	for _, tc := range []struct {
		name, url string
		want      string // the text of the cause
		is        error  // an error the cause wraps
	}{
		{"a DNS error at a url the agent sent with an @ in its path", "http://reader:123/x@host",
			"the host name did not resolve", nil},
		{"a refused connection at a url the agent sent with an @ in its path", "http://127.0.0.1:" + port + "/x@host",
			"connection refused", syscall.ECONNREFUSED},
		{"a DNS error at a url a redirect made after a url with an @", "http://reader:123/r@host",
			"the host name did not resolve", nil},
		{"a Location that does not parse after a url with an @", "http://reader:123/broken@host",
			"answered 302 with a Location that does not parse", nil},
		{"a timeout at a url the agent sent with an @ in its path", "http://reader:123/timeout@host", "timeout",
			os.ErrDeadlineExceeded},
		{"a deadline of the context at a url the agent sent with an @ in its path", "http://reader:123/deadline@host",
			"timeout", context.DeadlineExceeded},
		{"a deadline of the context under a dial error that is no timeout at a url the agent sent with an @ in its path",
			"http://reader:123/deadline-wrapped@host", "timeout", context.DeadlineExceeded},
		{"a TLS handshake that fails at a url the agent sent with an @ in its path", "http://reader:123/tls@host",
			"the TLS handshake failed", nil},
		{"a TLS alert at a url the agent sent with an @ in its path", "http://reader:123/tls-alert@host",
			"the TLS handshake failed", nil},
		{"a TLS record that is no handshake at a url the agent sent with an @ in its path",
			"http://reader:123/tls-record@host", "the TLS handshake failed", nil},
		{"a certificate of an unknown authority at a url the agent sent with an @ in its path",
			"http://reader:123/tls-authority@host", "the TLS handshake failed", nil},
		{"a DNS lookup that fails at a url the agent sent with an @ in its path", "http://reader:123/lookup@host",
			"the DNS lookup failed", nil},
		{"an answer that ends at once at a url the agent sent with an @ in its path", "http://reader:123/eof@host",
			"EOF", io.EOF},
		{"an answer cut short at a url the agent sent with an @ in its path", "http://reader:123/cut@host",
			"unexpected EOF", io.ErrUnexpectedEOF},
		{"an error of a type the client does not know at a url the agent sent with an @ in its path",
			"http://reader:123/odd@host", "the request failed (httpclient.oddError)", nil},
		{"a wrapped error of a type the client does not know at a url the agent sent with an @ in its path",
			"http://reader:123/odd-wrapped@host", "the request failed (httpclient.oddError)", nil},
		{"an error of a type the client does not know at a url the agent sent that is shown", "http://pip.test/odd",
			"odd failure at pip.test", nil},
		{"a DNS error at a url the agent sent that is shown", "http://pip.test/plain",
			"lookup pip.test: no such host", nil},
		{"a refused connection at a url the agent sent that is shown", "http://" + closed + "/plain",
			"dial tcp " + closed + ": connect: connection refused", syscall.ECONNREFUSED},
		{"a DNS error at a url a redirect made that is shown", "http://pip.test/r",
			"lookup pip.test: no such host", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, at, err := Do(c, req)
			ue, ok := errors.AsType[*url.Error](err)
			if !ok {
				t.Fatalf("Do(%s): %v, want a *url.Error", tc.url, err)
			}

			got := Cause(ue.Err, at, ShownURL)

			if got.Error() != tc.want {
				t.Errorf("Cause of %v at %s = %q, want %q", ue.Err, at.Text(ShownURL), got, tc.want)
			}
			if !errors.Is(got, ue.Err) || tc.is != nil && !errors.Is(got, tc.is) {
				t.Errorf("Cause of %v = %v, which does not wrap it", ue.Err, got)
			}
		})
	}
}

// oddError is a transport error of a type the client does not know, whose
// text names the host.
type oddError struct{ host string }

func (e oddError) Error() string { return "odd failure at " + e.host }

// Calls of one host made side by side leave their connections to the calls
// that follow, so a second wave of 8 calls opens none.
func TestSourceTransport_KeepsTheConnectionsOfCallsMadeSideBySide(t *testing.T) {
	const calls = 8
	var opened atomic.Int32
	arrived := make(chan struct{}, calls)
	release := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrived <- struct{}{}
		<-release
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			opened.Add(1)
		}
	}
	srv.Start()
	// Close waits for the handlers, so release them first
	defer srv.Close()
	defer close(release)
	client := New(0, SourceTransport(time.Minute), nil)

	for range 2 {
		failed := make(chan error, calls)
		var done sync.WaitGroup
		for range calls {
			done.Go(func() {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
				if err != nil {
					failed <- err
					return
				}
				resp, _, err := Do(client, req)
				if err != nil {
					failed <- err
					return
				}
				_ = resp.Body.Close()
			})
		}
		deadline := time.After(10 * time.Second)
		for i := range calls {
			select {
			case <-arrived:
			case err := <-failed:
				t.Fatalf("a call failed with %d of %d at the server: %v", i, calls, err)
			case <-deadline:
				t.Fatalf("%d of %d calls reached the server side by side", i, calls)
			}
		}
		for range calls {
			release <- struct{}{}
		}
		done.Wait()
		if len(failed) > 0 {
			t.Fatal(<-failed)
		}
	}

	if got := opened.Load(); got != calls {
		t.Errorf("two waves of %d calls opened %d connections, want %d", calls, got, calls)
	}
}

// The handshake of a call has the whole time of the call, not the 10 seconds
// of the default transport.
func TestSourceTransport_GivesTheTLSHandshakeTheTimeOfTheCall(t *testing.T) {
	if got := SourceTransport(time.Minute).TLSHandshakeTimeout; got != time.Minute {
		t.Errorf("TLSHandshakeTimeout = %s, want %s", got, time.Minute)
	}
}
