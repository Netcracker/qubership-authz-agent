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
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
	"unsafe"
	"weak"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/topdown"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"authz-agent/internal/httpclient"
	"authz-agent/internal/jsonvalue"
)

// pipServer answers each request with handler and counts the requests.
func pipServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func ownToken() (string, error) { return "own-token", nil }

// sendEval evaluates x := <query> in ctx with the built-in functions
// registered, without strict built-in errors, and returns x, or the errors
// of the built-in functions the query called.
func sendEval(t *testing.T, ctx context.Context, query string) (*ast.Term, error) {
	t.Helper()
	errs := &[]topdown.Error{}
	opts := append([]func(*rego.Rego){
		rego.Query("x := " + query),
		rego.Capabilities(Capabilities()),
		rego.BuiltinErrorList(errs),
	}, Options()...)
	rs, err := rego.New(opts...).Eval(ctx)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return builtinResult(t, query, rs, *errs)
}

// cancellableEval is sendEval for a query whose context may end: it returns
// the error of the evaluation instead of failing the test.
func cancellableEval(ctx context.Context, query string) error {
	opts := append([]func(*rego.Rego){
		rego.Query("x := " + query),
		rego.Capabilities(Capabilities()),
		rego.StrictBuiltinErrors(true),
	}, Options()...)
	_, err := rego.New(opts...).Eval(ctx)
	return err
}

func builtinResult(t *testing.T, query string, rs rego.ResultSet, errs []topdown.Error) (*ast.Term, error) {
	t.Helper()
	if len(errs) > 0 {
		return nil, errors.New(errs[0].Message)
	}
	if len(rs) != 1 {
		t.Fatalf("%s: %d results, want 1", query, len(rs))
	}
	v, err := ast.InterfaceToValue(rs[0].Bindings["x"])
	if err != nil {
		t.Fatal(err)
	}
	return ast.NewTerm(v), nil
}

func TestHTTPSend_SendsTheRequestWithTheOwnToken(t *testing.T) {
	var got struct {
		method, path, auth, tenant, ctype, body string
	}
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.method, got.path, got.body = r.Method, r.URL.RequestURI(), string(b)
		got.auth, got.tenant, got.ctype = r.Header.Get("Authorization"), r.Header.Get("Tenant"), r.Header.Get("Content-Type")
		w.Header().Set("X-Answer", "a")
		_, _ = w.Write([]byte(`["acc-7"]`))
	})
	ctx := (&HTTP{Token: ownToken}).Context(context.Background())

	resp, err := sendEval(t, ctx, `nc.http.send({"method": "post", "url": "`+srv.URL+`/pip?u=1",
		"headers": {"Tenant": "t1", "Authorization": "Bearer caller"}, "body": {"requestAttributes": {"id": "u1"}}})`)
	if err != nil {
		t.Fatal(err)
	}

	wantResp := ast.MustParseTerm(`{"status_code": 200, "raw_body": "[\"acc-7\"]"}`)
	for _, k := range []string{"status_code", "raw_body", "body"} {
		// the response has no body member: readers decode raw_body
		if g, w := resp.Get(ast.StringTerm(k)), wantResp.Get(ast.StringTerm(k)); (g == nil) != (w == nil) || g != nil && !g.Equal(w) {
			t.Errorf("response %s = %v, want %v", k, g, w)
		}
	}
	if h := resp.Get(ast.StringTerm("headers")); h != nil {
		// no reader reads a header, and the cache would hold them
		t.Errorf("response headers = %v, want no headers member", h)
	}
	want := struct {
		method, path, auth, tenant, ctype, body string
	}{"POST", "/pip?u=1", "Bearer own-token", "t1", "application/json", `{"requestAttributes":{"id":"u1"}}`}
	if got != want {
		t.Errorf("the PIP received %+v, want %+v", got, want)
	}
}

// TestHTTPSend_FailsWithoutACall: a call that fails reaches the PIP at most
// once and is an error of the function, or, with raise_error false, a
// response with status_code 0 and the error's code.
func TestHTTPSend_FailsWithoutACall(t *testing.T) {
	stall := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}
	closed := closedAddress(t)
	tests := []struct {
		name    string
		token   func() (string, error)
		handler http.HandlerFunc
		// url replaces the url of the PIP server where set
		url     string
		timeout string
		// httpTimeout is the Timeout of the [HTTP] of the query
		httpTimeout time.Duration
		code        string
		calls       int32
		message     string
	}{
		{
			name:    "no token",
			token:   func() (string, error) { return "", errors.New("m2m token: no token yet") },
			code:    codeNoToken,
			message: "no token of the agent to present: m2m token: no token yet",
		},
		{
			name:  "an expired token",
			token: func() (string, error) { return "", errors.New("m2m token: expired at 2026-11-04T12:00:00Z") },
			code:  codeNoToken, message: "m2m token: expired",
		},
		{
			name: "no response within the timeout", token: ownToken, handler: stall,
			timeout: "50ms", code: codeTimeout, calls: 1, message: "no response within 50ms",
		},
		{
			name: "no response within HTTP.Timeout, where the request names none", token: ownToken,
			handler: stall, httpTimeout: 50 * time.Millisecond, code: codeTimeout, calls: 1,
			message: "no response within 50ms",
		},
		{
			name:  "a body that stalls after the status",
			token: ownToken,
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`["acc`))
				w.(http.Flusher).Flush()
				stall(w, r)
			},
			timeout: "50ms", code: codeTimeout, calls: 1, message: "no complete response within 50ms",
		},
		{
			name: "a refused connection", token: ownToken, url: closed,
			code: codeTransport, message: "connection refused",
		},
		{
			name: "a url of the scheme ftp", token: ownToken, url: "ftp://127.0.0.1/x",
			code: codeURL, message: "the url has the scheme ftp; a call is made over http or https",
		},
	}
	for _, tt := range tests {
		for _, raise := range []bool{true, false} {
			name := tt.name + ", raise_error true"
			if !raise {
				name = tt.name + ", raise_error false"
			}
			t.Run(name, func(t *testing.T) {
				h := tt.handler
				if h == nil {
					h = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`1`)) }
				}
				srv, calls := pipServer(t, h)
				url := srv.URL
				if tt.url != "" {
					url = tt.url
				}
				ctx := (&HTTP{Token: tt.token, Timeout: tt.httpTimeout}).Context(context.Background())
				req := `{"url": "` + url + `", "pip": "subject.accounts", "timeout": "` + tt.timeout + `"`
				if !raise {
					req += `, "raise_error": false`
				}

				resp, err := sendEval(t, ctx, "nc.http.send("+req+"})")

				if raise {
					if err == nil || !strings.Contains(err.Error(), tt.message) || !strings.Contains(err.Error(), "for PIP subject.accounts") {
						t.Errorf("error = %v, want one with %q naming the PIP", err, tt.message)
					}
				} else {
					if err != nil {
						t.Fatalf("error = %v, want a response", err)
					}
					if g := resp.Get(ast.StringTerm("status_code")); !g.Equal(ast.IntNumberTerm(0)) {
						t.Errorf("status_code = %v, want 0", g)
					}
					e := resp.Get(ast.StringTerm("error"))
					if g := e.Get(ast.StringTerm("code")); !g.Equal(ast.StringTerm(tt.code)) {
						t.Errorf("error code = %v, want %q", g, tt.code)
					}
					if g := e.Get(ast.StringTerm("message")); !strings.Contains(g.String(), tt.message) {
						t.Errorf("error message = %v, want one with %q", g, tt.message)
					}
				}
				if got := calls.Load(); got != tt.calls {
					t.Errorf("requests at the PIP = %d, want %d", got, tt.calls)
				}
			})
		}
	}
}

// The text of a call that fails, an error of the function or the message
// of its response, names the url without its user information or query,
// which may carry a credential or a value of the subject.
func TestHTTPSend_AFailedCallNamesItsURLWithoutUserOrQuery(t *testing.T) {
	stall := func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	closed := strings.TrimPrefix(closedAddress(t), "http://")
	noToken := func() (string, error) { return "", errors.New("m2m token: no token yet") }
	tests := []struct {
		name    string
		token   func() (string, error)
		handler http.HandlerFunc
		// url is the url of the request, with HOST for the host and port of
		// the PIP server
		url   string
		shown string
	}{
		{"a refused connection", ownToken, nil,
			"http://reader:s3cret@" + closed + "/x?key=q5ecret", "http://" + closed + "/x"},
		{"no response within the timeout", ownToken, stall,
			"http://reader:s3cret@HOST/x?key=q5ecret", "http://HOST/x"},
		{"no token", noToken, nil,
			"http://reader:s3cret@HOST/x?key=q5ecret", "http://HOST/x"},
		{"a url of the scheme ftp", ownToken, nil,
			"ftp://HOST/x?key=q5ecret", "ftp://HOST/x"},
		{"a url of the scheme ftp with user information", ownToken, nil,
			"ftp://reader:s3cret@HOST/x?key=q5ecret", "<hidden: may hold a password>"},
		{"a url that does not parse", ownToken, nil,
			"http://reader:s3cret@HOST:port/x?key=q5ecret", "<hidden: may hold a password>"},
	}
	for _, tt := range tests {
		for _, raise := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, raise_error %v", tt.name, raise), func(t *testing.T) {
				h := tt.handler
				if h == nil {
					h = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`1`)) }
				}
				srv, _ := pipServer(t, h)
				host := strings.TrimPrefix(srv.URL, "http://")
				url := strings.ReplaceAll(tt.url, "HOST", host)
				want := "nc.http.send GET " + strings.ReplaceAll(tt.shown, "HOST", host) + " for PIP subject.accounts: "
				ctx := (&HTTP{Token: tt.token}).Context(context.Background())

				resp, err := sendEval(t, ctx, fmt.Sprintf(`nc.http.send({"url": %q, "pip": "subject.accounts", `+
					`"timeout": "50ms", "raise_error": %v})`, url, raise))

				text := ""
				switch {
				case raise && err != nil:
					text = err.Error()
				case !raise && err == nil:
					text = string(resp.Get(ast.StringTerm("error")).Get(ast.StringTerm("message")).Value.(ast.String))
				default:
					t.Fatalf("nc.http.send(%s) with raise_error %v = %v, %v", url, raise, resp, err)
				}
				if !strings.Contains(text, want) || strings.Contains(text, "s3cret") || strings.Contains(text, "q5ecret") {
					t.Errorf("nc.http.send(%s) failed with %s, want a text that holds %q and neither s3cret nor q5ecret",
						url, text, want)
				}
			})
		}
	}
}

// closedAddress returns the url of a port of the local host that refuses a
// connection.
func closedAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return "http://" + addr
}

// The smallest timeout nc.http.send accepts, 1ns, bounds the call.
func TestHTTPSend_AcceptsATimeoutOf1ns(t *testing.T) {
	srv, _ := pipServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`1`)) })
	ctx := (&HTTP{Token: ownToken}).Context(context.Background())

	resp, err := sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+`", "timeout": "1ns", "raise_error": false}).error.code`)

	if err != nil || !resp.Equal(ast.StringTerm(codeTimeout)) {
		t.Errorf("error.code of a call with the timeout 1ns = %v, %v; want %q", resp, err, codeTimeout)
	}
}

// TestHTTPSend_AStatusIsAResponse: a status code of a failure, a body that
// is not JSON, and an empty body are each a response for the caller to
// read.
func TestHTTPSend_AStatusIsAResponse(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"503, whose body is not read", 503, `{"error": "down"}`, `{"status_code": 503, "raw_body": ""}`},
		{"a text body", 200, `acc-7`, `{"status_code": 200, "raw_body": "acc-7"}`},
		{"an empty body", 200, ``, `{"status_code": 200, "raw_body": ""}`},
		{"NaN", 200, `NaN`, `{"status_code": 200, "raw_body": "NaN"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := pipServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			ctx := (&HTTP{Token: ownToken}).Context(context.Background())

			resp, err := sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+`"})`)

			if err != nil {
				t.Fatal(err)
			}
			if want := ast.MustParseTerm(tt.want); !resp.Equal(want) {
				t.Errorf("response = %v, want %v", resp, want)
			}
		})
	}
}

// TestHTTPSend_OneCallPerRequestOfADecision: within one context of
// WithCalls, an equal request, whatever the order of its members, is
// answered from the first call; another request, and the same request
// under a new context, go to the PIP.
func TestHTTPSend_OneCallPerRequestOfADecision(t *testing.T) {
	srv, calls := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`"` + r.URL.Query().Get("u") + `"`))
	})
	h := &HTTP{Token: ownToken}
	ctx := WithCalls(h.Context(context.Background()))
	a := `{"url": "` + srv.URL + `?u=1", "headers": {"Tenant": "t1", "X": "y"}}`
	reordered := `{"headers": {"X": "y", "Tenant": "t1"}, "url": "` + srv.URL + `?u=1"}`
	b := `{"url": "` + srv.URL + `?u=2"}`

	resp, err := sendEval(t, ctx, `[nc.http.send(`+a+`).raw_body, nc.http.send(`+reordered+`).raw_body, nc.http.send(`+b+`).raw_body]`)
	if err != nil {
		t.Fatal(err)
	}
	if want := ast.MustParseTerm(`["\"1\"", "\"1\"", "\"2\""]`); !resp.Equal(want) {
		t.Errorf("bodies = %v, want %v", resp, want)
	}
	if _, err := sendEval(t, ctx, `nc.http.send(`+a+`).raw_body`); err != nil {
		t.Fatal(err)
	}
	if got, sent := calls.Load(), Sent(ctx); got != 2 || sent != 2 {
		t.Errorf("requests at the PIP = %d and Sent = %d under one context, want 2 and 2", got, sent)
	}
	if _, err := sendEval(t, WithCalls(h.Context(context.Background())), `nc.http.send(`+a+`).raw_body`); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("requests at the PIP after a new context = %d, want 3", got)
	}
}

// A string of the request that Rego prints with an escape JSON does not
// have, such as \x7f for U+007F, reaches the PIP as JSON. The request used
// to be read from Rego's text of it, and such a string failed the function
// before any call.
func TestHTTPSend_SendsAControlCharacterInTheBody(t *testing.T) {
	var body string
	srv, calls := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		_, _ = w.Write([]byte(`[]`))
	})
	ctx := (&HTTP{Token: ownToken}).Context(context.Background())

	if _, err := sendEval(t, ctx, `nc.http.send({"method": "POST", "url": "`+srv.URL+`", "body": {"id": "a\u007fb"}})`); err != nil {
		t.Fatal(err)
	}
	if want := "{\"id\":\"a\x7fb\"}"; calls.Load() != 1 || body != want {
		t.Errorf("the PIP received %d calls, the last with body %q; want 1 call with %q", calls.Load(), body, want)
	}
}

func TestHTTPSend_RefusesARequestOfAnotherShape(t *testing.T) {
	ctx := (&HTTP{Token: ownToken}).Context(context.Background())
	tests := []struct{ name, req, want string }{
		{"no url", `{"method": "GET"}`, "the request has no url"},
		{"a timeout that is not a duration", `{"url": "http://pip", "timeout": "2"}`, `timeout "2" is not a positive Go duration`},
		{"a timeout of zero", `{"url": "http://pip", "timeout": "0s"}`, `timeout "0s" is not a positive Go duration`},
		{"a negative timeout", `{"url": "http://pip", "timeout": "-1s"}`, `timeout "-1s" is not a positive Go duration`},
		{"headers that are not strings", `{"url": "http://pip", "headers": {"Tenant": 1}}`, "the request is not an object"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := sendEval(t, ctx, `nc.http.send(object.union(`+tt.req+`, {"raise_error": false}))`)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want one with %q, also with raise_error false", err, tt.want)
			}
		})
	}
}

// TestHTTPSend_MergesConcurrentEqualCalls: queries of one decision request
// that send an equal request while the first call is in flight get its
// answer, and the PIP sees one request.
func TestHTTPSend_MergesConcurrentEqualCalls(t *testing.T) {
	release := make(chan struct{})
	srv, calls := pipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = w.Write([]byte(`"acc-7"`))
	})
	ctx := WithCalls((&HTTP{Token: ownToken}).Context(context.Background()))
	const queries = 8
	bodies := make(chan string, queries)
	for range queries {
		go func() {
			resp, err := sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+`"}).raw_body`)
			if err != nil {
				bodies <- "error: " + err.Error()
				return
			}
			bodies <- resp.String()
		}()
	}
	for calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	// the other queries reach the cache while the first call waits
	time.Sleep(50 * time.Millisecond)
	close(release)
	for range queries {
		if got := <-bodies; got != `"\"acc-7\""` {
			t.Errorf("raw_body = %s, want \"acc-7\" quoted", got)
		}
	}
	if got, sent := calls.Load(), Sent(ctx); got != 1 || sent != 1 {
		t.Errorf("requests at the PIP = %d and Sent = %d for %d concurrent queries, want 1 and 1", got, sent, queries)
	}
}

// TestHTTPSend_AFailedCallIsAnAnswer: within a decision request, a request
// whose call failed fails again without a call.
func TestHTTPSend_AFailedCallIsAnAnswer(t *testing.T) {
	srv, calls := pipServer(t, func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	ctx := WithCalls((&HTTP{Token: ownToken}).Context(context.Background()))
	req := `nc.http.send({"url": "` + srv.URL + `", "timeout": "20ms", "raise_error": false}).error.code`

	for i := range 2 {
		resp, err := sendEval(t, ctx, req)
		if err != nil || !resp.Equal(ast.StringTerm(codeTimeout)) {
			t.Errorf("query %d: error code = %v, %v; want %q", i+1, resp, err, codeTimeout)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("requests at the PIP = %d, want 1: the second query reads the failure", got)
	}
}

// gzipped returns b compressed with gzip.
func gzipped(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

// TestHTTPSend_AResponseOverTheLimitFails: a body of 2 MiB is a response,
// and one byte more is a transport failure. The limit applies to a gzip body
// once decompressed.
func TestHTTPSend_AResponseOverTheLimitFails(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		// gzip sends the body compressed, with Content-Encoding: gzip, to a
		// request that names Accept-Encoding: gzip
		gzip bool
		want string
	}{
		{"a body at the limit", maxResponseBody, false, "200"},
		{"a body over the limit", maxResponseBody + 1, false, `"transport"`},
		{"a gzip body at the limit once decompressed", maxResponseBody, true, "200"},
		{"a gzip body over the limit once decompressed", maxResponseBody + 1, true, `"transport"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, func(w http.ResponseWriter, _ *http.Request) {
				body := bytes.Repeat([]byte("a"), tc.size)
				body[0], body[len(body)-1] = '"', '"'
				if tc.gzip {
					w.Header().Set("Content-Encoding", "gzip")
					body = gzipped(body)
				}
				_, _ = w.Write(body)
			})
			var log records
			pipLog := NewPIPLog(&log)
			ctx := (&HTTP{Token: ownToken, Log: pipLog}).Context(context.Background())
			headers := `{}`
			if tc.gzip {
				headers = `{"Accept-Encoding": "gzip"}`
			}
			resp, err := sendEval(t, ctx, `nc.http.send({"pip":"subject.a","url": "`+srv.URL+`", "headers": `+headers+`,
				"raise_error": false})`)
			if err != nil {
				t.Fatal(err)
			}
			got := resp.Get(ast.StringTerm("status_code")).String()
			if e := resp.Get(ast.StringTerm("error")); e != nil {
				got = e.Get(ast.StringTerm("code")).String()
			}
			if got != tc.want {
				t.Errorf("a body of %d bytes: status_code or error code = %s, want %s", tc.size, got, tc.want)
			}
			want := 0
			if tc.size > maxResponseBody {
				want = 1
				message := resp.Get(ast.StringTerm("error"))
				if message == nil || !strings.Contains(message.String(), "response body is over 2 MiB") {
					t.Errorf("error = %v, want the 2 MiB response limit", message)
				}
			}
			if n := testutil.ToFloat64(pipLog.calls.WithLabelValues("", "subject.a", "too_big")); n != float64(want) {
				t.Errorf("too_big for %d bytes = %v, want %d", tc.size, n, want)
			}
			if len(log) != want {
				t.Fatalf("records for %d bytes = %q, want %d warnings", tc.size, log, want)
			}
			for _, line := range log {
				for _, part := range []string{"warn:", srv.URL, "response body is over 2 MiB", "smaller body"} {
					if !strings.Contains(line, part) {
						t.Errorf("warning %q omits %q", line, part)
					}
				}
			}
		})
	}
}

// decodedCost counts twice the length of a body and a fixed cost for each
// value: a string, a number, true, false, or null [costScalar], an array
// [costArray], an object [costObject], and [costMap] and [costMember] more
// for an object with members. A list reserves two 16-byte slots for each
// element. Punctuation inside a string counts as text
// alone, and a body that is not valid JSON still gets a cost.
func TestDecodedCost_CountsTheTextTwiceAndEachValue(t *testing.T) {
	const slots = 2 * 16
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{``, 0},
		{`0`, 2 + costScalar},
		{`-1.5e3`, 12 + costScalar},
		{`true`, 8 + costScalar},
		{`false`, 10 + costScalar},
		{`null`, 8 + costScalar},
		{`"a"`, 6 + costScalar},
		{`"a,{[:\"b"`, 20 + costScalar},
		{`"a\\"`, 10 + costScalar},
		{`[]`, 4 + costArray},
		{`[0,0]`, 10 + costArray + 2*(costScalar+slots)},
		{`[[0]]`, 10 + 2*costArray + costScalar + 2*slots},
		{`{"x":[0]}`, 18 + costObject + costMap + costMember + costArray + 2*costScalar + slots},
		{`{`, 2 + costObject},
		{"{ \t\n", 8 + costObject},
		{`{}`, 4 + costObject},
		{`{ }`, 6 + costObject},
		{"{\n}", 6 + costObject},
		{`{"a":0}`, 14 + costObject + costMap + 2*costScalar + costMember},
		{`{ "a" : null }`, 28 + costObject + costMap + 2*costScalar + costMember},
		{`[{},{"":[]}]`, 24 + costArray + 2*costObject + costMap + costScalar + costMember + costArray + 2*slots},
		{`"abc`, 8 + costScalar},
		{"\"\xff\xff\"", 8 + 2*2 + costScalar},
		{"\"\xc3\"", 6 + 2 + costScalar},
		{`"é"`, 8 + costScalar},
		{"\"\x80\"", 6 + 2 + costScalar},
		{`"�"`, 10 + costScalar},
		{`"\udc00"`, 16 + costScalar},
		{"{\"\xff\":1}", 14 + 2 + costObject + costMap + 2*costScalar + costMember},
	} {
		if got := decodedCost([]byte(tc.raw)); got != tc.want {
			t.Errorf("decodedCost(%s) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestHTTPSend_NamesAnAnswerOverTheBudgetByItself(t *testing.T) {
	body := "[" + strings.Repeat(`{"a":0},`, (maxResponseBody-9)/8) + `{"a":0}]`
	var log records
	h := &HTTP{Token: ownToken, Log: NewPIPLog(&log), Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return answer(r, body), nil
	})}
	resp := sendAt(t, WithCalls(h.Context(t.Context())), "http://pip.test/a", "subject.g")
	msg := resp.Get(ast.StringTerm("error"))
	if msg == nil || !strings.Contains(msg.String(), "this answer alone") {
		t.Errorf("error = %v, want the answer alone to exceed the memory budget", msg)
	}
	if len(log) != 1 || !strings.Contains(log[0], "this answer alone") || strings.Contains(log[0], "bulk") {
		t.Errorf("warnings = %q, want a smaller answer without advice on bulk size", log)
	}
	if n := testutil.ToFloat64(h.Log.calls.WithLabelValues("", "subject.g", outcomeTooBig)); n != 1 {
		t.Errorf("too_big = %v, want 1", n)
	}
}

func TestNoteTooBigRecord_AdvisesReducingTheScopeForOneSubject(t *testing.T) {
	var log records
	h := &HTTP{Log: NewPIPLog(&log)}
	NoteTooBigRecord(h.Context(t.Context()), "subject.permissionScope")
	if len(log) != 1 || !strings.Contains(log[0], "fewer policies or fewer IDs for one subject") || strings.Contains(log[0], "bulk") {
		t.Errorf("warnings = %q, want a smaller scope for one subject", log)
	}
}

// The answers one decision request keeps are bounded together: under one
// cache of calls, as the items of a bulk request share, answers whose
// [decodedCost] sums to exactly [maxRequestDecoded] stand, and the call of a
// 1-byte body after them fails with the outcome too_big and fails its PIP
// alone. An answer read again from the cache adds nothing, and the same
// 1-byte call in the next decision request is an answer.
func TestHTTPSend_FailsACallPastTheAnswersOfItsDecisionRequest(t *testing.T) {
	// A JSON string of n bytes costs 2n+costScalar: as many strings of
	// maxResponseBody bytes as fit, and one of the rest, fill
	// maxRequestDecoded.
	full := 2*maxResponseBody + costScalar
	n := (maxRequestDecoded - costScalar) / full
	rest := (maxRequestDecoded - n*full - costScalar) / 2
	if n*full+2*rest+costScalar != maxRequestDecoded || rest > maxResponseBody {
		t.Fatalf("the bodies of the test do not sum to maxRequestDecoded")
	}
	var paths []string
	for i := range n {
		paths = append(paths, fmt.Sprintf("/a%d", i+1))
	}
	paths = append(paths, "/b")
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/c":
			_, _ = w.Write([]byte(`0`))
		case "/b":
			_, _ = w.Write([]byte(`"` + strings.Repeat("a", rest-2) + `"`))
		default:
			// the path in each body keeps the bodies distinct, so that none
			// counts once for two calls
			_, _ = w.Write([]byte(`"` + r.URL.Path + strings.Repeat("a", maxResponseBody-2-len(r.URL.Path)) + `"`))
		}
	})
	var log records
	pipLog := NewPIPLog(&log)
	h := &HTTP{Token: ownToken, Log: pipLog}
	call := func(ctx context.Context, path string) (status, code string) {
		t.Helper()
		resp, err := Send(ctx, ast.MustParseTerm(`{"url": "`+srv.URL+path+`", "pip": "subject`+strings.ReplaceAll(path, "/", ".")+
			`", "raise_error": false}`))
		if err != nil {
			t.Fatalf("Send %s: %v", path, err)
		}
		if e := resp.Get(ast.StringTerm("error")); e != nil {
			return "", e.Get(ast.StringTerm("message")).String()
		}
		return resp.Get(ast.StringTerm("status_code")).String(), ""
	}
	ctx := WithCalls(h.Context(context.Background()))

	for _, path := range append(paths, "/a1") {
		if status, msg := call(ctx, path); status != "200" {
			t.Fatalf("call of %s within 128 MiB of answers: status %q, error %s; want 200", path, status, msg)
		}
	}
	_, msg := call(ctx, "/c")
	if want := "the answers of this decision request would take over 128 MiB of memory together, the most the " +
		"agent keeps for one request"; !strings.Contains(msg, want) {
		t.Errorf("error of the call past 128 MiB of answers = %s, want one that holds %q", msg, want)
	}
	if got := FailedPIPs(ctx); !slices.Equal(got, []string{"subject.c"}) {
		t.Errorf("FailedPIPs = %q, want [subject.c]", got)
	}
	if got := testutil.ToFloat64(pipLog.calls.WithLabelValues("", "subject.c", outcomeTooBig)); got != 1 {
		t.Errorf(`authz_agent_pip_calls_total{pip="subject.c", outcome="too_big"} = %v, want 1`, got)
	}
	wantWarn := `warn: PIP "subject.c": the call of ` + srv.URL + `/c failed (the answers of this decision request ` +
		`would take over 128 MiB of memory together, the most the agent keeps for one request), so the PIP fails ` +
		`for this decision request; make the PIP return a smaller body, such as only the attributes the policies ` +
		`read or, if items make distinct calls, send fewer items in one bulk request`
	if !slices.Contains(log, wantWarn) {
		t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), wantWarn)
	}

	if status, msg := call(WithCalls(h.Context(context.Background())), "/c"); status != "200" {
		t.Errorf("the same call in the next decision request: status %q, error %s; want 200", status, msg)
	}
}

// A body that does not decode keeps its text alone under the cache of its
// decision request, so it counts as its length: after a broken body whose
// estimate would fill what is left of the budget, a call of another url
// whose string body of 1 MiB fits is an answer. After the same body closed,
// which decodes and keeps its estimate, that call fails with too_big.
func TestHTTPSend_ReleasesTheBudgetOfABodyThatDoesNotDecode(t *testing.T) {
	dense := "[" + strings.Repeat("[],", (maxResponseBody-4)/3) + "[]"
	for _, tc := range []struct {
		name, first           string
		wantStatus, wantError string
	}{
		{"a body that does not decode", dense, "200", ""},
		{"the same body closed", dense + "]", "", "nc.http.send GET <url>/second for PIP subject.second: " + errRequestBudget.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// earlier answers leave the estimate of the first body
			left := decodedCost([]byte(tc.first))
			if left <= len(tc.first)+decodedCost([]byte(`"`+strings.Repeat("a", 1<<20)+`"`)) {
				t.Fatalf("the estimate of the first body fits the second body beside its text; the test shows nothing")
			}
			srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/first" {
					_, _ = w.Write([]byte(tc.first))
					return
				}
				_, _ = w.Write([]byte(`"` + strings.Repeat("a", 1<<20) + `"`))
			})
			ctx := WithCalls((&HTTP{Token: ownToken}).Context(context.Background()))
			if !Charge(ctx, maxRequestDecoded-left) {
				t.Fatalf("Charge of the earlier answers refused")
			}
			call := func(path string) (status, msg string) {
				t.Helper()
				resp, err := Send(ctx, ast.MustParseTerm(`{"url": "`+srv.URL+path+`", "pip": "subject`+
					strings.ReplaceAll(path, "/", ".")+`", "raise_error": false}`))
				if err != nil {
					t.Fatalf("Send %s: %v", path, err)
				}
				if e := resp.Get(ast.StringTerm("error")); e != nil {
					return "", string(e.Get(ast.StringTerm("message")).Value.(ast.String))
				}
				return resp.Get(ast.StringTerm("status_code")).String(), ""
			}
			if status, msg := call("/first"); status != "200" {
				t.Fatalf("the first call: status %q, error %s; want 200", status, msg)
			}

			status, msg := call("/second")

			wantError := strings.Replace(tc.wantError, "<url>", srv.URL, 1)
			if status != tc.wantStatus || msg != wantError {
				t.Errorf("the second call: status %q, error %q, want status %q, error %q",
					status, msg, tc.wantStatus, wantError)
			}
		})
	}
}

// TestHTTPSend_ReadsAGzipBodyDecompressed: a response is [status_code,
// raw_body], or the code of a failed call. The service answers every
// request with the body and Content-Encoding of the row, whatever
// Accept-Encoding the request carries.
func TestHTTPSend_ReadsAGzipBodyDecompressed(t *testing.T) {
	for _, tc := range []struct {
		name string
		// headers are the headers of the request, as Rego
		headers  string
		encoding string
		body     []byte
		want     string
	}{
		{"gzip to the request's Accept-Encoding", `{"Accept-Encoding": "gzip"}`, "gzip", gzipped([]byte(`["acc-7"]`)),
			`[200, "[\"acc-7\"]"]`},
		{"gzip to the transport's own Accept-Encoding", `{}`, "gzip", gzipped([]byte(`["acc-7"]`)),
			`[200, "[\"acc-7\"]"]`},
		{"an empty gzip body", `{"Accept-Encoding": "gzip"}`, "gzip", nil, `[200, ""]`},
		{"a body that is not gzip", `{"Accept-Encoding": "gzip"}`, "gzip", []byte(`["acc-7"]`), `"transport"`},
		{"an encoding other than gzip", `{"Accept-Encoding": "br"}`, "br", []byte("x"), `[200, "x"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := pipServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Encoding", tc.encoding)
				_, _ = w.Write(tc.body)
			})
			ctx := (&HTTP{Token: ownToken}).Context(context.Background())
			resp, err := sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+`", "headers": `+tc.headers+`,
				"raise_error": false})`)
			if err != nil {
				t.Fatal(err)
			}
			var got *ast.Term
			if e := resp.Get(ast.StringTerm("error")); e != nil {
				got = e.Get(ast.StringTerm("code"))
			} else {
				got = ast.ArrayTerm(resp.Get(ast.StringTerm("status_code")), resp.Get(ast.StringTerm("raw_body")))
			}
			if got.String() != tc.want {
				t.Errorf("response = %v, want %s", got, tc.want)
			}
		})
	}
}

// received is what a server received in one request.
type received struct {
	method, path, body, auth string
}

// recording answers each request with 200 and ["acc-7"] and records it.
func recording(got *[]received) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = append(*got, received{r.Method, r.URL.Path, string(b), r.Header.Get("Authorization")})
		_, _ = w.Write([]byte(`["acc-7"]`))
	}
}

// redirecting answers each request with status and the Location to.
func redirecting(status int, to string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", to)
		w.WriteHeader(status)
	}
}

// A redirect on the host of the request is followed with the token, as a
// GET for a GET, and for a POST only on 303, as a GET with the body of the
// POST.
func TestHTTPSend_FollowsARedirectOnTheSameHostWithTheToken(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var got []received
			srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/from" {
					redirecting(status, "/to")(w, r)
					return
				}
				recording(&got)(w, r)
			})
			ctx := (&HTTP{Token: ownToken}).Context(context.Background())

			resp, err := sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+`/from"}).status_code`)

			if err != nil || !resp.Equal(ast.IntNumberTerm(200)) {
				t.Errorf("status_code after a %d = %v, %v; want 200", status, resp, err)
			}
			if want := (received{"GET", "/to", "", "Bearer own-token"}); len(got) != 1 || got[0] != want {
				t.Errorf("the target of a %d received %+v, want [%+v]", status, got, want)
			}
		})
	}
}

// A redirect of a call that is not a GET is followed only on 303, as a GET
// with the body of the call; on 301, 302, 307, and 308 no request goes to
// the Location and the source fails (ADR-0098 R17). A GET follows every one
// of them.
func TestHTTPSend_FollowsARedirectOfAPOSTOnlyOn303(t *testing.T) {
	type want struct {
		reached []received
		status  int64
	}
	followed := func(body string) want {
		return want{[]received{{"GET", "/to", body, "Bearer own-token"}}, 200}
	}
	refused := want{nil, 0}
	for _, tc := range []struct {
		method string
		status int
		want   want
	}{
		// the goldens p75s-<status>-loc of round75 record these
		{"POST", http.StatusMovedPermanently, refused},
		{"POST", http.StatusFound, refused},
		{"POST", http.StatusSeeOther, followed(`{"id":"u1"}`)},
		{"POST", http.StatusTemporaryRedirect, refused},
		{"POST", http.StatusPermanentRedirect, refused},
		// the goldens p75s-<status>-loc-get of round75 record 302, 303, and 307
		{"GET", http.StatusMovedPermanently, followed("")},
		{"GET", http.StatusFound, followed("")},
		{"GET", http.StatusSeeOther, followed("")},
		{"GET", http.StatusTemporaryRedirect, followed("")},
		{"GET", http.StatusPermanentRedirect, followed("")},
	} {
		t.Run(tc.method+" "+http.StatusText(tc.status), func(t *testing.T) {
			var got []received
			srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/from" {
					redirecting(tc.status, "/to")(w, r)
					return
				}
				recording(&got)(w, r)
			})
			ctx := (&HTTP{Token: ownToken}).Context(context.Background())
			body := ""
			if tc.method == "POST" {
				body = `, "body": {"id": "u1"}`
			}

			resp, err := sendEval(t, ctx, `nc.http.send({"method": "`+tc.method+`", "url": "`+srv.URL+`/from"`+body+
				`, "raise_error": false}).status_code`)

			if err != nil || !resp.Equal(ast.IntNumberTerm(int(tc.want.status))) {
				t.Errorf("status_code of a %s answered %d = %v, %v; want %d", tc.method, tc.status, resp, err, tc.want.status)
			}
			if !slices.Equal(got, tc.want.reached) {
				t.Errorf("the Location of a %s answered %d received %+v, want %+v", tc.method, tc.status, got, tc.want.reached)
			}
		})
	}
}

// onPort443 returns a transport of srv, an https server, that sends a
// request for port 443 of its host to srv, so a test can redirect to the
// standard https port without listening on it.
func onPort443(srv *httptest.Server) http.RoundTripper {
	tr := srv.Client().Transport.(*http.Transport).Clone()
	addr := srv.Listener.Addr().String()
	dial := (&net.Dialer{}).DialContext
	tr.DialContext = func(ctx context.Context, network, to string) (net.Conn, error) {
		if strings.HasSuffix(to, ":443") {
			to = addr
		}
		return dial(ctx, network, to)
	}
	return tr
}

// A redirect that leaves the scheme, the host, or the port of the request
// fails the call with no request to its Location, http to https on port 443
// included.
func TestHTTPSend_RefusesARedirectOffTheHostPortOrScheme(t *testing.T) {
	var got []received
	target := httptest.NewServer(recording(&got))
	t.Cleanup(target.Close)
	tlsTarget := httptest.NewTLSServer(recording(&got))
	t.Cleanup(tlsTarget.Close)
	otherHost := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	fromHTTPS := httptest.NewTLSServer(redirecting(http.StatusFound, target.URL+"/to"))
	t.Cleanup(fromHTTPS.Close)
	fromHTTP, _ := pipServer(t, redirecting(http.StatusFound, otherHost+"/to?u=1"))
	toAnotherPort, _ := pipServer(t, redirecting(http.StatusFound, target.URL+"/to"))
	toHTTPSOnItsPort, _ := pipServer(t, redirecting(http.StatusFound, tlsTarget.URL+"/to"))
	toHTTPS, _ := pipServer(t, redirecting(http.StatusFound, "https://127.0.0.1/to"))
	for _, tc := range []struct {
		name, url, want string
	}{
		{"another host", fromHTTP.URL, " answered 302 with a redirect to " + otherHost + ", which is not followed: another host"},
		{"another port", toAnotherPort.URL, " answered 302 with a redirect to " + target.URL + ", which is not followed: another port"},
		{"http to https on another port", toHTTPSOnItsPort.URL,
			" answered 302 with a redirect to " + tlsTarget.URL + ", which is not followed: another scheme"},
		{"http to https on port 443", toHTTPS.URL, " answered 302 with a redirect to https://127.0.0.1, which is not followed: another scheme"},
		{"https to http", fromHTTPS.URL, " answered 302 with a redirect to " + target.URL + ", which is not followed: another scheme"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got = nil
			ctx := (&HTTP{Transport: onPort443(tlsTarget), Token: ownToken}).Context(context.Background())

			_, err := sendEval(t, ctx, `nc.http.send({"url": "`+tc.url+`"})`)

			if want := tc.url + tc.want; err == nil || !strings.HasSuffix(err.Error(), want) {
				t.Errorf("nc.http.send(%s) = error %v, want one that ends with %q", tc.url, err, want)
			}
			if len(got) != 0 {
				t.Errorf("the Location received %+v, want no request", got)
			}
		})
	}
}

// A call follows a chain of 5 redirects and fails on the 6th.
func TestHTTPSend_FollowsAtMost5Redirects(t *testing.T) {
	for _, tc := range []struct {
		redirects int
		status    string
		code      string
		requests  int32
	}{
		{5, "200", "null", 6},
		{6, "0", `"redirect"`, 6},
	} {
		t.Run(fmt.Sprintf("%d redirects", tc.redirects), func(t *testing.T) {
			srv, requests := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
				n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/r"))
				if n == 0 {
					_, _ = w.Write([]byte(`1`))
					return
				}
				redirecting(http.StatusFound, fmt.Sprintf("/r%d", n-1))(w, r)
			})
			ctx := (&HTTP{Token: ownToken}).Context(context.Background())

			resp, err := sendEval(t, ctx, fmt.Sprintf(`nc.http.send({"url": "%s/r%d", "raise_error": false})`,
				srv.URL, tc.redirects))

			if err != nil {
				t.Fatal(err)
			}
			code := ast.NullTerm()
			if e := resp.Get(ast.StringTerm("error")); e != nil {
				code = e.Get(ast.StringTerm("code"))
			}
			if got := resp.Get(ast.StringTerm("status_code")); got.String() != tc.status || code.String() != tc.code {
				t.Errorf("status_code, error.code after %d redirects = %v, %v; want %s, %s", tc.redirects, got, code,
					tc.status, tc.code)
			}
			if got := requests.Load(); got != tc.requests {
				t.Errorf("requests = %d, want %d", got, tc.requests)
			}
		})
	}
}

// Under WithCalls, the answer at the end of a redirect answers the request
// that the call sent first, and each request of the call counts as sent.
func TestHTTPSend_KeepsTheAnswerAtTheEndOfARedirectUnderTheRequest(t *testing.T) {
	srv, requests := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/from" {
			redirecting(http.StatusFound, "/to")(w, r)
			return
		}
		_, _ = w.Write([]byte(`"at the end"`))
	})
	ctx := WithCalls((&HTTP{Token: ownToken}).Context(context.Background()))
	req := `nc.http.send({"url": "` + srv.URL + `/from"}).raw_body`

	for range 2 {
		if resp, err := sendEval(t, ctx, req); err != nil || !resp.Equal(ast.StringTerm(`"at the end"`)) {
			t.Errorf("body = %v, %v; want \"at the end\"", resp, err)
		}
	}
	if got, sent := requests.Load(), Sent(ctx); got != 2 || sent != 2 {
		t.Errorf("requests = %d, Sent = %d; want 2 and 2: one redirect and its target, once", got, sent)
	}
}

// TestHTTPSend_AQueryThatEndsLeavesNoAnswer: when the query that makes a
// call is cancelled, another query waiting for the call stops at its own
// cancellation, and a later query of the decision calls again.
func TestHTTPSend_AQueryThatEndsLeavesNoAnswer(t *testing.T) {
	block := make(chan struct{})
	srv, calls := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte(`"acc-7"`))
	})
	ctx := WithCalls((&HTTP{Token: ownToken}).Context(context.Background()))
	req := `nc.http.send({"url": "` + srv.URL + `", "raise_error": false}).status_code`

	leader, cancelLeader := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cancellableEval(leader, req)
	}()
	for calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	waiter, cancelWaiter := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancelWaiter()
	if err := cancellableEval(waiter, req); err == nil {
		t.Error("a waiting query whose context ended: no error, want its cancellation")
	}
	cancelLeader()
	<-done

	close(block)
	resp, err := sendEval(t, ctx, req)
	if err != nil || !resp.Equal(ast.IntNumberTerm(200)) {
		t.Errorf("status_code after the cancelled call = %v, %v; want 200 from a new call", resp, err)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("requests at the PIP = %d, want 2: the cancelled call is no answer", got)
	}
}

// A query that waits on an equal call when that call's query is cancelled
// does not take the cancelled call's result: it calls again and gets the
// PIP's answer.
func TestHTTPSend_AWaiterCallsAgainWhenTheCallItWaitsOnIsAbandoned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls atomic.Int32
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			select {
			case <-release:
				return answer(r, `"acc-7"`), nil
			case <-r.Context().Done():
				return nil, context.Cause(r.Context())
			}
		})
		ctx := WithCalls((&HTTP{Token: ownToken, Transport: rt}).Context(context.Background()))
		req := `nc.http.send({"url": "http://pip.test/acc", "raise_error": false}).status_code`
		leader, cancelLeader := context.WithCancel(ctx)
		defer cancelLeader()
		go func() { _ = cancellableEval(leader, req) }()
		synctest.Wait()

		var resp *ast.Term
		var err error
		done := make(chan struct{})
		go func() {
			defer close(done)
			resp, err = sendEval(t, ctx, req)
		}()
		synctest.Wait()
		if n := calls.Load(); n != 1 {
			t.Fatalf("requests at the PIP while the second query waits = %d, want 1: it waits on the leader's call", n)
		}

		cancelLeader()
		synctest.Wait()
		close(release)
		<-done

		if err != nil || !resp.Equal(ast.IntNumberTerm(200)) {
			t.Errorf("status_code of the waiter = %v, %v; want 200 from a call of its own", resp, err)
		}
		if n := calls.Load(); n != 2 {
			t.Errorf("requests at the PIP = %d, want 2", n)
		}
	})
}

// roundTripFunc is an http.RoundTripper of a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// answer is a response of status 200 to r with the body text.
func answer(r *http.Request, text string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
		Body: io.NopCloser(strings.NewReader(text)), ContentLength: int64(len(text))}
}

// stallingBody is a body that returns nothing until ctx ends, then the
// cause of its end, as the body of a request whose context ended does.
type stallingBody struct{ ctx context.Context }

func (b stallingBody) Read([]byte) (int, error) {
	<-b.ctx.Done()
	return 0, context.Cause(b.ctx)
}

func (stallingBody) Close() error { return nil }

// TestFailedPIPs_NamesThePIPsWhoseCallFailed: a call that ends in an error
// of the function, one without a response, and one answered with a failure
// status each name their PIP; an answered call does not.
func TestFailedPIPs_NamesThePIPsWhoseCallFailed(t *testing.T) {
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fail":
			w.WriteHeader(http.StatusInternalServerError)
		case "/created":
			w.WriteHeader(http.StatusCreated)
		case "/found":
			w.Header().Set("Location", strings.Replace("http://"+r.Host, "127.0.0.1", "localhost", 1))
			w.WriteHeader(http.StatusFound)
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = w.Write([]byte(`1`))
	})
	noToken := func() (string, error) { return "", errors.New("m2m token: no token yet") }
	for _, tt := range []struct {
		name, req string
		token     func() (string, error)
		want      []string
	}{
		{"an error of the function", `{"url": "` + srv.URL + `", "pip": "subject.a"}`, noToken, []string{"subject.a"}},
		{"no response", `{"url": "` + srv.URL + `", "pip": "subject.a", "raise_error": false}`, noToken, []string{"subject.a"}},
		{"a failure status", `{"url": "` + srv.URL + `/fail", "pip": "subject.a", "raise_error": false}`, ownToken, []string{"subject.a"}},
		{"status 201", `{"url": "` + srv.URL + `/created", "pip": "subject.a", "raise_error": false}`, ownToken, []string{"subject.a"}},
		{"a redirect to another host", `{"url": "` + srv.URL + `/found", "pip": "subject.a", "raise_error": false}`, ownToken,
			[]string{"subject.a"}},
		{"an answer", `{"url": "` + srv.URL + `", "pip": "subject.a", "raise_error": false}`, ownToken, nil},
		{"status 204", `{"url": "` + srv.URL + `/empty", "pip": "subject.a", "raise_error": false}`, ownToken,
			[]string{"subject.a"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := WithCalls((&HTTP{Token: tt.token}).Context(context.Background()))

			_, _ = sendEval(t, ctx, "nc.http.send("+tt.req+")")

			if got := FailedPIPs(ctx); strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("FailedPIPs = %q, want %q", got, tt.want)
			}
		})
	}
}

// A call that got an answer and failed has a cause that names the PIP and
// the status or the condition of the redirect, and no url; a call without
// an answer, and an answer of 200, have none.
func TestFailureCauses_NamesTheStatusOrTheRedirectAndNoURL(t *testing.T) {
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		case "/moved":
			redirecting(http.StatusFound, "/fail?u=2")(w, r)
		case "/fail":
			w.WriteHeader(http.StatusInternalServerError)
		case "/bad-gzip":
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusNonAuthoritativeInfo)
			_, _ = w.Write([]byte("not gzip"))
		case "/away307":
			redirecting(http.StatusTemporaryRedirect, strings.Replace("http://"+r.Host, "127.0.0.1", "localhost", 1)+"/x")(w, r)
		case "/away":
			redirecting(http.StatusFound, strings.Replace("http://"+r.Host, "127.0.0.1", "localhost", 1)+"/x?u=3")(w, r)
		default:
			_, _ = w.Write([]byte(`1`))
		}
	})
	for _, tc := range []struct {
		name, path string
		token      func() (string, error)
		want       string
	}{
		{"a 204", "/empty?u=1", ownToken, `PIP "subject.a" answered 204; only 200 is read`},
		{"a 500 after a redirect", "/moved?u=1", ownToken,
			`PIP "subject.a" answered 500; only 200 is read`},
		{"a 203 whose body does not decode", "/bad-gzip", ownToken,
			`PIP "subject.a" answered 203; only 200 is read`},
		{"a redirect to another host", "/away", ownToken,
			`PIP "subject.a" answered 302 with a redirect that is not followed: another host`},
		{"a 307 to another host", "/away307", ownToken,
			`PIP "subject.a" answered 307 with a redirect that is not followed: another host`},
		{"an answer of 200", "/", ownToken, ``},
		{"no call", "/", func() (string, error) { return "", errors.New("no token yet") }, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithCalls((&HTTP{Token: tc.token}).Context(context.Background()))

			_, _ = sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+tc.path+`", "pip": "subject.a", "raise_error": false})`)

			if got := strings.Join(FailureCauses(ctx), "|"); got != tc.want {
				t.Errorf("FailureCauses after %s = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

// The items of a bulk request share their calls: a PIP whose calls fail
// with several statuses keeps the cause of the first, so the reason of a
// denial grows with the PIPs of the module, not with the items.
func TestFailureCauses_KeepsTheFirstCauseOfEachPIP(t *testing.T) {
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		code, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		w.WriteHeader(code)
	})
	ctx := WithCalls((&HTTP{Token: ownToken}).Context(context.Background()))

	for _, call := range []struct{ pip, path string }{
		{"subject.a", "/503"}, {"subject.a", "/500"}, {"subject.b", "/502"}, {"subject.a", "/504"},
	} {
		_, _ = sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+call.path+`", "pip": "`+call.pip+`", "raise_error": false})`)
	}

	want := []string{
		`PIP "subject.a" answered 503; only 200 is read`,
		`PIP "subject.b" answered 502; only 200 is read`,
	}
	if got := FailureCauses(ctx); !slices.Equal(got, want) {
		t.Errorf("FailureCauses = %q, want %q", got, want)
	}
}

// A status other than 200 warns when its PIP starts failing with it from
// an origin, and the warning names the url without its user information,
// query, and fragment, cut to 256 bytes: the url goes to the log, not to the
// reason of a denial.
func TestPIPLog_WarnsWhenAPIPStartsFailingWithAStatusAndNamesTheURL(t *testing.T) {
	long := "/" + strings.Repeat("a", 1<<16)
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/500" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	withUser := strings.Replace(srv.URL, "http://", "http://user:secret@", 1)
	var log records
	ctx := WithCalls((&HTTP{Token: ownToken, Log: NewPIPLog(&log)}).Context(context.Background()))

	for _, url := range []string{srv.URL + long + "?u=1", srv.URL + "/other?u=2", withUser + "/500#frag"} {
		_, _ = sendEval(t, ctx, `nc.http.send({"url": "`+url+`", "pip": "subject.a", "raise_error": false})`)
	}

	cut := (srv.URL + long)[:256] + "..."
	want := records{
		`warn: PIP "subject.a": ` + cut + ` answered 503, and the agent reads only 200, so the PIP fails; make the ` +
			`service answer 200, or set the url of the PIP to an address that does`,
		`warn: PIP "subject.a": ` + srv.URL + `/500 answered 500, and the agent reads only 200, so the PIP fails; ` +
			`make the service answer 200, or set the url of the PIP to an address that does`,
	}
	if !slices.Equal(log, want) {
		t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
}

// Every call of a PIP is counted by its outcome. A failure warns when the
// PIP starts failing in its way, and the next call that succeeds writes an
// informational record, so that the failure after it, a minute later, warns
// again.
func TestPIPLog_CountsEachCallAndRecordsEachTransition(t *testing.T) {
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/stall" {
			return nil, context.DeadlineExceeded
		}
		resp := answer(r, "1")
		if r.URL.Path == "/500" {
			resp.StatusCode = http.StatusInternalServerError
		}
		return resp, nil
	})
	var log records
	pipLog := NewPIPLog(&log)
	clock := time.Unix(0, 0)
	pipLog.now = func() time.Time { return clock }
	ctx := (&HTTP{Token: ownToken, Log: pipLog, Transport: rt}).Context(context.Background())

	for _, path := range []string{"/stall", "/500", "/500", "/ok", "/500"} {
		if path == "/ok" {
			clock = clock.Add(recordInterval)
		}
		_, _ = sendEval(t, ctx, `nc.http.send({"url": "http://pip.test`+path+`?u=1", "pip": "subject.a", "raise_error": false})`)
	}

	for outcome, want := range map[string]float64{"timeout": 1, "status": 3, "ok": 1, "transport": 0} {
		if got := testutil.ToFloat64(pipLog.calls.WithLabelValues("", "subject.a", outcome)); got != want {
			t.Errorf("authz_agent_pip_calls_total{pip=\"subject.a\", outcome=%q} = %v, want %v", outcome, got, want)
		}
	}
	status := `warn: PIP "subject.a": http://pip.test/500 answered 500, and the agent reads only 200, so the PIP ` +
		`fails; make the service answer 200, or set the url of the PIP to an address that does`
	want := records{
		`warn: PIP "subject.a": the call of http://pip.test/stall failed (transport timeout waiting for the response), so the PIP ` +
			`fails until a call of it answers`,
		status,
		`info: PIP "subject.a": a call succeeded, so the PIP answers again after the failure logged earlier`,
		status,
	}
	if !slices.Equal(log, want) {
		t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
}

// The warning of a call that [HTTP.Timeout] ends names its setting and
// both ways out, whether the answer or its body is late. A timeout the
// request names and a deadline its transport reports before HTTP.Timeout
// passes are no setting of the agent, and their warnings name none.
func TestPIPLog_NamesTheSettingOfATimeoutThatEndsACall(t *testing.T) {
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/body":
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
				Body: stallingBody{r.Context()}}, nil
		case "/headers":
			// as net/http's ResponseHeaderTimeout reports it
			return nil, fmt.Errorf("timeout awaiting response headers: %w", context.DeadlineExceeded)
		}
		<-r.Context().Done()
		return nil, context.Cause(r.Context())
	})
	call := func(path, timeout string) string {
		own := ""
		if timeout != "" {
			own = `, "timeout": "` + timeout + `"`
		}
		return `nc.http.send({"url": "http://pip.test` + path + `", "pip": "subject.a", "raise_error": false` + own + `})`
	}
	for _, tc := range []struct {
		name string
		call string
		want string
	}{
		{"no answer within the agent's PIP timeout", call("/answer", ""), `warn: PIP "subject.a": the call of ` +
			`http://pip.test/answer failed (no response within 50ms, set by AUTHZ_PIP_TIMEOUT), so the ` +
			`PIP fails until a call of it answers; make the service answer within 50ms, or raise AUTHZ_PIP_TIMEOUT ` +
			`if its calls take longer`},
		{"no complete body within the agent's PIP timeout", call("/body", ""), `warn: PIP "subject.a": the call ` +
			`of http://pip.test/body failed (no complete response within 50ms, set by AUTHZ_PIP_TIMEOUT` +
			`), so the PIP fails until a call of it answers; make the service answer within 50ms, or raise ` +
			`AUTHZ_PIP_TIMEOUT if its calls take longer`},
		{"no answer within the timeout the request names", call("/answer", "40ms"), `warn: PIP "subject.a": ` +
			`the call of http://pip.test/answer failed (no response within 40ms), so the PIP fails until a call ` +
			`of it answers`},
		{"a deadline of the transport before the agent's PIP timeout", call("/headers", ""), `warn: PIP ` +
			`"subject.a": the call of http://pip.test/headers failed (transport timeout waiting for the response), so the PIP fails ` +
			`until a call of it answers`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var log records
				h := &HTTP{Token: ownToken, Log: NewPIPLog(&log), Timeout: 50 * time.Millisecond,
					TimeoutSetting: "AUTHZ_PIP_TIMEOUT", Transport: rt}

				_, _ = sendEval(t, h.Context(context.Background()), tc.call)

				if want := (records{tc.want}); !slices.Equal(log, want) {
					t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
				}
			})
		})
	}
}

// A warning about a call that a followed redirect made names the url that
// answered or failed by its origin alone, and hides it where the url of
// the PIP holds an @ outside its user information.
func TestPIPLog_NamesTheOriginOfAURLAFollowedRedirectMade(t *testing.T) {
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		answer := func(status int, header http.Header, body string) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: header, Request: r, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		switch r.URL.Path {
		case "/from", "/from@x":
			return answer(http.StatusFound, http.Header{"Location": {"/" + r.URL.Query().Get("to") + "/s3ss10n"}}, "")
		case "/status/s3ss10n":
			return answer(http.StatusNotFound, http.Header{}, "")
		case "/body/s3ss10n":
			return answer(http.StatusOK, http.Header{}, "<html>")
		}
		<-r.Context().Done()
		return nil, context.Cause(r.Context())
	})
	status := func(at string) string {
		return `warn: PIP "subject.a": ` + at + ` answered 404, and the agent reads only 200, so the PIP fails; make ` +
			`the service answer 200, or set the url of the PIP to an address that does`
	}
	body := func(at string) string {
		return `warn: PIP "subject.a": ` + at + ` answered 200 with a body that is not JSON in UTF-8, so the PIP fails; make ` +
			`the service answer JSON in UTF-8, or set the url of the PIP to an address that does`
	}
	slow := func(at string) string {
		return `warn: PIP "subject.a": the call of ` + at + ` failed (no response within 50ms, set by ` +
			`AUTHZ_PIP_TIMEOUT), so the PIP fails until a call of it answers; make the service answer within 50ms, or ` +
			`raise AUTHZ_PIP_TIMEOUT if its calls take longer`
	}
	shown := followed("http://pip.test/from", "http://pip.test")
	hidden := followed(httpclient.HiddenURL, httpclient.HiddenURL)
	// the url a redirect made is shown by its origin, with the url of the
	// PIP whose call the reader repeats to find its path
	at := "the redirect target on http://pip.test (from http://pip.test/from)"
	hiddenAt := "the redirect target on " + httpclient.HiddenURL + " (from " + httpclient.HiddenURL + ")"
	for _, tc := range []struct{ name, url, followed, want string }{
		{"a status other than 200", "/from?to=status", shown, status(at)},
		{"a body that is not JSON", "/from?to=body", shown, body(at)},
		{"no answer within the agent's PIP timeout", "/from?to=slow", shown, slow(at)},
		{"a status other than 200 after a url with an @", "/from@x?to=status", hidden, status(hiddenAt)},
		{"a body that is not JSON after a url with an @", "/from@x?to=body", hidden, body(hiddenAt)},
		{"no answer within the agent's PIP timeout after a url with an @", "/from@x?to=slow", hidden,
			slow(hiddenAt)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var log records
				h := &HTTP{Token: ownToken, Log: NewPIPLog(&log), Timeout: 50 * time.Millisecond,
					TimeoutSetting: "AUTHZ_PIP_TIMEOUT", Transport: rt}

				_, _ = sendEval(t, h.Context(context.Background()),
					`nc.http.send({"url": "http://pip.test`+tc.url+`", "pip": "subject.a", "raise_error": false})`)

				if want := (records{tc.followed, tc.want}); !slices.Equal(log, want) {
					t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
				}
			})
		})
	}
}

// A call that [HTTP.Timeout] ends after a deadline of the transport at the
// same origin warns again with its setting: the first warning names none, and
// would otherwise stand for both.
func TestPIPLog_WarnsOfTheSettingAfterATimeoutThatNamesNone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/headers" {
				return nil, fmt.Errorf("timeout awaiting response headers: %w", context.DeadlineExceeded)
			}
			<-r.Context().Done()
			return nil, context.Cause(r.Context())
		})
		var log records
		h := &HTTP{Token: ownToken, Log: NewPIPLog(&log), Timeout: 50 * time.Millisecond,
			TimeoutSetting: "AUTHZ_PIP_TIMEOUT", Transport: rt}
		ctx := h.Context(context.Background())

		for _, path := range []string{"/headers", "/answer"} {
			_, _ = sendEval(t, ctx, `nc.http.send({"url": "http://pip.test`+path+`", "pip": "subject.a", "raise_error": false})`)
		}

		want := records{
			`warn: PIP "subject.a": the call of http://pip.test/headers failed (transport timeout waiting for the response), so the ` +
				`PIP fails until a call of it answers`,
			`warn: PIP "subject.a": the call of http://pip.test/answer failed (no response within 50ms, set by ` +
				`AUTHZ_PIP_TIMEOUT), so the PIP fails until a call of it answers; make the service ` +
				`answer within 50ms, or raise AUTHZ_PIP_TIMEOUT if its calls take longer`,
		}
		if !slices.Equal(log, want) {
			t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
		}
	})
}

// A url nc.http.send refuses, and one the generated module refuses for a
// value put into it, fail their PIP without a call, are counted with the
// outcome url, and warn once for each PIP and kind of reason: two values
// refused for different characters share a warning.
func TestPIPLog_CountsARefusedURLAndWarnsOncePerReason(t *testing.T) {
	var log records
	pipLog := NewPIPLog(&log)
	ctx := WithCalls((&HTTP{Token: ownToken, Log: pipLog}).Context(context.Background()))

	_, _ = sendEval(t, ctx, `nc.http.send({"url": "ftp://g/x", "pip": "subject.a", "raise_error": false})`)
	for _, value := range []string{"a?", "b?", "c#"} {
		NoteRefused(ctx, refusedCall("subject.b", value), "subject.b",
			`the value of ${subject.id} holds "`+value[1:]+`", which a value in a url may not hold`)
	}
	NoteRefused(ctx, refusedCall("subject.b", ""), "subject.b", "the value of ${subject.id} is empty")

	if got, want := FailedPIPs(ctx), []string{"subject.a", "subject.b"}; !slices.Equal(got, want) {
		t.Errorf("FailedPIPs = %q, want %q", got, want)
	}
	for pip, want := range map[string]float64{"subject.a": 1, "subject.b": 4} {
		if got := testutil.ToFloat64(pipLog.calls.WithLabelValues("", pip, "url")); got != want {
			t.Errorf("authz_agent_pip_calls_total{pip=%q, outcome=\"url\"} = %v, want %v", pip, got, want)
		}
	}
	want := records{
		`warn: PIP "subject.a": call not made (the url has the scheme ftp; a call is made over http or https), ` +
			`so the PIP fails`,
		`warn: PIP "subject.b": call not made (the value of ${subject.id} holds "?", which a value in a url may ` +
			`not hold), so the PIP fails`,
		`warn: PIP "subject.b": call not made (the value of ${subject.id} is empty), so the PIP fails`,
	}
	if !slices.Equal(log, want) {
		t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
}

// A url of a PIP that holds an @ and does not parse may hold a password
// that package net/url read as a port, as in http://reader:s3cret/x@host,
// and its error quotes that port. The warning and the error the call
// returns then name the kind of failure alone; a url without an @ keeps the
// part that does not parse.
func TestPIPLog_NamesNoPartOfAURLWithAnAtThatDoesNotParse(t *testing.T) {
	for _, tc := range []struct{ name, url, sent, why string }{
		{"a password read as a port", "http://reader:s3cret/x@host", httpclient.HiddenURL, "the url does not parse"},
		{"a port that does not parse, with no @", "http://g:port/x", httpclient.HiddenURL,
			`the url does not parse: invalid port ":port" after host`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log records
			ctx := WithCalls((&HTTP{Token: ownToken, Log: NewPIPLog(&log)}).Context(context.Background()))

			resp, err := sendEval(t, ctx, `nc.http.send({"url": "`+tc.url+`", "pip": "subject.a", "raise_error": false})`)

			if err != nil {
				t.Fatalf("nc.http.send(%s): %v, want a response", tc.url, err)
			}
			want := records{`warn: PIP "subject.a": call not made (` + tc.why + `), so the PIP fails`}
			if !slices.Equal(log, want) {
				t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
			}
			message := strconv.Quote("nc.http.send GET " + tc.sent + " for PIP subject.a: " + tc.why)
			if got := resp.Get(ast.StringTerm("error")).Get(ast.StringTerm("message")); got.String() != message {
				t.Errorf("error message = %v, want %s", got, message)
			}
		})
	}
}

// PIPLog remembers at most maxWarned keys: the maxWarned-th origin of a
// followed redirect warns, and the next one does not.
func TestPIPLog_WarnsAboutAtMostMaxWarnedOrigins(t *testing.T) {
	var log records
	pipLog := NewPIPLog(&log)
	from := mustURL(t, "http://pip.example/a")

	for i := range maxWarned + 1 {
		to := fmt.Sprintf("http://pip.example:%d/b", 1000+i)
		pipLog.record(source{pip: "subject.a"}, nil, from, httpclient.At{URL: mustURL(t, to), Redirected: true, OriginShown: true})
	}

	if len(log) != maxWarned {
		t.Fatalf("warnings for %d origins = %d, want %d", maxWarned+1, len(log), maxWarned)
	}
	if last, want := log[len(log)-1], fmt.Sprintf("http://pip.example:%d,", 1000+maxWarned-1); !strings.Contains(last, want) {
		t.Errorf("the last warning is %q, want one naming %s, the %dth origin", last, want, maxWarned)
	}
}

// followed is the warning of a followed redirect of the call of PIP
// subject.a from the url from to a url on the origin to.
func followed(from, to string) string {
	return `warn: PIP "subject.a": ` + from + ` redirects to a url on ` + to + `, and the agent follows it; set the ` +
		`url of the PIP to the final Location that a call of ` + from + ` gets with the PIP's configured HTTP method, ` +
		`the agent's token and the same query and body`
}

// records holds each record written to it, prefixed by its level.
type records []string

func (w *records) Infof(format string, args ...any) {
	*w = append(*w, "info: "+fmt.Sprintf(format, args...))
}
func (w *records) Warnf(format string, args ...any) {
	*w = append(*w, "warn: "+fmt.Sprintf(format, args...))
}

// PIPLog counts every redirect by PIP and outcome, and warns once for
// each pair of a PIP and the origin of a Location, whatever its path and
// query. The warning of a refused redirect names the url that answered with
// it, here the one a followed redirect reached, shown by its origin, not
// the url of the PIP.
func TestPIPLog_CountsEachRedirectAndWarnsOncePerOrigin(t *testing.T) {
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/from":
			redirecting(http.StatusFound, "/to?"+r.URL.RawQuery)(w, r)
		case "/from/u2":
			redirecting(http.StatusFound, "/to/u2")(w, r)
		case "/start":
			redirecting(http.StatusFound, "/away")(w, r)
		case "/away":
			redirecting(http.StatusFound, strings.Replace("http://"+r.Host, "127.0.0.1", "localhost", 1)+"/to")(w, r)
		default:
			_, _ = w.Write([]byte(`1`))
		}
	})
	var log records
	pipLog := NewPIPLog(&log)
	ctx := (&HTTP{Token: ownToken, Log: pipLog}).Context(context.Background())

	for _, path := range []string{"/from?u=1", "/from?u=2", "/from/u2", "/start", "/away"} {
		_, _ = sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+path+`", "pip": "subject.a", "raise_error": false})`)
	}

	for outcome, want := range map[string]float64{"followed": 4, "another_host": 2} {
		if got := testutil.ToFloat64(pipLog.redirects.WithLabelValues("", "subject.a", outcome)); got != want {
			t.Errorf("authz_agent_pip_redirects_total{pip=\"subject.a\", outcome=%q} = %v, want %v", outcome, got, want)
		}
	}
	away := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	want := records{
		followed(srv.URL+"/from", srv.URL),
		`warn: PIP "subject.a": the redirect target on ` + srv.URL + ` (from ` + srv.URL + `/start) answered 302 with a redirect to ` + away + `, and the agent ` +
			`does not follow it (another host), so the PIP fails; set the url of the PIP to the address that answers`,
	}
	if !slices.Equal(log, want) {
		t.Errorf("warnings =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
}

// The warnings of a redirect hide each url that holds an @ outside its user
// information, as httpclient.ShownURL does, the url of the PIP included.
func TestPIPLog_HidesTheURLsOfARedirectThatHoldAnAtOutsideTheirUserInfo(t *testing.T) {
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a@b":
			redirecting(http.StatusFound, "/c@d")(w, r)
		case "/plain":
			redirecting(http.StatusFound, strings.Replace("http://"+r.Host, "127.0.0.1", "localhost", 1)+"/e@f")(w, r)
		default:
			_, _ = w.Write([]byte(`1`))
		}
	})
	var log records
	ctx := (&HTTP{Token: ownToken, Log: NewPIPLog(&log)}).Context(context.Background())

	for _, path := range []string{"/a@b", "/plain"} {
		_, _ = sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+path+`", "pip": "subject.a", "raise_error": false})`)
	}

	want := records{
		followed(httpclient.HiddenURL, httpclient.HiddenURL),
		`warn: PIP "subject.a": ` + srv.URL + `/plain answered 302 with a redirect to ` + httpclient.HiddenURL +
			`, and the agent does not follow it (another host), so the PIP fails; set the url of the PIP to the address ` +
			`that answers`,
	}
	if !slices.Equal(log, want) {
		t.Errorf("warnings =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
}

// TestReadAnswer_ClassifiesEachResponse: each response of nc.http.send, and
// each a mock may give in its place, reads as a value, an empty body, or a
// failure.
func TestReadAnswer_ClassifiesEachResponse(t *testing.T) {
	for _, c := range []struct {
		name, resp string
		want       string
	}{
		{"a JSON body", `{"status_code": 200, "raw_body": "[\"a\"]"}`, `value ["a"]`},
		{"a body of zero bytes", `{"status_code": 200, "raw_body": ""}`, "empty"},
		{"a 204", `{"status_code": 204, "raw_body": ""}`, "failed"},
		{"a 203 with a body", `{"status_code": 203, "raw_body": "[\"a\"]"}`, "failed"},
		{"a body that is not JSON", `{"status_code": 200, "raw_body": "<html>"}`, "failed"},
		{"a body of white space", `{"status_code": 200, "raw_body": " "}`, "failed"},
		{"a raw_body that is not a string", `{"status_code": 200, "raw_body": 1}`, "failed"},
		{"a status not read", `{"status_code": 404, "raw_body": "[1]"}`, "failed"},
		{"an error", `{"status_code": 0, "error": {"code": "eval_http_send_network_error"}}`, "failed"},
		{"no status", `{"raw_body": "[1]"}`, "failed"},
		{"a mock's body", `{"status_code": 200, "body": ["a"]}`, `value ["a"]`},
		{"a mock without a body", `{"status_code": 200}`, "empty"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ans, err := ReadAnswer(rego.BuiltinContext{}, ast.MustParseTerm(c.resp))
			if err != nil {
				t.Fatalf("ReadAnswer(%s): %v", c.resp, err)
			}
			got := "value " + ast.NewTerm(ast.MustInterfaceToValue(ans.Body)).String()
			switch {
			case ans.Failed:
				got = "failed"
			case ans.Empty:
				got = "empty"
			}
			if got != c.want {
				t.Errorf("ReadAnswer(%s) = %s, want %s", c.resp, got, c.want)
			}
		})
	}
}

// TestHTTPSend_CarriesTheRequestID: a call carries the decision request's id
// in X-Request-Id, and no such header without one.
func TestHTTPSend_CarriesTheRequestID(t *testing.T) {
	for _, c := range []struct{ name, id string }{
		{"with an id", "req-7"},
		{"without an id", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Values("X-Request-Id")
				_, _ = w.Write([]byte(`[]`))
			})
			ctx := WithRequestID((&HTTP{Token: ownToken}).Context(context.Background()), c.id)
			if _, err := sendEval(t, ctx, `nc.http.send({"method": "get", "url": "`+srv.URL+`"})`); err != nil {
				t.Fatal(err)
			}
			var want []string
			if c.id != "" {
				want = []string{c.id}
			}
			if strings.Join(got, ",") != strings.Join(want, ",") || len(got) != len(want) {
				t.Errorf("X-Request-Id = %q, want %q", got, want)
			}
		})
	}
}

func TestHTTPSend_ForwardsTheIncomingTokenOnlyWhereTheRequestAsks(t *testing.T) {
	const token = "Bearer eyJ.user.jwt"
	for _, c := range []struct{ name, members, want string }{
		{"asked", `, "forward_incoming_token": true`, token},
		{"asked, over a header of the request", `, "forward_incoming_token": true, "headers": {"incoming-token": "x"}`, token},
		{"not asked", ``, ""},
		{"refused", `, "forward_incoming_token": false`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got string
			srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
				got = strings.Join(r.Header.Values("Incoming-Token"), ",")
				_, _ = w.Write([]byte(`[]`))
			})
			ctx := WithIncomingToken((&HTTP{Token: ownToken}).Context(t.Context()), token)
			if _, err := sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+`"`+c.members+`})`); err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("Incoming-Token at the PIP = %q, want %q", got, c.want)
			}
		})
	}
}

// Two calls that differ only in the forwarded token may get different answers.
func TestHTTPSend_AForwardingCallSharesNoAnswerWithOneThatDoesNotForward(t *testing.T) {
	srv, calls := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "%q", r.Header.Get("Incoming-Token"))
	})
	ctx := WithIncomingToken(WithCalls((&HTTP{Token: ownToken}).Context(t.Context())), "user")
	plain := `nc.http.send({"url": "` + srv.URL + `"}).raw_body`
	forwarding := `nc.http.send({"url": "` + srv.URL + `", "forward_incoming_token": true}).raw_body`
	for range 2 {
		resp, err := sendEval(t, ctx, `[`+plain+`, `+forwarding+`]`)
		if err != nil {
			t.Fatal(err)
		}
		if want := ast.MustParseTerm(`["\"\"", "\"user\""]`); !resp.Equal(want) {
			t.Errorf("answers without and with the token = %v, want %v", resp, want)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("requests at the PIP for two evaluations of both calls = %d, want 2", got)
	}
}

func TestHTTPSend_AForwardingCallWithoutATokenInItsContextIsNotMade(t *testing.T) {
	srv, calls := pipServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`[]`)) })
	ctx := WithIncomingToken(WithCalls((&HTTP{Token: ownToken}).Context(t.Context())), "")
	_, err := Send(ctx, ast.MustParseTerm(`{"url": "`+srv.URL+`", "pip": "subject.a", "raise_error": false, "forward_incoming_token": true}`))
	if want := "nc.http.send: the request forwards Incoming-Token, and its context holds none"; err == nil || err.Error() != want {
		t.Errorf("Send() error = %v, want %s", err, want)
	}
	if got := calls.Load(); got != 0 {
		t.Errorf("requests at the PIP = %d, want 0", got)
	}
	if got, want := FailedPIPs(ctx), []string{"subject.a"}; !slices.Equal(got, want) {
		t.Errorf("FailedPIPs() = %q, want %q", got, want)
	}
}

// A redirect whose Location does not parse fails the call with a warning
// that names the status and none of the Location.
func TestPIPLog_WarnsAboutARedirectWhoseLocationDoesNotParseWithoutQuotingIt(t *testing.T) {
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://u:secret@pip/%zz?credential=private")
		w.WriteHeader(http.StatusFound)
	})
	var log records
	ctx := WithCalls((&HTTP{Token: ownToken, Log: NewPIPLog(&log)}).Context(context.Background()))

	_, _ = sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+`/a", "pip": "subject.a", "raise_error": false})`)

	want := `warn: PIP "subject.a": the call of ` + srv.URL + `/a failed (answered 302 with a Location that does not ` +
		`parse), so the PIP fails until a call of it answers`
	if len(log) != 1 || log[0] != want {
		t.Fatalf("records = %q, want [%q]", log, want)
	}
	for _, leak := range []string{"secret", "credential", "%zz"} {
		if strings.Contains(log[0], leak) {
			t.Errorf("warning %q holds %q", log[0], leak)
		}
	}
}

// A warning about a call that failed after a redirect names the origin of
// the Location that failed, and the url of the PIP the redirect started
// from.
func TestPIPLog_WarnsAboutATransportFailureAtTheRedirectTarget(t *testing.T) {
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/from" {
			redirecting(http.StatusFound, "/to")(w, r)
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	})
	var log records
	ctx := WithCalls((&HTTP{Token: ownToken, Log: NewPIPLog(&log)}).Context(context.Background()))

	_, _ = sendEval(t, ctx, `nc.http.send({"url": "`+srv.URL+`/from", "pip": "subject.a", "raise_error": false})`)

	if want := "the call of the redirect target on " + srv.URL + " (from " + srv.URL + "/from) failed"; len(log) != 2 || !strings.Contains(log[1], want) {
		t.Errorf("records = %q, want the warning of the followed redirect and one that holds %q", log, want)
	}
}

// A call whose own query ends first, cancelled or past the query's
// deadline, while it waits for the answer or reads its body, ends in no
// outcome: it is not counted, warns of nothing, names no failed PIP, and a
// later call that succeeds reports no recovery. A call that ended on its
// own keeps its outcome though its query ends before the outcome is
// recorded: the call's own timeout, and a transport error.
func TestPIPLog_ACallItsQueryAbandonsHasNoOutcome(t *testing.T) {
	const (
		waits    = "waits"  // for the answer until the call's context ends
		reads    = "reads"  // the body until the call's context ends
		times    = "times"  // out on its own, then the query is cancelled
		breaks   = "breaks" // with a transport error after the query is cancelled
		stalls   = "stalls" // past a timeout of its transport after the query is cancelled
		ownLimit = 50 * time.Millisecond
	)
	for _, tc := range []struct {
		name     string
		call     string
		deadline bool // the query has a deadline before the call's timeout
		cancel   bool // the query is cancelled once the call is under way
		want     string
	}{
		{"a query cancelled while the call waits for the answer", waits, false, true, ""},
		{"a query cancelled while the call reads the body", reads, false, true, ""},
		{"a query past its deadline while the call waits for the answer", waits, true, false, ""},
		{"a query past its deadline while the call reads the body", reads, true, false, ""},
		{"the call's own timeout", waits, false, false, "timeout"},
		{"the call's own timeout, then the query is cancelled", times, false, false, "timeout"},
		{"a transport error, then the query is cancelled", breaks, false, false, "transport"},
		{"a timeout of the transport, then the query is cancelled", stalls, false, false, "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var cancelQuery context.CancelFunc
				rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == "/ok" {
						return answer(r, `1`), nil
					}
					switch tc.call {
					case reads:
						return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
							Body: stallingBody{r.Context()}}, nil
					case times:
						<-r.Context().Done()
						cancelQuery()
						return nil, context.Cause(r.Context())
					case breaks:
						cancelQuery()
						return nil, errors.New("connection refused")
					case stalls:
						cancelQuery()
						// as net/http's ResponseHeaderTimeout reports it
						return nil, fmt.Errorf("timeout awaiting response headers: %w", context.DeadlineExceeded)
					}
					<-r.Context().Done()
					return nil, context.Cause(r.Context())
				})
				var log records
				pipLog := NewPIPLog(&log)
				pipLog.now = func() time.Time { return time.Unix(0, 0).Add(recordInterval) }
				timeout := 10 * time.Second
				if tc.want == "timeout" {
					timeout = ownLimit
				}
				h := &HTTP{Token: ownToken, Timeout: timeout, Log: pipLog, Transport: rt}
				ctx := WithCalls(h.Context(context.Background()))
				query, cancel := context.WithCancel(ctx)
				if tc.deadline {
					query, cancel = context.WithTimeout(ctx, ownLimit)
				}
				defer cancel()
				cancelQuery = cancel

				done := make(chan struct{})
				go func() {
					defer close(done)
					_ = cancellableEval(query, `nc.http.send({"url": "http://pip.test/x", "pip": "subject.a", "raise_error": false})`)
				}()
				if tc.cancel {
					synctest.Wait()
					cancel()
				}
				<-done
				_, _ = sendEval(t, h.Context(context.Background()), `nc.http.send({"url": "http://pip.test/ok", "pip": "subject.a"})`)

				for _, outcome := range []string{"ok", "status", "body", "timeout", "transport", "too_big", "url"} {
					var want float64
					if outcome == "ok" || outcome == tc.want {
						want = 1
					}
					if got := testutil.ToFloat64(pipLog.calls.WithLabelValues("", "subject.a", outcome)); got != want {
						t.Errorf("authz_agent_pip_calls_total{pip=\"subject.a\", outcome=%q} = %v, want %v", outcome, got, want)
					}
				}
				warns := 0
				for _, r := range log {
					if strings.HasPrefix(r, "warn: ") {
						warns++
					}
				}
				wantWarns := 0
				if tc.want != "" {
					wantWarns = 1
				}
				if warns != wantWarns || len(log) != 2*wantWarns {
					t.Errorf("records =\n%s\nwant %d warning(s) and, after the call that succeeds, as many recoveries",
						strings.Join(log, "\n"), wantWarns)
				}
				if got := FailedPIPs(ctx); len(got) != wantWarns {
					t.Errorf("FailedPIPs = %q, want %d PIP(s)", got, wantWarns)
				}
			})
		})
	}
}

// A call answered 200 decodes its body into a value once to read whether it
// failed: the cache of the calls notes a failed PIP from that reading.
func TestHTTPSend_DecodesTheBodyOfAnAnswerOnce(t *testing.T) {
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			_, _ = w.Write([]byte(`<html>`))
			return
		}
		_, _ = w.Write([]byte(`[{"id": "perm-1"}, {"id": "perm-2"}]`))
	})
	var decodes atomic.Int32
	decode := decodeBody
	decodeBody = func(raw []byte) (jsonvalue.Value, error) {
		decodes.Add(1)
		return decode(raw)
	}
	t.Cleanup(func() { decodeBody = decode })
	ctx := WithCalls((&HTTP{Token: ownToken}).Context(context.Background()))

	for _, path := range []string{"/ok", "/bad"} {
		decodes.Store(0)
		resp, err := Send(ctx, ast.MustParseTerm(`{"url": "`+srv.URL+path+`", "pip": "subject.a", "raise_error": false}`))
		if err != nil {
			t.Fatalf("Send %s: %v", path, err)
		}
		// three records of a check, or three items of a bulk request,
		// read the one answer
		for range 3 {
			if _, err := ReadAnswer(rego.BuiltinContext{Context: ctx}, resp); err != nil {
				t.Fatalf("ReadAnswer %s: %v", path, err)
			}
		}
		if n := decodes.Load(); n != 1 {
			t.Errorf("decodes of the body answered at %s, sent once and read three times = %d, want 1", path, n)
		}
	}
	if got := FailedPIPs(ctx); !slices.Equal(got, []string{"subject.a"}) {
		t.Errorf("FailedPIPs = %q, want [subject.a]: the body at /bad is not JSON", got)
	}
}

// The answer is cut short, so the decode fails and returns most of its
// reservation.
func TestRemainingAnswerBudget_HasNoBoundWhileABodyDecodes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		decoding := make(chan struct{})
		decode := decodeBody
		decodeBody = func(raw []byte) (jsonvalue.Value, error) {
			<-decoding
			return decode(raw)
		}
		t.Cleanup(func() { decodeBody = decode })
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) { return answer(r, `["a","b"`), nil })
		h := &HTTP{Token: ownToken, Transport: rt, Log: NewPIPLog(discard{})}
		ctx := WithCalls(h.Context(context.Background()))
		done := make(chan struct{})
		go func() {
			defer close(done)
			q := ast.MustParseTerm(`{"url": "http://pip.test/a", "pip": "subject.a", "raise_error": false}`)
			if _, err := Send(ctx, q); err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		during, bounded := RemainingAnswerBudget(ctx)
		if bounded {
			t.Errorf("RemainingAnswerBudget during a decode = %d, true, want no bound", during)
		}
		close(decoding)
		<-done
		if after, bounded := RemainingAnswerBudget(ctx); !bounded || after <= during {
			t.Errorf("RemainingAnswerBudget after a failed decode = %d, %t, want a bound over %d", after, bounded, during)
		}
	})
}

// A record read after its query ended, such as that of a call the query
// abandoned, names no failed PIP; one read before names its PIP. A refused
// call is no call its query abandons, and names its PIP whenever it is read.
func TestNoteFailed_NamesNoPIPAfterItsQueryEnded(t *testing.T) {
	ctx := WithCalls(context.Background())
	query, cancel := context.WithCancel(ctx)
	NoteFailed(query, "subject.a")
	cancel()
	NoteFailed(query, "subject.b")
	NoteRefused(query, refusedCall("subject.c", "bad?"), "subject.c", "a refused value")
	if got := FailedPIPs(ctx); !slices.Equal(got, []string{"subject.a", "subject.c"}) {
		t.Errorf("FailedPIPs = %q, want [subject.a subject.c]: subject.b was noted after its query was cancelled, "+
			"and subject.c, refused, is named whenever it is read", got)
	}
}

// CallDigest tells calls apart by each of their parts, not by the text
// the parts make together.
func TestCallDigest_TellsCallsApartByEachPart(t *testing.T) {
	for _, tc := range []struct {
		name string
		a, b []string
	}{
		{"another value", []string{`"bad?"`, "null"}, []string{`"other?"`, "null"}},
		{"another body", []string{`"bad?"`, `{"a":1}`}, []string{`"bad?"`, `{"a":2}`}},
		{"the same text split elsewhere", []string{`"ab"`, "null"}, []string{`"a`, `b"null`}},
	} {
		if CallDigest(tc.a...) == CallDigest(tc.b...) {
			t.Errorf("%s: CallDigest(%q) = CallDigest(%q)", tc.name, tc.a, tc.b)
		}
	}
	if a, b := CallDigest(`"bad?"`, "null"), CallDigest(`"bad?"`, "null"); a != b {
		t.Errorf("CallDigest of one call = %s, then %s", a, b)
	}
}

// refusedCall is the q of a call of pip refused for value put into its
// url, with no body, in the shape the generated module passes to
// NoteRefused: state, pip, why, and the CallDigest of the value and the
// body.
func refusedCall(pip, value string) *ast.Term {
	return ast.ObjectTerm(
		ast.Item(ast.StringTerm("state"), ast.StringTerm("ERROR")),
		ast.Item(ast.StringTerm("pip"), ast.StringTerm(pip)),
		ast.Item(ast.StringTerm("why"), ast.StringTerm("a refused value")),
		ast.Item(ast.StringTerm("call"), ast.StringTerm(CallDigest(strconv.Quote(value), "null"))))
}

// A refused call is counted once per decision request however many items
// of a bulk request and records of one check note it, as a call made is;
// each still names its PIP failed, and the next decision request counts it
// again.
func TestPIPLog_CountsARefusedCallOncePerDecisionRequest(t *testing.T) {
	pipLog := NewPIPLog(nil)
	h := &HTTP{Token: ownToken, Log: pipLog}
	why := `the value of ${subject.id} holds "?", which a value in a url may not hold`
	for request, want := range []float64{2, 4} {
		ctx := WithCalls(h.Context(context.Background()))
		for range 5 {
			NoteRefused(ctx, refusedCall("subject.b", "bad?"), "subject.b", why)
		}
		NoteRefused(ctx, refusedCall("subject.b", "other?"), "subject.b", why)

		if got := FailedPIPs(ctx); !slices.Equal(got, []string{"subject.b"}) {
			t.Errorf("decision request %d: FailedPIPs = %q, want [subject.b]", request+1, got)
		}
		if got := testutil.ToFloat64(pipLog.calls.WithLabelValues("", "subject.b", "url")); got != want {
			t.Errorf("after decision request %d: authz_agent_pip_calls_total{pip=\"subject.b\", outcome=\"url\"} = %v, want %v",
				request+1, got, want)
		}
	}
}

// Beside a url the warning hides, the cause of a transport failure names
// its kind alone, in the warning and in the error the call returns, since
// the text of a DNS or dial error names the host and the port, which
// url.Parse read from what may be a password, as in
// http://reader:123/x@host. Beside a url it shows, the cause is kept whole.
func TestPIPLog_NamesTheKindOfATransportFailureAloneBesideAHiddenURL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	_, port, _ := net.SplitHostPort(closed)
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Hostname() == "127.0.0.1":
			return http.DefaultTransport.RoundTrip(r)
		case strings.HasPrefix(r.URL.Path, "/r"):
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/next"}},
				Body: http.NoBody, Request: r}, nil
		case strings.HasPrefix(r.URL.Path, "/body"):
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
				Body: io.NopCloser(iotest.ErrReader(&net.OpError{Op: "read", Net: "tcp",
					Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 123}, Err: syscall.ECONNRESET}))}, nil
		case strings.HasPrefix(r.URL.Path, "/odd"):
			return nil, oddError{r.URL.Host}
		}
		return nil, &net.DNSError{Err: "no such host", Name: r.URL.Hostname(), IsNotFound: true}
	})
	failed := func(at, cause string) string {
		return `warn: PIP "subject.a": the call of ` + at + ` failed (` + cause + `), so the PIP fails until a call of ` +
			`it answers`
	}
	hidden := httpclient.HiddenURL
	for _, tc := range []struct {
		name, url string
		sent      string // the url the returned error names
		cause     string
		redirect  string // the warning of a followed redirect, if any
		at        string // the url the warning of the failure names
	}{
		{"a DNS error at a url with an @ in its path", "http://reader:123/x@host", hidden,
			"the host name did not resolve", "", hidden},
		{"a refused connection at a url with an @ in its path", "http://127.0.0.1:" + port + "/x@host", hidden,
			"connection refused", "", hidden},
		{"a DNS error at a url a redirect made after a url with an @", "http://reader:123/r@host", hidden,
			"the host name did not resolve", followed(hidden, hidden), "the redirect target on " + hidden + " (from " + hidden + ")"},
		{"a read of the answer at a url with an @ that breaks off", "http://reader:123/body@host", hidden,
			"read the response: connection reset by peer", "", hidden},
		{"an error of a type the agent does not know at a url with an @", "http://reader:123/odd@host", hidden,
			"the request failed (regobuiltins.oddError)", "", hidden},
		{"a DNS error at a url that is shown", "http://pip.test/plain", "http://pip.test/plain",
			"lookup pip.test: no such host", "", "http://pip.test/plain"},
		{"a refused connection at a url that is shown", "http://" + closed + "/plain", "http://" + closed + "/plain",
			"dial tcp " + closed + ": connect: connection refused", "", "http://" + closed + "/plain"},
		{"an error of a type the agent does not know at a url that is shown", "http://pip.test/odd",
			"http://pip.test/odd", "odd failure at pip.test", "", "http://pip.test/odd"},
		{"a DNS error at a url a redirect made that is shown", "http://pip.test/r", "http://pip.test/r",
			"lookup pip.test: no such host", followed("http://pip.test/r", "http://pip.test"),
			"the redirect target on http://pip.test (from http://pip.test/r)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log records
			h := &HTTP{Token: ownToken, Log: NewPIPLog(&log), Transport: rt}

			resp, err := sendEval(t, WithCalls(h.Context(context.Background())),
				`nc.http.send({"url": "`+tc.url+`", "pip": "subject.a", "raise_error": false})`)

			if err != nil {
				t.Fatalf("nc.http.send(%s): %v, want a response", tc.url, err)
			}
			want := records{failed(tc.at, tc.cause)}
			if tc.redirect != "" {
				want = records{tc.redirect, want[0]}
			}
			if !slices.Equal(log, want) {
				t.Errorf("records =\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
			}
			message := `"nc.http.send GET ` + tc.sent + ` for PIP subject.a: ` + tc.cause + `"`
			if got := resp.Get(ast.StringTerm("error")).Get(ast.StringTerm("message")); got.String() != message {
				t.Errorf("error message = %v, want %s", got, message)
			}
		})
	}
}

// oddError is a transport error of a type the agent does not know, whose
// text names the host.
type oddError struct{ host string }

func (e oddError) Error() string { return "odd failure at " + e.host }

// sendAt is Send of a call of pip at url under ctx, with raise_error false.
func sendAt(t *testing.T, ctx context.Context, url, pip string) *ast.Term {
	t.Helper()
	resp, err := Send(ctx, ast.MustParseTerm(`{"url": "`+url+`", "pip": "`+pip+`", "raise_error": false}`))
	if err != nil {
		t.Fatalf("Send %s: %v", url, err)
	}
	return resp
}

// A body equal to one a call of another url got before under the same
// cache counts once and is not decoded again, whatever PIP called: of two
// calls that get the same body, which takes over half of what earlier
// answers left of maxRequestDecoded, both are answers, where a body that
// differs in one byte fails with too_big. Each call records its own
// outcome, so a broken body that two PIPs get warns of each.
func TestHTTPSend_CountsABodyEqualToAKeptOneOnce(t *testing.T) {
	half := "[" + strings.Repeat("[],", (maxResponseBody-4)/3) + "[]]"
	cost := decodedCost([]byte(half))
	bodies := map[string]string{"/a": half, "/b": half, "/c": strings.Replace(half, "[]]", "[0]]", 1),
		"/bad1": "<html>", "/bad2": "<html>"}
	srv, _ := pipServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(bodies[r.URL.Path]))
	})
	var decodes atomic.Int32
	decode := decodeBody
	decodeBody = func(raw []byte) (jsonvalue.Value, error) {
		decodes.Add(1)
		return decode(raw)
	}
	t.Cleanup(func() { decodeBody = decode })
	var log records
	h := &HTTP{Token: ownToken, Log: NewPIPLog(&log)}

	ctx := WithCalls(h.Context(context.Background()))
	// earlier answers leave one and a half bodies of the budget
	if !Charge(ctx, maxRequestDecoded-cost-cost/2) {
		t.Fatalf("Charge of the earlier answers refused")
	}
	for _, path := range []string{"/a", "/b"} {
		if code := sendAt(t, ctx, srv.URL+path, "subject"+strings.ReplaceAll(path, "/", ".")).Get(ast.StringTerm("status_code")); code == nil || code.String() != "200" {
			t.Errorf("call of %s after an equal body: status %v, want 200", path, code)
		}
	}
	if n := decodes.Load(); n != 1 {
		t.Errorf("decodings of two equal bodies = %d, want 1", n)
	}
	if e := sendAt(t, ctx, srv.URL+"/c", "subject.c").Get(ast.StringTerm("error")); e == nil ||
		!strings.Contains(e.String(), "would take over 128 MiB") {
		t.Errorf("call of /c, whose body differs in one byte: error %v, want too_big", e)
	}

	log = nil
	ctx = WithCalls(h.Context(context.Background()))
	sendAt(t, ctx, srv.URL+"/bad1", "subject.bad1")
	sendAt(t, ctx, srv.URL+"/bad2", "subject.bad2")
	for _, pip := range []string{"subject.bad1", "subject.bad2"} {
		if !slices.ContainsFunc(log, func(r string) bool { return strings.HasPrefix(r, `warn: PIP "`+pip+`"`) }) {
			t.Errorf("records =\n%s\nwant a warning of %s", strings.Join(log, "\n"), pip)
		}
	}
	if got := FailedPIPs(ctx); !slices.Equal(got, []string{"subject.bad1", "subject.bad2"}) {
		t.Errorf("FailedPIPs = %q, want both PIPs that got the broken body", got)
	}
}

// Two calls of distinct urls that get equal bodies while one of them is
// decoding share that decoding: the body is decoded once and counted once,
// so a body over half of what earlier answers left of maxRequestDecoded
// answers both calls. Both responses hold one string and each call records
// its own outcome. A body that does not decode counts as its length.
func TestHTTPSend_DecodesEqualBodiesInFlightOnce(t *testing.T) {
	dense := "[" + strings.Repeat("[],", (maxResponseBody-4)/3) + "[]"
	for _, tc := range []struct {
		name, body, outcome string
	}{
		{"a body that decodes", dense + "]", outcomeOK},
		{"a body that does not decode", dense, outcomeBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cost := decodedCost([]byte(tc.body))
			// earlier answers leave one and a half bodies of the budget
			earlier := maxRequestDecoded - cost - cost/2
			want := earlier + cost
			if tc.outcome == outcomeBody {
				want = earlier + len(tc.body)
			}
			synctest.Test(t, func(t *testing.T) {
				send := make(chan struct{})
				rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					<-send
					return answer(r, tc.body), nil
				})
				var decodes atomic.Int32
				decoding := make(chan struct{})
				decode := decodeBody
				decodeBody = func(raw []byte) (jsonvalue.Value, error) {
					decodes.Add(1)
					<-decoding
					return decode(raw)
				}
				t.Cleanup(func() { decodeBody = decode })
				// both calls record at once, so through a logger that
				// discards; the counters show each outcome
				pipLog := NewPIPLog(discard{})
				ctx := WithCalls((&HTTP{Token: ownToken, Transport: rt, Log: pipLog}).Context(context.Background()))
				if !Charge(ctx, earlier) {
					t.Fatalf("Charge of the earlier answers refused")
				}

				pips := []string{"subject.a", "subject.b"}
				resps := make([]*ast.Term, len(pips))
				done := make(chan struct{})
				for i, pip := range pips {
					go func() {
						defer func() { done <- struct{}{} }()
						resp, err := Send(ctx, ast.MustParseTerm(`{"url": "http://pip.test/`+pip+`", "pip": "`+pip+
							`", "raise_error": false}`))
						if err != nil {
							t.Errorf("Send %s: %v", pip, err)
						}
						resps[i] = resp
					}()
				}
				synctest.Wait() // both calls are in the transport
				close(send)
				synctest.Wait() // one call decodes the body, the other waits for it
				close(decoding)
				for range pips {
					<-done
				}

				if n := decodes.Load(); n != 1 {
					t.Errorf("decodings of the body = %d, want 1", n)
				}
				if c := ctx.Value(callsKey{}).(*calls); c.decoded != want {
					t.Errorf("budget taken = %d, want %d, the earlier answers and the cost of one body", c.decoded, want)
				}
				var texts []string
				for i, resp := range resps {
					if resp == nil || resp.Get(ast.StringTerm("raw_body")) == nil {
						t.Errorf("call of %s: %v, want status 200 and a raw_body", pips[i], resp)
						continue
					}
					raw, _ := resp.Get(ast.StringTerm("raw_body")).Value.(ast.String)
					if code := resp.Get(ast.StringTerm("status_code")); code == nil || code.String() != "200" {
						t.Errorf("call of %s: status %v, want 200", pips[i], code)
					}
					texts = append(texts, string(raw))
				}
				if len(texts) == 2 && (texts[0] != tc.body || unsafe.StringData(texts[0]) != unsafe.StringData(texts[1])) {
					t.Errorf("raw_body of the calls at %p and %p, want the body in one string",
						unsafe.StringData(texts[0]), unsafe.StringData(texts[1]))
				}
				for _, pip := range pips {
					if got := testutil.ToFloat64(pipLog.calls.WithLabelValues("", pip, tc.outcome)); got != 1 {
						t.Errorf(`authz_agent_pip_calls_total{pip=%q, outcome=%q} = %v, want 1`, pip, tc.outcome, got)
					}
				}
			})
		})
	}
}

// discard is a logger that writes nothing, from any goroutine.
type discard struct{}

func (discard) Infof(string, ...any) {}
func (discard) Warnf(string, ...any) {}

// TestHTTPSend_AWaitForTheDecodingOfAnEqualBodyEndsWithItsQuery checks that a
// call waiting for another call to decode an equal body returns as soon as
// its own query ends, with no outcome, while the other call goes on and
// keeps its answer.
func TestHTTPSend_AWaitForTheDecodingOfAnEqualBodyEndsWithItsQuery(t *testing.T) {
	const body = `{"a": 1}`
	synctest.Test(t, func(t *testing.T) {
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return answer(r, body), nil
		})
		var decodes atomic.Int32
		decoding := make(chan struct{})
		release := sync.OnceFunc(func() { close(decoding) })
		decode := decodeBody
		decodeBody = func(raw []byte) (jsonvalue.Value, error) {
			decodes.Add(1)
			<-decoding
			return decode(raw)
		}
		// the leader leaves the hook before the bubble ends, whatever fails
		t.Cleanup(func() { release(); decodeBody = decode })
		pipLog := NewPIPLog(discard{})
		ctx := WithCalls((&HTTP{Token: ownToken, Transport: rt, Log: pipLog}).Context(context.Background()))

		var leader *ast.Term
		var leaderErr error
		leaderDone := make(chan struct{})
		go func() {
			defer close(leaderDone)
			leader, leaderErr = Send(ctx, ast.MustParseTerm(`{"url": "http://pip.test/a", "pip": "subject.a"}`))
		}()
		synctest.Wait() // the leader decodes the body
		if n := decodes.Load(); n != 1 {
			t.Fatalf("decodings started = %d, want 1, the leader's", n)
		}

		query, cancel := context.WithCancel(ctx)
		defer cancel()
		var followerErr error
		followerDone := make(chan struct{})
		go func() {
			defer close(followerDone)
			_, followerErr = Send(query, ast.MustParseTerm(`{"url": "http://pip.test/b", "pip": "subject.b"}`))
		}()
		synctest.Wait() // the follower waits for the leader's decoding
		cancel()
		synctest.Wait()
		select {
		case <-followerDone:
		default:
			t.Fatal("the call whose query ended still waits for the decoding of another call")
		}
		if followerErr == nil || !strings.Contains(followerErr.Error(), "the query ended first") {
			t.Errorf("error of the call whose query ended = %v, want one saying the query ended first", followerErr)
		}
		select {
		case <-leaderDone:
			t.Fatal("the leader returned before its decoding was released")
		default:
		}

		release()
		<-leaderDone
		if leaderErr != nil || leader == nil || leader.Get(ast.StringTerm("status_code")).String() != "200" {
			t.Errorf("call of subject.a = %v, %v, want status 200", leader, leaderErr)
		}
		if n := decodes.Load(); n != 1 {
			t.Errorf("decodings = %d, want 1", n)
		}
		for _, outcome := range []string{"ok", "status", "body", "too_big", "url", "timeout", "transport", "redirect", "no_token"} {
			if got := testutil.ToFloat64(pipLog.calls.WithLabelValues("", "subject.b", outcome)); got != 0 {
				t.Errorf(`authz_agent_pip_calls_total{pip="subject.b", outcome=%q} = %v, want 0`, outcome, got)
			}
		}
		if got := testutil.ToFloat64(pipLog.calls.WithLabelValues("", "subject.a", outcomeOK)); got != 1 {
			t.Errorf(`authz_agent_pip_calls_total{pip="subject.a", outcome="ok"} = %v, want 1`, got)
		}
		if failed := FailedPIPs(ctx); slices.Contains(failed, "subject.b") {
			t.Errorf("FailedPIPs = %v, want no subject.b, whose query ended", failed)
		}
	})
}

// Under the cache of a decision request, CallKey names two requests with equal
// members by one key, whatever the order of the members, and requests that
// differ in one member by two. The cache keeps the key of each request object,
// so a request the items of a bulk request share is written out once. Without
// a cache the key is the text of the request.
func TestCallKeyNamesEqualRequestsByOneKeyAndKeepsItForTheObject(t *testing.T) {
	ctx := WithCalls(context.Background())
	q := ast.MustParseTerm(`{"url": "http://g/a", "pip": "subject.g", "body": {"roles": ["r1", "r2"]}}`)
	same := ast.MustParseTerm(`{"body": {"roles": ["r1", "r2"]}, "pip": "subject.g", "url": "http://g/a"}`)
	other := ast.MustParseTerm(`{"url": "http://g/a", "pip": "subject.g", "body": {"roles": ["r1", "r3"]}}`)
	if k, s := CallKey(ctx, q), CallKey(ctx, same); k != s {
		t.Errorf("CallKey of equal requests = %q and %q, want one key", k, s)
	}
	if k, o := CallKey(ctx, q), CallKey(ctx, other); k == o {
		t.Errorf("CallKey of requests with other roles = %q for both, want two keys", k)
	}
	c := ctx.Value(callsKey{}).(*calls)
	if k, ok := c.keys[weak.Make(q)]; !ok || k != CallKey(ctx, q) {
		t.Errorf("the cache keeps %q (%t) for the request object, want its key %q", k, ok, CallKey(ctx, q))
	}
	if k, want := CallKey(context.Background(), q), q.String(); k != want {
		t.Errorf("CallKey without a cache = %q, want the text of the request %q", k, want)
	}
}

func TestHTTPSend_RetriesAfterTheLeaderPanics(t *testing.T) {
	for _, stage := range []string{"transport", "decoder"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				var n atomic.Int32
				panicOnce := func() {
					if n.Add(1) == 1 {
						<-release
						panic("leader")
					}
				}
				decode := decodeBody
				if stage == "decoder" {
					decodeBody = func(raw []byte) (jsonvalue.Value, error) {
						panicOnce()
						return decode(raw)
					}
					defer func() { decodeBody = decode }()
				}
				rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if stage == "transport" {
						panicOnce()
					}
					return answer(r, "1"), nil
				})
				ctx := WithCalls((&HTTP{Token: ownToken, Transport: rt}).Context(context.Background()))
				q := ast.MustParseTerm(`{"url":"http://pip.test/a","pip":"subject.a"}`)
				panicked := make(chan any, 1)
				go func() {
					defer func() { panicked <- recover() }()
					_, _ = Send(ctx, q)
				}()
				synctest.Wait()
				follower, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				done := make(chan struct{})
				go func() {
					defer close(done)
					got, err := Send(follower, q)
					if err != nil || got == nil || !ast.StringTerm("1").Equal(got.Get(ast.StringTerm("raw_body"))) {
						t.Errorf("Send after panic = %v, %v, want the body 1", got, err)
					}
				}()
				synctest.Wait()
				close(release)
				<-done
				if got := <-panicked; got != "leader" {
					t.Errorf("panic = %v, want leader", got)
				}
				if got := n.Load(); got != 2 {
					t.Errorf("%s calls = %d, want the leader and one retry", stage, got)
				}
				if !Charge(ctx, maxRequestDecoded-decodedCost([]byte("1"))) {
					t.Error("the failed call kept part of the budget")
				}
			})
		})
	}
}

func TestCallsAnswer_RechecksTheBudgetAfterAnEqualBodyWasRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const body = `"value"`
		raw := []byte(body)
		first := &flight{done: make(chan struct{})}
		c := &calls{decoded: maxRequestDecoded, inflight: map[string]*flight{body: first}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		var waitErr error
		go func() {
			defer close(done)
			_, waitErr = c.answer(ctx, raw)
		}()
		synctest.Wait()
		if _, ok := c.decode(body, raw, first, decodedCost(raw)); ok {
			t.Fatal("first body admitted at the full budget")
		}
		c.mu.Lock()
		stale := c.inflight[body] == first
		c.mu.Unlock()
		if stale {
			cancel()
			<-done
			t.Fatal("the refused body is still in flight")
		}
		<-done
		if waitErr != errRequestBudget {
			t.Errorf("answer while the budget is full = %v, want a refusal", waitErr)
		}
		c.release(decodedCost(raw))
		k, err := c.answer(ctx, raw)
		if err != nil || k.text != body {
			t.Errorf("answer after space became available = %q, error %v, want %q", k.text, err, body)
		}
	})
}

func TestHTTPSend_CountsTransportTimeoutsAtBothStages(t *testing.T) {
	for _, stage := range []string{"headers", "body"} {
		t.Run(stage, func(t *testing.T) {
			var log records
			h := &HTTP{Token: ownToken, Log: NewPIPLog(&log), Timeout: time.Minute, TimeoutSetting: "AUTHZ_PIP_TIMEOUT",
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					err := &net.DNSError{IsTimeout: true, Err: "transport timeout"}
					if stage == "headers" {
						return nil, err
					}
					return &http.Response{StatusCode: http.StatusOK, Request: r, Body: io.NopCloser(iotest.ErrReader(err))}, nil
				})}
			got := sendAt(t, h.Context(t.Context()), "http://pip.test/a", "subject.a")
			e := got.Get(ast.StringTerm("error"))
			if e == nil || !ast.StringTerm("timeout").Equal(e.Get(ast.StringTerm("code"))) {
				t.Errorf("Send at %s = %v, want error.code timeout", stage, got)
			}
			for label, want := range map[string]float64{"timeout": 1, "transport": 0} {
				if n := testutil.ToFloat64(h.Log.calls.WithLabelValues("", "subject.a", label)); n != want {
					t.Errorf("outcome %s = %v, want %v", label, n, want)
				}
			}
			if len(log) != 1 || !strings.Contains(log[0], "transport") || strings.Contains(log[0], "1m0s") || strings.Contains(log[0], "AUTHZ_PIP_TIMEOUT") {
				t.Errorf("records = %q, want a transport timeout without the agent timer", log)
			}
		})
	}
}

func TestCallKey_UsesTheSameBodyForBothRepresentations(t *testing.T) {
	ctx := WithCalls(t.Context())
	q := ast.MustParseTerm(`{"url":"http://g","body":{"roles":["a","b"]}}`)
	compact := ast.MustParseTerm(`{"url":"http://g","_pip_body":"{\"roles\":[\"a\",\"b\"]}"}`)
	if got, want := CallKey(ctx, compact), CallKey(ctx, q); got != want {
		t.Errorf("CallKey with _pip_body = %x, want the key with body, %x", got, want)
	}
	for _, bad := range []string{
		`{"_pip_body":"[]","body":null}`, `{"_pip_body":42}`, `{"_pip_body":"["}`,
	} {
		if _, err := requestJSON(ast.MustParseTerm(bad)); err == nil {
			t.Errorf("accepted malformed body %s", bad)
		}
	}
}
