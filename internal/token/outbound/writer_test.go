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

package outbound

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// tokenEndpoint is a fake token endpoint. It records the path, the form,
// and the Authorization and Accept headers of the last request and counts
// the requests. It answers the first failures requests with 503 and every later
// one with status and body, all of them with contentType as their
// Content-Type, application/json unless a test sets another. Those later
// answers also carry location as their Location header when it is not
// empty.
type tokenEndpoint struct {
	srv *httptest.Server

	mu          sync.Mutex
	status      int
	body        string
	contentType string
	location    string
	failures    int
	lastPath    string
	lastForm    url.Values
	lastAuth    string
	lastAccept  string
	requests    int
}

func newTokenEndpoint(t *testing.T, body string) *tokenEndpoint {
	t.Helper()
	e := &tokenEndpoint{status: http.StatusOK, body: body, contentType: "application/json"}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		e.mu.Lock()
		defer e.mu.Unlock()
		e.requests++
		e.lastPath = r.URL.Path
		e.lastForm = r.PostForm
		e.lastAuth = r.Header.Get("Authorization")
		e.lastAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", e.contentType)
		if e.failures > 0 {
			e.failures--
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if e.location != "" {
			w.Header().Set("Location", e.location)
		}
		w.WriteHeader(e.status)
		_, _ = w.Write([]byte(e.body))
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *tokenEndpoint) form() url.Values {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastForm
}

func (e *tokenEndpoint) authorization() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastAuth
}

func (e *tokenEndpoint) accept() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastAccept
}

func (e *tokenEndpoint) path() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastPath
}

func (e *tokenEndpoint) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.requests
}

// newTestWriter returns a writer for e at the path /token with the
// credentials agent and s3cret and the token file path, and the path of
// the secret file. Its first pause after a failure is 10 ms rather than two
// seconds, so a retry fits in a test.
func newTestWriter(t *testing.T, e *tokenEndpoint, path string) (*Writer, string) {
	t.Helper()
	return newTestWriterAt(t, e.srv.URL+"/token", path)
}

// newTestWriterAt is newTestWriter for the token URL tokenURL.
func newTestWriterAt(t *testing.T, tokenURL, path string) (*Writer, string) {
	t.Helper()
	dir := t.TempDir()
	idFile, secretFile := filepath.Join(dir, "username"), filepath.Join(dir, "password")
	writeFile(t, idFile, "agent\n")
	writeFile(t, secretFile, "s3cret\n")
	w, err := NewWriter(WriterConfig{TokenURL: tokenURL, ClientIDFile: idFile, ClientSecretFile: secretFile, Path: path}, nil)
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}
	w.firstBackoff = 10 * time.Millisecond
	return w, secretFile
}

func TestWriter_RefreshWritesTheTokenItObtains(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	path := inTempDir(t, "token")
	w, _ := newTestWriter(t, e, path)

	lifetime, err := w.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if lifetime != 300*time.Second {
		t.Errorf("Refresh() lifetime = %s, want 5m0s", lifetime)
	}
	if got := readFile(t, path); got != "tok-1" {
		t.Errorf("token file = %q, want %q", got, "tok-1")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("token file mode = %o, want 600", mode)
	}
	want := url.Values{"grant_type": {"client_credentials"}, "client_id": {"agent"}, "client_secret": {"s3cret"}}
	if got := e.form(); got.Encode() != want.Encode() {
		t.Errorf("token request form = %s, want %s", got.Encode(), want.Encode())
	}
	if got := e.path(); got != "/token" {
		t.Errorf("token request path = %q, want %q", got, "/token")
	}
	if got := e.authorization(); got != "" {
		t.Errorf("token request Authorization = %q, want none", got)
	}
	if got := e.accept(); got != "application/json" {
		t.Errorf("token request Accept = %q, want %q", got, "application/json")
	}
}

// The id and the secret hold characters that form encoding changes, a colon
// among them, which would split the header in the wrong place unless each is
// form-encoded first.
func TestWriter_SendsTheCredentialsInABasicHeaderWhenAsked(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	w, secretFile := newTestWriter(t, e, inTempDir(t, "token"))
	writeFile(t, filepath.Join(filepath.Dir(secretFile), "username"), "agent:1\n")
	writeFile(t, secretFile, "p@ss word:1\n")
	w.cfg.BasicAuth = true

	if _, err := w.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("agent%3A1:p%40ss+word%3A1"))
	if got := e.authorization(); got != want {
		t.Errorf("token request Authorization = %q, want %q", got, want)
	}
	if got, want := e.form().Encode(), "grant_type=client_credentials"; got != want {
		t.Errorf("token request form = %s, want %s", got, want)
	}
}

func TestWriter_ReportsTheErrorTheProviderNames(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"error with a description", `{"error": "invalid_client", "error_description": "Invalid client credentials"}`,
			`HTTP 401, error "invalid_client": "Invalid client credentials"`},
		{"error without a description", `{"error": "invalid_client"}`, `HTTP 401, error "invalid_client"`},
		{"description with a line break", `{"error": "invalid_request", "error_description": "line one\nline two"}`,
			`HTTP 401, error "invalid_request": "line one\nline two"`},
		{"error of 65 runes", `{"error": "` + strings.Repeat("e", 64) + `x"}`,
			`HTTP 401, error "` + strings.Repeat("e", 64) + `"...`},
		{"description of 200 runes", `{"error": "invalid_request", "error_description": "` + strings.Repeat("d", 200) + `"}`,
			`HTTP 401, error "invalid_request": "` + strings.Repeat("d", 200) + `"`},
		{"description of 201 runes", `{"error": "invalid_request", "error_description": "` + strings.Repeat("d", 200) + `x"}`,
			`HTTP 401, error "invalid_request": "` + strings.Repeat("d", 200) + `"...`},
		{"description of 201 two-byte runes", `{"error": "invalid_request", "error_description": "` + strings.Repeat("é", 200) + `x"}`,
			`HTTP 401, error "invalid_request": "` + strings.Repeat("é", 200) + `"...`},
		{"JSON that is not an OAuth error", `{"message": "Unauthorized"}`, `HTTP 401`},
		{"body that is not JSON", `<html>Unauthorized</html>`, `HTTP 401`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTokenEndpoint(t, tt.body)
			e.status = http.StatusUnauthorized
			w, _ := newTestWriter(t, e, inTempDir(t, "token"))
			_, err := w.Refresh(context.Background())
			if err == nil || !strings.HasSuffix(err.Error(), tt.want) {
				t.Errorf("Refresh() error = %v, want one that ends with %s", err, tt.want)
			}
		})
	}
}

// An expires_in of 4096 digits makes x/oauth2 repeat every digit in its parse
// error.
func TestWriter_CutsAParseErrorTo200Runes(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": `+strings.Repeat("7", 4096)+`}`)
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	_, err := w.Refresh(context.Background())
	checkCutAfter(t, err, "POST "+w.cfg.TokenURL+": ")
}

// A transport error from http.Client.Do has its cause quoted and cut to 200
// runes.
func TestWriter_CutsTheCauseOfAFailedRequestTo200Runes(t *testing.T) {
	w, _ := newTestWriterAt(t, "https://idp.example/token", inTempDir(t, "token"))
	w.cfg.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial failed: " + strings.Repeat("7", 4096))
	})}
	_, err := w.Refresh(context.Background())
	checkCutAfter(t, err, "POST "+w.cfg.TokenURL+": ")
}

// A 3xx redirect from the token endpoint fails with HTTP 302 without including
// Location in the error, even when Location is unparsable or carries userinfo
// credentials.
func TestWriter_OmitsRedirectLocationFromErrors(t *testing.T) {
	const secret = "hunter2"
	tests := []struct {
		name     string
		location string
	}{
		{"valid URL with userinfo", "https://bob:" + secret + "@example.com/login"},
		{"unparsable URL with userinfo", "https://bob:" + secret + "@example.com/%zz"},
		{"unparsable oversized Location", "/%zz" + strings.Repeat("7", 4096)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTokenEndpoint(t, "")
			e.status = http.StatusFound
			e.location = tt.location
			w, _ := newTestWriter(t, e, inTempDir(t, "token"))
			_, err := w.Refresh(context.Background())
			if err == nil {
				t.Fatal("Refresh() error = nil, want HTTP 302 error")
			}
			msg := err.Error()
			if strings.Contains(msg, secret) {
				t.Errorf("Refresh() error = %q, leaks redirect secret %q", msg, secret)
			}
			want := "POST " + w.tokenURL + ": HTTP 302"
			if msg != want {
				t.Errorf("Refresh() error = %q, want %q", msg, want)
			}
		})
	}
}

func TestWriter_RefreshErrorWrapsTheContextErrorOfTheRequest(t *testing.T) {
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer cancelExpired()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	stopped := errors.New("stopped")
	withCause, cancelWithCause := context.WithCancelCause(context.Background())
	cancelWithCause(stopped)
	tests := []struct {
		name  string
		ctx   context.Context
		wants []error
	}{
		{"deadline passed", expired, []error{context.DeadlineExceeded}},
		{"canceled", canceled, []error{context.Canceled}},
		{"canceled with a cause", withCause, []error{context.Canceled, stopped}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
			w, _ := newTestWriter(t, e, inTempDir(t, "token"))
			_, err := w.Refresh(tt.ctx)
			for _, want := range tt.wants {
				if !errors.Is(err, want) {
					t.Errorf("Refresh() error = %v, want one that wraps %v", err, want)
				}
			}
			var doErr *url.Error
			if !errors.As(err, &doErr) {
				t.Errorf("Refresh() error = %v, want one that wraps a *url.Error", err)
			}
		})
	}
}

// The endpoint sends the headers and part of the body, and holds the rest
// until the request goes away; the client's transport ends ctx as soon as
// the headers arrive. x/oauth2 formats the error of the body read with %v.
func TestWriter_RefreshErrorWrapsTheErrorOfACtxThatEndsDuringTheBody(t *testing.T) {
	stopped := errors.New("stopped")
	tests := []struct {
		name  string
		cause error
		wants []error
	}{
		{"canceled", nil, []error{context.Canceled}},
		{"canceled with a cause", stopped, []error{context.Canceled, stopped}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				rw.Header().Set("Content-Type", "application/json")
				rw.WriteHeader(http.StatusOK)
				_, _ = rw.Write([]byte(`{"access_token": "tok`))
				rw.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			t.Cleanup(srv.Close)
			w, _ := newTestWriterAt(t, srv.URL+"/token", inTempDir(t, "token"))
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			w.cfg.Client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				resp, err := http.DefaultTransport.RoundTrip(r)
				cancel(tt.cause)
				return resp, err
			})}
			_, err := w.Refresh(ctx)
			for _, want := range tt.wants {
				if !errors.Is(err, want) {
					t.Errorf("Refresh() error = %v, want one that wraps %v", err, want)
				}
			}
			if prefix := "POST " + w.cfg.TokenURL + ": "; err == nil || !strings.HasPrefix(err.Error(), prefix) {
				t.Errorf("Refresh() error = %v, want one that starts with %s", err, prefix)
			}
		})
	}
}

// The endpoint ends ctx with a cause before it sends the headers. While
// net/http waits for them, it wraps the cause over HTTP/1.1 and the error of
// ctx over HTTP/2.
func TestWriter_RefreshErrorWrapsBothErrorsOfACtxThatEndsBeforeTheHeaders(t *testing.T) {
	stopped := errors.New("stopped")
	for _, http2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP/1.1", true: "HTTP/2"}[http2], func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			var proto atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				proto.Store(int32(r.ProtoMajor))
				// The server notices that the client went away only once the
				// request body is read.
				_, _ = io.Copy(io.Discard, r.Body)
				cancel(stopped)
				<-r.Context().Done()
			}))
			srv.EnableHTTP2 = http2
			srv.StartTLS()
			t.Cleanup(srv.Close)
			w, _ := newTestWriterAt(t, srv.URL+"/token", inTempDir(t, "token"))
			w.cfg.Client = srv.Client()
			_, err := w.Refresh(ctx)
			if want := map[bool]int32{false: 1, true: 2}[http2]; proto.Load() != want {
				t.Fatalf("request reached the endpoint over HTTP/%d, want HTTP/%d", proto.Load(), want)
			}
			for _, want := range []error{context.Canceled, stopped} {
				if !errors.Is(err, want) {
					t.Errorf("Refresh() error = %v, want one that wraps %v", err, want)
				}
			}
			var doErr *url.Error
			if !errors.As(err, &doErr) {
				t.Errorf("Refresh() error = %v, want one that wraps a *url.Error", err)
			}
		})
	}
}

// failingBody is a response body whose every read fails with an error
// that wraps context.DeadlineExceeded, as a read that Client.Timeout ends
// does.
type failingBody struct{}

func (failingBody) Read([]byte) (int, error) {
	return 0, fmt.Errorf("read failed: %w", context.DeadlineExceeded)
}

func (failingBody) Close() error { return nil }

// A Client.Timeout reached during the body read takes this path too: ctx is
// alive, and x/oauth2 formats the error of the read with %v.
func TestWriter_RefreshErrorOfABodyReadWithCtxAliveWrapsNoError(t *testing.T) {
	w, _ := newTestWriter(t, newTokenEndpoint(t, ""), inTempDir(t, "token"))
	w.cfg.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: failingBody{}}, nil
	})}
	_, err := w.Refresh(context.Background())
	if prefix := "POST " + w.cfg.TokenURL + ": "; err == nil || !strings.HasPrefix(err.Error(), prefix) {
		t.Fatalf("Refresh() error = %v, want one that starts with %s", err, prefix)
	}
	for _, unwanted := range []error{context.DeadlineExceeded, context.Canceled} {
		if errors.Is(err, unwanted) {
			t.Errorf("Refresh() error = %v, want one that does not wrap %v", err, unwanted)
		}
	}
	switch err.(type) {
	case interface{ Unwrap() error }, interface{ Unwrap() []error }:
		t.Errorf("Refresh() error = %v of type %T, want one that wraps no error", err, err)
	}
}

// x/oauth2 reads a body sent with either of these types as a form.
func TestWriter_ReadsAJSONBodyWhateverItsContentType(t *testing.T) {
	for _, contentType := range []string{"text/plain", "application/x-www-form-urlencoded"} {
		t.Run(contentType, func(t *testing.T) {
			e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
			e.contentType = contentType
			path := inTempDir(t, "token")
			w, _ := newTestWriter(t, e, path)
			lifetime, err := w.Refresh(context.Background())
			if err != nil {
				t.Fatalf("Refresh() error = %v", err)
			}
			if lifetime != 300*time.Second {
				t.Errorf("Refresh() lifetime = %s, want 5m0s", lifetime)
			}
			if got := readFile(t, path); got != "tok-1" {
				t.Errorf("token file = %q, want %q", got, "tok-1")
			}
		})
	}
}

// The token is a JWT that has not expired, so the response would succeed if
// x/oauth2 read it as a form.
func TestWriter_RefusesAFormEncodedTokenResponse(t *testing.T) {
	e := newTokenEndpoint(t, "access_token="+jwtExpiringAt(t, time.Now().Add(10*time.Minute))+"&expires_in=300")
	e.contentType = "application/x-www-form-urlencoded"
	path := inTempDir(t, "token")
	writeFile(t, path, "earlier")
	w, _ := newTestWriter(t, e, path)
	if _, err := w.Refresh(context.Background()); err == nil {
		t.Errorf("Refresh() error = nil, want an error")
	}
	if got := readFile(t, path); got != "earlier" {
		t.Errorf("token file = %q, want %q", got, "earlier")
	}
}

func TestWriter_ReadsTheBodyOfARefusalAsJSONWhateverItsContentType(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		want        string
	}{
		{"JSON sent as text/plain", "text/plain", `{"error": "invalid_client"}`, `HTTP 401, error "invalid_client"`},
		{"form sent as a form", "application/x-www-form-urlencoded", "error=invalid_client", `HTTP 401`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTokenEndpoint(t, tt.body)
			e.status = http.StatusUnauthorized
			e.contentType = tt.contentType
			w, _ := newTestWriter(t, e, inTempDir(t, "token"))
			_, err := w.Refresh(context.Background())
			if err == nil || !strings.HasSuffix(err.Error(), tt.want) {
				t.Errorf("Refresh() error = %v, want one that ends with %s", err, tt.want)
			}
		})
	}
}

// The transport of the client builds its responses without a header.
func TestWriter_ReadsAResponseWithoutHeaders(t *testing.T) {
	e := newTokenEndpoint(t, "")
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	w.cfg.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		body := `{"access_token": "tok-1", "expires_in": 300}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	lifetime, err := w.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if lifetime != 300*time.Second {
		t.Errorf("Refresh() lifetime = %s, want 5m0s", lifetime)
	}
}

func TestWriter_ClosesTheBodyOfAResponseThatComesWithAnError(t *testing.T) {
	body := &closeRecorder{Reader: strings.NewReader(`{"access_token": "tok-1", "expires_in": 300}`)}
	w, _ := newTestWriter(t, newTokenEndpoint(t, ""), inTempDir(t, "token"))
	w.cfg.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: body}, errors.New("transport failed")
	})}
	_, _ = w.Refresh(context.Background())
	if !body.closed {
		t.Errorf("body of a response that came with an error: closed = false, want true")
	}
}

func TestWriter_RefreshErrorWrapsTheErrorOfTheTransport(t *testing.T) {
	failed := errors.New("transport failed")
	w, _ := newTestWriter(t, newTokenEndpoint(t, ""), inTempDir(t, "token"))
	w.cfg.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, failed })}
	if _, err := w.Refresh(context.Background()); !errors.Is(err, failed) {
		t.Errorf("Refresh() error = %v, want one that wraps %v", err, failed)
	}
}

// The transport of the client breaks the contract of http.RoundTripper.
func TestWriter_FailsWhenTheTransportReturnsAnErrorOrNoResponse(t *testing.T) {
	tests := []struct {
		name string
		resp func() *http.Response
		err  error
	}{
		{"neither a response nor an error", func() *http.Response { return nil }, nil},
		{"a response with an error", func() *http.Response {
			body := `{"access_token": "tok-1", "expires_in": 300}`
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
		}, errors.New("transport failed")},
		{"a response without a body, with an error", func() *http.Response {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}
		}, errors.New("transport failed")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := inTempDir(t, "token")
			writeFile(t, path, "earlier")
			w, _ := newTestWriter(t, newTokenEndpoint(t, ""), path)
			w.cfg.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return tt.resp(), tt.err })}
			var logged strings.Builder
			previous := log.Writer()
			log.SetOutput(&logged)
			t.Cleanup(func() { log.SetOutput(previous) })
			if _, err := w.Refresh(context.Background()); err == nil {
				t.Errorf("Refresh() error = nil, want an error")
			}
			if got := readFile(t, path); got != "earlier" {
				t.Errorf("token file = %q, want %q", got, "earlier")
			}
			if logged.Len() != 0 {
				t.Errorf("log package output = %q, want none", logged.String())
			}
		})
	}
}

// checkCutAfter fails t unless err is prefix followed by a quoted text of
// 200 runes and "...".
func checkCutAfter(t *testing.T, err error, prefix string) {
	t.Helper()
	if err == nil {
		t.Fatal("Refresh() error = nil, want an error")
	}
	text, named := strings.CutPrefix(err.Error(), prefix)
	text, cut := strings.CutSuffix(text, "...")
	if !named || !cut {
		t.Fatalf("Refresh() error = %.300q, want %q, a quoted text, and \"...\"", err, prefix)
	}
	unquoted, uerr := strconv.Unquote(text)
	if uerr != nil {
		t.Fatalf("Refresh() error = %.300q, want a quoted text after %q: %v", err, prefix, uerr)
	}
	if got := utf8.RuneCountInString(unquoted); got != 200 {
		t.Errorf("Refresh() error quotes %d runes, want 200", got)
	}
}

func TestWriter_TakesTheLifetimeFromExpWithoutExpiresIn(t *testing.T) {
	token := jwtExpiringAt(t, time.Now().Add(10*time.Minute))
	e := newTokenEndpoint(t, `{"access_token": "`+token+`"}`)
	path := inTempDir(t, "token")
	w, _ := newTestWriter(t, e, path)
	lifetime, err := w.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if lifetime <= 9*time.Minute || lifetime > 10*time.Minute {
		t.Errorf("Refresh() lifetime = %s, want just under 10m0s", lifetime)
	}
	if got := readFile(t, path); got != token {
		t.Errorf("token file = %q, want %q", got, token)
	}
}

// An exp claim further ahead than a Duration can hold, about 292 years,
// gives the longest Duration.
func TestWriter_ALifetimeBeyondADurationIsTheLongestDuration(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "`+unsignedJWT(t, map[string]any{"sub": "authz-agent", "exp": 1e300})+`"}`)
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	lifetime, err := w.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if lifetime != math.MaxInt64 {
		t.Errorf("Refresh() lifetime = %s, want %s", lifetime, time.Duration(math.MaxInt64))
	}
}

func TestWriter_CapsExpiresInAt2147483647Seconds(t *testing.T) {
	for _, expiresIn := range []string{`2147483647`, `2147483648`, `"2147483648"`, `9223372036854775807`} {
		t.Run(expiresIn, func(t *testing.T) {
			e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": `+expiresIn+`}`)
			w, _ := newTestWriter(t, e, inTempDir(t, "token"))
			lifetime, err := w.Refresh(context.Background())
			if err != nil {
				t.Fatalf("Refresh() error = %v", err)
			}
			if want := 2147483647 * time.Second; lifetime != want {
				t.Errorf("Refresh() lifetime for expires_in %s = %s, want %s", expiresIn, lifetime, want)
			}
		})
	}
}

func TestWriter_TakesTheLifetimeFromExpiresIn(t *testing.T) {
	tests := []struct {
		expiresIn string
		want      time.Duration
	}{
		{`1`, time.Second},
		{`"3600"`, time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.expiresIn, func(t *testing.T) {
			e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": `+tt.expiresIn+`}`)
			w, _ := newTestWriter(t, e, inTempDir(t, "token"))
			lifetime, err := w.Refresh(context.Background())
			if err != nil {
				t.Fatalf("Refresh() error = %v", err)
			}
			if lifetime != tt.want {
				t.Errorf("Refresh() lifetime for expires_in %s = %s, want %s", tt.expiresIn, lifetime, tt.want)
			}
		})
	}
}

// x/oauth2 keeps expires_in in an int32, which turns -4294963696 into 3600,
// and -9223372037 seconds are below the range of a Duration.
func TestWriter_TakesTheLifetimeFromExpWhenExpiresInIsNotAbove0(t *testing.T) {
	token := jwtExpiringAt(t, time.Now().Add(10*time.Minute))
	for _, expiresIn := range []string{`0`, `-60`, `-4294963696`, `"-4294963696"`, `-9223372037`} {
		t.Run(expiresIn, func(t *testing.T) {
			e := newTokenEndpoint(t, `{"access_token": "`+token+`", "expires_in": `+expiresIn+`}`)
			w, _ := newTestWriter(t, e, inTempDir(t, "token"))
			lifetime, err := w.Refresh(context.Background())
			if err != nil {
				t.Fatalf("Refresh() error = %v", err)
			}
			if lifetime <= 9*time.Minute || lifetime > 10*time.Minute {
				t.Errorf("Refresh() lifetime for expires_in %s = %s, want just under 10m0s", expiresIn, lifetime)
			}
		})
	}
}

func TestWriter_SaysWhyAResponseWithoutExpiresInHasNoLifetime(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  string
	}{
		{"token that is not a JWT", "opaque", "token response has no expires_in above 0, and the token is not a JWT"},
		{"JWT without exp", unsignedJWT(t, map[string]any{"sub": "authz-agent"}), "token response has no expires_in above 0, and the token has no exp claim"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTokenEndpoint(t, `{"access_token": "`+tt.token+`"}`)
			w, _ := newTestWriter(t, e, inTempDir(t, "token"))
			_, err := w.Refresh(context.Background())
			if err == nil || !strings.HasSuffix(err.Error(), tt.want) {
				t.Errorf("Refresh() error = %v, want one that ends with %s", err, tt.want)
			}
		})
	}
}

// The token URL carries the password hunter2 in its userinfo.
func TestWriter_NamesTheTokenURLOnceWithoutItsPasswordInAFailure(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		closed bool
	}{
		{"request that cannot be sent", http.StatusOK, `{"access_token": "tok-1", "expires_in": 300}`, true},
		{"request refused", http.StatusUnauthorized, `{"error": "invalid_client"}`, false},
		{"response without access_token", http.StatusOK, `{"expires_in": 300}`, false},
		{"response without a lifetime", http.StatusOK, `{"access_token": "opaque"}`, false},
		{"JWT that has expired", http.StatusOK, `{"access_token": "` + jwtExpiringAt(t, time.Now().Add(-time.Minute)) + `"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTokenEndpoint(t, tt.body)
			e.status = tt.status
			host := strings.TrimPrefix(e.srv.URL, "http://")
			w, _ := newTestWriterAt(t, "http://user:hunter2@"+host+"/token", inTempDir(t, "token"))
			if tt.closed {
				e.srv.Close()
			}
			_, err := w.Refresh(context.Background())
			if err == nil {
				t.Fatalf("Refresh() error = nil, want an error")
			}
			want := "http://user:xxxxx@" + host + "/token"
			if got := strings.Count(err.Error(), want); got != 1 {
				t.Errorf("Refresh() error = %v, names %s %d times, want once", err, want, got)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("Refresh() error = %v, want one without the password hunter2", err)
			}
		})
	}
}

// The file holds an earlier token, and a failed Refresh leaves it there for
// the reader. The writer reads a clock that stands still, so an exp claim
// can name the very second it reads.
func TestWriter_AFailedRefreshKeepsThePreviousToken(t *testing.T) {
	c := newClock()
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"HTTP 401", http.StatusUnauthorized, `{"error": "unauthorized_client"}`},
		{"body that is not JSON", http.StatusOK, `<html></html>`},
		{"no access_token", http.StatusOK, `{"expires_in": 300}`},
		{"expires_in that is not a plain integer", http.StatusOK, `{"access_token": "tok-1", "expires_in": 3600.5}`},
		{"expires_in with a zero fraction", http.StatusOK, `{"access_token": "tok-1", "expires_in": 3600.0}`},
		{"expires_in in exponent notation", http.StatusOK, `{"access_token": "tok-1", "expires_in": 1e10}`},
		{"expires_in string that is not a plain integer", http.StatusOK, `{"access_token": "tok-1", "expires_in": "3600.5"}`},
		{"expires_in just above the int64 range", http.StatusOK, `{"access_token": "tok-1", "expires_in": 9223372036854775808}`},
		{"expires_in of 4096 digits", http.StatusOK, `{"access_token": "tok-1", "expires_in": ` + strings.Repeat("7", 4096) + `}`},
		{"error member in a 200 response", http.StatusOK, `{"access_token": "tok-1", "expires_in": 300, "error": "invalid_client"}`},
		{"neither expires_in nor a JWT", http.StatusOK, `{"access_token": "opaque"}`},
		{"JWT without exp", http.StatusOK, `{"access_token": "` + unsignedJWT(t, map[string]any{"sub": "authz-agent"}) + `"}`},
		{"JWT that has expired", http.StatusOK, `{"access_token": "` + jwtExpiringAt(t, c.Now().Add(-time.Minute)) + `"}`},
		{"JWT whose exp is the current second", http.StatusOK, `{"access_token": "` + jwtExpiringAt(t, c.Now()) + `"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTokenEndpoint(t, tt.body)
			e.status = tt.status
			path := inTempDir(t, "token")
			writeFile(t, path, "earlier")
			w, _ := newTestWriter(t, e, path)
			w.now = c.Now
			if _, err := w.Refresh(context.Background()); err == nil {
				t.Errorf("Refresh() error = nil, want an error")
			}
			if got := readFile(t, path); got != "earlier" {
				t.Errorf("token file = %q, want %q", got, "earlier")
			}
		})
	}
}

func TestWriter_RefreshFailsWithoutItsFiles(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	dir := t.TempDir()
	present, empty := filepath.Join(dir, "present"), filepath.Join(dir, "empty")
	writeFile(t, present, "agent")
	writeFile(t, empty, "\n")
	tests := []struct {
		name               string
		idFile, secretFile string
		path               string
	}{
		{"missing client id file", filepath.Join(dir, "absent"), present, filepath.Join(dir, "token")},
		{"empty client secret file", present, empty, filepath.Join(dir, "token")},
		{"missing token directory", present, present, filepath.Join(dir, "absent", "token")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, err := NewWriter(WriterConfig{TokenURL: e.srv.URL + "/token", ClientIDFile: tt.idFile, ClientSecretFile: tt.secretFile, Path: tt.path}, nil)
			if err != nil {
				t.Fatalf("NewWriter() error = %v", err)
			}
			if _, err := w.Refresh(context.Background()); err == nil {
				t.Errorf("Refresh() error = nil, want an error")
			}
		})
	}
}

func TestWriter_LeavesOnlyTheTokenFileBehind(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	path := inTempDir(t, "token")
	w, _ := newTestWriter(t, e, path)
	for range 2 {
		if _, err := w.Refresh(context.Background()); err != nil {
			t.Fatalf("Refresh() error = %v", err)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if len(names) != 1 || names[0] != "token" {
		t.Errorf("files in the token directory = %q, want only %q", names, "token")
	}
}

func TestWriter_ReadsTheCredentialsOnEveryRefresh(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	w, secretFile := newTestWriter(t, e, inTempDir(t, "token"))
	if _, err := w.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	writeFile(t, secretFile, "rotated")
	if _, err := w.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() after the rotation error = %v", err)
	}
	if got := e.form().Get("client_secret"); got != "rotated" {
		t.Errorf("client_secret after the rotation = %q, want %q", got, "rotated")
	}
}

func TestWriter_RunRetriesUntilTheEndpointAnswers(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	e.failures = 2
	path := inTempDir(t, "token")
	w, _ := newTestWriter(t, e, path)
	runInBackground(t, w.Run)
	waitFor(t, "the token after two failures", func() bool {
		raw, err := os.ReadFile(path)
		return err == nil && string(raw) == "tok-1"
	})
}

func TestWriter_AFileSourceReadsWhatItWrites(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	path := inTempDir(t, "token")
	w, _ := newTestWriter(t, e, path)
	if _, err := w.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	s := NewFileSource(path, time.Hour, nil)
	s.read()
	if got := s.Token(); got != "tok-1" {
		t.Errorf("Token() = %q, want %q", got, "tok-1")
	}
}

func TestNewWriter_GivesTheDefaultClientTheDefaultTimeout(t *testing.T) {
	w, err := NewWriter(WriterConfig{TokenURL: "https://idp.example/token", ClientIDFile: "/etc/secret/username", ClientSecretFile: "/etc/secret/password", Path: "/run/token"}, nil)
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}
	if got := w.cfg.Client.Timeout; got != DefaultHTTPTimeout {
		t.Errorf("default client Timeout = %s, want %s", got, DefaultHTTPTimeout)
	}
}

// Each URL holds the password hunter2.
func TestNewWriter_RefusesATokenURLWithoutQuotingIt(t *testing.T) {
	for _, tokenURL := range []string{"user:hunter2@idp.example/token", "ftp://user:hunter2@idp.example/token", "https://user:hunter2@/token", "https://user:hunter2@idp.example:port/token"} {
		t.Run(tokenURL, func(t *testing.T) {
			_, err := NewWriter(WriterConfig{TokenURL: tokenURL, ClientIDFile: "/etc/secret/username", ClientSecretFile: "/etc/secret/password", Path: "/run/token"}, nil)
			if err == nil || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("NewWriter() error = %v, want an error without the password hunter2", err)
			}
		})
	}
}

func TestNewWriter_RefusesAnIncompleteConfig(t *testing.T) {
	valid := WriterConfig{TokenURL: "https://idp.example/token", ClientIDFile: "/etc/secret/username", ClientSecretFile: "/etc/secret/password", Path: "/run/token"}
	tests := []struct {
		name string
		cfg  WriterConfig
	}{
		{"relative token URL", WriterConfig{TokenURL: "/token", ClientIDFile: valid.ClientIDFile, ClientSecretFile: valid.ClientSecretFile, Path: valid.Path}},
		{"token URL that is not http", WriterConfig{TokenURL: "ftp://idp.example/token", ClientIDFile: valid.ClientIDFile, ClientSecretFile: valid.ClientSecretFile, Path: valid.Path}},
		{"token URL without a host", WriterConfig{TokenURL: "https:///token", ClientIDFile: valid.ClientIDFile, ClientSecretFile: valid.ClientSecretFile, Path: valid.Path}},
		{"no client id file", WriterConfig{TokenURL: valid.TokenURL, ClientSecretFile: valid.ClientSecretFile, Path: valid.Path}},
		{"no client secret file", WriterConfig{TokenURL: valid.TokenURL, ClientIDFile: valid.ClientIDFile, Path: valid.Path}},
		{"no token file", WriterConfig{TokenURL: valid.TokenURL, ClientIDFile: valid.ClientIDFile, ClientSecretFile: valid.ClientSecretFile}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewWriter(tt.cfg, nil); err == nil {
				t.Errorf("NewWriter(%+v) error = nil, want an error", tt.cfg)
			}
		})
	}
	if _, err := NewWriter(valid, nil); err != nil {
		t.Errorf("NewWriter(%+v) error = %v, want none", valid, err)
	}
}

// A token that lives one second is renewed after a second, so Run asks
// again within the test.
func TestWriter_RunRefreshesAgainBeforeTheTokenExpires(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 1}`)
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	runInBackground(t, w.Run)
	waitFor(t, "a second token request", func() bool { return e.count() >= 2 })
}

func TestWriter_RunWaits70PercentOfTheLifetimeBeforeTheNextRequest(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	var pauses []time.Duration
	w.wait = func(_ context.Context, d time.Duration) bool {
		pauses = append(pauses, d)
		return false
	}
	w.Run(context.Background())
	if len(pauses) != 1 || pauses[0] != 210*time.Second {
		t.Errorf("Run paused %v after a token that lives 5m0s, want [3m30s]", pauses)
	}
}

// newTestWriter shortens the first pause, so this writer comes from
// NewWriter as a caller gets it.
func TestWriter_RunPausesTwoSecondsAfterTheFirstFailure(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	e.failures = 1
	short, _ := newTestWriter(t, e, inTempDir(t, "token"))
	w, err := NewWriter(short.cfg, nil)
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}
	var pauses []time.Duration
	w.wait = func(_ context.Context, d time.Duration) bool {
		pauses = append(pauses, d)
		return false
	}
	w.Run(context.Background())
	if want := []time.Duration{2 * time.Second}; !slices.Equal(pauses, want) {
		t.Errorf("Run paused %v after a failed attempt, want %v", pauses, want)
	}
}

func TestWriter_RunDoublesThePauseAfterEachFailedAttempt(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	e.failures = 2
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	var pauses []time.Duration
	w.wait = func(_ context.Context, d time.Duration) bool {
		pauses = append(pauses, d)
		return len(pauses) < 2
	}
	w.Run(context.Background())
	want := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond}
	if !slices.Equal(pauses, want) {
		t.Errorf("Run paused %v after two failed attempts, want %v", pauses, want)
	}
}

// The endpoint fails once, answers, and then fails once more.
func TestWriter_RunStartsThePausesOverAfterASuccess(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	e.failures = 1
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	var pauses []time.Duration
	w.wait = func(_ context.Context, d time.Duration) bool {
		pauses = append(pauses, d)
		if len(pauses) == 2 {
			e.mu.Lock()
			e.failures = 1
			e.mu.Unlock()
		}
		return len(pauses) < 3
	}
	w.Run(context.Background())
	want := []time.Duration{10 * time.Millisecond, 210 * time.Second, 10 * time.Millisecond}
	if !slices.Equal(pauses, want) {
		t.Errorf("Run paused %v, want %v", pauses, want)
	}
}

// The secret is posted to TokenURL; a redirect would post it again to
// wherever the response points.
func TestWriter_DoesNotFollowARedirect(t *testing.T) {
	tests := []struct {
		name   string
		client *http.Client
	}{
		{"default client", nil},
		{"caller's client that follows redirects", &http.Client{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			elsewhere := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
			redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, elsewhere.srv.URL+"/token", http.StatusTemporaryRedirect)
			}))
			t.Cleanup(redirecting.Close)
			w, _ := newTestWriterAt(t, redirecting.URL+"/token", inTempDir(t, "token"))
			if tt.client != nil {
				w.cfg.Client = tt.client
			}
			if _, err := w.Refresh(context.Background()); err == nil || !strings.HasSuffix(err.Error(), ": HTTP 307") {
				t.Errorf("Refresh() error = %v, want one that ends with \": HTTP 307\"", err)
			}
			if got := elsewhere.count(); got != 0 {
				t.Errorf("requests at the redirect target = %d, want 0", got)
			}
		})
	}
}

func TestNextBackoff(t *testing.T) {
	tests := []struct {
		backoff, want time.Duration
	}{
		{2 * time.Second, 4 * time.Second},
		{2 * time.Minute, 4 * time.Minute},
		{4 * time.Minute, maxBackoff},
		{maxBackoff, maxBackoff},
	}
	for _, tt := range tests {
		if got := nextBackoff(tt.backoff); got != tt.want {
			t.Errorf("nextBackoff(%s) = %s, want %s", tt.backoff, got, tt.want)
		}
	}
}

func TestWriter_NeverLogsTheToken(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-secret-1", "expires_in": 300}`)
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	log := &recordingLogger{}
	w.log = log
	if _, err := w.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	for _, m := range log.all() {
		if strings.Contains(m, "tok-secret-1") {
			t.Errorf("log message %q carries the token", m)
		}
	}
	if len(log.all()) == 0 {
		t.Errorf("Refresh logged nothing, want the line it writes on success")
	}
}

func TestRenewal(t *testing.T) {
	tests := []struct {
		lifetime, want time.Duration
	}{
		{5 * time.Minute, 210 * time.Second},
		{2 * time.Second, 1400 * time.Millisecond},
		{time.Second, time.Second},
		// Fifty years: seven times this lifetime overflows a Duration.
		{438000 * time.Hour, 306600 * time.Hour},
	}
	for _, tt := range tests {
		if got := renewal(tt.lifetime); got != tt.want {
			t.Errorf("renewal(%s) = %s, want %s", tt.lifetime, got, tt.want)
		}
	}
}

func TestFromSeconds(t *testing.T) {
	tests := []struct {
		seconds float64
		want    time.Duration
	}{
		{300, 300 * time.Second},
		{0.25, 250 * time.Millisecond},
		{-60, -time.Minute},
		{9223372036, 9223372036 * time.Second},
		// In float64 arithmetic this count is 2^63 nanoseconds, the first
		// count that does not fit.
		{9223372036.854776, math.MaxInt64},
	}
	for _, tt := range tests {
		if got := fromSeconds(tt.seconds); got != tt.want {
			t.Errorf("fromSeconds(%v) = %s, want %s", tt.seconds, got, tt.want)
		}
	}
}

// waitSignals wraps w.wait so that each wait of Run first sends on the
// returned channel. A Renew sent after that reaches the wait, rather than
// the drain that ends a token request.
func waitSignals(w *Writer) <-chan struct{} {
	waiting := make(chan struct{}, 4)
	w.wait = func(ctx context.Context, d time.Duration) bool {
		waiting <- struct{}{}
		return w.sleep(ctx, d)
	}
	return waiting
}

func TestWriter_RenewMakesRunRequestATokenAtOnce(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	c := newClock()
	w.now = c.Now
	written := make(chan struct{}, 2)
	w.cfg.Written = func() { written <- struct{}{} }
	waiting := waitSignals(w)
	runInBackground(t, w.Run)
	receive(t, written, "the first token")
	receive(t, waiting, "Run to wait after the first token")
	c.advance(30 * time.Second)
	w.Renew()
	receive(t, written, "the token Renew asked for")
	if got := e.count(); got != 2 {
		t.Errorf("token requests = %d, want 2", got)
	}
}

func TestWriter_RenewWaitsUntilTheTokenIs30SecondsOld(t *testing.T) {
	tests := []struct {
		name string
		age  time.Duration
		want int
	}{
		{"29 seconds old", 29 * time.Second, 0},
		{"30 seconds old", 30 * time.Second, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
			w, _ := newTestWriter(t, e, inTempDir(t, "token"))
			c := newClock()
			w.now = c.Now
			if _, err := w.Refresh(context.Background()); err != nil {
				t.Fatalf("Refresh() error = %v", err)
			}
			c.advance(tt.age)
			w.Renew()
			if got := len(w.renew); got != tt.want {
				t.Errorf("pending renewals after Renew of a token %s old = %d, want %d", tt.age, got, tt.want)
			}
		})
	}
}

// The identity provider fails every request. The wait here does not take
// Renew's requests, so a pending one stays visible until the next attempt
// drains it.
func TestWriter_RenewCountsAFailedRequestToo(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	e.failures = 1000
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	c := newClock()
	w.now = c.Now
	waiting := make(chan struct{}, 4)
	proceed := make(chan struct{})
	w.wait = func(ctx context.Context, _ time.Duration) bool {
		waiting <- struct{}{}
		select {
		case <-proceed:
			return true
		case <-ctx.Done():
			return false
		}
	}
	runInBackground(t, w.Run)
	receive(t, waiting, "Run to wait after the first failure")
	c.advance(30 * time.Second)
	w.Renew()
	proceed <- struct{}{}
	receive(t, waiting, "Run to wait after the second failure")
	w.Renew()
	if got := len(w.renew); got != 0 {
		t.Errorf("pending renewals after a Renew right after a failed request = %d, want 0", got)
	}
	if got := e.count(); got != 2 {
		t.Errorf("token requests = %d, want 2", got)
	}
}

// The pending renewal stands for a Renew that came while Run was requesting
// a token: the token it asked to replace is the one just replaced.
func TestWriter_RunDropsARenewThatCameDuringTheRequest(t *testing.T) {
	e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
	w, _ := newTestWriter(t, e, inTempDir(t, "token"))
	w.renew <- struct{}{}
	w.wait = func(context.Context, time.Duration) bool { return false }
	w.Run(context.Background())
	if got := len(w.renew); got != 0 {
		t.Errorf("pending renewals after the request = %d, want 0", got)
	}
}

func TestWriter_RunsWrittenAfterEachTokenItWrites(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   int
	}{
		{"token obtained", http.StatusOK, 1},
		{"request refused", http.StatusUnauthorized, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTokenEndpoint(t, `{"access_token": "tok-1", "expires_in": 300}`)
			e.status = tt.status
			w, _ := newTestWriter(t, e, inTempDir(t, "token"))
			var calls int
			w.cfg.Written = func() { calls++ }
			_, _ = w.Refresh(context.Background())
			if calls != tt.want {
				t.Errorf("Written calls = %d, want %d", calls, tt.want)
			}
		})
	}
}
