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

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/netcracker/qubership-core-lib-go/v3/configloader"
	"github.com/prometheus/client_golang/prometheus"
)

// /health answers 200 whether the replica is ready or not; /ready answers
// 200 only once it is.
func TestInternalRoutes_AnswerWhileTheProcessServes(t *testing.T) {
	for _, tt := range []struct {
		ready      bool
		path       string
		wantStatus int
		wantBody   string
	}{
		{false, "/health", http.StatusOK, "{\"status\":\"healthy\"}"},
		{false, "/ready", http.StatusServiceUnavailable, "{\"status\":\"starting\"}"},
		{true, "/health", http.StatusOK, "{\"status\":\"healthy\"}"},
		{true, "/ready", http.StatusOK, "{\"status\":\"ready\"}"},
	} {
		t.Run(fmt.Sprintf("%s when ready is %v", tt.path, tt.ready), func(t *testing.T) {
			rec := do(t, handlerFor(t, Port{Routes: InternalRoutes(readyBool(func() bool { return tt.ready })), Metrics: true}), http.MethodGet, tt.path, "")
			if rec.Code != tt.wantStatus || rec.Body.String() != tt.wantBody {
				t.Errorf("GET %s = %d %q, want %d %q", tt.path, rec.Code, rec.Body.String(), tt.wantStatus, tt.wantBody)
			}
		})
	}
}

func TestInternalRoutes_ServeTheMetricsOfTheProcess(t *testing.T) {
	rec := do(t, handlerFor(t, Port{Routes: InternalRoutes(readyBool(func() bool { return true })), Metrics: true}), http.MethodGet, "/prometheus", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "go_goroutines ") {
		t.Errorf("GET /prometheus = %d, want 200 with the metric go_goroutines; body:\n%.500s", rec.Code, rec.Body.String())
	}
}

// The key is sent as plain text whatever it looks like, so a client reads a
// key that begins like an HTML document as text.
func TestPublicRoutes_ServeTheDefaultTenantAsPlainText(t *testing.T) {
	const key = "<!DOCTYPE html>"
	rec := do(t, handlerFor(t, newServer(t, nil, discardLog{}, key).PublicPort()), http.MethodGet, defaultTenantPath, "")
	if got := rec.Header().Get("Content-Type"); rec.Code != http.StatusOK || got != "text/plain; charset=utf-8" || rec.Body.String() != key {
		t.Errorf("GET %s = %d, Content-Type %q, body %q, want 200, %q, %q",
			defaultTenantPath, rec.Code, got, rec.Body.String(), "text/plain; charset=utf-8", key)
	}
}

// A supported method that no route of a served path lists answers 405 with an
// Allow header, and any other path answers 404.
func TestApp_AnUnlistedMethodAnswers405OnAServedPathAnd404Elsewhere(t *testing.T) {
	public := newServer(t, nil, discardLog{}, "acme").PublicPort()
	internal := Port{Routes: InternalRoutes(readyBool(func() bool { return true })), Metrics: true}
	for _, tt := range []struct {
		name       string
		port       Port
		path       string
		wantStatus int
		wantAllow  string
		wantBody   string
	}{
		{"a simplified-policy path", public, policiesPath + "BSS", http.StatusMethodNotAllowed, "GET, PUT, HEAD",
			`{"message":"method not allowed, supported: GET, PUT, HEAD","errors":[]}`},
		{"the allDomains path", public, allDomainsPath, http.StatusMethodNotAllowed, "GET, PUT, HEAD",
			`{"message":"method not allowed, supported: GET, PUT, HEAD","errors":[]}`},
		{"the policySets collection path", public, policySetsPath, http.StatusMethodNotAllowed, "POST",
			`{"message":"method not allowed, supported: POST","errors":[]}`},
		{"a policySet lifecycle activate path", public, policySetBase + "11111111-1111-4111-8111-111111111111/activate", http.StatusMethodNotAllowed, "PATCH",
			`{"message":"method not allowed, supported: PATCH","errors":[]}`},
		{"a policySet lifecycle deactivate path", public, policySetBase + "11111111-1111-4111-8111-111111111111/deactivate", http.StatusMethodNotAllowed, "PATCH",
			`{"message":"method not allowed, supported: PATCH","errors":[]}`},
		{"a policySet lifecycle draft path", public, policySetBase + "11111111-1111-4111-8111-111111111111/draft", http.StatusMethodNotAllowed, "PATCH",
			`{"message":"method not allowed, supported: PATCH","errors":[]}`},
		{"a policySet lifecycle archive path", public, policySetBase + "11111111-1111-4111-8111-111111111111/archive", http.StatusMethodNotAllowed, "PATCH",
			`{"message":"method not allowed, supported: PATCH","errors":[]}`},
		{"a domain obligations path", public, "/access/v2/obligations/domainObligations/BSS", http.StatusMethodNotAllowed, "PUT",
			`{"message":"method not allowed, supported: PUT","errors":[]}`},
		{"the permissions list path", public, permissionsListPath, http.StatusMethodNotAllowed, "GET, HEAD",
			`{"message":"method not allowed, supported: GET, HEAD","errors":[]}`},
		{"a permissions by role path", public, "/access/v1/permissions/list/ROLE_ADMIN", http.StatusMethodNotAllowed, "GET, HEAD",
			`{"message":"method not allowed, supported: GET, HEAD","errors":[]}`},
		{"the permissions assign path", public, permissionsAssignPath, http.StatusMethodNotAllowed, "POST",
			`{"message":"method not allowed, supported: POST","errors":[]}`},
		{"the v3 polling path", public, "/access/v3/config/polling", http.StatusMethodNotAllowed, "GET, HEAD",
			`{"message":"method not allowed, supported: GET, HEAD","errors":[]}`},
		{"a path under access that no route serves", public, "/access/v1/unknown", http.StatusNotFound, "",
			`{"message":"no route for this method and path","errors":[]}`},
		{"the health probe", internal, "/health", http.StatusMethodNotAllowed, "GET, HEAD",
			`{"message":"method not allowed, supported: GET, HEAD","errors":[]}`},
		{"the metrics", internal, "/prometheus", http.StatusMethodNotAllowed, "GET, HEAD",
			`{"message":"method not allowed, supported: GET, HEAD","errors":[]}`},
		{"a path of the public port on the internal port", internal, policiesPath + "BSS", http.StatusNotFound, "",
			`{"message":"no route for this method and path","errors":[]}`},
		{"a path with no GET route", Port{Routes: []Route{{http.MethodPut, "/put", answerOK}}}, "/put",
			http.StatusMethodNotAllowed, "PUT", `{"message":"method not allowed, supported: PUT","errors":[]}`},
		{"a path with a HEAD route beside its GET route",
			Port{Routes: []Route{{http.MethodGet, "/get", answerOK}, {http.MethodHead, "/get", answerOK}}}, "/get",
			http.StatusMethodNotAllowed, "GET, HEAD", `{"message":"method not allowed, supported: GET, HEAD","errors":[]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, handlerFor(t, tt.port), http.MethodDelete, tt.path, "")
			if allow := rec.Header().Get("Allow"); rec.Code != tt.wantStatus || allow != tt.wantAllow || rec.Body.String() != tt.wantBody {
				t.Errorf("DELETE %s = %d, Allow %q, body %s; want %d, Allow %q, body %s",
					tt.path, rec.Code, allow, rec.Body, tt.wantStatus, tt.wantAllow, tt.wantBody)
			}
		})
	}
	t.Run("the policySets item path answers 405 on PUT with Allow", func(t *testing.T) {
		rec := do(t, handlerFor(t, public), http.MethodPut, policySetBase+"11111111-1111-4111-8111-111111111111", "")
		const wantAllow = "GET, PATCH, POST, DELETE, HEAD"
		const wantBody = `{"message":"method not allowed, supported: GET, PATCH, POST, DELETE, HEAD","errors":[]}`
		if allow := rec.Header().Get("Allow"); rec.Code != http.StatusMethodNotAllowed || allow != wantAllow || rec.Body.String() != wantBody {
			t.Errorf("PUT policySets/:id = %d, Allow %q, body %s; want 405, Allow %q, body %s",
				rec.Code, allow, rec.Body, wantAllow, wantBody)
		}
	})
}

// A method outside [fiber.DefaultMethods] answers 501 in plain text before
// routing on both ports, whether or not a route serves the path.
func TestApp_AnUnsupportedMethodAnswers501BeforeRouting(t *testing.T) {
	public := newServer(t, nil, discardLog{}, "acme").PublicPort()
	internal := Port{Routes: InternalRoutes(readyBool(func() bool { return true })), Metrics: true}
	for _, tt := range []struct {
		name   string
		port   Port
		method string
		path   string
	}{
		{"BREW on a served path of the public port", public, "BREW", policiesPath + "BSS"},
		{"BREW on an unserved path of the public port", public, "BREW", "/access/v1/unknown"},
		{"BREW on the health probe of the internal port", internal, "BREW", "/health"},
		{"UNLISTED-METHOD on a served path of the public port", public, "UNLISTED-METHOD", policiesPath + "BSS"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, handlerFor(t, tt.port), tt.method, tt.path, "")
			gotType := rec.Header().Get("Content-Type")
			gotAllow := rec.Header().Get("Allow")
			if rec.Code != http.StatusNotImplemented || gotType != fiber.MIMETextPlainCharsetUTF8 ||
				gotAllow != "" || rec.Body.String() != http.StatusText(http.StatusNotImplemented) {
				t.Errorf("%s %s = %d, Content-Type %q, Allow %q, body %q; want 501, %q, \"\", %q",
					tt.method, tt.path, rec.Code, gotType, gotAllow, rec.Body.String(),
					fiber.MIMETextPlainCharsetUTF8, http.StatusText(http.StatusNotImplemented))
			}
		})
	}
}

// The server refuses a body over the limit of the port whatever the method
// and the path, before it selects a route.
func TestApp_RefusesABodyOverTheLimitOfThePort(t *testing.T) {
	public := newServer(t, nil, discardLog{}, "acme").PublicPort()
	internal := Port{Routes: InternalRoutes(readyBool(func() bool { return true })), Metrics: true}
	for _, tt := range []struct {
		name     string
		port     Port
		request  string
		wantBody string
	}{
		{"a Content-Length of 40 MiB with an unknown method on a path no route serves", public,
			"BREW /access/v1/unknown HTTP/1.1\r\nHost: authz-policy-admin.test\r\nContent-Length: 41943040\r\n\r\n",
			`{"message":"the body of the request is too large","errors":[{"code":"LIMIT_EXCEEDED","text":"the body of a request is at most 10485760 bytes"}]}`},
		{"a chunked body of 10 MiB and one byte on a route that reads the body", public,
			"PUT " + policiesPath + "LARGE HTTP/1.1\r\nHost: authz-policy-admin.test\r\nAuthorization: " + testAuthHeader() + "\r\n" +
				"Transfer-Encoding: chunked\r\n\r\na00001\r\n" + strings.Repeat(" ", 10485761) + "\r\n0\r\n\r\n",
			`{"message":"the body of the request is too large","errors":[{"code":"LIMIT_EXCEEDED","text":"the body of a request is at most 10485760 bytes"}]}`},
		{"a Content-Length of 5 MiB on the internal port", internal,
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nContent-Length: 5242880\r\n\r\n",
			`{"message":"the body of the request is too large","errors":[{"code":"LIMIT_EXCEEDED","text":"the body of a request is at most 4194304 bytes"}]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := exchange(t, serve(t, context.Background(), tt.port, discardLog{}), "", writeString(tt.request))
			if resp.StatusCode != http.StatusRequestEntityTooLarge || string(body) != tt.wantBody {
				t.Errorf("answered %d %s, want 413 %s", resp.StatusCode, body, tt.wantBody)
			}
		})
	}
}

// A chunked body of exactly the limit of the public port is read and stored.
func TestApp_StoresAChunkedBodyOfExactlyTheLimit(t *testing.T) {
	req := httptest.NewRequest(http.MethodPut, policiesPath+"LARGE", strings.NewReader(policiesPaddedTo(maxBodyBytes)))
	req.Header.Set("Authorization", testAuthHeader())
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength, req.TransferEncoding = -1, []string{"chunked"}
	rec := httptest.NewRecorder()
	newTestServer(t).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("PUT %s with a chunked body of %d bytes = %d %s, want 200", policiesPath+"LARGE", maxBodyBytes, rec.Code, rec.Body)
	}
}

// Transfer-Encoding identity answers 501 too, although the server reads such
// a request by its Content-Length, so the rows with identity vary what the
// server's own parser accepts around the field: the case of its name and
// value, a folded value, and bare LF line ends.
func TestApp_RefusesATransferEncodingOtherThanChunked(t *testing.T) {
	internal := Port{Routes: InternalRoutes(readyBool(func() bool { return true })), Metrics: true}
	const notImplemented = `{"message":"Not Implemented","errors":[]}`
	const healthy = `{"status":"healthy"}`
	for _, tt := range []struct {
		name       string
		request    string
		wantStatus int
		wantBody   string
	}{
		{"gzip then chunked",
			"PUT /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
			http.StatusNotImplemented, notImplemented},
		{"identity with a Content-Length",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nTransfer-Encoding: identity\r\nContent-Length: 2\r\n\r\nab",
			http.StatusNotImplemented, notImplemented},
		{"identity in upper case under a lower-case name",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\ntransfer-encoding: IDENTITY\r\n\r\n",
			http.StatusNotImplemented, notImplemented},
		{"two lines, identity then chunked",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nTransfer-Encoding: identity\r\n" +
				"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			http.StatusBadRequest, `{"message":"Bad Request","errors":[]}`},
		{"two lines, chunked then chunked",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nTransfer-Encoding: chunked\r\n" +
				"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			http.StatusBadRequest, `{"message":"Bad Request","errors":[]}`},
		{"identity on the metrics path",
			"GET /prometheus HTTP/1.1\r\nHost: authz-policy-admin.test\r\nTransfer-Encoding: identity\r\n\r\n",
			http.StatusNotImplemented, notImplemented},
		{"identity after a line that ends in a bare LF",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\nTransfer-Encoding: identity\r\n\r\n",
			http.StatusNotImplemented, notImplemented},
		{"identity as the folded value of Transfer-Encoding",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nTransfer-Encoding:\r\n identity\r\n\r\n",
			http.StatusNotImplemented, notImplemented},
		{"chunked",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			http.StatusOK, healthy},
		{"chunked with headers of 10240 bytes",
			strings.TrimSuffix(withHeadersOf(10240-len("Transfer-Encoding: chunked\r\n")), "\r\n") +
				"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			http.StatusOK, healthy},
		{"no Transfer-Encoding",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\n\r\n",
			http.StatusOK, healthy},
		{"a folded line of another field that names Transfer-Encoding identity",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nX-Note: a\r\n Transfer-Encoding: identity\r\n\r\n",
			http.StatusOK, healthy},
		{"HTTP/1.0 with a folded line of another field that names Transfer-Encoding identity",
			"GET /health HTTP/1.0\r\nX-Note: a\r\n Transfer-Encoding: identity\r\n\r\n",
			http.StatusOK, healthy},
		{"HTTP/1.0 with a field and no Host",
			"GET /health HTTP/1.0\r\nUser-Agent: probe\r\n\r\n",
			http.StatusOK, healthy},
		{"HTTP/1.0 with no field",
			"GET /health HTTP/1.0\r\n\r\n",
			http.StatusOK, healthy},
		{"HTTP/1.0 with chunked",
			"GET /health HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			http.StatusBadRequest, `{"message":"Bad Request","errors":[]}`},
		{"a bare-LF blank line before a body",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nContent-Length: 4\n\n\r\n\r\n",
			http.StatusOK, healthy},
		{"a bare-LF blank line after Transfer-Encoding identity",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nTransfer-Encoding: identity\r\nContent-Length: 4\n\n\r\n\r\n",
			http.StatusNotImplemented, notImplemented},
		{"a CRLF line, then a bare-LF blank line and a pipelined request",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\n\nGET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\n\r\n",
			http.StatusOK, healthy},
		{"bare LF throughout, then a pipelined request",
			"GET /health HTTP/1.1\nHost: authz-policy-admin.test\n\nGET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\n\r\n",
			http.StatusOK, healthy},
		{"a bare-LF field line, then a CRLF blank line and a pipelined request",
			"GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\n\r\nGET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\n\r\n",
			http.StatusOK, healthy},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := exchange(t, serve(t, context.Background(), internal, discardLog{}), "", writeString(tt.request))
			if resp.StatusCode != tt.wantStatus || string(body) != tt.wantBody {
				t.Errorf("answered %d %s, want %d %s", resp.StatusCode, body, tt.wantStatus, tt.wantBody)
			}
			// A refusal closes the connection; so does any answer to HTTP/1.0,
			// which keeps no connection alive unless asked to.
			refused := tt.wantStatus != http.StatusOK
			if wantClose := refused || strings.Contains(tt.request, " HTTP/1.0\r\n"); resp.Close != wantClose {
				t.Errorf("Connection: close = %t, want %t", resp.Close, wantClose)
			}
			if got := resp.Header.Get("Content-Type"); refused && got != fiber.MIMEApplicationJSONCharsetUTF8 {
				t.Errorf("Content-Type = %q, want %q", got, fiber.MIMEApplicationJSONCharsetUTF8)
			}
		})
	}
}

// A header block that the HTTP server cannot read gives no codings and the
// error of the read, which [chunkedOnly] refuses; the server refuses such a
// block before any handler, so only a direct call reaches it.
func TestTransferCodings_ReturnsTheErrorOfABlockItCannotRead(t *testing.T) {
	codings, err := transferCodings([]byte("Transfer-Encoding identity\r\n\r\n"))
	if err == nil || codings != nil {
		t.Errorf("transferCodings of a field without a colon = %q, %v, want no codings and an error", codings, err)
	}
}

// withHeadersOf returns a GET /health whose request line and headers, the
// blank line that ends them included, are size bytes.
func withHeadersOf(size int) string {
	const head = "GET /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nX-Padding: "
	return head + strings.Repeat("a", size-len(head)-len("\r\n\r\n")) + "\r\n\r\n"
}

// A request line and headers of 10240 bytes are read; one byte more answers
// 431 in the body of every error, before any route runs.
func TestApp_RefusesHeadersOverTheLimit(t *testing.T) {
	internal := Port{Routes: InternalRoutes(readyBool(func() bool { return true })), Metrics: true}
	for _, tt := range []struct {
		size       int
		wantStatus int
		wantBody   string
	}{
		{10240, http.StatusOK, `{"status":"healthy"}`},
		{10241, http.StatusRequestHeaderFieldsTooLarge, `{"message":"Request Header Fields Too Large","errors":[]}`},
	} {
		t.Run(fmt.Sprintf("%d bytes", tt.size), func(t *testing.T) {
			resp, body := exchange(t, serve(t, context.Background(), internal, discardLog{}), "", writeString(withHeadersOf(tt.size)))
			if resp.StatusCode != tt.wantStatus || string(body) != tt.wantBody {
				t.Errorf("answered %d %s, want %d %s", resp.StatusCode, body, tt.wantStatus, tt.wantBody)
			}
		})
	}
}

// The limit of the headers stays 10240 bytes whatever the platform property
// that would set it says: a smaller number, a larger one, or no number at all,
// which the platform would refuse with a panic.
func TestApp_KeepsTheHeaderLimitWhateverThePlatformPropertySays(t *testing.T) {
	for _, tt := range []struct {
		value      string
		size       int
		wantStatus int
	}{
		{"4096", 10240, http.StatusOK},
		{"ten kilobytes", 10240, http.StatusOK},
		{"40960", 10241, http.StatusRequestHeaderFieldsTooLarge},
	} {
		t.Run(tt.value, func(t *testing.T) {
			t.Cleanup(func() { configloader.Init(configloader.EnvPropertySource()) })
			t.Setenv("HTTP_BUFFER_HEADER_MAX_SIZE", tt.value)
			configloader.Init(configloader.EnvPropertySource())
			internal := Port{Routes: InternalRoutes(readyBool(func() bool { return true })), Metrics: true}
			resp, body := exchange(t, serve(t, context.Background(), internal, discardLog{}), "", writeString(withHeadersOf(tt.size)))
			if resp.StatusCode != tt.wantStatus {
				t.Errorf("headers of %d bytes with HTTP_BUFFER_HEADER_MAX_SIZE=%q answered %d %s, want %d",
					tt.size, tt.value, resp.StatusCode, body, tt.wantStatus)
			}
		})
	}
}

// More than 16 names in Trailer answer 431 in plain text before routing,
// without the body of [errorBody]. 16 names are read. An unsupported method
// answers 501 before the Trailer field-count check runs.
func TestApp_AnswersMoreThan16TrailerNamesWith431InPlainText(t *testing.T) {
	internal := Port{Routes: InternalRoutes(readyBool(func() bool { return true })), Metrics: true}
	trailer := func(method string, n int) string {
		names := make([]string, n)
		for i := range names {
			names[i] = fmt.Sprintf("X-Trailer-%d", i+1)
		}
		return method + " /health HTTP/1.1\r\nHost: authz-policy-admin.test\r\nTrailer: " + strings.Join(names, ", ") + "\r\n\r\n"
	}
	for _, tt := range []struct {
		name            string
		method          string
		names           int
		wantStatus      int
		wantContentType string
	}{
		{"16 names", http.MethodGet, 16, http.StatusOK, fiber.MIMEApplicationJSONCharsetUTF8},
		{"17 names", http.MethodGet, 17, http.StatusRequestHeaderFieldsTooLarge, fiber.MIMETextPlainCharsetUTF8},
		{"unsupported method with 17 names", "BREW", 17, http.StatusNotImplemented, fiber.MIMETextPlainCharsetUTF8},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := exchange(t, serve(t, context.Background(), internal, discardLog{}), "", writeString(trailer(tt.method, tt.names)))
			if got := resp.Header.Get("Content-Type"); resp.StatusCode != tt.wantStatus || got != tt.wantContentType {
				t.Errorf("answered %d %q %s, want %d %q", resp.StatusCode, got, body, tt.wantStatus, tt.wantContentType)
			}
		})
	}
}

// A PUT whose Content-Encoding lines name a coding other than identity, in a
// line of its own or in a list, answers 415; identity repeated in any case,
// in lines or in a list, and an empty Content-Encoding are read.
func TestPublicRoutes_RefuseAContentEncodingOtherThanIdentity(t *testing.T) {
	h := newTestServer(t)
	for _, tt := range []struct {
		name       string
		encodings  []string
		wantStatus int
	}{
		{"identity, then gzip in a second line", []string{"identity", "gzip"}, http.StatusUnsupportedMediaType},
		{"identity and gzip in one list", []string{"identity, gzip"}, http.StatusUnsupportedMediaType},
		{"identity in two lines, in two cases", []string{"identity", "IDENTITY"}, http.StatusOK},
		{"identity in one list, in two cases", []string{"identity, IDENTITY"}, http.StatusOK},
		{"an empty Content-Encoding", []string{""}, http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, policiesPath+"ENCODED", strings.NewReader("[]"))
			req.Header.Set("Authorization", testAuthHeader())
			req.Header.Set("Content-Type", "application/json")
			for _, e := range tt.encodings {
				req.Header.Add("Content-Encoding", e)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tt.wantStatus {
				t.Errorf("PUT with Content-Encoding %q = %d %s, want %d", tt.encodings, rec.Code, rec.Body, tt.wantStatus)
			}
		})
	}
}

// writeString returns a write for [exchange] that writes s as it is.
func writeString(s string) func(io.Writer) error {
	return func(w io.Writer) error {
		_, err := io.WriteString(w, s)
		return err
	}
}

// answerOK answers 200 with no body.
func answerOK(c fiber.Ctx) error { return c.SendStatus(http.StatusOK) }

// A route that fails answers 500 without the reason and logs the reason in
// one line: an error the route returns, an error of Fiber with the status
// 500, and a panic, with its stack, whatever its value, an error of Fiber
// with another status included. The application answers the next request.
func TestApp_ARouteThatFailsAnswers500AndIsLogged(t *testing.T) {
	for _, tt := range []struct {
		name    string
		handler fiber.Handler
		wantLog string
		// stack is set where the log line goes on, after wantLog, with the
		// stack of a panic, its line breaks replaced with "; ".
		stack bool
	}{
		{"an error of the route", func(fiber.Ctx) error { return errors.New("the route failed") },
			"answering 500: the route failed", false},
		{"an error of Fiber with the status 500",
			func(fiber.Ctx) error { return fiber.NewError(http.StatusInternalServerError, "fiber failed") },
			"answering 500: fiber failed", false},
		{"a panic with a string", func(fiber.Ctx) error { panic("the route broke") },
			"answering 500: a route panicked: the route broke; goroutine ", true},
		{"a panic with an error of Fiber with the status 418", func(fiber.Ctx) error { panic(fiber.ErrTeapot) },
			"answering 500: a route panicked: I'm a teapot; goroutine ", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := &recordLog{}
			failing := Port{Routes: []Route{{http.MethodGet, "/fail", tt.handler}, {http.MethodGet, "/ok", answerOK}}}
			h := appHandler{t: t, listener: serve(t, context.Background(), failing, log)}
			got := do(t, h, http.MethodGet, "/fail", "")
			if got.Code != http.StatusInternalServerError || got.Body.String() != internalErrorBody {
				t.Errorf("GET /fail = %d %s, want 500 %s", got.Code, got.Body, internalErrorBody)
			}
			lines := log.lines()
			switch {
			case len(lines) != 1:
				t.Errorf("logged %q, want one line", lines)
			case tt.stack && (!strings.HasPrefix(lines[0], tt.wantLog) || strings.Contains(lines[0], "\n")):
				t.Errorf("logged %q, want one line that begins with %q", lines[0], tt.wantLog)
			case !tt.stack && lines[0] != tt.wantLog:
				t.Errorf("logged %q, want %q", lines[0], tt.wantLog)
			}
			if next := do(t, h, http.MethodGet, "/ok", ""); next.Code != http.StatusOK {
				t.Errorf("GET /ok after GET /fail = %d %s, want 200", next.Code, next.Body)
			}
		})
	}
}

// The metrics of an application go to the default Prometheus registry, so a
// second application with metrics in one process fails to build.
func TestApp_ASecondApplicationWithMetricsFailsToBuild(t *testing.T) {
	freshRegistry(t)
	withMetrics := Port{Routes: InternalRoutes(readyBool(func() bool { return true })), Metrics: true}
	if _, err := App(context.Background(), withMetrics, discardLog{}); err != nil {
		t.Fatalf("the first App = %v, want an application", err)
	}
	app, err := App(context.Background(), withMetrics, discardLog{})
	var registered prometheus.AlreadyRegisteredError
	if app != nil || !errors.As(err, &registered) {
		t.Errorf("the second App = %v, %v, want no application and a prometheus.AlreadyRegisteredError", app, err)
	}
}
