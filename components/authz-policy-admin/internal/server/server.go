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

// Package server holds the routes of authz-policy-admin, the Fiber
// applications that serve them, and the store the public routes read and
// write.
package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/netcracker/qubership-core-lib-go-fiber-server-utils/v3"
	"github.com/valyala/fasthttp"
)

// Logger is the part of the platform logger that the routes and the store
// write to.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// Route is one route of a port: a method, a path in the syntax of Fiber, and
// its handler.
type Route struct {
	Method  string
	Path    string
	Handler fiber.Handler
}

// PrefixMiddleware attaches a Fiber middleware to a path prefix before route
// matching and 404/405 handlers run.
type PrefixMiddleware struct {
	Prefix  string
	Handler fiber.Handler
}

// ReadyStatus reports the readiness state served by GET /ready on the internal
// port (ADR-0091 R14, R17, R20; ADR-0109 R14, R15; ADR-0111 R5).
type ReadyStatus struct {
	Ready    bool
	Stopping bool
	Unmet    []string
}

// Port is how one port of the service is built: the address-independent part
// of the configuration of its application.
type Port struct {
	// Middleware holds prefix middlewares registered after panic recovery and
	// before route matching and 404/405 handlers.
	Middleware []PrefixMiddleware
	// Routes are the routes the port serves.
	Routes []Route
	// BodyLimit is the largest body, in bytes, that the port accepts. Zero
	// leaves the default of Fiber, 4 MiB.
	BodyLimit int
	// Metrics serves the metrics of the default Prometheus registry at
	// [metricsPath].
	Metrics bool
	// WriteTimeout is the maximum duration allowed for writing one response
	// after its handler returns. Zero applies [defaultWriteTimeout].
	WriteTimeout time.Duration
	// OnShutdown, when non-nil, runs synchronously before the HTTP server stops
	// accepting and drains in-flight requests.
	OnShutdown func()
}

// metricsPath is the path of the metrics of a port whose [Port.Metrics] is set.
const metricsPath = "/prometheus"

// headerLimit is the largest size, in bytes, of the request line and the
// headers of a request, the blank line that ends them included. A request
// with more answers 431.
const headerLimit = 10240

// defaultWriteTimeout is the default maximum duration for writing an HTTP
// response after its handler returns, bounding stalled or slow readers so
// obsolete distribution snapshots are not retained indefinitely.
const defaultWriteTimeout = 30 * time.Second

// App returns the application that serves p. The request contexts of its
// routes derive from ctx.
//
// Any prefix middleware in p.Middleware (such as JWT authentication on /access
// for the public port) runs before route matching and 404/405 handlers. After
// middleware succeeds, a path that p.Routes list, and [metricsPath] when
// p.Metrics is set, answers a supported method they do not list with 405 and
// an Allow header that names the methods they do, plus HEAD where they list
// GET. Every other path answers 404.
// Over HTTP/1.1, a request with a Transfer-Encoding other than chunked answers
// 501, and one with two Transfer-Encoding lines 400; over any other version,
// any Transfer-Encoding answers 400; each closes the connection. A route that
// panics answers 500 and the panic is logged. Every answer that the HTTP
// server, the router, or the error handler gives to an error, these included,
// has the body of [errorBody]. The exceptions are the 501 for a method outside
// [fiber.DefaultMethods] and the 431 for more than 16 fields in Trailer, which
// Fiber answers in plain text before routing.
//
// The application registers its metrics in the default Prometheus registry
// when p.Metrics is set, and a second such application in one process fails to
// build. It needs a security middleware registered with the service loader of
// the platform before it is built.
func App(ctx context.Context, p Port, log Logger) (*fiber.App, error) {
	writeTimeout := p.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = defaultWriteTimeout
	}
	builder := fiberserver.New(fiber.Config{
		// No route keeps a string of the request past its answer, so this
		// is a defensive setting: a string the request context returns does
		// not alias the buffer that the server reuses for the next request.
		Immutable:         true,
		StrictRouting:     true,
		CaseSensitive:     true,
		ReduceMemoryUsage: true,
		BodyLimit:         p.BodyLimit,
		ReadBufferSize:    headerLimit,
		WriteTimeout:      writeTimeout,
		ErrorHandler:      errorHandler(log, bodyLimit(p)),
	})
	if p.Metrics {
		builder = builder.WithPrometheus(metricsPath)
	}
	app, err := builder.ProcessWithContext(ctx)
	if err != nil {
		return nil, err
	}
	allowed := map[string][]string{}
	var paths []string
	allow := func(method, path string) {
		if _, seen := allowed[path]; !seen {
			paths = append(paths, path)
		}
		allowed[path] = append(allowed[path], method)
	}
	if p.Metrics {
		allow(http.MethodGet, metricsPath)
	}
	app.Use(recover.New(recover.Config{PanicHandler: panicked}))
	for _, mw := range p.Middleware {
		if mw.Prefix == "" {
			app.Use(mw.Handler)
		} else {
			app.Use(mw.Prefix, mw.Handler)
		}
	}
	for _, r := range p.Routes {
		allow(r.Method, r.Path)
		app.Add([]string{r.Method}, r.Path, r.Handler)
	}
	for _, path := range paths {
		app.All(path, methodNotAllowed(allowHeader(allowed[path])))
	}
	app.Use(func(c fiber.Ctx) error {
		return refuse(c, http.StatusNotFound, "no route for this method and path")
	})
	app.Server().CloseOnShutdown = true
	if p.OnShutdown != nil {
		onShutdown := p.OnShutdown
		app.Hooks().OnPreShutdown(func() error {
			onShutdown()
			return nil
		})
	}
	app.Server().Handler = chunkedOnly(app.Server().Handler)
	return app, nil
}

// panicked turns the panic of a route, with the value r, into a plain error
// that holds r and the stack of the panic. [errorHandler] answers that error
// with 500 whatever r is, a [*fiber.Error] included.
func panicked(_ fiber.Ctx, r any) error {
	return fmt.Errorf("a route panicked: %v\n%s", r, bytes.TrimSpace(debug.Stack()))
}

// bodyLimit returns the largest body, in bytes, that the application of p
// accepts.
func bodyLimit(p Port) int {
	if p.BodyLimit == 0 {
		return fiber.DefaultBodyLimit
	}
	return p.BodyLimit
}

// allowHeader returns the value of the Allow header of a path that serves
// methods: the methods, plus HEAD where GET is among them, as Fiber answers
// HEAD on every GET route.
func allowHeader(methods []string) string {
	if slices.Contains(methods, http.MethodGet) && !slices.Contains(methods, http.MethodHead) {
		methods = append(slices.Clone(methods), http.MethodHead)
	}
	return strings.Join(methods, ", ")
}

// chunkedOnly returns a handler that answers 501 to a request with a
// Transfer-Encoding field whose codings are not all chunked, closes its
// connection, and otherwise calls next. The HTTP server reads a request with
// Transfer-Encoding identity by its Content-Length and drops the field, so the
// handler reads the fields again from the header block as it came. The server
// refuses every other coding itself.
func chunkedOnly(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	notImplemented, _ := json.Marshal(errorBody{Message: http.StatusText(http.StatusNotImplemented), Errors: []errorEntry{}})
	return func(ctx *fasthttp.RequestCtx) {
		codings, err := transferCodings(ctx.Request.Header.RawHeaders())
		if err != nil || slices.ContainsFunc(codings, func(c string) bool { return !strings.EqualFold(c, "chunked") }) {
			ctx.SetConnectionClose()
			ctx.SetStatusCode(http.StatusNotImplemented)
			ctx.SetContentType(fiber.MIMEApplicationJSONCharsetUTF8)
			ctx.SetBody(notImplemented)
			return
		}
		next(ctx)
	}
}

// transferCodings returns the codings that the Transfer-Encoding fields of raw
// name, in their order, each trimmed. raw is a header block as the HTTP server
// received it. transferCodings reads raw again with the header parser of the
// HTTP server, with its special fields kept as ordinary ones, so the lines,
// line ends, folded values, and the end of the block count as they did for the
// request. The Host line before raw keeps the read from failing on a request
// that has none, over a version other than HTTP/1.1. The blank line after raw
// stands in for the bytes that followed the block on the connection: the
// server looks there for a CRLF blank line when the block holds none of its
// own.
func transferCodings(raw []byte) ([]string, error) {
	block := append(append([]byte("GET / HTTP/1.1\r\nHost: re-read\r\n"), raw...), "\r\n\r\n"...)
	var h fasthttp.RequestHeader
	h.DisableSpecialHeader()
	if err := h.Read(bufio.NewReaderSize(bytes.NewReader(block), len(block))); err != nil {
		return nil, err
	}
	var codings []string
	for _, value := range h.PeekAll(fiber.HeaderTransferEncoding) {
		for coding := range strings.SplitSeq(string(value), ",") {
			codings = append(codings, strings.TrimSpace(coding))
		}
	}
	return codings, nil
}

// readyBody is the JSON response body served by GET /ready.
type readyBody struct {
	Status string   `json:"status"`
	Unmet  []string `json:"unmet,omitempty"`
}

// InternalRoutes returns the routes of the internal port: GET /health, which
// answers 200 while the process serves, and GET /ready, which answers 200 once
// ready reports Ready and 503 with unmet conditions (or status "stopping")
// otherwise. The metrics come from [Port.Metrics].
func InternalRoutes(ready func() ReadyStatus) []Route {
	return []Route{
		{http.MethodGet, "/health", func(c fiber.Ctx) error {
			return c.Status(http.StatusOK).JSON(map[string]string{"status": "healthy"})
		}},
		{http.MethodGet, "/ready", func(c fiber.Ctx) error {
			st := ready()
			if st.Stopping {
				return c.Status(http.StatusServiceUnavailable).JSON(readyBody{Status: "stopping"})
			}
			if !st.Ready {
				return c.Status(http.StatusServiceUnavailable).JSON(readyBody{Status: "starting", Unmet: st.Unmet})
			}
			return c.Status(http.StatusOK).JSON(readyBody{Status: "ready"})
		}},
	}
}

// errorBody is the body of an error answer of the service: a message, and the
// errors of the request, empty where the answer has none to name. The 503 of
// GET /ready reports the state of the service and has a body of its own.
type errorBody struct {
	Message string       `json:"message"`
	Errors  []errorEntry `json:"errors"`
}

// errorEntry is one error of a request: its code, a text, and the id or the
// name of the element it concerns, where it concerns one.
type errorEntry struct {
	Code    string `json:"code"`
	Text    string `json:"text"`
	Element string `json:"element,omitempty"`
}

// refuse answers status with message and no errors.
func refuse(c fiber.Ctx, status int, message string) error {
	return answerJSON(c, status, errorBody{Message: message, Errors: []errorEntry{}})
}

// tooLarge answers 413 for a body over limit bytes.
func tooLarge(c fiber.Ctx, limit int) error {
	return answerJSON(c, http.StatusRequestEntityTooLarge, errorBody{
		Message: "the body of the request is too large",
		Errors: []errorEntry{{
			Code: "LIMIT_EXCEEDED",
			Text: "the body of a request is at most " + strconv.Itoa(limit) + " bytes",
		}},
	})
}

// errorHandler returns the error handler of an application that accepts a
// body of at most limit bytes. It answers a [*fiber.Error] with its status and
// the standard text of that status, and one with status 413 as [tooLarge]
// does. Any other error, a [*fiber.Error] with status 500 included, it logs to
// log on one line, with each line break replaced by "; ", and answers with 500.
func errorHandler(log Logger, limit int) fiber.ErrorHandler {
	return func(c fiber.Ctx, err error) error {
		var fe *fiber.Error
		if !errors.As(err, &fe) || fe.Code == http.StatusInternalServerError {
			log.Errorf("answering 500: %s", strings.ReplaceAll(err.Error(), "\n", "; "))
			return refuse(c, http.StatusInternalServerError, "internal error")
		}
		if fe.Code == http.StatusRequestEntityTooLarge {
			return tooLarge(c, limit)
		}
		return refuse(c, fe.Code, http.StatusText(fe.Code))
	}
}

// methodNotAllowed returns the handler that answers 405 with allow as the
// Allow header.
func methodNotAllowed(allow string) fiber.Handler {
	return func(c fiber.Ctx) error {
		c.Set(fiber.HeaderAllow, allow)
		return refuse(c, http.StatusMethodNotAllowed, "method not allowed, supported: "+allow)
	}
}
