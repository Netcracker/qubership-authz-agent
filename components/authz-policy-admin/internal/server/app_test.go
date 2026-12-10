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
	"bufio"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/netcracker/qubership-core-lib-go-fiber-server-utils/v3/security"
	"github.com/netcracker/qubership-core-lib-go/v3/serviceloader"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/valyala/fasthttp/fasthttputil"
)

func init() {
	// [App] builds through the platform's Fiber builder, which needs a
	// security middleware; main registers the same one.
	serviceloader.Register(1, &security.DummyFiberServerSecurityMiddleware{})
}

// handlerFor returns the application of p, built as main builds it, as an
// [http.Handler]. Where p serves metrics, the application registers them in a
// registry of its own, with the collectors of the Go runtime and of the
// process, for as long as t runs.
func handlerFor(t *testing.T, p Port) http.Handler {
	t.Helper()
	return handlerWithContext(t, context.Background(), p)
}

// handlerWithContext is [handlerFor] with request contexts that derive from
// ctx.
func handlerWithContext(t *testing.T, ctx context.Context, p Port) http.Handler {
	t.Helper()
	return appHandler{t: t, listener: serve(t, ctx, p, discardLog{})}
}

// serve builds the application of p, writing to log, as main builds it and
// serves it, until t ends, on the listener it returns. The request contexts of
// the application derive from ctx.
func serve(t *testing.T, ctx context.Context, p Port, log Logger) *fasthttputil.InmemoryListener {
	t.Helper()
	if p.Metrics {
		freshRegistry(t)
	}
	app, err := App(ctx, p, log)
	if err != nil {
		t.Fatalf("App: %v", err)
	}
	ln := fasthttputil.NewInmemoryListener()
	served := make(chan error, 1)
	go func() { served <- app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()
	t.Cleanup(func() {
		if err := app.ShutdownWithTimeout(time.Second); err != nil {
			t.Errorf("shutting the application down: %v", err)
		}
		_ = ln.Close()
		if err := <-served; err != nil {
			t.Errorf("serving the application: %v", err)
		}
	})
	return ln
}

// freshRegistry makes a new registry, with the collectors of the Go runtime
// and of the process, the default Prometheus registry until t ends. The
// metrics an application registers there would otherwise clash with those of
// the application of an earlier test.
func freshRegistry(t *testing.T) {
	t.Helper()
	registerer, gatherer := prometheus.DefaultRegisterer, prometheus.DefaultGatherer
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	prometheus.DefaultRegisterer, prometheus.DefaultGatherer = registry, registry
	t.Cleanup(func() { prometheus.DefaultRegisterer, prometheus.DefaultGatherer = registerer, gatherer })
}

// appHandler serves an application to a [http.Handler] caller. It writes the
// request to a connection to the HTTP server of the application and reads the
// answer from it, so a request the server refuses before it selects a route,
// and before it reads the body, gets the answer of the server.
type appHandler struct {
	t        *testing.T
	listener *fasthttputil.InmemoryListener
}

func (h appHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	out := r.Clone(context.Background())
	out.RequestURI = ""
	if out.ContentLength == 0 && len(out.TransferEncoding) == 0 {
		out.Body = http.NoBody
	}
	resp, body := exchange(h.t, h.listener, out.Method, out.Write)
	for name, values := range resp.Header {
		if name != "Date" {
			w.Header()[name] = values
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

// exchange writes a request with write to a new connection to the
// application served on ln, and returns the answer and its body. method is the
// method of the request, which decides whether the answer has a body. The
// server may answer and close the connection before it reads the whole
// request, so exchange reads the answer while write runs, and the error of
// write is not the outcome.
func exchange(t *testing.T, ln *fasthttputil.InmemoryListener, method string, write func(io.Writer) error) (*http.Response, []byte) {
	t.Helper()
	conn, err := ln.Dial()
	if err != nil {
		t.Fatalf("dialing the application: %v", err)
	}
	defer func() { _ = conn.Close() }()
	go func() { _ = write(conn) }()
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading the body of the answer: %v", err)
	}
	return resp, body
}
