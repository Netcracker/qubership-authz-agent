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
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	dbaasbase "github.com/netcracker/qubership-core-lib-go-dbaas-base-client/v3"
	basemodel "github.com/netcracker/qubership-core-lib-go-dbaas-base-client/v3/model"
	"github.com/netcracker/qubership-core-lib-go-dbaas-base-client/v3/model/rest"
	pgdbaas "github.com/netcracker/qubership-core-lib-go-dbaas-postgres-client/v4"
	"github.com/netcracker/qubership-core-lib-go/v3/configloader"
	"github.com/netcracker/qubership-core-lib-go/v3/security"
	"github.com/netcracker/qubership-core-lib-go/v3/serviceloader"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/valyala/fasthttp"

	"authz-agent/components/authz-policy-admin/internal/validate"
)

const (
	pollPath  = "/access/v3/config/polling"
	hashA64   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB64   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	hashC64   = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	hashOther = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func recvWithin[T any](t *testing.T, ch <-chan T, timeout time.Duration, desc string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(timeout):
		t.Fatalf("%s did not complete within %v", desc, timeout)
		var zero T
		return zero
	}
}

func fetchV3Hashes(t *testing.T, mux http.Handler) collectionHashes {
	t.Helper()
	hashOf := func(path string) string {
		rec := do(t, mux, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s, want 200", path, rec.Code, rec.Body)
		}
		var env struct {
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("GET %s decode JSON: %v", path, err)
		}
		if len(env.Hash) != v3HashHexLen {
			t.Fatalf("GET %s hash = %q, want 64-char hex", path, env.Hash)
		}
		return env.Hash
	}
	v3PS := hashOf("/access/v3/config/policySets")
	v4PS := hashOf("/access/v4/config/policySets")
	if v3PS != v4PS {
		t.Fatalf("v3 policySets hash %q != v4 policySets hash %q", v3PS, v4PS)
	}
	return collectionHashes{
		policySets:  v3PS,
		pips:        hashOf("/access/v3/config/pips"),
		obligations: hashOf("/access/v3/config/obligations"),
	}
}

func pollQueryPath(ps, pip, obl, timeout string) string {
	var parts []string
	if ps != "" {
		parts = append(parts, "policy_sets_hash="+ps)
	}
	if pip != "" {
		parts = append(parts, "pips_hash="+pip)
	}
	if obl != "" {
		parts = append(parts, "obligations_hash="+obl)
	}
	if timeout != "" {
		parts = append(parts, "timeout="+timeout)
	}
	if len(parts) == 0 {
		return pollPath
	}
	return pollPath + "?" + strings.Join(parts, "&")
}

func decodePollingBody(t *testing.T, rec *httptest.ResponseRecorder) pollingResponse {
	t.Helper()
	var got pollingResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode polling response %q: %v", rec.Body.String(), err)
	}
	return got
}

func TestParsePollQuery_AcceptsValidQueries(t *testing.T) {
	for _, tt := range []struct {
		name        string
		raw         string
		maxHold     time.Duration
		wantHold    time.Duration
		wantPS      string
		wantPIPs    string
		wantObl     string
		wantHasPS   bool
		wantHasPIPs bool
		wantHasObl  bool
	}{
		{
			name:     "empty query defaults to maxHold",
			raw:      "",
			maxHold:  25 * time.Second,
			wantHold: 25 * time.Second,
		},
		{
			name:     "empty timeout defaults to maxHold",
			raw:      "timeout=",
			maxHold:  25 * time.Second,
			wantHold: 25 * time.Second,
		},
		{
			name:     "zero timeout defaults to maxHold",
			raw:      "timeout=0",
			maxHold:  25 * time.Second,
			wantHold: 25 * time.Second,
		},
		{
			name:     "signed negative zero defaults to maxHold",
			raw:      "timeout=-0",
			maxHold:  25 * time.Second,
			wantHold: 25 * time.Second,
		},
		{
			name:     "percent-encoded plus zero defaults to maxHold",
			raw:      "timeout=%2B0",
			maxHold:  25 * time.Second,
			wantHold: 25 * time.Second,
		},
		{
			name:     "negative timeout defaults to maxHold",
			raw:      "timeout=-5",
			maxHold:  25 * time.Second,
			wantHold: 25 * time.Second,
		},
		{
			name:     "huge negative overflow defaults to maxHold",
			raw:      "timeout=-999999999999999999999999999999",
			maxHold:  25 * time.Second,
			wantHold: 25 * time.Second,
		},
		{
			name:     "positive timeout below maxHold",
			raw:      "timeout=7",
			maxHold:  25 * time.Second,
			wantHold: 7 * time.Second,
		},
		{
			name:     "positive timeout equal to maxHold",
			raw:      "timeout=25",
			maxHold:  25 * time.Second,
			wantHold: 25 * time.Second,
		},
		{
			name:     "positive timeout above maxHold clamps to maxHold",
			raw:      "timeout=120",
			maxHold:  25 * time.Second,
			wantHold: 25 * time.Second,
		},
		{
			name:     "huge positive overflow clamps to maxHold",
			raw:      "timeout=999999999999999999999999999999",
			maxHold:  25 * time.Second,
			wantHold: 25 * time.Second,
		},
		{
			name:     "percent-encoded plus sign and leading zeros",
			raw:      "timeout=%2B000010",
			maxHold:  25 * time.Second,
			wantHold: 10 * time.Second,
		},
		{
			name:     "sub-second maxHold clamps 1s timeout",
			raw:      "timeout=1",
			maxHold:  200 * time.Millisecond,
			wantHold: 200 * time.Millisecond,
		},
		{
			name:     "fractional maxHold keeps 1s timeout below 1500ms",
			raw:      "timeout=1",
			maxHold:  1500 * time.Millisecond,
			wantHold: time.Second,
		},
		{
			name:     "percent-encoded timeout key",
			raw:      "time%6fut=3",
			maxHold:  25 * time.Second,
			wantHold: 3 * time.Second,
		},
		{
			name:        "first-wins repeated hashes and ignores unknown params",
			raw:         "extra=1&policy_sets_hash=" + hashA64 + "&policy_sets_hash=" + hashOther + "&pips_hash=" + hashB64 + "&pips_hash=short&obligations_hash=" + hashC64 + "&obligations_hash=",
			maxHold:     25 * time.Second,
			wantHold:    25 * time.Second,
			wantPS:      hashA64,
			wantPIPs:    hashB64,
			wantObl:     hashC64,
			wantHasPS:   true,
			wantHasPIPs: true,
			wantHasObl:  true,
		},
		{
			name:      "non-64-char hash marks hasFlag false without error",
			raw:       "policy_sets_hash=short&pips_hash=" + hashB64 + "00&obligations_hash=",
			maxHold:   25 * time.Second,
			wantHold:  25 * time.Second,
			wantHasPS: false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			q, ok := parsePollQuery([]byte(tt.raw), tt.maxHold)
			if !ok {
				t.Fatalf("parsePollQuery(%q, %v) ok = false, want true", tt.raw, tt.maxHold)
			}
			if q.hold != tt.wantHold {
				t.Errorf("parsePollQuery(%q).hold = %v, want %v", tt.raw, q.hold, tt.wantHold)
			}
			if q.hasPolicySets != tt.wantHasPS || (tt.wantHasPS && string(q.policySetsHash[:]) != tt.wantPS) {
				t.Errorf("parsePollQuery(%q) policySets = (%v, %q), want (%v, %q)",
					tt.raw, q.hasPolicySets, string(q.policySetsHash[:]), tt.wantHasPS, tt.wantPS)
			}
			if q.hasPIPs != tt.wantHasPIPs || (tt.wantHasPIPs && string(q.pipsHash[:]) != tt.wantPIPs) {
				t.Errorf("parsePollQuery(%q) pips = (%v, %q), want (%v, %q)",
					tt.raw, q.hasPIPs, string(q.pipsHash[:]), tt.wantHasPIPs, tt.wantPIPs)
			}
			if q.hasObligations != tt.wantHasObl || (tt.wantHasObl && string(q.obligationsHash[:]) != tt.wantObl) {
				t.Errorf("parsePollQuery(%q) obligations = (%v, %q), want (%v, %q)",
					tt.raw, q.hasObligations, string(q.obligationsHash[:]), tt.wantHasObl, tt.wantObl)
			}
		})
	}
}

func TestParsePollQuery_RejectsInvalidTimeout(t *testing.T) {
	for _, tt := range []struct {
		name string
		raw  string
	}{
		{"alphabetic", "timeout=abc"},
		{"decimal float", "timeout=1.5"},
		{"duration suffix", "timeout=10s"},
		{"raw plus decodes to space", "timeout=+5"},
		{"leading encoded space", "timeout=%205"},
		{"trailing encoded space", "timeout=5%20"},
		{"lone plus", "timeout=%2B"},
		{"lone minus", "timeout=-"},
		{"malformed percent escape", "timeout=%ZZ"},
		{"second occurrence invalid after valid first", "timeout=1&timeout=bad"},
		{"first occurrence invalid before valid second", "timeout=bad&timeout=1"},
		{"second occurrence invalid after empty first", "timeout=&timeout=bad"},
		{"percent-encoded key with invalid value", "time%6fut=bad"},
		{"repeated valid timeouts refused (ADR-0110 R10)", "timeout=4&timeout=9"},
		{"repeated empty and positive timeout refused (ADR-0110 R10)", "timeout=&timeout=2"},
		{"repeated percent-encoded timeout key refused (ADR-0110 R10)", "timeout=5&time%6fut=5"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, ok := parsePollQuery([]byte(tt.raw), maxPollHold); ok {
				t.Errorf("parsePollQuery(%q) ok = true, want false", tt.raw)
			}
		})
	}
}

func TestParsePollQuery_ZeroAllocationsOnFourThousandParams(t *testing.T) {
	var b strings.Builder
	b.WriteString(pollPath)
	b.WriteByte('?')
	for i := range 4000 {
		if i > 0 {
			b.WriteByte('&')
		}
		fmt.Fprintf(&b, "k%d=v%d", i, i)
	}
	b.WriteString("&policy_sets_hash=" + hashA64 + "&pips_hash=" + hashB64 + "&obligations_hash=" + hashC64 + "&timeout=15")
	rawURI := b.String()

	var ctx fasthttp.RequestCtx
	ctx.Request.SetRequestURI(rawURI)
	queryBytes := ctx.Request.URI().QueryString()

	allocs := testing.AllocsPerRun(50, func() {
		q, ok := parsePollQuery(queryBytes, maxPollHold)
		if !ok || q.hold != 15*time.Second || !q.hasPolicySets {
			t.Fatalf("unexpected parse result: ok=%v hold=%v", ok, q.hold)
		}
	})
	if allocs != 0 {
		t.Errorf("parsePollQuery(4000 params) allocs = %.1f, want 0", allocs)
	}

	// Negative control: fasthttp URI.QueryArgs allocates when parsing 4,000 params.
	controlAllocs := testing.AllocsPerRun(5, func() {
		var fresh fasthttp.RequestCtx
		fresh.Request.SetRequestURI(rawURI)
		_ = fresh.Request.URI().QueryArgs().Peek("timeout")
	})
	if controlAllocs == 0 {
		t.Error("control URI().QueryArgs() reported 0 allocs, expected > 0")
	}
}

func TestPolling_ReleasesLargeRequestBodyAndBoundsHeap(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	srv.pollMaxHold = 10 * time.Second
	t.Cleanup(srv.Stop)
	mux := handlerFor(t, srv.PublicPort())
	hashes := fetchV3Hashes(t, mux)

	const numPolls = 16
	const bodySize = 1 << 20 // 16 x 1 MiB = 16 MiB > 8 MiB threshold

	ln := serve(t, context.Background(), srv.PublicPort(), discardLog{})
	held := make(chan struct{}, numPolls)
	var badBody atomic.Int64
	srv.onPollHoldBody = func(bodyLen, bodyCap int) {
		if bodyLen != 0 || bodyCap != 0 {
			badBody.Add(1)
		}
	}
	srv.onPollHold = func() {
		held <- struct{}{}
	}

	pollPathStr := pollQueryPath(hashes.policySets, hashes.pips, hashes.obligations, "25")

	var beforeGC, duringHold runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&beforeGC)

	done := make(chan *http.Response, numPolls)
	chunk := strings.Repeat("x", 4096)
	for range numPolls {
		go func() {
			resp, _ := exchange(t, ln, http.MethodGet, func(w io.Writer) error {
				if _, err := fmt.Fprintf(w, "GET %s HTTP/1.1\r\nHost: test\r\nAuthorization: "+testAuthHeader()+"\r\nContent-Length: %d\r\n\r\n",
					pollPathStr, bodySize); err != nil {
					return err
				}
				for range bodySize / len(chunk) {
					if _, err := io.WriteString(w, chunk); err != nil {
						return err
					}
				}
				return nil
			})
			done <- resp
		}()
	}

	deadline := time.After(10 * time.Second)
	for i := range numPolls {
		select {
		case <-held:
		case <-deadline:
			srv.Stop()
			t.Fatalf("only %d/%d polls entered held state within 10s", i, numPolls)
		}
	}

	// Trigger GC while all 16 polls are held; the 16 MiB of uploaded bodies
	// must not stay pinned on the held RequestCtx instances.
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&duringHold)

	srv.Stop()
	for i := range numPolls {
		resp := recvWithin(t, done, 5*time.Second, fmt.Sprintf("held poll %d response", i))
		if resp.StatusCode != http.StatusNoContent {
			t.Errorf("held poll %d with 1 MiB GET body = %d, want 204", i, resp.StatusCode)
		}
	}
	if bad := badBody.Load(); bad != 0 {
		t.Errorf("%d/%d held polls retained non-empty or non-zero-cap request body buffer, want 0", bad, numPolls)
	}
	if duringHold.HeapAlloc > beforeGC.HeapAlloc+(8<<20) {
		t.Errorf("live heap during %d held polls grew by %d bytes (before=%d, during=%d), want <= 8 MiB",
			numPolls, duringHold.HeapAlloc-beforeGC.HeapAlloc, beforeGC.HeapAlloc, duringHold.HeapAlloc)
	}

	t.Run("direct release bypasses fasthttp requestBodyPool", func(t *testing.T) {
		prevProcs := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(prevProcs)
		prevGC := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(prevGC)

		const iters = 20
		const bigSize = 1 << 20

		// ResetBody-only pooling probe: ResetBody() alone (without
		// ReleaseBody(0) first) places the 1 MiB buffer into fasthttp's
		// requestBodyPool.
		runtime.GC()
		runtime.GC()
		controlReused := 0
		for range iters {
			var req fasthttp.Request
			req.SetBody(make([]byte, bigSize))
			req.ResetBody()
			var probe fasthttp.Request
			probe.SetBodyString("a")
			if cap(probe.Body()) >= bigSize {
				controlReused++
			}
			probe.ReleaseBody(0)
		}
		if controlReused == 0 {
			t.Fatal("ResetBody-only pooling probe saw 0/20 pooled 1 MiB buffers; probe cannot detect missing ReleaseBody(0)")
		}

		// Handler check: handleV3Polling calls ReleaseBody(0) before ResetBody()
		// on a synchronous 400 path (no parking or DB calls), so no 1 MiB buffer
		// may enter requestBodyPool.
		app, err := App(context.Background(), newServer(t, nil, discardLog{}, "acme").PublicPort(), discardLog{})
		if err != nil {
			t.Fatalf("App: %v", err)
		}
		runtime.GC()
		runtime.GC()
		handlerReused := 0
		for range iters {
			var ctx fasthttp.RequestCtx
			ctx.Request.Header.SetMethod(http.MethodGet)
			ctx.Request.SetRequestURI(pollPath + "?timeout=bad")
			ctx.Request.Header.Set("Authorization", testAuthHeader())
			ctx.Request.SetBody(make([]byte, bigSize))
			app.Handler()(&ctx)
			if ctx.Response.StatusCode() != http.StatusBadRequest {
				t.Fatalf("sync 400 body-release probe = %d, want 400", ctx.Response.StatusCode())
			}
			var probe fasthttp.Request
			probe.SetBodyString("a")
			if cap(probe.Body()) >= bigSize {
				handlerReused++
			}
			probe.ReleaseBody(0)
		}
		if handlerReused != 0 {
			t.Errorf("handleV3Polling leaked %d/%d 1 MiB body buffers into fasthttp requestBodyPool, want 0", handlerReused, iters)
		}
	})

	t.Run("keep-alive connection reuse drops 1 MiB body before subsequent held poll", func(t *testing.T) {
		srvKA := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srvKA.pollMaxHold = 10 * time.Second
		t.Cleanup(srvKA.Stop)
		lnKA := serve(t, context.Background(), srvKA.PublicPort(), discardLog{})
		heldKA := make(chan struct{}, 1)
		var kaBodyLen, kaBodyCap atomic.Int64
		kaBodyLen.Store(-1)
		kaBodyCap.Store(-1)
		srvKA.onPollHoldBody = func(bodyLen, bodyCap int) {
			kaBodyLen.Store(int64(bodyLen))
			kaBodyCap.Store(int64(bodyCap))
		}
		srvKA.onPollHold = func() {
			select {
			case heldKA <- struct{}{}:
			default:
			}
		}

		conn, err := lnKA.Dial()
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)

		// Request 1 on keep-alive connection: mismatched poll with 1 MiB body -> 200.
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: test\r\nAuthorization: "+testAuthHeader()+"\r\nContent-Length: %d\r\n\r\n",
			pollPath, bodySize); err != nil {
			t.Fatalf("write req 1 headers: %v", err)
		}
		for range bodySize / len(chunk) {
			if _, err := io.WriteString(conn, chunk); err != nil {
				t.Fatalf("write req 1 body: %v", err)
			}
		}
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatalf("set read deadline req 1: %v", err)
		}
		req1, _ := http.NewRequest(http.MethodGet, "http://test"+pollPath, nil)
		resp1, err := http.ReadResponse(br, req1)
		if err != nil {
			t.Fatalf("read resp 1: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp1.Body)
		_ = resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK || resp1.Close {
			t.Fatalf("keep-alive req 1 = %d close=%v, want 200 close=false", resp1.StatusCode, resp1.Close)
		}

		// Request 2 on the SAME keep-alive connection: matching held poll -> Stop() -> 204.
		if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatalf("set read deadline req 2: %v", err)
		}
		req2Done := make(chan error, 1)
		var resp2Status int
		go func() {
			if _, werr := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: test\r\nAuthorization: "+testAuthHeader()+"\r\n\r\n", pollPathStr); werr != nil {
				req2Done <- werr
				return
			}
			req2, _ := http.NewRequest(http.MethodGet, "http://test"+pollPathStr, nil)
			resp2, rerr := http.ReadResponse(br, req2)
			if rerr != nil {
				req2Done <- rerr
				return
			}
			resp2Status = resp2.StatusCode
			_ = resp2.Body.Close()
			req2Done <- nil
		}()

		select {
		case <-heldKA:
		case <-time.After(5 * time.Second):
			srvKA.Stop()
			t.Fatal("keep-alive req 2 did not enter held state within 5s")
		}
		srvKA.Stop()
		if err := recvWithin(t, req2Done, 5*time.Second, "keep-alive req 2"); err != nil {
			t.Fatalf("read resp 2 on keep-alive conn: %v", err)
		}
		if resp2Status != http.StatusNoContent {
			t.Errorf("keep-alive req 2 = %d, want 204", resp2Status)
		}
		if kaBodyLen.Load() != 0 || kaBodyCap.Load() != 0 {
			t.Errorf("keep-alive req 2 held body (len=%d, cap=%d), want (0, 0)", kaBodyLen.Load(), kaBodyCap.Load())
		}
	})

	t.Run("held multipart GET releases parsed multipart form via ResetBody", func(t *testing.T) {
		srvMP := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srvMP.pollMaxHold = 10 * time.Second
		t.Cleanup(srvMP.Stop)
		lnMP := serve(t, context.Background(), srvMP.PublicPort(), discardLog{})
		heldMP := make(chan struct{}, 1)
		var mpBodyLen, mpBodyCap atomic.Int64
		mpBodyLen.Store(-1)
		mpBodyCap.Store(-1)
		srvMP.onPollHoldBody = func(bodyLen, bodyCap int) {
			mpBodyLen.Store(int64(bodyLen))
			mpBodyCap.Store(int64(bodyCap))
		}
		srvMP.onPollHold = func() {
			select {
			case heldMP <- struct{}{}:
			default:
			}
		}

		mpBody := "--POLLBOUND\r\n" +
			"Content-Disposition: form-data; name=\"file\"; filename=\"note.txt\"\r\n" +
			"Content-Type: text/plain\r\n\r\n" +
			"multipart-payload-for-resetbody-check\r\n" +
			"--POLLBOUND--\r\n"

		respCh := make(chan *http.Response, 1)
		go func() {
			resp, _ := exchange(t, lnMP, http.MethodGet, func(w io.Writer) error {
				_, err := fmt.Fprintf(w,
					"GET %s HTTP/1.1\r\nHost: test\r\nAuthorization: "+testAuthHeader()+"\r\nContent-Type: multipart/form-data; boundary=POLLBOUND\r\nContent-Length: %d\r\n\r\n%s",
					pollPathStr, len(mpBody), mpBody)
				return err
			})
			respCh <- resp
		}()

		select {
		case <-heldMP:
		case resp := <-respCh:
			t.Fatalf("multipart GET returned early with %d before holding", resp.StatusCode)
		case <-time.After(5 * time.Second):
			t.Fatal("multipart GET did not enter held state within 5s")
		}
		srvMP.Stop()
		resp := recvWithin(t, respCh, 5*time.Second, "held multipart GET response")
		if resp.StatusCode != http.StatusNoContent {
			t.Errorf("held multipart GET = %d, want 204", resp.StatusCode)
		}
		if mpBodyLen.Load() != 0 || mpBodyCap.Load() != 0 {
			t.Errorf("held multipart GET retained parsed form body (len=%d, cap=%d), want (0, 0)", mpBodyLen.Load(), mpBodyCap.Load())
		}
	})
}

func TestPolling_PipelinedImmediateResponseFlushesBeforeHeldPoll(t *testing.T) {
	config := migratedDatabase(t)
	open := poolOn(t, config)

	runPipelined := func(t *testing.T, srv *Server, hashes collectionHashes, dial func() (net.Conn, error)) {
		t.Helper()
		held := make(chan struct{}, 1)
		srv.onPollHold = func() {
			select {
			case held <- struct{}{}:
			default:
			}
		}

		conn, err := dial()
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.Close() }()

		req1 := "GET /access/v3/config/polling HTTP/1.1\r\nHost: test\r\nAuthorization: " + testAuthHeader() + "\r\n\r\n"
		req2 := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: test\r\nAuthorization: "+testAuthHeader()+"\r\n\r\n",
			pollQueryPath(hashes.policySets, hashes.pips, hashes.obligations, "25"))
		if _, err := io.WriteString(conn, req1+req2); err != nil {
			t.Fatalf("write pipelined requests: %v", err)
		}

		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatalf("set read deadline first pipelined response: %v", err)
		}
		br := bufio.NewReader(conn)
		firstDone := make(chan *http.Response, 1)
		firstErr := make(chan error, 1)
		go func() {
			resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
			if err != nil {
				firstErr <- err
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			firstDone <- resp
		}()

		// First response must arrive immediately while the second request is still held.
		select {
		case err := <-firstErr:
			srv.Stop()
			t.Fatalf("read first pipelined response: %v", err)
		case resp := <-firstDone:
			if resp.StatusCode != http.StatusOK {
				srv.Stop()
				t.Errorf("first pipelined poll = %d, want 200", resp.StatusCode)
			}
		case <-time.After(3 * time.Second):
			srv.Stop()
			t.Fatal("first pipelined response was not flushed before the second poll was released")
		}

		select {
		case <-held:
		case <-time.After(3 * time.Second):
			srv.Stop()
			t.Fatal("second pipelined poll did not enter held state")
		}

		srv.Stop()
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatalf("set read deadline second pipelined response: %v", err)
		}
		resp2, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read second pipelined response: %v", err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusNoContent {
			t.Errorf("second pipelined poll on Stop = %d, want 204", resp2.StatusCode)
		}
		if !resp2.Close {
			t.Errorf("second pipelined poll Close = false, want true (Connection: close)")
		}
	}

	t.Run("in-memory listener", func(t *testing.T) {
		srv := newServer(t, open, discardLog{}, "acme")
		srv.pollMaxHold = 10 * time.Second
		t.Cleanup(srv.Stop)
		hashes := fetchV3Hashes(t, handlerFor(t, srv.PublicPort()))
		ln := serve(t, context.Background(), srv.PublicPort(), discardLog{})
		runPipelined(t, srv, hashes, ln.Dial)
	})

	t.Run("loopback TCP listener", func(t *testing.T) {
		srv := newServer(t, open, discardLog{}, "acme")
		srv.pollMaxHold = 10 * time.Second
		hashes := fetchV3Hashes(t, handlerFor(t, srv.PublicPort()))

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		app, err := App(context.Background(), srv.PublicPort(), discardLog{})
		if err != nil {
			_ = ln.Close()
			t.Fatalf("App: %v", err)
		}
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true})
		}()
		t.Cleanup(func() {
			srv.Stop()
			_ = app.ShutdownWithTimeout(2 * time.Second)
			_ = ln.Close()
			select {
			case <-serveDone:
			case <-time.After(5 * time.Second):
				t.Errorf("TCP listener did not exit within 5s")
			}
		})

		runPipelined(t, srv, hashes, func() (net.Conn, error) {
			return net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		})
	})
}

func TestPolling_InvalidTimeoutPrecedenceOverDBAndConcurrencyCap(t *testing.T) {
	openCalled := false
	srv := newServer(t, func(context.Context) (*bun.DB, error) {
		openCalled = true
		return nil, errors.New("database is down")
	}, discardLog{}, "acme")
	srv.pollMaxConcurrent = 0
	mux := handlerFor(t, srv.PublicPort())

	for _, path := range []string{
		pollPath + "?timeout=bad",
		pollPath + "?timeout=1&timeout=bad",
	} {
		rec := do(t, mux, http.MethodGet, path, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s = %d %s, want 400", path, rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), "FORMAT_INVALID") {
			t.Errorf("GET %s body = %s, want FORMAT_INVALID", path, rec.Body)
		}
	}
	if openCalled {
		t.Error("invalid timeout called store open; ADR-0110 R10 requires 400 before reading the database")
	}
}

func TestPolling_ImmediateUpdateMatrixAndHeadParity(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	srv.pollMaxHold = 25 * time.Millisecond
	mux := handlerFor(t, srv.PublicPort())

	// Seed non-empty data across all three collections.
	if rec := do(t, mux, http.MethodPut, policiesPath+"billing",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`); rec.Code != http.StatusOK {
		t.Fatalf("seed policies = %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, mux, http.MethodPut, pipsPath+"billing",
		`[{"name":"subject.tenant","pipType":"TOKEN","type":"UUID","claim":"tenant_id"}]`); rec.Code != http.StatusCreated {
		t.Fatalf("seed pips = %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, mux, http.MethodPut, "/access/v2/obligations/domainObligations/billing",
		`[{"component":"billing","resourceType":"Invoice","roles":["ROLE_ADMIN"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`); rec.Code != http.StatusOK {
		t.Fatalf("seed obligations = %d %s", rec.Code, rec.Body)
	}

	cur := fetchV3Hashes(t, mux)

	// All 7 non-empty subsets of stale/missing collections must answer 200 at once (R9).
	for mask := 1; mask < 8; mask++ {
		wantPS := mask&1 != 0
		wantPIP := mask&2 != 0
		wantObl := mask&4 != 0
		ps, pip, obl := cur.policySets, cur.pips, cur.obligations
		if wantPS {
			ps = hashOther
		}
		if wantPIP {
			pip = ""
		}
		if wantObl {
			obl = hashOther
		}
		t.Run(fmt.Sprintf("ps=%v_pip=%v_obl=%v", wantPS, wantPIP, wantObl), func(t *testing.T) {
			rec := do(t, mux, http.MethodGet, pollQueryPath(ps, pip, obl, "10"), "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET poll = %d %s, want 200", rec.Code, rec.Body)
			}
			got := decodePollingBody(t, rec)
			want := pollingResponse{PolicySetsUpdated: wantPS, PipsUpdated: wantPIP, ObligationsUpdated: wantObl}
			if got != want {
				t.Errorf("polling response = %+v, want %+v", got, want)
			}
		})
	}

	// 8th combination (all three match) is the hold control -> 204 with no body and no Content-Type.
	matchPath := pollQueryPath(cur.policySets, cur.pips, cur.obligations, "1")
	rec := do(t, mux, http.MethodGet, matchPath, "")
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
		t.Errorf("matching poll = %d, Content-Type=%q, body=%q; want 204, empty Content-Type, empty body",
			rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	// HEAD parity on 204: status 204, no Content-Type, no Content-Length, no body.
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	headReq, _ := http.NewRequest(http.MethodHead, ts.URL+matchPath, nil)
	headReq.Header.Set("Authorization", testAuthHeader())
	headResp, err := ts.Client().Do(headReq)
	if err != nil {
		t.Fatalf("HEAD matching poll: %v", err)
	}
	headBody, _ := io.ReadAll(headResp.Body)
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusNoContent || len(headBody) != 0 ||
		headResp.Header.Get("Content-Type") != "" || headResp.Header.Get("Content-Length") != "" {
		t.Errorf("HEAD matching poll = %d, CT=%q, CL=%q, body=%q; want 204 with empty headers/body",
			headResp.StatusCode, headResp.Header.Get("Content-Type"), headResp.Header.Get("Content-Length"), headBody)
	}
}

// synctestSQLDriver is a minimal in-process database/sql/driver registered once
// so testing/synctest tests exercise the real sql.DB / bun.DB / pollRevBatcher
// / handleV3Polling path with zero network I/O and deterministic virtual time.
var (
	synctestDriverOnce sync.Once
	synctestHandlersMu sync.Mutex
	synctestHandlers   = map[string]func(ctx context.Context) (collectionRevisions, error){}
	synctestDriverSeq  atomic.Int64
)

func openSynctestBunDB(t *testing.T, handler func(ctx context.Context) (collectionRevisions, error)) (*bun.DB, func()) {
	t.Helper()
	synctestDriverOnce.Do(func() {
		sql.Register("synctest_poll_driver", synctestDriver{})
	})
	dsn := fmt.Sprintf("synctest-%d", synctestDriverSeq.Add(1))
	synctestHandlersMu.Lock()
	synctestHandlers[dsn] = handler
	synctestHandlersMu.Unlock()
	sqlDB, err := sql.Open("synctest_poll_driver", dsn)
	if err != nil {
		t.Fatalf("sql.Open synctest driver: %v", err)
	}
	sqlDB.SetMaxOpenConns(5)
	bunDB := bun.NewDB(sqlDB, pgdialect.New())
	cleanup := func() {
		_ = bunDB.Close()
		synctestHandlersMu.Lock()
		delete(synctestHandlers, dsn)
		synctestHandlersMu.Unlock()
	}
	return bunDB, cleanup
}

type synctestDriver struct{}

func (synctestDriver) Open(dsn string) (driver.Conn, error) {
	return &synctestConn{dsn: dsn}, nil
}

type synctestConn struct{ dsn string }

type synctestTx struct{}

func (synctestTx) Commit() error   { return nil }
func (synctestTx) Rollback() error { return nil }

func (*synctestConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (*synctestConn) Close() error                        { return nil }
func (*synctestConn) Begin() (driver.Tx, error)           { return synctestTx{}, nil }
func (*synctestConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return synctestTx{}, nil
}

func (c *synctestConn) QueryContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if strings.Contains(query, "admin_state") {
		return &synctestSingleIntRow{val: 0}, nil
	}
	if !strings.Contains(query, "collection_state") {
		return &synctestEmptyDocRows{}, nil
	}
	synctestHandlersMu.Lock()
	fn := synctestHandlers[c.dsn]
	synctestHandlersMu.Unlock()
	if fn == nil {
		return nil, errors.New("missing synctest handler")
	}
	revs, err := fn(ctx)
	if err != nil {
		return nil, err
	}
	withLastModified := strings.Contains(query, "last_modified")
	return &synctestRevRows{
		withLastModified: withLastModified,
		rows: []struct {
			col string
			rev int64
		}{
			{collectionPolicySets, revs.policySets},
			{collectionPIPs, revs.pips},
			{collectionObligations, revs.obligations},
		},
	}, nil
}

type synctestEmptyDocRows struct{}

func (*synctestEmptyDocRows) Columns() []string         { return []string{"tenant", "document"} }
func (*synctestEmptyDocRows) Close() error              { return nil }
func (*synctestEmptyDocRows) Next([]driver.Value) error { return io.EOF }

type synctestSingleIntRow struct {
	val  int64
	done bool
}

func (*synctestSingleIntRow) Columns() []string { return []string{"snapshot_revision"} }
func (*synctestSingleIntRow) Close() error      { return nil }
func (r *synctestSingleIntRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

type synctestRevRows struct {
	idx              int
	withLastModified bool
	rows             []struct {
		col string
		rev int64
	}
}

func (r *synctestRevRows) Columns() []string {
	if r.withLastModified {
		return []string{"collection", "revision", "last_modified"}
	}
	return []string{"collection", "revision"}
}
func (*synctestRevRows) Close() error { return nil }
func (r *synctestRevRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	dest[0] = r.rows[r.idx].col
	dest[1] = r.rows[r.idx].rev
	if r.withLastModified {
		dest[2] = time.Unix(0, 0).UTC()
	}
	r.idx++
	return nil
}

type errOverrideCtx struct {
	context.Context
	errFn func() error
}

func (c *errOverrideCtx) Err() error { return c.errFn() }

func runPollDirect(t *testing.T, srv *Server, path string) (int, string, string) {
	t.Helper()
	code, ct, body, _ := runPollDirectFull(t, srv, path)
	return code, ct, body
}

func runPollDirectFull(t *testing.T, srv *Server, path string) (int, string, string, bool) {
	t.Helper()
	app, err := App(context.Background(), srv.PublicPort(), discardLog{})
	if err != nil {
		t.Fatalf("App: %v", err)
	}
	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(http.MethodGet)
	ctx.Request.SetRequestURI(path)
	ctx.Request.Header.Set("Authorization", testAuthHeader())
	app.Handler()(&ctx)
	return ctx.Response.StatusCode(), string(ctx.Response.Header.ContentType()), string(ctx.Response.Body()), ctx.Response.Header.ConnectionClose()
}

func TestPolling_SynctestHoldLoop(t *testing.T) {
	matchPath := pollQueryPath(hashA64, hashB64, hashC64, "10")

	t.Run("unchanged poll holds until holdEnd and runs warm then final check", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			var mu sync.Mutex
			var reasons []pollCheckReason
			srv.onPollReCheck = func(r pollCheckReason) {
				mu.Lock()
				reasons = append(reasons, r)
				mu.Unlock()
			}

			type result struct {
				code int
				ct   string
				body string
			}
			done := make(chan result, 1)
			go func() {
				code, ct, body := runPollDirect(t, srv, matchPath)
				done <- result{code, ct, body}
			}()

			// Must still be held past warmAt (9.5s) and at holdEnd - 1ms (9.999s).
			time.Sleep(9500*time.Millisecond + 10*time.Millisecond)
			synctest.Wait()
			select {
			case r := <-done:
				t.Fatalf("poll answered early at 9.51s: %+v", r)
			default:
			}
			mu.Lock()
			if len(reasons) != 1 || reasons[0] != pollCheckWarm {
				t.Errorf("recheck reasons after warmAt = %v, want [pollCheckWarm]", reasons)
			}
			mu.Unlock()

			time.Sleep(489 * time.Millisecond) // now at 9.999s
			synctest.Wait()
			select {
			case r := <-done:
				t.Fatalf("poll answered early at 9.999s: %+v", r)
			default:
			}

			// Advance to 10.000s -> final check runs and returns 204.
			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			r := <-done
			if r.code != http.StatusNoContent || r.ct != "" || r.body != "" {
				t.Errorf("poll at holdEnd = (%d, %q, %q), want (204, \"\", \"\")", r.code, r.ct, r.body)
			}
			mu.Lock()
			if len(reasons) != 2 || reasons[1] != pollCheckFinal {
				t.Errorf("recheck reasons after holdEnd = %v, want [pollCheckWarm, pollCheckFinal]", reasons)
			}
			mu.Unlock()
		})
	})

	t.Run("cross-replica commit after warmAt is detected by final check at holdEnd", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var rev atomic.Int64
			rev.Store(1)
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				r := rev.Load()
				return collectionRevisions{policySets: r, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			done := make(chan struct {
				code int
				body string
			}, 1)
			go func() {
				code, _, body := runPollDirect(t, srv, matchPath)
				done <- struct {
					code int
					body string
				}{code, body}
			}()

			// Let warmAt (9.5s) finish with rev 1, then simulate a cross-replica
			// commit at 9.7s without calling notifyPollers().
			time.Sleep(9700 * time.Millisecond)
			synctest.Wait()
			srv.policySetsCache.seed(2, &policySetsSnapshot{hash: hashOther})
			rev.Store(2)

			time.Sleep(300 * time.Millisecond) // reach 10.0s
			synctest.Wait()
			r := <-done
			if r.code != http.StatusOK {
				t.Fatalf("cross-replica commit after warmAt = %d %q, want 200", r.code, r.body)
			}
			var resp pollingResponse
			if err := json.Unmarshal([]byte(r.body), &resp); err != nil {
				t.Fatalf("unmarshal %q: %v", r.body, err)
			}
			if !resp.PolicySetsUpdated || resp.PipsUpdated || resp.ObligationsUpdated {
				t.Errorf("polling response = %+v, want PolicySetsUpdated=true only", resp)
			}
		})
	})

	t.Run("warmAt timeout falls through to final check at holdEnd instead of failing 503", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int32
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if calls.Add(1) == 2 {
					// Warm-up check stalls until its holdEnd deadline expires.
					<-ctx.Done()
					return collectionRevisions{}, ctx.Err()
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			var mu sync.Mutex
			var reasons []pollCheckReason
			srv.onPollReCheck = func(r pollCheckReason) {
				mu.Lock()
				reasons = append(reasons, r)
				mu.Unlock()
			}

			done := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, matchPath)
				done <- code
			}()

			time.Sleep(10 * time.Second)
			synctest.Wait()
			if code := <-done; code != http.StatusNoContent {
				t.Fatalf("warmAt timeout fallthrough = %d, want 204 from final check", code)
			}
			mu.Lock()
			if len(reasons) != 2 || reasons[0] != pollCheckWarm || reasons[1] != pollCheckFinal {
				t.Errorf("recheck reasons = %v, want [pollCheckWarm, pollCheckFinal]", reasons)
			}
			mu.Unlock()
		})
	})

	t.Run("warmAt DB error before holdEnd returns 503 immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int32
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				if calls.Add(1) == 2 {
					return collectionRevisions{}, errors.New("connection refused")
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			done := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, matchPath)
				done <- code
			}()

			time.Sleep(9500 * time.Millisecond)
			synctest.Wait()
			select {
			case code := <-done:
				if code != http.StatusServiceUnavailable {
					t.Errorf("warmAt DB error = %d, want 503", code)
				}
			default:
				srv.Stop()
				<-done
				t.Fatal("warmAt DB error did not return 503 immediately before holdEnd")
			}
		})
	})

	t.Run("warmAt DeadlineExceeded before holdEnd returns 503 immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int32
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				if calls.Add(1) == 2 {
					return collectionRevisions{}, context.DeadlineExceeded
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			done := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, matchPath)
				done <- code
			}()

			time.Sleep(9500 * time.Millisecond)
			synctest.Wait()
			select {
			case code := <-done:
				if code != http.StatusServiceUnavailable {
					t.Errorf("warmAt DeadlineExceeded before holdEnd = %d, want 503", code)
				}
			default:
				srv.Stop()
				<-done
				t.Fatal("warmAt DeadlineExceeded before holdEnd did not return 503 immediately")
			}
		})
	})

	t.Run("warmAt interrupted by Stop returns 204 Connection: close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int32
			warmEntered := make(chan struct{})
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if calls.Add(1) == 2 {
					close(warmEntered)
					<-ctx.Done()
					return collectionRevisions{}, ctx.Err()
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			type res struct {
				code      int
				body      string
				connClose bool
			}
			done := make(chan res, 1)
			go func() {
				code, _, body, connClose := runPollDirectFull(t, srv, matchPath)
				done <- res{code, body, connClose}
			}()

			time.Sleep(9500 * time.Millisecond)
			<-warmEntered
			synctest.Wait()
			srv.Stop()
			synctest.Wait()

			r := <-done
			if r.code != http.StatusNoContent || r.body != "" || !r.connClose {
				t.Errorf("warmAt Stop = (%d, %q, close=%v), want (204, \"\", close=true)", r.code, r.body, r.connClose)
			}
		})
	})

	t.Run("late wake caps endTimer to absolute finalDeadline", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			triggerWake bool
			wakeDelay   time.Duration
			finalDelay  time.Duration
			wantStatus  int
			wantEndTime time.Duration
		}{
			{
				name:        "wake consumes full finalDeadline so endTimer fails 503 immediately",
				triggerWake: true,
				wakeDelay:   500 * time.Millisecond,
				finalDelay:  10 * time.Millisecond,
				wantStatus:  http.StatusServiceUnavailable,
				wantEndTime: 10500 * time.Millisecond,
			},
			{
				name:        "wake consumes 200ms and final check succeeds within remaining 300ms",
				triggerWake: true,
				wakeDelay:   200 * time.Millisecond,
				finalDelay:  250 * time.Millisecond,
				wantStatus:  http.StatusNoContent,
				wantEndTime: 10449 * time.Millisecond,
			},
			{
				name:        "wake consumes 200ms and final check exceeding remaining 300ms returns 503",
				triggerWake: true,
				wakeDelay:   200 * time.Millisecond,
				finalDelay:  350 * time.Millisecond,
				wantStatus:  http.StatusServiceUnavailable,
				wantEndTime: 10500 * time.Millisecond,
			},
			{
				name:        "normal expiry without late wake gets full pollFinalCheckTimeout",
				triggerWake: false,
				finalDelay:  450 * time.Millisecond,
				wantStatus:  http.StatusNoContent,
				wantEndTime: 10450 * time.Millisecond,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var calls atomic.Int32
					db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
						n := calls.Add(1)
						switch {
						case tc.triggerWake && n == 3: // wake check triggered right at 9.999s
							select {
							case <-time.After(tc.wakeDelay):
								return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
							case <-ctx.Done():
								return collectionRevisions{}, ctx.Err()
							}
						case (tc.triggerWake && n == 4) || (!tc.triggerWake && n == 3): // final check
							select {
							case <-time.After(tc.finalDelay):
								return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
							case <-ctx.Done():
								return collectionRevisions{}, ctx.Err()
							}
						default:
							return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
						}
					})
					defer cleanup()

					srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
					srv.pollMaxHold = 10 * time.Second
					srv.pollInitialCheckTimeout = 2 * time.Second
					srv.pollFinalCheckTimeout = 500 * time.Millisecond
					srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
					srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
					srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

					start := time.Now()
					type res struct {
						code    int
						elapsed time.Duration
					}
					done := make(chan res, 1)
					go func() {
						code, _, _ := runPollDirect(t, srv, matchPath)
						done <- res{code, time.Since(start)}
					}()

					if tc.triggerWake {
						time.Sleep(9999 * time.Millisecond)
						synctest.Wait()
						srv.notifyPollers()
						synctest.Wait()
						time.Sleep(601 * time.Millisecond)
					} else {
						time.Sleep(10600 * time.Millisecond)
					}
					synctest.Wait()
					r := <-done
					if r.code != tc.wantStatus {
						t.Errorf("poll status = %d, want %d (elapsed=%v)", r.code, tc.wantStatus, r.elapsed)
					}
					if r.elapsed != tc.wantEndTime {
						t.Errorf("poll elapsed = %v, want %v", r.elapsed, tc.wantEndTime)
					}
				})
			})
		}
	})

	t.Run("expired deadline after revision read with warm caches returns 503 not 204", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			var finalPhase atomic.Bool
			srv.onPollReCheck = func(r pollCheckReason) {
				if r == pollCheckFinal {
					finalPhase.Store(true)
				}
			}
			srv.onPollAfterPolicySets = func() {
				if finalPhase.Load() {
					// Advance past finalDeadline after revision read and
					// policySets cache hit while pips/obligations caches are warm.
					time.Sleep(600 * time.Millisecond)
				}
			}

			done := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, matchPath)
				done <- code
			}()

			time.Sleep(11 * time.Second)
			synctest.Wait()
			if code := <-done; code != http.StatusServiceUnavailable {
				t.Errorf("expired deadline after warm policySets hit = %d, want 503", code)
			}
		})
	})

	t.Run("expired deadline while stopping on held poll returns 204 Connection: close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			var finalPhase atomic.Bool
			srv.onPollReCheck = func(r pollCheckReason) {
				if r == pollCheckFinal {
					finalPhase.Store(true)
				}
			}
			srv.onPollAfterPolicySets = func() {
				if finalPhase.Load() {
					time.Sleep(600 * time.Millisecond)
					srv.Stop()
				}
			}

			type res struct {
				code      int
				body      string
				connClose bool
			}
			done := make(chan res, 1)
			go func() {
				code, _, body, connClose := runPollDirectFull(t, srv, matchPath)
				done <- res{code, body, connClose}
			}()

			time.Sleep(11 * time.Second)
			synctest.Wait()
			r := <-done
			if r.code != http.StatusNoContent || r.body != "" || !r.connClose {
				t.Errorf("expired deadline while stopping = (%d, %q, close=%v), want (204, \"\", close=true)", r.code, r.body, r.connClose)
			}
		})
	})

	t.Run("expired ctx rejected on warm cache hit and completed flight", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			cache.seed(1, &policySetsSnapshot{hash: hashA64})
			expiredCtx, cancel := context.WithCancel(context.Background())
			cancel()

			var builds atomic.Int64
			_, _, err := cache.getInterruptible(expiredCtx, context.Background(), time.Second, 1,
				func(context.Context) (*policySetsSnapshot, int64, error) {
					builds.Add(1)
					return &policySetsSnapshot{hash: hashA64}, 1, nil
				})
			var unavail dbUnavailableError
			if !errors.As(err, &unavail) {
				t.Errorf("getInterruptible warm hit with expired ctx err = %v, want dbUnavailableError", err)
			}
			if builds.Load() != 0 {
				t.Errorf("builds = %d, want 0", builds.Load())
			}

			// Completed-flight checks: custom context whose Err() flips to
			// DeadlineExceeded while its Done() channel stays open, forcing
			// select to deterministically take case <-flight.done: and exercise
			// the post-select ctx.Err() guard on both coordinators.
			{
				var c collectionCache[policySetsSnapshot]
				started := make(chan struct{})
				release := make(chan struct{})
				var expired atomic.Bool
				wrapped := &errOverrideCtx{Context: context.Background(), errFn: func() error {
					if expired.Load() {
						return context.DeadlineExceeded
					}
					return nil
				}}
				build := func(context.Context) (*policySetsSnapshot, int64, error) {
					close(started)
					<-release
					expired.Store(true)
					return &policySetsSnapshot{hash: hashA64}, 1, nil
				}
				testedDone := make(chan error, 1)
				go func() {
					_, _, terr := c.getInterruptible(wrapped, context.Background(), time.Minute, 1, build)
					testedDone <- terr
				}()
				<-started
				synctest.Wait()
				close(release)
				synctest.Wait()
				if terr := <-testedDone; !errors.As(terr, &unavail) {
					t.Fatalf("getInterruptible completed flight with expired ctx err = %v, want dbUnavailableError", terr)
				}
			}

			// Exercise pollAllCollectionsFlight.read's case <-flight.done: ctx.Err() guard.
			{
				started := make(chan struct{})
				release := make(chan struct{})
				var expired atomic.Bool
				wrapped := &errOverrideCtx{Context: context.Background(), errFn: func() error {
					if expired.Load() {
						return context.DeadlineExceeded
					}
					return nil
				}}
				db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
					close(started)
					<-release
					expired.Store(true)
					return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
				})
				defer cleanup()
				srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
				want := collectionRevisions{policySets: 1, pips: 1, obligations: 1}
				testedDone := make(chan error, 1)
				go func() {
					_, terr := srv.allCollectionsFlight.read(wrapped, srv, want)
					testedDone <- terr
				}()
				<-started
				synctest.Wait()
				close(release)
				synctest.Wait()
				if terr := <-testedDone; !errors.As(terr, &unavail) {
					t.Fatalf("allCollectionsFlight completed flight with expired ctx err = %v, want dbUnavailableError", terr)
				}
			}
		})
	})

	t.Run("elapsed clock past deadline rejected even when checkCtx.Err is nil", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			base := time.Now()
			farDeadline := base.Add(time.Hour)
			reqDeadline := base.Add(10 * time.Minute)
			var unavail dbUnavailableError

			for _, tc := range []struct {
				name       string
				reqTimeout time.Duration
				now        time.Time
				wantErr    bool
			}{
				{"strictly before deadline succeeds", 0, farDeadline.Add(-time.Nanosecond), false},
				{"exact deadline returns DeadlineExceeded", 0, farDeadline, true},
				{"past deadline returns DeadlineExceeded", 0, farDeadline.Add(time.Second), true},
				{"tighter reqCtx deadline before arg deadline returns DeadlineExceeded", 10 * time.Minute, reqDeadline, true},
				{"strictly before tighter reqCtx deadline succeeds", 10 * time.Minute, reqDeadline.Add(-time.Nanosecond), false},
			} {
				srv.pollNow = func() time.Time { return tc.now }
				reqCtx := context.Background()
				var cancel context.CancelFunc
				if tc.reqTimeout > 0 {
					reqCtx, cancel = context.WithDeadline(reqCtx, base.Add(tc.reqTimeout))
				}
				_, err := srv.pollCollectionHashes(reqCtx, farDeadline)
				if cancel != nil {
					cancel()
				}
				if tc.wantErr {
					if !errors.As(err, &unavail) || !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("%s: err = %v, want dbUnavailableError wrapping DeadlineExceeded", tc.name, err)
					}
				} else if err != nil {
					t.Errorf("%s: err = %v, want nil", tc.name, err)
				}
			}

			// Held poll calling srv.Stop() inside srv.pollNow during pollCheckFinal
			// (after currentCollectionHashes succeeds with checkCtx.Err() == nil)
			// must still answer 204 Connection: close.
			srv2 := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv2.pollMaxHold = 10 * time.Second
			srv2.pollInitialCheckTimeout = 2 * time.Second
			srv2.pollFinalCheckTimeout = 500 * time.Millisecond
			srv2.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv2.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv2.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			var finalPhase, pollNowCalled atomic.Bool
			srv2.onPollReCheck = func(r pollCheckReason) {
				if r == pollCheckFinal {
					finalPhase.Store(true)
				}
			}
			srv2.pollNow = func() time.Time {
				if finalPhase.Load() {
					pollNowCalled.Store(true)
					srv2.Stop()
					return time.Now().Add(time.Hour)
				}
				return time.Now()
			}

			type res struct {
				code      int
				body      string
				connClose bool
			}
			done := make(chan res, 1)
			go func() {
				code, _, body, connClose := runPollDirectFull(t, srv2, matchPath)
				done <- res{code, body, connClose}
			}()

			time.Sleep(11 * time.Second)
			synctest.Wait()
			r := <-done
			if !pollNowCalled.Load() {
				t.Fatal("srv2.pollNow was not invoked during pollCheckFinal")
			}
			if r.code != http.StatusNoContent || r.body != "" || !r.connClose {
				t.Errorf("past-deadline clock during Stop = (%d, %q, close=%v), want (204, \"\", close=true)", r.code, r.body, r.connClose)
			}
		})
	})

	t.Run("client timeout shorter than pollMaxHold expires at client timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 25 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			var mu sync.Mutex
			var reasons []pollCheckReason
			srv.onPollReCheck = func(r pollCheckReason) {
				mu.Lock()
				reasons = append(reasons, r)
				mu.Unlock()
			}

			shortPath := pollQueryPath(hashA64, hashB64, hashC64, "1")
			start := time.Now()
			type res struct {
				code    int
				elapsed time.Duration
			}
			done := make(chan res, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, shortPath)
				done <- res{code, time.Since(start)}
			}()

			time.Sleep(999 * time.Millisecond)
			synctest.Wait()
			select {
			case r := <-done:
				t.Fatalf("timeout=1 poll answered early at %v: %+v", r.elapsed, r)
			default:
			}

			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			r := <-done
			if r.code != http.StatusNoContent || r.elapsed != time.Second {
				t.Errorf("timeout=1 with pollMaxHold=25s = (%d, %v), want (204, 1s)", r.code, r.elapsed)
			}
			mu.Lock()
			if len(reasons) != 2 || reasons[0] != pollCheckWarm || reasons[1] != pollCheckFinal {
				t.Errorf("recheck reasons = %v, want [pollCheckWarm, pollCheckFinal]", reasons)
			}
			mu.Unlock()
		})
	})

	t.Run("local write after warmAt wakes poll and answers 200", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var rev atomic.Int64
			rev.Store(1)
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				r := rev.Load()
				return collectionRevisions{policySets: r, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			done := make(chan struct {
				code int
				body string
			}, 1)
			go func() {
				code, _, body := runPollDirect(t, srv, matchPath)
				done <- struct {
					code int
					body string
				}{code, body}
			}()

			// Wait until 9.995s (5ms before holdEnd, well after warmAt).
			time.Sleep(9995 * time.Millisecond)
			synctest.Wait()
			srv.policySetsCache.seed(2, &policySetsSnapshot{hash: hashOther})
			rev.Store(2)
			srv.notifyPollers()
			synctest.Wait()

			r := <-done
			if r.code != http.StatusOK {
				t.Fatalf("local write at holdEnd-5ms = %d %q, want 200", r.code, r.body)
			}
		})
	})

	t.Run("early wake DB error answers 503 immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var failWake atomic.Bool
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				if failWake.Load() {
					return collectionRevisions{}, errors.New("wake db failure")
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			var wakeChecks atomic.Int64
			srv.onPollReCheck = func(r pollCheckReason) {
				if r == pollCheckWake {
					wakeChecks.Add(1)
				}
			}

			start := time.Now()
			type res struct {
				code    int
				elapsed time.Duration
			}
			done := make(chan res, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, matchPath)
				done <- res{code, time.Since(start)}
			}()

			time.Sleep(1 * time.Second)
			synctest.Wait()
			failWake.Store(true)
			srv.notifyPollers()
			synctest.Wait()

			select {
			case r := <-done:
				if r.code != http.StatusServiceUnavailable || r.elapsed != time.Second {
					t.Errorf("early wake DB error = (%d, %v), want (503, 1s)", r.code, r.elapsed)
				}
			default:
				srv.Stop()
				<-done
				t.Fatal("early wake DB error did not answer 503 immediately at 1s")
			}
			if wakeChecks.Load() != 1 {
				t.Errorf("pollCheckWake count = %d, want 1", wakeChecks.Load())
			}
		})
	})

	t.Run("early wake stall times out at pollInitialCheckTimeout and answers 503", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var stallWake atomic.Bool
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if stallWake.Load() {
					<-ctx.Done()
					return collectionRevisions{}, ctx.Err()
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			start := time.Now()
			type res struct {
				code    int
				elapsed time.Duration
			}
			done := make(chan res, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, matchPath)
				done <- res{code, time.Since(start)}
			}()

			time.Sleep(1 * time.Second)
			synctest.Wait()
			stallWake.Store(true)
			srv.notifyPollers()

			time.Sleep(1999 * time.Millisecond)
			synctest.Wait()
			select {
			case r := <-done:
				t.Fatalf("early wake stall answered early at %v: %+v", r.elapsed, r)
			default:
			}

			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			select {
			case r := <-done:
				if r.code != http.StatusServiceUnavailable || r.elapsed != 3*time.Second {
					t.Errorf("early wake stall = (%d, %v), want (503, 3s)", r.code, r.elapsed)
				}
			default:
				srv.Stop()
				<-done
				t.Fatal("early wake stall did not answer 503 at exact 3s (1s + pollInitialCheckTimeout)")
			}
		})
	})

	t.Run("late wake stall clamps to absolute finalDeadline and answers 503", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var stallWake atomic.Bool
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if stallWake.Load() {
					<-ctx.Done()
					return collectionRevisions{}, ctx.Err()
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			start := time.Now()
			type res struct {
				code    int
				elapsed time.Duration
			}
			done := make(chan res, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, matchPath)
				done <- res{code, time.Since(start)}
			}()

			// Advance past warmAt (9.5s) to 9.9s so 9.9s + 2s (11.9s) > finalDeadline (10.5s).
			time.Sleep(9900 * time.Millisecond)
			synctest.Wait()
			stallWake.Store(true)
			srv.notifyPollers()

			time.Sleep(599 * time.Millisecond)
			synctest.Wait()
			select {
			case r := <-done:
				t.Fatalf("late wake stall answered early at %v: %+v", r.elapsed, r)
			default:
			}

			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			select {
			case r := <-done:
				if r.code != http.StatusServiceUnavailable || r.elapsed != 10500*time.Millisecond {
					t.Errorf("late wake stall = (%d, %v), want (503, 10.5s)", r.code, r.elapsed)
				}
			default:
				srv.Stop()
				<-done
				t.Fatal("late wake stall did not clamp to absolute finalDeadline (10.5s)")
			}
		})
	})

	t.Run("cross-replica change before warmAt answers 200 at warmAt before holdEnd", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var rev atomic.Int64
			rev.Store(1)
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				r := rev.Load()
				return collectionRevisions{policySets: r, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			var mu sync.Mutex
			var reasons []pollCheckReason
			srv.onPollReCheck = func(r pollCheckReason) {
				mu.Lock()
				reasons = append(reasons, r)
				mu.Unlock()
			}

			start := time.Now()
			type res struct {
				code    int
				body    string
				elapsed time.Duration
			}
			done := make(chan res, 1)
			go func() {
				code, _, body := runPollDirect(t, srv, matchPath)
				done <- res{code, body, time.Since(start)}
			}()

			// Cross-replica commit lands at t=5s without calling srv.notifyPollers().
			time.Sleep(5 * time.Second)
			synctest.Wait()
			srv.policySetsCache.seed(2, &policySetsSnapshot{hash: hashOther})
			rev.Store(2)

			// Poll must remain held until warmAt (9.5s).
			time.Sleep(4499 * time.Millisecond)
			synctest.Wait()
			select {
			case r := <-done:
				t.Fatalf("cross-replica change before warmAt answered early at %v: %+v", r.elapsed, r)
			default:
			}

			// At exact warmAt (9.5s), warmCh observes rev=2 and answers 200 before holdEnd (10s).
			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			select {
			case r := <-done:
				if r.code != http.StatusOK || r.elapsed != 9500*time.Millisecond {
					t.Errorf("warmAt cross-replica change = (%d, %v, %q), want (200, 9.5s)", r.code, r.elapsed, r.body)
				}
				var resp pollingResponse
				if err := json.Unmarshal([]byte(r.body), &resp); err != nil {
					t.Fatalf("invalid JSON %q: %v", r.body, err)
				}
				if !resp.PolicySetsUpdated || resp.PipsUpdated || resp.ObligationsUpdated {
					t.Errorf("warmAt response = %+v, want PolicySetsUpdated=true only", resp)
				}
			default:
				srv.Stop()
				<-done
				t.Fatal("cross-replica change before warmAt did not answer 200 at warmAt (9.5s)")
			}
			mu.Lock()
			if len(reasons) != 1 || reasons[0] != pollCheckWarm {
				t.Errorf("recheck reasons = %v, want [pollCheckWarm]", reasons)
			}
			mu.Unlock()
		})
	})

	t.Run("db stall after warmAt answers 503 never masked as 204", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var stall atomic.Bool
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if stall.Load() {
					<-ctx.Done()
					return collectionRevisions{}, ctx.Err()
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			done := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, matchPath)
				done <- code
			}()

			// Let warmAt succeed, then stall PostgreSQL before holdEnd.
			time.Sleep(9600 * time.Millisecond)
			synctest.Wait()
			stall.Store(true)

			// Advance past holdEnd + pollFinalCheckTimeout (10.5s).
			time.Sleep(900 * time.Millisecond)
			synctest.Wait()
			if code := <-done; code != http.StatusServiceUnavailable {
				t.Errorf("db stall after warmAt = %d, want 503", code)
			}
		})
	})

	t.Run("stalled initial check aborts at pollInitialCheckTimeout with 503", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				<-ctx.Done()
				return collectionRevisions{}, ctx.Err()
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 25 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond

			done := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, matchPath)
				done <- code
			}()

			time.Sleep(1999 * time.Millisecond)
			synctest.Wait()
			select {
			case code := <-done:
				t.Fatalf("stalled initial check returned early at 1.999s with %d", code)
			default:
			}

			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			select {
			case code := <-done:
				if code != http.StatusServiceUnavailable {
					t.Errorf("stalled initial check at 2.0s = %d, want 503", code)
				}
			default:
				t.Fatal("stalled initial check was not ready with 503 at exact 2.0s")
			}
		})
	})

	t.Run("stalled initial check clamps to shorter client timeout=1", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			canceled := make(chan struct{})
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				<-ctx.Done()
				close(canceled)
				return collectionRevisions{}, ctx.Err()
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 25 * time.Second
			srv.pollInitialCheckTimeout = 5 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond

			shortPath := pollQueryPath(hashA64, hashB64, hashC64, "1")
			done := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, shortPath)
				done <- code
			}()

			time.Sleep(999 * time.Millisecond)
			synctest.Wait()
			select {
			case code := <-done:
				t.Fatalf("timeout=1 stalled initial check returned early at 999ms with %d", code)
			default:
			}

			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			select {
			case code := <-done:
				if code != http.StatusServiceUnavailable {
					t.Errorf("timeout=1 stalled initial check at 1.0s = %d, want 503", code)
				}
			default:
				t.Fatal("timeout=1 stalled initial check was not ready with 503 at exact 1.0s")
			}
			select {
			case <-canceled:
			default:
				t.Fatal("detached batch SQL context was not canceled when timeout=1 initial check expired")
			}
		})
	})

	t.Run("local commit during initial comparison wakes poll immediately without lost notification", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var rev atomic.Int64
			rev.Store(1)
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				r := rev.Load()
				return collectionRevisions{policySets: r, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			var calls atomic.Int32
			srv.onPollAfterPolicySets = func() {
				if calls.Add(1) == 1 {
					// Simulate a local commit landing during the initial comparison
					// after revBatcher already read (1,1,1) while all three old
					// snapshots are cached.
					srv.policySetsCache.seed(2, &policySetsSnapshot{hash: hashOther})
					rev.Store(2)
					srv.notifyPollers()
				}
			}

			start := time.Now()
			type res struct {
				code    int
				body    string
				elapsed time.Duration
			}
			done := make(chan res, 1)
			go func() {
				code, _, body := runPollDirect(t, srv, matchPath)
				done <- res{code, body, time.Since(start)}
			}()

			// Do NOT advance fake clock: wakeCh captured before initial comparison
			// must already be closed, producing immediate 200 at t == 0 (< warmAt 9.5s).
			synctest.Wait()
			select {
			case r := <-done:
				if r.code != http.StatusOK || r.elapsed != 0 {
					t.Fatalf("commit during initial comparison = (%d, %q, elapsed=%v), want (200, elapsed=0)", r.code, r.body, r.elapsed)
				}
				var body pollingResponse
				if err := json.Unmarshal([]byte(r.body), &body); err != nil {
					t.Fatalf("unmarshal %q: %v", r.body, err)
				}
				if !body.PolicySetsUpdated || body.PipsUpdated || body.ObligationsUpdated {
					t.Errorf("polling response = %+v, want PolicySetsUpdated=true only", body)
				}
			default:
				srv.Stop()
				<-done
				t.Fatal("commit during initial comparison was lost (poll did not wake immediately at t=0)")
			}
		})
	})

	t.Run("slow initial matching read near holdEnd skips warmTimer and runs final check", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int64
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if calls.Add(1) == 1 {
					select {
					case <-time.After(995 * time.Millisecond):
					case <-ctx.Done():
						return collectionRevisions{}, ctx.Err()
					}
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 1 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			var mu sync.Mutex
			var reasons []pollCheckReason
			srv.onPollReCheck = func(r pollCheckReason) {
				mu.Lock()
				reasons = append(reasons, r)
				mu.Unlock()
			}

			done := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, pollQueryPath(hashA64, hashB64, hashC64, "1"))
				done <- code
			}()

			time.Sleep(1 * time.Second)
			synctest.Wait()
			if code := <-done; code != http.StatusNoContent {
				t.Errorf("slow initial matching read = %d, want 204", code)
			}
			mu.Lock()
			if len(reasons) != 1 || reasons[0] != pollCheckFinal {
				t.Errorf("recheck reasons = %v, want [pollCheckFinal] only (no starved warm check)", reasons)
			}
			mu.Unlock()
		})
	})

	t.Run("reverted write wakeup stays held until holdEnd", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 2 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			done := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, matchPath)
				done <- code
			}()

			time.Sleep(1 * time.Second)
			synctest.Wait()
			srv.notifyPollers() // hashes unchanged -> must NOT answer 204 early
			synctest.Wait()
			select {
			case code := <-done:
				t.Fatalf("reverted write wakeup answered early at 1s with %d", code)
			default:
			}

			time.Sleep(9 * time.Second)
			synctest.Wait()
			if code := <-done; code != http.StatusNoContent {
				t.Errorf("poll at holdEnd after reverted wakeup = %d, want 204", code)
			}
		})
	})

	t.Run("waiter abandonment cancels detached batch and unblocks next poll", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var queryCount atomic.Int64
			firstCanceled := make(chan struct{}, 1)
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if queryCount.Add(1) == 1 {
					<-ctx.Done()
					firstCanceled <- struct{}{}
					return collectionRevisions{}, ctx.Err()
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			srv.pollInitialCheckTimeout = 1 * time.Second
			srv.pollFinalCheckTimeout = 500 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			done1 := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, pollQueryPath("", "", "", "1"))
				done1 <- code
			}()

			// Poll 1 times out at 1s; its detached SQL query must cancel at once
			// instead of lingering for defaultWriteTimeout (30s).
			time.Sleep(1 * time.Second)
			synctest.Wait()
			select {
			case code := <-done1:
				if code != http.StatusServiceUnavailable {
					t.Fatalf("first stalled poll = %d, want 503", code)
				}
			default:
				t.Fatal("first stalled poll was not ready with 503 at exact 1.0s")
			}
			select {
			case <-firstCanceled:
			default:
				t.Fatal("detached batch SQL context was not cancelled when its last waiter left")
			}

			// Next poll immediately succeeds without waiting 29s.
			code2, _, _ := runPollDirect(t, srv, pollQueryPath("", "", "", "1"))
			if code2 != http.StatusOK {
				t.Errorf("second poll after cancelled batch = %d, want 200", code2)
			}
		})
	})
}

func TestPolling_RealClockHoldExpiry(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	srv.pollMaxHold = 60 * time.Millisecond
	srv.pollFinalCheckTimeout = 500 * time.Millisecond
	mux := handlerFor(t, srv.PublicPort())
	cur := fetchV3Hashes(t, mux)

	for _, tt := range []struct {
		name    string
		timeout string
		minWait time.Duration
	}{
		{"missing timeout uses maxHold", "", 50 * time.Millisecond},
		{"empty timeout uses maxHold", "empty", 50 * time.Millisecond},
		{"zero timeout uses maxHold", "0", 50 * time.Millisecond},
		{"negative timeout uses maxHold", "-3", 50 * time.Millisecond},
		{"timeout above maxHold clamps to maxHold", "10", 50 * time.Millisecond},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := pollQueryPath(cur.policySets, cur.pips, cur.obligations, tt.timeout)
			if tt.timeout == "empty" {
				path = pollQueryPath(cur.policySets, cur.pips, cur.obligations, "") + "&timeout="
			}
			start := time.Now()
			rec := do(t, mux, http.MethodGet, path, "")
			elapsed := time.Since(start)
			if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
				t.Errorf("GET %s = %d CT=%q body=%q, want 204 empty", path, rec.Code, rec.Header().Get("Content-Type"), rec.Body)
			}
			if elapsed < tt.minWait {
				t.Errorf("GET %s returned in %v, want >= %v", path, elapsed, tt.minWait)
			}
		})
	}

	t.Run("stalled final check on real PostgreSQL times out 503 and next poll recovers", func(t *testing.T) {
		srvStall := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srvStall.pollMaxHold = 300 * time.Millisecond
		srvStall.pollFinalCheckTimeout = 150 * time.Millisecond
		muxStall := handlerFor(t, srvStall.PublicPort())
		curStall := fetchV3Hashes(t, muxStall)

		lockDB := stdlib.OpenDB(*config)
		t.Cleanup(func() { _ = lockDB.Close() })
		lockTx, err := lockDB.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("begin lock tx: %v", err)
		}
		var rollbackOnce sync.Once
		rollbackLock := func() {
			rollbackOnce.Do(func() { _ = lockTx.Rollback() })
		}
		t.Cleanup(rollbackLock)

		var sawWarm, sawFinal atomic.Bool
		var lockOnce sync.Once
		var lockErr error
		srvStall.onPollReCheck = func(r pollCheckReason) {
			switch r {
			case pollCheckWarm:
				sawWarm.Store(true)
			case pollCheckFinal:
				sawFinal.Store(true)
				lockOnce.Do(func() {
					_, lockErr = lockTx.ExecContext(context.Background(), `LOCK TABLE collection_state IN ACCESS EXCLUSIVE MODE`)
				})
			}
		}

		matchPath := pollQueryPath(curStall.policySets, curStall.pips, curStall.obligations, "1")
		start := time.Now()
		rec := do(t, muxStall, http.MethodGet, matchPath, "")
		elapsed := time.Since(start)

		if lockErr != nil {
			t.Fatalf("LOCK TABLE collection_state: %v", lockErr)
		}
		if !sawWarm.Load() || !sawFinal.Load() {
			t.Errorf("rechecks sawWarm=%v sawFinal=%v, want both true", sawWarm.Load(), sawFinal.Load())
		}
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("stalled real-PG final check = %d %s, want 503", rec.Code, rec.Body)
		}
		minExpected := srvStall.pollMaxHold + srvStall.pollFinalCheckTimeout - 25*time.Millisecond
		if elapsed < minExpected || elapsed > 1500*time.Millisecond {
			t.Errorf("stalled real-PG final check elapsed = %v, want in [%v, 1.5s]", elapsed, minExpected)
		}

		// Release the table lock and confirm a subsequent poll succeeds without restart.
		rollbackLock()
		srvStall.onPollReCheck = nil
		if rec2 := do(t, muxStall, http.MethodGet, pollPath, ""); rec2.Code != http.StatusOK {
			t.Errorf("recovery poll after PG lock release = %d %s, want 200", rec2.Code, rec2.Body)
		}
	})

	t.Run("positive client timeout shorter than maxHold expires at client timeout", func(t *testing.T) {
		srvShort := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srvShort.pollMaxHold = 5 * time.Second
		srvShort.pollFinalCheckTimeout = 500 * time.Millisecond
		muxShort := handlerFor(t, srvShort.PublicPort())
		curShort := fetchV3Hashes(t, muxShort)

		path := pollQueryPath(curShort.policySets, curShort.pips, curShort.obligations, "1")
		start := time.Now()
		rec := do(t, muxShort, http.MethodGet, path, "")
		elapsed := time.Since(start)
		if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
			t.Errorf("GET %s = %d %q, want 204 empty", path, rec.Code, rec.Body)
		}
		if elapsed < 950*time.Millisecond || elapsed >= 2*time.Second {
			t.Errorf("GET %s with pollMaxHold=5s elapsed = %v, want in [950ms, 2s)", path, elapsed)
		}
	})
}

type revQueryTracer struct {
	inFlight    atomic.Int64
	maxInFlight atomic.Int64
	total       atomic.Int64
}

type revQueryTraceKey struct{}

func (tr *revQueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !strings.Contains(data.SQL, "SELECT collection, revision FROM collection_state") {
		return ctx
	}
	tr.total.Add(1)
	cur := tr.inFlight.Add(1)
	for {
		prev := tr.maxInFlight.Load()
		if cur <= prev || tr.maxInFlight.CompareAndSwap(prev, cur) {
			break
		}
	}
	return context.WithValue(ctx, revQueryTraceKey{}, true)
}

func (tr *revQueryTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if tracked, _ := ctx.Value(revQueryTraceKey{}).(bool); tracked {
		tr.inFlight.Add(-1)
	}
}

func TestPolling_ConcurrentSynchronizedExpiryAndCrossReplicaRebuild(t *testing.T) {
	config := migratedDatabase(t)

	// Server 1 uses a realistic 5-connection PostgreSQL pool (matching pgdbaas default)
	// instrumented to count concurrent revision-batcher SQL queries.
	tracer := &revQueryTracer{}
	configCopy := *config
	configCopy.Tracer = tracer
	db1 := bun.NewDB(stdlib.OpenDB(configCopy), pgdialect.New())
	db1.SetMaxOpenConns(5)
	t.Cleanup(func() { _ = db1.Close() })
	srv1 := newServer(t, func(context.Context) (*bun.DB, error) { return db1, nil }, discardLog{}, "acme")
	srv1.pollMaxHold = 5 * time.Second
	srv1.pollFinalCheckTimeout = 500 * time.Millisecond
	t.Cleanup(srv1.Stop)
	mux1 := handlerFor(t, srv1.PublicPort())

	// Server 2 shares the same PostgreSQL database (cross-replica writer).
	srv2 := newServer(t, poolOn(t, config), discardLog{}, "acme")
	mux2 := handlerFor(t, srv2.PublicPort())

	cur := fetchV3Hashes(t, mux1)
	// Omit timeout so every poll uses srv1.pollMaxHold (5s, warmLead = min(5s/10, 500ms) = 500ms).
	matchPath := pollQueryPath(cur.policySets, cur.pips, cur.obligations, "")

	const callers = 64
	var heldCount, warmDoneCount, finalCount atomic.Int64
	allHeld := make(chan struct{})
	allWarmed := make(chan struct{})
	crossReplicaCommitted := make(chan struct{})
	var commitOnce sync.Once
	markCommitted := func() { commitOnce.Do(func() { close(crossReplicaCommitted) }) }
	t.Cleanup(markCommitted)

	allFinalReady := make(chan struct{})
	var finalReadyOnce sync.Once
	closeAllFinalReady := func() { finalReadyOnce.Do(func() { close(allFinalReady) }) }
	t.Cleanup(closeAllFinalReady)

	var waveTimerOnce sync.Once
	var waveTimerMu sync.Mutex
	var waveTimer *time.Timer
	t.Cleanup(func() {
		waveTimerMu.Lock()
		if waveTimer != nil {
			waveTimer.Stop()
		}
		waveTimerMu.Unlock()
	})

	srv1.onPollHold = func() {
		if heldCount.Add(1) == callers {
			close(allHeld)
		}
	}
	srv1.onPollWarmDone = func() {
		if warmDoneCount.Add(1) == callers {
			close(allWarmed)
		}
	}
	srv1.onPollReCheck = func(r pollCheckReason) {
		if r != pollCheckFinal {
			return
		}
		waveTimerOnce.Do(func() {
			waveTimerMu.Lock()
			waveTimer = time.AfterFunc(150*time.Millisecond, closeAllFinalReady)
			waveTimerMu.Unlock()
		})
		if finalCount.Add(1) == callers {
			closeAllFinalReady()
		}
		select {
		case <-crossReplicaCommitted:
		case <-srv1.stopCtx.Done():
			return
		case <-time.After(2 * time.Second):
			return
		}
		select {
		case <-allFinalReady:
		case <-srv1.stopCtx.Done():
			return
		}
	}

	var wg sync.WaitGroup
	codes := make([]int, callers)
	bodies := make([]string, callers)
	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rec := do(t, mux1, http.MethodGet, matchPath, "")
			codes[idx] = rec.Code
			bodies[idx] = rec.Body.String()
		}(i)
	}

	select {
	case <-allHeld:
	case <-time.After(5 * time.Second):
		srv1.Stop()
		t.Fatalf("only %d/%d polls entered held state", heldCount.Load(), callers)
	}

	// Wait until all 64 polls have finished pollCheckWarm seeing the old revisions,
	// so the cross-replica write is observed strictly during synchronized pollCheckFinal.
	select {
	case <-allWarmed:
	case <-time.After(8 * time.Second):
		srv1.Stop()
		t.Fatalf("only %d/%d polls completed warm-up before cross-replica write", warmDoneCount.Load(), callers)
	}
	revSQLBeforeFinal := tracer.total.Load()

	// Commit a cross-replica update on Server 2 (does NOT notify Server 1's local wakeCh).
	if rec := do(t, mux2, http.MethodPut, policiesPath+"billing",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`); rec.Code != http.StatusOK {
		t.Fatalf("cross-replica PUT = %d %s", rec.Code, rec.Body)
	}
	markCommitted()

	allDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(allDone)
	}()
	recvWithin(t, allDone, 10*time.Second, "64 synchronized polls")

	for i := range callers {
		if codes[i] != http.StatusOK {
			t.Errorf("caller %d = %d %s, want 200", i, codes[i], bodies[i])
			continue
		}
		var resp pollingResponse
		if err := json.Unmarshal([]byte(bodies[i]), &resp); err != nil {
			t.Errorf("caller %d invalid JSON %q: %v", i, bodies[i], err)
		} else if !resp.PolicySetsUpdated || resp.PipsUpdated || resp.ObligationsUpdated {
			t.Errorf("caller %d = %+v, want PolicySetsUpdated=true only", i, resp)
		}
	}
	if got := warmDoneCount.Load(); got != callers {
		t.Errorf("warm-up completions = %d, want %d", got, callers)
	}
	if got := finalCount.Load(); got != callers {
		t.Errorf("final-check entries = %d, want %d", got, callers)
	}
	if delta := tracer.total.Load() - revSQLBeforeFinal; delta < 1 || delta >= callers/2 {
		t.Errorf("final-phase revision SQL queries = %d, want in [1, %d) (coalesced across %d overlapping callers)", delta, callers/2, callers)
	}
	if maxConc := tracer.maxInFlight.Load(); maxConc != 1 {
		t.Errorf("max concurrent revision SQL queries = %d, want 1", maxConc)
	}
}

type staticDBProvider struct {
	config *pgx.ConnConfig
}

func (p staticDBProvider) props() map[string]interface{} {
	return map[string]interface{}{
		"url":      fmt.Sprintf("postgresql://%s:%d/%s?sslmode=disable", p.config.Host, p.config.Port, p.config.Database),
		"username": p.config.User,
		"password": p.config.Password,
		"role":     "admin",
	}
}

func (p staticDBProvider) GetOrCreateDb(dbType string, classifier map[string]interface{}, _ rest.BaseDbParams) (*basemodel.LogicalDb, error) {
	return &basemodel.LogicalDb{Type: dbType, Classifier: classifier, ConnectionProperties: p.props()}, nil
}

func (p staticDBProvider) GetConnection(string, map[string]interface{}, rest.BaseDbParams) (map[string]interface{}, error) {
	return p.props(), nil
}

// newFiveConnDBaaSClient creates a pgdbaas client pinned to 5 max open
// connections over a fresh migrated database and returns it alongside its
// initial *bun.DB pool.
func newFiveConnDBaaSClient(t *testing.T) (pgdbaas.PgClient, *bun.DB) {
	t.Helper()
	config := migratedDatabase(t)
	t.Setenv("MICROSERVICE_NAME", "authz-policy-admin")
	t.Setenv("MICROSERVICE_NAMESPACE", "authz-test")
	t.Setenv("DBAAS_MAX_OPEN_CONNECTIONS", "5")
	configloader.Init(configloader.EnvPropertySource())
	serviceloader.Register(1, &security.DummyToken{})

	pool := dbaasbase.NewDbaaSPool(basemodel.PoolOptions{LogicalDbProviders: []basemodel.LogicalDbProvider{staticDBProvider{config: config}}})
	pgClient, err := pgdbaas.NewClient(pool).ServiceDatabase().GetPgClient()
	if err != nil {
		t.Fatalf("GetPgClient: %v", err)
	}
	bunDB, err := pgClient.GetBunDb(context.Background())
	if err != nil {
		t.Fatalf("initial GetBunDb: %v", err)
	}
	t.Cleanup(func() { _ = bunDB.Close() })
	if got := bunDB.Stats().MaxOpenConnections; got != 5 {
		t.Fatalf("pgdbaas pool MaxOpenConnections = %d, want 5", got)
	}
	return pgClient, bunDB
}

// pinPoolConnections acquires n connections from db under bounded 5s contexts
// and returns an idempotent release function registered on t.Cleanup.
func pinPoolConnections(t *testing.T, db *bun.DB, n int) func() {
	t.Helper()
	conns := make([]*sql.Conn, n)
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			for i, c := range conns {
				if c != nil {
					_ = c.Close()
					conns[i] = nil
				}
			}
		})
	}
	t.Cleanup(release)
	for i := range conns {
		connCtx, connCancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := db.DB.Conn(connCtx)
		connCancel()
		if err != nil {
			t.Fatalf("acquire conn %d: %v", i, err)
		}
		conns[i] = c
	}
	return release
}

func TestPolling_PoolSafetyAndDeadConnRecovery(t *testing.T) {
	t.Run("busy 5-connection pgdbaas pool is never evicted on warm or cold poll timeout", func(t *testing.T) {
		pgClient, bunDB := newFiveConnDBaaSClient(t)

		// Test both cold (pollDB == nil) and warm (pollDB != nil) servers sharing pgClient.
		for _, cold := range []bool{true, false} {
			t.Run(fmt.Sprintf("cold=%v", cold), func(t *testing.T) {
				srv := newServer(t, func(ctx context.Context) (*bun.DB, error) {
					return pgClient.GetBunDb(ctx)
				}, discardLog{}, "acme")
				srv.pollInitialCheckTimeout = 60 * time.Millisecond
				srv.pollDetachedQueryTimeout = 100 * time.Millisecond
				mux := handlerFor(t, srv.PublicPort())

				if !cold {
					if rec := do(t, mux, http.MethodGet, pollPath, ""); rec.Code != http.StatusOK {
						t.Fatalf("warm-up poll = %d %s, want 200", rec.Code, rec.Body)
					}
				}

				// Occupy all 5 connections of the shared pgdbaas pool past both
				// pollInitialCheckTimeout (60ms) and pollDetachedQueryTimeout (100ms).
				release := pinPoolConnections(t, bunDB, 5)

				rec := do(t, mux, http.MethodGet, pollPath+"?timeout=1", "")
				if rec.Code != http.StatusServiceUnavailable {
					t.Errorf("poll while all 5 pool conns busy = %d %s, want 503", rec.Code, rec.Body)
				}

				// Wait past pollDetachedQueryTimeout while conns stay occupied, then
				// release and confirm the original *sql.DB pool is still open and healthy.
				time.Sleep(150 * time.Millisecond)
				release()

				if err := bunDB.PingContext(context.Background()); err != nil {
					t.Fatalf("shared pgdbaas *sql.DB was evicted/closed during busy-pool poll timeout: %v", err)
				}
				if rec := do(t, mux, http.MethodGet, pollPath, ""); rec.Code != http.StatusOK {
					t.Errorf("poll after busy pool drained = %d %s, want 200", rec.Code, rec.Body)
				}
			})
		}
	})

	t.Run("closed pool triggers transparent reopen and retry", func(t *testing.T) {
		config := migratedDatabase(t)
		db1 := bun.NewDB(stdlib.OpenDB(*config), pgdialect.New())
		db2 := bun.NewDB(stdlib.OpenDB(*config), pgdialect.New())
		t.Cleanup(func() { _ = db1.Close(); _ = db2.Close() })

		var opens atomic.Int64
		srv := newServer(t, func(context.Context) (*bun.DB, error) {
			if opens.Add(1) == 1 {
				return db1, nil
			}
			return db2, nil
		}, discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		if rec := do(t, mux, http.MethodGet, pollPath, ""); rec.Code != http.StatusOK {
			t.Fatalf("initial poll = %d %s, want 200", rec.Code, rec.Body)
		}
		_ = db1.Close()

		// Next poll hits sql: database is closed on db1, clears pollDB, reopens db2, and succeeds.
		if rec := do(t, mux, http.MethodGet, pollPath, ""); rec.Code != http.StatusOK {
			t.Errorf("poll after pool close/rotation = %d %s, want 200", rec.Code, rec.Body)
		}
		if opens.Load() < 2 {
			t.Errorf("open calls = %d, want >= 2", opens.Load())
		}
	})

	t.Run("stalled established connection clears pollDB and next poll recovers", func(t *testing.T) {
		config := migratedDatabase(t)
		healthyDB := bun.NewDB(stdlib.OpenDB(*config), pgdialect.New())
		t.Cleanup(func() { _ = healthyDB.Close() })

		stalledDB, cleanupStalled := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
			<-ctx.Done()
			return collectionRevisions{}, ctx.Err()
		})
		defer cleanupStalled()

		var opens atomic.Int64
		srv := newServer(t, func(context.Context) (*bun.DB, error) {
			if opens.Add(1) == 1 {
				return stalledDB, nil
			}
			return healthyDB, nil
		}, discardLog{}, "acme")
		// Production ordering: caller deadline < detached query timeout.
		srv.pollInitialCheckTimeout = 50 * time.Millisecond
		srv.pollDetachedQueryTimeout = 5 * time.Second
		mux := handlerFor(t, srv.PublicPort())

		// First poll times out at pollInitialCheckTimeout; waiter abandonment
		// cancels batchCtx while InUse (1) < MaxOpenConnections (5), clearing pollDB.
		if rec := do(t, mux, http.MethodGet, pollPath, ""); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("poll on stalled established conn = %d %s, want 503", rec.Code, rec.Body)
		}
		// Wait for the detached batch goroutine to finish clearing pollDB.
		clearDeadline := time.Now().Add(2 * time.Second)
		for {
			srv.pollDBMu.Lock()
			cur := srv.pollDB
			srv.pollDBMu.Unlock()
			if cur == nil {
				break
			}
			if time.Now().After(clearDeadline) {
				t.Fatal("pollDB was not cleared after waiter-abandonment cancellation on stalled non-busy pool")
			}
			time.Sleep(5 * time.Millisecond)
		}
		// Subsequent poll reopens healthyDB and succeeds without restarting the server.
		if rec := do(t, mux, http.MethodGet, pollPath, ""); rec.Code != http.StatusOK {
			t.Errorf("poll after recovery = %d %s, want 200", rec.Code, rec.Body)
		}
	})

	t.Run("busy pool waiter abandonment preserves pollDB", func(t *testing.T) {
		config := migratedDatabase(t)
		db := bun.NewDB(stdlib.OpenDB(*config), pgdialect.New())
		db.SetMaxOpenConns(2)
		t.Cleanup(func() { _ = db.Close() })

		// Saturate both connections so InUse == MaxOpenConnections.
		conns := make([]bun.Conn, 2)
		for i := range conns {
			c, err := db.Conn(context.Background())
			if err != nil {
				t.Fatalf("db.Conn %d: %v", i, err)
			}
			conns[i] = c
		}
		t.Cleanup(func() {
			for _, c := range conns {
				_ = c.Close()
			}
		})

		srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
		srv.pollInitialCheckTimeout = 50 * time.Millisecond
		srv.pollDetachedQueryTimeout = 5 * time.Second
		mux := handlerFor(t, srv.PublicPort())

		if rec := do(t, mux, http.MethodGet, pollPath, ""); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("poll on saturated pool = %d %s, want 503", rec.Code, rec.Body)
		}
		// Keep pinned connections held while waiting deterministically for the
		// detached batch goroutine to finish runOnPollDB -> isBusyPoolError.
		srv.revBatcher.mu.Lock()
		running := srv.revBatcher.running
		srv.revBatcher.mu.Unlock()
		if running != nil {
			select {
			case <-running.done:
			case <-time.After(2 * time.Second):
				t.Fatal("running revision batch did not finish after waiter abandonment")
			}
		}
		srv.pollDBMu.Lock()
		kept := srv.pollDB
		srv.pollDBMu.Unlock()
		if kept != db {
			t.Errorf("pollDB after waiter abandonment on saturated pool = %p, want original %p", kept, db)
		}
	})

	t.Run("shutdown during inflight query on non-busy pool preserves pollDB", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			queryStarted := make(chan struct{})
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				close(queryStarted)
				<-ctx.Done()
				return collectionRevisions{}, ctx.Err()
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollInitialCheckTimeout = 5 * time.Second
			srv.pollDetachedQueryTimeout = 5 * time.Second

			done := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, pollPath)
				done <- code
			}()
			<-queryStarted
			synctest.Wait()
			srv.Stop()
			synctest.Wait()
			<-done

			srv.pollDBMu.Lock()
			kept := srv.pollDB
			srv.pollDBMu.Unlock()
			if kept != db {
				t.Errorf("pollDB after srv.Stop() on non-busy pool = %p, want original %p", kept, db)
			}
		})
	})

	t.Run("stalled opener bounds flight and next poll recovers without restart", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			healthyDB, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			openStarted := make(chan struct{})
			openCanceled := make(chan struct{})
			var opens atomic.Int64
			srv := newServer(t, nil, discardLog{}, "acme")
			srv.SetPollOpen(func(ctx context.Context) (*bun.DB, error) {
				if opens.Add(1) == 1 {
					close(openStarted)
					<-ctx.Done()
					close(openCanceled)
					return nil, ctx.Err()
				}
				return healthyDB, nil
			})
			srv.pollInitialCheckTimeout = 50 * time.Millisecond
			srv.pollDetachedQueryTimeout = 2 * time.Second
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			code1Ch := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, pollPath)
				code1Ch <- code
			}()
			<-openStarted
			synctest.Wait()

			// Caller 1 times out at 50ms, but dedicated openCtx (2s) must stay alive
			// so short caller timeouts do not abort a slow/busy pool open.
			time.Sleep(50 * time.Millisecond)
			synctest.Wait()
			if code := <-code1Ch; code != http.StatusServiceUnavailable {
				t.Fatalf("caller 1 on stalled opener = %d, want 503", code)
			}
			select {
			case <-openCanceled:
				t.Fatal("dedicated openCtx was canceled by short 50ms caller timeout, want 2s pollDetachedQueryTimeout")
			default:
			}

			// Advancing to pollDetachedQueryTimeout (2s) cancels the stalled opener
			// and clears pollOpenFlight so the next poll recovers without restart.
			time.Sleep(1950 * time.Millisecond)
			synctest.Wait()
			select {
			case <-openCanceled:
			default:
				t.Fatal("stalled dedicated opener did not cancel at pollDetachedQueryTimeout")
			}

			code2, _, _ := runPollDirect(t, srv, pollPath)
			if code2 != http.StatusOK {
				t.Errorf("caller 2 after stalled opener recovery = %d, want 200", code2)
			}
			if opens.Load() != 2 {
				t.Errorf("pollOpen calls = %d, want 2", opens.Load())
			}
		})
	})

	t.Run("non-cooperative stalled opener times out, allows recovery, and late result cannot replace healthy pollDB", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			healthyDB, cleanupHealthy := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanupHealthy()
			staleDB, cleanupStale := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				return collectionRevisions{policySets: 99, pips: 99, obligations: 99}, nil
			})
			defer cleanupStale()

			open1Started := make(chan struct{})
			unblockStuck := make(chan struct{})
			var opens atomic.Int64
			srv := newServer(t, nil, discardLog{}, "acme")
			srv.SetPollOpen(func(context.Context) (*bun.DB, error) {
				if opens.Add(1) == 1 {
					close(open1Started)
					// Ignore ctx.Done() completely (non-cooperative opener).
					<-unblockStuck
					return staleDB, nil
				}
				return healthyDB, nil
			})
			srv.pollInitialCheckTimeout = 50 * time.Millisecond
			srv.pollDetachedQueryTimeout = 2 * time.Second
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			code1Ch := make(chan int, 1)
			go func() {
				code, _, _ := runPollDirect(t, srv, pollPath)
				code1Ch <- code
			}()
			<-open1Started
			synctest.Wait()

			// Caller 1 times out at 50ms, then at 2s the flight clears even
			// though opener #1 is still blocked on unblockStuck.
			time.Sleep(50 * time.Millisecond)
			synctest.Wait()
			if code := <-code1Ch; code != http.StatusServiceUnavailable {
				t.Fatalf("caller 1 = %d, want 503", code)
			}
			time.Sleep(1950 * time.Millisecond)
			synctest.Wait()

			// Caller 2 opens healthyDB and succeeds without restarting srv.
			code2, _, _ := runPollDirect(t, srv, pollPath)
			if code2 != http.StatusOK {
				t.Fatalf("caller 2 after non-cooperative opener timeout = %d, want 200", code2)
			}

			// Now let stuck opener #1 finally return staleDB; it must NOT
			// overwrite healthyDB and pollOpenActive must drop back to 0.
			close(unblockStuck)
			synctest.Wait()
			srv.pollDBMu.Lock()
			gotDB := srv.pollDB
			gotActive := srv.pollOpenActive
			srv.pollDBMu.Unlock()
			if gotDB != healthyDB {
				t.Errorf("pollDB after late stuck opener returned = %p, want healthyDB %p", gotDB, healthyDB)
			}
			if gotActive != 0 {
				t.Errorf("pollOpenActive after stuck opener exited = %d, want 0", gotActive)
			}
		})
	})

	t.Run("non-cooperative stalled openers are capped at maxPollOpenGoroutines", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			healthyDB, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			unblockAll := make(chan struct{})
			var opens atomic.Int64
			srv := newServer(t, nil, discardLog{}, "acme")
			srv.SetPollOpen(func(context.Context) (*bun.DB, error) {
				if opens.Add(1) <= maxPollOpenGoroutines {
					<-unblockAll
					return nil, errors.New("late stuck open error")
				}
				return healthyDB, nil
			})
			srv.pollInitialCheckTimeout = 50 * time.Millisecond
			srv.pollDetachedQueryTimeout = 200 * time.Millisecond
			srv.policySetsCache.seed(1, &policySetsSnapshot{hash: hashA64})
			srv.pipsCache.seed(1, &pipsSnapshot{hash: hashB64})
			srv.obligationsCache.seed(1, &obligationsSnapshot{hash: hashC64})

			// Launch maxPollOpenGoroutines stuck non-cooperative openers sequentially.
			for i := range maxPollOpenGoroutines {
				ch := make(chan int, 1)
				go func() {
					code, _, _ := runPollDirect(t, srv, pollPath)
					ch <- code
				}()
				time.Sleep(200 * time.Millisecond)
				synctest.Wait()
				if code := <-ch; code != http.StatusServiceUnavailable {
					t.Fatalf("stuck open %d = %d, want 503", i, code)
				}
			}

			// Next open must fail immediately with 503 without launching a 5th goroutine.
			code5, _, _ := runPollDirect(t, srv, pollPath)
			if code5 != http.StatusServiceUnavailable {
				t.Errorf("open past maxPollOpenGoroutines cap = %d, want 503", code5)
			}
			if got := opens.Load(); got != maxPollOpenGoroutines {
				t.Errorf("opens launched past cap = %d, want %d", got, maxPollOpenGoroutines)
			}

			// Unblocking the 4 stuck openers frees pollOpenActive and allows recovery.
			close(unblockAll)
			synctest.Wait()
			codeRecover, _, _ := runPollDirect(t, srv, pollPath)
			if codeRecover != http.StatusOK {
				t.Errorf("recovery poll after stuck openers unblocked = %d, want 200", codeRecover)
			}
		})
	})

	t.Run("dedicated opener result past deadline or simultaneous with cancel or timeout is discarded", func(t *testing.T) {
		t.Run("wall clock at openCtx deadline while pctx Err is nil", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				staleDB, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
					return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
				})
				defer cleanup()

				srv := newServer(t, nil, discardLog{}, "acme")
				srv.pollDetachedQueryTimeout = time.Hour
				srv.SetPollOpen(func(ctx context.Context) (*bun.DB, error) {
					d, _ := ctx.Deadline()
					srv.pollNow = func() time.Time { return d }
					return staleDB, nil
				})

				var unavail dbUnavailableError
				_, err := srv.openPoolInterruptible(context.Background())
				if !errors.As(err, &unavail) || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("opener past pollNow deadline err = %v, want dbUnavailableError wrapping DeadlineExceeded", err)
				}
				srv.pollDBMu.Lock()
				cached := srv.pollDB
				srv.pollDBMu.Unlock()
				if cached != nil {
					t.Errorf("pollDB = %p after past-deadline opener result, want nil", cached)
				}
			})
		})

		t.Run("opener returns simultaneously with deadline expiry", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				staleDB, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
					return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
				})
				defer cleanup()

				var unavail dbUnavailableError
				for i := range 20 {
					srv := newServer(t, nil, discardLog{}, "acme")
					srv.pollDetachedQueryTimeout = 50 * time.Millisecond
					srv.SetPollOpen(func(ctx context.Context) (*bun.DB, error) {
						<-ctx.Done()
						return staleDB, nil
					})
					errCh := make(chan error, 1)
					go func() {
						_, err := srv.openPoolInterruptible(context.Background())
						errCh <- err
					}()
					time.Sleep(50 * time.Millisecond)
					synctest.Wait()
					if err := <-errCh; !errors.As(err, &unavail) {
						t.Fatalf("iter %d simultaneous timeout err = %v, want dbUnavailableError", i, err)
					}
					srv.pollDBMu.Lock()
					cached := srv.pollDB
					srv.pollDBMu.Unlock()
					if cached != nil {
						t.Fatalf("iter %d cached staleDB %p on simultaneous timeout, want nil", i, cached)
					}
				}
			})
		})

		t.Run("Stop cancels pctx inside coordinator result arm before deadline", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				staleDB, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
					return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
				})
				defer cleanup()

				srv := newServer(t, nil, discardLog{}, "acme")
				srv.pollDetachedQueryTimeout = time.Hour
				var hookFired atomic.Bool
				srv.onPollOpenResult = func() {
					hookFired.Store(true)
					srv.Stop()
				}
				srv.SetPollOpen(func(context.Context) (*bun.DB, error) {
					return staleDB, nil
				})

				errCh := make(chan error, 1)
				go func() {
					_, err := srv.openPoolInterruptible(context.Background())
					errCh <- err
				}()

				synctest.Wait()
				var unavail dbUnavailableError
				if err := <-errCh; !errors.As(err, &unavail) {
					t.Fatalf("simultaneous Stop err = %v, want dbUnavailableError", err)
				}
				// Ensure coordinator finished its pollDBMu critical section even if
				// openPoolInterruptible returned via case <-parent.Done().
				synctest.Wait()
				if !hookFired.Load() {
					t.Fatal("onPollOpenResult hook did not fire")
				}
				srv.pollDBMu.Lock()
				cached := srv.pollDB
				flight := srv.pollOpenFlight
				srv.pollDBMu.Unlock()
				if cached != nil {
					t.Fatalf("cached staleDB %p on simultaneous Stop before deadline, want nil", cached)
				}
				if flight != nil {
					t.Fatalf("pollOpenFlight = %p after simultaneous Stop, want nil", flight)
				}
			})
		})
	})

	t.Run("shutdown while cold shared pgdbaas pool is saturated never evicts pool", func(t *testing.T) {
		pgClient, bunDB := newFiveConnDBaaSClient(t)

		openerEntered := make(chan struct{}, 1)
		openerDone := make(chan struct{})
		srv := newServer(t, func(ctx context.Context) (*bun.DB, error) {
			select {
			case openerEntered <- struct{}{}:
			default:
			}
			defer close(openerDone)
			return pgClient.GetBunDb(ctx)
		}, discardLog{}, "acme")
		srv.pollInitialCheckTimeout = 5 * time.Second
		t.Cleanup(srv.Stop)
		mux := handlerFor(t, srv.PublicPort())

		release := pinPoolConnections(t, bunDB, 5)

		recCh := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			recCh <- do(t, mux, http.MethodGet, pollPath, "")
		}()

		select {
		case <-openerEntered:
		case rec := <-recCh:
			t.Fatalf("poll returned early before shared opener entered: %d %s", rec.Code, rec.Body)
		case <-time.After(5 * time.Second):
			t.Fatal("shared opener did not enter within 5s")
		}

		srv.pollDBMu.Lock()
		flight := srv.pollOpenFlight
		srv.pollDBMu.Unlock()
		if flight == nil {
			t.Fatal("srv.pollOpenFlight = nil while shared opener is blocked, want non-nil")
		}

		// Stop the server while all 5 shared pgdbaas connections remain occupied.
		srv.Stop()
		rec := recvWithin(t, recCh, 2*time.Second, "poll during shutdown with saturated shared pool")
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("poll during shutdown with saturated shared pool = %d %s, want 503", rec.Code, rec.Body)
		}

		release()
		recvWithin(t, openerDone, 5*time.Second, "shared pgdbaas opener completion after releasing conns")
		recvWithin(t, flight.done, 5*time.Second, "shared pollOpenFlight completion after Stop")

		srv.pollDBMu.Lock()
		cached := srv.pollDB
		activeFlight := srv.pollOpenFlight
		srv.pollDBMu.Unlock()
		if cached != nil {
			t.Errorf("srv.pollDB = %p after late shared opener completed post-Stop, want nil", cached)
		}
		if activeFlight != nil {
			t.Errorf("srv.pollOpenFlight = %p after shared opener completed, want nil", activeFlight)
		}

		if err := bunDB.PingContext(context.Background()); err != nil {
			t.Fatalf("shared pgdbaas *sql.DB was evicted/closed during shutdown: %v", err)
		}
	})
}

func TestPolling_IncompleteCollectionStateAnswers503(t *testing.T) {
	config := migratedDatabase(t)
	open := poolOn(t, config)
	srv := newServer(t, open, discardLog{}, "acme")
	t.Cleanup(srv.Stop)
	mux := handlerFor(t, srv.PublicPort())

	// Warm revision-0 caches first so missing rows cannot hide behind cached rev 0.
	_ = fetchV3Hashes(t, mux)
	wakeBefore := srv.pollWakeChannel()

	exec(t, config, `DELETE FROM collection_state WHERE collection = 'obligations'`)

	// 1. A write whose collection_state row is missing must fail, roll back, and
	// NOT wake locally held pollers (bumpRevision must require RowsAffected() == 1).
	if rec := do(t, mux, http.MethodPut, "/access/v2/obligations/domainObligations/billing",
		`[{"component":"billing","resourceType":"Invoice","roles":["ROLE_ADMIN"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`); rec.Code != http.StatusInternalServerError {
		t.Errorf("PUT obligations with missing collection_state row = %d %s, want 500", rec.Code, rec.Body)
	}
	select {
	case <-wakeBefore:
		t.Error("PUT obligations with missing collection_state row closed pollWakeChannel, want no wakeup")
	default:
	}
	db, err := open(context.Background())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	var oblCount int
	if err := db.QueryRowContext(context.Background(), `SELECT count(*) FROM obligations`).Scan(&oblCount); err != nil {
		t.Fatalf("count obligations: %v", err)
	}
	if oblCount != 0 {
		t.Errorf("obligations row count after missing collection_state write = %d, want 0 (rolled back)", oblCount)
	}

	// 2. pollRevBatcher / handleV3Polling must answer 503.
	if rec := do(t, mux, http.MethodGet, pollPath, ""); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET %s with missing obligations row = %d %s, want 503", pollPath, rec.Code, rec.Body)
	}

	// 3. allCollectionsFlight.read fallback must wrap the DB error as dbUnavailableError
	// (503 classification via v3Error) and return after 1 attempt without retrying.
	var fallbackBuilds atomic.Int64
	srv.allCollectionsFlight.onRebuild = func() { fallbackBuilds.Add(1) }
	fbCtx, fbCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer fbCancel()
	_, fallbackErr := srv.allCollectionsFlight.read(fbCtx, srv, collectionRevisions{policySets: 0, pips: 0, obligations: 0})
	var unavail dbUnavailableError
	if fallbackErr == nil || !errors.As(fallbackErr, &unavail) {
		t.Errorf("allCollectionsFlight.read with missing obligations row = %v, want dbUnavailableError", fallbackErr)
	}
	if errors.Is(fallbackErr, context.DeadlineExceeded) {
		t.Errorf("allCollectionsFlight.read failed via context.DeadlineExceeded (%v), want immediate missing-row DB error", fallbackErr)
	}
	if got := fallbackBuilds.Load(); got != 1 {
		t.Errorf("allCollectionsFlight fallback builds = %d, want 1 (no retry on DB error)", got)
	}
}

func TestPolling_AtomicThreeCollectionCoherenceAndFallback(t *testing.T) {
	t.Run("intervening allDomains commit retries and converges coherently", func(t *testing.T) {
		config := migratedDatabase(t)
		// Fetch initial hashes from a separate server so srv's caches start cold
		// and pipsCache queries PostgreSQL after the intervening commit.
		seedMux := handlerFor(t, newServer(t, poolOn(t, config), discardLog{}, "acme").PublicPort())
		initial := fetchV3Hashes(t, seedMux)

		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())
		var fallbackBuilds atomic.Int64
		srv.allCollectionsFlight.onRebuild = func() { fallbackBuilds.Add(1) }

		var attempts atomic.Int32
		srv.onPollAfterPolicySets = func() {
			if attempts.Add(1) == 1 {
				body := `{"domainPolicies":[{"domain":"billing","component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}],` +
					`"domainPIPs":[{"name":"subject.tenant","domain":"billing","pipType":"TOKEN","type":"UUID","claim":"tenant_id"}]}`
				if rec := do(t, mux, http.MethodPut, allDomainsPath, body); rec.Code != http.StatusOK {
					t.Errorf("intervening PUT allDomains = %d %s", rec.Code, rec.Body)
				}
			}
		}

		rec := do(t, mux, http.MethodGet, pollQueryPath(initial.policySets, initial.pips, initial.obligations, "1"), "")
		if rec.Code != http.StatusOK {
			t.Fatalf("poll during intervening allDomains = %d %s, want 200", rec.Code, rec.Body)
		}
		if got := attempts.Load(); got != 2 {
			t.Errorf("optimistic hash attempts = %d, want 2 (torn attempt 1 rejected and retried)", got)
		}
		if got := fallbackBuilds.Load(); got != 0 {
			t.Errorf("fallbackBuilds = %d, want 0 (converged on attempt 2)", got)
		}
		got := decodePollingBody(t, rec)
		// Both policySets and pips changed in the same allDomains commit; a torn
		// vector would have reported only pipsUpdated=true.
		if !got.PolicySetsUpdated || !got.PipsUpdated || got.ObligationsUpdated {
			t.Errorf("poll during intervening allDomains = %+v, want PolicySetsUpdated=true, PipsUpdated=true, ObligationsUpdated=false", got)
		}
	})

	t.Run("repeated intervening commits coalesce on fallback and seed empty rev-0 cache", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")

		// Direct test of empty (hasSnap == false) revision-0 seeding via fallback.
		hashes, err := srv.allCollectionsFlight.read(context.Background(), srv, collectionRevisions{})
		if err != nil {
			t.Fatalf("allCollectionsFlight.read on empty rev-0 cache: %v", err)
		}
		if len(hashes.policySets) != v3HashHexLen || len(hashes.pips) != v3HashHexLen || len(hashes.obligations) != v3HashHexLen {
			t.Fatalf("seeded hashes = %+v, want three 64-char hashes", hashes)
		}
		if !srv.policySetsCache.hasSnap || !srv.pipsCache.hasSnap || !srv.obligationsCache.hasSnap {
			t.Fatalf("allCollectionsFlight.read did not seed empty rev-0 caches (policySets=%v, pips=%v, obligations=%v)",
				srv.policySetsCache.hasSnap, srv.pipsCache.hasSnap, srv.obligationsCache.hasSnap)
		}

		// Force fallback on a cold server after maxCoherentHashAttempts
		// intervening commits that advance pips during both attempts so each
		// iteration observes pipRev > revs.pips.
		srv2 := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux2 := handlerFor(t, srv2.PublicPort())
		var fallbackBuilds atomic.Int64
		srv2.allCollectionsFlight.onRebuild = func() { fallbackBuilds.Add(1) }
		var step atomic.Int32
		srv2.onPollAfterPolicySets = func() {
			n := step.Add(1)
			if n <= int32(maxCoherentHashAttempts) {
				body := fmt.Sprintf(`{"domainPolicies":[{"domain":"billing","component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_%d"]}],`+
					`"domainPIPs":[{"name":"subject.p%d","domain":"billing","pipType":"TOKEN","type":"UUID","claim":"c%d"}]}`, n, n, n)
				if rec := do(t, mux2, http.MethodPut, allDomainsPath, body); rec.Code != http.StatusOK {
					t.Errorf("intervening PUT allDomains %d = %d %s", n, rec.Code, rec.Body)
				}
			}
		}
		// Advance pips between iteration 1's pips read and iteration 2's
		// revision read so iteration 2 misses pipsCache and rebuilds from DB.
		var oblStep atomic.Int32
		srv2.obligationsCache.onRebuild = func() {
			if oblStep.Add(1) == 1 {
				body := `[{"name":"subject.mid","pipType":"TOKEN","type":"UUID","claim":"mid"}]`
				if rec := do(t, mux2, http.MethodPut, pipsPath+"billing", body); rec.Code != http.StatusCreated {
					t.Errorf("mid-iteration PUT pips = %d %s", rec.Code, rec.Body)
				}
			}
		}

		rec := do(t, mux2, http.MethodGet, pollQueryPath(hashes.policySets, hashes.pips, hashes.obligations, "1"), "")
		if rec.Code != http.StatusOK {
			t.Fatalf("poll converging via fallback = %d %s, want 200", rec.Code, rec.Body)
		}
		if fallbackBuilds.Load() != 1 {
			t.Errorf("fallbackBuilds = %d, want 1", fallbackBuilds.Load())
		}
	})

	t.Run("fallback propagates corrupt JSONB 500 immediately without retrying to 503", func(t *testing.T) {
		config := migratedDatabase(t)
		exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			('acme', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing',
			 '{"policySetId":"11111111-1111-1111-1111-111111111111","policies":1}')`)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := srv.allCollectionsFlight.read(ctx, srv, collectionRevisions{})
		if err == nil {
			t.Fatal("allCollectionsFlight.read on corrupt JSONB returned nil, want error")
		}
		var unavail dbUnavailableError
		if errors.As(err, &unavail) {
			t.Errorf("corrupt JSONB returned dbUnavailableError (503) %v, want non-dbUnavailable error (500)", err)
		}
	})

	t.Run("fallback panic recovers and unblocks waiters", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")

		enterPanic := make(chan struct{})
		releasePanic := make(chan struct{})
		var releasePanicOnce sync.Once
		unblockPanic := func() { releasePanicOnce.Do(func() { close(releasePanic) }) }
		t.Cleanup(unblockPanic)
		var panicking atomic.Bool
		panicking.Store(true)
		srv.allCollectionsFlight.onRebuild = func() {
			if panicking.Load() {
				close(enterPanic)
				<-releasePanic
				panic("simulated fallback panic")
			}
		}

		errs := make(chan error, 2)
		go func() {
			_, err := srv.allCollectionsFlight.read(context.Background(), srv, collectionRevisions{})
			errs <- err
		}()
		select {
		case <-enterPanic:
		case err := <-errs:
			t.Fatalf("waiter 1 returned early before entering panic hook: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("fallback leader did not enter panic hook within 5s")
		}
		go func() {
			_, err := srv.allCollectionsFlight.read(context.Background(), srv, collectionRevisions{})
			errs <- err
		}()
		// Wait until second caller joins flight.
		deadline := time.Now().Add(2 * time.Second)
		for {
			srv.allCollectionsFlight.mu.Lock()
			w := 0
			if srv.allCollectionsFlight.inFlight != nil {
				w = srv.allCollectionsFlight.inFlight.waiters
			}
			srv.allCollectionsFlight.mu.Unlock()
			if w == 2 {
				break
			}
			if time.Now().After(deadline) {
				unblockPanic()
				t.Fatal("second waiter did not join fallback flight")
			}
			time.Sleep(time.Millisecond)
		}
		unblockPanic()

		var unavail dbUnavailableError
		for i := range 2 {
			err := recvWithin(t, errs, 5*time.Second, fmt.Sprintf("fallback panic waiter %d", i))
			if err == nil {
				t.Fatalf("waiter %d got nil error after fallback panic, want error", i)
			}
			if errors.As(err, &unavail) {
				t.Errorf("waiter %d got dbUnavailableError (%v), want 500 error", i, err)
			}
		}

		// Subsequent call after panic starts a fresh leader and succeeds.
		panicking.Store(false)
		hashes, err := srv.allCollectionsFlight.read(context.Background(), srv, collectionRevisions{})
		if err != nil {
			t.Fatalf("fallback after recovered panic: %v", err)
		}
		if len(hashes.policySets) != v3HashHexLen {
			t.Errorf("hashes after panic recovery = %+v, want 64-char hashes", hashes)
		}
	})

	t.Run("fallback REPEATABLE READ transaction isolates from intervening commit after revision read", func(t *testing.T) {
		config := migratedDatabase(t)
		writerSrv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		writerMux := handlerFor(t, writerSrv.PublicPort())

		// Seed rev (1, 1, 1) across all three collections.
		if rec := do(t, writerMux, http.MethodPut, allDomainsPath,
			`{"domainPolicies":[{"domain":"billing","component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_V1"]}],`+
				`"domainPIPs":[{"name":"subject.v1","domain":"billing","pipType":"TOKEN","type":"UUID","claim":"v1"}]}`); rec.Code != http.StatusOK {
			t.Fatalf("seed allDomains v1 = %d %s", rec.Code, rec.Body)
		}
		if rec := do(t, writerMux, http.MethodPut, "/access/v2/obligations/domainObligations/billing",
			`[{"component":"billing","resourceType":"Invoice","roles":["ROLE_V1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`); rec.Code != http.StatusOK {
			t.Fatalf("seed obligations v1 = %d %s", rec.Code, rec.Body)
		}
		before := fetchV3Hashes(t, writerMux)

		// Cold reader server runs exportedAllCollectionsOnDB; after it reads
		// collection_state (1, 1, 1) and before scanning the document tables,
		// writerMux commits rev (2, 2, 2) across all three collections.
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		var commitOnce sync.Once
		var commitErr error
		srv.st.afterRevision = func() {
			commitOnce.Do(func() {
				if rec := do(t, writerMux, http.MethodPut, allDomainsPath,
					`{"domainPolicies":[{"domain":"billing","component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_V2"]}],`+
						`"domainPIPs":[{"name":"subject.v2","domain":"billing","pipType":"TOKEN","type":"UUID","claim":"v2"}]}`); rec.Code != http.StatusOK {
					commitErr = fmt.Errorf("intervening PUT allDomains v2 = %d %s", rec.Code, rec.Body)
					return
				}
				if rec := do(t, writerMux, http.MethodPut, "/access/v2/obligations/domainObligations/billing",
					`[{"component":"billing","resourceType":"Invoice","roles":["ROLE_V2"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"FULL_ACCESS"}]`); rec.Code != http.StatusOK {
					commitErr = fmt.Errorf("intervening PUT obligations v2 = %d %s", rec.Code, rec.Body)
				}
			})
		}

		got, err := srv.allCollectionsFlight.read(context.Background(), srv, collectionRevisions{policySets: 1, pips: 1, obligations: 1})
		if err != nil {
			t.Fatalf("allCollectionsFlight.read: %v", err)
		}
		if commitErr != nil {
			t.Fatalf("intervening commit failed: %v", commitErr)
		}
		after := fetchV3Hashes(t, writerMux)
		if after.policySets == before.policySets || after.pips == before.pips || after.obligations == before.obligations {
			t.Fatalf("intervening commit did not change all three hashes: before=%+v after=%+v", before, after)
		}
		if got != before {
			t.Errorf("REPEATABLE READ fallback returned %+v, want pre-commit %+v (post-commit was %+v)", got, before, after)
		}
		if srv.policySetsCache.snapRev != 1 || srv.pipsCache.snapRev != 1 || srv.obligationsCache.snapRev != 1 {
			t.Errorf("seeded cache revisions = (%d,%d,%d), want (1,1,1)",
				srv.policySetsCache.snapRev, srv.pipsCache.snapRev, srv.obligationsCache.snapRev)
		}
	})
}

func TestPolling_LocalPostCommitWakeAndNegativeControls(t *testing.T) {
	config := migratedDatabase(t)
	open := poolOn(t, config)

	// Write before any poll arrives must not panic on pollWakeCh.
	preSrv := newServer(t, open, discardLog{}, "acme")
	t.Cleanup(preSrv.Stop)
	preMux := handlerFor(t, preSrv.PublicPort())
	if rec := do(t, preMux, http.MethodPut, policiesPath+"pre",
		`[{"component":"pre","resourceType":"Doc","operation":"READ","roles":["ROLE_PRE"]}]`); rec.Code != http.StatusOK {
		t.Fatalf("write before first poll = %d %s", rec.Code, rec.Body)
	}

	// Positive wakeups for each collection write path, each isolated on its own Server.
	for _, tc := range []struct {
		name     string
		method   string
		path     string
		body     string
		wantCode int
		wantResp pollingResponse
	}{
		{
			name:     "policySets write wakes poll",
			method:   http.MethodPut,
			path:     policiesPath + "billing",
			body:     `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`,
			wantCode: http.StatusOK,
			wantResp: pollingResponse{PolicySetsUpdated: true},
		},
		{
			name:     "pips write wakes poll",
			method:   http.MethodPut,
			path:     pipsPath + "billing",
			body:     `[{"name":"subject.tenant","pipType":"TOKEN","type":"UUID","claim":"tenant_id"}]`,
			wantCode: http.StatusCreated,
			wantResp: pollingResponse{PipsUpdated: true},
		},
		{
			name:     "obligations write wakes poll",
			method:   http.MethodPut,
			path:     "/access/v2/obligations/domainObligations/billing",
			body:     `[{"component":"billing","resourceType":"Invoice","roles":["ROLE_ADMIN"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`,
			wantCode: http.StatusOK,
			wantResp: pollingResponse{ObligationsUpdated: true},
		},
		{
			name:   "allDomains write wakes poll for both collections",
			method: http.MethodPut,
			path:   allDomainsPath,
			body: `{"domainPolicies":[{"domain":"orders","component":"orders","resourceType":"Order","operation":"READ","roles":["ROLE_O"]}],` +
				`"domainPIPs":[{"name":"subject.order","domain":"orders","pipType":"TOKEN","type":"UUID","claim":"order_id"}]}`,
			wantCode: http.StatusOK,
			wantResp: pollingResponse{PolicySetsUpdated: true, PipsUpdated: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(t, open, discardLog{}, "acme")
			srv.pollMaxHold = 10 * time.Second
			mux := handlerFor(t, srv.PublicPort())

			cur := fetchV3Hashes(t, mux)
			held := make(chan struct{}, 1)
			var wakes atomic.Int64
			srv.onPollHold = func() {
				select {
				case held <- struct{}{}:
				default:
				}
			}
			srv.onPollReCheck = func(r pollCheckReason) {
				if r == pollCheckWake {
					wakes.Add(1)
				}
			}

			recCh := make(chan *httptest.ResponseRecorder, 1)
			pollDone := make(chan struct{})
			t.Cleanup(func() {
				srv.Stop()
				select {
				case <-pollDone:
				case <-time.After(5 * time.Second):
					t.Errorf("held poll did not exit within 5s after Stop")
				}
			})
			go func() {
				defer close(pollDone)
				recCh <- do(t, mux, http.MethodGet, pollQueryPath(cur.policySets, cur.pips, cur.obligations, "10"), "")
			}()

			select {
			case <-held:
			case rec := <-recCh:
				t.Fatalf("poll returned early before holding: %d %s", rec.Code, rec.Body)
			case <-time.After(3 * time.Second):
				t.Fatal("poll did not enter held state")
			}

			if wrec := do(t, mux, tc.method, tc.path, tc.body); wrec.Code != tc.wantCode {
				t.Fatalf("%s %s = %d %s, want %d", tc.method, tc.path, wrec.Code, wrec.Body, tc.wantCode)
			}

			select {
			case rec := <-recCh:
				if rec.Code != http.StatusOK {
					t.Fatalf("woken poll = %d %s, want 200", rec.Code, rec.Body)
				}
				if got := decodePollingBody(t, rec); got != tc.wantResp {
					t.Errorf("woken poll body = %+v, want %+v", got, tc.wantResp)
				}
				if wakes.Load() == 0 {
					t.Error("woken poll did not record pollCheckWake")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("poll did not wake within 3s of local commit")
			}
		})
	}

	// Negative controls: writes that do not commit a revision bump must record
	// zero pollCheckWake rechecks.
	t.Run("negative controls produce zero wakeups", func(t *testing.T) {
		srv := newServer(t, open, discardLog{}, "acme")
		srv.pollMaxHold = 10 * time.Second
		mux := handlerFor(t, srv.PublicPort())

		cur := fetchV3Hashes(t, mux)
		held := make(chan struct{}, 1)
		var wakes atomic.Int64
		srv.onPollHold = func() {
			select {
			case held <- struct{}{}:
			default:
			}
		}
		srv.onPollReCheck = func(r pollCheckReason) {
			if r == pollCheckWake {
				wakes.Add(1)
			}
		}

		recCh := make(chan *httptest.ResponseRecorder, 1)
		pollDone := make(chan struct{})
		t.Cleanup(func() {
			srv.Stop()
			select {
			case <-pollDone:
			case <-time.After(5 * time.Second):
				t.Errorf("negative-control poll did not exit within 5s after Stop")
			}
		})
		go func() {
			defer close(pollDone)
			recCh <- do(t, mux, http.MethodGet, pollQueryPath(cur.policySets, cur.pips, cur.obligations, "10"), "")
		}()
		select {
		case <-held:
		case rec := <-recCh:
			t.Fatalf("held poll returned early before holding: %d %s", rec.Code, rec.Body)
		case <-time.After(5 * time.Second):
			t.Fatal("poll did not enter held state within 5s")
		}

		wakeCh := srv.pollWakeChannel()
		assertWakeOpen := func(label string) {
			t.Helper()
			select {
			case <-wakeCh:
				t.Fatalf("negative control %q closed pollWakeChannel synchronously", label)
			default:
			}
		}

		// 1. Refused write (400).
		if r := do(t, mux, http.MethodPut, policiesPath+"billing", `[{`); r.Code != http.StatusBadRequest {
			t.Fatalf("refused write = %d, want 400", r.Code)
		}
		assertWakeOpen("refused 400 write")
		// 2. INACTIVE policy set creation (does not bump policySets revision).
		if r := do(t, mux, http.MethodPost, policySetsPath, `{"name":"DraftSet","status":"INACTIVE"}`); r.Code != http.StatusOK {
			t.Fatalf("INACTIVE policy set = %d %s, want 200", r.Code, r.Body)
		}
		assertWakeOpen("INACTIVE policy set")
		// 3. No-op delete of absent PIP.
		if r := do(t, mux, http.MethodDelete, pipDeleteBase+"subject.nonexistent", ""); r.Code != http.StatusOK {
			t.Fatalf("no-op delete PIP = %d, want 200", r.Code)
		}
		assertWakeOpen("no-op delete PIP")
		// 4. Transaction that rolls back via DEFERRED constraint trigger AFTER
		// bumpRevision succeeds and sets *flag = true, exercising err == nil in store.write.
		exec(t, config,
			`CREATE FUNCTION abort_after_bump() RETURNS trigger AS $$
			 BEGIN
			   RAISE EXCEPTION 'forced rollback after bumpRevision';
			 END;
			 $$ LANGUAGE plpgsql`,
			`CREATE CONSTRAINT TRIGGER trg_abort_after_bump AFTER UPDATE ON collection_state
			 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION abort_after_bump()`)
		if r := do(t, mux, http.MethodPut, policiesPath+"rollback",
			`[{"component":"rollback","resourceType":"Doc","operation":"READ","roles":["ROLE_R"]}]`); r.Code != http.StatusInternalServerError {
			t.Fatalf("rolled-back write = %d, want 500", r.Code)
		}
		assertWakeOpen("rolled-back HTTP write")
		// Prove directly that bumpRevision succeeded (returned nil, setting
		// bumped=true) and that the failure happened only at COMMIT.
		var bumpErr error
		var sawBumped bool
		_, writeErr := srv.st.write(context.Background(), func(ctx context.Context, tx *sql.Tx, _ validate.Usage) error {
			bumpErr = bumpRevision(ctx, tx, collectionPolicySets)
			if flag, ok := ctx.Value(revisionBumpedKey{}).(*bool); ok && flag != nil {
				sawBumped = *flag
			}
			return bumpErr
		})
		if bumpErr != nil || !sawBumped {
			t.Fatalf("bumpRevision err=%v sawBumped=%v, want nil and true before deferred COMMIT failure", bumpErr, sawBumped)
		}
		if writeErr == nil {
			t.Fatal("deferred constraint trigger did not fail COMMIT, want rollback error")
		}
		assertWakeOpen("rolled-back store.write after bumpRevision")
		exec(t, config, `DROP TRIGGER trg_abort_after_bump ON collection_state`, `DROP FUNCTION abort_after_bump()`)

		if wakes.Load() != 0 {
			t.Errorf("negative controls triggered %d pollCheckWake rechecks, want 0", wakes.Load())
		}
		srv.Stop()
		if rec := recvWithin(t, recCh, 5*time.Second, "stopped negative-control poll"); rec.Code != http.StatusNoContent {
			t.Errorf("stopped poll = %d, want 204", rec.Code)
		}
	})
}

func TestPolling_ConcurrencyCapAndShutdownPrecedence(t *testing.T) {
	t.Run("R11 caps held polls while allowing immediate 200 and releases slots", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srv.pollMaxHold = 10 * time.Second
		srv.pollMaxConcurrent = 2
		t.Cleanup(srv.Stop)
		mux := handlerFor(t, srv.PublicPort())
		cur := fetchV3Hashes(t, mux)
		matchPath := pollQueryPath(cur.policySets, cur.pips, cur.obligations, "10")

		var held atomic.Int64
		twoHeld := make(chan struct{})
		srv.onPollHold = func() {
			if held.Add(1) == 2 {
				close(twoHeld)
			}
		}

		res := make([]chan *httptest.ResponseRecorder, 2)
		for i := range 2 {
			res[i] = make(chan *httptest.ResponseRecorder, 1)
			go func(ch chan *httptest.ResponseRecorder) {
				ch <- do(t, mux, http.MethodGet, matchPath, "")
			}(res[i])
		}
		select {
		case <-twoHeld:
		case rec := <-res[0]:
			t.Fatalf("held poll 0 returned early: %d %s", rec.Code, rec.Body)
		case rec := <-res[1]:
			t.Fatalf("held poll 1 returned early: %d %s", rec.Code, rec.Body)
		case <-time.After(5 * time.Second):
			t.Fatal("two polls did not enter held state within 5s")
		}

		// 3rd matching poll answers 503 at once with the expected error text (R11).
		if rec := do(t, mux, http.MethodGet, matchPath, ""); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "too many concurrent polls") {
			t.Errorf("3rd matching poll when cap=2 = %d %s, want 503 containing %q", rec.Code, rec.Body, "too many concurrent polls")
		}
		// Outdated poll still answers 200 at once (R9).
		if rec := do(t, mux, http.MethodGet, pollQueryPath(hashOther, cur.pips, cur.obligations, "10"), ""); rec.Code != http.StatusOK {
			t.Errorf("outdated poll when cap=2 = %d %s, want 200", rec.Code, rec.Body)
		}
		// Invalid timeout still answers 400 (R10).
		if rec := do(t, mux, http.MethodGet, pollPath+"?timeout=bad", ""); rec.Code != http.StatusBadRequest {
			t.Errorf("invalid timeout when cap=2 = %d %s, want 400", rec.Code, rec.Body)
		}

		// Trigger a local write to release both held polls and verify slots drop to 0.
		if rec := do(t, mux, http.MethodPut, policiesPath+"billing",
			`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`); rec.Code != http.StatusOK {
			t.Fatalf("PUT to release held polls = %d", rec.Code)
		}
		for i := range 2 {
			if rec := recvWithin(t, res[i], 5*time.Second, fmt.Sprintf("released held poll %d", i)); rec.Code != http.StatusOK {
				t.Errorf("released poll %d = %d, want 200", i, rec.Code)
			}
		}
		if got := srv.HeldPolls(); got != 0 {
			t.Errorf("HeldPolls() after release = %d, want 0", got)
		}
	})

	t.Run("R12 shutdown answers 204 even after a successful wake recheck", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srv.pollMaxHold = 10 * time.Second
		t.Cleanup(srv.Stop)
		ln := serve(t, context.Background(), srv.PublicPort(), discardLog{})
		mux := appHandler{t: t, listener: ln}
		cur := fetchV3Hashes(t, mux)
		matchPath := pollQueryPath(cur.policySets, cur.pips, cur.obligations, "10")

		held := make(chan struct{}, 1)
		recheckEntered := make(chan struct{}, 1)
		var armStop, hookFired atomic.Bool
		srv.onPollHold = func() {
			select {
			case held <- struct{}{}:
			default:
			}
		}
		srv.onPollAfterHashes = func() {
			if !armStop.Load() {
				return
			}
			if hookFired.CompareAndSwap(false, true) {
				// Stop server right after pollCollectionHashes returned
				// (changedHashes, nil) and before handleV3Polling picks 200 vs 204.
				srv.Stop()
				select {
				case recheckEntered <- struct{}{}:
				default:
				}
			}
		}

		type wireResult struct {
			code  int
			close bool
			err   error
		}
		resCh := make(chan wireResult, 1)
		go func() {
			conn, err := ln.Dial()
			if err != nil {
				resCh <- wireResult{err: err}
				return
			}
			defer func() { _ = conn.Close() }()
			rawReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: example\r\nAuthorization: "+testAuthHeader()+"\r\n\r\n", matchPath)
			if _, err := io.WriteString(conn, rawReq); err != nil {
				resCh <- wireResult{err: err}
				return
			}
			req, _ := http.NewRequest(http.MethodGet, "http://example"+matchPath, nil)
			resp, err := http.ReadResponse(bufio.NewReader(conn), req)
			if err != nil {
				resCh <- wireResult{err: err}
				return
			}
			_ = resp.Body.Close()
			resCh <- wireResult{code: resp.StatusCode, close: resp.Close}
		}()
		select {
		case <-held:
		case res := <-resCh:
			t.Fatalf("poll returned early before holding: %+v", res)
		case <-time.After(5 * time.Second):
			t.Fatal("poll did not enter held state within 5s")
		}
		armStop.Store(true)

		// Commit a change so the poll wakes, enters onPollAfterHashes, stops,
		// and must answer 204 with Connection: close (NOT 200!).
		if rec := do(t, mux, http.MethodPut, policiesPath+"billing",
			`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`); rec.Code != http.StatusOK {
			t.Fatalf("PUT = %d", rec.Code)
		}
		var res wireResult
		haveRes := false
		select {
		case <-recheckEntered:
		case res = <-resCh:
			haveRes = true
			if !hookFired.Load() {
				t.Fatalf("poll returned early before onPollAfterHashes fired: %+v", res)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("poll did not enter onPollAfterHashes within 5s")
		}
		if !haveRes {
			res = recvWithin(t, resCh, 5*time.Second, "shutdown during successful recheck response")
		}
		if res.err != nil {
			t.Fatalf("shutdown during successful recheck wire error: %v", res.err)
		}
		if res.code != http.StatusNoContent || !res.close {
			t.Errorf("shutdown during successful recheck = %d close=%v, want 204 close=true",
				res.code, res.close)
		}
	})

	t.Run("R12 shutdown answers 204 when DB is down", func(t *testing.T) {
		config := migratedDatabase(t)
		db := bun.NewDB(stdlib.OpenDB(*config), pgdialect.New())
		t.Cleanup(func() { _ = db.Close() })
		var dbDown atomic.Bool
		srv := newServer(t, func(context.Context) (*bun.DB, error) {
			if dbDown.Load() {
				return nil, errors.New("database unreachable")
			}
			return db, nil
		}, discardLog{}, "acme")
		srv.pollMaxHold = 10 * time.Second
		t.Cleanup(srv.Stop)
		ln := serve(t, context.Background(), srv.PublicPort(), discardLog{})
		mux := appHandler{t: t, listener: ln}
		cur := fetchV3Hashes(t, mux)
		matchPath := pollQueryPath(cur.policySets, cur.pips, cur.obligations, "10")

		held := make(chan struct{}, 1)
		srv.onPollHold = func() {
			select {
			case held <- struct{}{}:
			default:
			}
		}

		type wireResult struct {
			code  int
			body  string
			close bool
			err   error
		}
		resCh := make(chan wireResult, 1)
		go func() {
			conn, err := ln.Dial()
			if err != nil {
				resCh <- wireResult{err: err}
				return
			}
			defer func() { _ = conn.Close() }()
			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				resCh <- wireResult{err: err}
				return
			}
			rawReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: example\r\nAuthorization: "+testAuthHeader()+"\r\n\r\n", matchPath)
			if _, err := io.WriteString(conn, rawReq); err != nil {
				resCh <- wireResult{err: err}
				return
			}
			req, _ := http.NewRequest(http.MethodGet, "http://example"+matchPath, nil)
			resp, err := http.ReadResponse(bufio.NewReader(conn), req)
			if err != nil {
				resCh <- wireResult{err: err}
				return
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			resCh <- wireResult{code: resp.StatusCode, body: string(body), close: resp.Close, err: err}
		}()

		select {
		case <-held:
		case res := <-resCh:
			t.Fatalf("poll returned early before holding: %+v", res)
		case <-time.After(5 * time.Second):
			t.Fatal("poll did not enter held state within 5s")
		}

		// Close the database pool and fail subsequent opens before stopping.
		dbDown.Store(true)
		_ = db.Close()
		srv.Stop()

		res := recvWithin(t, resCh, 5*time.Second, "shutdown with DB down response")
		if res.err != nil {
			t.Fatalf("shutdown with DB down wire error: %v", res.err)
		}
		if res.code != http.StatusNoContent || res.body != "" || !res.close {
			t.Errorf("shutdown with DB down = (%d, %q, close=%v), want (204, \"\", close=true)",
				res.code, res.body, res.close)
		}
	})

	t.Run("R12 slow snapshot rebuild interrupted immediately on Stop", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srv.pollMaxHold = 10 * time.Second
		t.Cleanup(srv.Stop)
		mux := handlerFor(t, srv.PublicPort())
		cur := fetchV3Hashes(t, mux)
		matchPath := pollQueryPath(cur.policySets, cur.pips, cur.obligations, "10")

		held := make(chan struct{}, 1)
		rebuildEntered := make(chan struct{}, 1)
		releaseRebuild := make(chan struct{})
		var releaseOnce sync.Once
		t.Cleanup(func() { releaseOnce.Do(func() { close(releaseRebuild) }) })
		srv.onPollHold = func() {
			select {
			case held <- struct{}{}:
			default:
			}
		}
		srv.policySetsCache.onRebuild = func() {
			select {
			case rebuildEntered <- struct{}{}:
			default:
			}
			<-releaseRebuild
		}

		recCh := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			recCh <- do(t, mux, http.MethodGet, matchPath, "")
		}()
		select {
		case <-held:
		case rec := <-recCh:
			t.Fatalf("poll returned early before holding: %d %s", rec.Code, rec.Body)
		case <-time.After(5 * time.Second):
			t.Fatal("poll did not enter held state within 5s")
		}

		if rec := do(t, mux, http.MethodPut, policiesPath+"billing",
			`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`); rec.Code != http.StatusOK {
			t.Fatalf("PUT = %d", rec.Code)
		}
		select {
		case <-rebuildEntered:
		case rec := <-recCh:
			t.Fatalf("poll returned early before slow rebuild entered: %d %s", rec.Code, rec.Body)
		case <-time.After(5 * time.Second):
			t.Fatal("poll did not enter slow rebuild within 5s")
		}

		start := time.Now()
		srv.Stop()
		rec := recvWithin(t, recCh, 5*time.Second, "poll interrupted during slow rebuild")
		if rec.Code != http.StatusNoContent {
			t.Errorf("poll interrupted during slow rebuild = %d, want 204", rec.Code)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Errorf("poll took %v to unblock on Stop during slow rebuild, want < 500ms", elapsed)
		}
	})
}

func TestPolling_ReadOnlyInvariance(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	srv.pollMaxHold = 20 * time.Millisecond
	mux := handlerFor(t, srv.PublicPort())

	if rec := do(t, mux, http.MethodPut, policiesPath+"billing",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`); rec.Code != http.StatusOK {
		t.Fatalf("seed policies = %d", rec.Code)
	}
	cur := fetchV3Hashes(t, mux)
	before := stored(t, config)

	for _, req := range []struct {
		method string
		path   string
		noAuth bool
	}{
		{http.MethodGet, pollPath, false},
		{http.MethodHead, pollPath, false},
		{http.MethodGet, pollQueryPath(cur.policySets, cur.pips, cur.obligations, "1"), false},
		{http.MethodHead, pollQueryPath(cur.policySets, cur.pips, cur.obligations, "1"), false},
		{http.MethodGet, pollPath + "?timeout=bad", false},
		{http.MethodGet, pollPath, true},
	} {
		r := httptest.NewRequest(req.method, req.path, nil)
		if !req.noAuth {
			r.Header.Set("Authorization", testAuthHeader())
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
	}

	assertDBUnchanged(t, "GET/HEAD /access/v3/config/polling", stored(t, config), before)
}

func TestPolling_RevBatcherGenerationsAndAbandonment(t *testing.T) {
	t.Run("later arrivals join pending fresh generation with at most one SQL in flight", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			batch1Started := make(chan struct{})
			releaseBatch1 := make(chan struct{})
			var inFlight, maxInFlight, totalQueries atomic.Int64
			var currentRev atomic.Int64
			currentRev.Store(1)

			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				defer inFlight.Add(-1)

				q := totalQueries.Add(1)
				if q == 1 {
					close(batch1Started)
					select {
					case <-releaseBatch1:
					case <-ctx.Done():
						return collectionRevisions{}, ctx.Err()
					}
					return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
				}
				r := currentRev.Load()
				return collectionRevisions{policySets: r, pips: r, obligations: r}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")

			res1 := make(chan collectionRevisions, 1)
			go func() {
				revs, err := srv.revBatcher.read(context.Background(), srv)
				if err != nil {
					t.Errorf("caller 1 revBatcher.read: %v", err)
				}
				res1 <- revs
			}()
			<-batch1Started

			// Four callers arrive while batch 1 is running; they must join
			// pending and observe rev=2 after batch 1 finishes.
			const lateCount = 4
			lateRes := make(chan collectionRevisions, lateCount)
			for range lateCount {
				go func() {
					revs, err := srv.revBatcher.read(context.Background(), srv)
					if err != nil {
						t.Errorf("late caller revBatcher.read: %v", err)
					}
					lateRes <- revs
				}()
			}
			synctest.Wait()

			currentRev.Store(2)
			close(releaseBatch1)
			synctest.Wait()

			if got := <-res1; got.policySets != 1 {
				t.Errorf("caller 1 rev = %+v, want 1", got)
			}
			for i := range lateCount {
				if got := <-lateRes; got.policySets != 2 {
					t.Errorf("late caller %d rev = %+v, want 2", i, got)
				}
			}
			if got := maxInFlight.Load(); got != 1 {
				t.Errorf("maxInFlight SQL queries = %d, want 1", got)
			}
			if got := totalQueries.Load(); got != 2 {
				t.Errorf("totalQueries = %d, want 2 (running + one pending generation)", got)
			}
		})
	})

	t.Run("abandoned pending generation executes zero SQL", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			batch1Started := make(chan struct{})
			releaseBatch1 := make(chan struct{})
			var totalQueries atomic.Int64

			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if totalQueries.Add(1) == 1 {
					close(batch1Started)
					select {
					case <-releaseBatch1:
					case <-ctx.Done():
						return collectionRevisions{}, ctx.Err()
					}
				}
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")

			res1 := make(chan error, 1)
			go func() {
				_, err := srv.revBatcher.read(context.Background(), srv)
				res1 <- err
			}()
			<-batch1Started

			// Three callers join pending, then all cancel before batch 1 completes.
			lateCtx, lateCancel := context.WithCancel(context.Background())
			lateErrs := make(chan error, 3)
			for range 3 {
				go func() {
					_, err := srv.revBatcher.read(lateCtx, srv)
					lateErrs <- err
				}()
			}
			synctest.Wait()
			lateCancel()
			synctest.Wait()
			for range 3 {
				if err := <-lateErrs; err == nil {
					t.Error("canceled pending waiter returned nil, want error")
				}
			}

			close(releaseBatch1)
			synctest.Wait()
			if err := <-res1; err != nil {
				t.Fatalf("batch 1 caller err = %v, want nil", err)
			}
			if got := totalQueries.Load(); got != 1 {
				t.Errorf("totalQueries after abandoned pending generation = %d, want 1", got)
			}
		})
	})
}

func TestPolling_ConcurrentFallbackAndInterruptibleCacheWaiters(t *testing.T) {
	t.Run("four overlapping fallback callers coalesce into one transaction", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			var builds atomic.Int64

			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if builds.Add(1) == 1 {
					close(started)
				}
				select {
				case <-release:
					return collectionRevisions{policySets: 2, pips: 2, obligations: 2}, nil
				case <-ctx.Done():
					return collectionRevisions{}, ctx.Err()
				}
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			want := collectionRevisions{policySets: 2, pips: 2, obligations: 2}
			results := make(chan collectionHashes, 4)
			for range 4 {
				go func() {
					h, err := srv.allCollectionsFlight.read(context.Background(), srv, want)
					if err != nil {
						t.Errorf("allCollectionsFlight.read: %v", err)
					}
					results <- h
				}()
			}
			<-started
			synctest.Wait()
			close(release)
			synctest.Wait()

			first := <-results
			if len(first.policySets) != v3HashHexLen {
				t.Fatalf("first fallback hash = %+v, want 64-char hex", first)
			}
			for i := 1; i < 4; i++ {
				if got := <-results; got != first {
					t.Errorf("caller %d hashes = %+v, want %+v", i, got, first)
				}
			}
			if got := builds.Load(); got != 1 {
				t.Errorf("fallback builds = %d, want 1", got)
			}
		})
	})

	t.Run("later caller requesting newer revision waits for fresh fallback per collection", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			want collectionRevisions
		}{
			{"policySets", collectionRevisions{policySets: 2, pips: 1, obligations: 1}},
			{"pips", collectionRevisions{policySets: 1, pips: 2, obligations: 1}},
			{"obligations", collectionRevisions{policySets: 1, pips: 1, obligations: 2}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					started1 := make(chan struct{})
					release1 := make(chan struct{})
					var builds atomic.Int64

					db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
						n := builds.Add(1)
						if n == 1 {
							close(started1)
							select {
							case <-release1:
								return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
							case <-ctx.Done():
								return collectionRevisions{}, ctx.Err()
							}
						}
						return tc.want, nil
					})
					defer cleanup()

					srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
					err1 := make(chan error, 1)
					err2 := make(chan error, 1)
					go func() {
						_, err := srv.allCollectionsFlight.read(context.Background(), srv, collectionRevisions{policySets: 1, pips: 1, obligations: 1})
						err1 <- err
					}()
					<-started1
					go func() {
						_, err := srv.allCollectionsFlight.read(context.Background(), srv, tc.want)
						err2 <- err
					}()
					synctest.Wait()

					close(release1)
					synctest.Wait()
					if err := <-err1; err != nil {
						t.Fatalf("caller 1 err = %v, want nil", err)
					}
					if err := <-err2; err != nil {
						t.Fatalf("caller 2 err = %v, want nil", err)
					}
					if got := builds.Load(); got != 2 {
						t.Errorf("fallback builds for newer %s = %d, want 2 (must not reuse older rev 1 flight)", tc.name, got)
					}
					switch tc.name {
					case "policySets":
						if srv.policySetsCache.snapRev != 2 {
							t.Errorf("policySetsCache.snapRev = %d, want 2", srv.policySetsCache.snapRev)
						}
					case "pips":
						if srv.pipsCache.snapRev != 2 {
							t.Errorf("pipsCache.snapRev = %d, want 2", srv.pipsCache.snapRev)
						}
					case "obligations":
						if srv.obligationsCache.snapRev != 2 {
							t.Errorf("obligationsCache.snapRev = %d, want 2", srv.obligationsCache.snapRev)
						}
					}
				})
			})
		}
	})

	t.Run("partial waiter departure preserves fallback and last departure cancels it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			var builds atomic.Int64
			var ctxCanceled atomic.Bool

			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if builds.Add(1) == 1 {
					close(started)
				}
				select {
				case <-release:
					return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
				case <-ctx.Done():
					ctxCanceled.Store(true)
					return collectionRevisions{}, ctx.Err()
				}
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			ctx1, cancel1 := context.WithCancel(context.Background())
			defer cancel1()

			err1 := make(chan error, 1)
			err2 := make(chan error, 1)
			go func() {
				_, err := srv.allCollectionsFlight.read(ctx1, srv, collectionRevisions{policySets: 1, pips: 1, obligations: 1})
				err1 <- err
			}()
			<-started
			go func() {
				_, err := srv.allCollectionsFlight.read(context.Background(), srv, collectionRevisions{policySets: 1, pips: 1, obligations: 1})
				err2 <- err
			}()
			synctest.Wait()

			// Cancelling caller 1 must keep the build alive for caller 2.
			cancel1()
			synctest.Wait()
			if err := <-err1; err == nil {
				t.Fatal("canceled caller 1 returned nil, want error")
			}
			if ctxCanceled.Load() {
				t.Fatal("buildCtx was canceled while caller 2 was still waiting")
			}

			close(release)
			synctest.Wait()
			if err := <-err2; err != nil {
				t.Fatalf("remaining caller 2 err = %v, want nil", err)
			}
			if got := builds.Load(); got != 1 {
				t.Errorf("builds = %d, want 1", got)
			}
		})

		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			canceled := make(chan struct{})
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				close(started)
				<-ctx.Done()
				close(canceled)
				return collectionRevisions{}, ctx.Err()
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			ctx1, cancel1 := context.WithCancel(context.Background())
			ctx2, cancel2 := context.WithCancel(context.Background())

			done := make(chan error, 2)
			go func() { _, err := srv.allCollectionsFlight.read(ctx1, srv, collectionRevisions{}); done <- err }()
			<-started
			go func() { _, err := srv.allCollectionsFlight.read(ctx2, srv, collectionRevisions{}); done <- err }()
			synctest.Wait()

			cancel1()
			synctest.Wait()
			select {
			case <-canceled:
				t.Fatal("last-waiter cancel fired with one waiter still active")
			default:
			}
			cancel2()
			synctest.Wait()
			select {
			case <-canceled:
			default:
				t.Fatal("buildCtx did not cancel immediately when last fallback waiter left")
			}
			for range 2 {
				if err := <-done; err == nil {
					t.Error("canceled waiter returned nil, want error")
				}
			}
		})
	})

	t.Run("Stop interrupts blocked fallback immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			canceled := make(chan struct{})
			var builds atomic.Int64
			db, cleanup := openSynctestBunDB(t, func(ctx context.Context) (collectionRevisions, error) {
				if builds.Add(1) == 1 {
					close(started)
				}
				<-ctx.Done()
				if builds.Load() == 1 {
					close(canceled)
				}
				return collectionRevisions{}, ctx.Err()
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.pollDetachedQueryTimeout = 30 * time.Second

			done := make(chan error, 1)
			go func() {
				_, err := srv.allCollectionsFlight.read(context.Background(), srv, collectionRevisions{})
				done <- err
			}()
			<-started
			synctest.Wait()

			srv.Stop()
			synctest.Wait()
			select {
			case <-canceled:
			default:
				t.Fatal("fallback buildCtx did not cancel immediately on srv.Stop()")
			}
			if err := <-done; err == nil {
				t.Fatal("blocked fallback returned nil after srv.Stop(), want error")
			}
			if got := builds.Load(); got != 1 {
				t.Errorf("builds = %d, want 1 (must not spin after srv.Stop())", got)
			}
		})
	})

	t.Run("getInterruptible partial departure preserves build and full departure cancels", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			started := make(chan struct{})
			release := make(chan struct{})
			var builds atomic.Int64
			var buildCanceled atomic.Bool
			build := func(ctx context.Context) (*policySetsSnapshot, int64, error) {
				if builds.Add(1) == 1 {
					close(started)
				}
				select {
				case <-release:
					return &policySetsSnapshot{hash: hashA64}, 1, nil
				case <-ctx.Done():
					buildCanceled.Store(true)
					return nil, 0, ctx.Err()
				}
			}

			ctx1, cancel1 := context.WithCancel(context.Background())
			defer cancel1()
			err1 := make(chan error, 1)
			err2 := make(chan error, 1)
			go func() {
				_, _, err := cache.getInterruptible(ctx1, context.Background(), time.Minute, 1, build)
				err1 <- err
			}()
			<-started
			go func() {
				_, _, err := cache.getInterruptible(context.Background(), context.Background(), time.Minute, 1, build)
				err2 <- err
			}()
			synctest.Wait()

			cancel1()
			synctest.Wait()
			if err := <-err1; err == nil {
				t.Fatal("canceled caller 1 returned nil")
			}
			if buildCanceled.Load() {
				t.Fatal("getInterruptible canceled build while caller 2 was waiting")
			}
			close(release)
			synctest.Wait()
			if err := <-err2; err != nil {
				t.Fatalf("caller 2 err = %v, want nil", err)
			}
			if builds.Load() != 1 {
				t.Errorf("builds = %d, want 1", builds.Load())
			}
		})

		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			started := make(chan struct{})
			canceled := make(chan struct{})
			build := func(ctx context.Context) (*policySetsSnapshot, int64, error) {
				close(started)
				<-ctx.Done()
				close(canceled)
				return nil, 0, ctx.Err()
			}

			ctx1, cancel1 := context.WithCancel(context.Background())
			ctx2, cancel2 := context.WithCancel(context.Background())
			done := make(chan error, 2)
			go func() {
				_, _, err := cache.getInterruptible(ctx1, context.Background(), time.Minute, 1, build)
				done <- err
			}()
			<-started
			go func() {
				_, _, err := cache.getInterruptible(ctx2, context.Background(), time.Minute, 1, build)
				done <- err
			}()
			synctest.Wait()

			cancel1()
			synctest.Wait()
			select {
			case <-canceled:
				t.Fatal("getInterruptible canceled before last waiter left")
			default:
			}
			cancel2()
			synctest.Wait()
			select {
			case <-canceled:
			default:
				t.Fatal("getInterruptible did not cancel immediately when last waiter left")
			}
			for range 2 {
				if err := <-done; err == nil {
					t.Error("canceled waiter returned nil, want error")
				}
			}
		})
	})

	t.Run("detached getInterruptible panic recovers unblocks waiters and next rebuild succeeds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			var waitersJoined atomic.Int64
			cache.onWait = func() { waitersJoined.Add(1) }

			started := make(chan struct{})
			releasePanic := make(chan struct{})
			var builds atomic.Int64
			build := func(context.Context) (*policySetsSnapshot, int64, error) {
				if builds.Add(1) == 1 {
					close(started)
					<-releasePanic
					panic("boom")
				}
				return &policySetsSnapshot{hash: hashA64}, 1, nil
			}

			errCh := make(chan error, 2)
			for range 2 {
				go func() {
					_, _, err := cache.getInterruptible(context.Background(), context.Background(), time.Minute, 1, build)
					errCh <- err
				}()
			}
			<-started
			synctest.Wait()
			if got := waitersJoined.Load(); got != 1 {
				t.Fatalf("waiters joined panicking pollInFlight = %d, want 1", got)
			}

			close(releasePanic)
			synctest.Wait()

			var unavail dbUnavailableError
			for i := range 2 {
				err := <-errCh
				if err == nil {
					t.Errorf("waiter %d returned nil after detached rebuild panic, want error", i)
				} else if errors.As(err, &unavail) {
					t.Errorf("waiter %d returned dbUnavailableError (%v), want 500-classified non-DB error", i, err)
				}
			}
			cache.mu.Lock()
			inFlight := cache.pollInFlight
			cache.mu.Unlock()
			if inFlight != nil {
				t.Fatalf("cache.pollInFlight = %p after panic recovery, want nil", inFlight)
			}

			snap, rev, err := cache.getInterruptible(context.Background(), context.Background(), time.Minute, 1, build)
			if err != nil {
				t.Fatalf("subsequent getInterruptible after panic = %v, want nil", err)
			}
			if rev != 1 || snap == nil || snap.hash != hashA64 {
				t.Errorf("subsequent getInterruptible = (rev=%d, snap=%+v), want (1, %s)", rev, snap, hashA64)
			}
			if got := builds.Load(); got != 2 {
				t.Errorf("builds = %d, want 2", got)
			}
		})
	})
}

func TestCollectionCache_GetProtectsDetachedFlightFromPollTimeout(t *testing.T) {
	t.Run("get joining getInterruptible flight prevents poll timeout from canceling rebuild", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			started := make(chan struct{})
			release := make(chan struct{})
			var builds atomic.Int64
			var buildCanceled atomic.Bool
			build := func(ctx context.Context) (*policySetsSnapshot, int64, error) {
				if builds.Add(1) == 1 {
					close(started)
				}
				select {
				case <-release:
					return &policySetsSnapshot{hash: hashA64}, 1, nil
				case <-ctx.Done():
					buildCanceled.Store(true)
					return nil, 0, ctx.Err()
				}
			}

			pollCtx, pollCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer pollCancel()

			pollErr := make(chan error, 1)
			go func() {
				_, _, err := cache.getInterruptible(pollCtx, context.Background(), time.Minute, 1, build)
				pollErr <- err
			}()
			<-started

			getErr := make(chan error, 1)
			go func() {
				snap, err := cache.get(context.Background(), 1, build)
				if err == nil && (snap == nil || snap.hash != hashA64) {
					t.Errorf("get snap = %+v, want hash %s", snap, hashA64)
				}
				getErr <- err
			}()
			synctest.Wait()

			// Expire the polling caller's short 500ms deadline.
			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			if err := <-pollErr; err == nil {
				t.Fatal("expired poll returned nil, want error")
			}
			if buildCanceled.Load() {
				t.Fatal("expiring poll canceled detached rebuild while collectionCache.get was waiting")
			}

			close(release)
			synctest.Wait()
			if err := <-getErr; err != nil {
				t.Fatalf("collectionCache.get err = %v, want nil", err)
			}
			if got := builds.Load(); got != 1 {
				t.Errorf("builds = %d, want 1 (collection route reused original flight)", got)
			}
		})
	})

	t.Run("get and getInterruptible both canceling aborts detached flight", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			started := make(chan struct{})
			canceled := make(chan struct{})
			build := func(ctx context.Context) (*policySetsSnapshot, int64, error) {
				close(started)
				<-ctx.Done()
				close(canceled)
				return nil, 0, ctx.Err()
			}

			pollCtx, pollCancel := context.WithCancel(context.Background())
			getCtx, getCancel := context.WithCancel(context.Background())
			done := make(chan error, 2)
			go func() {
				_, _, err := cache.getInterruptible(pollCtx, context.Background(), time.Minute, 1, build)
				done <- err
			}()
			<-started
			go func() { _, err := cache.get(getCtx, 1, build); done <- err }()
			synctest.Wait()

			pollCancel()
			synctest.Wait()
			select {
			case <-canceled:
				t.Fatal("flight canceled while get was still waiting")
			default:
			}
			getCancel()
			synctest.Wait()
			select {
			case <-canceled:
			default:
				t.Fatal("flight did not cancel when both poll and get canceled")
			}
			for range 2 {
				if err := <-done; err == nil {
					t.Error("canceled waiter returned nil, want error")
				}
			}
		})
	})

	t.Run("get-started flight waiters=-1 joined by get and getInterruptible stays unchanged", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			started := make(chan struct{})
			release := make(chan struct{})
			var builds atomic.Int64
			build := func(ctx context.Context) (*policySetsSnapshot, int64, error) {
				if builds.Add(1) == 1 {
					close(started)
				}
				select {
				case <-release:
					return &policySetsSnapshot{hash: hashB64}, 1, nil
				case <-ctx.Done():
					return nil, 0, ctx.Err()
				}
			}

			leaderDone := make(chan error, 1)
			go func() { _, err := cache.get(context.Background(), 1, build); leaderDone <- err }()
			<-started

			pollCtx, pollCancel := context.WithCancel(context.Background())
			pollDone := make(chan error, 1)
			go func() {
				_, _, err := cache.getInterruptible(pollCtx, context.Background(), time.Minute, 1, build)
				pollDone <- err
			}()
			synctest.Wait()

			pollCancel()
			synctest.Wait()
			if err := <-pollDone; err == nil {
				t.Fatal("canceled poll returned nil")
			}

			close(release)
			synctest.Wait()
			if err := <-leaderDone; err != nil {
				t.Fatalf("get leader err = %v, want nil", err)
			}
			if builds.Load() != 1 {
				t.Errorf("builds = %d, want 1", builds.Load())
			}
		})
	})
}

func TestPolling_InterruptibleCacheAndFallbackStopGuards(t *testing.T) {
	t.Run("already-done ctx or buildParent spawns zero builds in getInterruptible", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			var builds atomic.Int64
			build := func(context.Context) (*policySetsSnapshot, int64, error) {
				builds.Add(1)
				return &policySetsSnapshot{hash: hashA64}, 1, nil
			}

			canceledCtx, cancel := context.WithCancel(context.Background())
			cancel()

			var unavail dbUnavailableError
			if _, _, err := cache.getInterruptible(canceledCtx, context.Background(), time.Second, 1, build); !errors.As(err, &unavail) {
				t.Errorf("canceled ctx err = %v, want dbUnavailableError", err)
			}
			if _, _, err := cache.getInterruptible(context.Background(), canceledCtx, time.Second, 1, build); !errors.As(err, &unavail) {
				t.Errorf("canceled buildParent err = %v, want dbUnavailableError", err)
			}
			if builds.Load() != 0 {
				t.Errorf("builds = %d, want 0", builds.Load())
			}
		})
	})

	t.Run("mid-flight buildParent cancel exits getInterruptible without spinning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			started := make(chan struct{})
			var builds atomic.Int64
			build := func(ctx context.Context) (*policySetsSnapshot, int64, error) {
				if builds.Add(1) == 1 {
					close(started)
				}
				<-ctx.Done()
				return nil, 0, ctx.Err()
			}

			parentCtx, parentCancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() {
				// Deliberately pass a live caller ctx unlinked from parentCtx.
				_, _, err := cache.getInterruptible(context.Background(), parentCtx, time.Minute, 1, build)
				errCh <- err
			}()
			<-started
			synctest.Wait()

			parentCancel()
			synctest.Wait()
			var unavail dbUnavailableError
			if err := <-errCh; !errors.As(err, &unavail) {
				t.Errorf("mid-flight buildParent cancel err = %v, want dbUnavailableError", err)
			}
			if got := builds.Load(); got != 1 {
				t.Errorf("builds = %d, want 1 (must not spin after buildParent cancel)", got)
			}
		})
	})

	t.Run("already-done ctx or stopCtx spawns zero builds in pollAllCollectionsFlight", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var builds atomic.Int64
			db, cleanup := openSynctestBunDB(t, func(context.Context) (collectionRevisions, error) {
				builds.Add(1)
				return collectionRevisions{policySets: 1, pips: 1, obligations: 1}, nil
			})
			defer cleanup()

			srv := newServer(t, func(context.Context) (*bun.DB, error) { return db, nil }, discardLog{}, "acme")
			srv.allCollectionsFlight.onRebuild = func() { builds.Add(1) }
			canceledCtx, cancel := context.WithCancel(context.Background())
			cancel()

			var unavail dbUnavailableError
			if _, err := srv.allCollectionsFlight.read(canceledCtx, srv, collectionRevisions{}); !errors.As(err, &unavail) {
				t.Errorf("canceled ctx err = %v, want dbUnavailableError", err)
			}
			srv.Stop()
			if _, err := srv.allCollectionsFlight.read(context.Background(), srv, collectionRevisions{}); !errors.As(err, &unavail) {
				t.Errorf("stopped server err = %v, want dbUnavailableError", err)
			}
			if builds.Load() != 0 {
				t.Errorf("builds = %d, want 0", builds.Load())
			}
		})
	})
}

func TestPolling_CollectionRouteIsolatedFromBrokenPollingPool(t *testing.T) {
	t.Run("GET v4 policySets joins failing polling rebuild and succeeds on healthy store pool", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")

		// Seed a policy so v4 has real content and revision 1.
		mux := handlerFor(t, srv.PublicPort())
		if rec := do(t, mux, http.MethodPut, policiesPath+"billing",
			`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`); rec.Code != http.StatusOK {
			t.Fatalf("seed PUT = %d %s", rec.Code, rec.Body)
		}

		// Configure a separate polling opener that fails with a DB error,
		// then start a polling-originated policySetsCache rebuild blocked at a barrier.
		srv.SetPollOpen(func(context.Context) (*bun.DB, error) {
			return nil, errors.New("polling pool connection refused")
		})
		pollBuildEntered := make(chan struct{})
		releasePollBuild := make(chan struct{})
		var releasePollOnce sync.Once
		unblockPollBuild := func() { releasePollOnce.Do(func() { close(releasePollBuild) }) }
		t.Cleanup(unblockPollBuild)
		joined := make(chan struct{}, 1)
		srv.policySetsCache.onWait = func() {
			select {
			case joined <- struct{}{}:
			default:
			}
		}

		pollErr := make(chan error, 1)
		go func() {
			_, _, err := srv.policySetsCache.getInterruptible(
				context.Background(),
				srv.stopCtx,
				time.Second,
				1,
				func(ctx context.Context) (*policySetsSnapshot, int64, error) {
					close(pollBuildEntered)
					<-releasePollBuild
					return srv.buildPolicySetsSnapshotForPoll(ctx)
				},
			)
			pollErr <- err
		}()
		select {
		case <-pollBuildEntered:
		case err := <-pollErr:
			t.Fatalf("polling rebuild returned early before entering barrier: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("polling rebuild did not enter barrier within 5s")
		}

		v4Rec := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			v4Rec <- do(t, mux, http.MethodGet, "/access/v4/config/policySets", "")
		}()
		select {
		case <-joined:
		case rec := <-v4Rec:
			t.Fatalf("GET v4 policySets returned early before joining polling flight: %d %s", rec.Code, rec.Body)
		case <-time.After(5 * time.Second):
			t.Fatal("GET v4 policySets did not join polling flight within 5s")
		}
		unblockPollBuild()

		if err := recvWithin(t, pollErr, 5*time.Second, "polling rebuild on broken pollOpen"); err == nil {
			t.Fatal("polling rebuild on broken pollOpen returned nil, want error")
		}
		rec := recvWithin(t, v4Rec, 5*time.Second, "GET /access/v4/config/policySets")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /access/v4/config/policySets after joining failed polling flight = %d %s, want 200", rec.Code, rec.Body)
		}
	})

	t.Run("successful polling flight shared by collection route without extra store build", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			started := make(chan struct{})
			release := make(chan struct{})
			var pollBuilds, storeBuilds atomic.Int64

			pollDone := make(chan error, 1)
			go func() {
				_, _, err := cache.getInterruptible(context.Background(), context.Background(), time.Minute, 1,
					func(context.Context) (*policySetsSnapshot, int64, error) {
						pollBuilds.Add(1)
						close(started)
						<-release
						return &policySetsSnapshot{hash: hashA64}, 1, nil
					})
				pollDone <- err
			}()
			<-started

			getSnap := make(chan *policySetsSnapshot, 1)
			getErr := make(chan error, 1)
			go func() {
				snap, err := cache.get(context.Background(), 1, func(context.Context) (*policySetsSnapshot, int64, error) {
					storeBuilds.Add(1)
					return &policySetsSnapshot{hash: hashB64}, 1, nil
				})
				getSnap <- snap
				getErr <- err
			}()
			synctest.Wait()
			close(release)
			synctest.Wait()

			if err := <-pollDone; err != nil {
				t.Fatalf("polling flight err = %v, want nil", err)
			}
			snap := <-getSnap
			if err := <-getErr; err != nil || snap == nil || snap.hash != hashA64 {
				t.Fatalf("collectionCache.get = (%+v, %v), want shared hash %s", snap, err, hashA64)
			}
			if pollBuilds.Load() != 1 || storeBuilds.Load() != 0 {
				t.Errorf("builds (poll=%d, store=%d), want (1, 0)", pollBuilds.Load(), storeBuilds.Load())
			}
		})
	})

	t.Run("continuous failing and timed-out polling flights bypassed in one coalesced store build", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			failWithCtx bool
		}{
			{"dbUnavailableError polling flight", false},
			{"leaderCtxErr timed-out polling flight", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var cache collectionCache[policySetsSnapshot]
					// Keep cross-pool wait above the 500ms getCtx timeout so this
					// test exercises failed-flight bypass and store-pool coalescing
					// rather than cross-pool wait timeout.
					cache.pollWaitTimeout = 5 * time.Second
					flight1 := &rebuildFlight[policySetsSnapshot]{
						done:    make(chan struct{}),
						waiters: 1,
					}
					// Stalling polling flight 2 installed atomically before
					// flight1.done closes so cache.get's retry deterministically
					// observes c.pollInFlight == flight2.
					flight2 := &rebuildFlight[policySetsSnapshot]{
						done:    make(chan struct{}),
						waiters: 1,
					}
					cache.pollInFlight = flight1

					const numReaders = 8
					storeStarted := make(chan struct{})
					releaseStore := make(chan struct{})
					var storeStartedOnce sync.Once
					var storeBuilds atomic.Int64
					storeBuild := func(context.Context) (*policySetsSnapshot, int64, error) {
						storeBuilds.Add(1)
						storeStartedOnce.Do(func() { close(storeStarted) })
						<-releaseStore
						return &policySetsSnapshot{hash: hashA64}, 1, nil
					}

					var joinedCount atomic.Int64
					allJoined := make(chan struct{})
					cache.onWait = func() {
						if joinedCount.Add(1) == numReaders {
							close(allJoined)
						}
					}
					getCtx, getCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
					defer getCancel()
					type getResult struct {
						snap *policySetsSnapshot
						err  error
					}
					results := make(chan getResult, numReaders)
					for range numReaders {
						go func() {
							snap, err := cache.get(getCtx, 1, storeBuild)
							results <- getResult{snap, err}
						}()
					}
					<-allJoined
					synctest.Wait()

					// Atomically fail flight1 and replace pollInFlight with stalling flight2.
					cache.mu.Lock()
					if tc.failWithCtx {
						flight1.leaderCtxErr = context.DeadlineExceeded
						flight1.err = wrapDBUnavailable(context.DeadlineExceeded)
					} else {
						flight1.err = wrapDBUnavailable(errors.New("polling DB unavailable"))
					}
					cache.pollInFlight = flight2
					close(flight1.done)
					cache.mu.Unlock()

					// All 8 readers must overlap at the single coalesced storeBuild barrier.
					synctest.Wait()
					select {
					case <-storeStarted:
					default:
						time.Sleep(500 * time.Millisecond)
						synctest.Wait()
						close(flight2.done)
						t.Fatal("storeBuild did not start after flight1 failed (readers joined stalling flight2)")
					}
					synctest.Wait()
					close(releaseStore)
					synctest.Wait()

					for i := range numReaders {
						r := <-results
						if r.err != nil || r.snap == nil || r.snap.hash != hashA64 {
							t.Fatalf("reader %d collectionCache.get = (%+v, %v), want hash %s and nil err", i, r.snap, r.err, hashA64)
						}
					}
					if got := storeBuilds.Load(); got != 1 {
						t.Errorf("storeBuilds across %d concurrent readers = %d, want 1", numReaders, got)
					}
					cache.mu.Lock()
					f2Waiters := flight2.waiters
					close(flight2.done)
					cache.pollInFlight = nil
					cache.mu.Unlock()
					if f2Waiters != 1 {
						t.Errorf("stalling polling flight2 waiters = %d, want 1 (collection routes must not join it)", f2Waiters)
					}
				})
			})
		}
	})

	t.Run("collection routes bound cross-pool wait on stalled polling flight and coalesce onto store rebuild", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			pollStarted := make(chan struct{})
			pollCanceled := make(chan struct{})
			var pollBuilds atomic.Int64
			pollBuild := func(ctx context.Context) (*policySetsSnapshot, int64, error) {
				pollBuilds.Add(1)
				close(pollStarted)
				<-ctx.Done()
				close(pollCanceled)
				return nil, 0, wrapDBUnavailable(ctx.Err())
			}

			const numReaders = 4
			storeStarted := make(chan struct{})
			releaseStore := make(chan struct{})
			var storeStartedOnce sync.Once
			var storeBuilds atomic.Int64
			storeBuild := func(context.Context) (*policySetsSnapshot, int64, error) {
				storeBuilds.Add(1)
				storeStartedOnce.Do(func() { close(storeStarted) })
				<-releaseStore
				return &policySetsSnapshot{hash: hashA64}, 1, nil
			}

			// Polling caller starts detached rebuild with 30s buildTimeout and
			// 500ms caller timeout.
			pollCtx, pollCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer pollCancel()
			pollErr := make(chan error, 1)
			go func() {
				_, _, err := cache.getInterruptible(pollCtx, context.Background(), 30*time.Second, 1, pollBuild)
				pollErr <- err
			}()
			<-pollStarted

			type getRes struct {
				snap    *policySetsSnapshot
				err     error
				elapsed time.Duration
			}
			start := time.Now()
			results := make(chan getRes, numReaders)
			for range numReaders {
				go func() {
					snap, err := cache.get(context.Background(), 1, storeBuild)
					results <- getRes{snap, err, time.Since(start)}
				}()
			}
			synctest.Wait()

			// At 500ms poll caller expires, but collection routes keep pollInFlight alive.
			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			if err := <-pollErr; err == nil {
				t.Fatal("expired poll returned nil, want error")
			}
			select {
			case <-pollCanceled:
				t.Fatal("pollInFlight canceled at 500ms while collection routes were still within 1s cross-pool wait")
			default:
			}

			// At 1s (defaultCrossPoolWait), all 4 collection routes depart pollInFlight
			// (canceling stalled pollInFlight!) and coalesce onto one storeBuild.
			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			select {
			case <-pollCanceled:
			default:
				t.Fatal("stalled pollInFlight was not canceled when last collection waiter departed at 1s")
			}
			<-storeStarted
			synctest.Wait()
			close(releaseStore)
			synctest.Wait()

			for i := range numReaders {
				r := <-results
				if r.err != nil || r.snap == nil || r.snap.hash != hashA64 {
					t.Fatalf("reader %d = (%+v, %v), want hash %s", i, r.snap, r.err, hashA64)
				}
				if r.elapsed != defaultCrossPoolWait {
					t.Errorf("reader %d elapsed = %v, want %v", i, r.elapsed, defaultCrossPoolWait)
				}
			}
			if got := storeBuilds.Load(); got != 1 {
				t.Errorf("storeBuilds across %d readers after cross-pool wait = %d, want 1", numReaders, got)
			}
		})

		// Positive control: a polling build finishing at 750ms (after 500ms poll
		// timeout but before 1s cross-pool wait) is still shared with storeBuilds == 0.
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			pollStarted := make(chan struct{})
			releasePoll := make(chan struct{})
			var storeBuilds atomic.Int64

			pollCtx, pollCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer pollCancel()
			pollErr := make(chan error, 1)
			go func() {
				_, _, err := cache.getInterruptible(pollCtx, context.Background(), 30*time.Second, 1,
					func(ctx context.Context) (*policySetsSnapshot, int64, error) {
						close(pollStarted)
						select {
						case <-releasePoll:
							return &policySetsSnapshot{hash: hashB64}, 1, nil
						case <-ctx.Done():
							return nil, 0, wrapDBUnavailable(ctx.Err())
						}
					})
				pollErr <- err
			}()
			<-pollStarted

			getErr := make(chan error, 1)
			var gotSnap *policySetsSnapshot
			go func() {
				var err error
				gotSnap, err = cache.get(context.Background(), 1, func(context.Context) (*policySetsSnapshot, int64, error) {
					storeBuilds.Add(1)
					return &policySetsSnapshot{hash: hashA64}, 1, nil
				})
				getErr <- err
			}()
			synctest.Wait()

			time.Sleep(750 * time.Millisecond)
			synctest.Wait()
			if err := <-pollErr; err == nil {
				t.Fatal("expired poll returned nil, want error")
			}
			close(releasePoll)
			synctest.Wait()
			if err := <-getErr; err != nil || gotSnap == nil || gotSnap.hash != hashB64 {
				t.Fatalf("shared 750ms polling build = (%+v, %v), want hash %s", gotSnap, err, hashB64)
			}
			if storeBuilds.Load() != 0 {
				t.Errorf("storeBuilds = %d, want 0 (shared prompt polling build)", storeBuilds.Load())
			}
		})

		// Polling getInterruptible joining an active storeInFlight reuses it with pollBuilds == 0.
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			storeStarted := make(chan struct{})
			releaseStore := make(chan struct{})
			var pollBuilds atomic.Int64

			storeErr := make(chan error, 1)
			go func() {
				_, err := cache.get(context.Background(), 1, func(context.Context) (*policySetsSnapshot, int64, error) {
					close(storeStarted)
					<-releaseStore
					return &policySetsSnapshot{hash: hashC64}, 1, nil
				})
				storeErr <- err
			}()
			<-storeStarted

			pollSnap := make(chan *policySetsSnapshot, 1)
			pollErr := make(chan error, 1)
			go func() {
				snap, _, err := cache.getInterruptible(context.Background(), context.Background(), time.Minute, 1,
					func(context.Context) (*policySetsSnapshot, int64, error) {
						pollBuilds.Add(1)
						return &policySetsSnapshot{hash: hashA64}, 1, nil
					})
				pollSnap <- snap
				pollErr <- err
			}()
			synctest.Wait()
			close(releaseStore)
			synctest.Wait()

			if err := <-storeErr; err != nil {
				t.Fatalf("store build err = %v", err)
			}
			snap := <-pollSnap
			if err := <-pollErr; err != nil || snap == nil || snap.hash != hashC64 {
				t.Fatalf("poll joining storeInFlight = (%+v, %v), want hash %s", snap, err, hashC64)
			}
			if pollBuilds.Load() != 0 {
				t.Errorf("pollBuilds = %d, want 0", pollBuilds.Load())
			}
		})

		// Caller ctx canceling before 1s cross-pool wait returns dbUnavailableError
		// immediately and decrements pollInFlight.waiters (canceling when last).
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			pollStarted := make(chan struct{})
			pollCanceled := make(chan struct{})
			pollCtx, pollCancel := context.WithCancel(context.Background())
			defer pollCancel()
			pollErr := make(chan error, 1)
			go func() {
				_, _, err := cache.getInterruptible(pollCtx, context.Background(), 30*time.Second, 1,
					func(ctx context.Context) (*policySetsSnapshot, int64, error) {
						close(pollStarted)
						<-ctx.Done()
						close(pollCanceled)
						return nil, 0, wrapDBUnavailable(ctx.Err())
					})
				pollErr <- err
			}()
			<-pollStarted

			getCtx, getCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer getCancel()
			start := time.Now()
			type res struct {
				err     error
				elapsed time.Duration
			}
			getRes := make(chan res, 1)
			go func() {
				_, err := cache.get(getCtx, 1, func(context.Context) (*policySetsSnapshot, int64, error) {
					return &policySetsSnapshot{hash: hashA64}, 1, nil
				})
				getRes <- res{err, time.Since(start)}
			}()
			synctest.Wait()

			// Cancel the poll first so collectionCache.get is the last waiter on pollInFlight.
			pollCancel()
			synctest.Wait()
			if err := <-pollErr; err == nil {
				t.Fatal("canceled poll returned nil")
			}
			select {
			case <-pollCanceled:
				t.Fatal("pollInFlight canceled while collectionCache.get was still waiting")
			default:
			}

			// Advance 200ms (< 1s defaultCrossPoolWait) so getCtx expires.
			time.Sleep(200 * time.Millisecond)
			synctest.Wait()
			r := <-getRes
			var unavail dbUnavailableError
			if !errors.As(r.err, &unavail) || r.elapsed != 200*time.Millisecond {
				t.Fatalf("canceled collectionCache.get = (%v, %v), want dbUnavailableError at 200ms", r.err, r.elapsed)
			}
			select {
			case <-pollCanceled:
			default:
				t.Fatal("pollInFlight was not canceled when last waiter (collectionCache.get) canceled before 1s")
			}
		})
	})

	t.Run("non-DB corrupt error from polling flight propagates without extra store build", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			started := make(chan struct{})
			release := make(chan struct{})
			var storeBuilds atomic.Int64

			pollErr := make(chan error, 1)
			go func() {
				_, _, err := cache.getInterruptible(context.Background(), context.Background(), time.Minute, 1,
					func(context.Context) (*policySetsSnapshot, int64, error) {
						close(started)
						<-release
						return nil, 0, errors.New("corrupt JSONB document")
					})
				pollErr <- err
			}()
			<-started

			getErr := make(chan error, 1)
			go func() {
				_, err := cache.get(context.Background(), 1, func(context.Context) (*policySetsSnapshot, int64, error) {
					storeBuilds.Add(1)
					return &policySetsSnapshot{hash: hashA64}, 1, nil
				})
				getErr <- err
			}()
			synctest.Wait()
			close(release)
			synctest.Wait()

			if err := <-pollErr; err == nil {
				t.Fatal("polling corrupt error = nil, want error")
			}
			err := <-getErr
			if err == nil || !strings.Contains(err.Error(), "corrupt JSONB") {
				t.Fatalf("collectionCache.get err = %v, want corrupt JSONB error", err)
			}
			if storeBuilds.Load() != 0 {
				t.Errorf("storeBuilds = %d, want 0 (corrupt 500 must propagate without retrying)", storeBuilds.Load())
			}
		})
	})

	t.Run("polling bypasses failing and timed-out storeInFlight and coalesces onto one pollInFlight", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			failWithCtx bool
		}{
			{"dbUnavailableError storeInFlight", false},
			{"leaderCtxErr timed-out storeInFlight", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var cache collectionCache[policySetsSnapshot]
					cache.pollWaitTimeout = 5 * time.Second
					flight1 := &rebuildFlight[policySetsSnapshot]{
						done:    make(chan struct{}),
						waiters: -1,
					}
					flight2 := &rebuildFlight[policySetsSnapshot]{
						done:    make(chan struct{}),
						waiters: -1,
					}
					cache.storeInFlight = flight1

					const numPollers = 4
					pollStarted := make(chan struct{})
					releasePoll := make(chan struct{})
					var pollStartedOnce sync.Once
					var pollBuilds atomic.Int64
					pollBuild := func(context.Context) (*policySetsSnapshot, int64, error) {
						pollBuilds.Add(1)
						pollStartedOnce.Do(func() { close(pollStarted) })
						<-releasePoll
						return &policySetsSnapshot{hash: hashB64}, 1, nil
					}

					var joinedCount atomic.Int64
					allJoined := make(chan struct{})
					cache.onWait = func() {
						if joinedCount.Add(1) == numPollers {
							close(allJoined)
						}
					}
					// Use a 4s deadline (> 2s wait) so rem/2 = 2s does not fire before flight1 fails.
					pollCtx, pollCancel := context.WithTimeout(context.Background(), 4*time.Second)
					defer pollCancel()
					type pollRes struct {
						snap *policySetsSnapshot
						err  error
					}
					results := make(chan pollRes, numPollers)
					for range numPollers {
						go func() {
							snap, _, err := cache.getInterruptible(pollCtx, context.Background(), time.Minute, 1, pollBuild)
							results <- pollRes{snap, err}
						}()
					}
					<-allJoined
					synctest.Wait()

					// Atomically fail flight1 and replace storeInFlight with stalling flight2.
					cache.mu.Lock()
					if tc.failWithCtx {
						flight1.leaderCtxErr = context.DeadlineExceeded
						flight1.err = wrapDBUnavailable(context.DeadlineExceeded)
					} else {
						flight1.err = wrapDBUnavailable(errors.New("store pool unavailable"))
					}
					cache.storeInFlight = flight2
					close(flight1.done)
					cache.mu.Unlock()

					synctest.Wait()
					select {
					case <-pollStarted:
					default:
						time.Sleep(4 * time.Second)
						synctest.Wait()
						close(flight2.done)
						t.Fatal("pollBuild did not start after storeInFlight failed (pollers joined stalling flight2)")
					}
					synctest.Wait()
					close(releasePoll)
					synctest.Wait()

					for i := range numPollers {
						r := <-results
						if r.err != nil || r.snap == nil || r.snap.hash != hashB64 {
							t.Fatalf("poller %d = (%+v, %v), want hash %s and nil err", i, r.snap, r.err, hashB64)
						}
					}
					if got := pollBuilds.Load(); got != 1 {
						t.Errorf("pollBuilds across %d concurrent pollers = %d, want 1", numPollers, got)
					}
					cache.mu.Lock()
					close(flight2.done)
					cache.storeInFlight = nil
					cache.mu.Unlock()
				})
			})
		}
	})

	t.Run("polling prefers pollInFlight when both pollInFlight and storeInFlight exist", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var cache collectionCache[policySetsSnapshot]
			stallingStore := &rebuildFlight[policySetsSnapshot]{
				done:    make(chan struct{}),
				waiters: -1,
			}
			activePoll := &rebuildFlight[policySetsSnapshot]{
				done:    make(chan struct{}),
				waiters: 1,
			}
			cache.storeInFlight = stallingStore
			cache.pollInFlight = activePoll

			joined := make(chan struct{}, 1)
			cache.onWait = func() {
				select {
				case joined <- struct{}{}:
				default:
				}
			}

			type res struct {
				snap *policySetsSnapshot
				err  error
			}
			out := make(chan res, 1)
			go func() {
				snap, _, err := cache.getInterruptible(context.Background(), context.Background(), time.Minute, 1,
					func(context.Context) (*policySetsSnapshot, int64, error) {
						return &policySetsSnapshot{hash: hashC64}, 1, nil
					})
				out <- res{snap, err}
			}()
			<-joined
			synctest.Wait()

			cache.mu.Lock()
			gotWaiters := activePoll.waiters
			activePoll.snap = &policySetsSnapshot{hash: hashB64}
			activePoll.rev = 1
			cache.pollInFlight = nil
			close(activePoll.done)
			cache.mu.Unlock()

			if gotWaiters != 2 {
				t.Errorf("activePoll.waiters = %d, want 2 (fresh poller must prefer pollInFlight over storeInFlight)", gotWaiters)
			}
			synctest.Wait()
			select {
			case r := <-out:
				if r.err != nil || r.snap == nil || r.snap.hash != hashB64 {
					t.Fatalf("poller result = (%+v, %v), want activePoll hash %s", r.snap, r.err, hashB64)
				}
			default:
				close(stallingStore.done)
				t.Fatal("fresh poller waited on stallingStore instead of activePoll")
			}
			close(stallingStore.done)
		})
	})

	t.Run("polling bounds wait on stalled storeInFlight and succeeds on pollInFlight", func(t *testing.T) {
		t.Run("bounded deadline departs stalled storeInFlight at half remaining time and coalesces on pollInFlight", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var cache collectionCache[policySetsSnapshot]
				stallingStore := &rebuildFlight[policySetsSnapshot]{
					done:    make(chan struct{}),
					waiters: -1,
				}
				cache.storeInFlight = stallingStore

				const numPollers = 4
				pollStarted := make(chan struct{})
				releasePoll := make(chan struct{})
				var pollStartedOnce sync.Once
				var pollBuilds atomic.Int64
				pollBuild := func(context.Context) (*policySetsSnapshot, int64, error) {
					pollBuilds.Add(1)
					pollStartedOnce.Do(func() { close(pollStarted) })
					<-releasePoll
					return &policySetsSnapshot{hash: hashB64}, 1, nil
				}

				start := time.Now()
				type res struct {
					snap    *policySetsSnapshot
					err     error
					elapsed time.Duration
				}
				results := make(chan res, numPollers)
				for range numPollers {
					go func() {
						ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
						defer cancel()
						snap, _, err := cache.getInterruptible(ctx, context.Background(), 30*time.Second, 1, pollBuild)
						results <- res{snap, err, time.Since(start)}
					}()
				}

				time.Sleep(250 * time.Millisecond)
				synctest.Wait()
				select {
				case <-pollStarted:
				default:
					close(stallingStore.done)
					t.Fatal("pollBuild did not start at 250ms (remaining/2 of 500ms deadline)")
				}
				synctest.Wait()
				close(releasePoll)
				synctest.Wait()

				for i := range numPollers {
					r := <-results
					if r.err != nil || r.snap == nil || r.snap.hash != hashB64 {
						t.Fatalf("poller %d = (%+v, %v), want hash %s", i, r.snap, r.err, hashB64)
					}
					if r.elapsed != 250*time.Millisecond {
						t.Errorf("poller %d elapsed = %v, want 250ms", i, r.elapsed)
					}
				}
				if got := pollBuilds.Load(); got != 1 {
					t.Errorf("pollBuilds across %d pollers = %d, want 1", numPollers, got)
				}
				close(stallingStore.done)
			})
		})

		t.Run("deadline-less poller departs stalled storeInFlight at defaultCrossPoolWait", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var cache collectionCache[policySetsSnapshot]
				stallingStore := &rebuildFlight[policySetsSnapshot]{
					done:    make(chan struct{}),
					waiters: -1,
				}
				cache.storeInFlight = stallingStore
				var pollBuilds atomic.Int64

				start := time.Now()
				type res struct {
					snap    *policySetsSnapshot
					err     error
					elapsed time.Duration
				}
				out := make(chan res, 1)
				go func() {
					snap, _, err := cache.getInterruptible(context.Background(), context.Background(), 30*time.Second, 1,
						func(context.Context) (*policySetsSnapshot, int64, error) {
							pollBuilds.Add(1)
							return &policySetsSnapshot{hash: hashB64}, 1, nil
						})
					out <- res{snap, err, time.Since(start)}
				}()

				time.Sleep(999 * time.Millisecond)
				synctest.Wait()
				select {
				case r := <-out:
					close(stallingStore.done)
					t.Fatalf("deadline-less poller departed early at %v: %+v", r.elapsed, r)
				default:
				}

				time.Sleep(1 * time.Millisecond)
				synctest.Wait()
				select {
				case r := <-out:
					if r.err != nil || r.snap == nil || r.snap.hash != hashB64 || r.elapsed != defaultCrossPoolWait {
						t.Errorf("deadline-less poller = (%+v, %v, %v), want hash %s at %v", r.snap, r.err, r.elapsed, hashB64, defaultCrossPoolWait)
					}
				default:
					close(stallingStore.done)
					t.Fatal("deadline-less poller did not depart stalled storeInFlight at 1s defaultCrossPoolWait")
				}
				if pollBuilds.Load() != 1 {
					t.Errorf("pollBuilds = %d, want 1", pollBuilds.Load())
				}
				close(stallingStore.done)
			})
		})

		t.Run("fast storeInFlight is shared and corrupt JSONB error propagates without poll rebuild", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var cache collectionCache[policySetsSnapshot]
				fastStore := &rebuildFlight[policySetsSnapshot]{
					done:    make(chan struct{}),
					waiters: -1,
				}
				cache.storeInFlight = fastStore
				var pollBuilds atomic.Int64

				out := make(chan *policySetsSnapshot, 1)
				errCh := make(chan error, 1)
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
					defer cancel()
					snap, _, err := cache.getInterruptible(ctx, context.Background(), 30*time.Second, 1,
						func(context.Context) (*policySetsSnapshot, int64, error) {
							pollBuilds.Add(1)
							return &policySetsSnapshot{hash: hashC64}, 1, nil
						})
					out <- snap
					errCh <- err
				}()

				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				cache.mu.Lock()
				fastStore.snap = &policySetsSnapshot{hash: hashA64}
				fastStore.rev = 1
				cache.storeInFlight = nil
				close(fastStore.done)
				cache.mu.Unlock()
				synctest.Wait()

				snap := <-out
				if err := <-errCh; err != nil || snap == nil || snap.hash != hashA64 {
					t.Fatalf("shared 100ms storeInFlight = (%+v, %v), want hash %s", snap, err, hashA64)
				}
				if pollBuilds.Load() != 0 {
					t.Errorf("pollBuilds = %d, want 0 (fast storeInFlight shared)", pollBuilds.Load())
				}

				// Corrupt JSONB (500, non-dbUnavailableError) from storeInFlight propagates directly.
				var cache2 collectionCache[policySetsSnapshot]
				corruptStore := &rebuildFlight[policySetsSnapshot]{
					done:    make(chan struct{}),
					waiters: -1,
				}
				cache2.storeInFlight = corruptStore
				var pollBuilds2 atomic.Int64
				errCh2 := make(chan error, 1)
				go func() {
					_, _, err := cache2.getInterruptible(context.Background(), context.Background(), 30*time.Second, 1,
						func(context.Context) (*policySetsSnapshot, int64, error) {
							pollBuilds2.Add(1)
							return &policySetsSnapshot{hash: hashC64}, 1, nil
						})
					errCh2 <- err
				}()
				synctest.Wait()
				cache2.mu.Lock()
				corruptStore.err = errors.New("corrupt JSONB document")
				cache2.storeInFlight = nil
				close(corruptStore.done)
				cache2.mu.Unlock()
				synctest.Wait()

				if err := <-errCh2; err == nil || !strings.Contains(err.Error(), "corrupt JSONB") {
					t.Fatalf("corrupt storeInFlight err = %v, want corrupt JSONB", err)
				}
				if pollBuilds2.Load() != 0 {
					t.Errorf("pollBuilds2 = %d, want 0 (corrupt 500 must propagate without poll rebuild)", pollBuilds2.Load())
				}
			})
		})
	})
}

func TestV3Polling_PeerDisconnectReleasesSlotAndHeadAtCapacity(t *testing.T) {
	t.Run("TCP peer disconnect immediately releases held poll slot and keep-alive reuse works (ADR-0110 R11)", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srv.pollMaxHold = 25 * time.Second
		t.Cleanup(srv.Stop)

		heldCh := make(chan struct{}, 2)
		srv.onPollHold = func() { heldCh <- struct{}{} }

		addr, _ := startPublicTCPServer(t, srv.PublicPort())
		hashes := fetchV3Hashes(t, handlerFor(t, srv.PublicPort()))

		// 1. Open a real TCP connection, send a matching long-poll request, wait for hold,
		// then close the client socket and verify HeldPolls drops to 0 well before pollMaxHold.
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		path := pollQueryPath(hashes.policySets, hashes.pips, hashes.obligations, "25")
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: "+testAuthHeader()+"\r\n\r\n", path); err != nil {
			_ = conn.Close()
			t.Fatalf("write poll request: %v", err)
		}
		recvWithin(t, heldCh, 5*time.Second, "poll enters hold")
		if got := srv.HeldPolls(); got != 1 {
			_ = conn.Close()
			t.Fatalf("HeldPolls during hold = %d, want 1", got)
		}
		_ = conn.Close()

		deadline := time.Now().Add(2 * time.Second)
		for srv.HeldPolls() != 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := srv.HeldPolls(); got != 0 {
			t.Fatalf("HeldPolls after TCP client disconnect = %d, want 0 within 2s", got)
		}

		// 2. Verify keep-alive connection reuse after a normal 204 poll works cleanly.
		srv.pollMaxHold = 80 * time.Millisecond
		kaConn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial keep-alive: %v", err)
		}
		defer func() { _ = kaConn.Close() }()
		br := bufio.NewReader(kaConn)
		for i := range 2 {
			if _, err := fmt.Fprintf(kaConn, "GET %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: "+testAuthHeader()+"\r\n\r\n", path); err != nil {
				t.Fatalf("keep-alive request %d write: %v", i, err)
			}
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("keep-alive request %d read: %v", i, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Errorf("keep-alive request %d status = %d, want 204", i, resp.StatusCode)
			}
		}
	})

	t.Run("HEAD /access/v3/config/polling answers 503 with empty body at full capacity (ADR-0108 R5, ADR-0110 R11)", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srv.pollMaxConcurrent = 1
		srv.pollMaxHold = 10 * time.Second
		t.Cleanup(srv.Stop)

		heldCh := make(chan struct{}, 1)
		srv.onPollHold = func() { heldCh <- struct{}{} }
		mux := handlerFor(t, srv.PublicPort())
		hashes := fetchV3Hashes(t, mux)
		path := pollQueryPath(hashes.policySets, hashes.pips, hashes.obligations, "10")

		doneCh := make(chan int, 1)
		go func() {
			rec := do(t, mux, http.MethodGet, path, "")
			doneCh <- rec.Code
		}()
		recvWithin(t, heldCh, 5*time.Second, "occupy single poll slot")

		headRec := do(t, mux, http.MethodHead, path, "")
		if headRec.Code != http.StatusServiceUnavailable || headRec.Body.Len() != 0 {
			t.Errorf("HEAD %s at full capacity = (%d, bodyLen=%d), want (503, 0)", path, headRec.Code, headRec.Body.Len())
		}

		srv.Stop()
		if code := recvWithin(t, doneCh, 5*time.Second, "held poll stop"); code != http.StatusNoContent {
			t.Errorf("held poll after Stop = %d, want 204", code)
		}
	})

	t.Run("repeated valid timeout answers 400 before touching database (ADR-0110 R10)", func(t *testing.T) {
		var opens atomic.Int32
		srv := newServer(t, func(context.Context) (*bun.DB, error) {
			opens.Add(1)
			return nil, errors.New("database must not be opened")
		}, discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())
		rec := do(t, mux, http.MethodGet, pollPath+"?timeout=5&timeout=10", "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"FORMAT_INVALID"`) {
			t.Errorf("GET repeated timeout = %d %s, want 400 FORMAT_INVALID", rec.Code, rec.Body)
		}
		if opens.Load() != 0 {
			t.Errorf("database opens on repeated timeout = %d, want 0", opens.Load())
		}
	})
}
