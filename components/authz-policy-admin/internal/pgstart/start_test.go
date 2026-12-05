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

package pgstart

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/pgtest"
)

// warning is one call of Retry.Warn.
type warning struct {
	err      error
	attempts int
	pause    time.Duration
}

func (w warning) String() string {
	return fmt.Sprintf("{after attempt %d, pause %s: %v}", w.attempts, w.pause, w.err)
}

// warnings records the calls of Retry.Warn.
type warnings []warning

func (w *warnings) warn(err error, attempts int, pause time.Duration) {
	*w = append(*w, warning{err, attempts, pause})
}

// failFirst returns an Open that fails its first n calls with an error that
// names the call, then opens through open, and the count of its calls.
func failFirst(n int, open func(context.Context) (*bun.DB, error)) (func(context.Context) (*bun.DB, error), *int) {
	calls := new(int)
	return func(ctx context.Context) (*bun.DB, error) {
		*calls++
		if *calls <= n {
			return nil, fmt.Errorf("no database yet, call %d", *calls)
		}
		return open(ctx)
	}, calls
}

// boundedContext returns a context that ends after five seconds, so that a
// start that repeats an attempt it should not fails the test with the
// attempt's error rather than holding it until the timeout of go test.
func boundedContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// Each failed attempt waits twice as long as the one before it, up to Max,
// and the attempt after the last failure applies the migrations.
func TestStart_RepeatsWithADoublingPauseUntilTheDatabaseAnswers(t *testing.T) {
	config := pgtest.Database(t)
	cfg := testConfig(config, migrations(createItems))
	open, calls := failFirst(4, cfg.Open)
	cfg.Open = open
	var w warnings
	err := Start(context.Background(), cfg, Retry{First: 10 * time.Millisecond, Max: 40 * time.Millisecond, Warn: w.warn})
	if err != nil {
		t.Fatalf("start = %v, want nil", err)
	}
	if *calls != 5 {
		t.Errorf("Open was called %d times, want 5", *calls)
	}
	var pauses []time.Duration
	for i, got := range w {
		pauses = append(pauses, got.pause)
		if got.attempts != i+1 || !errors.Is(got.err, ErrUnreachable) ||
			!strings.Contains(got.err.Error(), fmt.Sprintf("call %d", i+1)) {
			t.Errorf("warning %d = attempts %d, error %v; want attempts %d and the error of call %d",
				i+1, got.attempts, got.err, i+1, i+1)
		}
	}
	want := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond, 40 * time.Millisecond}
	if !slices.Equal(pauses, want) {
		t.Errorf("pauses = %v, want %v", pauses, want)
	}
	if got := applied(t, config); len(got) != 1 || got[0] != createItems.Name {
		t.Errorf("applied migrations = %q, want [%s]", got, createItems.Name)
	}
}

// Within WarnEvery of a warning, failed attempts are not reported.
func TestStart_WarnsOnceInWarnEvery(t *testing.T) {
	cfg := testConfig(pgtest.Database(t), migrations(createItems))
	open, calls := failFirst(5, cfg.Open)
	cfg.Open = open
	var w warnings
	err := Start(context.Background(), cfg, Retry{
		First: time.Millisecond, Max: time.Millisecond, Warn: w.warn, WarnEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("start = %v, want nil", err)
	}
	if *calls != 6 || len(w) != 1 || w[0].attempts != 1 {
		t.Errorf("Open was called %d times and Warn with %v, want 6 calls and one warning, after attempt 1", *calls, w)
	}
}

// A server that accepts the connection and never answers ends the attempt
// at CheckTimeout, and the next attempt reaches the database.
func TestStart_RepeatsAnAttemptASilentServerEnded(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
		}
	}()
	silent, err := pgx.ParseConfig("postgres://u:p@" + listener.Addr().String() + "/db?sslmode=disable")
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	config := pgtest.Database(t)
	cfg := testConfig(config, migrations(createItems))
	cfg.CheckTimeout = 500 * time.Millisecond
	reachable := cfg.Open
	silentOpen := OpenWith(silent, cfg.Fence, nil)
	calls := 0
	cfg.Open = func(ctx context.Context) (*bun.DB, error) {
		calls++
		if calls == 1 {
			return silentOpen(ctx)
		}
		return reachable(ctx)
	}
	var w warnings
	start := time.Now()
	err = Start(context.Background(), cfg, Retry{First: 10 * time.Millisecond, Max: 10 * time.Millisecond, Warn: w.warn})
	if err != nil {
		t.Fatalf("start = %v, want nil", err)
	}
	if took := time.Since(start); len(w) != 1 || took > 3*time.Second {
		t.Errorf("start took %s and warned %v, want about the check's 500ms and one warning", took, w)
	}
	if got := applied(t, config); len(got) != 1 || got[0] != createItems.Name {
		t.Errorf("applied migrations = %q, want [%s]", got, createItems.Name)
	}
}

// An error after the connection check stops the start at the attempt that
// met it.
func TestStart_StopsOnAnErrorAfterTheCheck(t *testing.T) {
	cfg := testConfig(pgtest.Database(t), migrations(createItems))
	open, calls := failFirst(0, cfg.Open)
	cfg.Open = open
	refused := errors.New("refused after the lock")
	cfg.afterLock = func(context.Context, *bun.DB) error { return refused }
	var w warnings
	err := Start(boundedContext(t), cfg, Retry{First: time.Millisecond, Max: time.Millisecond, Warn: w.warn})
	if !errors.Is(err, refused) || *calls != 1 || len(w) != 0 {
		t.Errorf("start = %v after %d calls of Open and warnings %v, want %v after one call and no warning",
			err, *calls, w, refused)
	}
}

// A connection url that does not parse is repeated like an unreachable
// database, and the warning leaves out the url's password.
func TestStart_RepeatsAURLThatDoesNotParse(t *testing.T) {
	config := pgtest.Database(t)
	cfg := testConfig(config, migrations(createItems))
	reachable := cfg.Open
	calls := 0
	cfg.Open = func(ctx context.Context) (*bun.DB, error) {
		calls++
		if calls <= 2 {
			_, err := pgx.ParseConfig("postgres://u:hunter2@db.example:notaport/db")
			return nil, err
		}
		return reachable(ctx)
	}
	var w warnings
	err := Start(boundedContext(t), cfg, Retry{
		First: time.Millisecond, Max: time.Millisecond, Warn: w.warn, WarnEvery: time.Hour,
	})
	if err != nil || calls != 3 {
		t.Fatalf("start = %v after %d calls of Open, want nil after 3", err, calls)
	}
	if len(w) != 1 || w[0].attempts != 1 || !strings.Contains(w[0].err.Error(), "db.example:notaport") ||
		strings.Contains(w[0].err.Error(), "hunter2") {
		t.Errorf("warnings = %v, want one after attempt 1 that names the url without its password", w)
	}
	if got := applied(t, config); len(got) != 1 || got[0] != createItems.Name {
		t.Errorf("applied migrations = %q, want [%s]", got, createItems.Name)
	}
}

// The end of the context ends the wait between two attempts, and the error
// carries the error of the last attempt.
func TestStart_ReturnsWhenTheContextEnds(t *testing.T) {
	cfg := testConfig(pgtest.Database(t), migrations(createItems))
	open, _ := failFirst(1<<30, cfg.Open)
	cfg.Open = open
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var w warnings
	start := time.Now()
	err := Start(ctx, cfg, Retry{First: time.Hour, Max: time.Hour, Warn: w.warn})
	took := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(fmt.Sprint(err), "no database yet, call 1") ||
		took > 2*time.Second {
		t.Errorf("start = %v after %s, want the end of the context and the error of call 1 after about 200ms",
			err, took)
	}
}
