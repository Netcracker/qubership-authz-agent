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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/migrate"

	"authz-agent/components/authz-policy-admin/internal/pgtest"
)

// isPGCancelRequest reports whether b starts with a PostgreSQL wire-protocol
// CancelRequest packet (int32 length 16, int32 request code 80877102).
func isPGCancelRequest(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	return binary.BigEndian.Uint32(b[0:4]) == 16 && binary.BigEndian.Uint32(b[4:8]) == 80877102
}

// dropAfterProxy closes both ends of the TCP connection as soon as the client
// sends a chunk containing call.
func dropAfterProxy(t *testing.T, config *pgx.ConnConfig, call string) (string, uint16) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, client, server)
			mu.Unlock()
			go func() {
				defer func() { _ = server.Close(); _ = client.Close() }()
				buf := make([]byte, 32*1024)
				for {
					n, err := client.Read(buf)
					if err != nil {
						return
					}
					if strings.Contains(string(buf[:n]), call) {
						return
					}
					if _, err := server.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			go func() {
				defer func() { _ = client.Close() }()
				_, _ = io.Copy(client, server)
			}()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", uint16(addr.Port)
}

// deadFlowAfterQueryProxy simulates a single dead TCP flow on a still-reachable
// PostgreSQL server: once a client chunk contains trigger, it forwards that
// chunk to PostgreSQL, then drops the response, Terminate, and FIN on that
// connection (while keeping the upstream socket open and dropping CancelRequest
// packets), while continuing to forward fresh non-CancelRequest connections so
// terminateAbandonedLockHolder can reach PostgreSQL.
func deadFlowAfterQueryProxy(t *testing.T, config *pgx.ConnConfig, trigger string) (string, uint16) {
	return deadFlowAfterQueryProxyTriggered(t, config, trigger, nil)
}

func deadFlowAfterQueryProxyTriggered(t *testing.T, config *pgx.ConnConfig, trigger string, triggerCount *atomic.Int32) (string, uint16) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, client)
			mu.Unlock()
			go func() {
				buf := make([]byte, 32*1024)
				n, err := client.Read(buf)
				if err != nil {
					_ = client.Close()
					return
				}
				if isPGCancelRequest(buf[:n]) {
					_ = client.Close()
					return
				}
				server, err := net.Dial("tcp", target)
				if err != nil {
					_ = client.Close()
					return
				}
				mu.Lock()
				conns = append(conns, server)
				mu.Unlock()
				var deadFlow atomic.Bool
				go func() {
					sbuf := make([]byte, 32*1024)
					for {
						sn, serr := server.Read(sbuf)
						if serr != nil || deadFlow.Load() {
							return
						}
						if _, serr := client.Write(sbuf[:sn]); serr != nil {
							return
						}
					}
				}()
				for {
					triggered := strings.Contains(string(buf[:n]), trigger)
					if _, err := server.Write(buf[:n]); err != nil {
						return
					}
					if triggered {
						if triggerCount != nil {
							triggerCount.Add(1)
						}
						// Drop response, Terminate, and FIN on this flow while
						// keeping upstream server socket open intentionally.
						deadFlow.Store(true)
						return
					}
					n, err = client.Read(buf)
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", uint16(addr.Port)
}

// triggerOnQueryProxy invokes fn before forwarding a client chunk matching call.
func triggerOnQueryProxy(t *testing.T, config *pgx.ConnConfig, call string, fn func()) (string, uint16) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, client, server)
			mu.Unlock()
			go func() {
				defer func() { _ = server.Close() }()
				buf := make([]byte, 32*1024)
				for {
					n, err := client.Read(buf)
					if err != nil {
						return
					}
					if strings.Contains(string(buf[:n]), call) {
						fn()
					}
					if _, err := server.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			go func() {
				defer func() { _ = client.Close() }()
				_, _ = io.Copy(client, server)
			}()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", uint16(addr.Port)
}

// noCancelProxy drops PostgreSQL CancelRequest connections and delays each
// client-to-server chunk by the duration delayFn returns.
func noCancelProxy(t *testing.T, config *pgx.ConnConfig, delayFn func(chunk string) time.Duration) (string, uint16) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, client)
			mu.Unlock()
			go func() {
				buf := make([]byte, 32*1024)
				n, err := client.Read(buf)
				if err != nil {
					_ = client.Close()
					return
				}
				if isPGCancelRequest(buf[:n]) {
					// Silently drop CancelRequest so only server-side timeouts can stop PG.
					_ = client.Close()
					return
				}
				server, err := net.Dial("tcp", target)
				if err != nil {
					_ = client.Close()
					return
				}
				mu.Lock()
				conns = append(conns, server)
				mu.Unlock()
				go func() {
					defer func() { _ = client.Close() }()
					_, _ = io.Copy(client, server)
				}()
				defer func() { _ = server.Close() }()
				for {
					if d := delayFn(string(buf[:n])); d > 0 {
						time.Sleep(d)
					}
					if _, err := server.Write(buf[:n]); err != nil {
						return
					}
					n, err = client.Read(buf)
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", uint16(addr.Port)
}

// abandonedSessionProxyHook simulates a total half-open network partition: it drops
// all CancelRequest connections, and once a client chunk contains trigger it
// stops forwarding in both directions, refuses all subsequent new connections
// (so terminateAbandonedLockHolder cannot reach PostgreSQL either), invokes
// onTrigger if non-nil, and keeps the upstream PostgreSQL TCP socket open until
// the test cleans up.
func abandonedSessionProxyHook(t *testing.T, config *pgx.ConnConfig, trigger string, onTrigger func()) (string, uint16) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var (
		mu                sync.Mutex
		conns             []net.Conn
		globalPartitioned atomic.Bool
	)
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			if globalPartitioned.Load() {
				_ = client.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, client)
			mu.Unlock()
			go func() {
				buf := make([]byte, 32*1024)
				n, err := client.Read(buf)
				if err != nil {
					_ = client.Close()
					return
				}
				if isPGCancelRequest(buf[:n]) || globalPartitioned.Load() {
					_ = client.Close()
					return
				}
				server, err := net.Dial("tcp", target)
				if err != nil {
					_ = client.Close()
					return
				}
				mu.Lock()
				conns = append(conns, server)
				mu.Unlock()
				var partitioned atomic.Bool
				go func() {
					sbuf := make([]byte, 32*1024)
					for {
						sn, serr := server.Read(sbuf)
						if serr != nil || partitioned.Load() {
							return
						}
						if _, serr := client.Write(sbuf[:sn]); serr != nil {
							return
						}
					}
				}()
				for {
					if strings.Contains(string(buf[:n]), trigger) {
						partitioned.Store(true)
						globalPartitioned.Store(true)
						if onTrigger != nil {
							onTrigger()
						}
						// Keep upstream server socket open intentionally!
						return
					}
					if _, err := server.Write(buf[:n]); err != nil {
						return
					}
					n, err = client.Read(buf)
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", uint16(addr.Port)
}

func waitAdvisoryLockFree(t *testing.T, config *pgx.ConnConfig, lockKey int64, timeout time.Duration) {
	t.Helper()
	conn := pgtest.Connect(t, config)
	deadline := time.Now().Add(timeout)
	for {
		var taken bool
		if err := conn.QueryRow(context.Background(), "SELECT pg_try_advisory_lock($1)", lockKey).Scan(&taken); err != nil {
			t.Fatalf("pg_try_advisory_lock(%d): %v", lockKey, err)
		}
		if taken {
			_, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", lockKey)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("advisory lock %d was still held after %s", lockKey, timeout)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func waitBackendGone(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	admin := pgtest.Admin(t)
	deadline := time.Now().Add(timeout)
	for {
		var alive int
		if err := admin.QueryRow(context.Background(),
			"SELECT count(*) FROM pg_stat_activity WHERE pid = $1", pid).Scan(&alive); err != nil {
			t.Fatalf("check pg_stat_activity for pid %d: %v", pid, err)
		}
		if alive == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("PostgreSQL backend %d was still alive after %s", pid, timeout)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestRun_RejectsInvalidConfig(t *testing.T) {
	base := func(openCalls *atomic.Int32) Config {
		return Config{
			Open: func(context.Context) (*bun.DB, error) {
				openCalls.Add(1)
				return nil, errors.New("Open must not be called for invalid config")
			},
			Fence:            &Fence{},
			LockKey:          4242,
			MigrationTimeout: 10 * time.Second,
			TableLockTimeout: 2 * time.Second,
			LockPoll:         50 * time.Millisecond,
			CheckTimeout:     time.Second,
			Migrations:       migrations(createItems),
		}
	}

	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"nil Open", func(c *Config) { c.Open = nil }, "Open must not be nil"},
		{"nil Fence", func(c *Config) { c.Fence = nil }, "Fence must not be nil"},
		{"nil Migrations", func(c *Config) { c.Migrations = nil }, "Migrations must not be nil"},
		{"zero CheckTimeout", func(c *Config) { c.CheckTimeout = 0 }, "CheckTimeout must be positive"},
		{"negative CheckTimeout", func(c *Config) { c.CheckTimeout = -time.Second }, "CheckTimeout must be positive"},
		{"zero LockPoll", func(c *Config) { c.LockPoll = 0 }, "LockPoll must be positive"},
		{"negative LockPoll", func(c *Config) { c.LockPoll = -time.Millisecond }, "LockPoll must be positive"},
		{"sub-ms MigrationTimeout", func(c *Config) { c.MigrationTimeout = 500 * time.Microsecond }, "MigrationTimeout"},
		{"overflow MigrationTimeout", func(c *Config) { c.MigrationTimeout = (math.MaxInt32 + 1) * time.Millisecond }, "MigrationTimeout"},
		{"sub-ms TableLockTimeout", func(c *Config) { c.TableLockTimeout = 500 * time.Microsecond }, "TableLockTimeout"},
		{"overflow TableLockTimeout", func(c *Config) { c.TableLockTimeout = (math.MaxInt32 + 1) * time.Millisecond }, "TableLockTimeout"},
		{"TableLockTimeout equals MigrationTimeout", func(c *Config) { c.TableLockTimeout = c.MigrationTimeout }, "must be shorter than MigrationTimeout"},
		{"TableLockTimeout exceeds MigrationTimeout", func(c *Config) { c.TableLockTimeout = c.MigrationTimeout + time.Second }, "must be shorter than MigrationTimeout"},
		{"sub-ms floor equality", func(c *Config) {
			c.MigrationTimeout = 1800 * time.Microsecond
			c.TableLockTimeout = 1500 * time.Microsecond
		}, "must be shorter than MigrationTimeout"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var openCalls atomic.Int32
			cfg := base(&openCalls)
			tc.mutate(&cfg)
			err := Run(context.Background(), cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Run(invalid %s) = %v, want substring %q", tc.name, err, tc.want)
			}
			if errors.Is(err, ErrUnreachable) || errors.Is(err, ErrSessionLost) {
				t.Errorf("Run(invalid %s) = %v, must not be retryable", tc.name, err)
			}
			if openCalls.Load() != 0 {
				t.Errorf("Open called %d times on invalid config, want 0", openCalls.Load())
			}
		})
	}

	validBoundaries := []struct {
		name             string
		migrationTimeout time.Duration
		tableLockTimeout time.Duration
		wantMigMS        int64
		wantTableMS      int64
	}{
		{"minimum 1ms table lock and 2ms migration", 2 * time.Millisecond, time.Millisecond, 2, 1},
		{"maximum int32 ms migration and MaxInt32-1 table lock", math.MaxInt32 * time.Millisecond, (math.MaxInt32 - 1) * time.Millisecond, math.MaxInt32, math.MaxInt32 - 1},
	}
	for _, tc := range validBoundaries {
		t.Run("valid boundary "+tc.name, func(t *testing.T) {
			var openCalls atomic.Int32
			cfg := base(&openCalls)
			cfg.MigrationTimeout = tc.migrationTimeout
			cfg.TableLockTimeout = tc.tableLockTimeout
			migMS, tableMS, err := validateConfig(cfg)
			if err != nil {
				t.Fatalf("validateConfig(%s) = %v, want nil", tc.name, err)
			}
			if migMS != tc.wantMigMS || tableMS != tc.wantTableMS {
				t.Errorf("validateConfig(%s) = (%d, %d), want (%d, %d)", tc.name, migMS, tableMS, tc.wantMigMS, tc.wantTableMS)
			}
		})
	}
}

func TestRun_StopsAtTableLockTimeoutAndEndsSessionInPG(t *testing.T) {
	t.Run("DDL blocked by ACCESS SHARE stops at TableLockTimeout and exits PG session", func(t *testing.T) {
		config := pgtest.Database(t)
		if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
			t.Fatalf("seed items: %v", err)
		}
		blocker := pgtest.Connect(t, config)
		btx, err := blocker.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin blocker: %v", err)
		}
		defer func() { _ = btx.Rollback(context.Background()) }()
		if _, err := btx.Exec(context.Background(), "LOCK TABLE items IN ACCESS SHARE MODE"); err != nil {
			t.Fatalf("lock items: %v", err)
		}

		var migPID int
		cfg := testConfig(config, migrations(createItems, migrate.Migration{
			Name: "20260101000002_alter_items",
			Up:   inTx("ALTER TABLE items ADD COLUMN extra int"),
		}))
		cfg.MigrationTimeout = 5 * time.Second
		cfg.TableLockTimeout = 200 * time.Millisecond
		cfg.afterLock = func(ctx context.Context, db *bun.DB) (err error) {
			migPID, err = backendPID(ctx, db)
			return err
		}

		start := time.Now()
		err = Run(context.Background(), cfg)
		took := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "20260101000002_alter_items") ||
			!strings.Contains(err.Error(), "200ms") || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
			t.Fatalf("Run = %v after %s, want non-retryable TableLockTimeout error naming migration", err, took)
		}
		if took > 2*time.Second {
			t.Errorf("Run took %s, want about TableLockTimeout 200ms", took)
		}
		waitBackendGone(t, migPID, 2*time.Second)
		waitAdvisoryLockFree(t, config, 4242, 2*time.Second)
	})

	t.Run("frozen ROLLBACK after 55P03 is bounded by CheckTimeout rather than remaining MigrationTimeout", func(t *testing.T) {
		config := pgtest.Database(t)
		if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
			t.Fatalf("seed items: %v", err)
		}
		blocker := pgtest.Connect(t, config)
		btx, err := blocker.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin blocker: %v", err)
		}
		defer func() { _ = btx.Rollback(context.Background()) }()
		if _, err := btx.Exec(context.Background(), "LOCK TABLE items IN ACCESS SHARE MODE"); err != nil {
			t.Fatalf("lock items: %v", err)
		}

		proxied := config.Copy()
		proxied.Host, proxied.Port = lockProxy(t, config, "rollback", frozen)
		cfg := testConfig(proxied, migrations(createItems, migrate.Migration{
			Name: "20260101000002_alter_frozen_rb",
			Up:   inTx("ALTER TABLE items ADD COLUMN extra int"),
		}))
		cfg.MigrationTimeout = 10 * time.Second
		cfg.TableLockTimeout = 150 * time.Millisecond
		cfg.CheckTimeout = 400 * time.Millisecond

		start := time.Now()
		err = Run(context.Background(), cfg)
		took := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "20260101000002_alter_frozen_rb") || errors.Is(err, ErrSessionLost) {
			t.Fatalf("Run = %v after %s, want non-retryable 55P03 error", err, took)
		}
		if took > 3*time.Second {
			t.Errorf("Run took %s, want rollback bounded by CheckTimeout (400ms), not MigrationTimeout (10s)", took)
		}
	})

	t.Run("migrator.Init CREATE TABLE blocked by uncommitted CREATE TABLE bun_migrations", func(t *testing.T) {
		config := pgtest.Database(t)
		blocker := pgtest.Connect(t, config)
		btx, err := blocker.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin blocker: %v", err)
		}
		defer func() { _ = btx.Rollback(context.Background()) }()
		if _, err := btx.Exec(context.Background(), "CREATE TABLE bun_migrations (id int)"); err != nil {
			t.Fatalf("uncommitted CREATE TABLE bun_migrations: %v", err)
		}

		cfg := testConfig(config, migrations(createItems))
		cfg.MigrationTimeout = 5 * time.Second
		cfg.TableLockTimeout = 200 * time.Millisecond
		start := time.Now()
		err = Run(context.Background(), cfg)
		took := time.Since(start)
		if err == nil || !isLockTimeout(err) || !strings.Contains(err.Error(), "migrator init") ||
			!strings.Contains(err.Error(), "advisory lock 4242") || !strings.Contains(err.Error(), "200ms") ||
			errors.Is(err, ErrSessionLost) {
			t.Fatalf("Run = %v after %s, want non-retryable 55P03 TableLockTimeout error naming migrator init, advisory lock 4242, and 200ms", err, took)
		}
		if took >= 2*time.Second {
			t.Errorf("Run(migrator.Init blocked) took %s, want < 2s (TableLockTimeout 200ms, not MigrationTimeout 5s)", took)
		}
		waitAdvisoryLockFree(t, config, 4242, 2*time.Second)
	})

	t.Run("migration-history read blocked by ACCESS EXCLUSIVE on pre-created bun_migrations", func(t *testing.T) {
		config := pgtest.Database(t)
		if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
			t.Fatalf("seed bun_migrations: %v", err)
		}
		blocker := pgtest.Connect(t, config)
		btx, err := blocker.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin blocker: %v", err)
		}
		defer func() { _ = btx.Rollback(context.Background()) }()
		if _, err := btx.Exec(context.Background(), "LOCK TABLE bun_migrations IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatalf("lock bun_migrations: %v", err)
		}

		cfg := testConfig(config, migrations(createItems))
		cfg.MigrationTimeout = 5 * time.Second
		cfg.TableLockTimeout = 200 * time.Millisecond
		err = Run(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "advisory lock 4242") ||
			!strings.Contains(err.Error(), "200ms") || errors.Is(err, ErrSessionLost) {
			t.Fatalf("Run = %v, want non-retryable TableLockTimeout error naming advisory lock 4242", err)
		}
		waitAdvisoryLockFree(t, config, 4242, 2*time.Second)
	})
}

func TestRun_StopsAtCombinedMigrationTimeoutAndEndsSessionInPG(t *testing.T) {
	t.Run("partial lock wait plus slow migration stops at combined bound", func(t *testing.T) {
		config := pgtest.Database(t)
		holder := pgtest.Connect(t, config)
		if _, err := holder.Exec(context.Background(), "SELECT pg_advisory_lock(4242)"); err != nil {
			t.Fatalf("hold lock: %v", err)
		}
		var firstTry atomic.Bool
		unlocked := make(chan struct{})
		proxied := config.Copy()
		proxied.Host, proxied.Port = triggerOnQueryProxy(t, config, "pg_try_advisory_lock", func() {
			if firstTry.CompareAndSwap(false, true) {
				time.AfterFunc(500*time.Millisecond, func() {
					defer close(unlocked)
					_, _ = holder.Exec(context.Background(), "SELECT pg_advisory_unlock(4242)")
				})
			}
		})
		defer func() {
			if firstTry.Load() {
				<-unlocked
			}
		}()

		var migPID int
		var installedStmt time.Duration
		cfg := testConfig(proxied, migrations(migrate.Migration{
			Name: "20260101000001_slow_after_wait",
			Up:   inTx("SELECT pg_sleep(10)"),
		}))
		cfg.MigrationTimeout = 1000 * time.Millisecond
		cfg.TableLockTimeout = 400 * time.Millisecond
		cfg.afterLock = func(ctx context.Context, db *bun.DB) error {
			var err error
			if migPID, err = backendPID(ctx, db); err != nil {
				return err
			}
			var raw string
			if err := db.DB.QueryRowContext(ctx, "SELECT current_setting('statement_timeout')").Scan(&raw); err != nil {
				return err
			}
			installedStmt, err = time.ParseDuration(raw)
			return err
		}

		start := time.Now()
		err := Run(context.Background(), cfg)
		took := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "20260101000001_slow_after_wait") ||
			errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
			t.Fatalf("Run = %v after %s, want non-retryable combined bound error naming migration", err, took)
		}
		if installedStmt == 0 || installedStmt > 550*time.Millisecond {
			t.Errorf("installed statement_timeout after 500ms lock wait = %s, want <= 550ms (must deduct lock wait from 1000ms combined bound)", installedStmt)
		}
		if took > 1300*time.Millisecond {
			t.Errorf("Run took %s, want stop near 1000ms combined bound (separate 1000ms migration budget would take ~1500ms)", took)
		}
		waitBackendGone(t, migPID, 2*time.Second)
		waitAdvisoryLockFree(t, config, 4242, 2*time.Second)
	})

	t.Run("budgetedDriverConn enforces server statement_timeout on raw tx and COMMIT deferred triggers independently of Go ctx", func(t *testing.T) {
		runWrapped := func(t *testing.T, fn func(ctx context.Context, db *bun.DB) error) (time.Duration, error) {
			t.Helper()
			config := pgtest.Database(t)
			fence := &Fence{}
			sqlDB := stdlib.OpenDB(*config, fence.Option())
			t.Cleanup(func() { _ = sqlDB.Close() })
			sqlConn, err := sqlDB.Conn(context.Background())
			if err != nil {
				t.Fatalf("sqlDB.Conn: %v", err)
			}
			t.Cleanup(func() { _ = sqlConn.Close() })
			var elapsed time.Duration
			err = sqlConn.Raw(func(raw any) error {
				stdConn := raw.(*stdlib.Conn)
				pgConn := stdConn.Conn().PgConn()
				// Long Go context (5s) vs short server budget (750ms): proves
				// PostgreSQL's statement_timeout fires with SQLSTATE 57014
				// independently of Go context cancellation.
				goCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				start := time.Now()
				deadline := start.Add(750 * time.Millisecond)
				budgeted := newBudgetedDriverConn(raw, stdConn, pgConn, goCtx, deadline, 750, 2*time.Second)
				if err := budgeted.initSessionBounds(goCtx, 300); err != nil {
					return err
				}
				connDB := bun.NewDB(sql.OpenDB(&singleDriverConnConnector{conn: budgeted}), pgdialect.New())
				Narrow(connDB)
				defer func() { _ = connDB.Close() }()
				err := fn(goCtx, connDB)
				elapsed = time.Since(start)
				if goCtx.Err() != nil {
					t.Errorf("goCtx ended unexpectedly: %v", goCtx.Err())
				}
				return err
			})
			return elapsed, err
		}

		t.Run("second statement on raw sql.Tx hits PG 57014", func(t *testing.T) {
			elapsed, err := runWrapped(t, func(ctx context.Context, db *bun.DB) error {
				tx, err := db.DB.BeginTx(ctx, nil)
				if err != nil {
					return err
				}
				defer func() { _ = tx.Rollback() }()
				if _, err := tx.ExecContext(ctx, "SELECT pg_sleep(0.40)"); err != nil {
					return err
				}
				_, err = tx.ExecContext(ctx, "SELECT pg_sleep(5)")
				return err
			})
			if !isStatementTimeout(err) {
				t.Fatalf("second statement err = %v, want PG 57014 statement timeout", err)
			}
			// Stale 750ms timeout without refresh would take 400ms + 750ms = 1150ms.
			if elapsed >= 980*time.Millisecond {
				t.Errorf("second statement elapsed = %s, want < 980ms (refreshed against 750ms budget)", elapsed)
			}
		})

		t.Run("COMMIT deferred constraint trigger after Go sleep hits PG 57014", func(t *testing.T) {
			elapsed, err := runWrapped(t, func(ctx context.Context, db *bun.DB) error {
				tx, err := db.DB.BeginTx(ctx, nil)
				if err != nil {
					return err
				}
				defer func() { _ = tx.Rollback() }()
				for _, stmt := range []string{
					`CREATE TABLE defer_items (id int PRIMARY KEY)`,
					`CREATE FUNCTION slow_defer_check() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(5); RETURN NEW; END $$`,
					`CREATE CONSTRAINT TRIGGER slow_defer_trg AFTER INSERT ON defer_items DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow_defer_check()`,
					`INSERT INTO defer_items VALUES (1)`,
				} {
					if _, err := tx.ExecContext(ctx, stmt); err != nil {
						return err
					}
				}
				// Burn 420ms in Go with no further SQL calls before Commit().
				time.Sleep(420 * time.Millisecond)
				return tx.Commit()
			})
			if !isStatementTimeout(err) {
				t.Fatalf("deferred COMMIT err = %v, want PG 57014 statement timeout from SET CONSTRAINTS ALL IMMEDIATE", err)
			}
			// Stale 750ms timeout without Commit() refresh would take 420ms + 750ms = 1170ms.
			if elapsed >= 980*time.Millisecond {
				t.Errorf("deferred COMMIT elapsed = %s, want < 980ms (refreshed before Commit against 750ms budget)", elapsed)
			}
		})
	})

	t.Run("unequal refresh latencies with CancelRequest disabled", func(t *testing.T) {
		t.Run("growing 20ms to 350ms", func(t *testing.T) {
			config := pgtest.Database(t)
			var setCalls atomic.Int32
			proxied := config.Copy()
			proxied.Host, proxied.Port = noCancelProxy(t, config, func(chunk string) time.Duration {
				if strings.Contains(chunk, "statement_timeout") {
					if setCalls.Add(1) <= 2 {
						return 20 * time.Millisecond
					}
					return 350 * time.Millisecond
				}
				return 0
			})
			fence := &Fence{}
			sqlDB := stdlib.OpenDB(*proxied, fence.Option())
			t.Cleanup(func() { _ = sqlDB.Close() })
			sqlConn, err := sqlDB.Conn(context.Background())
			if err != nil {
				t.Fatalf("Conn: %v", err)
			}
			t.Cleanup(func() { _ = sqlConn.Close() })
			var elapsed time.Duration
			err = sqlConn.Raw(func(raw any) error {
				stdConn := raw.(*stdlib.Conn)
				pgConn := stdConn.Conn().PgConn()
				goCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				start := time.Now()
				budgeted := newBudgetedDriverConn(raw, stdConn, pgConn, goCtx, start.Add(2500*time.Millisecond), 2500, 2*time.Second)
				if err := budgeted.initSessionBounds(goCtx, 300); err != nil {
					return err
				}
				db := bun.NewDB(sql.OpenDB(&singleDriverConnConnector{conn: budgeted}), pgdialect.New())
				Narrow(db)
				defer func() { _ = db.Close() }()
				// Burn 600ms so initSessionBounds' ~2455ms statement_timeout becomes
				// stale and the subsequent 350ms refresh overshoots on pass 1 (~1835ms
				// remaining ~1505ms), requiring overshoot reconciliation on pass 2.
				time.Sleep(600 * time.Millisecond)
				_, err := db.ExecContext(goCtx, "SELECT pg_sleep(5)")
				elapsed = time.Since(start)
				return err
			})
			if !isStatementTimeout(err) {
				t.Fatalf("growing-latency err = %v, want PG 57014 statement timeout", err)
			}
			if gotCalls := setCalls.Load(); gotCalls < 4 {
				t.Errorf("set_config calls = %d, want >= 4 (2 init + >= 2 overshoot reconciliation)", gotCalls)
			}
			// Without overshoot loop: ~2830ms; without ExecContext refresh: ~3100ms.
			if elapsed >= 2680*time.Millisecond {
				t.Errorf("growing-latency elapsed = %s, want < 2680ms (bounded at 2500ms budget)", elapsed)
			}
		})

		t.Run("shrinking 200ms spike to 1ms reconciles upward", func(t *testing.T) {
			config := pgtest.Database(t)
			var spiked atomic.Bool
			proxied := config.Copy()
			proxied.Host, proxied.Port = noCancelProxy(t, config, func(chunk string) time.Duration {
				if strings.Contains(chunk, "statement_timeout") && spiked.CompareAndSwap(false, true) {
					return 200 * time.Millisecond
				}
				return 0
			})
			fence := &Fence{}
			sqlDB := stdlib.OpenDB(*proxied, fence.Option())
			t.Cleanup(func() { _ = sqlDB.Close() })
			sqlConn, err := sqlDB.Conn(context.Background())
			if err != nil {
				t.Fatalf("Conn: %v", err)
			}
			t.Cleanup(func() { _ = sqlConn.Close() })
			var stmt1OK bool
			var installedBeforeStmt1 time.Duration
			err = sqlConn.Raw(func(raw any) error {
				stdConn := raw.(*stdlib.Conn)
				pgConn := stdConn.Conn().PgConn()
				goCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				// 700ms budget: initial 200ms spike leaves ~500ms; padded target after spike
				// drops to ~250ms, then 1ms follow-up RTT reconciles upward toward ~495ms so
				// a 320ms statement succeeds while a subsequent 5s statement hits PG 57014.
				budgeted := newBudgetedDriverConn(raw, stdConn, pgConn, goCtx, time.Now().Add(700*time.Millisecond), 700, 2*time.Second)
				if err := budgeted.initSessionBounds(goCtx, 300); err != nil {
					return err
				}
				db := bun.NewDB(sql.OpenDB(&singleDriverConnConnector{conn: budgeted}), pgdialect.New())
				Narrow(db)
				defer func() { _ = db.Close() }()
				var rawTimeout string
				if err := db.DB.QueryRowContext(goCtx, "SELECT current_setting('statement_timeout')").Scan(&rawTimeout); err != nil {
					t.Fatalf("read statement_timeout before stmt 1: %v", err)
				}
				var parseErr error
				if installedBeforeStmt1, parseErr = time.ParseDuration(rawTimeout); parseErr != nil {
					t.Fatalf("parse statement_timeout %q: %v", rawTimeout, parseErr)
				}
				if _, err := db.ExecContext(goCtx, "SELECT pg_sleep(0.32)"); err != nil {
					t.Fatalf("in-budget 320ms statement failed prematurely after spike recovery (installed=%s): %v", installedBeforeStmt1, err)
				}
				stmt1OK = true
				_, err := db.ExecContext(goCtx, "SELECT pg_sleep(5)")
				return err
			})
			if !stmt1OK {
				t.Fatal("statement 1 did not succeed before statement 2")
			}
			if installedBeforeStmt1 <= 320*time.Millisecond || installedBeforeStmt1 >= 600*time.Millisecond {
				t.Errorf("installed statement_timeout before stmt 1 = %s, want within (320ms, 600ms)", installedBeforeStmt1)
			}
			if !isStatementTimeout(err) {
				t.Fatalf("shrinking-latency err = %v, want PG 57014 statement timeout from statement 2", err)
			}
		})

		t.Run("one-shot 80ms spike inside 5% of 2000ms budget still reconciles upward", func(t *testing.T) {
			config := pgtest.Database(t)
			var spiked atomic.Bool
			proxied := config.Copy()
			proxied.Host, proxied.Port = noCancelProxy(t, config, func(chunk string) time.Duration {
				if strings.Contains(chunk, "statement_timeout") && spiked.CompareAndSwap(false, true) {
					return 80 * time.Millisecond
				}
				return 0
			})
			fence := &Fence{}
			sqlDB := stdlib.OpenDB(*proxied, fence.Option())
			t.Cleanup(func() { _ = sqlDB.Close() })
			sqlConn, err := sqlDB.Conn(context.Background())
			if err != nil {
				t.Fatalf("Conn: %v", err)
			}
			t.Cleanup(func() { _ = sqlConn.Close() })
			var gotTimeout time.Duration
			if err := sqlConn.Raw(func(raw any) error {
				stdConn := raw.(*stdlib.Conn)
				pgConn := stdConn.Conn().PgConn()
				goCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				budgeted := newBudgetedDriverConn(raw, stdConn, pgConn, goCtx, time.Now().Add(2000*time.Millisecond), 2000, 2*time.Second)
				if err := budgeted.initSessionBounds(goCtx, 300); err != nil {
					return err
				}
				db := bun.NewDB(sql.OpenDB(&singleDriverConnConnector{conn: budgeted}), pgdialect.New())
				Narrow(db)
				defer func() { _ = db.Close() }()
				var rawTimeout string
				if err := db.DB.QueryRowContext(goCtx, "SELECT current_setting('statement_timeout')").Scan(&rawTimeout); err != nil {
					return err
				}
				var parseErr error
				gotTimeout, parseErr = time.ParseDuration(rawTimeout)
				return parseErr
			}); err != nil {
				t.Fatalf("raw: %v", err)
			}
			// 80ms spike leaves ~1920ms; old 5% undershootTol (~96ms) accepted ~1840ms,
			// whereas exact single-step upward recovery installs ~1915ms (>= 1885ms).
			if gotTimeout < 1885*time.Millisecond {
				t.Errorf("statement_timeout after 80ms spike on 2000ms budget = %s, want >= 1885ms (no 5%% undershoot)", gotTimeout)
			}
		})

		t.Run("alternating 60ms and 2ms RTT jitter terminates without oscillating", func(t *testing.T) {
			config := pgtest.Database(t)
			var setCalls atomic.Int32
			proxied := config.Copy()
			proxied.Host, proxied.Port = noCancelProxy(t, config, func(chunk string) time.Duration {
				if strings.Contains(chunk, "statement_timeout") {
					if setCalls.Add(1)%2 == 1 {
						return 60 * time.Millisecond
					}
					return 2 * time.Millisecond
				}
				return 0
			})
			fence := &Fence{}
			sqlDB := stdlib.OpenDB(*proxied, fence.Option())
			t.Cleanup(func() { _ = sqlDB.Close() })
			sqlConn, err := sqlDB.Conn(context.Background())
			if err != nil {
				t.Fatalf("Conn: %v", err)
			}
			t.Cleanup(func() { _ = sqlConn.Close() })
			if err := sqlConn.Raw(func(raw any) error {
				stdConn := raw.(*stdlib.Conn)
				pgConn := stdConn.Conn().PgConn()
				goCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				budgeted := newBudgetedDriverConn(raw, stdConn, pgConn, goCtx, time.Now().Add(2000*time.Millisecond), 2000, 2*time.Second)
				if err := budgeted.initSessionBounds(goCtx, 300); err != nil {
					return err
				}
				db := bun.NewDB(sql.OpenDB(&singleDriverConnConnector{conn: budgeted}), pgdialect.New())
				Narrow(db)
				defer func() { _ = db.Close() }()
				_, err := db.ExecContext(goCtx, "SELECT 1")
				return err
			}); err != nil {
				t.Fatalf("alternating RTT jitter failed: %v (setCalls=%d)", err, setCalls.Load())
			}
			if got := setCalls.Load(); got > 8 {
				t.Errorf("set_config calls under alternating 60ms/2ms RTT = %d, want <= 8 (must not oscillate)", got)
			}
		})
	})

	t.Run("extended query protocol enforced against simple_protocol URL and per-call options", func(t *testing.T) {
		config := pgtest.Database(t)
		rawURL := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable&default_query_exec_mode=simple_protocol",
			config.User, config.Password, config.Host, config.Port, config.Database)
		simpleCfg, err := pgx.ParseConfig(rawURL)
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		if simpleCfg.DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
			t.Fatalf("parsed DefaultQueryExecMode = %v, want simple_protocol", simpleCfg.DefaultQueryExecMode)
		}

		// Multi-statement 0-arg ExecContext, parameterized ExecContext, and QueryContext
		// must all fail with 42601 even with default_query_exec_mode=simple_protocol in URL.
		for _, tc := range []struct {
			name string
			up   migrationFunc
		}{
			{
				name: "0-arg ExecContext",
				up:   inTx("SELECT 1; SELECT 2"),
			},
			{
				name: "parameterized ExecContext via stdlib DefaultQueryExecMode",
				up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					_, err := migrator.DB().DB.ExecContext(ctx, "SELECT $1::int; SELECT 2", 1)
					return err
				},
			},
			{
				name: "QueryContext via stdlib DefaultQueryExecMode",
				up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					rows, err := migrator.DB().DB.QueryContext(ctx, "SELECT 1; SELECT 2")
					if err == nil {
						_ = rows.Close()
					}
					return err
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := testConfig(simpleCfg, migrations(migrate.Migration{
					Name: "20260101000001_multi",
					Up:   tc.up,
				}))
				err := Run(context.Background(), cfg)
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "42601" {
					t.Fatalf("%s err = %v, want SQLSTATE 42601", tc.name, err)
				}
			})
		}

		// Per-call pgx.QueryExecMode and pgx.QueryRewriter are rejected by CheckNamedValue.
		for _, opt := range []any{
			pgx.QueryExecModeSimpleProtocol,
			pgx.NamedArgs{"x": 1},
		} {
			cfg2 := testConfig(config, migrations(migrate.Migration{
				Name: "20260101000001_opt",
				Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					_, err := migrator.DB().DB.ExecContext(ctx, "SELECT 1", opt)
					return err
				},
			}))
			err := Run(context.Background(), cfg2)
			if err == nil || !strings.Contains(err.Error(), "per-call pgx query option") || errors.Is(err, ErrSessionLost) {
				t.Errorf("per-call option %T err = %v, want non-retryable CheckNamedValue rejection", opt, err)
			}
		}
	})

	t.Run("current_setting confirms server GUCs and healthy in-budget work does not trigger idle timeout", func(t *testing.T) {
		config := pgtest.Database(t)
		var lock1, stmt1, idle1, idleTx1, stmt2, idle2 string
		cfg := testConfig(config, migrations(createItems))
		cfg.MigrationTimeout = 2 * time.Second
		cfg.TableLockTimeout = 450 * time.Millisecond
		cfg.afterLock = func(ctx context.Context, db *bun.DB) error {
			if err := db.DB.QueryRowContext(ctx,
				"SELECT current_setting('lock_timeout'), current_setting('statement_timeout'), "+
					"current_setting('idle_session_timeout'), current_setting('idle_in_transaction_session_timeout')",
			).Scan(&lock1, &stmt1, &idle1, &idleTx1); err != nil {
				return err
			}
			time.Sleep(400 * time.Millisecond)
			return db.DB.QueryRowContext(ctx,
				"SELECT current_setting('statement_timeout'), current_setting('idle_session_timeout')",
			).Scan(&stmt2, &idle2)
		}
		if err := Run(context.Background(), cfg); err != nil {
			t.Fatalf("Run = %v, want nil", err)
		}
		if lock1 != "450ms" {
			t.Errorf("lock_timeout = %q, want 450ms", lock1)
		}
		dStmt1, err1 := time.ParseDuration(stmt1)
		dStmt2, err2 := time.ParseDuration(stmt2)
		dIdle1, err3 := time.ParseDuration(idle1)
		dIdle2, err4 := time.ParseDuration(idle2)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil ||
			stmt1 == "0" || idle1 == "0" || idleTx1 == "0" ||
			dStmt2 >= dStmt1 || dIdle2 >= dIdle1 {
			t.Errorf("unexpected GUCs: stmt1=%q idle1=%q idleTx1=%q stmt2=%q idle2=%q",
				stmt1, idle1, idleTx1, stmt2, idle2)
		}
	})

	t.Run("non-ISO database DateStyle still decodes bun_migrations.migrated_at on restart", func(t *testing.T) {
		config := pgtest.Database(t)
		if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
			t.Fatalf("initial Run: %v", err)
		}
		if _, err := pgtest.Admin(t).Exec(context.Background(),
			"ALTER DATABASE "+config.Database+" SET DateStyle = 'SQL, DMY'"); err != nil {
			t.Fatalf("ALTER DATABASE DateStyle: %v", err)
		}
		// Restarting on a seeded database with DateStyle='SQL, DMY' and applying
		// a second migration must succeed cleanly under QueryExecModeExec.
		second := migrate.Migration{
			Name: "20260101000002_items_extra",
			Up:   inTx("ALTER TABLE items ADD COLUMN extra int"),
		}
		if err := Run(context.Background(), testConfig(config, migrations(createItems, second))); err != nil {
			t.Fatalf("restart Run on DateStyle='SQL, DMY' DB = %v, want nil", err)
		}
		if got := applied(t, config); len(got) != 2 {
			t.Errorf("applied = %q, want 2 migrations", got)
		}
	})

	t.Run("abandoned sessions behind half-open proxy are reaped by PostgreSQL idle timeouts", func(t *testing.T) {
		t.Run("dead single TCP flow after long statement terminates idle-in-tx backend at deadline via pg_terminate_backend", func(t *testing.T) {
			config := pgtest.Database(t)
			if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
				t.Fatalf("seed items: %v", err)
			}
			proxied := config.Copy()
			proxied.Host, proxied.Port = deadFlowAfterQueryProxy(t, config, "pg_sleep(0.75)")
			cfg := testConfig(proxied, migrations(createItems, migrate.Migration{
				Name: "20260101000002_dead_flow_tx",
				Up:   inTx("LOCK TABLE items IN ACCESS EXCLUSIVE MODE", "SELECT pg_sleep(0.75)"),
			}))
			cfg.MigrationTimeout = 1000 * time.Millisecond
			cfg.TableLockTimeout = 300 * time.Millisecond
			cfg.CheckTimeout = 250 * time.Millisecond

			start := time.Now()
			err := Run(context.Background(), cfg)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
				t.Fatalf("Run(dead flow) = %v, want non-retryable R10 stop", err)
			}
			// Both advisory lock and items table lock must be free well before
			// idle_in_transaction_session_timeout (~750ms + 1000ms = 1750ms).
			waitAdvisoryLockFree(t, config, 4242, 300*time.Millisecond)
			verifyConn := pgtest.Connect(t, config)
			vtx, err := verifyConn.Begin(context.Background())
			if err != nil {
				t.Fatalf("begin verify tx: %v", err)
			}
			defer func() { _ = vtx.Rollback(context.Background()) }()
			if _, err := vtx.Exec(context.Background(), "SET LOCAL lock_timeout = '200ms'"); err != nil {
				t.Fatalf("set verify lock_timeout: %v", err)
			}
			if _, err := vtx.Exec(context.Background(), "LOCK TABLE items IN ACCESS EXCLUSIVE MODE"); err != nil {
				t.Fatalf("items table lock still held after dead-flow Run returned (elapsed=%s): %v", time.Since(start), err)
			}
			if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
				t.Errorf("locks freed after %s, want < 1500ms (before idle_in_transaction_session_timeout ~1750ms)", elapsed)
			}
		})

		t.Run("terminateAbandonedLockHolder leaves bystanders untouched on database, backend_start, postmaster_start, and objsubid mismatches", func(t *testing.T) {
			config := pgtest.Database(t)
			otherDB := pgtest.Database(t)

			const readOnlyIdentitySQL = "SELECT current_database(), pg_encoding_to_char(encoding), " +
				"(SELECT to_char(backend_start AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM pg_stat_activity WHERE pid = pg_backend_pid()), " +
				"to_char(pg_postmaster_start_time() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') " +
				"FROM pg_database WHERE datname = current_database()"
			queryIdentity := func(t *testing.T, c *pgx.Conn, cfg *pgx.ConnConfig) backendIdentity {
				t.Helper()
				var dbName, enc, bStart, pmStart string
				if err := c.QueryRow(context.Background(), readOnlyIdentitySQL).Scan(&dbName, &enc, &bStart, &pmStart); err != nil {
					t.Fatalf("readOnlyIdentitySQL: %v", err)
				}
				return backendIdentity{
					pid:                c.PgConn().PID(),
					backendStartUTC:    bStart,
					postmasterStartUTC: pmStart,
					dialNetwork:        "tcp",
					dialAddr:           net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))),
				}
			}
			assertAlive := func(t *testing.T, label string, c *pgx.Conn) {
				t.Helper()
				var one int
				if err := c.QueryRow(context.Background(), "SELECT 1").Scan(&one); err != nil || one != 1 {
					t.Errorf("bystander (%s) SELECT 1 = (%d, %v), want (1, nil)", label, one, err)
				}
			}

			// 1. Bystander holding the SAME LockKey=4242 on a DIFFERENT database in the same cluster.
			termCtx, cancelTerm := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelTerm()
			otherConn := pgtest.Connect(t, otherDB)
			if _, err := otherConn.Exec(context.Background(), "SELECT pg_advisory_lock(4242)"); err != nil {
				t.Fatalf("otherDB advisory lock: %v", err)
			}
			otherID := queryIdentity(t, otherConn, otherDB)
			terminateAbandonedLockHolder(termCtx, nil, config, otherID, 4242)
			assertAlive(t, "different database", otherConn)

			// 2. Bystander holding the SAME LockKey=4242 on the SAME database with mismatched backend_start or postmaster_start_time.
			sameConn := pgtest.Connect(t, config)
			if _, err := sameConn.Exec(context.Background(), "SELECT pg_advisory_lock(4242)"); err != nil {
				t.Fatalf("sameDB advisory lock: %v", err)
			}
			sameID := queryIdentity(t, sameConn, config)
			wrongBackendStart := sameID
			wrongBackendStart.backendStartUTC = "2000-01-01T00:00:00.000000Z"
			terminateAbandonedLockHolder(termCtx, nil, config, wrongBackendStart, 4242)
			assertAlive(t, "mismatched backend_start", sameConn)

			wrongPostmaster := sameID
			wrongPostmaster.postmasterStartUTC = "2000-01-01T00:00:00.000000Z"
			terminateAbandonedLockHolder(termCtx, nil, config, wrongPostmaster, 4242)
			assertAlive(t, "mismatched postmaster_start_time", sameConn)

			// Guard checks: deadline-less ctx, nil config, zero pid, empty dialAddr.
			terminateAbandonedLockHolder(context.Background(), nil, config, sameID, 4242)
			terminateAbandonedLockHolder(termCtx, nil, nil, sameID, 4242)
			zeroPID := sameID
			zeroPID.pid = 0
			terminateAbandonedLockHolder(termCtx, nil, config, zeroPID, 4242)
			emptyAddr := sameID
			emptyAddr.dialAddr = ""
			terminateAbandonedLockHolder(termCtx, nil, config, emptyAddr, 4242)
			assertAlive(t, "guard checks", sameConn)

			// 3. Bystander holding a 2-int32 advisory lock (objsubid=2) on the same database.
			twoKeyConn := pgtest.Connect(t, config)
			if _, err := twoKeyConn.Exec(context.Background(), "SELECT pg_advisory_lock(0, 4242)"); err != nil {
				t.Fatalf("bystander 2-key lock: %v", err)
			}
			twoKeyID := queryIdentity(t, twoKeyConn, config)
			terminateAbandonedLockHolder(termCtx, nil, config, twoKeyID, 4242)
			assertAlive(t, "objsubid=2 two-key lock", twoKeyConn)
		})

		t.Run("re-resolving LookupFunc and altered TimeZone/DateStyle still terminate only pinned server", func(t *testing.T) {
			config := pgtest.Database(t)
			if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
				t.Fatalf("seed items: %v", err)
			}
			// Set non-UTC TimeZone and non-ISO DateStyle at the database level BEFORE
			// Run so checkEncoding captures backend identity under non-default settings.
			admin := pgtest.Admin(t)
			if _, err := admin.Exec(context.Background(),
				"ALTER DATABASE "+config.Database+" SET TimeZone = 'America/New_York'"); err != nil {
				t.Fatalf("ALTER DATABASE TimeZone: %v", err)
			}
			if _, err := admin.Exec(context.Background(),
				"ALTER DATABASE "+config.Database+" SET DateStyle = 'SQL, DMY'"); err != nil {
				t.Fatalf("ALTER DATABASE DateStyle: %v", err)
			}
			var deadFlowTriggered atomic.Int32
			proxyHost, proxyPort := deadFlowAfterQueryProxyTriggered(t, config, "pg_sleep(0.75)", &deadFlowTriggered)
			proxyAddr := net.JoinHostPort(proxyHost, strconv.Itoa(int(proxyPort)))

			decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("decoy listen: %v", err)
			}
			t.Cleanup(func() { _ = decoyLn.Close() })
			var decoyDials atomic.Int32
			go func() {
				for {
					c, err := decoyLn.Accept()
					if err != nil {
						return
					}
					decoyDials.Add(1)
					_ = c.Close()
				}
			}()

			var lookups atomic.Int32
			proxied := config.Copy()
			proxied.Host = "migrator.example.test"
			proxied.Port = proxyPort
			proxied.LookupFunc = func(_ context.Context, _ string) ([]string, error) {
				if lookups.Add(1) == 1 {
					return []string{proxyAddr}, nil
				}
				return []string{decoyLn.Addr().String()}, nil
			}

			cfg := testConfig(proxied, migrations(createItems, migrate.Migration{
				Name: "20260101000002_dead_flow_dns_tz",
				Up:   inTx("SELECT pg_sleep(0.75)"),
			}))
			cfg.MigrationTimeout = 1000 * time.Millisecond
			cfg.TableLockTimeout = 300 * time.Millisecond
			cfg.CheckTimeout = 300 * time.Millisecond

			start := time.Now()
			err = Run(context.Background(), cfg)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) ||
				!strings.Contains(err.Error(), "20260101000002_dead_flow_dns_tz") ||
				!strings.Contains(err.Error(), "exceeded combined lock-wait and migration bound") {
				t.Fatalf("Run(re-resolving DNS) = %v, want non-retryable R10 combined-bound error naming migration", err)
			}
			if deadFlowTriggered.Load() < 1 {
				t.Fatal("proxy never intercepted pg_sleep(0.75) dead flow")
			}
			if got := decoyDials.Load(); got != 0 {
				t.Errorf("decoy listener received %d dials, want 0 (must dial pinned server only)", got)
			}
			waitAdvisoryLockFree(t, config, 4242, 300*time.Millisecond)
			if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
				t.Errorf("lock freed after %s, want < 1500ms via pinned termination", elapsed)
			}
		})

		t.Run("Open discarding a sibling pool under the same Fence preserves pinned connection cleanup metadata", func(t *testing.T) {
			config := pgtest.Database(t)
			if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
				t.Fatalf("seed items: %v", err)
			}
			var deadFlowTriggered atomic.Int32
			proxyAHost, proxyAPort := deadFlowAfterQueryProxyTriggered(t, config, "pg_sleep(0.75)", &deadFlowTriggered)
			cfgA := config.Copy()
			cfgA.Host, cfgA.Port = proxyAHost, proxyAPort

			// Proxy B forwards to PG for the discarded sibling pool, then counts any
			// unexpected cleanup dials after Open returns pool A.
			lnB, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen B: %v", err)
			}
			t.Cleanup(func() { _ = lnB.Close() })
			var openFinished atomic.Bool
			var proxyBDialsAfterOpen atomic.Int32
			targetPG := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
			go func() {
				for {
					c, err := lnB.Accept()
					if err != nil {
						return
					}
					if openFinished.Load() {
						proxyBDialsAfterOpen.Add(1)
						_ = c.Close()
						continue
					}
					s, err := net.Dial("tcp", targetPG)
					if err != nil {
						_ = c.Close()
						continue
					}
					go func() { defer func() { _ = s.Close() }(); _, _ = io.Copy(s, c) }()
					go func() { defer func() { _ = c.Close() }(); _, _ = io.Copy(c, s) }()
				}
			}()
			cfgB := config.Copy()
			cfgB.Host = "127.0.0.1"
			cfgB.Port = uint16(lnB.Addr().(*net.TCPAddr).Port)

			fence := &Fence{}
			cfg := Config{
				Open: func(ctx context.Context) (*bun.DB, error) {
					// Open and ping pool A FIRST, then open and discard pool B under
					// the same Fence, and return already-connected pool A.
					poolA, err := OpenWith(cfgA, fence, nil)(ctx)
					if err != nil {
						return nil, err
					}
					Narrow(poolA)
					if err := poolA.PingContext(ctx); err != nil {
						_ = poolA.Close()
						return nil, err
					}
					poolB, err := OpenWith(cfgB, fence, nil)(ctx)
					if err != nil {
						_ = poolA.Close()
						return nil, err
					}
					_ = poolB.PingContext(ctx)
					_ = poolB.Close()
					openFinished.Store(true)
					return poolA, nil
				},
				Fence:            fence,
				LockKey:          4242,
				MigrationTimeout: 1000 * time.Millisecond,
				TableLockTimeout: 300 * time.Millisecond,
				LockPoll:         50 * time.Millisecond,
				CheckTimeout:     300 * time.Millisecond,
				Migrations: migrations(createItems, migrate.Migration{
					Name: "20260101000002_sibling_pool_cleanup",
					Up:   inTx("SELECT pg_sleep(0.75)"),
				}),
			}

			start := time.Now()
			err = Run(context.Background(), cfg)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) ||
				!strings.Contains(err.Error(), "20260101000002_sibling_pool_cleanup") {
				t.Fatalf("Run(sibling pool) = %v, want non-retryable R10 stop naming migration", err)
			}
			if deadFlowTriggered.Load() < 1 {
				t.Fatal("proxy A never intercepted pg_sleep(0.75)")
			}
			if got := proxyBDialsAfterOpen.Load(); got != 0 {
				t.Errorf("discarded proxy B received %d cleanup dials, want 0", got)
			}
			waitAdvisoryLockFree(t, config, 4242, 300*time.Millisecond)
			if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
				t.Errorf("lock freed after %s, want < 1500ms via pool A cleanup metadata", elapsed)
			}
		})

		t.Run("shared-endpoint TLS fallback selects winning fallback TLSConfig over rejected primary", func(t *testing.T) {
			config := pgtest.Database(t)
			if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
				t.Fatalf("seed items: %v", err)
			}
			ca1Pool, _ := makeTestTLSCAAndServerCert(t, net.ParseIP("127.0.0.1"))
			ca2Pool, serverCert2 := makeTestTLSCAAndServerCert(t, net.ParseIP("127.0.0.1"))

			tlsProxyHost, tlsProxyPort := tlsDeadFlowAfterQueryProxy(t, config, &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{serverCert2},
			}, "pg_sleep(0.75)")
			sharedAddr := net.JoinHostPort(tlsProxyHost, strconv.Itoa(int(tlsProxyPort)))

			// Primary ("primary.example.test") and fallback ("fallback.example.test")
			// both resolve to the EXACT same IP:port (sharedAddr); primary trusts CA #1
			// (rejected by proxy's CA #2 cert) and fallback trusts CA #2 (succeeds).
			sharedCfg := config.Copy()
			sharedCfg.Host = "primary.example.test"
			sharedCfg.Port = tlsProxyPort
			sharedCfg.LookupFunc = func(context.Context, string) ([]string, error) {
				return []string{sharedAddr}, nil
			}
			sharedCfg.TLSConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    ca1Pool,
				ServerName: "127.0.0.1",
			}
			sharedCfg.Fallbacks = []*pgconn.FallbackConfig{
				{
					Host: "fallback.example.test",
					Port: tlsProxyPort,
					TLSConfig: &tls.Config{
						MinVersion: tls.VersionTLS12,
						RootCAs:    ca2Pool,
						ServerName: "127.0.0.1",
					},
				},
			}

			cfg := testConfig(sharedCfg, migrations(createItems, migrate.Migration{
				Name: "20260101000002_shared_endpoint_tls",
				Up:   inTx("SELECT pg_sleep(0.75)"),
			}))
			cfg.MigrationTimeout = 1000 * time.Millisecond
			cfg.TableLockTimeout = 300 * time.Millisecond
			cfg.CheckTimeout = 300 * time.Millisecond

			start := time.Now()
			err := Run(context.Background(), cfg)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) ||
				!strings.Contains(err.Error(), "20260101000002_shared_endpoint_tls") {
				t.Fatalf("Run(shared-endpoint TLS fallback) = %v, want non-retryable R10 stop naming migration", err)
			}
			waitAdvisoryLockFree(t, config, 4242, 300*time.Millisecond)
			if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
				t.Errorf("shared-endpoint TLS lock freed after %s, want < 1500ms via fallback CA #2", elapsed)
			}

			// Unit test: failed first lookup + successful second lookup on a shared
			// hostname maps the single candidate to Fallbacks[0] (fallbackIdx == 0).
			metaCfg, err := pgx.ParseConfig("postgres://u:p@same.example.test:5432/db?sslmode=disable")
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			metaCfg.Fallbacks = []*pgconn.FallbackConfig{{Host: "same.example.test", Port: 5432}}
			meta := newPinnedConnMeta(metaCfg, nil)
			meta.recordHostLookup("same.example.test", nil)                   // primary lookup failed
			meta.recordHostLookup("same.example.test", []string{"127.0.0.1"}) // fallback lookup succeeded
			fbIdx, hasFB := meta.nextDialCandidate(context.Background())
			if !hasFB || fbIdx != 0 {
				t.Errorf("nextDialCandidate after failed primary lookup = (%d, %v), want (0, true)", fbIdx, hasFB)
			}
		})

		t.Run("Fence.Option clones RuntimeParams without mutating caller ConnConfig or racing concurrent dials", func(t *testing.T) {
			config := pgtest.Database(t)
			origAppName := config.RuntimeParams["application_name"]
			if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if _, leaked := config.RuntimeParams["DateStyle"]; leaked {
				t.Errorf("caller config.RuntimeParams mutated with DateStyle: %v", config.RuntimeParams)
			}
			if _, leaked := config.RuntimeParams["idle_session_timeout"]; leaked {
				t.Errorf("caller config.RuntimeParams mutated with idle_session_timeout: %v", config.RuntimeParams)
			}
			if got := config.RuntimeParams["application_name"]; got != origAppName {
				t.Errorf("caller application_name = %q, want %q", got, origAppName)
			}

			// Concurrent dials sharing one ConnConfig and Fence.Option under -race.
			fence := &Fence{}
			fence.beginAttempt(5000)
			pool := stdlib.OpenDB(*config, fence.Option())
			pool.SetMaxOpenConns(8)
			pool.SetMaxIdleConns(0)
			t.Cleanup(func() { _ = pool.Close() })
			var wg sync.WaitGroup
			errCh := make(chan error, 8)
			for range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					c, err := pool.Conn(context.Background())
					if err != nil {
						errCh <- err
						return
					}
					errCh <- c.PingContext(context.Background())
					_ = c.Close()
				}()
			}
			wg.Wait()
			close(errCh)
			for err := range errCh {
				if err != nil {
					t.Errorf("concurrent dial PingContext error = %v", err)
				}
			}
			if _, leaked := config.RuntimeParams["idle_session_timeout"]; leaked {
				t.Errorf("caller config.RuntimeParams leaked after concurrent dials: %v", config.RuntimeParams)
			}
		})

		t.Run("async CancelRequest after ValidateConnect transport failure does not shift TLS candidate ordinals", func(t *testing.T) {
			runAsyncCancelCase := func(t *testing.T, viaRun bool) {
				t.Helper()
				config := pgtest.Database(t)
				if viaRun {
					if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
						t.Fatalf("seed items: %v", err)
					}
				}
				ca1Pool, _ := makeTestTLSCAAndServerCert(t, net.ParseIP("127.0.0.1"))
				ca2Pool, serverCert2 := makeTestTLSCAAndServerCert(t, net.ParseIP("127.0.0.1"))
				tlsProxyHost, tlsProxyPort := tlsDeadFlowAfterQueryProxy(t, config, &tls.Config{
					MinVersion:   tls.VersionTLS12,
					Certificates: []tls.Certificate{serverCert2},
				}, "pg_sleep(0.75)")
				tlsSharedAddr := net.JoinHostPort(tlsProxyHost, strconv.Itoa(int(tlsProxyPort)))

				// Candidate 0 proxy drops the connection on ValidateConnect's probe query
				// (triggering pgx asyncClose -> CancelRequest in a background goroutine)
				// and counts CancelRequest dials.
				cand0Ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen cand0: %v", err)
				}
				var cand0Mu sync.Mutex
				var cand0Conns []net.Conn
				t.Cleanup(func() {
					_ = cand0Ln.Close()
					cand0Mu.Lock()
					defer cand0Mu.Unlock()
					for _, c := range cand0Conns {
						_ = c.Close()
					}
				})
				targetPG := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
				go func() {
					for {
						c, err := cand0Ln.Accept()
						if err != nil {
							return
						}
						cand0Mu.Lock()
						cand0Conns = append(cand0Conns, c)
						cand0Mu.Unlock()
						go func() {
							buf := make([]byte, 32*1024)
							n, err := c.Read(buf)
							if err != nil {
								_ = c.Close()
								return
							}
							if isPGCancelRequest(buf[:n]) {
								_ = c.Close()
								return
							}
							s, err := net.Dial("tcp", targetPG)
							if err != nil {
								_ = c.Close()
								return
							}
							cand0Mu.Lock()
							cand0Conns = append(cand0Conns, s)
							cand0Mu.Unlock()
							go func() { defer func() { _ = c.Close() }(); _, _ = io.Copy(c, s) }()
							defer func() { _ = s.Close(); _ = c.Close() }()
							for {
								if strings.Contains(string(buf[:n]), "validate_drop_probe") {
									return
								}
								if _, err := s.Write(buf[:n]); err != nil {
									return
								}
								n, err = c.Read(buf)
								if err != nil {
									return
								}
							}
						}()
					}
				}()
				cand0Addr := cand0Ln.Addr().String()

				// Synchronize via cand0's conn wrapper so asyncClose's CancelRequest dial
				// enters wrapDialFunc -> meta.nextDialCandidate() STRICTLY AFTER
				// ValidateConnect returns (after defer meta.setInValidateConnect(false)
				// runs, triggered from pgconn.go:573 pgConn.conn.Close()) and STRICTLY
				// BEFORE connectPreferred dials candidate 1.
				afterValidateClosed := make(chan struct{})
				asyncCancelDialed := make(chan struct{})
				var afterValidateOnce sync.Once
				var cancelDialOnce sync.Once
				baseDial := (&net.Dialer{}).DialContext

				multiCfg := config.Copy()
				multiCfg.Host = "cand0.example.test"
				multiCfg.Port = uint16(cand0Ln.Addr().(*net.TCPAddr).Port)
				multiCfg.TLSConfig = nil
				multiCfg.LookupFunc = func(_ context.Context, host string) ([]string, error) {
					if host == "cand0.example.test" {
						return []string{cand0Addr}, nil
					}
					return []string{tlsSharedAddr}, nil
				}
				var cand0Dialed atomic.Bool
				multiCfg.DialFunc = func(dCtx context.Context, network, addr string) (net.Conn, error) {
					if addr == cand0Addr {
						if cand0Dialed.CompareAndSwap(false, true) {
							nc, err := baseDial(dCtx, network, addr)
							if err != nil {
								return nil, err
							}
							return &delayCancelRemoteAddrConn{
								Conn:                nc,
								afterValidateClosed: afterValidateClosed,
								asyncCancelDialed:   asyncCancelDialed,
								signalAfterValidate: func() { afterValidateOnce.Do(func() { close(afterValidateClosed) }) },
							}, nil
						}
						cancelDialOnce.Do(func() { close(asyncCancelDialed) })
						return baseDial(dCtx, network, addr)
					}
					return baseDial(dCtx, network, addr)
				}
				var validatedCount atomic.Int32
				multiCfg.ValidateConnect = func(vCtx context.Context, pgConn *pgconn.PgConn) error {
					if validatedCount.Add(1) == 1 {
						// Drop transport inside ValidateConnect so pgx triggers asyncClose -> CancelRequest.
						_, err := pgConn.Exec(vCtx, "SELECT 'validate_drop_probe'").ReadAll()
						if err == nil {
							return errors.New("expected transport error on validate_drop_probe")
						}
						return err
					}
					return nil
				}
				multiCfg.Fallbacks = []*pgconn.FallbackConfig{
					{
						Host: "tls-bad.example.test",
						Port: tlsProxyPort,
						TLSConfig: &tls.Config{
							MinVersion: tls.VersionTLS12,
							RootCAs:    ca1Pool,
							ServerName: "127.0.0.1",
						},
					},
					{
						Host: "tls-good.example.test",
						Port: tlsProxyPort,
						TLSConfig: &tls.Config{
							MinVersion: tls.VersionTLS12,
							RootCAs:    ca2Pool,
							ServerName: "127.0.0.1",
						},
					},
				}

				if viaRun {
					cfg := testConfig(multiCfg, migrations(createItems, migrate.Migration{
						Name: "20260101000002_async_cancel_tls",
						Up:   inTx("SELECT pg_sleep(0.75)"),
					}))
					cfg.MigrationTimeout = 1000 * time.Millisecond
					cfg.TableLockTimeout = 300 * time.Millisecond
					cfg.CheckTimeout = 300 * time.Millisecond

					start := time.Now()
					err := Run(context.Background(), cfg)
					if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) ||
						!strings.Contains(err.Error(), "20260101000002_async_cancel_tls") {
						t.Fatalf("Run(async CancelRequest + TLS fallback) = %v, want non-retryable R10 stop", err)
					}
					select {
					case <-asyncCancelDialed:
					default:
						t.Fatal("async CancelRequest dial was never observed after ValidateConnect returned")
					}
					waitAdvisoryLockFree(t, config, 4242, 300*time.Millisecond)
					if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
						t.Errorf("lock freed after %s, want < 1500ms via Fallbacks[1] CA #2", elapsed)
					}
					return
				}

				// Standalone OpenDB path (beforeToken == nil -> exercises isPGCancelRequestCaller).
				fence := &Fence{}
				sqlDB := stdlib.OpenDB(*multiCfg, fence.Option())
				t.Cleanup(func() { _ = sqlDB.Close() })
				sqlConn, err := sqlDB.Conn(context.Background())
				if err != nil {
					t.Fatalf("standalone Conn: %v", err)
				}
				t.Cleanup(func() { _ = sqlConn.Close() })
				select {
				case <-asyncCancelDialed:
				default:
					t.Fatal("async CancelRequest dial was never observed after ValidateConnect returned")
				}
				if err := sqlConn.Raw(func(raw any) error {
					pgConn := raw.(*stdlib.Conn).Conn().PgConn()
					meta, ok := pgConn.CustomData()[pinnedConnMetaKey].(*pinnedConnMeta)
					if !ok || meta == nil {
						return errors.New("missing pinnedConnMeta in CustomData")
					}
					_, fbIdx, hasFB, _ := meta.snapshot()
					if !hasFB || fbIdx != 1 {
						return fmt.Errorf("fallbackIdx = (%d, %v), want (1, true) for Fallbacks[1]", fbIdx, hasFB)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}

			t.Run("via Run (connectDialCtxKey token)", func(t *testing.T) {
				runAsyncCancelCase(t, true)
			})
			t.Run("via standalone OpenDB (isPGCancelRequestCaller fallback)", func(t *testing.T) {
				runAsyncCancelCase(t, false)
			})
		})

		t.Run("blocking AfterNetConnect on termination conn is force-closed at CheckTimeout without extra post-deadline grace", func(t *testing.T) {
			config := pgtest.Database(t)
			hookEntered := make(chan struct{})
			readReturned := make(chan error, 1)
			termCfg := config.Copy()
			termCfg.AfterNetConnect = func(_ context.Context, _ *pgconn.Config, nc net.Conn) (net.Conn, error) {
				close(hookEntered)
				buf := make([]byte, 1)
				_, err := nc.Read(buf)
				readReturned <- err
				return nc, err
			}
			id := backendIdentity{
				pid:                12345,
				backendStartUTC:    "2026-01-01T00:00:00.000000Z",
				postmasterStartUTC: "2026-01-01T00:00:00.000000Z",
				dialNetwork:        "tcp",
				dialAddr:           net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port))),
			}
			start := time.Now()
			waitCleanup(nil, nil, termCfg, id, 4242, 200*time.Millisecond, true)
			took := time.Since(start)
			if took > 500*time.Millisecond {
				t.Errorf("waitCleanup with blocking AfterNetConnect took %s, want ~200ms", took)
			}
			select {
			case <-hookEntered:
			default:
				t.Fatal("AfterNetConnect hook was never called")
			}
			select {
			case rerr := <-readReturned:
				if rerr == nil {
					t.Error("AfterNetConnect nc.Read returned nil, want closed-socket error")
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatal("AfterNetConnect nc.Read did not unblock after waitCleanup force-closed termScope")
			}

			// Hook ignoring socket closure for 1s: waitCleanup must return right at
			// 200ms cleanupDeadline (< 280ms), not 200ms + 100ms.
			releaseHook := make(chan struct{})
			t.Cleanup(func() { close(releaseHook) })
			stuckCfg := config.Copy()
			stuckCfg.AfterNetConnect = func(_ context.Context, _ *pgconn.Config, nc net.Conn) (net.Conn, error) {
				select {
				case <-releaseHook:
				case <-time.After(time.Second):
				}
				return nc, errors.New("stuck hook")
			}
			start2 := time.Now()
			waitCleanup(nil, nil, stuckCfg, id, 4242, 200*time.Millisecond, true)
			if took2 := time.Since(start2); took2 >= 280*time.Millisecond {
				t.Errorf("waitCleanup with stuck hook took %s, want < 280ms (strict 200ms deadline, no +100ms grace)", took2)
			}
		})

		t.Run("waitCleanup force-closes tracked raw sockets before closing wrapped pgConn.Conn", func(t *testing.T) {
			config := pgtest.Database(t)
			proxied := config.Copy()
			proxied.Host, proxied.Port = lockProxy(t, config, "pg_advisory_unlock", frozen)
			var wrappedChecked atomic.Int32
			proxied.AfterNetConnect = func(_ context.Context, _ *pgconn.Config, nc net.Conn) (net.Conn, error) {
				// Use THIS exact connection's own rawClosedCh (never a CancelRequest
				// or terminateAbandonedLockHolder socket's channel!).
				tc, ok := nc.(*trackedNetConn)
				if !ok {
					return nil, fmt.Errorf("expected *trackedNetConn, got %T", nc)
				}
				ncc, ok := tc.Conn.(*notifyCloseConn)
				if !ok {
					return nil, fmt.Errorf("expected *notifyCloseConn, got %T", tc.Conn)
				}
				wrappedChecked.Add(1)
				return &closeOrderCheckConn{Conn: nc, rawClosedCh: ncc.closedCh}, nil
			}
			// Wrap DialFunc so each dialed socket gets its own independent closedCh.
			baseDial := (&net.Dialer{}).DialContext
			proxied.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
				nc, err := baseDial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return newNotifyCloseConn(nc), nil
			}

			cfg := testConfig(proxied, migrations(createItems))
			cfg.CheckTimeout = 250 * time.Millisecond
			start := time.Now()
			err := Run(context.Background(), cfg)
			took := time.Since(start)
			if !errors.Is(err, ErrSessionLost) {
				t.Fatalf("Run = %v, want ErrSessionLost", err)
			}
			if wrappedChecked.Load() < 1 {
				t.Fatal("AfterNetConnect closeOrderCheckConn was never installed")
			}
			if took > 1500*time.Millisecond {
				t.Errorf("Run took %s, want prompt return (tracked raw socket closed before wrapper Close)", took)
			}
		})

		t.Run("pre-encoding abandonment is reaped by StartupMessage idle_session_timeout", func(t *testing.T) {
			config := pgtest.Database(t)
			admin := pgtest.Admin(t)
			var preEncPID atomic.Int32
			proxied := config.Copy()
			proxied.Host, proxied.Port = abandonedSessionProxyHook(t, config, "pg_encoding_to_char", func() {
				var pid int32
				if err := admin.QueryRow(context.Background(),
					"SELECT pid FROM pg_stat_activity WHERE datname = $1 AND application_name = $2 AND pid <> pg_backend_pid() LIMIT 1",
					config.Database, config.RuntimeParams["application_name"],
				).Scan(&pid); err == nil {
					preEncPID.Store(pid)
				}
			})
			cfg := testConfig(proxied, migrations(createItems))
			cfg.MigrationTimeout = 10 * time.Second
			cfg.TableLockTimeout = 2 * time.Second
			cfg.CheckTimeout = 350 * time.Millisecond

			err := Run(context.Background(), cfg)
			if !errors.Is(err, ErrUnreachable) {
				t.Fatalf("Run(pre-encoding abandonment) = %v, want ErrUnreachable", err)
			}
			pid := int(preEncPID.Load())
			if pid == 0 {
				t.Fatal("failed to capture migrator backend PID before pg_encoding_to_char partition")
			}
			// encodingSQL never reached PostgreSQL; only StartupMessage RuntimeParams
			// idle_session_timeout (~350ms) can reap the backend.
			waitBackendGone(t, pid, 2*time.Second)
		})

		t.Run("pre-lock abandonment before first pg_try_advisory_lock is reaped by initial idle_session_timeout", func(t *testing.T) {
			config := pgtest.Database(t)
			admin := pgtest.Admin(t)
			var preLockPID atomic.Int32
			proxied := config.Copy()
			proxied.Host, proxied.Port = abandonedSessionProxyHook(t, config, "pg_try_advisory_lock", func() {
				var pid int32
				if err := admin.QueryRow(context.Background(),
					"SELECT pid FROM pg_stat_activity WHERE datname = $1 AND application_name = $2 AND pid <> pg_backend_pid() LIMIT 1",
					config.Database, config.RuntimeParams["application_name"],
				).Scan(&pid); err == nil {
					preLockPID.Store(pid)
				}
			})
			cfg := testConfig(proxied, migrations(createItems))
			cfg.MigrationTimeout = 10 * time.Second
			cfg.TableLockTimeout = 2 * time.Second
			cfg.CheckTimeout = 350 * time.Millisecond

			err := Run(context.Background(), cfg)
			if !errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
				t.Fatalf("Run(pre-lock abandonment) = %v, want ErrSessionLost", err)
			}
			pid := int(preLockPID.Load())
			if pid == 0 {
				t.Fatal("failed to capture migrator backend PID before pg_try_advisory_lock partition")
			}
			// Upstream TCP stayed open and CancelRequest was dropped; only initial
			// idle_session_timeout (~350ms) can reap the pre-lock backend.
			waitBackendGone(t, pid, 2*time.Second)
		})

		t.Run("multi-host IP-literal TLS fallback pins fallback TLSConfig and host", func(t *testing.T) {
			config := pgtest.Database(t)
			if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
				t.Fatalf("seed items: %v", err)
			}
			ca1Pool, _ := makeTestTLSCAAndServerCert(t, net.ParseIP("10.0.0.1"))
			ca2Pool, serverCert2 := makeTestTLSCAAndServerCert(t, net.ParseIP("127.0.0.1"))

			tlsProxyHost, tlsProxyPort := tlsDeadFlowAfterQueryProxy(t, config, &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{serverCert2},
			}, "pg_sleep(0.75)")

			// Primary listener refuses initial connect (closed port) then a decoy
			// listener is bound on a fallback check via LookupFunc/primary toggle.
			decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("decoy listen: %v", err)
			}
			t.Cleanup(func() { _ = decoyLn.Close() })
			var lockAcquired atomic.Bool
			var decoyDialsAfterLock atomic.Int32
			go func() {
				for {
					c, err := decoyLn.Accept()
					if err != nil {
						return
					}
					if lockAcquired.Load() {
						decoyDialsAfterLock.Add(1)
					}
					_ = c.Close()
				}
			}()
			decoyPort := uint16(decoyLn.Addr().(*net.TCPAddr).Port)

			// Multi-host config: primary points to decoy with CA #1 (IP-literal
			// ServerName 10.0.0.1), fallback points to tlsProxy with CA #2
			// (IP-literal ServerName 127.0.0.1, where Go strips IP from SNI).
			multiCfg := config.Copy()
			multiCfg.Host = "127.0.0.1"
			multiCfg.Port = decoyPort
			multiCfg.TLSConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    ca1Pool,
				ServerName: "10.0.0.1",
			}
			multiCfg.Fallbacks = []*pgconn.FallbackConfig{
				{
					Host: tlsProxyHost,
					Port: tlsProxyPort,
					TLSConfig: &tls.Config{
						MinVersion: tls.VersionTLS12,
						RootCAs:    ca2Pool,
						ServerName: "127.0.0.1",
					},
				},
			}

			cfg := testConfig(multiCfg, migrations(createItems, migrate.Migration{
				Name: "20260101000002_tls_fallback_dead_flow",
				Up:   inTx("SELECT pg_sleep(0.75)"),
			}))
			cfg.MigrationTimeout = 1000 * time.Millisecond
			cfg.TableLockTimeout = 300 * time.Millisecond
			cfg.CheckTimeout = 300 * time.Millisecond
			cfg.afterLock = func(context.Context, *bun.DB) error {
				lockAcquired.Store(true)
				return nil
			}

			start := time.Now()
			err = Run(context.Background(), cfg)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
				t.Fatalf("Run(TLS fallback dead flow) = %v, want non-retryable R10 stop", err)
			}
			if got := decoyDialsAfterLock.Load(); got != 0 {
				t.Errorf("primary decoy received %d dials after lock, want 0", got)
			}
			waitAdvisoryLockFree(t, config, 4242, 300*time.Millisecond)
			if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
				t.Errorf("TLS fallback lock freed after %s, want < 1500ms via fallback TLSConfig", elapsed)
			}

			// Direct unit check for sslmode=allow (primary TLSConfig == nil,
			// fallback TLSConfig != nil on same host): must select fallback TLSConfig.
			allowCfg, err := pgx.ParseConfig("postgres://u:p@127.0.0.1:5432/db?sslmode=allow")
			if err != nil {
				t.Fatalf("ParseConfig(sslmode=allow): %v", err)
			}
			gotTLS := selectPinnedTLSConfig(allowCfg, backendIdentity{
				dialNetwork:   "tcp",
				dialAddr:      "127.0.0.1:5432",
				usedTLS:       true,
				resolvedHosts: map[string][]string{"127.0.0.1": {"127.0.0.1"}},
			})
			if gotTLS == nil {
				t.Error("selectPinnedTLSConfig(sslmode=allow, usedTLS=true) = nil, want fallback TLSConfig")
			}
		})

		t.Run("stalled pg_terminate_backend socket is force-closed within CheckTimeout before Run returns", func(t *testing.T) {
			config := pgtest.Database(t)
			if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
				t.Fatalf("seed items: %v", err)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			var mu sync.Mutex
			var conns []net.Conn
			t.Cleanup(func() {
				_ = listener.Close()
				mu.Lock()
				defer mu.Unlock()
				for _, c := range conns {
					_ = c.Close()
				}
			})
			target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
			admin := pgtest.Admin(t)
			var migPID atomic.Int32
			var termPID atomic.Int32
			var termSeen atomic.Int32
			termSockEOF := make(chan struct{})
			var termEOFOnce sync.Once
			go func() {
				for {
					client, err := listener.Accept()
					if err != nil {
						return
					}
					mu.Lock()
					conns = append(conns, client)
					mu.Unlock()
					go func() {
						buf := make([]byte, 32*1024)
						n, err := client.Read(buf)
						if err != nil {
							_ = client.Close()
							return
						}
						if isPGCancelRequest(buf[:n]) {
							// Stall cancel sockets too so only termScope.forceClose() frees them.
							_, _ = io.Copy(io.Discard, client)
							return
						}
						server, err := net.Dial("tcp", target)
						if err != nil {
							_ = client.Close()
							return
						}
						mu.Lock()
						conns = append(conns, server)
						mu.Unlock()
						var deadFlow atomic.Bool
						go func() {
							sbuf := make([]byte, 32*1024)
							for {
								sn, serr := server.Read(sbuf)
								if serr != nil || deadFlow.Load() {
									return
								}
								if _, serr := client.Write(sbuf[:sn]); serr != nil {
									return
								}
							}
						}()
						for {
							chunk := string(buf[:n])
							if strings.Contains(chunk, "pg_terminate_backend") {
								termSeen.Add(1)
								deadFlow.Store(true)
								// Capture the termination backend PID while keeping the
								// upstream server socket open intentionally!
								var tpid int32
								if err := admin.QueryRow(context.Background(),
									"SELECT pid FROM pg_stat_activity WHERE datname = $1 AND application_name = $2 AND pid <> pg_backend_pid() AND pid <> $3 LIMIT 1",
									config.Database, config.RuntimeParams["application_name"], migPID.Load(),
								).Scan(&tpid); err == nil {
									termPID.Store(tpid)
								}
								// Freeze pg_terminate_backend until client force-closes socket.
								_, _ = io.Copy(io.Discard, client)
								termEOFOnce.Do(func() { close(termSockEOF) })
								return
							}
							triggered := strings.Contains(chunk, "pg_sleep(0.75)")
							if _, err := server.Write(buf[:n]); err != nil {
								return
							}
							if triggered {
								deadFlow.Store(true)
								return
							}
							n, err = client.Read(buf)
							if err != nil {
								return
							}
						}
					}()
				}
			}()
			proxied := config.Copy()
			proxied.Host = "127.0.0.1"
			proxied.Port = uint16(listener.Addr().(*net.TCPAddr).Port)
			cfg := testConfig(proxied, migrations(createItems, migrate.Migration{
				Name: "20260101000002_stalled_term_sock",
				Up:   inTx("SELECT pg_sleep(0.75)"),
			}))
			cfg.MigrationTimeout = 600 * time.Millisecond
			cfg.TableLockTimeout = 200 * time.Millisecond
			cfg.CheckTimeout = 250 * time.Millisecond
			cfg.afterLock = func(ctx context.Context, db *bun.DB) error {
				pid, err := backendPID(ctx, db)
				if err == nil {
					migPID.Store(int32(pid))
				}
				return err
			}

			start := time.Now()
			err = Run(context.Background(), cfg)
			took := time.Since(start)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
				t.Fatalf("Run(stalled pg_terminate_backend) = %v after %s, want non-retryable R10 stop", err, took)
			}
			if took > 2*time.Second {
				t.Errorf("Run took %s, want bounded by MigrationTimeout (600ms) + CheckTimeout (250ms)", took)
			}
			if termSeen.Load() < 1 {
				t.Fatal("proxy never observed pg_terminate_backend query")
			}
			select {
			case <-termSockEOF:
			case <-time.After(200 * time.Millisecond):
				t.Fatal("stalled pg_terminate_backend socket was not closed before Run returned")
			}
			tpid := int(termPID.Load())
			if tpid == 0 {
				t.Fatal("failed to capture termination backend PID")
			}
			// Upstream TCP socket stayed open until t.Cleanup; only the termination
			// connection's startup idle_session_timeout can reap termPID.
			waitBackendGone(t, tpid, 2*time.Second)
		})

		t.Run("post-waitForLock abandonment reaped by idle_session_timeout", func(t *testing.T) {
			config := pgtest.Database(t)
			probeConn := pgtest.Connect(t, config)
			freedAfterCh := make(chan time.Duration, 1)
			var probeOnce sync.Once
			proxied := config.Copy()
			proxied.Host, proxied.Port = abandonedSessionProxyHook(t, config, "lock_timeout", func() {
				probeOnce.Do(func() {
					partitionAt := time.Now()
					go func() {
						deadline := partitionAt.Add(3 * time.Second)
						for {
							var taken bool
							if err := probeConn.QueryRow(context.Background(), "SELECT pg_try_advisory_lock($1)", int64(4242)).Scan(&taken); err == nil && taken {
								_, _ = probeConn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", int64(4242))
								freedAfterCh <- time.Since(partitionAt)
								return
							}
							if time.Now().After(deadline) {
								freedAfterCh <- time.Since(partitionAt)
								return
							}
							time.Sleep(25 * time.Millisecond)
						}
					}()
				})
			})
			cfg := testConfig(proxied, migrations(createItems))
			cfg.MigrationTimeout = 600 * time.Millisecond
			cfg.TableLockTimeout = 200 * time.Millisecond
			// CheckTimeout=2500ms >> MigrationTimeout=600ms so startup idle_session_timeout
			// cannot mask waitForLock's 600ms residual idle_session_timeout.
			cfg.CheckTimeout = 2500 * time.Millisecond

			err := Run(context.Background(), cfg)
			if err == nil || errors.Is(err, ErrSessionLost) {
				t.Fatalf("Run = %v, want non-retryable R10 stop", err)
			}
			freedAfter := <-freedAfterCh
			if freedAfter >= 1500*time.Millisecond {
				t.Errorf("advisory lock 4242 freed %s after partition, want < 1500ms (waitForLock 600ms, not startup CheckTimeout 2500ms)", freedAfter)
			}
		})

		t.Run("aborted-transaction abandonment keeps pre-BEGIN idle_in_transaction_session_timeout", func(t *testing.T) {
			config := pgtest.Database(t)
			var (
				rollbackDropped atomic.Int32
				abortAtMu       sync.Mutex
				abortAt         time.Time
			)
			proxied := config.Copy()
			proxied.Host, proxied.Port = abandonedSessionProxyHook(t, config, "rollback", func() {
				rollbackDropped.Add(1)
				abortAtMu.Lock()
				if abortAt.IsZero() {
					abortAt = time.Now()
				}
				abortAtMu.Unlock()
			})
			cfg := testConfig(proxied, migrations(migrate.Migration{
				Name: "20260101000001_abort_abandon",
				Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					// Sleep 900ms first so pre-BEGIN idle_in_transaction_session_timeout
					// is refreshed strictly below initial MigrationTimeout (1600ms -> ~700ms).
					time.Sleep(900 * time.Millisecond)
					return migrator.DB().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
						_, err := tx.ExecContext(ctx, "SELECT * FROM no_such_table_for_abort")
						return err
					})
				},
			}))
			cfg.MigrationTimeout = 1600 * time.Millisecond
			cfg.TableLockTimeout = 400 * time.Millisecond
			cfg.CheckTimeout = 250 * time.Millisecond

			err := Run(context.Background(), cfg)
			if err == nil || !strings.Contains(err.Error(), "no_such_table_for_abort") {
				t.Fatalf("Run = %v, want error naming no_such_table_for_abort", err)
			}
			if rollbackDropped.Load() < 1 {
				t.Fatal("proxy never intercepted rollback packet")
			}
			// Must reap well before stale initial 1600ms timeout (~700ms residual).
			waitAdvisoryLockFree(t, config, 4242, 1150*time.Millisecond)
			abortAtMu.Lock()
			sinceAbort := time.Since(abortAt)
			abortAtMu.Unlock()
			if sinceAbort >= 1200*time.Millisecond {
				t.Errorf("advisory lock freed %s after abort, want < 1200ms (residual ~700ms, not stale 1600ms)", sinceAbort)
			}
		})
	})

	t.Run("dialScope cancels blocked DialFunc, closes late sockets, and Fence.reset isolates retries", func(t *testing.T) {
		t.Run("blocked DialFunc aborts on forceClose", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fence := &Fence{}
				scope1 := fence.currentScope()
				opt := fence.Option()

				dialStarted := make(chan struct{})
				dialUnblocked := make(chan error, 1)
				pgCfg1, err := pgx.ParseConfig("postgres://u:p@127.0.0.1:1/db?sslmode=disable")
				if err != nil {
					t.Fatalf("ParseConfig: %v", err)
				}
				pgCfg1.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(dialStarted)
					<-ctx.Done()
					return nil, ctx.Err()
				}
				db1 := stdlib.OpenDB(*pgCfg1, opt)
				defer func() { _ = db1.Close() }()
				go func() {
					dialUnblocked <- db1.PingContext(context.Background())
				}()
				synctest.Wait()
				select {
				case <-dialStarted:
				default:
					t.Fatal("blocked DialFunc was never invoked")
				}
				scope1.forceClose()
				synctest.Wait()
				select {
				case err := <-dialUnblocked:
					if err == nil {
						t.Error("PingContext after scope1.forceClose() = nil, want error")
					}
				default:
					t.Fatal("blocked DialFunc did not abort on scope1.forceClose()")
				}
			})
		})

		t.Run("late socket returned after forceClose is closed and rejected", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fence := &Fence{}
				scope2 := fence.currentScope()
				opt := fence.Option()

				c1, c2 := net.Pipe()
				defer func() { _ = c1.Close(); _ = c2.Close() }()
				var dialInvoked atomic.Bool
				pgCfg2, err := pgx.ParseConfig("postgres://u:p@127.0.0.1:1/db?sslmode=disable")
				if err != nil {
					t.Fatalf("ParseConfig: %v", err)
				}
				pgCfg2.DialFunc = func(context.Context, string, string) (net.Conn, error) {
					dialInvoked.Store(true)
					scope2.forceClose()
					return c1, nil
				}
				db2 := stdlib.OpenDB(*pgCfg2, opt)
				defer func() { _ = db2.Close() }()
				if err := db2.PingContext(context.Background()); !errors.Is(err, net.ErrClosed) {
					t.Errorf("PingContext with late socket after forceClose = %v, want net.ErrClosed", err)
				}
				if !dialInvoked.Load() {
					t.Fatal("late-socket DialFunc was never invoked")
				}
				if _, werr := c1.Write([]byte("x")); !errors.Is(werr, io.ErrClosedPipe) {
					t.Errorf("late socket Write = %v, want closed pipe", werr)
				}
			})
		})

		t.Run("Fence.reset allows retry on live PostgreSQL", func(t *testing.T) {
			fence := &Fence{}
			fence.currentScope().forceClose()
			fence.reset()
			liveCfg := pgtest.Database(t)
			db3 := stdlib.OpenDB(*liveCfg, fence.Option())
			t.Cleanup(func() { _ = db3.Close() })
			if err := db3.PingContext(context.Background()); err != nil {
				t.Errorf("PingContext after Fence.reset() = %v, want nil", err)
			}
		})
	})

	t.Run("stalled cancel-ack socket is force-closed at CheckTimeout and Fence.reset retries cleanly", func(t *testing.T) {
		config := pgtest.Database(t)
		// Proxy stalls on the first CancelRequest connection (keeps socket open
		// without closing, stalling PgConn.CancelRequest up to CheckTimeout) and
		// freezes pg_advisory_unlock so Run triggers cleanup.
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		var (
			mu    sync.Mutex
			conns []net.Conn
		)
		t.Cleanup(func() {
			_ = listener.Close()
			mu.Lock()
			defer mu.Unlock()
			for _, c := range conns {
				_ = c.Close()
			}
		})
		target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
		var cancelSeen atomic.Int32
		cancelClosed := make(chan struct{})
		var cancelClosedOnce sync.Once
		go func() {
			for {
				client, err := listener.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				conns = append(conns, client)
				mu.Unlock()
				go func() {
					buf := make([]byte, 32*1024)
					n, err := client.Read(buf)
					if err != nil {
						return
					}
					if isPGCancelRequest(buf[:n]) {
						cancelSeen.Add(1)
						// Stall indefinitely until client force-closes this socket.
						_, _ = io.Copy(io.Discard, client)
						cancelClosedOnce.Do(func() { close(cancelClosed) })
						return
					}
					server, err := net.Dial("tcp", target)
					if err != nil {
						_ = client.Close()
						return
					}
					mu.Lock()
					conns = append(conns, server)
					mu.Unlock()
					var stopped atomic.Bool
					go forwardToClient(server, client, &stopped)
					defer func() { _ = server.Close() }()
					for {
						if strings.Contains(string(buf[:n]), "pg_advisory_unlock") {
							stopped.Store(true)
						}
						if !stopped.Load() {
							if _, err := server.Write(buf[:n]); err != nil {
								return
							}
						}
						n, err = client.Read(buf)
						if err != nil {
							return
						}
					}
				}()
			}
		}()
		proxied := config.Copy()
		proxied.Host = "127.0.0.1"
		proxied.Port = uint16(listener.Addr().(*net.TCPAddr).Port)

		fence := &Fence{}
		cfg := Config{
			Open:             OpenWith(proxied, fence, clientDefaults),
			Fence:            fence,
			LockKey:          4242,
			MigrationTimeout: 10 * time.Second,
			TableLockTimeout: 2 * time.Second,
			LockPoll:         50 * time.Millisecond,
			CheckTimeout:     350 * time.Millisecond,
			Migrations:       migrations(createItems),
		}
		start := time.Now()
		err = Run(context.Background(), cfg)
		took := time.Since(start)
		if !errors.Is(err, ErrSessionLost) || took > 3*time.Second {
			t.Fatalf("Run = %v after %s, want ErrSessionLost bounded by CheckTimeout", err, took)
		}
		if cancelSeen.Load() < 1 {
			t.Fatal("proxy never observed a CancelRequest socket")
		}
		select {
		case <-cancelClosed:
		case <-time.After(200 * time.Millisecond):
			t.Fatal("stalled CancelRequest socket did not receive EOF before Run returned")
		}
		fence.reset()
		cfg.Open = OpenWith(config, fence, clientDefaults)
		if err := Run(context.Background(), cfg); err != nil {
			t.Fatalf("retry Run after Fence.reset() = %v, want nil", err)
		}
	})

	t.Run("failed Open validation with pgConn == nil force-closes tracked dials", func(t *testing.T) {
		silent := silentServer(t)
		fence := &Fence{}
		var openErr error
		cfg := Config{
			Open: func(ctx context.Context) (*bun.DB, error) {
				db := stdlib.OpenDB(*silent, fence.Option())
				t.Cleanup(func() { _ = db.Close() })
				// Simulates pgdbaas PingContext hanging inside Open until checkCtx expires.
				openErr = db.PingContext(ctx)
				return nil, openErr
			},
			Fence:            fence,
			LockKey:          4242,
			MigrationTimeout: 2 * time.Second,
			TableLockTimeout: 500 * time.Millisecond,
			LockPoll:         50 * time.Millisecond,
			CheckTimeout:     250 * time.Millisecond,
			Migrations:       migrations(createItems),
		}
		scope := fence.currentScope()
		err := Run(context.Background(), cfg)
		if !errors.Is(err, ErrUnreachable) {
			t.Fatalf("Run = %v, want ErrUnreachable", err)
		}
		if !scope.isForceClosed() {
			t.Error("attempt dialScope was not force-closed after failed Open with pgConn == nil")
		}
	})

	t.Run("remainingMillis helpers, errMigrationBudgetExceeded, and leaked sql.Conn close barrier", func(t *testing.T) {
		if _, ok := remainingMillisFloor(-time.Millisecond, 1000); ok {
			t.Error("remainingMillisFloor(-1ms) ok = true, want false")
		}
		if _, ok := remainingMillisFloor(999*time.Microsecond, 1000); ok {
			t.Error("remainingMillisFloor(999us) ok = true, want false")
		}
		if ms, ok := remainingMillisFloor(time.Millisecond, 1000); !ok || ms != 1 {
			t.Errorf("remainingMillisFloor(1ms) = (%d, %v), want (1, true)", ms, ok)
		}
		if ms, ok := remainingMillisFloor(1500*time.Microsecond, 1000); !ok || ms != 1 {
			t.Errorf("remainingMillisFloor(1.5ms) = (%d, %v), want (1, true)", ms, ok)
		}
		if ms, ok := remainingMillisFloor(5*time.Second, 1000); !ok || ms != 1000 {
			t.Errorf("remainingMillisFloor(5s, 1000) = (%d, %v), want (1000, true)", ms, ok)
		}
		if _, ok := remainingMillisCeil(-time.Millisecond, 1000); ok {
			t.Error("remainingMillisCeil(-1ms) ok = true, want false")
		}
		if _, ok := remainingMillisCeil(0, 1000); ok {
			t.Error("remainingMillisCeil(0) ok = true, want false")
		}
		if ms, ok := remainingMillisCeil(time.Nanosecond, 1000); !ok || ms != 1 {
			t.Errorf("remainingMillisCeil(1ns) = (%d, %v), want (1, true)", ms, ok)
		}
		if ms, ok := remainingMillisCeil(time.Millisecond, 1000); !ok || ms != 1 {
			t.Errorf("remainingMillisCeil(1ms) = (%d, %v), want (1, true)", ms, ok)
		}
		if ms, ok := remainingMillisCeil(1500*time.Microsecond, 1000); !ok || ms != 2 {
			t.Errorf("remainingMillisCeil(1.5ms) = (%d, %v), want (2, true)", ms, ok)
		}
		if ms, ok := remainingMillisCeil(5*time.Second, 1000); !ok || ms != 1000 {
			t.Errorf("remainingMillisCeil(5s, 1000) = (%d, %v), want (1000, true)", ms, ok)
		}

		// Sub-millisecond residual budget with still-live budgetCtx returns errMigrationBudgetExceeded.
		budgeted := newBudgetedDriverConn(nil, nil, nil, context.Background(), time.Now().Add(200*time.Microsecond), 1000, time.Second)
		if err := budgeted.refreshBudgetTimeouts(context.Background()); !errors.Is(err, errMigrationBudgetExceeded) {
			t.Errorf("refreshBudgetTimeouts(200us left) = %v, want errMigrationBudgetExceeded", err)
		}

		// Leaked *sql.Conn inside migration Up does not deadlock Run's closeMigratorDB barrier.
		config := pgtest.Database(t)
		var leaked *sql.Conn
		t.Cleanup(func() {
			if leaked != nil {
				_ = leaked.Close()
			}
		})
		cfg := testConfig(config, migrations(migrate.Migration{
			Name: "20260101000001_leak_conn",
			Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
				c, err := migrator.DB().DB.Conn(ctx)
				if err != nil {
					return err
				}
				leaked = c
				return errors.New("boom with leaked sql.Conn")
			},
		}))
		cfg.CheckTimeout = 200 * time.Millisecond
		start := time.Now()
		err := Run(context.Background(), cfg)
		took := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "boom with leaked sql.Conn") || took > 2*time.Second {
			t.Fatalf("Run with leaked sql.Conn = %v after %s, want bounded return around 200ms", err, took)
		}
	})

	t.Run("cooperative Go loop expiry inside RunInTx stops cleanly under race detector", func(t *testing.T) {
		config := pgtest.Database(t)
		cfg := testConfig(config, migrations(migrate.Migration{
			Name: "20260101000001_coop_loop",
			Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
				return migrator.DB().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
					if _, err := tx.ExecContext(ctx, "CREATE TABLE coop_items (id int)"); err != nil {
						return err
					}
					for {
						if err := ctx.Err(); err != nil {
							return err
						}
						time.Sleep(5 * time.Millisecond)
					}
				})
			},
		}))
		cfg.MigrationTimeout = 250 * time.Millisecond
		cfg.TableLockTimeout = 100 * time.Millisecond
		err := Run(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "20260101000001_coop_loop") ||
			errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
			t.Fatalf("Run(coop loop) = %v, want non-retryable R10 error naming migration", err)
		}
		if tableExists(t, config, "coop_items") {
			t.Error("coop_items exists after cooperative rollback, want transaction rolled back")
		}
	})
}

func TestRun_SessionLossAndNegativeControls(t *testing.T) {
	t.Run("real PG 25P03 idle_in_transaction_session_timeout wraps ErrSessionLost", func(t *testing.T) {
		config := pgtest.Database(t)
		cfg := testConfig(config, migrations(migrate.Migration{
			Name: "20260101000001_idle_tx",
			Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
				return migrator.DB().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
					if _, err := tx.ExecContext(ctx, "SET LOCAL idle_in_transaction_session_timeout = '80ms'"); err != nil {
						return err
					}
					time.Sleep(250 * time.Millisecond)
					_, err := tx.ExecContext(ctx, "SELECT 1")
					return err
				})
			},
		}))
		err := Run(context.Background(), cfg)
		if !errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
			t.Fatalf("Run(25P03) = %v, want ErrSessionLost", err)
		}
	})

	t.Run("real PG 57P05 idle_session_timeout wraps ErrSessionLost", func(t *testing.T) {
		config := pgtest.Database(t)
		cfg := testConfig(config, migrations(migrate.Migration{
			Name: "20260101000001_idle_sess",
			Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
				if _, err := migrator.DB().ExecContext(ctx, "SET idle_session_timeout = '80ms'"); err != nil {
					return err
				}
				time.Sleep(250 * time.Millisecond)
				_, err := migrator.DB().ExecContext(ctx, "SELECT 1")
				return err
			},
		}))
		err := Run(context.Background(), cfg)
		if !errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
			t.Fatalf("Run(57P05) = %v, want ErrSessionLost", err)
		}
	})

	t.Run("pg_terminate_backend during initial timeout setup wraps ErrSessionLost", func(t *testing.T) {
		config := pgtest.Database(t)
		admin := pgtest.Admin(t)
		var terminated atomic.Bool
		termDone := make(chan struct{})
		proxied := config.Copy()
		proxied.Host, proxied.Port = triggerOnQueryProxy(t, config, "lock_timeout", func() {
			if terminated.CompareAndSwap(false, true) {
				defer close(termDone)
				_, _ = admin.Exec(context.Background(),
					"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
					config.Database)
			}
		})
		err := Run(context.Background(), testConfig(proxied, migrations(createItems)))
		if terminated.Load() {
			<-termDone
		}
		if !errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
			t.Fatalf("Run(terminate at initSessionBounds) = %v, want ErrSessionLost", err)
		}
	})

	t.Run("non-retryable negative controls on live session", func(t *testing.T) {
		cases := []struct {
			name    string
			up      migrationFunc
			wantSub string
		}{
			{
				name:    "nonfatal SQLSTATE 08006 raised by RAISE EXCEPTION",
				up:      inTx(`DO $$ BEGIN RAISE EXCEPTION 'synthetic 08006' USING ERRCODE = '08006'; END $$`),
				wantSub: "20260101000001_neg",
			},
			{
				name:    "42704 undefined_object",
				up:      inTx(`DROP TRIGGER no_such_trigger ON pg_class`),
				wantSub: "20260101000001_neg",
			},
			{
				name: "overlapping query conn busy after refresh window preserves active rows",
				up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					return migrator.DB().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
						rows, err := tx.Tx.QueryContext(ctx, "SELECT generate_series(1, 5)::int4 AS n")
						if err != nil {
							return err
						}
						defer func() { _ = rows.Close() }()
						// Sleep > 1ms so an unguarded overlapping call would enter refreshBudgetTimeouts.
						time.Sleep(10 * time.Millisecond)
						_, execErr := tx.Tx.ExecContext(ctx, "SELECT 1")
						if !errors.Is(execErr, errConnBusy) {
							return fmt.Errorf("overlapping ExecContext = %v, want errConnBusy", execErr)
						}
						_, queryErr := tx.Tx.QueryContext(ctx, "SELECT 1")
						if !errors.Is(queryErr, errConnBusy) {
							return fmt.Errorf("overlapping QueryContext = %v, want errConnBusy", queryErr)
						}
						// Original streaming rows must remain intact (no panic, valid ColumnTypes, all 5 rows).
						cts, err := rows.ColumnTypes()
						if err != nil || len(cts) != 1 || cts[0].DatabaseTypeName() != "INT4" {
							return fmt.Errorf("ColumnTypes after rejected overlap = (%v, %v), want [INT4]", cts, err)
						}
						var got []int
						for rows.Next() {
							var n int
							if err := rows.Scan(&n); err != nil {
								return fmt.Errorf("Scan after rejected overlap: %w", err)
							}
							got = append(got, n)
						}
						if err := rows.Err(); err != nil {
							return fmt.Errorf("rows.Err after rejected overlap: %w", err)
						}
						if len(got) != 5 || got[0] != 1 || got[4] != 5 {
							return fmt.Errorf("rows after rejected overlap = %v, want [1..5]", got)
						}
						return execErr
					})
				},
				wantSub: errConnBusy.Error(),
			},
			{
				name: "live pgConn ErrFenced returned by Up",
				up: func(context.Context, *migrate.Migrator, *migrate.Migration) error {
					return ErrFenced
				},
				wantSub: "20260101000001_neg",
			},
			{
				name: "live pgConn sql.ErrConnDone returned by Up",
				up: func(context.Context, *migrate.Migrator, *migrate.Migration) error {
					return sql.ErrConnDone
				},
				wantSub: "20260101000001_neg",
			},
			{
				name: "live pgConn io.ErrUnexpectedEOF returned by Up",
				up: func(context.Context, *migrate.Migrator, *migrate.Migration) error {
					return io.ErrUnexpectedEOF
				},
				wantSub: "20260101000001_neg",
			},
			{
				name: "localized 57014 query_canceled",
				up: func(context.Context, *migrate.Migrator, *migrate.Migration) error {
					return &pgconn.PgError{
						Severity: "ERROR",
						Code:     "57014",
						Message:  "Abfrage wegen Zeitüberschreitung abgebrochen",
					}
				},
				wantSub: "20260101000001_neg",
			},
			{
				name: "live pgConn canceled child ctx returns context.Canceled not errConnBusy",
				up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					child, cancel := context.WithCancel(ctx)
					cancel()
					_, err := migrator.DB().ExecContext(child, "SELECT 1")
					if errors.Is(err, errConnBusy) {
						return errors.New("got errConnBusy instead of context.Canceled")
					}
					return err
				},
				wantSub: context.Canceled.Error(),
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				config := pgtest.Database(t)
				cfg := testConfig(config, migrations(migrate.Migration{
					Name: "20260101000001_neg",
					Up:   tc.up,
				}))
				err := Run(context.Background(), cfg)
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("Run(%s) = %v, want substring %q", tc.name, err, tc.wantSub)
				}
				if errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
					t.Errorf("Run(%s) = %v, must not be retryable", tc.name, err)
				}
			})
		}
	})

	t.Run("external pg_cancel_backend 57014 is non-retryable and names migration", func(t *testing.T) {
		config := pgtest.Database(t)
		admin := pgtest.Admin(t)
		var migPID atomic.Int32
		started := make(chan struct{})
		adminCtx, cancelAdmin := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelAdmin()
		cancelDone := make(chan struct{})
		cfg := testConfig(config, migrations(migrate.Migration{
			Name: "20260101000001_ext_cancel",
			Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
				pid, err := backendPID(ctx, migrator.DB())
				if err != nil {
					return err
				}
				migPID.Store(int32(pid))
				close(started)
				_, err = migrator.DB().ExecContext(ctx, "SELECT pg_sleep(5)")
				return err
			},
		}))
		go func() {
			defer close(cancelDone)
			select {
			case <-started:
			case <-adminCtx.Done():
				return
			}
			for {
				var active int
				if err := admin.QueryRow(adminCtx,
					"SELECT count(*) FROM pg_stat_activity WHERE pid = $1 AND state = 'active' AND query LIKE '%pg_sleep(5)%'",
					migPID.Load(),
				).Scan(&active); err != nil {
					return
				}
				if active > 0 {
					_, _ = admin.Exec(adminCtx, "SELECT pg_cancel_backend($1)", migPID.Load())
					return
				}
				select {
				case <-adminCtx.Done():
					return
				case <-time.After(10 * time.Millisecond):
				}
			}
		}()
		err := Run(context.Background(), cfg)
		cancelAdmin()
		select {
		case <-cancelDone:
		case <-time.After(2 * time.Second):
			t.Fatal("external pg_cancel_backend worker did not exit within 2s")
		}
		var pgErr *pgconn.PgError
		if err == nil || !errors.As(err, &pgErr) || pgErr.Code != "57014" ||
			!strings.Contains(err.Error(), "20260101000001_ext_cancel") ||
			errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
			t.Fatalf("Run(external pg_cancel_backend) = %v, want non-retryable SQLSTATE 57014 error naming migration", err)
		}
	})

	t.Run("driver calls with context.Background are capped by budgetCtx including streaming rows", func(t *testing.T) {
		t.Run("ExecContext(context.Background) behind frozen proxy stops at MigrationTimeout", func(t *testing.T) {
			config := pgtest.Database(t)
			var markerFrozen atomic.Int32
			proxied := config.Copy()
			proxied.Host, proxied.Port = abandonedSessionProxyHook(t, config, "bg_exec_freeze_marker", func() {
				markerFrozen.Add(1)
			})
			var upTook time.Duration
			cfg := testConfig(proxied, migrations(migrate.Migration{
				Name: "20260101000001_bg_exec",
				Up: func(_ context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					upStart := time.Now()
					_, err := migrator.DB().DB.ExecContext(context.Background(), "SELECT 'bg_exec_freeze_marker'")
					upTook = time.Since(upStart)
					return err
				},
			}))
			cfg.MigrationTimeout = 350 * time.Millisecond
			cfg.TableLockTimeout = 100 * time.Millisecond
			// CheckTimeout=2s ensures closeMigratorDB's fallback (~2.35s) cannot mask a missing boundContext.
			cfg.CheckTimeout = 2 * time.Second
			err := Run(context.Background(), cfg)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) ||
				!strings.Contains(err.Error(), "20260101000001_bg_exec") ||
				!strings.Contains(err.Error(), "exceeded combined lock-wait and migration bound") {
				t.Fatalf("Run(bg ExecContext) = %v (upTook=%s), want non-retryable R10 combined-bound error naming migration", err, upTook)
			}
			if markerFrozen.Load() < 1 {
				t.Fatal("proxy never intercepted bg_exec_freeze_marker")
			}
			if upTook < 200*time.Millisecond || upTook >= 1000*time.Millisecond {
				t.Errorf("ExecContext(context.Background) took %s, want within [200ms, 1s) (boundContext at 350ms)", upTook)
			}
		})

		t.Run("QueryContext(context.Background) stalled mid-stream in rows.Next stops at MigrationTimeout", func(t *testing.T) {
			config := pgtest.Database(t)
			// Freeze server->client response mid-stream after forwarding >= 16KB
			// (guaranteeing RowDescription + complete row 1 reach the client), while
			// keeping client open on server EOF so idle_session_timeout cannot unblock rows.Next.
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			var mu sync.Mutex
			var conns []net.Conn
			t.Cleanup(func() {
				_ = listener.Close()
				mu.Lock()
				defer mu.Unlock()
				for _, c := range conns {
					_ = c.Close()
				}
			})
			target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
			go func() {
				for {
					client, err := listener.Accept()
					if err != nil {
						return
					}
					server, err := net.Dial("tcp", target)
					if err != nil {
						_ = client.Close()
						continue
					}
					mu.Lock()
					conns = append(conns, client, server)
					mu.Unlock()
					var armed, frozenStream atomic.Bool
					go func() {
						defer func() { _ = server.Close() }()
						buf := make([]byte, 32*1024)
						for {
							n, err := client.Read(buf)
							if err != nil {
								return
							}
							if strings.Contains(string(buf[:n]), "stream_stall_marker") {
								armed.Store(true)
							}
							if _, err := server.Write(buf[:n]); err != nil {
								return
							}
						}
					}()
					go func() {
						// Intentionally do NOT close client on server EOF so only boundContext unblocks rows.Next.
						buf := make([]byte, 8*1024)
						forwarded := 0
						for {
							n, err := server.Read(buf)
							if err != nil {
								return
							}
							if armed.Load() {
								if frozenStream.Load() {
									return
								}
								if _, err := client.Write(buf[:n]); err != nil {
									return
								}
								forwarded += n
								if forwarded >= 16*1024 {
									frozenStream.Store(true)
									return
								}
								continue
							}
							if _, err := client.Write(buf[:n]); err != nil {
								return
							}
						}
					}()
				}
			}()
			proxied := config.Copy()
			proxied.Host = "127.0.0.1"
			proxied.Port = uint16(listener.Addr().(*net.TCPAddr).Port)

			var scannedRows atomic.Int32
			var upTook time.Duration
			cfg := testConfig(proxied, migrations(migrate.Migration{
				Name: "20260101000001_bg_stream",
				Up: func(_ context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					upStart := time.Now()
					rows, err := migrator.DB().DB.QueryContext(context.Background(),
						"SELECT 'stream_stall_marker' || repeat('x', 8000) FROM generate_series(1, 200)")
					if err != nil {
						upTook = time.Since(upStart)
						return err
					}
					defer func() { _ = rows.Close() }()
					for rows.Next() {
						var s string
						if err := rows.Scan(&s); err != nil {
							upTook = time.Since(upStart)
							return err
						}
						scannedRows.Add(1)
					}
					err = rows.Err()
					upTook = time.Since(upStart)
					return err
				},
			}))
			cfg.MigrationTimeout = 350 * time.Millisecond
			cfg.TableLockTimeout = 100 * time.Millisecond
			// CheckTimeout=2s ensures forced pool teardown (~2.35s) cannot mask missing boundContext.
			cfg.CheckTimeout = 2 * time.Second
			err = Run(context.Background(), cfg)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
				t.Fatalf("Run(bg streaming rows) = %v (upTook=%s), want non-retryable R10 stop", err, upTook)
			}
			if upTook >= 1000*time.Millisecond {
				t.Errorf("QueryContext(context.Background) streaming took %s, want < 1s (boundContext at 350ms, not CheckTimeout=2s fallback)", upTook)
			}
			if got := scannedRows.Load(); got < 1 {
				t.Errorf("scannedRows before mid-stream stall = %d, want >= 1", got)
			}
		})

		t.Run("BeginTx(context.Background) behind frozen BEGIN stops at MigrationTimeout", func(t *testing.T) {
			config := pgtest.Database(t)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			var mu sync.Mutex
			var conns []net.Conn
			t.Cleanup(func() {
				_ = listener.Close()
				mu.Lock()
				defer mu.Unlock()
				for _, c := range conns {
					_ = c.Close()
				}
			})
			target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
			var beginFrozen atomic.Int32
			go func() {
				for {
					client, err := listener.Accept()
					if err != nil {
						return
					}
					server, err := net.Dial("tcp", target)
					if err != nil {
						_ = client.Close()
						continue
					}
					mu.Lock()
					conns = append(conns, client, server)
					mu.Unlock()
					var armed, stopped atomic.Bool
					go func() {
						defer func() { _ = server.Close() }()
						buf := make([]byte, 32*1024)
						for {
							n, err := client.Read(buf)
							if err != nil {
								return
							}
							chunk := string(buf[:n])
							if strings.Contains(chunk, "begin_arm_marker") {
								armed.Store(true)
							} else if armed.Load() && strings.Contains(strings.ToLower(chunk), "begin") {
								beginFrozen.Add(1)
								stopped.Store(true)
								continue
							}
							if stopped.Load() {
								continue
							}
							if _, err := server.Write(buf[:n]); err != nil {
								return
							}
						}
					}()
					go func() {
						// Keep client open on server EOF so idle_session_timeout cannot unblock BeginTx.
						buf := make([]byte, 32*1024)
						for {
							n, err := server.Read(buf)
							if err != nil || stopped.Load() {
								return
							}
							if _, err := client.Write(buf[:n]); err != nil {
								return
							}
						}
					}()
				}
			}()
			proxied := config.Copy()
			proxied.Host = "127.0.0.1"
			proxied.Port = uint16(listener.Addr().(*net.TCPAddr).Port)

			var upTook time.Duration
			cfg := testConfig(proxied, migrations(migrate.Migration{
				Name: "20260101000001_bg_begintx",
				Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					if _, err := migrator.DB().DB.ExecContext(ctx, "SELECT 'begin_arm_marker'"); err != nil {
						return err
					}
					upStart := time.Now()
					tx, err := migrator.DB().DB.BeginTx(context.Background(), nil)
					upTook = time.Since(upStart)
					if err == nil {
						_ = tx.Rollback()
					}
					return err
				},
			}))
			cfg.MigrationTimeout = 350 * time.Millisecond
			cfg.TableLockTimeout = 100 * time.Millisecond
			cfg.CheckTimeout = 2 * time.Second
			err = Run(context.Background(), cfg)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
				t.Fatalf("Run(bg BeginTx) = %v (upTook=%s), want non-retryable R10 stop", err, upTook)
			}
			if upTook >= 1000*time.Millisecond {
				t.Errorf("BeginTx(context.Background) took %s, want < 1s (boundContext at 350ms, not CheckTimeout=2s fallback)", upTook)
			}
			if beginFrozen.Load() < 1 {
				t.Fatal("proxy never intercepted BEGIN statement")
			}
		})

		t.Run("boundContext cancels synchronously when budgetCtx is already canceled", func(t *testing.T) {
			bctx, cancel := context.WithCancel(context.Background())
			cancel()
			budgeted := newBudgetedDriverConn(nil, nil, nil, bctx, time.Now().Add(time.Minute), 60000, time.Second)
			opCtx, stop := budgeted.boundContext(context.Background())
			defer stop()
			if !errors.Is(opCtx.Err(), context.Canceled) {
				t.Errorf("opCtx.Err() = %v, want synchronous context.Canceled", opCtx.Err())
			}
		})
	})

	t.Run("unclosed streaming sql.Rows stays inside close barrier under race detector and preserves ColumnTypes", func(t *testing.T) {
		config := pgtest.Database(t)
		var leakedRows *sql.Rows
		t.Cleanup(func() {
			if leakedRows != nil {
				_ = leakedRows.Close()
			}
		})
		var gotDBType string
		cfg := testConfig(config, migrations(migrate.Migration{
			Name: "20260101000001_leaked_rows",
			Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
				rows, err := migrator.DB().DB.QueryContext(ctx, "SELECT generate_series(1, 200)::int4 AS n")
				if err != nil {
					return err
				}
				cts, err := rows.ColumnTypes()
				if err != nil || len(cts) != 1 {
					_ = rows.Close()
					return fmt.Errorf("ColumnTypes = (%d, %v), want 1", len(cts), err)
				}
				gotDBType = cts[0].DatabaseTypeName()
				if !rows.Next() {
					_ = rows.Close()
					return errors.New("expected at least 1 row")
				}
				leakedRows = rows
				return errors.New("failing with unclosed rows")
			},
		}))
		cfg.CheckTimeout = 250 * time.Millisecond
		start := time.Now()
		err := Run(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "failing with unclosed rows") || time.Since(start) > 2*time.Second {
			t.Fatalf("Run(leaked rows) = %v after %s, want bounded error", err, time.Since(start))
		}
		if gotDBType != "INT4" {
			t.Errorf("ColumnTypes[0].DatabaseTypeName() = %q, want INT4", gotDBType)
		}

		t.Run("budgetCtx expiry with leaked rows races Rows.awaitDone and stopAndWait cleanly", func(t *testing.T) {
			config2 := pgtest.Database(t)
			var leaked2 *sql.Rows
			t.Cleanup(func() {
				if leaked2 != nil {
					_ = leaked2.Close()
				}
			})
			cfg2 := testConfig(config2, migrations(migrate.Migration{
				Name: "20260101000001_leaked_rows_budget",
				Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					rows, err := migrator.DB().DB.QueryContext(ctx, "SELECT generate_series(1, 200)::int4 AS n")
					if err != nil {
						return err
					}
					if !rows.Next() {
						_ = rows.Close()
						return errors.New("expected at least 1 row")
					}
					leaked2 = rows
					<-ctx.Done()
					return ctx.Err()
				},
			}))
			cfg2.MigrationTimeout = 250 * time.Millisecond
			cfg2.TableLockTimeout = 100 * time.Millisecond
			cfg2.CheckTimeout = 250 * time.Millisecond
			err := Run(context.Background(), cfg2)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
				t.Fatalf("Run(budgetCtx expiry with leaked rows) = %v, want non-retryable R10 stop", err)
			}
		})
	})

	t.Run("Up leaving raw SQL BEGIN open fails non-retryably and rolls back", func(t *testing.T) {
		config := pgtest.Database(t)
		cfg := testConfig(config, migrations(migrate.Migration{
			Name: "20260101000001_open_begin",
			Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
				if _, err := migrator.DB().ExecContext(ctx, "BEGIN"); err != nil {
					return err
				}
				_, err := migrator.DB().ExecContext(ctx, "CREATE TABLE uncommitted_tbl (id int)")
				return err
			},
		}))
		err := Run(context.Background(), cfg)
		if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
			t.Fatalf("Run(raw BEGIN without COMMIT) = %v, want non-retryable error", err)
		}
		if tableExists(t, config, "uncommitted_tbl") {
			t.Error("uncommitted_tbl exists, want rolled back")
		}
		if got := applied(t, config); len(got) != 0 {
			t.Errorf("applied = %q, want none", got)
		}

		t.Run("afterLock leaving raw BEGIN open with already-applied migrations fails non-retryably", func(t *testing.T) {
			config2 := pgtest.Database(t)
			if err := Run(context.Background(), testConfig(config2, migrations(createItems))); err != nil {
				t.Fatalf("seed createItems: %v", err)
			}
			cfg2 := testConfig(config2, migrations(createItems))
			cfg2.afterLock = func(ctx context.Context, db *bun.DB) error {
				_, err := db.ExecContext(ctx, "BEGIN")
				return err
			}
			err := Run(context.Background(), cfg2)
			if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
				t.Fatalf("Run(afterLock raw BEGIN) = %v, want non-retryable error", err)
			}
		})
	})

	t.Run("successful Run force-closes discarded sockets opened earlier in the same attempt", func(t *testing.T) {
		config := pgtest.Database(t)
		fence := &Fence{}
		// Dial a live lingering connection on the same attemptScope (held open
		// until t.Cleanup) before returning the healthy migrator DB.
		var lingeringConn net.Conn
		var mu sync.Mutex
		lingeringCfg := config.Copy()
		baseDial := (&net.Dialer{}).DialContext
		lingeringCfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
			nc, err := baseDial(ctx, network, addr)
			if err == nil {
				mu.Lock()
				lingeringConn = nc
				mu.Unlock()
			}
			return nc, err
		}
		cfg := Config{
			Open: func(ctx context.Context) (*bun.DB, error) {
				discardedDB := stdlib.OpenDB(*lingeringCfg, fence.Option())
				t.Cleanup(func() { _ = discardedDB.Close() })
				if err := discardedDB.PingContext(ctx); err != nil {
					return nil, err
				}
				// Keep discardedDB open (simulating a lingering discarded connection)
				// while returning the live migrator DB.
				return OpenWith(config, fence, clientDefaults)(ctx)
			},
			Fence:            fence,
			LockKey:          4242,
			MigrationTimeout: 10 * time.Second,
			TableLockTimeout: 5 * time.Second,
			LockPoll:         50 * time.Millisecond,
			CheckTimeout:     2 * time.Second,
			Migrations:       migrations(createItems),
		}
		if err := Run(context.Background(), cfg); err != nil {
			t.Fatalf("Run = %v, want nil", err)
		}
		if !fence.currentScope().isForceClosed() {
			t.Error("attemptScope was not force-closed after successful Run")
		}
		mu.Lock()
		nc := lingeringConn
		mu.Unlock()
		if nc == nil {
			t.Fatal("lingering discarded socket was never dialed")
		}
		if _, werr := nc.Write([]byte("x")); werr == nil {
			t.Error("lingering discarded socket stayed writable after successful Run, want closed by attemptScope.forceClose()")
		}
	})

	t.Run("pre-unlock refreshBudgetTimeouts frozen behind silent server times out at CheckTimeout as ErrSessionLost", func(t *testing.T) {
		config := pgtest.Database(t)
		// Proxy delays INSERT INTO "bun_migrations" response by 100ms (guaranteeing
		// remMS < lastStmtMS afterward) and freezes ONLY the subsequent
		// statement_timeout refresh (NOT pg_advisory_unlock).
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		var mu sync.Mutex
		var conns []net.Conn
		t.Cleanup(func() {
			_ = listener.Close()
			mu.Lock()
			defer mu.Unlock()
			for _, c := range conns {
				_ = c.Close()
			}
		})
		target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
		var frozePreUnlockRefresh atomic.Bool
		go func() {
			for {
				client, err := listener.Accept()
				if err != nil {
					return
				}
				server, err := net.Dial("tcp", target)
				if err != nil {
					_ = client.Close()
					continue
				}
				mu.Lock()
				conns = append(conns, client, server)
				mu.Unlock()
				var markSeen, delayMarkResp, freezeAfterMark atomic.Bool
				go func() {
					defer func() { _ = server.Close() }()
					buf := make([]byte, 32*1024)
					for {
						n, err := client.Read(buf)
						if err != nil {
							return
						}
						chunk := string(buf[:n])
						if strings.Contains(chunk, createItems.Name) {
							markSeen.Store(true)
							delayMarkResp.Store(true)
						} else if markSeen.Load() && strings.Contains(chunk, "statement_timeout") {
							frozePreUnlockRefresh.Store(true)
							freezeAfterMark.Store(true)
							continue
						}
						if freezeAfterMark.Load() {
							continue
						}
						if _, err := server.Write(buf[:n]); err != nil {
							return
						}
					}
				}()
				go func() {
					defer func() { _ = client.Close() }()
					buf := make([]byte, 32*1024)
					for {
						n, err := server.Read(buf)
						if err != nil || freezeAfterMark.Load() {
							return
						}
						if delayMarkResp.CompareAndSwap(true, false) {
							time.Sleep(100 * time.Millisecond)
						}
						if _, err := client.Write(buf[:n]); err != nil {
							return
						}
					}
				}()
			}
		}()
		proxied := config.Copy()
		proxied.Host = "127.0.0.1"
		proxied.Port = uint16(listener.Addr().(*net.TCPAddr).Port)

		cfg := testConfig(proxied, migrations(createItems))
		cfg.MigrationTimeout = 10 * time.Second
		cfg.TableLockTimeout = 2 * time.Second
		cfg.CheckTimeout = 400 * time.Millisecond

		start := time.Now()
		err = Run(context.Background(), cfg)
		took := time.Since(start)
		if !frozePreUnlockRefresh.Load() {
			t.Fatal("proxy never intercepted post-MarkApplied statement_timeout refresh")
		}
		if !errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) || took > 2500*time.Millisecond {
			t.Fatalf("Run(frozen pre-unlock refresh) = %v after %s, want ErrSessionLost within CheckTimeout (400ms)", err, took)
		}
	})

	t.Run("pre-unlock refreshBudgetTimeoutsWithPerTry gives each set_config exchange its own CheckTimeout and preserves ErrBadConn", func(t *testing.T) {
		// 1. Live slow server whose set_config RTT grows from 260ms to 320ms under
		// CheckTimeout=500ms: pre-unlock needs 2 exchanges (~640ms total > 500ms,
		// each < 500ms) and must succeed instead of failing as ErrSessionLost.
		config := pgtest.Database(t)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		var mu sync.Mutex
		var conns []net.Conn
		t.Cleanup(func() {
			_ = listener.Close()
			mu.Lock()
			defer mu.Unlock()
			for _, c := range conns {
				_ = c.Close()
			}
		})
		target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
		var preUnlockSetCalls atomic.Int32
		go func() {
			for {
				client, err := listener.Accept()
				if err != nil {
					return
				}
				server, err := net.Dial("tcp", target)
				if err != nil {
					_ = client.Close()
					continue
				}
				mu.Lock()
				conns = append(conns, client, server)
				mu.Unlock()
				var markSeen, delayMarkResp atomic.Bool
				go func() {
					defer func() { _ = server.Close() }()
					buf := make([]byte, 32*1024)
					for {
						n, err := client.Read(buf)
						if err != nil {
							return
						}
						chunk := string(buf[:n])
						switch {
						case strings.Contains(chunk, createItems.Name):
							markSeen.Store(true)
							delayMarkResp.Store(true)
						case markSeen.Load() && strings.Contains(chunk, "statement_timeout"):
							preUnlockSetCalls.Add(1)
							time.Sleep(320 * time.Millisecond)
						case strings.Contains(chunk, "statement_timeout"):
							time.Sleep(260 * time.Millisecond)
						}
						if _, err := server.Write(buf[:n]); err != nil {
							return
						}
					}
				}()
				go func() {
					defer func() { _ = client.Close() }()
					buf := make([]byte, 32*1024)
					for {
						n, err := server.Read(buf)
						if err != nil {
							return
						}
						if delayMarkResp.CompareAndSwap(true, false) {
							// Push remMS below lastStmtMS so pre-unlock refresh runs.
							time.Sleep(350 * time.Millisecond)
						}
						if _, err := client.Write(buf[:n]); err != nil {
							return
						}
					}
				}()
			}
		}()
		proxied := config.Copy()
		proxied.Host = "127.0.0.1"
		proxied.Port = uint16(listener.Addr().(*net.TCPAddr).Port)

		cfg := testConfig(proxied, migrations(createItems))
		cfg.MigrationTimeout = 10 * time.Second
		cfg.TableLockTimeout = 2 * time.Second
		cfg.CheckTimeout = 500 * time.Millisecond
		if err := Run(context.Background(), cfg); err != nil {
			t.Fatalf("Run(slow multi-exchange pre-unlock refresh) = %v, want nil (preUnlockSetCalls=%d)", err, preUnlockSetCalls.Load())
		}
		if got := preUnlockSetCalls.Load(); got < 2 {
			t.Errorf("preUnlockSetCalls = %d, want >= 2 (verifies multi-exchange > CheckTimeout)", got)
		}

		// 2. Stub returning driver.ErrBadConn while budgetCtx and per-try ctx are
		// live must preserve driver.ErrBadConn (not poison into context.Canceled).
		budgetCtx, cancelBudget := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelBudget()
		stub := &errInjectDriverConn{execErr: driver.ErrBadConn}
		budgeted := newBudgetedDriverConn(stub, nil, nil, budgetCtx, time.Now().Add(5*time.Second), 5000, time.Second)
		tryErr, gotErr := budgeted.refreshBudgetTimeoutsWithPerTry(budgetCtx, time.Second)
		if tryErr != nil {
			t.Errorf("tryErr = %v, want nil on live per-try ctx", tryErr)
		}
		if !errors.Is(gotErr, driver.ErrBadConn) || errors.Is(gotErr, context.Canceled) {
			t.Errorf("refreshBudgetTimeoutsWithPerTry err = %v, want driver.ErrBadConn (not context.Canceled)", gotErr)
		}
	})

	t.Run("context.AfterFunc(budgetCtx, closeMigratorDB) unblocks single-conn pool wait on context.Background", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			holdRows bool
		}{
			{name: "leaked sql.Conn held while DB.ExecContext(context.Background) waits", holdRows: false},
			{name: "unclosed sql.Rows held while DB.ExecContext(context.Background) waits", holdRows: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				config := pgtest.Database(t)
				var leakedConn *sql.Conn
				var leakedRows *sql.Rows
				t.Cleanup(func() {
					if leakedRows != nil {
						_ = leakedRows.Close()
					}
					if leakedConn != nil {
						_ = leakedConn.Close()
					}
				})
				cfg := testConfig(config, migrations(migrate.Migration{
					Name: "20260101000001_pool_wait_bg",
					Up: func(_ context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
						if tc.holdRows {
							r, err := migrator.DB().DB.QueryContext(context.Background(), "SELECT generate_series(1, 10)")
							if err != nil {
								return err
							}
							leakedRows = r
						} else {
							c, err := migrator.DB().DB.Conn(context.Background())
							if err != nil {
								return err
							}
							leakedConn = c
						}
						// Blocks inside database/sql waiting for the single pool slot
						// with context.Background(); only closeMigratorDB() unblocks it.
						_, err := migrator.DB().DB.ExecContext(context.Background(), "SELECT 1")
						return err
					},
				}))
				cfg.MigrationTimeout = 250 * time.Millisecond
				cfg.TableLockTimeout = 100 * time.Millisecond
				cfg.CheckTimeout = 250 * time.Millisecond
				start := time.Now()
				err := Run(context.Background(), cfg)
				took := time.Since(start)
				if err == nil || !strings.Contains(err.Error(), "20260101000001_pool_wait_bg") ||
					errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
					t.Fatalf("Run(%s) = %v after %s, want non-retryable R10 error naming migration", tc.name, err, took)
				}
				if took > 2*time.Second {
					t.Errorf("Run(%s) took %s, want bounded around MigrationTimeout (250ms)", tc.name, took)
				}
			})
		}

		t.Run("parent ctx cancellation while pool wait blocks preserves context.Canceled", func(t *testing.T) {
			config := pgtest.Database(t)
			var leakedConn *sql.Conn
			t.Cleanup(func() {
				if leakedConn != nil {
					_ = leakedConn.Close()
				}
			})
			parentCtx, cancelParent := context.WithCancel(context.Background())
			defer cancelParent()
			cfg := testConfig(config, migrations(migrate.Migration{
				Name: "20260101000001_pool_wait_cancel",
				Up: func(_ context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					c, err := migrator.DB().DB.Conn(context.Background())
					if err != nil {
						return err
					}
					leakedConn = c
					time.AfterFunc(80*time.Millisecond, cancelParent)
					_, err = migrator.DB().DB.ExecContext(context.Background(), "SELECT 1")
					return err
				},
			}))
			cfg.MigrationTimeout = 5 * time.Second
			cfg.TableLockTimeout = time.Second
			cfg.CheckTimeout = 250 * time.Millisecond
			err := Run(parentCtx, cfg)
			if !errors.Is(err, context.Canceled) || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
				t.Fatalf("Run(parent cancel during pool wait) = %v, want error wrapping context.Canceled without retry sentinel", err)
			}

			// Direct checks for classifyAfterLockError and classifyUnlockError preserving parent ctx.Err().
			canceled, cancel := context.WithCancel(context.Background())
			cancel()
			if got := classifyAfterLockError(canceled, canceled, time.Now().Add(time.Second), nil, cfg, sql.ErrConnDone); !errors.Is(got, context.Canceled) {
				t.Errorf("classifyAfterLockError(canceled, sql.ErrConnDone) = %v, want context.Canceled", got)
			}
			if got := classifyUnlockError(canceled, canceled, time.Now().Add(time.Second), nil, nil, cfg, sql.ErrConnDone); !errors.Is(got, context.Canceled) {
				t.Errorf("classifyUnlockError(canceled, sql.ErrConnDone) = %v, want context.Canceled", got)
			}
		})
	})

	t.Run("QueryContext translates driver.ErrBadConn before cancel() and ordinary budgetedRows.Close drains before cancel()", func(t *testing.T) {
		t.Run("QueryContext preserves driver.ErrBadConn on live context.Background", func(t *testing.T) {
			budgetCtx, cancelBudget := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelBudget()
			deadline := time.Now().Add(5 * time.Second)
			stub := &errInjectDriverConn{queryErr: driver.ErrBadConn}
			budgeted := newBudgetedDriverConn(stub, nil, nil, budgetCtx, deadline, 5000, time.Second)
			_, err := budgeted.QueryContext(context.Background(), "SELECT 1", nil)
			if !errors.Is(err, driver.ErrBadConn) || errors.Is(err, context.Canceled) {
				t.Fatalf("QueryContext(bg, ErrBadConn) = %v, want driver.ErrBadConn (not context.Canceled)", err)
			}
			cfg := Config{LockKey: 4242, MigrationTimeout: 5 * time.Second, TableLockTimeout: time.Second}
			classified := classifyPostLockError(context.Background(), budgetCtx, deadline, nil, cfg, "migrate", "m1", true, err)
			if !errors.Is(classified, ErrSessionLost) {
				t.Errorf("classifyPostLockError(%v) = %v, want ErrSessionLost", err, classified)
			}

			// Control: an already-canceled caller ctx still returns context.Canceled.
			canceledCtx, cancelCaller := context.WithCancel(context.Background())
			cancelCaller()
			_, err = budgeted.QueryContext(canceledCtx, "SELECT 1", nil)
			if !errors.Is(err, context.Canceled) {
				t.Errorf("QueryContext(canceled callerCtx) = %v, want context.Canceled", err)
			}
		})

		t.Run("QueryRowContext(context.Background) draining large result leaves pinned session healthy", func(t *testing.T) {
			config := pgtest.Database(t)
			cfg := testConfig(config, migrations(migrate.Migration{
				Name: "20260101000001_drain_rows",
				Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
					var first string
					if err := migrator.DB().DB.QueryRowContext(
						context.Background(),
						"SELECT repeat('x', 8000) FROM generate_series(1, 200)",
					).Scan(&first); err != nil {
						return fmt.Errorf("QueryRowContext scan: %w", err)
					}
					if len(first) != 8000 {
						return fmt.Errorf("len(first) = %d, want 8000", len(first))
					}
					if _, err := migrator.DB().DB.ExecContext(ctx, "SELECT 1"); err != nil {
						return fmt.Errorf("follow-up SELECT 1 after rows.Close drain: %w", err)
					}
					return nil
				},
			}))
			if err := Run(context.Background(), cfg); err != nil {
				t.Fatalf("Run(QueryRowContext large drain) = %v, want nil", err)
			}
		})
	})

	t.Run("direct caller can retry Run after pre-lock ErrUnreachable without stray dial reviving closed scope", func(t *testing.T) {
		liveCfg := pgtest.Database(t)
		silent := silentServer(t)
		fence := &Fence{}
		var stalePool *sql.DB
		cfg1 := Config{
			Open: func(ctx context.Context) (*bun.DB, error) {
				stalePool = stdlib.OpenDB(*silent, fence.Option())
				t.Cleanup(func() { _ = stalePool.Close() })
				return nil, stalePool.PingContext(ctx)
			},
			Fence:            fence,
			LockKey:          4242,
			MigrationTimeout: 10 * time.Second,
			TableLockTimeout: 5 * time.Second,
			LockPoll:         50 * time.Millisecond,
			CheckTimeout:     200 * time.Millisecond,
			Migrations:       migrations(createItems),
		}
		if err := Run(context.Background(), cfg1); !errors.Is(err, ErrUnreachable) {
			t.Fatalf("Run 1 = %v, want ErrUnreachable", err)
		}
		// Stray BeforeConnect on old pool before Run 2 must hit the force-closed scope (net.ErrClosed), not revive it.
		if err := stalePool.PingContext(context.Background()); !errors.Is(err, net.ErrClosed) {
			t.Errorf("stray PingContext on old pool after failed Run = %v, want net.ErrClosed", err)
		}
		// Direct retry of Run with the SAME Fence rotates via beginAttempt() and succeeds.
		cfg2 := cfg1
		cfg2.Open = OpenWith(liveCfg, fence, clientDefaults)
		cfg2.CheckTimeout = 2 * time.Second
		if err := Run(context.Background(), cfg2); err != nil {
			t.Fatalf("direct retry Run 2 with same Fence = %v, want nil", err)
		}
	})

	t.Run("parent ctx cancellation during pre-lock steps does not wrap ErrUnreachable", func(t *testing.T) {
		t.Run("canceled during Open", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cfg := testConfig(pgtest.Database(t), migrations(createItems))
			cfg.Open = func(openCtx context.Context) (*bun.DB, error) {
				cancel()
				<-openCtx.Done()
				return nil, openCtx.Err()
			}
			err := Run(ctx, cfg)
			if !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnreachable) || errors.Is(err, ErrSessionLost) {
				t.Errorf("Run(canceled during Open) = %v, want context.Canceled without retry sentinel", err)
			}
		})

		t.Run("already canceled before db.DB.Conn", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			err := Run(ctx, testConfig(pgtest.Database(t), migrations(createItems)))
			if !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnreachable) || errors.Is(err, ErrSessionLost) {
				t.Errorf("Run(canceled before Conn) = %v, want context.Canceled without retry sentinel", err)
			}
		})

		t.Run("canceled during SELECT 1", func(t *testing.T) {
			config := pgtest.Database(t)
			proxied := config.Copy()
			proxied.Host, proxied.Port = lockProxy(t, config, "SELECT 1", frozen)
			cfg := testConfig(proxied, migrations(createItems))
			cfg.CheckTimeout = 5 * time.Second
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			err := Run(ctx, cfg)
			if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrUnreachable) || errors.Is(err, ErrSessionLost) {
				t.Errorf("Run(parent cancel during SELECT 1) = %v, want context.DeadlineExceeded without retry sentinel", err)
			}
		})

		t.Run("canceled during checkEncoding", func(t *testing.T) {
			config := pgtest.Database(t)
			proxied := config.Copy()
			proxied.Host, proxied.Port = lockProxy(t, config, "pg_encoding_to_char", frozen)
			cfg := testConfig(proxied, migrations(createItems))
			cfg.CheckTimeout = 5 * time.Second
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			err := Run(ctx, cfg)
			if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrUnreachable) || errors.Is(err, ErrSessionLost) {
				t.Errorf("Run(parent cancel during checkEncoding) = %v, want context.DeadlineExceeded without retry sentinel", err)
			}
		})
	})
}

func TestIsSessionLost(t *testing.T) {
	config := pgtest.Database(t)
	liveConn := pgtest.Connect(t, config)
	livePG := liveConn.PgConn()

	closedConn, err := pgx.ConnectConfig(context.Background(), config)
	if err != nil {
		t.Fatalf("connect closedConn: %v", err)
	}
	closedPG := closedConn.PgConn()
	_ = closedConn.Close(context.Background())

	cases := []struct {
		name                      string
		err                       error
		pgConn                    *pgconn.PgConn
		requireClosedForTransport bool
		want                      bool
	}{
		{"nil error", nil, livePG, false, false},
		{"errConnBusy", errConnBusy, closedPG, false, false},
		{"errMigrationBudgetExceeded", errMigrationBudgetExceeded, closedPG, false, false},
		{"pgconn.ErrConnClosed", pgconn.ErrConnClosed, livePG, true, true},
		{"PgError FATAL", &pgconn.PgError{SeverityUnlocalized: "FATAL", Code: "57P01"}, livePG, true, true},
		{"PgError PANIC", &pgconn.PgError{Severity: "PANIC", Code: "XX000"}, livePG, true, true},
		{"PgError ERROR 08006", &pgconn.PgError{SeverityUnlocalized: "ERROR", Code: "08006"}, closedPG, false, false},
		{"PgError ERROR 42501", &pgconn.PgError{SeverityUnlocalized: "ERROR", Code: "42501"}, closedPG, false, false},
		{"synthetic empty-severity 57P01", &pgconn.PgError{Code: "57P01"}, livePG, true, true},
		{"synthetic empty-severity 08006", &pgconn.PgError{Code: "08006"}, livePG, true, true},
		{"synthetic empty-severity 42704", &pgconn.PgError{Code: "42704"}, closedPG, false, false},
		{"ErrFenced on live pgConn", ErrFenced, livePG, false, false},
		{"ErrFenced on closed pgConn", ErrFenced, closedPG, false, true},
		{"sql.ErrConnDone on live pgConn", sql.ErrConnDone, livePG, false, false},
		{"sql.ErrConnDone on closed pgConn", sql.ErrConnDone, closedPG, false, true},
		{"driver.ErrBadConn on live pgConn", driver.ErrBadConn, livePG, false, false},
		{"driver.ErrBadConn on closed pgConn", driver.ErrBadConn, closedPG, false, true},
		{"io.ErrUnexpectedEOF on live pgConn with requireClosed=true", io.ErrUnexpectedEOF, livePG, true, false},
		{"io.ErrUnexpectedEOF on live pgConn with requireClosed=false", io.ErrUnexpectedEOF, livePG, false, true},
		{"io.ErrUnexpectedEOF on closed pgConn with requireClosed=true", io.ErrUnexpectedEOF, closedPG, true, true},
		{"syscall.ECONNRESET with requireClosed=false", syscall.ECONNRESET, livePG, false, true},
		{"generic error", errors.New("boom"), closedPG, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isSessionLost(tc.err, tc.pgConn, tc.requireClosedForTransport); got != tc.want {
				t.Errorf("isSessionLost(%v, requireClosed=%v) = %v, want %v", tc.err, tc.requireClosedForTransport, got, tc.want)
			}
		})
	}
}

type errInjectDriverConn struct {
	execErr  error
	queryErr error
}

func (c *errInjectDriverConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	if c.execErr != nil {
		return nil, c.execErr
	}
	return driver.RowsAffected(1), nil
}

func (c *errInjectDriverConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	if c.queryErr != nil {
		return nil, c.queryErr
	}
	return &stubRows{}, nil
}

func makeTestTLSCAAndServerCert(t *testing.T, ip net.IP) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pgstart-test-ca-" + ip.String()},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: ip.String()},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{ip},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	return pool, tls.Certificate{
		Certificate: [][]byte{srvDER, caDER},
		PrivateKey:  srvKey,
	}
}

// tlsDeadFlowAfterQueryProxy terminates PostgreSQL STARTTLS (SSLRequest code
// 80877103) using serverTLS, refuses plaintext startup, drops CancelRequest,
// and triggers dead-flow behavior after forwarding a chunk containing trigger.
func tlsDeadFlowAfterQueryProxy(t *testing.T, config *pgx.ConnConfig, serverTLS *tls.Config, trigger string) (string, uint16) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	target := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
	go func() {
		for {
			rawClient, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, rawClient)
			mu.Unlock()
			go func() {
				hdr := make([]byte, 8)
				if _, err := io.ReadFull(rawClient, hdr); err != nil {
					_ = rawClient.Close()
					return
				}
				// Expect PostgreSQL SSLRequest: len=8, code=80877103.
				if binary.BigEndian.Uint32(hdr[0:4]) != 8 || binary.BigEndian.Uint32(hdr[4:8]) != 80877103 {
					_ = rawClient.Close()
					return
				}
				if _, err := rawClient.Write([]byte{'S'}); err != nil {
					_ = rawClient.Close()
					return
				}
				client := tls.Server(rawClient, serverTLS)
				if err := client.Handshake(); err != nil {
					_ = client.Close()
					return
				}
				buf := make([]byte, 32*1024)
				n, err := client.Read(buf)
				if err != nil {
					_ = client.Close()
					return
				}
				if isPGCancelRequest(buf[:n]) {
					_ = client.Close()
					return
				}
				server, err := net.Dial("tcp", target)
				if err != nil {
					_ = client.Close()
					return
				}
				mu.Lock()
				conns = append(conns, server)
				mu.Unlock()
				var deadFlow atomic.Bool
				go func() {
					sbuf := make([]byte, 32*1024)
					for {
						sn, serr := server.Read(sbuf)
						if serr != nil || deadFlow.Load() {
							return
						}
						if _, serr := client.Write(sbuf[:sn]); serr != nil {
							return
						}
					}
				}()
				for {
					triggered := strings.Contains(string(buf[:n]), trigger)
					if _, err := server.Write(buf[:n]); err != nil {
						return
					}
					if triggered {
						deadFlow.Store(true)
						return
					}
					n, err = client.Read(buf)
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", uint16(addr.Port)
}

type notifyCloseConn struct {
	net.Conn
	closedCh  chan struct{}
	closeOnce sync.Once
}

func newNotifyCloseConn(nc net.Conn) *notifyCloseConn {
	return &notifyCloseConn{Conn: nc, closedCh: make(chan struct{})}
}

func (c *notifyCloseConn) Close() error {
	c.closeOnce.Do(func() { close(c.closedCh) })
	return c.Conn.Close()
}

// closeOrderCheckConn blocks in Close() for up to 3s unless rawClosedCh is
// already closed, proving waitCleanup closes tracked raw sockets BEFORE calling
// pgConn.Conn().Close().
type closeOrderCheckConn struct {
	net.Conn
	rawClosedCh <-chan struct{}
}

func (c *closeOrderCheckConn) Close() error {
	select {
	case <-c.rawClosedCh:
	case <-time.After(3 * time.Second):
	}
	return c.Conn.Close()
}

// delayCancelRemoteAddrConn holds PgConn.CancelRequest's RemoteAddr() call
// until pgconn.go:573 calls Close() (which runs strictly AFTER ValidateConnect
// and its defer meta.setInValidateConnect(false) have returned), then waits
// inside Close() for the async CancelRequest dial to enter DialFunc before
// connectPreferred moves to candidate 1.
type delayCancelRemoteAddrConn struct {
	net.Conn
	afterValidateClosed <-chan struct{}
	asyncCancelDialed   <-chan struct{}
	signalAfterValidate func()
}

func (c *delayCancelRemoteAddrConn) RemoteAddr() net.Addr {
	select {
	case <-c.afterValidateClosed:
	case <-time.After(2 * time.Second):
	}
	return c.Conn.RemoteAddr()
}

func (c *delayCancelRemoteAddrConn) Close() error {
	err := c.Conn.Close()
	c.signalAfterValidate()
	select {
	case <-c.asyncCancelDialed:
	case <-time.After(2 * time.Second):
	}
	return err
}
