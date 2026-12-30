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
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/migrate"

	"authz-agent/components/authz-policy-admin/internal/pgtest"
)

func TestMain(m *testing.M) {
	pgtest.Main(m)
}

// clientDefaults sets the limits the DBaaS client sets on its pools, with one
// second in place of its 60 for the lifetime and the idle time of a
// connection, and no idle connection kept.
func clientDefaults(db *sql.DB) {
	db.SetMaxOpenConns(5)
	db.SetMaxIdleConns(0)
	db.SetConnMaxLifetime(time.Second)
	db.SetConnMaxIdleTime(time.Second)
}

func testConfig(config *pgx.ConnConfig, migrations *migrate.Migrations) Config {
	fence := &Fence{}
	return Config{
		Open:             OpenWith(config, fence, clientDefaults),
		Fence:            fence,
		LockKey:          4242,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     2 * time.Second,
		Migrations:       migrations,
	}
}

type migrationFunc = func(ctx context.Context, migrator *migrate.Migrator, migration *migrate.Migration) error

func migrations(steps ...migrate.Migration) *migrate.Migrations {
	m := migrate.NewMigrations()
	for _, s := range steps {
		m.Add(s)
	}
	return m
}

// inTx runs each statement in stmts sequentially in one transaction on the
// migrator's pool (single-statement extended protocol rejects multi-statement
// strings).
func inTx(stmts ...string) migrationFunc {
	return func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
		return migrator.DB().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
			for _, stmt := range stmts {
				if _, err := tx.ExecContext(ctx, stmt); err != nil {
					return err
				}
			}
			return nil
		})
	}
}

var createItems = migrate.Migration{
	Name: "20260101000001_items",
	Up:   inTx("CREATE TABLE IF NOT EXISTS items (id int PRIMARY KEY)"),
}

func applied(t *testing.T, config *pgx.ConnConfig) []string {
	t.Helper()
	conn, err := pgx.ConnectConfig(context.Background(), config)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	rows, err := conn.Query(context.Background(), "SELECT name FROM bun_migrations ORDER BY name")
	if err != nil {
		t.Fatalf("read applied migrations: %v", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("read applied migrations: %v", err)
	}
	return names
}

func tableExists(t *testing.T, config *pgx.ConnConfig, table string) bool {
	t.Helper()
	conn, err := pgx.ConnectConfig(context.Background(), config)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var exists bool
	if err := conn.QueryRow(context.Background(), "SELECT to_regclass($1) IS NOT NULL", table).Scan(&exists); err != nil {
		t.Fatalf("look up %s: %v", table, err)
	}
	return exists
}

// terminate ends the backend whose pid is given, from another session.
func terminate(t *testing.T, pid int) {
	t.Helper()
	if _, err := pgtest.Admin(t).Exec(context.Background(), "SELECT pg_terminate_backend($1)", pid); err != nil {
		t.Fatalf("terminate backend %d: %v", pid, err)
	}
}

func backendPID(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (int, error) {
	var pid int
	err := q.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid)
	return pid, err
}

func TestRun_AppliesEachMigrationOnce(t *testing.T) {
	config := pgtest.Database(t)
	for i := range 2 {
		if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
			t.Fatalf("run %d: %v", i+1, err)
		}
	}
	if got := applied(t, config); len(got) != 1 || got[0] != createItems.Name {
		t.Errorf("applied migrations = %q, want [%s] once", got, createItems.Name)
	}
}

// TestRun_AppliesEachMigrationOnce runs on a database in UTF8.
func TestRun_StopsBeforeTheLockOnADatabaseNotInUTF8(t *testing.T) {
	config := pgtest.Database(t)
	config.Database += "_latin1"
	if _, err := pgtest.Admin(t).Exec(context.Background(), "CREATE DATABASE "+config.Database+
		" ENCODING 'LATIN1' TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C'"); err != nil {
		t.Fatalf("create database %s: %v", config.Database, err)
	}
	err := Run(context.Background(), testConfig(config, migrations(createItems)))
	if err == nil || !strings.Contains(err.Error(), "the encoding LATIN1") || errors.Is(err, ErrUnreachable) {
		t.Errorf("Run on a LATIN1 database: err = %v, want a final error that names the encoding LATIN1", err)
	}
	if tableExists(t, config, "bun_migrations") {
		t.Error("Run on a LATIN1 database created bun_migrations, want no migration step run")
	}
}

// A read of the encoding that fails returns that error wrapped with
// [ErrUnreachable], and no verdict on the encoding; a live UTF8 read succeeds
// and returns non-empty UTC timestamps via bunEncodingQuerier.
func TestCheckEncoding_ReturnsTheErrorOfItsRead(t *testing.T) {
	config := pgtest.Database(t)
	sqldb := stdlib.OpenDB(*config)
	defer func() { _ = sqldb.Close() }()
	db := bun.NewDB(sqldb, pgdialect.New())
	backendStart, postmasterStart, err := checkEncoding(context.Background(), bunEncodingQuerier{db: db}, "1000ms")
	if err != nil || backendStart == "" || postmasterStart == "" {
		t.Fatalf("checkEncoding(live UTF8) = (%q, %q, %v), want non-empty UTC timestamps and nil error",
			backendStart, postmasterStart, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = checkEncoding(ctx, bunEncodingQuerier{db: db}, "1000ms")
	if !errors.Is(err, ErrUnreachable) || !errors.Is(err, context.Canceled) ||
		!strings.Contains(err.Error(), "reading the encoding of the database: ") {
		t.Errorf("checkEncoding with an ended context = %v, want the read error wrapped with ErrUnreachable", err)
	}
}

// The pool comes with the DBaaS client's limits, one second here, and the
// wait for the lock lasts longer than that: the session that took the lock
// must be the one that migrates.
func TestRun_KeepsOneSessionThroughALongWaitForTheLock(t *testing.T) {
	config := pgtest.Database(t)
	holder, err := pgx.ConnectConfig(context.Background(), config)
	if err != nil {
		t.Fatalf("connect the holder: %v", err)
	}
	if _, err := holder.Exec(context.Background(), "SELECT pg_advisory_lock(4242)"); err != nil {
		_ = holder.Close(context.Background())
		t.Fatalf("hold the lock: %v", err)
	}
	unlocked := make(chan struct{})
	time.AfterFunc(2500*time.Millisecond, func() {
		defer close(unlocked)
		_, _ = holder.Exec(context.Background(), "SELECT pg_advisory_unlock(4242)")
	})
	defer func() {
		<-unlocked
		_ = holder.Close(context.Background())
	}()

	var lockPID, migrationPID int
	cfg := testConfig(config, migrations(migrate.Migration{
		Name: "20260101000001_pid",
		Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) (err error) {
			migrationPID, err = backendPID(ctx, migrator.DB())
			return err
		},
	}))
	cfg.afterLock = func(ctx context.Context, db *bun.DB) (err error) {
		lockPID, err = backendPID(ctx, db)
		return err
	}
	start := time.Now()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("run: %v", err)
	}
	if waited := time.Since(start); waited < 2*time.Second {
		t.Fatalf("run took %s, want it to wait for the lock longer than the pool's 1s limits", waited)
	}
	if lockPID == 0 || migrationPID != lockPID {
		t.Errorf("the lock was taken in backend %d and the migration ran in backend %d, want one backend", lockPID, migrationPID)
	}
}

// A migration that leaves the session idle for longer than the pool's
// one-second limits keeps it: the pool closes no connection of the migrator.
func TestRun_KeepsTheLockedSessionThroughAPauseInAMigration(t *testing.T) {
	config := pgtest.Database(t)
	var before, after int
	cfg := testConfig(config, migrations(migrate.Migration{
		Name: "20260101000001_pause",
		Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) (err error) {
			if before, err = backendPID(ctx, migrator.DB()); err != nil {
				return err
			}
			time.Sleep(2500 * time.Millisecond)
			after, err = backendPID(ctx, migrator.DB())
			return err
		},
	}))
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("run: %v", err)
	}
	if before == 0 || after != before {
		t.Errorf("the migration ran in backend %d before the pause and in backend %d after it, want one backend",
			before, after)
	}
}

// After the lock, every new connection of the migrator's pools is refused
// before it opens; before the lock, connections open and close freely.
func TestFence_RefusesNewConnectionsOnlyAfterTheLock(t *testing.T) {
	config := pgtest.Database(t)
	cfg := testConfig(config, migrations(createItems))

	before := stdlib.OpenDB(*config, cfg.Fence.Option())
	before.SetMaxIdleConns(0)
	for i := range 3 {
		if err := before.Ping(); err != nil {
			t.Fatalf("ping %d before the lock: %v", i+1, err)
		}
	}
	_ = before.Close()

	var refused, sessions int
	cfg.afterLock = func(ctx context.Context, db *bun.DB) error {
		other := stdlib.OpenDB(*config, cfg.Fence.Option())
		defer func() { _ = other.Close() }()
		for range 10 {
			if err := other.PingContext(ctx); errors.Is(err, ErrFenced) {
				refused++
			}
		}
		return db.QueryRowContext(ctx, "SELECT count(*) FROM pg_stat_activity WHERE application_name = ?",
			config.RuntimeParams["application_name"]).Scan(&sessions)
	}
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("run: %v", err)
	}
	if refused != 10 {
		t.Errorf("%d of 10 connections after the lock were refused, want 10", refused)
	}
	if sessions != 1 {
		t.Errorf("%d sessions of the migrator after the lock, want 1", sessions)
	}
}

// ADR-0109 R13/R14: a database session that ends after the lock stops the
// attempt with ErrSessionLost (not ErrUnreachable) so Start retries from the
// beginning, whichever migration step was running.
func TestRun_MarksLostLockedSessionRetryable(t *testing.T) {
	for _, tt := range []struct {
		name      string
		dropAt    func(t *testing.T, cfg *Config)
		tableKept bool // whether the table of the migration exists after the stop
		wantStep  string
	}{
		{name: "before the migrator's init", wantStep: "migrator init", dropAt: endSessionAfterLock},
		{name: "inside the migration", wantStep: "migrate: 20260101000001_items: up: ", dropAt: endSessionInsideMigration},
		{name: "between the migration's commit and its mark", wantStep: "migrate: 20260101000001_items: marking it applied: ",
			tableKept: true, dropAt: endSessionBeforeMark},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stopAndStartAgain(t, tt.dropAt, tt.tableKept, tt.wantStep)
		})
	}
}

// stopAndStartAgain runs a start whose locked session dropAt ends, and checks
// that it stops at wantStep with ErrSessionLost (not ErrUnreachable), that the
// table of the migration exists after the stop exactly when tableKept, and that
// the next start applies the migration once.
func stopAndStartAgain(t *testing.T, dropAt func(t *testing.T, cfg *Config), tableKept bool, wantStep string) {
	config := pgtest.Database(t)
	cfg := testConfig(config, migrations(createItems))
	dropAt(t, &cfg)
	err := Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), wantStep) {
		t.Fatalf("run = %v, want an error containing %q", err, wantStep)
	}
	if !errors.Is(err, ErrSessionLost) {
		t.Errorf("run = %v, want error wrapping ErrSessionLost", err)
	}
	if errors.Is(err, ErrUnreachable) {
		t.Errorf("run = %v, want error not wrapping ErrUnreachable", err)
	}
	if got := tableExists(t, config, "items"); got != tableKept {
		t.Errorf("table items exists = %v after the stop, want %v", got, tableKept)
	}
	if err := Run(context.Background(), testConfig(config, migrations(createItems))); err != nil {
		t.Fatalf("the next start: %v", err)
	}
	if got := applied(t, config); len(got) != 1 {
		t.Errorf("applied migrations after the next start = %q, want one", got)
	}
	t.Logf("stopped with: %v", err)
}

// endSessionAfterLock ends the session of the migrator right after it takes
// the lock, before the migrator's init.
func endSessionAfterLock(t *testing.T, cfg *Config) {
	cfg.afterLock = func(ctx context.Context, db *bun.DB) error {
		pid, err := backendPID(ctx, db)
		if err == nil {
			terminate(t, pid)
		}
		return err
	}
}

// endSessionInsideMigration ends the session of the migrator inside the
// transaction of the migration, after it creates the table.
func endSessionInsideMigration(t *testing.T, cfg *Config) {
	cfg.Migrations = migrations(migrate.Migration{Name: createItems.Name,
		Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
			return migrator.DB().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
				if _, err := tx.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS items (id int PRIMARY KEY)"); err != nil {
					return err
				}
				var pid int
				if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
					return err
				}
				terminate(t, pid)
				_, err := tx.ExecContext(ctx, "SELECT 1")
				return err
			})
		}})
}

// endSessionBeforeMark ends the session of the migrator after the migration
// commits and before the migrator marks it applied.
func endSessionBeforeMark(t *testing.T, cfg *Config) {
	cfg.Migrations = migrations(migrate.Migration{Name: createItems.Name,
		Up: func(ctx context.Context, migrator *migrate.Migrator, m *migrate.Migration) error {
			if err := inTx("CREATE TABLE IF NOT EXISTS items (id int PRIMARY KEY)")(ctx, migrator, m); err != nil {
				return err
			}
			pid, err := backendPID(ctx, migrator.DB())
			if err == nil {
				terminate(t, pid)
			}
			return err
		}})
}

func TestRun_StopsWhenAnotherSessionHoldsTheLockPastTheWait(t *testing.T) {
	config := pgtest.Database(t)
	holder, err := pgx.ConnectConfig(context.Background(), config)
	if err != nil {
		t.Fatalf("connect the holder: %v", err)
	}
	defer func() { _ = holder.Close(context.Background()) }()
	if _, err := holder.Exec(context.Background(), "SELECT pg_advisory_lock(4242)"); err != nil {
		t.Fatalf("hold the lock: %v", err)
	}
	cfg := testConfig(config, migrations(createItems))
	cfg.MigrationTimeout = time.Second
	cfg.TableLockTimeout = 500 * time.Millisecond
	start := time.Now()
	err = Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "advisory lock 4242") || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
		t.Fatalf("run = %v, want a non-retryable error that names advisory lock 4242", err)
	}
	if waited := time.Since(start); waited < time.Second {
		t.Errorf("run stopped after %s, want at least the wait of 1s", waited)
	}
	if tableExists(t, config, "bun_migrations") {
		t.Error("the migrator's table exists, want no query of the migrator without the lock")
	}
}

// ADR-0109 R13/R14: a session terminated while waiting for the advisory lock
// returns ErrSessionLost (not ErrUnreachable) even when LockPoll > 1s (which
// would trigger pgx stdlib ResetSession if the connection were unpinned) or
// when the session ends right after SELECT 1 before the first lock try.
func TestRun_MarksSessionEndedWhileWaitingForLockRetryable(t *testing.T) {
	t.Run("during polling with LockPoll > 1s", func(t *testing.T) {
		config := pgtest.Database(t)
		holder := pgtest.Connect(t, config)
		if _, err := holder.Exec(context.Background(), "SELECT pg_advisory_lock(4242)"); err != nil {
			t.Fatalf("hold the lock: %v", err)
		}
		cfg := testConfig(config, migrations(createItems))
		cfg.LockPoll = 1100 * time.Millisecond
		done := make(chan error, 1)
		go func() { done <- Run(context.Background(), cfg) }()

		admin := pgtest.Admin(t)
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			var ended int
			if err := admin.QueryRow(context.Background(), "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity "+
				"WHERE datname = $1 AND pid <> pg_backend_pid() AND query LIKE '%pg_try_advisory_lock%'",
				config.Database).Scan(&ended); err != nil {
				t.Fatalf("end the session that waits for the lock: %v", err)
			}
			if ended > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no session tried the lock within 5s")
			}
		}

		var err error
		select {
		case err = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("run still waits 5s after its session ended")
		}
		const want = "taking advisory lock 4242: "
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("run = %v, want an error containing %q", err, want)
		}
		if !errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
			t.Errorf("run = %v, want error wrapping ErrSessionLost and not ErrUnreachable", err)
		}
		if tableExists(t, config, "bun_migrations") {
			t.Error("the migrator's table exists, want no query of the migrator without the lock")
		}
	})

	t.Run("dropped right after SELECT 1 before encoding query", func(t *testing.T) {
		config := pgtest.Database(t)
		proxied := config.Copy()
		proxied.Host, proxied.Port = dropAfterProxy(t, config, "pg_encoding_to_char")
		cfg := testConfig(proxied, migrations(createItems))
		err := Run(context.Background(), cfg)
		if !errors.Is(err, ErrUnreachable) {
			t.Errorf("run with TCP drop on encoding query = %v, want ErrUnreachable", err)
		}
	})

	t.Run("dropped right before first lock try", func(t *testing.T) {
		config := pgtest.Database(t)
		proxied := config.Copy()
		proxied.Host, proxied.Port = dropAfterProxy(t, config, "pg_try_advisory_lock")
		cfg := testConfig(proxied, migrations(createItems))
		err := Run(context.Background(), cfg)
		if !errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
			t.Errorf("run with TCP drop on first lock try = %v, want ErrSessionLost (not ErrUnreachable)", err)
		}
	})
}

// An unlock the server does not answer handles parent cancellation, per-try
// CheckTimeout (ErrSessionLost), combined MigrationTimeout expiry (R10 stop),
// and post-unlock deadline expiry after released == true (R10 stop).
func TestRun_StopsWhenTheServerDoesNotAnswerTheUnlock(t *testing.T) {
	t.Run("parent context ends before CheckTimeout", func(t *testing.T) {
		config := pgtest.Database(t)
		proxied := config.Copy()
		proxied.Host, proxied.Port = lockProxy(t, config, "pg_advisory_unlock", frozen)
		cfg := testConfig(proxied, migrations(createItems))
		cfg.CheckTimeout = 5 * time.Second
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		err := Run(ctx, cfg)
		const want = "releasing advisory lock 4242: "
		if err == nil || !strings.HasPrefix(err.Error(), want) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrSessionLost) {
			t.Errorf("run = %v, want non-retryable error starting with %q and wrapping context.DeadlineExceeded", err, want)
		}
	})

	t.Run("frozen unlock expires at CheckTimeout as ErrSessionLost and closes session", func(t *testing.T) {
		config := pgtest.Database(t)
		proxied := config.Copy()
		proxied.Host, proxied.Port = lockProxy(t, config, "pg_advisory_unlock", frozen)
		cfg := testConfig(proxied, migrations(createItems))
		cfg.CheckTimeout = 400 * time.Millisecond
		cfg.MigrationTimeout = 10 * time.Second
		cfg.TableLockTimeout = 2 * time.Second
		err := Run(context.Background(), cfg)
		if err == nil || !errors.Is(err, ErrSessionLost) || !strings.Contains(err.Error(), "releasing advisory lock 4242") {
			t.Fatalf("run = %v, want ErrSessionLost naming releasing advisory lock 4242", err)
		}
		waitAdvisoryLockFree(t, config, 4242, 2*time.Second)
	})

	t.Run("combined MigrationTimeout expires during unlock as non-retryable R10 stop", func(t *testing.T) {
		config := pgtest.Database(t)
		proxied := config.Copy()
		proxied.Host, proxied.Port = lockProxy(t, config, "pg_advisory_unlock", frozen)
		cfg := testConfig(proxied, migrations(createItems))
		cfg.CheckTimeout = 2 * time.Second
		cfg.MigrationTimeout = 700 * time.Millisecond
		cfg.TableLockTimeout = 300 * time.Millisecond
		err := Run(context.Background(), cfg)
		if err == nil || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) ||
			!strings.Contains(err.Error(), "releasing advisory lock 4242") {
			t.Fatalf("run = %v, want non-retryable R10 error naming releasing advisory lock 4242", err)
		}
		waitAdvisoryLockFree(t, config, 4242, 2*time.Second)
	})

	t.Run("post-unlock deadline expiry and parent cancel after released == true are non-retryable", func(t *testing.T) {
		t.Run("deadline exceeded after released == true", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fence := &Fence{}
				var hookRan bool
				stub := &postUnlockStubConn{
					onUnlock: func() {
						hookRan = true
						time.Sleep(120 * time.Millisecond)
					},
				}
				cfg := Config{
					Open: func(context.Context) (*bun.DB, error) {
						return bun.NewDB(sql.OpenDB(&singleStubConnector{conn: stub}), pgdialect.New()), nil
					},
					Fence:            fence,
					LockKey:          4242,
					MigrationTimeout: 80 * time.Millisecond,
					TableLockTimeout: 40 * time.Millisecond,
					LockPoll:         10 * time.Millisecond,
					CheckTimeout:     time.Second,
					Migrations:       migrations(createItems),
				}
				err := Run(context.Background(), cfg)
				if !hookRan {
					t.Fatal("onUnlock hook did not run")
				}
				if !errors.Is(err, errMigrationBudgetExceeded) || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) ||
					!strings.Contains(err.Error(), "releasing advisory lock 4242") {
					t.Fatalf("Run(deadline past released==true) = %v, want non-retryable errMigrationBudgetExceeded naming advisory lock 4242", err)
				}
			})
		})

		t.Run("parent ctx canceled after released == true", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				fence := &Fence{}
				var hookRan bool
				stub := &postUnlockStubConn{
					onUnlock: func() {
						hookRan = true
						cancel()
					},
				}
				cfg := Config{
					Open: func(context.Context) (*bun.DB, error) {
						return bun.NewDB(sql.OpenDB(&singleStubConnector{conn: stub}), pgdialect.New()), nil
					},
					Fence:            fence,
					LockKey:          4242,
					MigrationTimeout: 2 * time.Second,
					TableLockTimeout: 500 * time.Millisecond,
					LockPoll:         10 * time.Millisecond,
					CheckTimeout:     time.Second,
					Migrations:       migrations(createItems),
				}
				err := Run(ctx, cfg)
				if !hookRan {
					t.Fatal("onUnlock hook did not run")
				}
				if !errors.Is(err, context.Canceled) || errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) ||
					!strings.Contains(err.Error(), "releasing advisory lock 4242") {
					t.Fatalf("Run(parent cancel after released==true) = %v, want non-retryable context.Canceled naming advisory lock 4242", err)
				}
			})
		})
	})
}

type singleStubConnector struct {
	conn *postUnlockStubConn
}

func (c *singleStubConnector) Connect(context.Context) (driver.Conn, error) { return c.conn, nil }
func (*singleStubConnector) Driver() driver.Driver                          { return nil }

// postUnlockStubConn is a minimal driver.Conn that answers Run's startup,
// migrator, and unlock queries and runs onUnlock right before returning
// released=true, err=nil for pg_advisory_unlock so pgstart.go's post-unlock
// recheck runs deterministically.
type postUnlockStubConn struct {
	onUnlock func()
}

func (*postUnlockStubConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not implemented")
}
func (*postUnlockStubConn) Close() error              { return nil }
func (*postUnlockStubConn) Begin() (driver.Tx, error) { return stubTx{}, nil }
func (*postUnlockStubConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return stubTx{}, nil
}
func (*postUnlockStubConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}
func (c *postUnlockStubConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	upper := strings.ToUpper(query)
	switch {
	case strings.Contains(query, "pg_encoding_to_char"):
		return &stubRows{
			cols: []string{"current_database", "pg_encoding_to_char", "backend_start", "pg_postmaster_start_time", "set_config"},
			rows: [][]driver.Value{{"stubdb", "UTF8", "2026-01-01T00:00:00.000000Z", "2026-01-01T00:00:00.000000Z", "1s"}},
		}, nil
	case strings.Contains(query, "pg_try_advisory_lock"):
		return &stubRows{cols: []string{"set_config", "pg_try_advisory_lock"}, rows: [][]driver.Value{{"80ms", true}}}, nil
	case strings.Contains(query, "pg_advisory_unlock"):
		if c.onUnlock != nil {
			c.onUnlock()
		}
		return &stubRows{cols: []string{"pg_advisory_unlock"}, rows: [][]driver.Value{{true}}}, nil
	case strings.Contains(query, "bun_migrations") && strings.Contains(upper, "INSERT"):
		return &stubRows{cols: []string{"id", "migrated_at"}, rows: [][]driver.Value{{int64(1), time.Now()}}}, nil
	case strings.Contains(query, "bun_migrations") && strings.Contains(upper, "SELECT"):
		return &stubRows{cols: []string{"id", "name", "group_id", "migrated_at"}, rows: nil}, nil
	default:
		return &stubRows{cols: []string{"ok"}, rows: [][]driver.Value{{int64(1)}}}, nil
	}
}

type stubTx struct{}

func (stubTx) Commit() error   { return nil }
func (stubTx) Rollback() error { return nil }

type stubRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *stubRows) Columns() []string { return r.cols }
func (r *stubRows) Close() error      { return nil }
func (r *stubRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

// A migration that releases the advisory lock itself makes the start fail at
// the unlock, after the migration is applied.
func TestRun_FailsWhenAMigrationReleasedTheLock(t *testing.T) {
	config := pgtest.Database(t)
	err := Run(context.Background(), testConfig(config, migrations(migrate.Migration{
		Name: "20260101000001_unlock",
		Up: func(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
			_, err := migrator.DB().ExecContext(ctx, "SELECT pg_advisory_unlock(4242)")
			return err
		},
	})))
	const want = "releasing advisory lock 4242: the session did not hold it"
	if err == nil || err.Error() != want {
		t.Errorf("run = %v, want %q", err, want)
	}
	if got := applied(t, config); len(got) != 1 || got[0] != "20260101000001_unlock" {
		t.Errorf("applied migrations = %q, want [20260101000001_unlock]", got)
	}
}

// An error of bun's Migrate before the first migration runs, here for an empty
// set of migrations, names the migrate step and no migration.
func TestRun_NamesOnlyTheMigrateStepWhenNoMigrationRan(t *testing.T) {
	config := pgtest.Database(t)
	err := Run(context.Background(), testConfig(config, migrations()))
	if err == nil || !strings.HasPrefix(err.Error(), "migrate: ") ||
		strings.Contains(err.Error(), "marking it applied") || strings.Contains(err.Error(), "%!") {
		t.Errorf("run = %v, want an error of the migrate step that names no migration", err)
	}
}

// ADR-0109 R11: a migration runs in one transaction, so a failure leaves
// nothing of it, and it is not marked as applied, whether the failure comes
// from a statement or from the COMMIT.
func TestRun_LeavesNothingOfAFailedMigration(t *testing.T) {
	for _, tt := range []struct {
		name  string
		stmts []string
	}{
		{"a statement fails", []string{
			"CREATE TABLE items (id int PRIMARY KEY)",
			"SELECT * FROM no_such_table",
		}},
		{"the commit fails", []string{
			"CREATE TABLE items (id int PRIMARY KEY)",
			"CREATE TABLE refs (item int REFERENCES items DEFERRABLE INITIALLY DEFERRED)",
			"INSERT INTO refs VALUES (1)",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := pgtest.Database(t)
			failing := migrate.Migration{Name: "20260101000002_failing", Up: inTx(tt.stmts...)}
			err := Run(context.Background(), testConfig(config, migrations(failing)))
			if err == nil || !strings.Contains(err.Error(), failing.Name) {
				t.Fatalf("run = %v, want an error that names %s", err, failing.Name)
			}
			if errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) {
				t.Errorf("run = %v, want non-retryable deterministic migration failure", err)
			}
			if tableExists(t, config, "items") {
				t.Error("table items exists after the failed migration, want its transaction rolled back")
			}
			if got := applied(t, config); len(got) != 0 {
				t.Errorf("applied migrations = %q, want none", got)
			}
		})
	}
}

// The connection check ends at CheckTimeout, as an error the caller retries,
// whether Open or the SELECT 1 after it does not return.
func TestRun_EndsTheConnectionCheckAtCheckTimeout(t *testing.T) {
	for _, tt := range []struct {
		name string
		open func(t *testing.T, fence *Fence) func(context.Context) (*bun.DB, error)
	}{
		{name: "a server that accepts the connection and never answers",
			open: func(t *testing.T, fence *Fence) func(context.Context) (*bun.DB, error) {
				return OpenWith(silentServer(t), fence, clientDefaults)
			}},
		{name: "an Open that does not return",
			open: func(*testing.T, *Fence) func(context.Context) (*bun.DB, error) {
				return func(ctx context.Context) (*bun.DB, error) {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(5 * time.Second):
						return nil, errors.New("the context of the connection check did not reach Open")
					}
				}
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fence := &Fence{}
			cfg := Config{Open: tt.open(t, fence), Fence: fence, LockKey: 4242, MigrationTimeout: 10 * time.Second,
				TableLockTimeout: 5 * time.Second, LockPoll: 50 * time.Millisecond, CheckTimeout: 500 * time.Millisecond,
				Migrations: migrations(createItems)}
			start := time.Now()
			err := Run(context.Background(), cfg)
			if !errors.Is(err, ErrUnreachable) {
				t.Fatalf("run = %v, want an error the caller retries", err)
			}
			if took := time.Since(start); took > 3*time.Second {
				t.Errorf("run = %v after %s, want it after about the check's 500ms", err, took)
			}
		})
	}
}

// silentServer returns the connection properties of a server that accepts
// every connection and never answers.
func silentServer(t *testing.T) *pgx.ConnConfig {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
		}
	}()
	config, err := pgx.ParseConfig("postgres://u:p@" + listener.Addr().String() + "/db?sslmode=disable")
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	return config
}

// ADR-0109 R13/R14: a server that stops answering during the lock wait ends
// the try at CheckTimeout with ErrSessionLost (not ErrUnreachable) so Start
// retries with a fresh session.
func TestRun_MarksSilentServerDuringLockWaitRetryable(t *testing.T) {
	config := pgtest.Database(t)
	proxied := config.Copy()
	proxied.Host, proxied.Port = lockProxy(t, config, "pg_try_advisory_lock", frozen)
	cfg := testConfig(proxied, migrations(createItems))
	cfg.CheckTimeout = 500 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	err := Run(ctx, cfg)
	took := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "taking advisory lock 4242: the server did not answer within 500ms") ||
		!errors.Is(err, ErrSessionLost) || errors.Is(err, ErrUnreachable) || took > 2500*time.Millisecond {
		t.Errorf("run = %v after %s, want ErrSessionLost (not ErrUnreachable) naming the lock and its 500ms, "+
			"after about 500ms", err, took)
	}
}

// MigrationTimeout ends a try the server has not answered yet, so the lock is
// never taken after it, whether or not another session holds it.
func TestRun_StopsAtTheLockWaitWhileATryIsStillRunning(t *testing.T) {
	for _, tt := range []struct {
		name string
		held bool
	}{
		{name: "another session holds the lock", held: true},
		{name: "the lock is free", held: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := pgtest.Database(t)
			if tt.held {
				holder := pgtest.Connect(t, config)
				if _, err := holder.Exec(context.Background(), "SELECT pg_advisory_lock(4242)"); err != nil {
					t.Fatalf("hold the lock: %v", err)
				}
			}
			proxied := config.Copy()
			proxied.Host, proxied.Port = lockProxy(t, config, "pg_try_advisory_lock", 400*time.Millisecond)
			cfg := testConfig(proxied, migrations(createItems))
			cfg.MigrationTimeout = 200 * time.Millisecond
			cfg.TableLockTimeout = 100 * time.Millisecond
			err := Run(context.Background(), cfg)
			const want = "taking advisory lock 4242: not taken within 200ms, the last try had no answer when the wait ended: "
			if err == nil || !strings.HasPrefix(err.Error(), want) || errors.Is(err, ErrSessionLost) {
				t.Errorf("run = %v, want non-retryable error starting with %q", err, want)
			}
			if tableExists(t, config, "bun_migrations") {
				t.Error("the migrator's table exists, want no query of the migrator without the lock")
			}
		})
	}
}

// MigrationTimeout also ends the pause between two tries.
func TestRun_StopsAtTheLockWaitDuringThePauseBetweenTries(t *testing.T) {
	config := pgtest.Database(t)
	holder := pgtest.Connect(t, config)
	if _, err := holder.Exec(context.Background(), "SELECT pg_advisory_lock(4242)"); err != nil {
		t.Fatalf("hold the lock: %v", err)
	}
	cfg := testConfig(config, migrations(createItems))
	cfg.MigrationTimeout = 200 * time.Millisecond
	cfg.TableLockTimeout = 100 * time.Millisecond
	cfg.LockPoll = 5 * time.Second
	start := time.Now()
	err := Run(context.Background(), cfg)
	took := time.Since(start)
	const want = "taking advisory lock 4242: another session held it for 200ms"
	if err == nil || err.Error() != want || errors.Is(err, ErrSessionLost) || took > 2*time.Second {
		t.Errorf("run = %v after %s, want %q after about 200ms, not after the pause of 5s", err, took, want)
	}
}

// The end of the context ends the wait for the lock, during a try or during
// the pause after one, and the error carries it rather than a lock held for
// MigrationTimeout.
func TestRun_StopsWhenItsContextEndsWhileWaitingForTheLock(t *testing.T) {
	for _, tt := range []struct {
		name     string
		tryDelay time.Duration
		poll     time.Duration
		useProxy bool
	}{
		{name: "during the pause between tries on a reachable server", tryDelay: 0, poll: 5 * time.Second, useProxy: false},
		{name: "during a try behind a stalled proxy", tryDelay: 2 * time.Second, poll: 50 * time.Millisecond, useProxy: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := pgtest.Database(t)
			holder := pgtest.Connect(t, config)
			if _, err := holder.Exec(context.Background(), "SELECT pg_advisory_lock(4242)"); err != nil {
				t.Fatalf("hold the lock: %v", err)
			}
			target := config
			if tt.useProxy {
				proxied := config.Copy()
				proxied.Host, proxied.Port = lockProxy(t, config, "pg_try_advisory_lock", tt.tryDelay)
				target = proxied
			}
			cfg := testConfig(target, migrations(createItems))
			cfg.MigrationTimeout = 10 * time.Second
			cfg.TableLockTimeout = 5 * time.Second
			cfg.LockPoll = tt.poll
			if tt.useProxy {
				cfg.CheckTimeout = 500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			err := Run(ctx, cfg)
			took := time.Since(start)
			const want = "taking advisory lock 4242: "
			if err == nil || !strings.HasPrefix(err.Error(), want) || !errors.Is(err, context.DeadlineExceeded) ||
				strings.Contains(err.Error(), "another session held it") || errors.Is(err, ErrSessionLost) || took > 2*time.Second {
				t.Errorf("run = %v after %s, want a non-retryable error that begins with %q and wraps context.DeadlineExceeded, "+
					"after about 300ms", err, took, want)
			}
			if tableExists(t, config, "bun_migrations") {
				t.Error("the migrator's table exists, want no query of the migrator without the lock")
			}
		})
	}
}

// A transient failure or timeout while querying the database encoding wraps
// ErrUnreachable so Start stays in its retry loop (a confirmed non-UTF8
// encoding is covered by TestRun_StopsBeforeTheLockOnADatabaseNotInUTF8).
func TestRun_EncodingQueryFailureWrapsErrUnreachable(t *testing.T) {
	config := pgtest.Database(t)
	proxied := config.Copy()
	proxied.Host, proxied.Port = lockProxy(t, config, "pg_encoding_to_char", frozen)
	cfg := testConfig(proxied, migrations(createItems))
	cfg.CheckTimeout = 300 * time.Millisecond
	err := Run(context.Background(), cfg)
	if !errors.Is(err, ErrUnreachable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Run with frozen encoding query = %v, want error wrapping ErrUnreachable and context.DeadlineExceeded", err)
	}
	if tableExists(t, config, "bun_migrations") {
		t.Error("bun_migrations exists, want no migration query after failed encoding check")
	}
}

// checkEncoding gets its own CheckTimeout budget separate from Open + SELECT 1,
// so two queries that each take more than half of CheckTimeout (sum > CheckTimeout,
// each < CheckTimeout) still succeed.
func TestRun_EncodingQueryGetsItsOwnCheckTimeout(t *testing.T) {
	config := pgtest.Database(t)
	proxied := config.Copy()
	proxied.Host, proxied.Port = lockProxy(t, config, "SELECT ", 300*time.Millisecond)
	cfg := testConfig(proxied, migrations(createItems))
	cfg.CheckTimeout = 500 * time.Millisecond
	if err := Run(context.Background(), cfg); err != nil {
		t.Errorf("Run with 300ms per SELECT and 500ms CheckTimeout = %v, want nil", err)
	}
}

// frozen is the delay of [lockProxy] that never forwards.
const frozen time.Duration = -1

// lockProxy forwards connections to the server of config. Each chunk a client
// sends whose text contains call, such as "pg_try_advisory_lock", is
// forwarded after delay. With [frozen], that chunk and everything after it on
// the connection, in both directions, is never forwarded. It returns the host
// and the port it listens on.
func lockProxy(t *testing.T, config *pgx.ConnConfig, call string, delay time.Duration) (string, uint16) {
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
			var stopped atomic.Bool
			go forwardToServer(client, server, call, delay, &stopped)
			go forwardToClient(server, client, &stopped)
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", uint16(addr.Port)
}

// forwardToServer copies what client sends to server. A chunk whose text
// contains call is forwarded after delay; with [frozen], it sets stopped, and
// neither that chunk nor any after it is forwarded. It closes server when
// client stops sending.
func forwardToServer(client, server net.Conn, call string, delay time.Duration, stopped *atomic.Bool) {
	defer func() { _ = server.Close() }()
	buf := make([]byte, 32*1024)
	for {
		n, err := client.Read(buf)
		if err != nil {
			return
		}
		if strings.Contains(string(buf[:n]), call) {
			if delay == frozen {
				stopped.Store(true)
			} else {
				time.Sleep(delay)
			}
		}
		if stopped.Load() {
			continue
		}
		if _, err := server.Write(buf[:n]); err != nil {
			return
		}
	}
}

// forwardToClient copies what server sends to client until stopped is set.
func forwardToClient(server, client net.Conn, stopped *atomic.Bool) {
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
}
