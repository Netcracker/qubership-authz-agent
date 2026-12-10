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

// Package pgstart migrates the schema of authz-policy-admin at start, with
// every query of the migrator in the one session that holds a PostgreSQL
// advisory lock, so that replicas starting together migrate one at a time.
package pgstart

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/migrate"
)

// ErrFenced is the error of a connection that a pool asks for after its
// [Fence] closed.
var ErrFenced = errors.New("a new connection of the migrator after the advisory lock was taken")

// Fence refuses every new connection of the pools it is passed to, from the
// moment [Run] takes the advisory lock. The session that holds the lock is
// then the only one the migrator can use, and a query that would need
// another session fails instead of running without the lock.
type Fence struct{ closed atomic.Bool }

// Option returns the option that passes f to [stdlib.OpenDB]. The refusal
// comes before the connection is opened, so no refused session is left open.
func (f *Fence) Option() stdlib.OptionOpenDB {
	return stdlib.OptionBeforeConnect(func(context.Context, *pgx.ConnConfig) error {
		if f.closed.Load() {
			return ErrFenced
		}
		return nil
	})
}

// Narrow keeps db to one connection that is never closed for its age or for
// being idle, so the session that takes the advisory lock is the session that
// runs the migrations, however long the wait for the lock takes.
func Narrow(db *bun.DB) {
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
}

// Check runs SELECT 1 on db and fails unless it answers within timeout. A
// pool can be returned without one open connection, and a server that
// accepts TCP and never answers would otherwise hold the start forever.
func Check(ctx context.Context, db *bun.DB, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err := db.ExecContext(ctx, "SELECT 1")
	return err
}

// Config is what [Run] needs.
type Config struct {
	// Open returns the pool of the migrator, opened with [Fence.Option] of
	// Fence, so that the fence can refuse its new connections.
	Open func(context.Context) (*bun.DB, error)
	// Fence is the fence of the pool that Open returns.
	Fence *Fence
	// LockKey is the key of the advisory lock.
	LockKey int64
	// LockWait is how long Run keeps trying the lock, counted from the first
	// try. A try or a pause still running when it passes is cut short, so Run
	// never takes the lock later than LockWait after the first try.
	LockWait time.Duration
	// LockPoll is the pause between two tries of the lock.
	LockPoll time.Duration
	// CheckTimeout bounds three things: the connection check (the call of Open
	// and the SELECT 1 after it together), the database encoding query, and
	// each try of the lock, which LockWait also cuts short.
	CheckTimeout time.Duration
	// Migrations are the migrations to apply.
	Migrations *migrate.Migrations

	// afterLock, when set, runs right after the lock is taken; tests use it.
	afterLock func(context.Context, *bun.DB) error
}

// ErrUnreachable marks an error of Open, of the connection check, or of
// querying the database encoding: the caller may retry, since no query of the
// migrator has run yet.
var ErrUnreachable = errors.New("connection check")

// Run opens the migrator's pool, narrows it, checks the connection and the
// encoding of the database, takes the advisory lock, applies the migrations
// that are not marked as applied, and releases the lock. An error of Open, of
// the connection check, or of querying the database encoding wraps
// [ErrUnreachable]; any later error names the step that failed. A database
// whose encoding is not UTF8 fails Run before the lock, without wrapping
// [ErrUnreachable], with an error that names the encoding (ADR-0109 R19).
func Run(ctx context.Context, cfg Config) (err error) {
	checkCtx, cancel := context.WithTimeout(ctx, cfg.CheckTimeout)
	defer cancel()
	db, err := cfg.Open(checkCtx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("closing the migrator's pool: %w", closeErr)
		}
	}()
	Narrow(db)
	if err := Check(checkCtx, db, cfg.CheckTimeout); err != nil {
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	encCtx, encCancel := context.WithTimeout(ctx, cfg.CheckTimeout)
	defer encCancel()
	if err := checkEncoding(encCtx, db); err != nil {
		return err
	}
	if err := waitForLock(ctx, db, cfg); err != nil {
		return err
	}
	cfg.Fence.closed.Store(true)
	if cfg.afterLock != nil {
		if err := cfg.afterLock(ctx, db); err != nil {
			return err
		}
	}
	migrator := migrate.NewMigrator(db, cfg.Migrations, migrate.WithMarkAppliedOnSuccess(true))
	if err := migrator.Init(ctx); err != nil {
		return fmt.Errorf("migrator init: %w", err)
	}
	if group, err := migrator.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", namedMigrationError(group, err))
	}
	var released bool
	if err := db.QueryRowContext(ctx, "SELECT pg_advisory_unlock(?)", cfg.LockKey).Scan(&released); err != nil {
		return fmt.Errorf("releasing advisory lock %d: %w", cfg.LockKey, err)
	}
	if !released {
		return fmt.Errorf("releasing advisory lock %d: the session did not hold it", cfg.LockKey)
	}
	return nil
}

// checkEncoding returns an error unless the database db is connected to has
// the encoding UTF8. jsonb in a database of another encoding refuses a string
// with a character that the encoding lacks, which a body in UTF-8 may hold.
func checkEncoding(ctx context.Context, db *bun.DB) error {
	var name, encoding string
	if err := db.QueryRowContext(ctx,
		"SELECT current_database(), pg_encoding_to_char(encoding) FROM pg_database WHERE datname = current_database()",
	).Scan(&name, &encoding); err != nil {
		return fmt.Errorf("%w: reading the encoding of the database: %w", ErrUnreachable, err)
	}
	if encoding != "UTF8" {
		return fmt.Errorf("the database %q has the encoding %s; authz-policy-admin needs a database with the encoding UTF8",
			name, encoding)
	}
	return nil
}

// Retry is how [Start] repeats [Run] while the database is unreachable.
type Retry struct {
	// First is the pause after the first failed attempt. Each later pause is
	// twice the one before it, up to Max.
	First, Max time.Duration
	// Warn reports an attempt that failed and the pause before the next one.
	// Start calls it for the first failure, and then at most once in each
	// WarnEvery.
	Warn      func(err error, attempts int, pause time.Duration)
	WarnEvery time.Duration
}

// Start calls [Run] until it returns nil, and repeats it after an error that
// wraps [ErrUnreachable] (an error of Open, of the connection check, or of
// querying the database encoding), which leaves nothing done. That includes
// connection properties Open cannot use, such as a url that does not parse:
// the source Open reads them from can change while Start waits. Any other
// error ends Start: a confirmed non-UTF8 encoding, an error of a step after
// the encoding check, and the end of ctx.
func Start(ctx context.Context, cfg Config, retry Retry) error {
	pause := retry.First
	var warned time.Time
	for attempts := 1; ; attempts++ {
		err := Run(ctx, cfg)
		switch {
		case err == nil:
			return nil
		case !errors.Is(err, ErrUnreachable):
			return err
		}
		if warned.IsZero() || time.Since(warned) >= retry.WarnEvery {
			retry.Warn(err, attempts, pause)
			warned = time.Now()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w; the start ended while waiting for the database: %w", err, ctx.Err())
		case <-time.After(pause):
		}
		pause = min(2*pause, retry.Max)
	}
}

// namedMigrationError returns err, which ended the migrations of group, with
// the name of the migration that was running in front of it. bun names the
// migration in the error of its Up and not in the error of marking it
// applied.
func namedMigrationError(group *migrate.MigrationGroup, err error) error {
	if group == nil || len(group.Migrations) == 0 {
		return err
	}
	name := group.Migrations[len(group.Migrations)-1].Name
	if strings.HasPrefix(err.Error(), name+": ") {
		return err
	}
	return fmt.Errorf("%s: marking it applied: %w", name, err)
}

// waitForLock tries pg_try_advisory_lock until a try takes it or
// cfg.LockWait has passed since the first try. A try the server does not
// answer within cfg.CheckTimeout ends the wait too. The error tells the two
// apart: a held lock only after a try answered false, a silent server only
// when the wait had time left.
func waitForLock(ctx context.Context, db *bun.DB, cfg Config) error {
	lockCtx, cancelLock := context.WithTimeout(ctx, cfg.LockWait)
	defer cancelLock()
	held := fmt.Errorf("taking advisory lock %d: another session held it for %s", cfg.LockKey, cfg.LockWait)
	for {
		var taken bool
		tryCtx, cancel := context.WithTimeout(lockCtx, cfg.CheckTimeout)
		err := db.QueryRowContext(tryCtx, "SELECT pg_try_advisory_lock(?)", cfg.LockKey).Scan(&taken)
		tryErr := tryCtx.Err()
		cancel()
		switch {
		case err == nil && taken:
			return nil
		case err == nil:
		case ctx.Err() != nil:
			return fmt.Errorf("taking advisory lock %d: %w", cfg.LockKey, err)
		case lockCtx.Err() != nil:
			return fmt.Errorf("taking advisory lock %d: not taken within %s, the last try had no answer "+
				"when the wait ended: %w", cfg.LockKey, cfg.LockWait, err)
		case errors.Is(tryErr, context.DeadlineExceeded):
			return fmt.Errorf("taking advisory lock %d: the server did not answer within %s: %w",
				cfg.LockKey, cfg.CheckTimeout, err)
		default:
			return fmt.Errorf("taking advisory lock %d: %w", cfg.LockKey, err)
		}
		select {
		case <-lockCtx.Done():
			if ctx.Err() != nil {
				return fmt.Errorf("taking advisory lock %d: %w", cfg.LockKey, ctx.Err())
			}
			return held
		case <-time.After(cfg.LockPoll):
		}
	}
}

// OpenWith returns an Open function over a pool that stdlib.OpenDB opens
// from config with the fence's option, the way the DBaaS client opens its
// pools from its SqlOptions; tests use it in place of the client.
func OpenWith(config *pgx.ConnConfig, fence *Fence, prepare func(*sql.DB)) func(context.Context) (*bun.DB, error) {
	return func(context.Context) (*bun.DB, error) {
		sqlDB := stdlib.OpenDB(*config, fence.Option())
		if prepare != nil {
			prepare(sqlDB)
		}
		return bun.NewDB(sqlDB, pgdialect.New()), nil
	}
}
