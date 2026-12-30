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
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/migrate"
)

// ErrFenced is the error of a connection that a pool asks for after its
// [Fence] closed.
var ErrFenced = errors.New("a new connection of the migrator after the advisory lock was taken")

const pinnedConnMetaKey = "pgstart.pinnedConnMeta"

type connectDialCtxKey struct{}

func isPGCancelRequestCaller() bool {
	var pcs [16]uintptr
	n := runtime.Callers(2, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	for {
		frame, more := frames.Next()
		if strings.HasSuffix(frame.Function, ".(*PgConn).CancelRequest") {
			return true
		}
		if !more {
			return false
		}
	}
}

// pinnedPeer records the exact dialed network, address, and TLS state of the
// winning PostgreSQL connection for one startup attempt.
type pinnedPeer struct {
	network string
	addr    string
	usedTLS bool
}

type resolvedCandidate struct {
	fallbackIdx int // -1 for primary, 0..len(Fallbacks)-1 for Fallbacks[i]
}

// pinnedConnMeta holds connection-specific config, lookup results, winning
// candidate index, and dialed peer metadata attached to one *pgconn.PgConn via
// CustomData so sibling connections opened under the same Fence cannot clobber
// the pinned session's cleanup target.
type pinnedConnMeta struct {
	mu                   sync.Mutex
	connCfg              *pgx.ConnConfig
	connectToken         any
	lookups              map[string][][]string
	candidatesBuilt      bool
	candidates           []resolvedCandidate
	nextDialOrdinal      int
	inValidateConnect    bool
	connected            bool
	peer                 pinnedPeer
	winningFallbackIdx   int
	hasWinningFallback   bool
	notPreferredFallback int
	hasNotPreferred      bool
}

func newPinnedConnMeta(cfg *pgx.ConnConfig, connectToken any) *pinnedConnMeta {
	return &pinnedConnMeta{
		connCfg:      cfg,
		connectToken: connectToken,
		lookups:      make(map[string][][]string),
	}
}

func (m *pinnedConnMeta) connConfig() *pgx.ConnConfig {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connCfg == nil {
		return nil
	}
	return m.connCfg.Copy()
}

func (m *pinnedConnMeta) recordHostLookup(host string, ips []string) {
	var cp []string
	if len(ips) > 0 {
		cp = append([]string(nil), ips...)
	}
	m.mu.Lock()
	m.lookups[host] = append(m.lookups[host], cp)
	m.mu.Unlock()
}

func (m *pinnedConnMeta) buildCandidatesLocked() {
	if m.candidatesBuilt {
		return
	}
	m.candidatesBuilt = true
	if m.connCfg == nil {
		return
	}
	type hostSpec struct {
		fallbackIdx int
		host        string
	}
	specs := make([]hostSpec, 0, 1+len(m.connCfg.Fallbacks))
	specs = append(specs, hostSpec{fallbackIdx: -1, host: m.connCfg.Host})
	for i, fb := range m.connCfg.Fallbacks {
		specs = append(specs, hostSpec{fallbackIdx: i, host: fb.Host})
	}
	consumed := make(map[string]int, len(m.lookups))
	for _, spec := range specs {
		if filepath.IsAbs(spec.host) {
			m.candidates = append(m.candidates, resolvedCandidate{fallbackIdx: spec.fallbackIdx})
			continue
		}
		idx := consumed[spec.host]
		results := m.lookups[spec.host]
		if idx >= len(results) {
			continue
		}
		consumed[spec.host] = idx + 1
		for range results[idx] {
			m.candidates = append(m.candidates, resolvedCandidate{fallbackIdx: spec.fallbackIdx})
		}
	}
}

func (m *pinnedConnMeta) nextDialCandidate(dialCallCtx context.Context) (fallbackIdx int, hasFallback bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connected || m.inValidateConnect {
		return 0, false
	}
	if m.connectToken != nil {
		if dialCallCtx == nil || dialCallCtx.Value(connectDialCtxKey{}) != m.connectToken {
			return 0, false
		}
	} else if isPGCancelRequestCaller() {
		return 0, false
	}
	m.buildCandidatesLocked()
	ordinal := m.nextDialOrdinal
	m.nextDialOrdinal++
	if ordinal < len(m.candidates) {
		return m.candidates[ordinal].fallbackIdx, true
	}
	if m.hasNotPreferred {
		return m.notPreferredFallback, true
	}
	return 0, false
}

func (m *pinnedConnMeta) setWinner(network, addr string, usedTLS bool, fallbackIdx int, hasFallback bool) {
	m.mu.Lock()
	m.peer = pinnedPeer{network: network, addr: addr, usedTLS: usedTLS}
	m.winningFallbackIdx = fallbackIdx
	m.hasWinningFallback = hasFallback
	m.mu.Unlock()
}

func (m *pinnedConnMeta) setInValidateConnect(in bool) {
	m.mu.Lock()
	m.inValidateConnect = in
	m.mu.Unlock()
}

func (m *pinnedConnMeta) recordNotPreferred() {
	m.mu.Lock()
	m.notPreferredFallback = m.winningFallbackIdx
	m.hasNotPreferred = m.hasWinningFallback
	m.mu.Unlock()
}

func (m *pinnedConnMeta) markConnected() {
	m.mu.Lock()
	m.connected = true
	m.mu.Unlock()
}

func (m *pinnedConnMeta) snapshot() (peer pinnedPeer, fallbackIdx int, hasFallback bool, resolvedHosts map[string][]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	peer = m.peer
	fallbackIdx = m.winningFallbackIdx
	hasFallback = m.hasWinningFallback
	if len(m.lookups) > 0 {
		resolvedHosts = make(map[string][]string, len(m.lookups))
		for host, batches := range m.lookups {
			for _, batch := range batches {
				if len(batch) > 0 {
					resolvedHosts[host] = append(resolvedHosts[host], batch...)
				}
			}
		}
	}
	return peer, fallbackIdx, hasFallback, resolvedHosts
}

// backendIdentity identifies the exact PostgreSQL backend and resolved server
// endpoint that holds the startup advisory lock so abandoned-lock cleanup
// cannot target a reused PID, a different database, or a failover server.
type backendIdentity struct {
	pid                uint32
	backendStartUTC    string
	postmasterStartUTC string
	dialNetwork        string
	dialAddr           string
	usedTLS            bool
	fallbackIdx        int
	hasFallbackIdx     bool
	resolvedHosts      map[string][]string
}

// dialScope tracks all network sockets dialed for one startup attempt,
// including out-of-band PostgreSQL CancelRequest dials, and isolates forced
// cleanup between retry attempts.
type dialScope struct {
	mu            sync.Mutex
	forceClosed   bool
	dialCtx       context.Context
	dialCancel    context.CancelFunc
	activeConns   map[*trackedNetConn]struct{}
	initialIdleMS int64
}

func newDialScope() *dialScope {
	dialCtx, dialCancel := context.WithCancel(context.Background())
	return &dialScope{
		dialCtx:     dialCtx,
		dialCancel:  dialCancel,
		activeConns: make(map[*trackedNetConn]struct{}),
	}
}

func (s *dialScope) setInitialIdleMS(ms int64) {
	s.mu.Lock()
	s.initialIdleMS = ms
	s.mu.Unlock()
}

func (s *dialScope) getInitialIdleMS() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.initialIdleMS
}

func (s *dialScope) isForceClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forceClosed
}

func (s *dialScope) forceClose() {
	s.mu.Lock()
	s.forceClosed = true
	s.dialCancel()
	conns := make([]*trackedNetConn, 0, len(s.activeConns))
	for tc := range s.activeConns {
		conns = append(conns, tc)
	}
	clear(s.activeConns)
	s.mu.Unlock()
	for _, tc := range conns {
		_ = tc.Conn.Close()
	}
}

type trackedNetConn struct {
	net.Conn
	scope       *dialScope
	network     string
	addr        string
	fallbackIdx int
	hasFallback bool
}

func (tc *trackedNetConn) Close() error {
	tc.scope.mu.Lock()
	delete(tc.scope.activeConns, tc)
	tc.scope.mu.Unlock()
	return tc.Conn.Close()
}

func wrapDialFunc(scope *dialScope, meta *pinnedConnMeta, baseDial pgconn.DialFunc, pinnedNetwork, pinnedAddr string) pgconn.DialFunc {
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	return func(dialCallCtx context.Context, network, addr string) (net.Conn, error) {
		if scope.isForceClosed() {
			return nil, net.ErrClosed
		}
		var (
			fbIdx       int
			hasFallback bool
		)
		if meta != nil {
			fbIdx, hasFallback = meta.nextDialCandidate(dialCallCtx)
		}
		targetNetwork, targetAddr := network, addr
		if pinnedNetwork != "" && pinnedAddr != "" {
			targetNetwork, targetAddr = pinnedNetwork, pinnedAddr
		}
		callCtx, cancel := context.WithCancel(dialCallCtx)
		stop := context.AfterFunc(scope.dialCtx, cancel)
		defer stop()
		defer cancel()
		nc, err := baseDial(callCtx, targetNetwork, targetAddr)
		if err != nil {
			return nil, err
		}
		scope.mu.Lock()
		if scope.forceClosed {
			scope.mu.Unlock()
			_ = nc.Close()
			return nil, net.ErrClosed
		}
		tc := &trackedNetConn{
			Conn:        nc,
			scope:       scope,
			network:     targetNetwork,
			addr:        targetAddr,
			fallbackIdx: fbIdx,
			hasFallback: hasFallback,
		}
		scope.activeConns[tc] = struct{}{}
		scope.mu.Unlock()
		return tc, nil
	}
}

func setRuntimeParamCI(params map[string]string, key, value string) {
	for existing := range params {
		if strings.EqualFold(existing, key) && existing != key {
			delete(params, existing)
		}
	}
	params[key] = value
}

// Fence refuses every new connection of the pools it is passed to, from the
// moment [Run] takes the advisory lock. The session that holds the lock is
// then the only one the migrator can use, and a query that would need another
// session fails instead of running without the lock. The zero value is ready
// to use.
type Fence struct {
	closed atomic.Bool
	mu     sync.Mutex
	scope  *dialScope
}

func (f *Fence) currentScope() *dialScope {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.scope == nil {
		f.scope = newDialScope()
	}
	return f.scope
}

// beginAttempt returns a live dialScope for a new [Run] attempt, rotating a
// previously force-closed scope while f is still unfenced so direct callers of
// [Run] can retry after [ErrUnreachable] without letting a stray BeforeConnect
// from an ended attempt revive the old scope.
func (f *Fence) beginAttempt(initialIdleMS int64) *dialScope {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.scope == nil || (!f.closed.Load() && f.scope.isForceClosed()) {
		f.scope = newDialScope()
	}
	f.scope.setInitialIdleMS(initialIdleMS)
	return f.scope
}

// reset reopens the fence and installs a fresh dialScope for the next retry
// attempt without unsealing any prior attempt's dialScope.
func (f *Fence) reset() {
	f.mu.Lock()
	f.scope = newDialScope()
	f.closed.Store(false)
	f.mu.Unlock()
}

// Option returns the option that passes f to [stdlib.OpenDB]. The refusal
// comes before the connection is opened, so no refused session is left open.
// Option also forces single-exchange extended query execution, ISO DateStyle
// for text timestamp decoding, and per-connection cleanup metadata tracking.
func (f *Fence) Option() stdlib.OptionOpenDB {
	return stdlib.OptionBeforeConnect(func(beforeCtx context.Context, connConfig *pgx.ConnConfig) error {
		if f.closed.Load() {
			return ErrFenced
		}
		connConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
		scope := f.currentScope()
		meta := newPinnedConnMeta(connConfig.Copy(), beforeCtx.Value(connectDialCtxKey{}))
		runtimeParams := make(map[string]string, len(connConfig.RuntimeParams)+2)
		maps.Copy(runtimeParams, connConfig.RuntimeParams)
		setRuntimeParamCI(runtimeParams, "DateStyle", "ISO")
		if initialIdleMS := scope.getInitialIdleMS(); initialIdleMS > 0 {
			setRuntimeParamCI(runtimeParams, "idle_session_timeout", fmt.Sprintf("%dms", initialIdleMS))
		}
		connConfig.RuntimeParams = runtimeParams
		baseLookup := connConfig.LookupFunc
		if baseLookup == nil {
			baseLookup = net.DefaultResolver.LookupHost
		}
		connConfig.LookupFunc = func(lookupCtx context.Context, host string) ([]string, error) {
			ips, err := baseLookup(lookupCtx, host)
			if err == nil {
				meta.recordHostLookup(host, ips)
			} else {
				meta.recordHostLookup(host, nil)
			}
			return ips, err
		}
		connConfig.DialFunc = wrapDialFunc(scope, meta, connConfig.DialFunc, "", "")
		prevAfterNetConnect := connConfig.AfterNetConnect
		connConfig.AfterNetConnect = func(afterCtx context.Context, cfg *pgconn.Config, nc net.Conn) (net.Conn, error) {
			switch typed := nc.(type) {
			case *trackedNetConn:
				meta.setWinner(typed.network, typed.addr, false, typed.fallbackIdx, typed.hasFallback)
			case *tls.Conn:
				if tc, ok := typed.NetConn().(*trackedNetConn); ok {
					meta.setWinner(tc.network, tc.addr, true, tc.fallbackIdx, tc.hasFallback)
				}
			}
			if prevAfterNetConnect != nil {
				return prevAfterNetConnect(afterCtx, cfg, nc)
			}
			return nc, nil
		}
		if prevValidateConnect := connConfig.ValidateConnect; prevValidateConnect != nil {
			connConfig.ValidateConnect = func(vCtx context.Context, pgConn *pgconn.PgConn) error {
				meta.setInValidateConnect(true)
				defer meta.setInValidateConnect(false)
				err := prevValidateConnect(vCtx, pgConn)
				var npErr *pgconn.NotPreferredError
				if errors.As(err, &npErr) {
					meta.recordNotPreferred()
				}
				return err
			}
		}
		prevAfterConnect := connConfig.AfterConnect
		connConfig.AfterConnect = func(afterCtx context.Context, pgConn *pgconn.PgConn) error {
			meta.markConnected()
			pgConn.CustomData()[pinnedConnMetaKey] = meta
			if prevAfterConnect != nil {
				return prevAfterConnect(afterCtx, pgConn)
			}
			return nil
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
	// MigrationTimeout is the combined bound covering the wait for the advisory
	// lock together with applying schema migrations and releasing the lock,
	// counted from the first try of the advisory lock (ADR-0109 R10).
	MigrationTimeout time.Duration
	// TableLockTimeout is the shorter per-statement lock_timeout bound covering
	// each wait of a schema migration for a PostgreSQL table lock (ADR-0109
	// R10). It must be at least 1ms and strictly shorter than MigrationTimeout
	// after millisecond flooring.
	TableLockTimeout time.Duration
	// LockPoll is the pause between two tries of the lock.
	LockPoll time.Duration
	// CheckTimeout bounds the connection check, the database encoding query,
	// each try of the advisory lock, releasing the advisory lock, migration
	// transaction rollbacks, and waiting for PostgreSQL session cleanup before
	// force-closing tracked sockets.
	CheckTimeout time.Duration
	// Migrations are the migrations to apply.
	Migrations *migrate.Migrations

	// afterLock, when set, runs right after the lock is taken and session
	// bounds are installed; tests use it.
	afterLock func(context.Context, *bun.DB) error
}

// ErrUnreachable marks an error of Open, pinning the connection, the
// connection check, or querying the database encoding: the caller may retry,
// since no query of the migrator has run yet.
var ErrUnreachable = errors.New("connection check")

// ErrSessionLost marks a database session that was lost during the lock wait,
// schema migrations, or lock release before an ADR-0109 R10 bound expired: a
// replica retries from the beginning of the startup checks (ADR-0109 R13, R14).
var ErrSessionLost = errors.New("database session lost")

func validateConfig(cfg Config) (migrationMS, tableLockMS int64, err error) {
	if cfg.Open == nil {
		return 0, 0, errors.New("pgstart config: Open must not be nil")
	}
	if cfg.Fence == nil {
		return 0, 0, errors.New("pgstart config: Fence must not be nil")
	}
	if cfg.Migrations == nil {
		return 0, 0, errors.New("pgstart config: Migrations must not be nil")
	}
	if cfg.CheckTimeout <= 0 {
		return 0, 0, errors.New("pgstart config: CheckTimeout must be positive")
	}
	if cfg.LockPoll <= 0 {
		return 0, 0, errors.New("pgstart config: LockPoll must be positive")
	}
	migrationMS = int64(cfg.MigrationTimeout / time.Millisecond)
	tableLockMS = int64(cfg.TableLockTimeout / time.Millisecond)
	if migrationMS < 1 || migrationMS > math.MaxInt32 {
		return 0, 0, fmt.Errorf("pgstart config: MigrationTimeout (%s) must be between 1ms and %dms",
			cfg.MigrationTimeout, int64(math.MaxInt32))
	}
	if tableLockMS < 1 || tableLockMS > math.MaxInt32 {
		return 0, 0, fmt.Errorf("pgstart config: TableLockTimeout (%s) must be between 1ms and %dms",
			cfg.TableLockTimeout, int64(math.MaxInt32))
	}
	if tableLockMS >= migrationMS {
		return 0, 0, fmt.Errorf("pgstart config: TableLockTimeout (%dms) must be shorter than MigrationTimeout (%dms)",
			tableLockMS, migrationMS)
	}
	return migrationMS, tableLockMS, nil
}

func wrapParentCtxErr(parentCtx context.Context, err error) error {
	parentErr := parentCtx.Err()
	if parentErr == nil || errors.Is(err, parentErr) {
		return err
	}
	return fmt.Errorf("%w: %w", parentErr, err)
}

func classifyPreLockError(parentCtx context.Context, err error) error {
	if parentCtx.Err() != nil {
		return wrapParentCtxErr(parentCtx, err)
	}
	return fmt.Errorf("%w: %w", ErrUnreachable, err)
}

// Run opens the migrator's pool, narrows it, pins its sole session, checks the
// connection and the UTF8 encoding of the database (ADR-0109 R19), takes the
// advisory lock, installs PostgreSQL session bounds, applies unapplied
// migrations under the combined bound (ADR-0109 R10), and releases the lock.
//
// An error before the lock wait wraps [ErrUnreachable]. A lost database
// session during the lock wait, migrations, or unlock before an R10 bound
// expires wraps [ErrSessionLost] (ADR-0109 R13, R14). Any other error stops
// without wrapping either sentinel: invalid configuration, a confirmed
// non-UTF8 encoding, an R10 bound expiry, a deterministic migration failure,
// or parent context cancellation.
func Run(ctx context.Context, cfg Config) (err error) {
	migrationMS, tableLockMS, err := validateConfig(cfg)
	if err != nil {
		return err
	}
	checkIdleMS, _ := remainingMillisCeil(cfg.CheckTimeout, math.MaxInt32)
	attemptScope := cfg.Fence.beginAttempt(checkIdleMS)

	var (
		db            *bun.DB
		sqlConn       *sql.Conn
		pgConn        *pgconn.PgConn
		pinnedConnCfg *pgx.ConnConfig
		backendID     backendIdentity
		lockAttempted bool
	)
	defer func() {
		if sqlConn != nil {
			_ = sqlConn.Close()
		}
		var closeErr error
		if db != nil {
			closeErr = db.Close()
		}
		waitCleanup(pgConn, attemptScope, pinnedConnCfg, backendID, cfg.LockKey, cfg.CheckTimeout, lockAttempted && err != nil)
		if closeErr != nil && err == nil {
			err = fmt.Errorf("closing the migrator's pool: %w", closeErr)
		}
	}()

	checkCtx, cancelCheck := context.WithTimeout(ctx, cfg.CheckTimeout)
	defer cancelCheck()
	checkCtx = context.WithValue(checkCtx, connectDialCtxKey{}, new(int))
	db, err = cfg.Open(checkCtx)
	if err != nil {
		return classifyPreLockError(ctx, err)
	}
	Narrow(db)
	sqlConn, err = db.DB.Conn(checkCtx)
	if err != nil {
		return classifyPreLockError(ctx, err)
	}

	return sqlConn.Raw(func(driverConn any) error {
		stdConn, ok := driverConn.(*stdlib.Conn)
		if ok {
			pgConn = stdConn.Conn().PgConn()
		}
		if err := execSingleExtended(checkCtx, driverConn, pgConn, "SELECT 1"); err != nil {
			return classifyPreLockError(ctx, err)
		}
		encCtx, encCancel := context.WithTimeout(ctx, cfg.CheckTimeout)
		defer encCancel()
		backendStartUTC, postmasterStartUTC, err := checkEncoding(
			encCtx, driverEncodingQuerier{raw: driverConn}, fmt.Sprintf("%dms", checkIdleMS),
		)
		if err != nil {
			if ctx.Err() != nil && errors.Is(err, ErrUnreachable) {
				return fmt.Errorf("reading the encoding of the database: %w", ctx.Err())
			}
			return err
		}
		if pgConn != nil {
			if meta, ok := pgConn.CustomData()[pinnedConnMetaKey].(*pinnedConnMeta); ok && meta != nil {
				pinnedConnCfg = meta.connConfig()
				peer, fbIdx, hasFB, resolvedHosts := meta.snapshot()
				backendID = backendIdentity{
					pid:                pgConn.PID(),
					backendStartUTC:    backendStartUTC,
					postmasterStartUTC: postmasterStartUTC,
					dialNetwork:        peer.network,
					dialAddr:           peer.addr,
					usedTLS:            peer.usedTLS,
					fallbackIdx:        fbIdx,
					hasFallbackIdx:     hasFB,
					resolvedHosts:      resolvedHosts,
				}
			}
		}

		deadline := time.Now().Add(cfg.MigrationTimeout)
		budgetCtx, cancelBudget := context.WithDeadline(ctx, deadline)
		defer cancelBudget()

		lockAttempted = true
		if err := waitForLock(ctx, budgetCtx, deadline, driverConn, pgConn, cfg, migrationMS); err != nil {
			return err
		}
		cfg.Fence.closed.Store(true)

		budgeted := newBudgetedDriverConn(
			driverConn, stdConn, pgConn, budgetCtx, deadline, migrationMS, cfg.CheckTimeout,
		)
		if err := budgeted.initSessionBounds(budgetCtx, tableLockMS); err != nil {
			return classifyPostLockError(
				ctx, budgetCtx, deadline, pgConn, cfg, "configuring migration timeouts", "", false, err,
			)
		}

		connector := &singleDriverConnConnector{conn: budgeted}
		migratorDB := bun.NewDB(sql.OpenDB(connector), pgdialect.New())
		Narrow(migratorDB)
		var closeOnce sync.Once
		closeMigratorDB := func() {
			closeOnce.Do(func() {
				budgeted.seal()
				_ = migratorDB.Close()
				if connector.handedOut.Load() {
					select {
					case <-budgeted.closed:
					case <-time.After(cfg.CheckTimeout):
						attemptScope.forceClose()
					}
					budgeted.stopAndWait()
				}
			})
		}
		stopBudgetClose := context.AfterFunc(budgetCtx, closeMigratorDB)
		defer closeMigratorDB()
		defer stopBudgetClose()

		if cfg.afterLock != nil {
			if err := cfg.afterLock(budgetCtx, migratorDB); err != nil {
				stopBudgetClose()
				closeMigratorDB()
				return classifyAfterLockError(ctx, budgetCtx, deadline, pgConn, cfg, err)
			}
		}
		migrator := migrate.NewMigrator(migratorDB, cfg.Migrations, migrate.WithMarkAppliedOnSuccess(true))
		if err := migrator.Init(budgetCtx); err != nil {
			stopBudgetClose()
			closeMigratorDB()
			return classifyPostLockError(ctx, budgetCtx, deadline, pgConn, cfg, "migrator init", "", false, err)
		}
		if group, err := migrator.Migrate(budgetCtx); err != nil {
			stopBudgetClose()
			closeMigratorDB()
			named := namedMigrationError(group, err)
			migName := activeMigrationName(group)
			return classifyPostLockError(ctx, budgetCtx, deadline, pgConn, cfg, "migrate", migName, true, named)
		}

		stopBudgetClose()
		closeMigratorDB()
		if pgConn != nil && !pgConn.IsClosed() && pgConn.TxStatus() != 'I' {
			return fmt.Errorf("releasing advisory lock %d: migrator session left an open transaction (tx status %q)",
				cfg.LockKey, pgConn.TxStatus())
		}
		unlockRefreshTryErr, refreshErr := budgeted.refreshBudgetTimeoutsWithPerTry(budgetCtx, cfg.CheckTimeout)
		if refreshErr != nil {
			return classifyUnlockError(ctx, budgetCtx, deadline, unlockRefreshTryErr, pgConn, cfg, refreshErr)
		}
		unlockCtx, cancelUnlock := context.WithTimeout(budgetCtx, cfg.CheckTimeout)
		defer cancelUnlock()
		dest := make([]driver.Value, 1)
		unlockCallErr := querySingleRow(unlockCtx, driverConn, "SELECT pg_advisory_unlock($1)", dest, cfg.LockKey)
		unlockCtxErr := unlockCtx.Err()
		if unlockCallErr != nil {
			return classifyUnlockError(ctx, budgetCtx, deadline, unlockCtxErr, pgConn, cfg, unlockCallErr)
		}
		released, _ := dest[0].(bool)
		if !released {
			return fmt.Errorf("releasing advisory lock %d: the session did not hold it", cfg.LockKey)
		}
		lockAttempted = false
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("releasing advisory lock %d: %w", cfg.LockKey, err)
		}
		if budgetCtx.Err() != nil || !time.Now().Before(deadline) {
			return fmt.Errorf("releasing advisory lock %d: exceeded combined lock-wait and migration bound %s: %w",
				cfg.LockKey, cfg.MigrationTimeout, errMigrationBudgetExceeded)
		}
		return nil
	})
}

func waitCleanup(pgConn *pgconn.PgConn, scope *dialScope, connCfg *pgx.ConnConfig, id backendIdentity, lockKey int64, timeout time.Duration, terminateLockHolder bool) {
	cleanupDeadline := time.Now().Add(timeout)
	var (
		termDone   chan struct{}
		termCancel context.CancelFunc
		termScope  *dialScope
	)
	if terminateLockHolder && id.pid != 0 && connCfg != nil {
		var termCtx context.Context
		termCtx, termCancel = context.WithDeadline(context.Background(), cleanupDeadline)
		termScope = newDialScope()
		termDone = make(chan struct{})
		go func() {
			defer close(termDone)
			terminateAbandonedLockHolder(termCtx, termScope, connCfg, id, lockKey)
		}()
	}
	defer func() {
		if termDone != nil {
			select {
			case <-termDone:
			case <-time.After(time.Until(cleanupDeadline)):
				if termScope != nil {
					termScope.forceClose()
				}
				if termCancel != nil {
					termCancel()
				}
			}
		}
		if termScope != nil {
			termScope.forceClose()
		}
		if termCancel != nil {
			termCancel()
		}
	}()

	if pgConn == nil {
		if scope != nil {
			scope.forceClose()
		}
		return
	}
	select {
	case <-pgConn.CleanupDone():
	case <-time.After(time.Until(cleanupDeadline)):
		if scope != nil {
			scope.forceClose()
		}
		if nc := pgConn.Conn(); nc != nil {
			_ = nc.Close()
		}
	}
	if scope != nil {
		scope.forceClose()
	}
}

func selectPinnedTLSConfig(termCfg *pgx.ConnConfig, id backendIdentity) *tls.Config {
	if id.hasFallbackIdx {
		if id.fallbackIdx == -1 {
			return termCfg.TLSConfig
		}
		if id.fallbackIdx >= 0 && id.fallbackIdx < len(termCfg.Fallbacks) {
			return termCfg.Fallbacks[id.fallbackIdx].TLSConfig
		}
		return nil
	}
	type tlsCandidate struct {
		host      string
		port      uint16
		tlsConfig *tls.Config
	}
	candidates := make([]tlsCandidate, 0, 1+len(termCfg.Fallbacks))
	candidates = append(candidates, tlsCandidate{
		host:      termCfg.Host,
		port:      termCfg.Port,
		tlsConfig: termCfg.TLSConfig,
	})
	for _, fb := range termCfg.Fallbacks {
		candidates = append(candidates, tlsCandidate{
			host:      fb.Host,
			port:      fb.Port,
			tlsConfig: fb.TLSConfig,
		})
	}
	for _, cand := range candidates {
		if cand.tlsConfig == nil {
			continue
		}
		if filepath.IsAbs(cand.host) {
			network, addr := pgconn.NetworkAddress(cand.host, cand.port)
			if network == id.dialNetwork && addr == id.dialAddr {
				return cand.tlsConfig
			}
			continue
		}
		ips := id.resolvedHosts[cand.host]
		if len(ips) == 0 {
			ips = []string{cand.host}
		}
		for _, ip := range ips {
			if splitIP, splitPort, err := net.SplitHostPort(ip); err == nil {
				port, parseErr := strconv.ParseUint(splitPort, 10, 16)
				if parseErr != nil {
					continue
				}
				network, addr := pgconn.NetworkAddress(splitIP, uint16(port))
				if network == id.dialNetwork && addr == id.dialAddr {
					return cand.tlsConfig
				}
			} else {
				network, addr := pgconn.NetworkAddress(ip, cand.port)
				if network == id.dialNetwork && addr == id.dialAddr {
					return cand.tlsConfig
				}
			}
		}
	}
	return termCfg.TLSConfig
}

func terminateAbandonedLockHolder(ctx context.Context, termScope *dialScope, connCfg *pgx.ConnConfig, id backendIdentity, lockKey int64) {
	if connCfg == nil || id.pid == 0 || id.backendStartUTC == "" || id.postmasterStartUTC == "" ||
		id.dialNetwork == "" || id.dialAddr == "" {
		return
	}
	dl, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		return
	}
	termIdleMS, ok := remainingMillisCeil(time.Until(dl), math.MaxInt32)
	if !ok {
		return
	}
	termCfg := connCfg.Copy()
	if termCfg.RuntimeParams == nil {
		termCfg.RuntimeParams = make(map[string]string)
	}
	setRuntimeParamCI(termCfg.RuntimeParams, "idle_session_timeout", fmt.Sprintf("%dms", termIdleMS))
	if !id.usedTLS {
		termCfg.TLSConfig = nil
	} else if matchedTLS := selectPinnedTLSConfig(termCfg, id); matchedTLS != nil {
		termCfg.TLSConfig = matchedTLS
	} else {
		return
	}
	if termScope == nil {
		termScope = newDialScope()
	}
	defer termScope.forceClose()
	termCfg.Fallbacks = nil
	termCfg.Host = "127.0.0.1"
	termCfg.Port = 5432
	termCfg.LookupFunc = func(context.Context, string) ([]string, error) {
		return []string{"127.0.0.1"}, nil
	}
	termCfg.DialFunc = wrapDialFunc(termScope, nil, termCfg.DialFunc, id.dialNetwork, id.dialAddr)
	termCfg.DefaultQueryExecMode = pgx.QueryExecModeExec
	conn, err := pgx.ConnectConfig(ctx, termCfg)
	if err != nil {
		return
	}
	defer func() {
		_ = conn.Close(ctx)
		select {
		case <-conn.PgConn().CleanupDone():
		case <-ctx.Done():
		}
	}()
	_, _ = conn.Exec(ctx,
		"SELECT pg_terminate_backend(l.pid) "+
			"FROM pg_locks l "+
			"JOIN pg_stat_activity a ON a.pid = l.pid "+
			"WHERE l.pid = $1 "+
			"AND l.locktype = 'advisory' "+
			"AND l.objsubid = 1 "+
			"AND l.granted "+
			"AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database()) "+
			"AND ((l.classid::bigint << 32) | (l.objid::bigint & 4294967295)) = $2 "+
			"AND a.datname = current_database() "+
			"AND to_char(a.backend_start AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') = $3 "+
			"AND to_char(pg_postmaster_start_time() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') = $4",
		int32(id.pid), lockKey, id.backendStartUTC, id.postmasterStartUTC,
	)
}

type encodingQuerier interface {
	queryEncoding(ctx context.Context, initialIdleTimeout string) (name, encoding, backendStartUTC, postmasterStartUTC string, err error)
}

type bunEncodingQuerier struct{ db *bun.DB }

func (q bunEncodingQuerier) queryEncoding(ctx context.Context, initialIdleTimeout string) (name, encoding, backendStartUTC, postmasterStartUTC string, err error) {
	var appliedIdle string
	err = q.db.DB.QueryRowContext(ctx, encodingSQL, initialIdleTimeout).Scan(&name, &encoding, &backendStartUTC, &postmasterStartUTC, &appliedIdle)
	return name, encoding, backendStartUTC, postmasterStartUTC, err
}

type driverEncodingQuerier struct{ raw any }

func (q driverEncodingQuerier) queryEncoding(ctx context.Context, initialIdleTimeout string) (name, encoding, backendStartUTC, postmasterStartUTC string, err error) {
	dest := make([]driver.Value, 5)
	if err := querySingleRow(ctx, q.raw, encodingSQL, dest, initialIdleTimeout); err != nil {
		return "", "", "", "", err
	}
	name, _ = dest[0].(string)
	encoding, _ = dest[1].(string)
	backendStartUTC, _ = dest[2].(string)
	postmasterStartUTC, _ = dest[3].(string)
	return name, encoding, backendStartUTC, postmasterStartUTC, nil
}

const encodingSQL = "SELECT current_database(), pg_encoding_to_char(encoding), " +
	"(SELECT to_char(backend_start AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM pg_stat_activity WHERE pid = pg_backend_pid()), " +
	"to_char(pg_postmaster_start_time() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), " +
	"set_config('idle_session_timeout', $1, false) " +
	"FROM pg_database WHERE datname = current_database()"

// checkEncoding returns an error unless the database has the encoding UTF8.
// jsonb in a database of another encoding refuses a string with a character
// that the encoding lacks, which a body in UTF-8 may hold.
func checkEncoding(ctx context.Context, q encodingQuerier, initialIdleTimeout string) (backendStartUTC, postmasterStartUTC string, err error) {
	name, encoding, backendStartUTC, postmasterStartUTC, err := q.queryEncoding(ctx, initialIdleTimeout)
	if err != nil {
		return "", "", fmt.Errorf("%w: reading the encoding of the database: %w", ErrUnreachable, err)
	}
	if encoding != "UTF8" {
		return "", "", fmt.Errorf("the database %q has the encoding %s; authz-policy-admin needs a database with the encoding UTF8",
			name, encoding)
	}
	return backendStartUTC, postmasterStartUTC, nil
}

// Retry is how [Start] repeats [Run] while the database is unreachable or a
// startup session is lost.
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

// Start calls [Run] until it returns nil, repeating after an error that wraps
// [ErrUnreachable] or [ErrSessionLost] (ADR-0109 R13, R14). Before each retry,
// Start pauses with bounded exponential backoff, resets [Config.Fence], and
// restarts every startup check with fresh R10 bounds. Any other error ends
// Start: invalid configuration, a confirmed non-UTF8 encoding, an R10 bound
// expiry, a deterministic migration failure, or the end of ctx.
func Start(ctx context.Context, cfg Config, retry Retry) error {
	pause := retry.First
	var warned time.Time
	for attempts := 1; ; attempts++ {
		err := Run(ctx, cfg)
		switch {
		case err == nil:
			return nil
		case !errors.Is(err, ErrUnreachable) && !errors.Is(err, ErrSessionLost):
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
		cfg.Fence.reset()
		pause = min(2*pause, retry.Max)
	}
}

func activeMigrationName(group *migrate.MigrationGroup) string {
	if group == nil || len(group.Migrations) == 0 {
		return ""
	}
	return group.Migrations[len(group.Migrations)-1].Name
}

// namedMigrationError returns err, which ended the migrations of group, with
// the name of the migration that was running in front of it. bun names the
// migration in the error of its Up and not in the error of marking it
// applied.
func namedMigrationError(group *migrate.MigrationGroup, err error) error {
	name := activeMigrationName(group)
	if name == "" {
		return err
	}
	if strings.HasPrefix(err.Error(), name+": ") {
		return err
	}
	return fmt.Errorf("%s: marking it applied: %w", name, err)
}

// waitForLock tries pg_try_advisory_lock on the pinned driver connection until
// a try takes it or deadline passes. Each try also sets idle_session_timeout
// to the remaining ceiling budget in the same round-trip so an abandoned lock
// holder behind a partitioned proxy ends on the server.
func waitForLock(
	ctx context.Context,
	budgetCtx context.Context,
	deadline time.Time,
	driverConn any,
	pgConn *pgconn.PgConn,
	cfg Config,
	migrationMS int64,
) error {
	held := fmt.Errorf("taking advisory lock %d: another session held it for %s", cfg.LockKey, cfg.MigrationTimeout)
	for {
		rem := time.Until(deadline)
		if _, ok := remainingMillisFloor(rem, migrationMS); !ok {
			if ctx.Err() != nil {
				return fmt.Errorf("taking advisory lock %d: %w", cfg.LockKey, ctx.Err())
			}
			return held
		}
		idleMS, _ := remainingMillisCeil(rem, migrationMS)
		dest := make([]driver.Value, 2)
		tryCtx, cancel := context.WithTimeout(budgetCtx, cfg.CheckTimeout)
		err := querySingleRow(
			tryCtx,
			driverConn,
			"SELECT set_config('idle_session_timeout', $1, false), pg_try_advisory_lock($2)",
			dest,
			fmt.Sprintf("%dms", idleMS),
			cfg.LockKey,
		)
		tryErr := tryCtx.Err()
		cancel()
		taken, _ := dest[1].(bool)
		switch {
		case err == nil && taken:
			return nil
		case err == nil:
		case ctx.Err() != nil:
			return fmt.Errorf("taking advisory lock %d: %w", cfg.LockKey, wrapParentCtxErr(ctx, err))
		case errors.Is(err, errMigrationBudgetExceeded) || budgetCtx.Err() != nil || !time.Now().Before(deadline):
			return fmt.Errorf("taking advisory lock %d: not taken within %s, the last try had no answer "+
				"when the wait ended: %w", cfg.LockKey, cfg.MigrationTimeout, err)
		case errors.Is(tryErr, context.DeadlineExceeded):
			return fmt.Errorf("%w: taking advisory lock %d: the server did not answer within %s: %w",
				ErrSessionLost, cfg.LockKey, cfg.CheckTimeout, err)
		case isSessionLost(err, pgConn, false):
			return fmt.Errorf("%w: taking advisory lock %d: %w", ErrSessionLost, cfg.LockKey, err)
		default:
			return fmt.Errorf("taking advisory lock %d: %w", cfg.LockKey, err)
		}
		select {
		case <-budgetCtx.Done():
			if ctx.Err() != nil {
				return fmt.Errorf("taking advisory lock %d: %w", cfg.LockKey, ctx.Err())
			}
			return held
		case <-time.After(cfg.LockPoll):
		}
	}
}

func classifyPostLockError(
	ctx context.Context,
	budgetCtx context.Context,
	deadline time.Time,
	pgConn *pgconn.PgConn,
	cfg Config,
	step string,
	migrationName string,
	requireClosedForTransport bool,
	err error,
) error {
	lockSuffix := ""
	if migrationName == "" {
		lockSuffix = fmt.Sprintf(" under advisory lock %d", cfg.LockKey)
	}
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("%s: %w", step, wrapParentCtxErr(ctx, err))
	case isLockTimeout(err):
		return fmt.Errorf("%s%s: %w (exceeded table-lock wait bound %s)", step, lockSuffix, err, cfg.TableLockTimeout)
	case errors.Is(err, errMigrationBudgetExceeded) || budgetCtx.Err() != nil || !time.Now().Before(deadline) || isStatementTimeout(err):
		return fmt.Errorf("%s%s: %w (exceeded combined lock-wait and migration bound %s)",
			step, lockSuffix, err, cfg.MigrationTimeout)
	case isQueryCanceled(err):
		return fmt.Errorf("%s%s: %w", step, lockSuffix, err)
	case isSessionLost(err, pgConn, requireClosedForTransport):
		return fmt.Errorf("%w: %s: %w", ErrSessionLost, step, err)
	default:
		return fmt.Errorf("%s: %w", step, err)
	}
}

func classifyAfterLockError(
	ctx context.Context,
	budgetCtx context.Context,
	deadline time.Time,
	pgConn *pgconn.PgConn,
	cfg Config,
	err error,
) error {
	switch {
	case ctx.Err() != nil:
		return wrapParentCtxErr(ctx, err)
	case isLockTimeout(err):
		return fmt.Errorf("advisory lock %d: %w (exceeded table-lock wait bound %s)",
			cfg.LockKey, err, cfg.TableLockTimeout)
	case errors.Is(err, errMigrationBudgetExceeded) || budgetCtx.Err() != nil || !time.Now().Before(deadline) || isStatementTimeout(err):
		return fmt.Errorf("advisory lock %d: %w (exceeded combined lock-wait and migration bound %s)",
			cfg.LockKey, err, cfg.MigrationTimeout)
	case isQueryCanceled(err):
		return fmt.Errorf("advisory lock %d: %w", cfg.LockKey, err)
	case isSessionLost(err, pgConn, true):
		return fmt.Errorf("%w: %w", ErrSessionLost, err)
	default:
		return err
	}
}

func classifyUnlockError(
	ctx context.Context,
	budgetCtx context.Context,
	deadline time.Time,
	unlockCtxErr error,
	pgConn *pgconn.PgConn,
	cfg Config,
	err error,
) error {
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("releasing advisory lock %d: %w", cfg.LockKey, wrapParentCtxErr(ctx, err))
	case errors.Is(err, errMigrationBudgetExceeded) || budgetCtx.Err() != nil || !time.Now().Before(deadline) || isStatementTimeout(err):
		return fmt.Errorf("releasing advisory lock %d: exceeded combined lock-wait and migration bound %s: %w",
			cfg.LockKey, cfg.MigrationTimeout, err)
	case isQueryCanceled(err):
		return fmt.Errorf("releasing advisory lock %d: %w", cfg.LockKey, err)
	case errors.Is(unlockCtxErr, context.DeadlineExceeded):
		return fmt.Errorf("%w: releasing advisory lock %d: the server did not answer within %s: %w",
			ErrSessionLost, cfg.LockKey, cfg.CheckTimeout, err)
	case isSessionLost(err, pgConn, false):
		return fmt.Errorf("%w: releasing advisory lock %d: %w", ErrSessionLost, cfg.LockKey, err)
	default:
		return fmt.Errorf("releasing advisory lock %d: %w", cfg.LockKey, err)
	}
}

func isLockTimeout(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "55P03"
}

func isQueryCanceled(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "57014"
}

func isStatementTimeout(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "57014" && strings.Contains(pgErr.Message, "statement timeout")
}

func isSessionEndingPgError(pgErr *pgconn.PgError) bool {
	sev := pgErr.SeverityUnlocalized
	if sev == "" {
		sev = pgErr.Severity
	}
	if sev != "" {
		return strings.EqualFold(sev, "FATAL") || strings.EqualFold(sev, "PANIC")
	}
	if strings.HasPrefix(pgErr.Code, "08") {
		return true
	}
	switch pgErr.Code {
	case "57P01", "57P02", "57P03", "57P05", "25P03":
		return true
	default:
		return false
	}
}

func isSessionLost(err error, pgConn *pgconn.PgConn, requireClosedForTransport bool) bool {
	if err == nil || errors.Is(err, errConnBusy) || errors.Is(err, errMigrationBudgetExceeded) {
		return false
	}
	if errors.Is(err, pgconn.ErrConnClosed) {
		return true
	}
	var connErr *pgconn.ConnectError
	if errors.As(err, &connErr) {
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if isSessionEndingPgError(pgErr) {
			return true
		}
		// A live-session PostgreSQL ERROR (for example 42P01, 55P03, or
		// RAISE EXCEPTION USING ERRCODE = '08006') does not represent a lost
		// session.
		return false
	}
	physicallyClosed := pgConn == nil || pgConn.IsClosed()
	if errors.Is(err, ErrFenced) || errors.Is(err, sql.ErrConnDone) || errors.Is(err, driver.ErrBadConn) {
		return physicallyClosed
	}
	if requireClosedForTransport && !physicallyClosed {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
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
