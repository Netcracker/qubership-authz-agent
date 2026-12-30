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
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// errMigrationBudgetExceeded marks an exhausted or sub-millisecond residual R10
// migration budget detected before Go's deadline timer goroutine has
// necessarily propagated context.DeadlineExceeded.
var errMigrationBudgetExceeded = errors.New("migration budget exceeded")

// errConnBusy marks a pgx SafeToRetry / driver.ErrBadConn failure that occurred
// while the caller context was live and the underlying PostgreSQL connection
// remained open, such as overlapping queries on one transaction.
var errConnBusy = errors.New("database connection is busy on an active session")

// remainingMillisFloor converts a residual budget into whole PostgreSQL
// milliseconds without rounding up past rem. It returns ok=false when rem is
// shorter than 1ms so callers fail with [errMigrationBudgetExceeded] instead of
// sending 0ms (which disables PostgreSQL timeouts).
func remainingMillisFloor(rem time.Duration, maxMS int64) (int64, bool) {
	if rem < time.Millisecond {
		return 0, false
	}
	return min(int64(rem/time.Millisecond), maxMS), true
}

// remainingMillisCeil converts a positive residual budget into whole PostgreSQL
// milliseconds by rounding up, clamped to [1, maxMS]. It is used for
// idle_session_timeout and idle_in_transaction_session_timeout so those timers
// never fire ahead of Go's deadline on a live session.
func remainingMillisCeil(rem time.Duration, maxMS int64) (int64, bool) {
	if rem <= 0 {
		return 0, false
	}
	ms := int64((rem + time.Millisecond - 1) / time.Millisecond)
	return min(max(1, ms), maxMS), true
}

// singleDriverConnConnector returns one pre-pinned [budgetedDriverConn] to
// database/sql at most once and refuses any subsequent Connect call with
// [ErrFenced].
type singleDriverConnConnector struct {
	conn      *budgetedDriverConn
	handedOut atomic.Bool
}

func (c *singleDriverConnConnector) Connect(context.Context) (driver.Conn, error) {
	if !c.handedOut.CompareAndSwap(false, true) {
		return nil, ErrFenced
	}
	return c.conn, nil
}

func (*singleDriverConnConnector) Driver() driver.Driver { return nil }

// budgetedDriverConn wraps one pinned driver.Conn inside a sql.Conn.Raw scope
// so every statement executed through migratorDB refreshes PostgreSQL's
// statement_timeout and idle timeouts from the combined R10 deadline, enforces
// single-statement extended query protocol, and bounds transaction rollbacks.
type budgetedDriverConn struct {
	raw          any
	stdConn      *stdlib.Conn
	pgConn       *pgconn.PgConn
	budgetCtx    context.Context
	deadline     time.Time
	migrationMS  int64
	checkTimeout time.Duration

	lastStmtMS int64
	estRTT     time.Duration

	sealed    atomic.Bool
	closed    chan struct{}
	closeOnce sync.Once

	opMu       sync.Mutex
	stopped    bool
	activeRows map[*budgetedRows]struct{}
	inFlight   sync.WaitGroup
}

func newBudgetedDriverConn(
	raw any,
	stdConn *stdlib.Conn,
	pgConn *pgconn.PgConn,
	budgetCtx context.Context,
	deadline time.Time,
	migrationMS int64,
	checkTimeout time.Duration,
) *budgetedDriverConn {
	return &budgetedDriverConn{
		raw:          raw,
		stdConn:      stdConn,
		pgConn:       pgConn,
		budgetCtx:    budgetCtx,
		deadline:     deadline,
		migrationMS:  migrationMS,
		checkTimeout: checkTimeout,
		closed:       make(chan struct{}),
		activeRows:   make(map[*budgetedRows]struct{}),
	}
}

func (c *budgetedDriverConn) seal() {
	c.sealed.Store(true)
}

func (c *budgetedDriverConn) stopAndWait() {
	c.opMu.Lock()
	c.stopped = true
	cancels := make([]context.CancelFunc, 0, len(c.activeRows))
	for r := range c.activeRows {
		cancels = append(cancels, r.cancel)
	}
	c.opMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	c.inFlight.Wait()
	for r := range c.activeRows {
		r.closed.Store(true)
		r.cancel()
		_ = r.rows.Close()
	}
	clear(c.activeRows)
}

// boundContext caps callerCtx at c.deadline and propagates cancellation of
// c.budgetCtx synchronously when c.budgetCtx has already ended.
func (c *budgetedDriverConn) boundContext(callerCtx context.Context) (context.Context, context.CancelFunc) {
	if callerCtx == c.budgetCtx {
		return callerCtx, func() {}
	}
	opCtx, cancel := context.WithDeadline(callerCtx, c.deadline)
	stop := context.AfterFunc(c.budgetCtx, cancel)
	if c.budgetCtx.Err() != nil {
		stop()
		cancel()
		return opCtx, func() {}
	}
	return opCtx, func() {
		stop()
		cancel()
	}
}

func (c *budgetedDriverConn) enterOp(allowSealed bool) bool {
	c.opMu.Lock()
	if c.stopped || (!allowSealed && c.sealed.Load()) {
		c.opMu.Unlock()
		return false
	}
	c.inFlight.Add(1)
	c.opMu.Unlock()
	return true
}

func (c *budgetedDriverConn) leaveOp() {
	c.inFlight.Done()
}

func (c *budgetedDriverConn) isBusy() bool {
	if c.pgConn != nil && c.pgConn.IsBusy() {
		return true
	}
	c.opMu.Lock()
	busy := len(c.activeRows) > 0
	c.opMu.Unlock()
	return busy
}

func (c *budgetedDriverConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *budgetedDriverConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *budgetedDriverConn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	if c.sealed.Load() {
		return nil, driver.ErrBadConn
	}
	return &budgetedStmt{conn: c, query: query}, nil
}

func (c *budgetedDriverConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *budgetedDriverConn) IsValid() bool {
	return !c.sealed.Load() && (c.pgConn == nil || (!c.pgConn.IsClosed() && c.pgConn.TxStatus() == 'I'))
}

func (c *budgetedDriverConn) ResetSession(context.Context) error {
	if c.sealed.Load() || (c.pgConn != nil && (c.pgConn.IsClosed() || c.pgConn.TxStatus() != 'I')) {
		return driver.ErrBadConn
	}
	return nil
}

func (*budgetedDriverConn) CheckNamedValue(nv *driver.NamedValue) error {
	switch nv.Value.(type) {
	case pgx.QueryExecMode, pgx.QueryRewriter:
		return fmt.Errorf("pgstart: per-call pgx query option %T is not allowed on the migrator connection", nv.Value)
	default:
		return nil
	}
}

// translateDriverErr distinguishes context cancellation from live-session
// conn-busy errors so neither is misclassified as a lost database session.
func (c *budgetedDriverConn) translateDriverErr(callerCtx, opCtx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, driver.ErrBadConn) || pgconn.SafeToRetry(err) {
		if callerCtx != nil && callerCtx.Err() != nil {
			return callerCtx.Err()
		}
		if c.budgetCtx.Err() != nil {
			return c.budgetCtx.Err()
		}
		if opCtx != nil && opCtx.Err() != nil {
			return opCtx.Err()
		}
		if c.pgConn != nil && !c.pgConn.IsClosed() {
			return errConnBusy
		}
	}
	return err
}

// initSessionBounds installs lock_timeout together with the initial
// statement_timeout and idle timeouts in one round-trip, then verifies that
// statement_timeout fits the remaining budget after the exchange.
func (c *budgetedDriverConn) initSessionBounds(ctx context.Context, tableLockMS int64) error {
	opCtx, cancel := c.boundContext(ctx)
	defer cancel()
	if err := opCtx.Err(); err != nil {
		return err
	}
	rem := time.Until(c.deadline)
	wantMS, ok := remainingMillisFloor(rem, c.migrationMS)
	if !ok {
		return errMigrationBudgetExceeded
	}
	idleMS, _ := remainingMillisCeil(rem, c.migrationMS)
	start := time.Now()
	err := execSingleExtended(
		opCtx,
		c.raw,
		c.pgConn,
		"SELECT set_config('lock_timeout', $1, false), "+
			"set_config('statement_timeout', $2, false), "+
			"set_config('idle_session_timeout', $3, false), "+
			"set_config('idle_in_transaction_session_timeout', $3, false)",
		fmt.Sprintf("%dms", tableLockMS),
		fmt.Sprintf("%dms", wantMS),
		fmt.Sprintf("%dms", idleMS),
	)
	if err != nil {
		return c.translateDriverErr(ctx, opCtx, err)
	}
	c.lastStmtMS = wantMS
	c.estRTT = time.Since(start)
	return c.refreshBudgetTimeouts(opCtx)
}

// refreshBudgetTimeouts reconciles PostgreSQL's statement_timeout and idle
// timeouts with the remaining R10 combined deadline. It loops until the
// installed statement_timeout does not exceed the actual remaining budget, and
// allows at most one upward reconciliation per call after a transient latency
// spike so alternating RTT jitter cannot oscillate.
func (c *budgetedDriverConn) refreshBudgetTimeouts(ctx context.Context) error {
	_, err := c.refreshBudgetTimeoutsWithPerTry(ctx, 0)
	return err
}

// refreshBudgetTimeoutsWithPerTry behaves like refreshBudgetTimeouts, and when
// perTry is positive bounds each individual set_config exchange by perTry so
// multi-exchange reconciliation on a healthy slow server does not share one
// CheckTimeout while a stalled exchange still times out in perTry.
func (c *budgetedDriverConn) refreshBudgetTimeoutsWithPerTry(ctx context.Context, perTry time.Duration) (tryCtxErr, err error) {
	opCtx, cancel := c.boundContext(ctx)
	defer cancel()
	reconciledUp := false
	for {
		if err := opCtx.Err(); err != nil {
			return nil, err
		}
		rem := time.Until(c.deadline)
		remMS, ok := remainingMillisFloor(rem, c.migrationMS)
		if !ok {
			return nil, errMigrationBudgetExceeded
		}
		pad := min(c.estRTT, rem/2)
		wantMS, ok := remainingMillisFloor(rem-pad, c.migrationMS)
		if !ok {
			wantMS = 1
		}
		if c.lastStmtMS > 0 && c.lastStmtMS <= remMS && (c.lastStmtMS >= wantMS || reconciledUp) {
			return nil, nil
		}
		if c.lastStmtMS > 0 && c.lastStmtMS <= remMS && c.lastStmtMS < wantMS {
			reconciledUp = true
		}
		idleMS, _ := remainingMillisCeil(rem, c.migrationMS)
		callCtx := opCtx
		var cancelCall context.CancelFunc
		if perTry > 0 {
			callCtx, cancelCall = context.WithTimeout(opCtx, perTry)
		}
		start := time.Now()
		execErr := execSingleExtended(
			callCtx,
			c.raw,
			c.pgConn,
			"SELECT set_config('statement_timeout', $1, false), "+
				"set_config('idle_session_timeout', $2, false), "+
				"set_config('idle_in_transaction_session_timeout', $2, false)",
			fmt.Sprintf("%dms", wantMS),
			fmt.Sprintf("%dms", idleMS),
		)
		if execErr != nil {
			tryErr := callCtx.Err()
			translated := c.translateDriverErr(ctx, callCtx, execErr)
			if cancelCall != nil {
				cancelCall()
			}
			return tryErr, translated
		}
		if cancelCall != nil {
			cancelCall()
		}
		c.lastStmtMS = wantMS
		c.estRTT = time.Since(start)
	}
}

func (c *budgetedDriverConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if !c.enterOp(false) {
		return nil, driver.ErrBadConn
	}
	defer c.leaveOp()
	opCtx, cancel := c.boundContext(ctx)
	defer cancel()
	if err := opCtx.Err(); err != nil {
		return nil, err
	}
	if c.isBusy() {
		return nil, errConnBusy
	}
	if err := c.refreshBudgetTimeouts(opCtx); err != nil {
		return nil, err
	}
	if len(args) == 0 && c.pgConn != nil {
		if c.pgConn.IsClosed() {
			return nil, driver.ErrBadConn
		}
		tag, err := c.pgConn.ExecParams(opCtx, query, nil, nil, nil, nil).Close()
		if err != nil {
			return nil, c.translateDriverErr(ctx, opCtx, err)
		}
		return driver.RowsAffected(tag.RowsAffected()), nil
	}
	execer, ok := c.raw.(driver.ExecerContext)
	if !ok {
		return nil, errors.New("pgstart: underlying driver connection does not implement ExecerContext")
	}
	res, err := execer.ExecContext(opCtx, query, args)
	if err != nil {
		return nil, c.translateDriverErr(ctx, opCtx, err)
	}
	return res, nil
}

func (c *budgetedDriverConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if !c.enterOp(false) {
		return nil, driver.ErrBadConn
	}
	defer c.leaveOp()
	opCtx, cancel := c.boundContext(ctx)
	if err := opCtx.Err(); err != nil {
		cancel()
		return nil, err
	}
	if c.isBusy() {
		cancel()
		return nil, errConnBusy
	}
	if err := c.refreshBudgetTimeouts(opCtx); err != nil {
		cancel()
		return nil, err
	}
	queryer, ok := c.raw.(driver.QueryerContext)
	if !ok {
		cancel()
		return nil, errors.New("pgstart: underlying driver connection does not implement QueryerContext")
	}
	rows, err := queryer.QueryContext(opCtx, query, args)
	if err != nil {
		err = c.translateDriverErr(ctx, opCtx, err)
		cancel()
		return nil, err
	}
	cols := rows.Columns()
	c.opMu.Lock()
	if c.stopped || c.sealed.Load() {
		c.opMu.Unlock()
		cancel()
		_ = rows.Close()
		return nil, driver.ErrBadConn
	}
	br := &budgetedRows{
		conn:   c,
		rows:   rows,
		cols:   cols,
		cancel: cancel,
	}
	c.activeRows[br] = struct{}{}
	c.opMu.Unlock()
	return br, nil
}

func (c *budgetedDriverConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if !c.enterOp(false) {
		return nil, driver.ErrBadConn
	}
	defer c.leaveOp()
	opCtx, cancel := c.boundContext(ctx)
	defer cancel()
	if err := opCtx.Err(); err != nil {
		return nil, err
	}
	if c.isBusy() {
		return nil, errConnBusy
	}
	// Refresh outside the transaction before BEGIN so idle_session_timeout and
	// idle_in_transaction_session_timeout commit at the session level and cannot
	// revert to an older pre-transaction value if the transaction aborts.
	if err := c.refreshBudgetTimeouts(opCtx); err != nil {
		return nil, err
	}
	if c.stdConn != nil {
		pgxOpts, err := pgxTxOptions(opts)
		if err != nil {
			return nil, err
		}
		pgxTx, err := c.stdConn.Conn().BeginTx(opCtx, pgxOpts)
		if err != nil {
			return nil, c.translateDriverErr(ctx, opCtx, err)
		}
		return &budgetedTx{conn: c, pgxTx: pgxTx, budgetCtx: c.budgetCtx}, nil
	}
	beginner, ok := c.raw.(driver.ConnBeginTx)
	if !ok {
		return nil, errors.New("pgstart: underlying driver connection does not implement ConnBeginTx")
	}
	rawTx, err := beginner.BeginTx(opCtx, opts)
	if err != nil {
		return nil, c.translateDriverErr(ctx, opCtx, err)
	}
	return &budgetedTx{conn: c, rawTx: rawTx, budgetCtx: c.budgetCtx}, nil
}

func pgxTxOptions(opts driver.TxOptions) (pgx.TxOptions, error) {
	var pgxOpts pgx.TxOptions
	switch sql.IsolationLevel(opts.Isolation) {
	case sql.LevelDefault:
	case sql.LevelReadUncommitted:
		pgxOpts.IsoLevel = pgx.ReadUncommitted
	case sql.LevelReadCommitted:
		pgxOpts.IsoLevel = pgx.ReadCommitted
	case sql.LevelRepeatableRead, sql.LevelSnapshot:
		pgxOpts.IsoLevel = pgx.RepeatableRead
	case sql.LevelSerializable:
		pgxOpts.IsoLevel = pgx.Serializable
	default:
		return pgx.TxOptions{}, fmt.Errorf("unsupported isolation: %v", opts.Isolation)
	}
	if opts.ReadOnly {
		pgxOpts.AccessMode = pgx.ReadOnly
	}
	return pgxOpts, nil
}

type budgetedTx struct {
	conn      *budgetedDriverConn
	pgxTx     pgx.Tx
	rawTx     driver.Tx
	budgetCtx context.Context
}

func (t *budgetedTx) Commit() error {
	if !t.conn.enterOp(false) {
		return driver.ErrBadConn
	}
	defer t.conn.leaveOp()
	if err := t.budgetCtx.Err(); err != nil {
		_ = t.rollbackLocked()
		t.conn.lastStmtMS = 0
		return err
	}
	if t.conn.isBusy() {
		return errConnBusy
	}
	if err := t.conn.refreshBudgetTimeouts(t.budgetCtx); err != nil {
		_ = t.rollbackLocked()
		t.conn.lastStmtMS = 0
		return err
	}
	// PostgreSQL 16 disables statement_timeout in finish_xact_command() before
	// CommitTransactionCommand() fires deferred constraint triggers. Forcing
	// deferred constraints to run here keeps them inside statement_timeout.
	if t.conn.pgConn != nil {
		if t.conn.pgConn.IsClosed() {
			t.conn.lastStmtMS = 0
			return driver.ErrBadConn
		}
		if _, err := t.conn.pgConn.ExecParams(t.budgetCtx, "SET CONSTRAINTS ALL IMMEDIATE", nil, nil, nil, nil).Close(); err != nil {
			err = t.conn.translateDriverErr(t.budgetCtx, t.budgetCtx, err)
			_ = t.rollbackLocked()
			t.conn.lastStmtMS = 0
			return err
		}
	}
	var err error
	if t.pgxTx != nil {
		err = t.conn.translateDriverErr(t.budgetCtx, t.budgetCtx, t.pgxTx.Commit(t.budgetCtx))
	} else {
		err = t.conn.translateDriverErr(t.budgetCtx, t.budgetCtx, t.rawTx.Commit())
	}
	if err != nil {
		t.conn.lastStmtMS = 0
	}
	return err
}

func (t *budgetedTx) Rollback() error {
	if !t.conn.enterOp(true) {
		return driver.ErrBadConn
	}
	defer t.conn.leaveOp()
	err := t.rollbackLocked()
	t.conn.lastStmtMS = 0
	return err
}

func (t *budgetedTx) rollbackLocked() error {
	if t.pgxTx != nil {
		rbCtx, cancel := context.WithTimeout(t.budgetCtx, t.conn.checkTimeout)
		defer cancel()
		return t.pgxTx.Rollback(rbCtx)
	}
	return t.rawTx.Rollback()
}

type budgetedRows struct {
	conn     *budgetedDriverConn
	rows     driver.Rows
	cols     []string
	cancel   context.CancelFunc
	closed   atomic.Bool
	closeErr error
}

func (r *budgetedRows) Columns() []string {
	return r.cols
}

func (r *budgetedRows) Next(dest []driver.Value) error {
	if !r.conn.enterOp(false) {
		return driver.ErrBadConn
	}
	defer r.conn.leaveOp()
	if r.closed.Load() {
		return driver.ErrBadConn
	}
	return r.rows.Next(dest)
}

func (r *budgetedRows) Close() error {
	r.conn.opMu.Lock()
	if r.conn.stopped {
		r.conn.opMu.Unlock()
		r.cancel()
		return nil
	}
	if _, active := r.conn.activeRows[r]; !active {
		err := r.closeErr
		r.conn.opMu.Unlock()
		return err
	}
	delete(r.conn.activeRows, r)
	r.conn.inFlight.Add(1)
	r.conn.opMu.Unlock()
	defer r.conn.inFlight.Done()
	defer r.cancel()
	r.closed.Store(true)
	err := r.rows.Close()
	r.conn.opMu.Lock()
	r.closeErr = err
	r.conn.opMu.Unlock()
	return err
}

func (r *budgetedRows) ColumnTypeDatabaseTypeName(index int) string {
	if !r.conn.enterOp(true) {
		return ""
	}
	defer r.conn.leaveOp()
	if r.closed.Load() {
		return ""
	}
	if ct, ok := r.rows.(driver.RowsColumnTypeDatabaseTypeName); ok {
		return ct.ColumnTypeDatabaseTypeName(index)
	}
	return ""
}

func (r *budgetedRows) ColumnTypeLength(index int) (int64, bool) {
	if !r.conn.enterOp(true) {
		return 0, false
	}
	defer r.conn.leaveOp()
	if r.closed.Load() {
		return 0, false
	}
	if ct, ok := r.rows.(driver.RowsColumnTypeLength); ok {
		return ct.ColumnTypeLength(index)
	}
	return 0, false
}

func (r *budgetedRows) ColumnTypePrecisionScale(index int) (int64, int64, bool) {
	if !r.conn.enterOp(true) {
		return 0, 0, false
	}
	defer r.conn.leaveOp()
	if r.closed.Load() {
		return 0, 0, false
	}
	if ct, ok := r.rows.(driver.RowsColumnTypePrecisionScale); ok {
		return ct.ColumnTypePrecisionScale(index)
	}
	return 0, 0, false
}

func (r *budgetedRows) ColumnTypeScanType(index int) reflect.Type {
	if !r.conn.enterOp(true) {
		return reflect.TypeFor[any]()
	}
	defer r.conn.leaveOp()
	if r.closed.Load() {
		return reflect.TypeFor[any]()
	}
	if ct, ok := r.rows.(driver.RowsColumnTypeScanType); ok {
		return ct.ColumnTypeScanType(index)
	}
	return reflect.TypeFor[any]()
}

type budgetedStmt struct {
	conn  *budgetedDriverConn
	query string
}

func (*budgetedStmt) Close() error  { return nil }
func (*budgetedStmt) NumInput() int { return -1 }

func (s *budgetedStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), valuesToNamed(args))
}

func (s *budgetedStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), valuesToNamed(args))
}

func (s *budgetedStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.conn.ExecContext(ctx, s.query, args)
}

func (s *budgetedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.conn.QueryContext(ctx, s.query, args)
}

func valuesToNamed(args []driver.Value) []driver.NamedValue {
	named := make([]driver.NamedValue, len(args))
	for i, v := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return named
}

// execSingleExtended executes a single SQL query on raw using PostgreSQL's
// extended query protocol (PgConn.ExecParams when no args are passed, or
// driver.ExecerContext under QueryExecModeExec when args are present).
func execSingleExtended(ctx context.Context, raw any, pgConn *pgconn.PgConn, query string, args ...any) error {
	if len(args) == 0 && pgConn != nil {
		if pgConn.IsClosed() {
			return driver.ErrBadConn
		}
		_, err := pgConn.ExecParams(ctx, query, nil, nil, nil, nil).Close()
		return err
	}
	execer, ok := raw.(driver.ExecerContext)
	if !ok {
		return errors.New("pgstart: underlying driver connection does not implement ExecerContext")
	}
	named := make([]driver.NamedValue, len(args))
	for i, a := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	_, err := execer.ExecContext(ctx, query, named)
	return err
}

// querySingleRow executes query on raw and scans the first row into dest.
func querySingleRow(ctx context.Context, raw any, query string, dest []driver.Value, args ...any) error {
	queryer, ok := raw.(driver.QueryerContext)
	if !ok {
		return errors.New("pgstart: underlying driver connection does not implement QueryerContext")
	}
	named := make([]driver.NamedValue, len(args))
	for i, a := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	rows, err := queryer.QueryContext(ctx, query, named)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	if err := rows.Next(dest); err != nil {
		return err
	}
	return rows.Close()
}
