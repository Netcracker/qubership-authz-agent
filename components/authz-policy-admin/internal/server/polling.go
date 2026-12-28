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
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/access"
	"authz-agent/components/authz-policy-admin/internal/model"
)

// Operational bounds of GET /access/v3/config/polling (ADR-0110 R10, R11).
// Their values are checked against ## Limits in README.md by
// TestLimitsTableMatchesCode.
const (
	// maxPollHold is the longest duration a replica holds an unchanged poll.
	// Together with [maxPollFinalCheck] (25.5s combined), it stays below 30s
	// gateway or ingress timeouts and the 125s Spring client read timeout.
	maxPollHold = 25 * time.Second

	// maxPollInitialCheck bounds the initial committed-state comparison and
	// local wakeup rechecks so stalled database reads answer 503 promptly.
	maxPollInitialCheck = 5 * time.Second

	// maxPollFinalCheck bounds the answer-time committed-state comparison run
	// when a poll hold ends, and sets the maximum cache warm-up lead before
	// hold expiry.
	maxPollFinalCheck = 500 * time.Millisecond

	// maxConcurrentPolls is the largest number of polls held concurrently on
	// one replica before further matching polls answer 503 (ADR-0110 R11).
	maxConcurrentPolls = 128

	// maxCoherentHashAttempts is the number of optimistic cached hash reads
	// attempted before falling back to one REPEATABLE READ snapshot across all
	// three collections.
	maxCoherentHashAttempts = 2
)

// pollCheckReason classifies a committed-state recheck during a held poll so
// tests can distinguish cache warm-ups, local wakeups, and final checks.
type pollCheckReason uint8

const (
	pollCheckWarm pollCheckReason = iota
	pollCheckWake
	pollCheckFinal
)

// pollingResponse is the JSON body of a 200 answer from
// GET /access/v3/config/polling (ADR-0110 R9, ADR-0114 R1).
type pollingResponse struct {
	PolicySetsUpdated  bool `json:"policySetsUpdated"`
	PipsUpdated        bool `json:"pipsUpdated"`
	ObligationsUpdated bool `json:"obligationsUpdated"`
}

// collectionHashes holds one coherent set of 64-character SHA-256 hex hashes
// across all three distribution collections.
type collectionHashes struct {
	policySets  string
	pips        string
	obligations string
}

// pollQuery holds the parsed query parameters of GET /access/v3/config/polling
// with zero heap allocations. A hash parameter whose decoded length is not
// v3HashHexLen cannot match a 64-character SHA-256 hex digest and leaves its
// corresponding has* flag false.
type pollQuery struct {
	policySetsHash  [v3HashHexLen]byte
	pipsHash        [v3HashHexLen]byte
	obligationsHash [v3HashHexLen]byte
	hasPolicySets   bool
	hasPIPs         bool
	hasObligations  bool
	hold            time.Duration
}

// compare compares the client hashes in q against current and returns the
// polling response and whether at least one collection needs fetching.
func (q *pollQuery) compare(current collectionHashes) (pollingResponse, bool) {
	resp := pollingResponse{
		PolicySetsUpdated:  !q.hasPolicySets || string(q.policySetsHash[:]) != current.policySets,
		PipsUpdated:        !q.hasPIPs || string(q.pipsHash[:]) != current.pips,
		ObligationsUpdated: !q.hasObligations || string(q.obligationsHash[:]) != current.obligations,
	}
	return resp, resp.PolicySetsUpdated || resp.PipsUpdated || resp.ObligationsUpdated
}

// parsePollQuery scans a raw URI query string without populating fasthttp's
// parsed query arguments. It keeps the first occurrence of each hash parameter,
// rejects any repeated or non-integer timeout occurrence (ADR-0110 R10), and
// computes the bounded hold duration from timeout.
func parsePollQuery(raw []byte, maxHold time.Duration) (pollQuery, bool) {
	q := pollQuery{hold: maxHold}
	var seenPS, seenPIPs, seenObl, seenTimeout bool
	var keyBuf [32]byte

	for len(raw) > 0 {
		var part []byte
		if idx := indexByte(raw, '&'); idx >= 0 {
			part = raw[:idx]
			raw = raw[idx+1:]
		} else {
			part = raw
			raw = nil
		}
		if len(part) == 0 {
			continue
		}
		rawKey := part
		var rawVal []byte
		if eq := indexByte(part, '='); eq >= 0 {
			rawKey = part[:eq]
			rawVal = part[eq+1:]
		}
		keyLen, ok := unescapeQueryInto(keyBuf[:], rawKey)
		if !ok {
			continue
		}
		switch string(keyBuf[:keyLen]) {
		case "policy_sets_hash":
			if !seenPS {
				seenPS = true
				n, fits := unescapeQueryInto(q.policySetsHash[:], rawVal)
				q.hasPolicySets = fits && n == v3HashHexLen
			}
		case "pips_hash":
			if !seenPIPs {
				seenPIPs = true
				n, fits := unescapeQueryInto(q.pipsHash[:], rawVal)
				q.hasPIPs = fits && n == v3HashHexLen
			}
		case "obligations_hash":
			if !seenObl {
				seenObl = true
				n, fits := unescapeQueryInto(q.obligationsHash[:], rawVal)
				q.hasObligations = fits && n == v3HashHexLen
			}
		case "timeout":
			if seenTimeout {
				return pollQuery{}, false
			}
			seenTimeout = true
			hold, valid := parsePollTimeout(rawVal, maxHold)
			if !valid {
				return pollQuery{}, false
			}
			q.hold = hold
		}
	}
	return q, true
}

// parsePollTimeout decodes raw as a URI query value and parses an optional
// base-10 integer number of seconds bounded by maxHold (ADR-0110 R10). Empty
// and non-positive values return maxHold.
func parsePollTimeout(raw []byte, maxHold time.Duration) (time.Duration, bool) {
	if len(raw) == 0 {
		return maxHold, true
	}
	var (
		started   bool
		negative  bool
		hasDigits bool
		saturated bool
		secs      int64
	)
	maxWholeSecs := int64(maxHold / time.Second)
	for i := 0; i < len(raw); {
		b, next := decodeQueryByte(raw, i)
		i = next
		if !started {
			started = true
			if b == '-' {
				negative = true
				continue
			}
			if b == '+' {
				continue
			}
		}
		if b < '0' || b > '9' {
			return 0, false
		}
		hasDigits = true
		if negative || saturated {
			continue
		}
		d := int64(b - '0')
		if secs > maxWholeSecs || (secs == maxWholeSecs && d > 0) || secs > (1<<62)/10 {
			saturated = true
			continue
		}
		secs = secs*10 + d
		if secs > maxWholeSecs {
			saturated = true
		}
	}
	if !hasDigits {
		return 0, false
	}
	if negative || (!saturated && secs == 0) {
		return maxHold, true
	}
	if maxHold <= 0 {
		return 0, true
	}
	if saturated {
		return maxHold, true
	}
	hold := time.Duration(secs) * time.Second
	if hold > maxHold {
		return maxHold, true
	}
	return hold, true
}

func indexByte(b []byte, c byte) int {
	for i := range b {
		if b[i] == c {
			return i
		}
	}
	return -1
}

func decodeQueryByte(raw []byte, i int) (byte, int) {
	b := raw[i]
	if b == '+' {
		return ' ', i + 1
	}
	if b == '%' && i+2 < len(raw) {
		hi, okHi := hexVal(raw[i+1])
		lo, okLo := hexVal(raw[i+2])
		if okHi && okLo {
			return (hi << 4) | lo, i + 3
		}
	}
	return b, i + 1
}

func unescapeQueryInto(dst, raw []byte) (int, bool) {
	n := 0
	for i := 0; i < len(raw); {
		b, next := decodeQueryByte(raw, i)
		i = next
		if n >= len(dst) {
			return 0, false
		}
		dst[n] = b
		n++
	}
	return n, true
}

func hexVal(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// SetPollOpen configures a dedicated database opener for polling so production
// deployments isolate polling's connection pool and DBaaS cache lock from
// administration and collection routes. Call before serving requests.
func (s *Server) SetPollOpen(open Open) {
	s.pollDBMu.Lock()
	s.pollOpen = open
	s.pollDB = nil
	s.pollDBMu.Unlock()
}

// Stop cancels the server's stop context so every held poll answers 204 with
// Connection: close without reading the database (ADR-0110 R12). Safe to call
// more than once.
func (s *Server) Stop() {
	if s.stopCancel != nil {
		s.stopCancel()
	}
}

// HeldPolls returns the number of polls currently holding a concurrency slot on
// this server.
func (s *Server) HeldPolls() int64 {
	return s.heldPolls.Load()
}

func (s *Server) isStopping(reqCtx context.Context) bool {
	if s.stopCtx != nil && s.stopCtx.Err() != nil {
		return true
	}
	return reqCtx != nil && reqCtx.Err() != nil
}

func (s *Server) pollWakeChannel() <-chan struct{} {
	s.pollWakeMu.Lock()
	if s.pollWakeCh == nil {
		s.pollWakeCh = make(chan struct{})
	}
	ch := s.pollWakeCh
	s.pollWakeMu.Unlock()
	return ch
}

// notifyPollers wakes all locally held polls after a revision-bumping write
// transaction commits.
func (s *Server) notifyPollers() {
	s.pollWakeMu.Lock()
	if s.pollWakeCh != nil {
		close(s.pollWakeCh)
	}
	s.pollWakeCh = make(chan struct{})
	s.pollWakeMu.Unlock()
}

func (s *Server) acquirePollSlot() bool {
	for {
		cur := s.heldPolls.Load()
		if cur >= s.pollMaxConcurrent {
			return false
		}
		if s.heldPolls.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (s *Server) releasePollSlot() {
	s.heldPolls.Add(-1)
}

func (s *Server) pollQueryTimeout() time.Duration {
	if s.pollDetachedQueryTimeout > 0 {
		return s.pollDetachedQueryTimeout
	}
	return defaultWriteTimeout
}

// recordStoreDB caches a healthy pool returned by the shared store opener when
// polling does not use a dedicated pollOpen.
func (s *Server) recordStoreDB(db *bun.DB) {
	if db == nil {
		return
	}
	if s.stopCtx != nil && s.stopCtx.Err() != nil {
		return
	}
	s.pollDBMu.Lock()
	if s.pollOpen == nil && s.pollDB == nil {
		s.pollDB = db
	}
	s.pollDBMu.Unlock()
}

func (s *Server) clearPollDBIf(db *bun.DB) {
	if db == nil {
		return
	}
	s.pollDBMu.Lock()
	if s.pollDB == db {
		s.pollDB = nil
	}
	s.pollDBMu.Unlock()
}

type openFlight struct {
	done chan struct{}
	db   *bun.DB
	err  error
}

// maxPollOpenGoroutines caps outstanding non-cooperative dedicated opener
// goroutines so a permanently wedged driver cannot leak unbounded goroutines.
const maxPollOpenGoroutines = 4

type openResult struct {
	db  *bun.DB
	err error
}

// openPoolInterruptible returns the cached polling *bun.DB or acquires one
// through at most one detached singleflight call to pollOpen (or s.st.open).
// Dedicated polling openers (s.pollOpen != nil) are bounded by
// s.pollQueryTimeout() even when the opener ignores context cancellation: once
// openCtx expires, pollOpenFlight clears so subsequent polls can recover, late
// results are discarded without replacing a newer pollDB, and outstanding
// opener goroutines are capped at maxPollOpenGoroutines. Shared openers
// (s.pollOpen == nil) run with context.WithoutCancel(parent) so neither caller
// timeouts nor shutdown cancel an in-flight shared pgdbaas validation and evict
// a busy shared pool, while waiting callers still unblock immediately on
// ctx.Done() or parent.Done().
func (s *Server) openPoolInterruptible(ctx context.Context) (*bun.DB, error) {
	parent := s.stopCtx
	if parent == nil {
		parent = context.Background()
	}
	for {
		if ctx.Err() != nil {
			return nil, wrapDBUnavailable(ctx.Err())
		}
		if parent.Err() != nil {
			return nil, wrapDBUnavailable(parent.Err())
		}
		s.pollDBMu.Lock()
		if s.pollDB != nil {
			db := s.pollDB
			s.pollDBMu.Unlock()
			return db, nil
		}
		flight := s.pollOpenFlight
		if flight == nil {
			opener := s.pollOpen
			dedicated := opener != nil
			if !dedicated {
				opener = s.st.open
			}
			if opener == nil {
				s.pollDBMu.Unlock()
				return nil, wrapDBUnavailable(errors.New("no database opener configured"))
			}
			if dedicated && s.pollOpenActive >= maxPollOpenGoroutines {
				s.pollDBMu.Unlock()
				return nil, wrapDBUnavailable(errors.New("too many stalled database opens"))
			}
			flight = &openFlight{done: make(chan struct{})}
			s.pollOpenFlight = flight
			if dedicated {
				s.pollOpenActive++
				openCtx, openCancel := context.WithTimeout(parent, s.pollQueryTimeout())
				s.pollDBMu.Unlock()

				resCh := make(chan openResult, 1)
				go func(fn Open, pctx context.Context) {
					defer func() {
						s.pollDBMu.Lock()
						s.pollOpenActive--
						s.pollDBMu.Unlock()
					}()
					var res openResult
					func() {
						defer func() {
							if r := recover(); r != nil {
								res.err = fmt.Errorf("opening database for polling panicked: %v", r)
							}
						}()
						res.db, res.err = fn(pctx)
					}()
					resCh <- res
				}(opener, openCtx)

				go func(f *openFlight, pctx context.Context, cancel context.CancelFunc) {
					defer cancel()
					select {
					case res := <-resCh:
						if s.onPollOpenResult != nil {
							s.onPollOpenResult()
						}
						s.pollDBMu.Lock()
						db, err := res.db, res.err
						if pctx.Err() != nil {
							db, err = nil, pctx.Err()
						} else if d, ok := pctx.Deadline(); ok && !s.now().Before(d) {
							db, err = nil, context.DeadlineExceeded
						} else if err == nil && db != nil {
							if s.pollDB == nil {
								s.pollDB = db
							} else {
								db = s.pollDB
							}
						} else if err == nil {
							err = errors.New("database opener returned nil")
						}
						f.db, f.err = db, err
						if s.pollOpenFlight == f {
							s.pollOpenFlight = nil
						}
						close(f.done)
						s.pollDBMu.Unlock()
					case <-pctx.Done():
						s.pollDBMu.Lock()
						f.err = pctx.Err()
						if s.pollOpenFlight == f {
							s.pollOpenFlight = nil
						}
						close(f.done)
						s.pollDBMu.Unlock()
					}
				}(flight, openCtx, openCancel)
			} else {
				s.pollDBMu.Unlock()
				go func(f *openFlight, fn Open, pctx context.Context) {
					var (
						db  *bun.DB
						err error
					)
					func() {
						defer func() {
							if r := recover(); r != nil {
								err = fmt.Errorf("opening database for polling panicked: %v", r)
							}
						}()
						db, err = fn(context.WithoutCancel(pctx))
					}()
					s.pollDBMu.Lock()
					if pctx.Err() != nil {
						db, err = nil, pctx.Err()
					} else if err == nil && db != nil {
						s.pollDB = db
					} else if err == nil {
						err = errors.New("database opener returned nil")
					}
					f.db, f.err = db, err
					if s.pollOpenFlight == f {
						s.pollOpenFlight = nil
					}
					close(f.done)
					s.pollDBMu.Unlock()
				}(flight, opener, parent)
			}
		} else {
			s.pollDBMu.Unlock()
		}

		select {
		case <-flight.done:
			if flight.err != nil {
				if ctx.Err() != nil {
					return nil, wrapDBUnavailable(ctx.Err())
				}
				return nil, wrapDBUnavailable(flight.err)
			}
			return flight.db, nil
		case <-ctx.Done():
			return nil, wrapDBUnavailable(ctx.Err())
		case <-parent.Done():
			return nil, wrapDBUnavailable(parent.Err())
		}
	}
}

func isBusyPoolError(db *bun.DB, err error) bool {
	if db == nil || db.DB == nil {
		return false
	}
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		return false
	}
	stats := db.Stats()
	return stats.MaxOpenConnections > 0 && stats.InUse >= stats.MaxOpenConnections
}

func isClosedPoolError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, sql.ErrConnDone) || strings.Contains(err.Error(), "database is closed")
}

// runOnPollDB runs fn against the cached polling *bun.DB. It never evicts a
// busy pool on timeout, clears pollDB on non-busy DB errors or dead-connection
// timeouts, and retries once when another caller rotated and closed the pool.
func (s *Server) runOnPollDB(ctx context.Context, fn func(context.Context, *bun.DB) error) error {
	for attempt := range 2 {
		db, err := s.openPoolInterruptible(ctx)
		if err != nil {
			return err
		}
		err = fn(ctx, db)
		if err == nil {
			return nil
		}
		if s.stopCtx != nil && s.stopCtx.Err() != nil {
			return err
		}
		if isBusyPoolError(db, err) {
			return err
		}
		s.clearPollDBIf(db)
		if attempt == 0 && isClosedPoolError(err) && ctx.Err() == nil {
			continue
		}
		return err
	}
	return nil
}

type revBatch struct {
	done    chan struct{}
	waiters int
	cancel  context.CancelFunc
	revs    collectionRevisions
	err     error
}

// pollRevBatcher coalesces concurrent revision reads into at most one SQL query
// in flight at a time while guaranteeing every caller observes a query that
// started strictly after it arrived (ADR-0110 R8).
type pollRevBatcher struct {
	mu      sync.Mutex
	running *revBatch
	pending *revBatch
}

func (b *pollRevBatcher) read(ctx context.Context, s *Server) (collectionRevisions, error) {
	if ctx.Err() != nil {
		return collectionRevisions{}, wrapDBUnavailable(ctx.Err())
	}
	b.mu.Lock()
	var batch *revBatch
	startNew := false
	var batchCtx context.Context
	if b.running == nil {
		batch = &revBatch{done: make(chan struct{}), waiters: 1}
		parent := s.stopCtx
		if parent == nil {
			parent = context.Background()
		}
		var cancel context.CancelFunc
		batchCtx, cancel = context.WithTimeout(parent, s.pollQueryTimeout())
		batch.cancel = cancel
		b.running = batch
		startNew = true
	} else {
		if b.pending == nil {
			b.pending = &revBatch{done: make(chan struct{})}
		}
		batch = b.pending
		batch.waiters++
	}
	b.mu.Unlock()

	if startNew {
		go b.runBatch(batch, batchCtx, s)
	}

	select {
	case <-batch.done:
		b.mu.Lock()
		batch.waiters--
		b.mu.Unlock()
		if batch.err != nil {
			if ctx.Err() != nil {
				return collectionRevisions{}, wrapDBUnavailable(ctx.Err())
			}
			return collectionRevisions{}, batch.err
		}
		return batch.revs, nil
	case <-ctx.Done():
		b.mu.Lock()
		batch.waiters--
		if batch.waiters == 0 && b.running == batch && batch.cancel != nil {
			batch.cancel()
		}
		b.mu.Unlock()
		return collectionRevisions{}, wrapDBUnavailable(ctx.Err())
	}
}

func (b *pollRevBatcher) runBatch(batch *revBatch, batchCtx context.Context, s *Server) {
	for {
		var (
			revs collectionRevisions
			err  error
		)
		func() {
			defer batch.cancel()
			defer func() {
				if r := recover(); r != nil {
					err = wrapDBUnavailable(fmt.Errorf("reading collection revisions panicked: %v", r))
				}
			}()
			err = s.runOnPollDB(batchCtx, func(qctx context.Context, db *bun.DB) error {
				var qerr error
				revs, qerr = collectionRevisionsOnDB(qctx, db)
				return qerr
			})
			if err != nil {
				err = wrapDBUnavailable(err)
			}
		}()

		b.mu.Lock()
		batch.revs, batch.err = revs, err
		close(batch.done)
		next := b.pending
		b.pending = nil
		if next == nil || next.waiters == 0 {
			if next != nil {
				next.err = wrapDBUnavailable(context.Canceled)
				close(next.done)
			}
			b.running = nil
			b.mu.Unlock()
			return
		}
		parent := s.stopCtx
		if parent == nil {
			parent = context.Background()
		}
		nextCtx, nextCancel := context.WithTimeout(parent, s.pollQueryTimeout())
		next.cancel = nextCancel
		b.running = next
		b.mu.Unlock()
		batch, batchCtx = next, nextCtx
	}
}

func (s *Server) readCollectionRevisions(ctx context.Context) (collectionRevisions, error) {
	return s.revBatcher.read(ctx, s)
}

func (s *Server) buildPolicySetsSnapshotForPoll(ctx context.Context) (*policySetsSnapshot, int64, error) {
	var (
		vec  snapshotVector
		last time.Time
		docs []tenantDocument
	)
	if err := s.runOnPollDB(ctx, func(qctx context.Context, db *bun.DB) error {
		var err error
		vec, last, docs, err = s.st.exportedPolicySetsOnDB(qctx, db)
		return err
	}); err != nil {
		return nil, 0, wrapDBUnavailable(err)
	}
	snap, err := compilePolicySetsSnapshot(vec, last, docs)
	if err != nil {
		return nil, 0, err
	}
	return snap, vec.policySets, nil
}

func (s *Server) buildPIPsSnapshotForPoll(ctx context.Context) (*pipsSnapshot, int64, error) {
	var (
		vec  snapshotVector
		last time.Time
		docs []tenantDocument
	)
	if err := s.runOnPollDB(ctx, func(qctx context.Context, db *bun.DB) error {
		var err error
		vec, last, docs, err = s.st.exportedPIPsOnDB(qctx, db)
		return err
	}); err != nil {
		return nil, 0, wrapDBUnavailable(err)
	}
	snap, err := compilePIPsSnapshot(vec, last, docs)
	if err != nil {
		return nil, 0, err
	}
	return snap, vec.pips, nil
}

func (s *Server) buildObligationsSnapshotForPoll(ctx context.Context) (*obligationsSnapshot, int64, error) {
	var (
		vec  snapshotVector
		last time.Time
		docs []tenantDocument
	)
	if err := s.runOnPollDB(ctx, func(qctx context.Context, db *bun.DB) error {
		var err error
		vec, last, docs, err = s.st.exportedObligationsOnDB(qctx, db)
		return err
	}); err != nil {
		return nil, 0, wrapDBUnavailable(err)
	}
	snap, err := compileObligationsSnapshot(vec, last, docs, s.obligationsPolicyPoolCap)
	if err != nil {
		return nil, 0, err
	}
	return snap, vec.obligations, nil
}

type allCollectionsFlight struct {
	done         chan struct{}
	waiters      int
	cancel       context.CancelFunc
	revs         collectionRevisions
	hashes       collectionHashes
	err          error
	leaderCtxErr error
}

// pollAllCollectionsFlight coalesces fallback REPEATABLE READ reads of all
// three collections into at most one detached transaction at a time and cancels
// the transaction when its last waiting caller leaves.
type pollAllCollectionsFlight struct {
	mu        sync.Mutex
	inFlight  *allCollectionsFlight
	onRebuild func()
}

func (f *pollAllCollectionsFlight) read(ctx context.Context, s *Server, want collectionRevisions) (collectionHashes, error) {
	parent := s.stopCtx
	if parent == nil {
		parent = context.Background()
	}
	for {
		if ctx.Err() != nil {
			return collectionHashes{}, wrapDBUnavailable(ctx.Err())
		}
		if parent.Err() != nil {
			return collectionHashes{}, wrapDBUnavailable(parent.Err())
		}
		f.mu.Lock()
		flight := f.inFlight
		startNew := false
		var buildCtx context.Context
		var onRebuild func()
		if flight != nil {
			flight.waiters++
		} else {
			var buildCancel context.CancelFunc
			buildCtx, buildCancel = context.WithTimeout(parent, s.pollQueryTimeout())
			flight = &allCollectionsFlight{
				done:    make(chan struct{}),
				waiters: 1,
				cancel:  buildCancel,
			}
			f.inFlight = flight
			onRebuild = f.onRebuild
			startNew = true
		}
		f.mu.Unlock()

		if startNew {
			go f.runLeader(flight, buildCtx, s, onRebuild)
		}

		select {
		case <-flight.done:
			f.mu.Lock()
			flight.waiters--
			f.mu.Unlock()
			if ctx.Err() != nil {
				return collectionHashes{}, wrapDBUnavailable(ctx.Err())
			}
			if flight.err != nil {
				if flight.leaderCtxErr != nil {
					if parent.Err() != nil {
						return collectionHashes{}, wrapDBUnavailable(parent.Err())
					}
					continue
				}
				return collectionHashes{}, flight.err
			}
			if flight.revs.policySets >= want.policySets &&
				flight.revs.pips >= want.pips &&
				flight.revs.obligations >= want.obligations {
				return flight.hashes, nil
			}
			continue
		case <-ctx.Done():
			f.mu.Lock()
			flight.waiters--
			if flight.waiters == 0 && flight.cancel != nil {
				flight.cancel()
			}
			f.mu.Unlock()
			return collectionHashes{}, wrapDBUnavailable(ctx.Err())
		}
	}
}

func (f *pollAllCollectionsFlight) runLeader(flight *allCollectionsFlight, buildCtx context.Context, s *Server, onRebuild func()) {
	var (
		revs      collectionRevisions
		hashes    collectionHashes
		err       error
		completed bool
	)
	defer func() {
		r := recover()
		leaderCtxErr := buildCtx.Err()
		flight.cancel()
		f.mu.Lock()
		if f.inFlight == flight {
			f.inFlight = nil
		}
		flight.leaderCtxErr = leaderCtxErr
		switch {
		case r != nil:
			flight.err = fmt.Errorf("all-collections snapshot rebuild panicked: %v", r)
		case !completed:
			flight.err = errors.New("all-collections snapshot rebuild panicked")
		default:
			flight.revs, flight.hashes, flight.err = revs, hashes, err
		}
		close(flight.done)
		f.mu.Unlock()
	}()
	if onRebuild != nil {
		onRebuild()
	}
	var raw allExportedCollections
	if dbErr := s.runOnPollDB(buildCtx, func(qctx context.Context, db *bun.DB) error {
		var qerr error
		raw, qerr = s.st.exportedAllCollectionsOnDB(qctx, db)
		return qerr
	}); dbErr != nil {
		err = wrapDBUnavailable(dbErr)
		completed = true
		return
	}
	psSnap, err := compilePolicySetsSnapshot(raw.vec, raw.policySetsLast, raw.policySetsDocs)
	if err != nil {
		completed = true
		return
	}
	pipSnap, err := compilePIPsSnapshot(raw.vec, raw.pipsLast, raw.pipsDocs)
	if err != nil {
		completed = true
		return
	}
	oblSnap, err := compileObligationsSnapshot(raw.vec, raw.obligationsLast, raw.obligationsDocs, s.obligationsPolicyPoolCap)
	if err != nil {
		completed = true
		return
	}
	s.policySetsCache.seed(raw.revs.policySets, psSnap)
	s.pipsCache.seed(raw.revs.pips, pipSnap)
	s.obligationsCache.seed(raw.revs.obligations, oblSnap)
	revs = raw.revs
	hashes = collectionHashes{
		policySets:  psSnap.hash,
		pips:        pipSnap.hash,
		obligations: oblSnap.hash,
	}
	completed = true
}

func (s *Server) now() time.Time {
	if s.pollNow != nil {
		return s.pollNow()
	}
	return time.Now()
}

// pollCollectionHashes reads one coherent committed revision vector and its
// three collection hashes bounded by deadline and server stop.
func (s *Server) pollCollectionHashes(reqCtx context.Context, deadline time.Time) (collectionHashes, error) {
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	checkCtx, cancel := context.WithDeadline(reqCtx, deadline)
	defer cancel()
	if s.stopCtx != nil {
		stop := context.AfterFunc(s.stopCtx, cancel)
		defer stop()
	}
	hashes, err := s.currentCollectionHashes(checkCtx)
	if err == nil && checkCtx.Err() != nil {
		return collectionHashes{}, wrapDBUnavailable(checkCtx.Err())
	}
	if d, ok := checkCtx.Deadline(); err == nil && ok && !s.now().Before(d) {
		return collectionHashes{}, wrapDBUnavailable(context.DeadlineExceeded)
	}
	return hashes, err
}

func (s *Server) currentCollectionHashes(ctx context.Context) (collectionHashes, error) {
	parent := s.stopCtx
	if parent == nil {
		parent = context.Background()
	}
	buildTimeout := s.pollQueryTimeout()
	var lastRevs collectionRevisions

	for range maxCoherentHashAttempts {
		revs, err := s.readCollectionRevisions(ctx)
		if err != nil {
			return collectionHashes{}, err
		}
		lastRevs = revs
		psSnap, psRev, err := s.policySetsCache.getInterruptible(ctx, parent, buildTimeout, revs.policySets, s.buildPolicySetsSnapshotForPoll)
		if err != nil {
			return collectionHashes{}, err
		}
		if s.onPollAfterPolicySets != nil {
			s.onPollAfterPolicySets()
		}
		pipSnap, pipRev, err := s.pipsCache.getInterruptible(ctx, parent, buildTimeout, revs.pips, s.buildPIPsSnapshotForPoll)
		if err != nil {
			return collectionHashes{}, err
		}
		oblSnap, oblRev, err := s.obligationsCache.getInterruptible(ctx, parent, buildTimeout, revs.obligations, s.buildObligationsSnapshotForPoll)
		if err != nil {
			return collectionHashes{}, err
		}
		if psRev == revs.policySets && pipRev == revs.pips && oblRev == revs.obligations {
			return collectionHashes{
				policySets:  psSnap.hash,
				pips:        pipSnap.hash,
				obligations: oblSnap.hash,
			}, nil
		}
	}
	return s.allCollectionsFlight.read(ctx, s, lastRevs)
}

func answerShutdownNoContent(c fiber.Ctx) error {
	c.Response().Header.SetConnectionClose()
	return answerEmpty(c, http.StatusNoContent)
}

// handleV3Polling serves GET /access/v3/config/polling (ADR-0110 R7-R12,
// ADR-0114 R1, R4).
func (s *Server) handleV3Polling(c fiber.Ctx) error {
	// Drop any uploaded body buffer directly to GC before pooling so a held
	// GET request cannot retain large body buffers across the hold window.
	c.Request().ReleaseBody(0)
	c.Request().ResetBody()

	q, valid := parsePollQuery(c.Request().URI().QueryString(), s.pollMaxHold)
	if !valid {
		return refused(c, "the timeout parameter is refused", []model.Error{{
			Code:   model.FormatInvalid,
			Record: -1,
			Text:   "the query parameter timeout must appear at most once and be a base-10 integer",
		}})
	}

	now := s.now()
	receivedAt, ok := access.ReceivedAtFromContext(c)
	if !ok {
		receivedAt = now
	}
	holdEnd := receivedAt.Add(q.hold)
	finalDeadline := holdEnd.Add(s.pollFinalCheckTimeout)
	startedAtOrAfterExpiry := !now.Before(holdEnd)

	var initialDeadline time.Time
	if startedAtOrAfterExpiry {
		initialDeadline = now.Add(s.pollFinalCheckTimeout)
	} else {
		floor := holdEnd
		if minWin := now.Add(s.pollFinalCheckTimeout); minWin.After(floor) {
			floor = minWin
		}
		initialDeadline = now.Add(s.pollInitialCheckTimeout)
		if floor.Before(initialDeadline) {
			initialDeadline = floor
		}
	}

	wakeCh := s.pollWakeChannel()
	hashes, err := s.pollCollectionHashes(c.Context(), initialDeadline)
	if err != nil {
		return s.v3Error(c, err)
	}
	if resp, changed := q.compare(hashes); changed {
		return answerJSON(c, http.StatusOK, resp)
	}

	if s.isStopping(c.Context()) {
		return answerShutdownNoContent(c)
	}
	if startedAtOrAfterExpiry {
		// The initial snapshot began at or after holdEnd, so no pre-holdEnd
		// commit can be missed; return 204 without taking a hold slot.
		return answerEmpty(c, http.StatusNoContent)
	}
	if !s.now().Before(holdEnd) {
		// The initial comparison began before holdEnd and straddled holdEnd.
		// Run one bounded post-expiry check under the original finalDeadline
		// without taking a hold slot so an intervening commit before holdEnd
		// is not missed.
		if !s.now().Before(finalDeadline) {
			return s.v3Error(c, wrapDBUnavailable(context.DeadlineExceeded))
		}
		if s.onPollReCheck != nil {
			s.onPollReCheck(pollCheckFinal)
		}
		hashes, err := s.pollCollectionHashes(c.Context(), finalDeadline)
		if s.isStopping(c.Context()) {
			return answerShutdownNoContent(c)
		}
		if err != nil {
			return s.v3Error(c, err)
		}
		if resp, changed := q.compare(hashes); changed {
			return answerJSON(c, http.StatusOK, resp)
		}
		return answerEmpty(c, http.StatusNoContent)
	}
	if !s.acquirePollSlot() {
		return refuse(c, http.StatusServiceUnavailable, "too many concurrent polls")
	}
	defer s.releasePollSlot()

	peerClosed, stopPeerWatch := watchPeerDisconnect(c.RequestCtx().Conn())
	defer stopPeerWatch()

	endTimer := time.NewTimer(max(0, holdEnd.Sub(s.now())))
	defer endTimer.Stop()

	var warmCh <-chan time.Time
	warmLead := min(q.hold/10, s.pollFinalCheckTimeout)
	warmAt := holdEnd.Add(-warmLead)
	if warmLead > 0 && s.now().Before(warmAt) {
		warmTimer := time.NewTimer(warmAt.Sub(s.now()))
		defer warmTimer.Stop()
		warmCh = warmTimer.C
	}

	if s.onPollHoldBody != nil {
		b := c.Request().Body()
		s.onPollHoldBody(len(b), cap(b))
	}
	if s.onPollHold != nil {
		s.onPollHold()
	}

	var stopCh <-chan struct{}
	if s.stopCtx != nil {
		stopCh = s.stopCtx.Done()
	}
	reqDone := c.Context().Done()

	for {
		select {
		case <-stopCh:
			return answerShutdownNoContent(c)
		case <-reqDone:
			return answerShutdownNoContent(c)
		case <-peerClosed:
			return answerShutdownNoContent(c)
		case <-warmCh:
			warmCh = nil
			if s.isStopping(c.Context()) {
				return answerShutdownNoContent(c)
			}
			if !s.now().Before(holdEnd) {
				continue
			}
			if s.onPollReCheck != nil {
				s.onPollReCheck(pollCheckWarm)
			}
			wakeCh = s.pollWakeChannel()
			hashes, err := s.pollCollectionHashes(c.Context(), holdEnd)
			if s.isStopping(c.Context()) {
				return answerShutdownNoContent(c)
			}
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) && !s.now().Before(holdEnd) {
					continue
				}
				return s.v3Error(c, err)
			}
			if resp, changed := q.compare(hashes); changed {
				return answerJSON(c, http.StatusOK, resp)
			}
			if s.onPollWarmDone != nil {
				s.onPollWarmDone()
			}
		case <-wakeCh:
			if s.isStopping(c.Context()) {
				return answerShutdownNoContent(c)
			}
			if s.onPollReCheck != nil {
				s.onPollReCheck(pollCheckWake)
			}
			wakeCh = s.pollWakeChannel()
			deadline := s.now().Add(s.pollInitialCheckTimeout)
			if finalDeadline.Before(deadline) {
				deadline = finalDeadline
			}
			hashes, err := s.pollCollectionHashes(c.Context(), deadline)
			if err == nil && s.onPollAfterHashes != nil {
				s.onPollAfterHashes()
			}
			if s.isStopping(c.Context()) {
				return answerShutdownNoContent(c)
			}
			if err != nil {
				return s.v3Error(c, err)
			}
			if resp, changed := q.compare(hashes); changed {
				return answerJSON(c, http.StatusOK, resp)
			}
		case <-endTimer.C:
			if s.isStopping(c.Context()) {
				return answerShutdownNoContent(c)
			}
			if s.onPollReCheck != nil {
				s.onPollReCheck(pollCheckFinal)
			}
			hashes, err := s.pollCollectionHashes(c.Context(), finalDeadline)
			if s.isStopping(c.Context()) {
				return answerShutdownNoContent(c)
			}
			if err != nil {
				return s.v3Error(c, err)
			}
			if resp, changed := q.compare(hashes); changed {
				return answerJSON(c, http.StatusOK, resp)
			}
			return answerEmpty(c, http.StatusNoContent)
		}
	}
}
