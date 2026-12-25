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
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/roleform"
)

// Collection form names stored in collection_sizes and tenant_collection_sizes.
const (
	collectionFormV3PolicySets  = "v3_policySets"
	collectionFormV4PolicySets  = "v4_policySets"
	collectionFormV3PIPs        = "v3_pips"
	collectionFormV3Obligations = "v3_obligations"

	// snapshotHeaderName is the HTTP response header carrying the committed
	// snapshot revision vector on 200 v3/v4 distribution responses
	// (ADR-0110 R15).
	snapshotHeaderName = "X-Authz-Snapshot"

	v3TimestampLayout = "2006-01-02T15:04:05.000000"
	v3HashHexLen      = 64
	v3TimestampLen    = len(v3TimestampLayout)
)

// snapshotVector identifies one committed multi-collection state read in a
// single REPEATABLE READ transaction (ADR-0109 R7, ADR-0110 R15).
type snapshotVector struct {
	global      int64
	policySets  int64
	pips        int64
	obligations int64
}

func (v snapshotVector) headerValue() string {
	return fmt.Sprintf("rev=%d; policySets=%d; pips=%d; obligations=%d",
		v.global, v.policySets, v.pips, v.obligations)
}

var errFilteredResponseLimit = errors.New("filtered response exceeds limit")

// roleFormUnavailableError records the tenant and element whose stored M2M
// expression has no role form under ADR-0110 R4 and R13.
type roleFormUnavailableError struct {
	tenant string
	err    error
}

func (e *roleFormUnavailableError) Error() string {
	return fmt.Sprintf("tenant %q %v", e.tenant, e.err)
}

func (e *roleFormUnavailableError) Unwrap() error { return e.err }

// dbUnavailableError marks an error that prevented reading the committed state
// from PostgreSQL, so v3 distribution routes answer 503 Service Unavailable
// (ADR-0110 R12) rather than 500.
type dbUnavailableError struct {
	err error
}

func (e dbUnavailableError) Error() string { return e.err.Error() }
func (e dbUnavailableError) Unwrap() error { return e.err }

func wrapDBUnavailable(err error) error {
	if err == nil {
		return nil
	}
	return dbUnavailableError{err: err}
}

// v3ResponseBytes returns the exact byte length of an unfiltered v3 collection
// response whose key is key, whose encoded items total itemBytes, and which
// holds itemCount items.
func v3ResponseBytes(key string, itemBytes, itemCount int64) int64 {
	overhead := int64(len(`{"hash":"`) + v3HashHexLen + len(`","lastModificationTimestamp":"`) +
		v3TimestampLen + len(`","`) + len(key) + len(`":[]}`))
	var commas int64
	if itemCount > 1 {
		commas = itemCount - 1
	}
	return overhead + itemBytes + commas
}

// v3Envelope encodes a v3 collection response body with the given collection
// key, 64-character hex hash, last modification timestamp, and pre-encoded JSON
// array bytes.
func v3Envelope(key, hash string, last time.Time, items []byte) ([]byte, error) {
	hashJSON, err := encode(hash)
	if err != nil {
		return nil, err
	}
	stampJSON, err := encode(last.UTC().Format(v3TimestampLayout))
	if err != nil {
		return nil, err
	}
	body := make([]byte, 0, len(items)+len(key)+160)
	body = append(body, `{"hash":`...)
	body = append(body, hashJSON...)
	body = append(body, `,"lastModificationTimestamp":`...)
	body = append(body, stampJSON...)
	body = append(body, `,"`+key+`":`...)
	body = append(body, items...)
	body = append(body, '}')
	return body, nil
}

// joinJSONArray joins pre-encoded JSON element byte slices into a compact JSON
// array.
func joinJSONArray(items [][]byte) []byte {
	if len(items) == 0 {
		return []byte("[]")
	}
	total := 2 + len(items) - 1
	for _, it := range items {
		total += len(it)
	}
	out := make([]byte, 0, total)
	out = append(out, '[')
	for i, it := range items {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, it...)
	}
	out = append(out, ']')
	return out
}

// canonicalHashEntry is one (tenant, canonical JSON document) pair fed into the
// collection SHA-256 hash (ADR-0110 R7).
type canonicalHashEntry struct {
	tenant    string
	canonical []byte
}

// hashCanonicalEntries returns the lowercase 64-character SHA-256 hex digest of
// entries encoded as a JSON array of [tenant, canonical] pairs.
func hashCanonicalEntries(entries []canonicalHashEntry) (string, error) {
	h := sha256.New()
	h.Write([]byte{'['})
	for i, e := range entries {
		if i > 0 {
			h.Write([]byte{','})
		}
		tJSON, err := encode(e.tenant)
		if err != nil {
			return "", err
		}
		h.Write([]byte{'['})
		h.Write(tJSON)
		h.Write([]byte{','})
		h.Write(e.canonical)
		h.Write([]byte{']'})
	}
	h.Write([]byte{']'})
	return hex.EncodeToString(h.Sum(nil)), nil
}

// canonicalJSONWithIdentity canonicalizes raw, a JSON object document, aligns
// its top-level "name" member to name (when non-empty), and aligns its
// top-level "domain" member to the SQL domain column.
func canonicalJSONWithIdentity(raw []byte, name string, domain sql.NullString) ([]byte, error) {
	return model.CanonicalPIPWithIdentity(raw, name, domain.String, domain.Valid)
}

// exportPolicySetBytes encodes one canonical stored policy set document in the
// v3 response shape (role form, tenantId on every set, policy, and rule, and
// non-nil policySets array).
func exportPolicySetBytes(canonDoc []byte, tenantJSON json.RawMessage) ([]byte, error) {
	return model.ExportPolicySetV3Bytes(canonDoc, tenantJSON, false)
}

// exportPolicySetBytesForSizing encodes one canonical policy set document in
// the v3 response shape via [model.ExportPolicySetV3Bytes]. When
// skipOversizedRewrite is true (used only for already-refused candidate writes),
// expressions longer than [model.MaxExprCharsForSizing] (65536 runes) skip
// roleform.ToRoleForm rewriting. If a pre-existing stored expression has no
// role form, it falls back to encoding the unprojected document with tenantId
// set so removals and deactivations can still be sized.
func exportPolicySetBytesForSizing(canonDoc []byte, tenantJSON json.RawMessage, skipOversizedRewrite bool) ([]byte, error) {
	encoded, err := model.ExportPolicySetV3Bytes(canonDoc, tenantJSON, skipOversizedRewrite)
	if !errors.Is(err, roleform.ErrNoRoleForm) {
		return encoded, err
	}
	var ps model.PolicySet
	if err := json.Unmarshal(canonDoc, &ps); err != nil {
		return nil, err
	}
	model.StampTenantV4(&ps, tenantJSON)
	return encode(ps)
}

// tenantPIPInput is one stored PIP row of a single tenant.
type tenantPIPInput struct {
	name   string
	domain sql.NullString
	raw    []byte
}

// buildTenantPIPs produces the v3 encoded PIP items and canonical hash entries
// for one tenant. When tolerant is true, rows whose JSONB cannot decode into
// model.PIP are skipped rather than returning an error.
func buildTenantPIPs(tenant string, rows []tenantPIPInput, _ json.RawMessage, tolerant bool) ([][]byte, []canonicalHashEntry, error) {
	modelRows := make([]model.TenantPIPInput, len(rows))
	for i, r := range rows {
		modelRows[i] = model.TenantPIPInput{
			Name:      r.name,
			Domain:    r.domain.String,
			HasDomain: r.domain.Valid,
			Raw:       r.raw,
		}
	}
	items, canonicals, err := model.BuildTenantV3PIPs(tenant, modelRows, tolerant)
	if err != nil {
		return nil, nil, err
	}
	hashEntries := make([]canonicalHashEntry, len(canonicals))
	for i, c := range canonicals {
		hashEntries[i] = canonicalHashEntry{tenant: tenant, canonical: c}
	}
	return items, hashEntries, nil
}

// policySetEntry holds one pre-encoded policy set item in v3 (role-form) and
// v4 (stored-expression) shapes alongside its conservative resourceType
// matcher. When both encodings are identical, v4Raw aliases v3Raw.
type policySetEntry struct {
	v3Raw   []byte
	v4Raw   []byte
	matcher resourceTypeMatcher
}

// policySetsSnapshot is an immutable cached snapshot of the policySets
// collection at one committed revision, shared by v3, v4, and v1 routes.
type policySetsSnapshot struct {
	vec          snapshotVector
	lastModified time.Time
	hash         string
	v3Err        error
	v3AllBody    []byte
	v4AllBody    []byte
	v1AllBody    []byte
	entries      []policySetEntry
}

// filteredV3Body returns the v3 JSON response body filtered to requested
// resource types, preserving the collection hash and lastModificationTimestamp.
// If the projected filtered body would exceed maxBytes (when maxBytes > 0), it
// aborts without allocating the response body and returns an error wrapping
// [errFilteredResponseLimit] (ADR-0110 R16).
func (s *policySetsSnapshot) filteredV3Body(requested map[string]struct{}, maxBytes int64) ([]byte, error) {
	if len(requested) == 0 {
		return s.v3AllBody, nil
	}
	matched := make([][]byte, 0, len(s.entries))
	var itemBytes, itemCount int64
	for _, e := range s.entries {
		if e.matcher.matchesAny(requested) {
			itemBytes += int64(len(e.v3Raw))
			itemCount++
			if maxBytes > 0 && v3ResponseBytes("policySets", itemBytes, itemCount) > maxBytes {
				return nil, fmt.Errorf("filtered v3 policySets response would exceed the limit of %d bytes: %w",
					maxBytes, errFilteredResponseLimit)
			}
			matched = append(matched, e.v3Raw)
		}
	}
	return v3Envelope("policySets", s.hash, s.lastModified, joinJSONArray(matched))
}

// filteredV4Body returns the v4 JSON response body filtered to requested
// resource types, preserving the collection hash and lastModificationTimestamp.
// If the projected filtered body would exceed maxBytes (when maxBytes > 0), it
// aborts without allocating the response body and returns an error wrapping
// [errFilteredResponseLimit] (ADR-0110 R16).
func (s *policySetsSnapshot) filteredV4Body(requested map[string]struct{}, maxBytes int64) ([]byte, error) {
	if len(requested) == 0 {
		return s.v4AllBody, nil
	}
	matched := make([][]byte, 0, len(s.entries))
	var itemBytes, itemCount int64
	for _, e := range s.entries {
		if e.matcher.matchesAny(requested) {
			itemBytes += int64(len(e.v4Raw))
			itemCount++
			if maxBytes > 0 && v3ResponseBytes("policySets", itemBytes, itemCount) > maxBytes {
				return nil, fmt.Errorf("filtered v4 policySets response would exceed the limit of %d bytes: %w",
					maxBytes, errFilteredResponseLimit)
			}
			matched = append(matched, e.v4Raw)
		}
	}
	return v3Envelope("policySets", s.hash, s.lastModified, joinJSONArray(matched))
}

// filteredV1Body returns the bare JSON array of v3-encoded ACTIVE policy sets
// filtered to requested resource types. If the projected filtered body would
// exceed maxBytes (when maxBytes > 0), it aborts without allocating the
// response body and returns an error wrapping [errFilteredResponseLimit]
// (ADR-0110 R16).
func (s *policySetsSnapshot) filteredV1Body(requested map[string]struct{}, maxBytes int64) ([]byte, error) {
	if len(requested) == 0 {
		return s.v1AllBody, nil
	}
	matched := make([][]byte, 0, len(s.entries))
	var itemBytes, itemCount int64
	for _, e := range s.entries {
		if e.matcher.matchesAny(requested) {
			itemBytes += int64(len(e.v3Raw))
			itemCount++
			arrayBytes := int64(2) + itemBytes + max(int64(0), itemCount-1)
			if maxBytes > 0 && arrayBytes > maxBytes {
				return nil, fmt.Errorf("filtered v1 policySets response would exceed the limit of %d bytes: %w",
					maxBytes, errFilteredResponseLimit)
			}
			matched = append(matched, e.v3Raw)
		}
	}
	return joinJSONArray(matched), nil
}

// pipsSnapshot is an immutable cached snapshot of the pips collection at one
// committed revision, shared by v3 and v1 routes.
type pipsSnapshot struct {
	vec     snapshotVector
	hash    string
	allBody []byte
	v1Body  []byte
}

type rebuildFlight[T any] struct {
	done         chan struct{}
	snap         *T
	rev          int64
	err          error
	leaderCtxErr error
	// waiters counts active callers waiting on a pollInFlight rebuild (both
	// detached [collectionCache.getInterruptible] callers and synchronous
	// [collectionCache.get] callers joining pollInFlight); -1 marks a
	// synchronous storeInFlight rebuild whose context is not managed by waiter
	// ref-counting.
	waiters int
	cancel  context.CancelFunc
}

// defaultCrossPoolWait bounds cross-pool waiting before a caller falls back to
// its own coalesced rebuild slot: [collectionCache.get] waits up to this bound
// on a polling-originated pollInFlight (above maxPollFinalCheck=500ms so an
// expiring final-check poll does not abort a healthy shared rebuild, and well
// below defaultWriteTimeout=30s), and [collectionCache.getInterruptible] waits
// up to min(defaultCrossPoolWait, remaining/2) on a storeInFlight when ctx has
// a deadline (or defaultCrossPoolWait otherwise).
const defaultCrossPoolWait = time.Second

// collectionCache caches the latest immutable snapshot of one collection and
// coalesces concurrent rebuilds through a singleflight coordinator (ADR-0110
// R8). Store-pool rebuilds (storeInFlight) and polling-pool rebuilds
// (pollInFlight) coalesce independently while installing into the shared cached
// snapshot. Safe for concurrent use.
type collectionCache[T any] struct {
	mu            sync.Mutex
	hasSnap       bool
	snapRev       int64
	snap          *T
	storeInFlight *rebuildFlight[T]
	pollInFlight  *rebuildFlight[T]

	// pollWaitTimeout overrides defaultCrossPoolWait in tests when > 0.
	pollWaitTimeout time.Duration

	// onRebuild, when set, runs each time a leader starts a rebuild; tests use
	// it to count rebuilds.
	onRebuild func()

	// onWait, when set, runs under mu whenever a caller attaches to an in-flight
	// rebuild; tests use it to synchronize waiters deterministically.
	onWait func()
}

func (c *collectionCache[T]) crossPoolWait() time.Duration {
	if c.pollWaitTimeout > 0 {
		return c.pollWaitTimeout
	}
	return defaultCrossPoolWait
}

// get returns a snapshot whose revision is at least wantRev, serving the cached
// snapshot when current or coalescing concurrent rebuilds. A panic inside build
// unblocks waiting callers with an error without installing a nil snapshot, and
// continues propagating to the leader's caller.
func (c *collectionCache[T]) get(ctx context.Context, wantRev int64, build func(context.Context) (*T, int64, error)) (*T, error) {
	bypassPollFlight := false
	for {
		c.mu.Lock()
		if c.hasSnap && c.snapRev >= wantRev {
			snap := c.snap
			c.mu.Unlock()
			return snap, nil
		}
		if c.storeInFlight != nil {
			flight := c.storeInFlight
			if c.onWait != nil {
				c.onWait()
			}
			c.mu.Unlock()
			select {
			case <-flight.done:
				if flight.err != nil {
					if ctx.Err() != nil {
						return nil, wrapDBUnavailable(ctx.Err())
					}
					if flight.leaderCtxErr != nil {
						continue
					}
					return nil, flight.err
				}
				if flight.rev >= wantRev {
					return flight.snap, nil
				}
				continue
			case <-ctx.Done():
				return nil, wrapDBUnavailable(ctx.Err())
			}
		}
		if !bypassPollFlight && c.pollInFlight != nil {
			flight := c.pollInFlight
			flight.waiters++
			if c.onWait != nil {
				c.onWait()
			}
			c.mu.Unlock()
			waitTimer := time.NewTimer(c.crossPoolWait())
			select {
			case <-flight.done:
				waitTimer.Stop()
				c.mu.Lock()
				if flight.waiters > 0 {
					flight.waiters--
				}
				c.mu.Unlock()
				if flight.err != nil {
					if ctx.Err() != nil {
						return nil, wrapDBUnavailable(ctx.Err())
					}
					if flight.leaderCtxErr != nil {
						bypassPollFlight = true
						continue
					}
					var unavail dbUnavailableError
					if errors.As(flight.err, &unavail) {
						bypassPollFlight = true
						continue
					}
					return nil, flight.err
				}
				if flight.rev >= wantRev {
					return flight.snap, nil
				}
				continue
			case <-waitTimer.C:
				c.mu.Lock()
				if flight.waiters > 0 {
					flight.waiters--
					if flight.waiters == 0 && flight.cancel != nil {
						flight.cancel()
					}
				}
				c.mu.Unlock()
				if ctx.Err() != nil {
					return nil, wrapDBUnavailable(ctx.Err())
				}
				bypassPollFlight = true
				continue
			case <-ctx.Done():
				waitTimer.Stop()
				c.mu.Lock()
				if flight.waiters > 0 {
					flight.waiters--
					if flight.waiters == 0 && flight.cancel != nil {
						flight.cancel()
					}
				}
				c.mu.Unlock()
				return nil, wrapDBUnavailable(ctx.Err())
			}
		}
		flight := &rebuildFlight[T]{done: make(chan struct{}), waiters: -1}
		c.storeInFlight = flight
		onRebuild := c.onRebuild
		c.mu.Unlock()

		return c.runLeader(ctx, flight, false, onRebuild, build)
	}
}

// seed installs snap at rev when no snapshot is cached or rev is newer than
// the cached revision.
func (c *collectionCache[T]) seed(rev int64, snap *T) {
	if snap == nil {
		return
	}
	c.mu.Lock()
	if !c.hasSnap || rev > c.snapRev {
		c.snap = snap
		c.snapRev = rev
		c.hasSnap = true
	}
	c.mu.Unlock()
}

// getInterruptible returns a snapshot and its committed revision at least
// wantRev while allowing ctx cancellation to unblock immediately even if build
// blocks. Detached builds derive their context from buildParent bounded by
// buildTimeout and cancel as soon as their last waiting caller leaves.
func (c *collectionCache[T]) getInterruptible(
	ctx, buildParent context.Context,
	buildTimeout time.Duration,
	wantRev int64,
	build func(context.Context) (*T, int64, error),
) (*T, int64, error) {
	if buildParent == nil {
		buildParent = context.Background()
	}
	bypassStoreFlight := false
	for {
		if ctx.Err() != nil {
			return nil, 0, wrapDBUnavailable(ctx.Err())
		}
		if buildParent.Err() != nil {
			return nil, 0, wrapDBUnavailable(buildParent.Err())
		}
		c.mu.Lock()
		if c.hasSnap && c.snapRev >= wantRev {
			snap, rev := c.snap, c.snapRev
			c.mu.Unlock()
			if ctx.Err() != nil {
				return nil, 0, wrapDBUnavailable(ctx.Err())
			}
			return snap, rev, nil
		}
		var flight *rebuildFlight[T]
		joiningStore := false
		switch {
		case c.pollInFlight != nil:
			flight = c.pollInFlight
			flight.waiters++
			if c.onWait != nil {
				c.onWait()
			}
			c.mu.Unlock()
		case !bypassStoreFlight && c.storeInFlight != nil:
			flight = c.storeInFlight
			joiningStore = true
			if c.onWait != nil {
				c.onWait()
			}
			c.mu.Unlock()
		default:
			buildCtx, buildCancel := context.WithTimeout(buildParent, buildTimeout)
			flight = &rebuildFlight[T]{
				done:    make(chan struct{}),
				waiters: 1,
				cancel:  buildCancel,
			}
			c.pollInFlight = flight
			onRebuild := c.onRebuild
			c.mu.Unlock()
			go func() {
				defer buildCancel()
				defer func() {
					_ = recover()
				}()
				_, _ = c.runLeader(buildCtx, flight, true, onRebuild, build)
			}()
		}

		if joiningStore {
			waitDur := c.crossPoolWait()
			if d, ok := ctx.Deadline(); ok {
				rem := time.Until(d)
				if rem <= 0 {
					return nil, 0, wrapDBUnavailable(context.DeadlineExceeded)
				}
				waitDur = min(waitDur, max(time.Nanosecond, rem/2))
			}
			waitTimer := time.NewTimer(waitDur)
			select {
			case <-flight.done:
				waitTimer.Stop()
				if ctx.Err() != nil {
					return nil, 0, wrapDBUnavailable(ctx.Err())
				}
				if flight.err != nil {
					if flight.leaderCtxErr != nil {
						if buildParent.Err() != nil {
							return nil, 0, wrapDBUnavailable(buildParent.Err())
						}
						bypassStoreFlight = true
						continue
					}
					var unavail dbUnavailableError
					if errors.As(flight.err, &unavail) {
						bypassStoreFlight = true
						continue
					}
					return nil, 0, flight.err
				}
				if flight.rev >= wantRev {
					return flight.snap, flight.rev, nil
				}
				continue
			case <-waitTimer.C:
				if ctx.Err() != nil {
					return nil, 0, wrapDBUnavailable(ctx.Err())
				}
				if buildParent.Err() != nil {
					return nil, 0, wrapDBUnavailable(buildParent.Err())
				}
				bypassStoreFlight = true
				continue
			case <-ctx.Done():
				waitTimer.Stop()
				return nil, 0, wrapDBUnavailable(ctx.Err())
			}
		}

		select {
		case <-flight.done:
			c.mu.Lock()
			if flight.waiters > 0 {
				flight.waiters--
			}
			c.mu.Unlock()
			if ctx.Err() != nil {
				return nil, 0, wrapDBUnavailable(ctx.Err())
			}
			if flight.err != nil {
				if flight.leaderCtxErr != nil {
					if buildParent.Err() != nil {
						return nil, 0, wrapDBUnavailable(buildParent.Err())
					}
					continue
				}
				return nil, 0, flight.err
			}
			if flight.rev >= wantRev {
				return flight.snap, flight.rev, nil
			}
			continue
		case <-ctx.Done():
			c.mu.Lock()
			if flight.waiters > 0 {
				flight.waiters--
				if flight.waiters == 0 && flight.cancel != nil {
					flight.cancel()
				}
			}
			c.mu.Unlock()
			return nil, 0, wrapDBUnavailable(ctx.Err())
		}
	}
}

func (c *collectionCache[T]) runLeader(ctx context.Context, flight *rebuildFlight[T], isPoll bool, onRebuild func(), build func(context.Context) (*T, int64, error)) (*T, error) {
	var (
		snap      *T
		rev       int64
		err       error
		completed bool
	)
	defer func() {
		c.mu.Lock()
		if isPoll {
			if c.pollInFlight == flight {
				c.pollInFlight = nil
			}
		} else if c.storeInFlight == flight {
			c.storeInFlight = nil
		}
		flight.leaderCtxErr = ctx.Err()
		if !completed {
			flight.err = errors.New("snapshot rebuild panicked")
		} else {
			if err == nil && (!c.hasSnap || rev > c.snapRev) {
				c.snap = snap
				c.snapRev = rev
				c.hasSnap = true
			}
			flight.snap, flight.rev, flight.err = snap, rev, err
		}
		close(flight.done)
		c.mu.Unlock()
	}()
	if onRebuild != nil {
		onRebuild()
	}
	snap, rev, err = build(ctx)
	completed = true
	return snap, err
}

// buildPolicySetsSnapshot reads all ACTIVE top-level policy sets in one
// REPEATABLE READ READ ONLY transaction and builds an immutable
// [policySetsSnapshot] outside the transaction.
func (s *Server) buildPolicySetsSnapshot(ctx context.Context) (*policySetsSnapshot, int64, error) {
	vec, last, docs, err := s.st.exportedPolicySets(ctx)
	if err != nil {
		return nil, 0, wrapDBUnavailable(err)
	}
	snap, err := compilePolicySetsSnapshot(vec, last, docs)
	if err != nil {
		return nil, 0, err
	}
	return snap, vec.policySets, nil
}

func compilePolicySetsSnapshot(vec snapshotVector, last time.Time, docs []tenantDocument) (*policySetsSnapshot, error) {
	entries := make([]policySetEntry, len(docs))
	v3Items := make([][]byte, len(docs))
	v4Items := make([][]byte, len(docs))
	hashEntries := make([]canonicalHashEntry, len(docs))
	tenantCache := make(map[string]json.RawMessage)
	anyDiff := false
	var v3Err error

	for i, d := range docs {
		var check model.PolicySet
		if err := json.Unmarshal(d.doc, &check); err != nil {
			return nil, err
		}
		canonDoc, err := model.CanonicalPolicySetWithMetadata(d.doc, d.name, d.status, d.typ, d.domain.String, d.domain.Valid)
		if err != nil {
			return nil, fmt.Errorf("canonicalizing policy set: %w", err)
		}

		var stored model.PolicySet
		if err := json.Unmarshal(canonDoc, &stored); err != nil {
			return nil, err
		}
		model.ApplyStoredPolicySetMetadata(&stored, d.name, d.status, d.typ, d.domain.String, d.domain.Valid)
		matcher := buildResourceTypeMatcher(stored.Target)

		tid, ok := tenantCache[d.tenant]
		if !ok {
			tid, err = tenantID(d.tenant)
			if err != nil {
				return nil, err
			}
			tenantCache[d.tenant] = tid
		}
		model.StampTenantV4(&stored, tid)
		v4Encoded, err := encode(stored)
		if err != nil {
			return nil, err
		}
		v4Canon, err := model.Canonical(v4Encoded)
		if err != nil {
			return nil, fmt.Errorf("canonicalizing distributed policy set: %w", err)
		}
		hashEntries[i] = canonicalHashEntry{tenant: d.tenant, canonical: v4Canon}

		var v3Encoded []byte
		if v3Err == nil {
			if err := rewriteSetRoleForm(&stored); err != nil {
				if errors.Is(err, roleform.ErrNoRoleForm) {
					v3Err = &roleFormUnavailableError{tenant: d.tenant, err: err}
					anyDiff = true
				} else {
					return nil, err
				}
			} else {
				v3Encoded, err = encode(stored)
				if err != nil {
					return nil, err
				}
				if bytes.Equal(v3Encoded, v4Encoded) {
					v4Encoded = v3Encoded
				} else {
					anyDiff = true
				}
			}
		}
		v3Items[i] = v3Encoded
		v4Items[i] = v4Encoded
		entries[i] = policySetEntry{v3Raw: v3Encoded, v4Raw: v4Encoded, matcher: matcher}
	}

	hash, err := hashCanonicalEntries(hashEntries)
	if err != nil {
		return nil, err
	}
	var v3AllBody, v1AllBody []byte
	if v3Err == nil {
		v3Array := joinJSONArray(v3Items)
		v3AllBody, err = v3Envelope("policySets", hash, last, v3Array)
		if err != nil {
			return nil, err
		}
		v1Start := len(v3AllBody) - 1 - len(v3Array)
		v1AllBody = v3AllBody[v1Start : len(v3AllBody)-1]
	}

	v4AllBody := v3AllBody
	if anyDiff || v3Err != nil {
		v4AllBody, err = v3Envelope("policySets", hash, last, joinJSONArray(v4Items))
		if err != nil {
			return nil, err
		}
	}
	return &policySetsSnapshot{
		vec:          vec,
		lastModified: last,
		hash:         hash,
		v3Err:        v3Err,
		v3AllBody:    v3AllBody,
		v4AllBody:    v4AllBody,
		v1AllBody:    v1AllBody,
		entries:      entries,
	}, nil
}

// buildPIPsSnapshot reads all PIP declarations in one REPEATABLE READ READ ONLY
// transaction and builds an immutable [pipsSnapshot] outside the transaction.
func (s *Server) buildPIPsSnapshot(ctx context.Context) (*pipsSnapshot, int64, error) {
	vec, last, docs, err := s.st.exportedPIPs(ctx)
	if err != nil {
		return nil, 0, wrapDBUnavailable(err)
	}
	snap, err := compilePIPsSnapshot(vec, last, docs)
	if err != nil {
		return nil, 0, err
	}
	return snap, vec.pips, nil
}

func compilePIPsSnapshot(vec snapshotVector, last time.Time, docs []tenantDocument) (*pipsSnapshot, error) {
	var allItems [][]byte
	var allHashEntries []canonicalHashEntry

	for i := 0; i < len(docs); {
		tenant := docs[i].tenant
		tid, err := tenantID(tenant)
		if err != nil {
			return nil, err
		}
		j := i
		for j < len(docs) && docs[j].tenant == tenant {
			j++
		}
		group := make([]tenantPIPInput, j-i)
		for k, d := range docs[i:j] {
			group[k] = tenantPIPInput{name: d.name, domain: d.domain, raw: d.doc}
		}
		items, hashEntries, err := buildTenantPIPs(tenant, group, tid, false)
		if err != nil {
			return nil, err
		}
		allItems = append(allItems, items...)
		allHashEntries = append(allHashEntries, hashEntries...)
		i = j
	}

	hash, err := hashCanonicalEntries(allHashEntries)
	if err != nil {
		return nil, err
	}
	itemsArray := joinJSONArray(allItems)
	allBody, err := v3Envelope("pips", hash, last, itemsArray)
	if err != nil {
		return nil, err
	}
	v1Start := len(allBody) - 1 - len(itemsArray)
	return &pipsSnapshot{
		vec:     vec,
		hash:    hash,
		allBody: allBody,
		v1Body:  allBody[v1Start : len(allBody)-1],
	}, nil
}
