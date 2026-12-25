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
	"slices"
	"strings"
	"sync"
	"time"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/roleform"
)

// Collection form names stored in collection_sizes and tenant_collection_sizes.
const (
	collectionFormV3PolicySets = "v3_policySets"
	collectionFormV3PIPs       = "v3_pips"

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

// canonicalJSONWithDomain canonicalizes raw, a JSON object document, and aligns
// its top-level "domain" member to the SQL domain column without decoding into
// model.PIP struct fields.
func canonicalJSONWithDomain(raw []byte, domain sql.NullString) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("stored PIP document is null")
	}
	if domain.Valid {
		obj["domain"] = domain.String
	} else {
		delete(obj, "domain")
	}
	encoded, err := encode(obj)
	if err != nil {
		return nil, err
	}
	return model.NumericNumbers(encoded), nil
}

// exportPolicySetBytes encodes one canonical stored policy set document in the
// v3 response shape (role form, tenantId on every set, policy, and rule, and
// non-nil policySets array).
func exportPolicySetBytes(canonDoc []byte, tenantJSON json.RawMessage) ([]byte, error) {
	var ps model.PolicySet
	if err := json.Unmarshal(canonDoc, &ps); err != nil {
		return nil, err
	}
	if err := exportSet(&ps, tenantJSON); err != nil {
		return nil, err
	}
	return encode(ps)
}

// exportPolicySetBytesForSizing encodes one canonical stored policy set for
// write-time v3 response sizing (ADR-0112 R13). If a pre-existing stored
// expression has no role form (for example, a migrated expression being
// deactivated or removed under R17), it falls back to encoding the unprojected
// document with tenantId set so the write can still be sized and committed.
func exportPolicySetBytesForSizing(canonDoc []byte, tenantJSON json.RawMessage) ([]byte, error) {
	encoded, err := exportPolicySetBytes(canonDoc, tenantJSON)
	if !errors.Is(err, roleform.ErrNoRoleForm) {
		return encoded, err
	}
	var ps model.PolicySet
	if err := json.Unmarshal(canonDoc, &ps); err != nil {
		return nil, err
	}
	setTenantRecursively(&ps, tenantJSON)
	return encode(ps)
}

func setTenantRecursively(set *model.PolicySet, id json.RawMessage) {
	set.Unknown = withTenant(set.Unknown, id)
	for i := range set.Policies {
		p := &set.Policies[i]
		p.Unknown = withTenant(p.Unknown, id)
		for j := range p.Rules {
			p.Rules[j].Unknown = withTenant(p.Rules[j].Unknown, id)
		}
	}
	if set.PolicySets == nil {
		set.PolicySets = []model.PolicySet{}
	}
	for i := range set.PolicySets {
		setTenantRecursively(&set.PolicySets[i], id)
	}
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
func buildTenantPIPs(tenant string, rows []tenantPIPInput, tenantJSON json.RawMessage, tolerant bool) ([][]byte, []canonicalHashEntry, error) {
	sorted := slices.Clone(rows)
	slices.SortFunc(sorted, func(a, b tenantPIPInput) int {
		return strings.Compare(a.name, b.name)
	})

	type nonMappingRow struct {
		pip   model.PIP
		canon []byte
	}
	var nonMapping []nonMappingRow
	var mapping []model.PIP

	for _, r := range sorted {
		var check model.PIP
		if err := json.Unmarshal(r.raw, &check); err != nil {
			if tolerant {
				continue
			}
			return nil, nil, err
		}
		canonDoc, err := canonicalJSONWithDomain(r.raw, r.domain)
		if err != nil {
			if tolerant {
				continue
			}
			return nil, nil, err
		}
		var pip model.PIP
		if err := json.Unmarshal(canonDoc, &pip); err != nil {
			if tolerant {
				continue
			}
			return nil, nil, err
		}
		if effectivePIPType(&pip) == "MAPPING" {
			mapping = append(mapping, pip)
		} else {
			nonMapping = append(nonMapping, nonMappingRow{pip: pip, canon: canonDoc})
		}
	}

	mergedSlice := model.MergeMappingPIPs(mapping)
	var hasMerged bool
	var mergedPIP model.PIP
	var mergedCanon []byte
	if len(mergedSlice) == 1 {
		hasMerged = true
		mergedPIP = mergedSlice[0]
		rawMerged, err := encode(mergedPIP)
		if err != nil {
			return nil, nil, err
		}
		mergedCanon, err = model.Canonical(rawMerged)
		if err != nil {
			return nil, nil, err
		}
	}

	capHint := len(nonMapping)
	if hasMerged {
		capHint++
	}
	items := make([][]byte, 0, capHint)
	hashEntries := make([]canonicalHashEntry, 0, capHint)
	insertedMerged := !hasMerged

	emitMerged := func() error {
		hashEntries = append(hashEntries, canonicalHashEntry{tenant: tenant, canonical: mergedCanon})
		p := mergedPIP
		p.Unknown = withTenant(p.Unknown, tenantJSON)
		raw, err := encode(p)
		if err != nil {
			return err
		}
		items = append(items, raw)
		return nil
	}

	for _, nm := range nonMapping {
		if !insertedMerged && strings.Compare(mergedPIP.Name, nm.pip.Name) < 0 {
			if err := emitMerged(); err != nil {
				return nil, nil, err
			}
			insertedMerged = true
		}
		hashEntries = append(hashEntries, canonicalHashEntry{tenant: tenant, canonical: nm.canon})
		p := nm.pip
		p.Unknown = withTenant(p.Unknown, tenantJSON)
		raw, err := encode(p)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, raw)
	}
	if !insertedMerged {
		if err := emitMerged(); err != nil {
			return nil, nil, err
		}
	}
	return items, hashEntries, nil
}

// policySetEntry holds one pre-encoded v3 policy set item and its conservative
// resourceType matcher.
type policySetEntry struct {
	raw     []byte
	matcher resourceTypeMatcher
}

// policySetsSnapshot is an immutable cached snapshot of the v3 policySets
// collection at one committed revision.
type policySetsSnapshot struct {
	vec          snapshotVector
	lastModified time.Time
	hash         string
	v3Err        error
	allBody      []byte
	entries      []policySetEntry
}

// filteredBody returns the v3 JSON response body filtered to requested resource
// types, preserving the collection hash and lastModificationTimestamp. If the
// projected filtered body would exceed maxBytes (when maxBytes > 0), it aborts
// without allocating the response body and returns an error wrapping
// [errFilteredResponseLimit] (ADR-0110 R16).
func (s *policySetsSnapshot) filteredBody(requested map[string]struct{}, maxBytes int64) ([]byte, error) {
	if len(requested) == 0 {
		return s.allBody, nil
	}
	matched := make([][]byte, 0, len(s.entries))
	var itemBytes, itemCount int64
	for _, e := range s.entries {
		if e.matcher.matchesAny(requested) {
			itemBytes += int64(len(e.raw))
			itemCount++
			if maxBytes > 0 && v3ResponseBytes("policySets", itemBytes, itemCount) > maxBytes {
				return nil, fmt.Errorf("filtered v3 policySets response would exceed the limit of %d bytes: %w",
					maxBytes, errFilteredResponseLimit)
			}
			matched = append(matched, e.raw)
		}
	}
	return v3Envelope("policySets", s.hash, s.lastModified, joinJSONArray(matched))
}

// pipsSnapshot is an immutable cached snapshot of the v3 pips collection at one
// committed revision.
type pipsSnapshot struct {
	vec     snapshotVector
	allBody []byte
}

type rebuildFlight[T any] struct {
	done         chan struct{}
	snap         *T
	rev          int64
	err          error
	leaderCtxErr error
}

// collectionCache caches the latest immutable snapshot of one collection and
// coalesces concurrent rebuilds through a singleflight coordinator (ADR-0110
// R8). Safe for concurrent use.
type collectionCache[T any] struct {
	mu       sync.Mutex
	hasSnap  bool
	snapRev  int64
	snap     *T
	inFlight *rebuildFlight[T]

	// onRebuild, when set, runs each time a leader starts a rebuild; tests use
	// it to count rebuilds.
	onRebuild func()

	// onWait, when set, runs under mu whenever a caller attaches to an in-flight
	// rebuild; tests use it to synchronize waiters deterministically.
	onWait func()
}

// get returns a snapshot whose revision is at least wantRev, serving the cached
// snapshot when current or coalescing concurrent rebuilds. A panic inside build
// unblocks waiting callers with an error without installing a nil snapshot, and
// continues propagating to the leader's caller.
func (c *collectionCache[T]) get(ctx context.Context, wantRev int64, build func(context.Context) (*T, int64, error)) (*T, error) {
	for {
		c.mu.Lock()
		if c.hasSnap && c.snapRev >= wantRev {
			snap := c.snap
			c.mu.Unlock()
			return snap, nil
		}
		if c.inFlight != nil {
			flight := c.inFlight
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
		flight := &rebuildFlight[T]{done: make(chan struct{})}
		c.inFlight = flight
		onRebuild := c.onRebuild
		c.mu.Unlock()

		return c.runLeader(ctx, flight, onRebuild, build)
	}
}

func (c *collectionCache[T]) runLeader(ctx context.Context, flight *rebuildFlight[T], onRebuild func(), build func(context.Context) (*T, int64, error)) (*T, error) {
	var (
		snap      *T
		rev       int64
		err       error
		completed bool
	)
	defer func() {
		c.mu.Lock()
		c.inFlight = nil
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
	entries := make([]policySetEntry, 0, len(docs))
	rawItems := make([][]byte, 0, len(docs))
	hashEntries := make([]canonicalHashEntry, len(docs))
	tenantCache := make(map[string]json.RawMessage)
	var v3Err error

	for i, d := range docs {
		canonDoc, err := model.Canonical(d.doc)
		if err != nil {
			return nil, 0, fmt.Errorf("canonicalizing policy set: %w", err)
		}
		hashEntries[i] = canonicalHashEntry{tenant: d.tenant, canonical: canonDoc}

		var stored model.PolicySet
		if err := json.Unmarshal(canonDoc, &stored); err != nil {
			return nil, 0, err
		}
		matcher := buildResourceTypeMatcher(stored.Target)

		tid, ok := tenantCache[d.tenant]
		if !ok {
			tid, err = tenantID(d.tenant)
			if err != nil {
				return nil, 0, err
			}
			tenantCache[d.tenant] = tid
		}
		if v3Err == nil {
			if err := exportSet(&stored, tid); err != nil {
				if errors.Is(err, roleform.ErrNoRoleForm) {
					v3Err = &roleFormUnavailableError{tenant: d.tenant, err: err}
					continue
				}
				return nil, 0, err
			}
			encoded, err := encode(stored)
			if err != nil {
				return nil, 0, err
			}
			rawItems = append(rawItems, encoded)
			entries = append(entries, policySetEntry{raw: encoded, matcher: matcher})
		}
	}

	hash, err := hashCanonicalEntries(hashEntries)
	if err != nil {
		return nil, 0, err
	}
	var allBody []byte
	if v3Err == nil {
		allBody, err = v3Envelope("policySets", hash, last, joinJSONArray(rawItems))
		if err != nil {
			return nil, 0, err
		}
	}
	return &policySetsSnapshot{
		vec:          vec,
		lastModified: last,
		hash:         hash,
		v3Err:        v3Err,
		allBody:      allBody,
		entries:      entries,
	}, vec.policySets, nil
}

// buildPIPsSnapshot reads all PIP declarations in one REPEATABLE READ READ ONLY
// transaction and builds an immutable [pipsSnapshot] outside the transaction.
func (s *Server) buildPIPsSnapshot(ctx context.Context) (*pipsSnapshot, int64, error) {
	vec, last, docs, err := s.st.exportedPIPs(ctx)
	if err != nil {
		return nil, 0, wrapDBUnavailable(err)
	}
	var allItems [][]byte
	var allHashEntries []canonicalHashEntry

	for i := 0; i < len(docs); {
		tenant := docs[i].tenant
		tid, err := tenantID(tenant)
		if err != nil {
			return nil, 0, err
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
			return nil, 0, err
		}
		allItems = append(allItems, items...)
		allHashEntries = append(allHashEntries, hashEntries...)
		i = j
	}

	hash, err := hashCanonicalEntries(allHashEntries)
	if err != nil {
		return nil, 0, err
	}
	allBody, err := v3Envelope("pips", hash, last, joinJSONArray(allItems))
	if err != nil {
		return nil, 0, err
	}
	return &pipsSnapshot{
		vec:     vec,
		allBody: allBody,
	}, vec.pips, nil
}
