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
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

// validDomain reports whether domain may appear as `{domainName}` in a request
// path, delegating to [model.ValidDomain].
func validDomain(domain string) bool {
	return model.ValidDomain(domain)
}

// Open returns the pool the store runs a query or a transaction on. The store
// calls it once for each query or transaction (twice on a v3 cache miss: once
// to read the collection revision and once to rebuild the snapshot) and does
// not close the pool.
type Open func(ctx context.Context) (*bun.DB, error)

// Collections of collection_state.
const (
	collectionPolicySets = "policySets"
	collectionPIPs       = "pips"
)

// The type and the status of the policy sets PUT domainPolicies writes.
const (
	typeSimplified = "SIMPLIFIED"
	statusActive   = "ACTIVE"
)

// store keeps the policy sets and the PIP declarations of each tenant in
// PostgreSQL (ADR-0109). It keeps nothing in memory between requests, so the
// stores of several replicas over one database answer the same.
//
// Every query of a route that reads or writes one tenant takes the tenant as a
// parameter; only the reads of the v3 export read all tenants (ADR-0109 R6).
// A write runs under READ COMMITTED and first locks the one row of
// admin_state, so the writes of all replicas take effect one after the other,
// each on what the previous one committed (ADR-0109 R7, R8; ADR-0112 R14).
type store struct {
	open   Open
	log    Logger
	limits validate.Limits

	// afterRead, when set, runs in a write right after the read of the
	// tenant's stored state; tests use it.
	afterRead func()
	// afterRevision, when set, runs in a read of the v3 export between the
	// read of collection_state and the read of the documents; tests use it.
	afterRevision func()
}

// refusal is the error a write returns from its transaction to roll it back
// and refuse the body with errs.
type refusal struct {
	errs []model.Error
}

func (r *refusal) Error() string { return fmt.Sprintf("%d errors", len(r.errs)) }

// snapshotRevisionKey carries a per-transaction flag through ctx so that
// [bumpRevision] advances admin_state.snapshot_revision at most once per
// modifying write transaction even when the transaction changes several
// collections (ADR-0110 R15).
type snapshotRevisionKey struct{}

type snapshotRevisionState struct {
	bumped bool
}

// write runs fn in a transaction that holds the lock of the writes and passes
// the committed installation counters from admin_state. It returns the errors
// of a [refusal] that fn returns, with the transaction rolled back.
func (s *store) write(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx, total validate.Usage) error) ([]model.Error, error) {
	db, err := s.open(ctx)
	if err != nil {
		return nil, err
	}
	err = db.RunInTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted}, func(ctx context.Context, tx bun.Tx) error {
		var total validate.Usage
		if err := tx.Tx.QueryRowContext(ctx,
			`SELECT source_bytes, source_elements FROM admin_state WHERE id = 1 FOR UPDATE`,
		).Scan(&total.Bytes, &total.Elements); err != nil {
			return fmt.Errorf("locking admin_state: %w", err)
		}
		txCtx := context.WithValue(ctx, snapshotRevisionKey{}, &snapshotRevisionState{})
		return fn(txCtx, tx.Tx, total)
	})
	var r *refusal
	if errors.As(err, &r) {
		return r.errs, nil
	}
	return nil, err
}

func updateAdminState(ctx context.Context, tx *sql.Tx, total validate.Usage) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE admin_state SET source_bytes = $1, source_elements = $2 WHERE id = 1`,
		total.Bytes, total.Elements,
	); err != nil {
		return fmt.Errorf("updating admin_state counters: %w", err)
	}
	return nil
}

// collectionSize holds the distributed item byte total and item count for a
// collection form (collection_sizes or tenant_collection_sizes).
type collectionSize struct {
	itemBytes int64
	itemCount int64
}

func readCollectionSize(ctx context.Context, tx *sql.Tx, form string) (collectionSize, error) {
	var sz collectionSize
	if err := tx.QueryRowContext(ctx,
		`SELECT item_bytes, item_count FROM collection_sizes WHERE form = $1`, form,
	).Scan(&sz.itemBytes, &sz.itemCount); err != nil {
		return collectionSize{}, fmt.Errorf("reading collection_sizes for %s: %w", form, err)
	}
	return sz, nil
}

func updateCollectionSize(ctx context.Context, tx *sql.Tx, form string, sz collectionSize) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE collection_sizes SET item_bytes = $1, item_count = $2 WHERE form = $3`,
		sz.itemBytes, sz.itemCount, form,
	); err != nil {
		return fmt.Errorf("updating collection_sizes for %s: %w", form, err)
	}
	return nil
}

func readTenantCollectionSize(ctx context.Context, tx *sql.Tx, tenant, form string) (collectionSize, error) {
	var sz collectionSize
	err := tx.QueryRowContext(ctx,
		`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = $1 AND form = $2`,
		tenant, form,
	).Scan(&sz.itemBytes, &sz.itemCount)
	if errors.Is(err, sql.ErrNoRows) {
		return collectionSize{}, nil
	}
	if err != nil {
		return collectionSize{}, fmt.Errorf("reading tenant_collection_sizes for %s: %w", form, err)
	}
	return sz, nil
}

func updateTenantCollectionSize(ctx context.Context, tx *sql.Tx, tenant, form string, sz collectionSize) error {
	if sz.itemBytes == 0 && sz.itemCount == 0 {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM tenant_collection_sizes WHERE tenant = $1 AND form = $2`, tenant, form,
		); err != nil {
			return fmt.Errorf("clearing tenant_collection_sizes for %s: %w", form, err)
		}
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant, form) DO UPDATE
		SET item_bytes = EXCLUDED.item_bytes, item_count = EXCLUDED.item_count`,
		tenant, form, sz.itemBytes, sz.itemCount,
	); err != nil {
		return fmt.Errorf("updating tenant_collection_sizes for %s: %w", form, err)
	}
	return nil
}

func policySetsV3Size(canonDocs [][]byte, tenantJSON json.RawMessage) (collectionSize, error) {
	var sz collectionSize
	for _, doc := range canonDocs {
		encoded, err := exportPolicySetBytesForSizing(doc, tenantJSON)
		if err != nil {
			return collectionSize{}, err
		}
		sz.itemBytes += int64(len(encoded))
		sz.itemCount++
	}
	return sz, nil
}

func tenantV3PIPsSize(tenant string, rows []tenantPIPInput, tenantJSON json.RawMessage, tolerant bool) (collectionSize, error) {
	items, _, err := buildTenantPIPs(tenant, rows, tenantJSON, tolerant)
	if err != nil {
		return collectionSize{}, err
	}
	var sz collectionSize
	for _, it := range items {
		sz.itemBytes += int64(len(it))
	}
	sz.itemCount = int64(len(items))
	return sz, nil
}

// rawPIPRow is one row of pips canonicalized without decoding into model.PIP.
type rawPIPRow struct {
	name      string
	domain    sql.NullString
	canonical []byte
	size      int64
}

// readAllPIPsRaw reads every PIP row of tenant without decoding document JSON
// into model.PIP, so delete routes remain able to remove corrupt rows.
func readAllPIPsRaw(ctx context.Context, tx *sql.Tx, tenant string) ([]rawPIPRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name, domain, document::text FROM pips WHERE tenant = $1`, tenant)
	if err != nil {
		return nil, fmt.Errorf("reading the PIP declarations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []rawPIPRow
	for rows.Next() {
		var r rawPIPRow
		var doc []byte
		if err := rows.Scan(&r.name, &r.domain, &doc); err != nil {
			return nil, fmt.Errorf("reading the PIP declarations: %w", err)
		}
		if r.canonical, err = model.Canonical(doc); err != nil {
			return nil, fmt.Errorf("reading the PIP declaration %q: %w", r.name, err)
		}
		if r.size, err = model.MeasurementBytes(doc); err != nil {
			return nil, fmt.Errorf("measuring the PIP declaration %q: %w", r.name, err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// bumpRevision raises the revision of collection, sets its time to the time
// of the call, and advances admin_state.snapshot_revision once per write
// transaction (ADR-0110 R15). clock_timestamp, not now: now is the start of
// the transaction, and a write that waited longer for the lock would record a
// time before the write it waited for.
func bumpRevision(ctx context.Context, tx *sql.Tx, collection string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE collection_state SET revision = revision + 1,
		last_modified = clock_timestamp() WHERE collection = $1`, collection); err != nil {
		return fmt.Errorf("raising the revision of %s: %w", collection, err)
	}
	state, _ := ctx.Value(snapshotRevisionKey{}).(*snapshotRevisionState)
	if state == nil || !state.bumped {
		if _, err := tx.ExecContext(ctx, `UPDATE admin_state SET snapshot_revision = snapshot_revision + 1
			WHERE id = 1`); err != nil {
			return fmt.Errorf("raising the global snapshot revision: %w", err)
		}
		if state != nil {
			state.bumped = true
		}
	}
	return nil
}

// storedSet is one row of policy_sets.
type storedSet struct {
	id, status, typ string
	domain          sql.NullString
	// canonical is the document as [model.Canonical] writes it.
	canonical []byte
	// size is the UTF-8 byte length of the document in ADR-0112 measurement form.
	size int64
	set  model.PolicySet
}

// readSets reads the policy sets of tenant in the order of their IDs.
func readSets(ctx context.Context, tx *sql.Tx, tenant string) ([]storedSet, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id::text, status, type, domain, document::text FROM policy_sets
		WHERE tenant = $1 ORDER BY id`, tenant)
	if err != nil {
		return nil, fmt.Errorf("reading the policy sets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []storedSet
	for rows.Next() {
		var r storedSet
		var doc []byte
		if err := rows.Scan(&r.id, &r.status, &r.typ, &r.domain, &doc); err != nil {
			return nil, fmt.Errorf("reading the policy sets: %w", err)
		}
		if err := json.Unmarshal(doc, &r.set); err != nil {
			return nil, fmt.Errorf("reading the policy set %s: %w", r.id, err)
		}
		if r.canonical, err = model.Canonical(doc); err != nil {
			return nil, fmt.Errorf("reading the policy set %s: %w", r.id, err)
		}
		if r.size, err = model.MeasurementBytes(doc); err != nil {
			return nil, fmt.Errorf("measuring the policy set %s: %w", r.id, err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// storedPIP is one row of pips.
type storedPIP struct {
	name      string
	domain    sql.NullString
	canonical []byte
	// size is the UTF-8 byte length of the document in ADR-0112 measurement form.
	size int64
	pip  model.PIP
}

// readAllPIPs reads every PIP declaration of tenant.
func readAllPIPs(ctx context.Context, tx *sql.Tx, tenant string) ([]storedPIP, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name, domain, document::text FROM pips WHERE tenant = $1`, tenant)
	if err != nil {
		return nil, fmt.Errorf("reading the PIP declarations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []storedPIP
	for rows.Next() {
		var r storedPIP
		var doc []byte
		if err := rows.Scan(&r.name, &r.domain, &doc); err != nil {
			return nil, fmt.Errorf("reading the PIP declarations: %w", err)
		}
		if err := json.Unmarshal(doc, &r.pip); err != nil {
			return nil, fmt.Errorf("reading the PIP declaration %q: %w", r.name, err)
		}
		r.pip.Name = r.name
		if r.canonical, err = model.Canonical(doc); err != nil {
			return nil, fmt.Errorf("reading the PIP declaration %q: %w", r.name, err)
		}
		if r.size, err = model.MeasurementBytes(doc); err != nil {
			return nil, fmt.Errorf("measuring the PIP declaration %q: %w", r.name, err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func storedSetsUsage(rows []storedSet) validate.Usage {
	var u validate.Usage
	for i := range rows {
		u.Bytes += rows[i].size
		u.Elements += int64(model.CountPolicySetElements(&rows[i].set))
	}
	return u
}

func storedPIPsUsage(rows []storedPIP) validate.Usage {
	var u validate.Usage
	for i := range rows {
		u.Bytes += rows[i].size
	}
	u.Elements = int64(len(rows))
	return u
}

func effectivePIPType(p *model.PIP) string {
	if p.PipType == nil {
		return "GENERAL"
	}
	return *p.PipType
}

func pipDomainCol(p *model.PIP) sql.NullString {
	if p.Domain == nil || *p.Domain == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: *p.Domain, Valid: true}
}

// declaredPolicyPIPs returns the set of PIP names that a policy of the tenant
// may reference under ADR-0112 R2. MAPPING declarations are excluded because
// distribution merges them into the built-in subject.permissions attribute.
func declaredPolicyPIPs(rows []storedPIP) map[string]struct{} {
	declared := make(map[string]struct{}, len(rows))
	for i := range rows {
		if effectivePIPType(&rows[i].pip) == "MAPPING" {
			continue
		}
		declared[rows[i].name] = struct{}{}
	}
	return declared
}

// document returns the canonical JSON bytes the database stores for v:
// object members sorted by name, no whitespace outside strings, uniform
// encoding/json string escapes, and numbers in PostgreSQL numeric form
// (ADR-0109 R18, ADR-0112 R12, R16).
func document(v any) ([]byte, error) {
	raw, err := encode(v)
	if err != nil {
		return nil, err
	}
	return model.Canonical(raw)
}

// putPolicies replaces the ACTIVE SIMPLIFIED policy sets of domain of tenant
// with next (PUT domainPolicies). It returns the errors that refuse the write,
// in which case it changes nothing. A write that leaves the stored values as
// they are changes neither the revision nor its time.
func (s *store) putPolicies(ctx context.Context, tenant, domain string, next []model.PolicySet) ([]model.Error, error) {
	return s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		stored, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		storedPIPs, err := readAllPIPs(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		var removed, kept []storedSet
		for _, r := range stored {
			if r.typ == typeSimplified && r.status == statusActive && r.domain.Valid && r.domain.String == domain {
				removed = append(removed, r)
			} else {
				kept = append(kept, r)
			}
		}
		removedSets := sets(removed)
		model.CarryUnknown(removedSets, next)
		removedByID := make(map[string][]byte, len(removed))
		for _, r := range removed {
			removedByID[r.id] = r.canonical
		}
		docs := make([][]byte, len(next))
		var written []model.PolicySet
		var nextSetsUsage validate.Usage
		for i := range next {
			if docs[i], err = document(next[i]); err != nil {
				return fmt.Errorf("writing the policy set %s: %w", next[i].PolicySetID, err)
			}
			sz, err := model.MeasurementBytes(docs[i])
			if err != nil {
				return fmt.Errorf("measuring the policy set %s: %w", next[i].PolicySetID, err)
			}
			nextSetsUsage.Bytes += sz
			nextSetsUsage.Elements += int64(model.CountPolicySetElements(&next[i]))
			if !bytes.Equal(removedByID[next[i].PolicySetID], docs[i]) {
				written = append(written, next[i])
			}
		}
		removalOnly := model.RemovalOnly(removedSets, next)
		var refused []model.Error
		if !removalOnly {
			refused = append(refused, model.StoredDuplicates(written, sets(kept))...)
			refused = append(refused, validate.PolicySets(tenant, written, declaredPolicyPIPs(storedPIPs), s.limits)...)
		}
		pipsUsage := storedPIPsUsage(storedPIPs)
		oldSetsUsage := storedSetsUsage(stored)
		keptSetsUsage := storedSetsUsage(kept)
		newSetsUsage := validate.Usage{
			Bytes:    keptSetsUsage.Bytes + nextSetsUsage.Bytes,
			Elements: keptSetsUsage.Elements + nextSetsUsage.Elements,
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(pipsUsage, oldSetsUsage, newSetsUsage, beforeTotal)
		removedDocs := make([][]byte, len(removed))
		for i, r := range removed {
			removedDocs[i] = r.canonical
		}
		beforeCol, afterCol, err := planPolicySetsV3Size(ctx, tx, tenant, removedDocs, docs)
		if err != nil {
			return err
		}
		refused = appendWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotal, afterTotal,
			collectionPolicySets, beforeCol, afterCol, s.limits, removalOnly)
		if len(refused) > 0 {
			return &refusal{refused}
		}
		if sameValues(removed, docs) {
			return nil
		}
		ids := make([]string, len(removed))
		for i, r := range removed {
			ids[i] = r.id
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM policy_sets WHERE tenant = $1 AND id::text = ANY($2)`,
			tenant, ids); err != nil {
			return fmt.Errorf("removing the policy sets of domain %q: %w", domain, err)
		}
		for i := range next {
			if _, err := tx.ExecContext(ctx, `INSERT INTO policy_sets (tenant, id, status, type, domain, document)
				VALUES ($1, $2, $3, $4, $5, $6::jsonb)`, tenant, next[i].PolicySetID, statusActive, typeSimplified,
				domain, string(docs[i])); err != nil {
				return fmt.Errorf("writing the policy set %s: %w", next[i].PolicySetID, err)
			}
		}
		if err := updateAdminState(ctx, tx, afterTotal); err != nil {
			return err
		}
		if err := updateCollectionSize(ctx, tx, collectionFormV3PolicySets, afterCol); err != nil {
			return err
		}
		return bumpRevision(ctx, tx, collectionPolicySets)
	})
}

// importPolicySets upserts incoming as top-level policy sets of tenant (POST
// /access/v1/config/import), excising any promoted nested policy set from its
// stored parent document, and returns the stored documents decoded from their
// canonical jsonb representation in request order.
func (s *store) importPolicySets(ctx context.Context, tenant string, incoming []model.PolicySet) ([]model.PolicySet, []model.Error, error) {
	if len(incoming) == 0 {
		return []model.PolicySet{}, nil, nil
	}
	var out []model.PolicySet
	errs, err := s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		stored, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		storedPIPs, err := readAllPIPs(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}

		storedSets := sets(stored)
		refused := model.FindStoredSimplifiedSetIDs(incoming, storedSets)
		model.ResolveImportStatuses(incoming, model.CollectSetStatuses(storedSets))

		incomingRootIDs := make(map[string]bool, len(incoming))
		rootCount := make(map[string]int, len(incoming))
		for i := range incoming {
			id := incoming[i].PolicySetID
			incomingRootIDs[id] = true
			rootCount[id]++
		}

		type modifiedParent struct {
			old      storedSet
			next     model.PolicySet
			nextDoc  []byte
			nextSize int64
			excised  []model.PolicySet
		}
		var replaced, keptUnchanged []storedSet
		var modifiedParents []modifiedParent
		for _, r := range stored {
			if incomingRootIDs[r.id] {
				replaced = append(replaced, r)
				continue
			}
			updated, excised := model.ExcisePolicySets(&r.set, incomingRootIDs)
			if len(excised) > 0 {
				nextDoc, err := document(updated)
				if err != nil {
					return fmt.Errorf("writing the policy set %s: %w", r.id, err)
				}
				nextSize, err := model.MeasurementBytes(nextDoc)
				if err != nil {
					return fmt.Errorf("measuring the policy set %s: %w", r.id, err)
				}
				modifiedParents = append(modifiedParents, modifiedParent{
					old:      r,
					next:     updated,
					nextDoc:  nextDoc,
					nextSize: nextSize,
					excised:  excised,
				})
				continue
			}
			keptUnchanged = append(keptUnchanged, r)
		}

		replacedSets := sets(replaced)
		carrySources := make([]model.PolicySet, 0, len(replacedSets))
		carrySources = append(carrySources, replacedSets...)
		for i := range modifiedParents {
			carrySources = append(carrySources, modifiedParents[i].excised...)
		}
		model.CarryUnknown(carrySources, incoming)

		replacedByID := make(map[string]storedSet, len(replaced))
		for _, r := range replaced {
			replacedByID[r.id] = r
		}

		docs := make([][]byte, len(incoming))
		changed := make([]bool, len(incoming))
		var writtenIncoming, unchangedIncoming []model.PolicySet
		var incomingUsage validate.Usage
		for i := range incoming {
			if docs[i], err = document(incoming[i]); err != nil {
				return fmt.Errorf("writing the policy set %s: %w", incoming[i].PolicySetID, err)
			}
			sz, err := model.MeasurementBytes(docs[i])
			if err != nil {
				return fmt.Errorf("measuring the policy set %s: %w", incoming[i].PolicySetID, err)
			}
			incomingUsage.Bytes += sz
			incomingUsage.Elements += int64(model.CountPolicySetElements(&incoming[i]))
			id := incoming[i].PolicySetID
			oldRow, existed := replacedByID[id]
			if rootCount[id] == 1 && existed && bytes.Equal(oldRow.canonical, docs[i]) {
				unchangedIncoming = append(unchangedIncoming, incoming[i])
			} else {
				changed[i] = true
				writtenIncoming = append(writtenIncoming, incoming[i])
			}
		}

		writtenSets := make([]model.PolicySet, 0, len(writtenIncoming)+len(modifiedParents))
		writtenSets = append(writtenSets, writtenIncoming...)
		for i := range modifiedParents {
			writtenSets = append(writtenSets, modifiedParents[i].next)
		}
		unchangedSets := make([]model.PolicySet, 0, len(keptUnchanged)+len(unchangedIncoming))
		unchangedSets = append(unchangedSets, sets(keptUnchanged)...)
		unchangedSets = append(unchangedSets, unchangedIncoming...)

		removalOnly := len(modifiedParents) == 0 && model.RemovalOnly(replacedSets, incoming)
		if removalOnly {
			refused = append(refused, model.CheckBodyDuplicates(incoming)...)
		} else {
			refused = append(refused, model.CheckImportDuplicates(incoming, writtenSets, unchangedSets)...)
			refused = append(refused, validate.PolicySets(tenant, writtenSets, declaredPolicyPIPs(storedPIPs), s.limits)...)
		}

		pipsUsage := storedPIPsUsage(storedPIPs)
		oldSetsUsage := storedSetsUsage(stored)
		newSetsUsage := storedSetsUsage(keptUnchanged)
		for i := range modifiedParents {
			newSetsUsage.Bytes += modifiedParents[i].nextSize
			newSetsUsage.Elements += int64(model.CountPolicySetElements(&modifiedParents[i].next))
		}
		newSetsUsage.Bytes += incomingUsage.Bytes
		newSetsUsage.Elements += incomingUsage.Elements

		beforeTenant, afterTenant, afterTotal := computeUsageDelta(pipsUsage, oldSetsUsage, newSetsUsage, beforeTotal)
		var beforeActiveDocs, afterActiveDocs [][]byte
		for _, r := range replaced {
			if r.status == statusActive {
				beforeActiveDocs = append(beforeActiveDocs, r.canonical)
			}
		}
		for i := range modifiedParents {
			mp := &modifiedParents[i]
			if mp.old.status == statusActive {
				beforeActiveDocs = append(beforeActiveDocs, mp.old.canonical)
				afterActiveDocs = append(afterActiveDocs, mp.nextDoc)
			}
		}
		seenActiveID := make(map[string]bool, len(incoming))
		for i := range incoming {
			if incoming[i].Status != statusActive {
				continue
			}
			if seenActiveID[incoming[i].PolicySetID] {
				continue
			}
			seenActiveID[incoming[i].PolicySetID] = true
			afterActiveDocs = append(afterActiveDocs, docs[i])
		}
		beforeCol, afterCol, err := planPolicySetsV3Size(ctx, tx, tenant, beforeActiveDocs, afterActiveDocs)
		if err != nil {
			return err
		}
		refused = appendWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotal, afterTotal,
			collectionPolicySets, beforeCol, afterCol, s.limits, removalOnly)
		if len(refused) > 0 {
			return &refusal{refused}
		}

		out = make([]model.PolicySet, len(docs))
		for i := range docs {
			if err := json.Unmarshal(docs[i], &out[i]); err != nil {
				return fmt.Errorf("decoding the policy set %s: %w", incoming[i].PolicySetID, err)
			}
		}

		dbChanged := len(modifiedParents) > 0 || len(writtenIncoming) > 0
		if !dbChanged {
			return nil
		}

		v3Changed := false
		for i := range modifiedParents {
			mp := &modifiedParents[i]
			if _, err := tx.ExecContext(ctx, `UPDATE policy_sets SET document = $3::jsonb WHERE tenant = $1 AND id = $2`,
				tenant, mp.old.id, string(mp.nextDoc)); err != nil {
				return fmt.Errorf("updating the policy set %s: %w", mp.old.id, err)
			}
			if mp.old.status == statusActive {
				v3Changed = true
			}
		}
		for i := range incoming {
			if !changed[i] {
				continue
			}
			ps := &incoming[i]
			domainCol := sql.NullString{String: ps.Domain, Valid: ps.Domain != ""}
			if _, err := tx.ExecContext(ctx, `INSERT INTO policy_sets (tenant, id, status, type, domain, document)
				VALUES ($1, $2, $3, $4, $5, $6::jsonb)
				ON CONFLICT (tenant, id) DO UPDATE
				SET status = EXCLUDED.status, type = EXCLUDED.type, domain = EXCLUDED.domain, document = EXCLUDED.document`,
				tenant, ps.PolicySetID, ps.Status, ps.Type, domainCol, string(docs[i])); err != nil {
				return fmt.Errorf("writing the policy set %s: %w", ps.PolicySetID, err)
			}
			if ps.Status == statusActive {
				v3Changed = true
			}
			if oldRow, existed := replacedByID[ps.PolicySetID]; existed && oldRow.status == statusActive {
				v3Changed = true
			}
		}
		if err := updateAdminState(ctx, tx, afterTotal); err != nil {
			return err
		}
		if v3Changed {
			if err := updateCollectionSize(ctx, tx, collectionFormV3PolicySets, afterCol); err != nil {
				return err
			}
			return bumpRevision(ctx, tx, collectionPolicySets)
		}
		return nil
	})
	return out, errs, err
}

// clearPolicySets deletes every policy set of tenant regardless of status or
// type while leaving PIP declarations unchanged.
func (s *store) clearPolicySets(ctx context.Context, tenant string) error {
	_, err := s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		stored, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		if len(stored) == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM policy_sets WHERE tenant = $1`, tenant); err != nil {
			return fmt.Errorf("clearing the policy sets of tenant %q: %w", tenant, err)
		}
		removedUsage := storedSetsUsage(stored)
		afterTotal := validate.Usage{
			Bytes:    beforeTotal.Bytes - removedUsage.Bytes,
			Elements: beforeTotal.Elements - removedUsage.Elements,
		}
		if err := updateAdminState(ctx, tx, afterTotal); err != nil {
			return err
		}
		var activeDocs [][]byte
		for _, r := range stored {
			if r.status == statusActive {
				activeDocs = append(activeDocs, r.canonical)
			}
		}
		if len(activeDocs) > 0 {
			beforeCol, err := readCollectionSize(ctx, tx, collectionFormV3PolicySets)
			if err != nil {
				return err
			}
			tid, err := tenantID(tenant)
			if err != nil {
				return err
			}
			removedV3, err := policySetsV3Size(activeDocs, tid)
			if err != nil {
				return fmt.Errorf("sizing cleared policy sets: %w", err)
			}
			afterCol := collectionSize{
				itemBytes: beforeCol.itemBytes - removedV3.itemBytes,
				itemCount: beforeCol.itemCount - removedV3.itemCount,
			}
			if err := updateCollectionSize(ctx, tx, collectionFormV3PolicySets, afterCol); err != nil {
				return err
			}
			return bumpRevision(ctx, tx, collectionPolicySets)
		}
		return nil
	})
	return err
}

// deletePolicySet removes the policy set id from tenant, deleting its row if
// top-level or excising its subtree if nested, and reports whether any policy
// set with id existed in tenant.
func (s *store) deletePolicySet(ctx context.Context, tenant, id string) (bool, error) {
	found := false
	_, err := s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		stored, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		for _, r := range stored {
			if r.id != id {
				continue
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM policy_sets WHERE tenant = $1 AND id = $2`,
				tenant, id); err != nil {
				return fmt.Errorf("deleting the policy set %s: %w", id, err)
			}
			afterTotal := validate.Usage{
				Bytes:    beforeTotal.Bytes - r.size,
				Elements: beforeTotal.Elements - int64(model.CountPolicySetElements(&r.set)),
			}
			if err := updateAdminState(ctx, tx, afterTotal); err != nil {
				return err
			}
			found = true
			if r.status == statusActive {
				beforeCol, err := readCollectionSize(ctx, tx, collectionFormV3PolicySets)
				if err != nil {
					return err
				}
				tid, err := tenantID(tenant)
				if err != nil {
					return err
				}
				removedBytes, err := exportPolicySetBytes(r.canonical, tid)
				if err != nil {
					return fmt.Errorf("sizing deleted policy set %s: %w", r.id, err)
				}
				afterCol := collectionSize{
					itemBytes: beforeCol.itemBytes - int64(len(removedBytes)),
					itemCount: beforeCol.itemCount - 1,
				}
				if err := updateCollectionSize(ctx, tx, collectionFormV3PolicySets, afterCol); err != nil {
					return err
				}
				return bumpRevision(ctx, tx, collectionPolicySets)
			}
			return nil
		}
		target := map[string]bool{id: true}
		var deltaBytes, deltaElems, deltaV3Bytes int64
		v3Changed := false
		var tid json.RawMessage
		for _, r := range stored {
			updated, excised := model.ExcisePolicySets(&r.set, target)
			if len(excised) == 0 {
				continue
			}
			newDoc, err := document(updated)
			if err != nil {
				return fmt.Errorf("updating the policy set %s: %w", r.id, err)
			}
			newSize, err := model.MeasurementBytes(newDoc)
			if err != nil {
				return fmt.Errorf("measuring the policy set %s: %w", r.id, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE policy_sets SET document = $3::jsonb WHERE tenant = $1 AND id = $2`,
				tenant, r.id, string(newDoc)); err != nil {
				return fmt.Errorf("updating the policy set %s: %w", r.id, err)
			}
			deltaBytes += newSize - r.size
			deltaElems += int64(model.CountPolicySetElements(&updated)) - int64(model.CountPolicySetElements(&r.set))
			found = true
			if r.status == statusActive {
				if tid == nil {
					if tid, err = tenantID(tenant); err != nil {
						return err
					}
				}
				beforeB, err := exportPolicySetBytes(r.canonical, tid)
				if err != nil {
					return fmt.Errorf("sizing policy set %s before excision: %w", r.id, err)
				}
				afterB, err := exportPolicySetBytes(newDoc, tid)
				if err != nil {
					return fmt.Errorf("sizing policy set %s after excision: %w", r.id, err)
				}
				deltaV3Bytes += int64(len(afterB)) - int64(len(beforeB))
				v3Changed = true
			}
		}
		if !found {
			return nil
		}
		afterTotal := validate.Usage{
			Bytes:    beforeTotal.Bytes + deltaBytes,
			Elements: beforeTotal.Elements + deltaElems,
		}
		if err := updateAdminState(ctx, tx, afterTotal); err != nil {
			return err
		}
		if v3Changed {
			beforeCol, err := readCollectionSize(ctx, tx, collectionFormV3PolicySets)
			if err != nil {
				return err
			}
			afterCol := collectionSize{
				itemBytes: beforeCol.itemBytes + deltaV3Bytes,
				itemCount: beforeCol.itemCount,
			}
			if err := updateCollectionSize(ctx, tx, collectionFormV3PolicySets, afterCol); err != nil {
				return err
			}
			return bumpRevision(ctx, tx, collectionPolicySets)
		}
		return nil
	})
	return found, err
}

// sameValues reports whether the stored values of removed are, as a
// multiset, the values next will be written as.
func sameValues(removed []storedSet, next [][]byte) bool {
	if len(removed) != len(next) {
		return false
	}
	a := make([]string, len(removed))
	for i, r := range removed {
		a[i] = string(r.canonical)
	}
	b := make([]string, len(next))
	for i, n := range next {
		b[i] = string(n)
	}
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func sets(rows []storedSet) []model.PolicySet {
	out := make([]model.PolicySet, len(rows))
	for i, r := range rows {
		out[i] = r.set
	}
	return out
}

// policySets returns the policy sets of tenant, in the order of their IDs.
func (s *store) policySets(ctx context.Context, tenant string) ([]model.PolicySet, error) {
	db, err := s.open(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := db.DB.QueryContext(ctx, `SELECT document::text FROM policy_sets WHERE tenant = $1 ORDER BY id`, tenant)
	if err != nil {
		return nil, fmt.Errorf("reading the policy sets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []model.PolicySet
	for rows.Next() {
		var doc []byte
		var set model.PolicySet
		if err := rows.Scan(&doc); err != nil {
			return nil, fmt.Errorf("reading the policy sets: %w", err)
		}
		if err := json.Unmarshal(doc, &set); err != nil {
			return nil, fmt.Errorf("reading a policy set: %w", err)
		}
		out = append(out, set)
	}
	return out, rows.Err()
}

// querier is what the reads need of a pool or a transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// domainPIPs returns the PIP declarations of domain of tenant in the byte
// order of their names, each with domain set; an empty non-nil slice when
// there are none.
func domainPIPs(ctx context.Context, q querier, tenant, domain string) ([]model.PIP, error) {
	rows, err := q.QueryContext(ctx, `SELECT document::text FROM pips WHERE tenant = $1 AND domain = $2
		ORDER BY name COLLATE "C"`, tenant, domain)
	if err != nil {
		return nil, fmt.Errorf("reading the PIP declarations of domain %q: %w", domain, err)
	}
	defer func() { _ = rows.Close() }()
	out := []model.PIP{}
	for rows.Next() {
		var doc []byte
		var pip model.PIP
		if err := rows.Scan(&doc); err != nil {
			return nil, fmt.Errorf("reading the PIP declarations of domain %q: %w", domain, err)
		}
		if err := json.Unmarshal(doc, &pip); err != nil {
			return nil, fmt.Errorf("reading a PIP declaration of domain %q: %w", domain, err)
		}
		pip.Domain = &domain
		out = append(out, pip)
	}
	return out, rows.Err()
}

// getPIPs returns the PIP declarations of domain of tenant as [domainPIPs]
// does.
func (s *store) getPIPs(ctx context.Context, tenant, domain string) ([]model.PIP, error) {
	db, err := s.open(ctx)
	if err != nil {
		return nil, err
	}
	return domainPIPs(ctx, db.DB, tenant, domain)
}

// putPIPs replaces the PIP declarations of domain of tenant with next (PUT
// domainPIPs) and returns the declarations of the domain as GET domainPIPs
// reads them in the same transaction, or the errors that refuse the write.
// A write that leaves the stored values as they are changes neither the
// revision nor its time.
func (s *store) putPIPs(ctx context.Context, tenant, domain string, next []model.PIP) ([]model.PIP, []model.Error,
	error) {
	var out []model.PIP
	errs, err := s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		storedPIPs, err := readAllPIPs(ctx, tx, tenant)
		if err != nil {
			return err
		}
		storedSets, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		var removed, kept []storedPIP
		removedPIPs := make([]model.PIP, 0)
		removedCanonical := map[string]string{}
		otherDomain := map[string]sql.NullString{}
		for _, r := range storedPIPs {
			if r.domain.Valid && r.domain.String == domain {
				removed = append(removed, r)
				removedPIPs = append(removedPIPs, r.pip)
				removedCanonical[r.name] = string(r.canonical)
			} else {
				kept = append(kept, r)
				otherDomain[r.name] = r.domain
			}
		}
		model.CarryUnknownPIPs(removedPIPs, next)
		docs := make([][]byte, len(next))
		var written []model.PIP
		var nextPIPsBytes int64
		same := len(next) == len(removed)
		for i := range next {
			if docs[i], err = document(next[i]); err != nil {
				return fmt.Errorf("writing the PIP declaration %q: %w", next[i].Name, err)
			}
			sz, err := model.MeasurementBytes(docs[i])
			if err != nil {
				return fmt.Errorf("measuring the PIP declaration %q: %w", next[i].Name, err)
			}
			nextPIPsBytes += sz
			if removedCanonical[next[i].Name] != string(docs[i]) {
				same = false
				written = append(written, next[i])
			}
		}
		removalOnly := model.RemovalOnlyPIPs(removedCanonical, next, docs)
		var refused []model.Error
		checkedWritten := map[string]struct{}{}
		if !removalOnly {
			for _, p := range next {
				d, taken := otherDomain[p.Name]
				if !taken {
					continue
				}
				where := "without a domain"
				if d.Valid {
					where = fmt.Sprintf("in the domain %q", d.String)
				}
				refused = append(refused, model.Error{Code: model.DuplicateElement, Element: p.Name, Record: -1,
					Text: "a PIP declaration with this name is stored " + where})
			}
			allPIPs := make(map[string]string, len(kept)+len(next))
			for i := range kept {
				allPIPs[kept[i].name] = effectivePIPType(&kept[i].pip)
			}
			for i := range next {
				if _, taken := otherDomain[next[i].Name]; !taken {
					allPIPs[next[i].Name] = effectivePIPType(&next[i])
				}
			}
			for i := range written {
				checkedWritten[written[i].Name] = struct{}{}
			}
			refused = append(refused, validate.PIPs(tenant, written, allPIPs)...)
		}
		beforePIPs := make([]model.PIP, len(storedPIPs))
		for i := range storedPIPs {
			beforePIPs[i] = storedPIPs[i].pip
		}
		afterPIPs := make([]model.PIP, 0, len(kept)+len(next))
		for i := range kept {
			afterPIPs = append(afterPIPs, kept[i].pip)
		}
		for i := range next {
			if _, taken := otherDomain[next[i].Name]; !taken {
				afterPIPs = append(afterPIPs, next[i])
			}
		}
		refused = append(refused, validate.PIPDependencies(beforePIPs, afterPIPs, checkedWritten)...)
		setsUsage := storedSetsUsage(storedSets)
		oldPIPsUsage := storedPIPsUsage(storedPIPs)
		keptPIPsUsage := storedPIPsUsage(kept)
		newPIPsUsage := validate.Usage{
			Bytes:    keptPIPsUsage.Bytes + nextPIPsBytes,
			Elements: keptPIPsUsage.Elements + int64(len(next)),
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(setsUsage, oldPIPsUsage, newPIPsUsage, beforeTotal)
		afterPIPRows := buildDomainAfterPIPRows(kept, domain, next, docs, otherDomain)
		beforeCol, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, afterPIPRows, false)
		if err != nil {
			return err
		}
		refused = appendWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotal, afterTotal,
			collectionPIPs, beforeCol, afterCol, s.limits, removalOnly)
		if len(refused) > 0 {
			return &refusal{refused}
		}
		if !same {
			if _, err := tx.ExecContext(ctx, `DELETE FROM pips WHERE tenant = $1 AND domain = $2`, tenant,
				domain); err != nil {
				return fmt.Errorf("removing the PIP declarations of domain %q: %w", domain, err)
			}
			if err := insertDomainPIPs(ctx, tx, tenant, domain, next, docs); err != nil {
				return err
			}
			if err := updatePIPState(ctx, tx, tenant, afterTotal, afterTenantCol, afterCol); err != nil {
				return err
			}
		}
		out, err = domainPIPs(ctx, tx, tenant, domain)
		return err
	})
	return out, errs, err
}

// createDomainPIPs inserts next as the PIP declarations of domain of tenant
// when the domain currently holds none (POST domainPIPs). It reports conflict
// true and changes nothing when the domain already holds at least one PIP.
func (s *store) createDomainPIPs(ctx context.Context, tenant, domain string, next []model.PIP) ([]model.PIP, bool,
	[]model.Error, error) {
	var out []model.PIP
	conflict := false
	errs, err := s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		storedPIPs, err := readAllPIPs(ctx, tx, tenant)
		if err != nil {
			return err
		}
		storedSets, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		otherDomain := make(map[string]sql.NullString, len(storedPIPs))
		for _, r := range storedPIPs {
			if r.domain.Valid && r.domain.String == domain {
				conflict = true
				return nil
			}
			otherDomain[r.name] = r.domain
		}
		docs := make([][]byte, len(next))
		var nextPIPsBytes int64
		for i := range next {
			if docs[i], err = document(next[i]); err != nil {
				return fmt.Errorf("writing the PIP declaration %q: %w", next[i].Name, err)
			}
			sz, err := model.MeasurementBytes(docs[i])
			if err != nil {
				return fmt.Errorf("measuring the PIP declaration %q: %w", next[i].Name, err)
			}
			nextPIPsBytes += sz
		}
		var refused []model.Error
		for _, p := range next {
			d, taken := otherDomain[p.Name]
			if !taken {
				continue
			}
			where := "without a domain"
			if d.Valid {
				where = fmt.Sprintf("in the domain %q", d.String)
			}
			refused = append(refused, model.Error{Code: model.DuplicateElement, Element: p.Name, Record: -1,
				Text: "a PIP declaration with this name is stored " + where})
		}
		allPIPs := make(map[string]string, len(storedPIPs)+len(next))
		for i := range storedPIPs {
			allPIPs[storedPIPs[i].name] = effectivePIPType(&storedPIPs[i].pip)
		}
		for i := range next {
			if _, taken := otherDomain[next[i].Name]; !taken {
				allPIPs[next[i].Name] = effectivePIPType(&next[i])
			}
		}
		refused = append(refused, validate.PIPs(tenant, next, allPIPs)...)

		setsUsage := storedSetsUsage(storedSets)
		oldPIPsUsage := storedPIPsUsage(storedPIPs)
		newPIPsUsage := validate.Usage{
			Bytes:    oldPIPsUsage.Bytes + nextPIPsBytes,
			Elements: oldPIPsUsage.Elements + int64(len(next)),
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(setsUsage, oldPIPsUsage, newPIPsUsage, beforeTotal)
		afterPIPRows := buildDomainAfterPIPRows(storedPIPs, domain, next, docs, otherDomain)
		beforeCol, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, afterPIPRows, false)
		if err != nil {
			return err
		}
		refused = appendWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotal, afterTotal,
			collectionPIPs, beforeCol, afterCol, s.limits, len(next) == 0)
		if len(refused) > 0 {
			return &refusal{refused}
		}
		if len(next) > 0 {
			if err := insertDomainPIPs(ctx, tx, tenant, domain, next, docs); err != nil {
				return err
			}
			if err := updatePIPState(ctx, tx, tenant, afterTotal, afterTenantCol, afterCol); err != nil {
				return err
			}
		}
		out, err = domainPIPs(ctx, tx, tenant, domain)
		return err
	})
	return out, conflict, errs, err
}

// deleteDomainPIPs deletes every PIP declaration of domain of tenant (DELETE
// domainPIPs), refuses the deletion under ADR-0112 R20 if it would break a
// PIP-to-PIP reference from another remaining PIP of the tenant, and reports
// whether any existed.
func (s *store) deleteDomainPIPs(ctx context.Context, tenant, domain string) (bool, []model.Error, error) {
	found := false
	errs, err := s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		stored, err := readAllPIPsRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		var removedBytes int64
		var removedElements int64
		remaining := make([]tenantPIPInput, 0, len(stored))
		beforePIPs := make([]model.PIP, 0, len(stored))
		afterPIPs := make([]model.PIP, 0, len(stored))
		for _, r := range stored {
			var pip model.PIP
			decodable := json.Unmarshal(r.canonical, &pip) == nil
			if decodable {
				pip.Name = r.name
				beforePIPs = append(beforePIPs, pip)
			}
			if r.domain.Valid && r.domain.String == domain {
				removedBytes += r.size
				removedElements++
			} else {
				remaining = append(remaining, tenantPIPInput{name: r.name, domain: r.domain, raw: r.canonical})
				if decodable {
					afterPIPs = append(afterPIPs, pip)
				}
			}
		}
		if removedElements == 0 {
			return nil
		}
		if refused := validate.PIPDependencies(beforePIPs, afterPIPs, nil); len(refused) > 0 {
			return &refusal{refused}
		}
		_, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, remaining, true)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM pips WHERE tenant = $1 AND domain = $2`, tenant, domain); err != nil {
			return fmt.Errorf("removing the PIP declarations of domain %q: %w", domain, err)
		}
		afterTotal := validate.Usage{
			Bytes:    beforeTotal.Bytes - removedBytes,
			Elements: beforeTotal.Elements - removedElements,
		}
		if err := updatePIPState(ctx, tx, tenant, afterTotal, afterTenantCol, afterCol); err != nil {
			return err
		}
		found = true
		return nil
	})
	return found, errs, err
}

// exportPIPs returns every PIP declaration of tenant, domain-scoped and
// domainless, in byte order of name, as an empty non-nil slice when none exist.
func (s *store) exportPIPs(ctx context.Context, tenant string) ([]model.PIP, error) {
	db, err := s.open(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := db.DB.QueryContext(ctx, `SELECT domain, document::text FROM pips WHERE tenant = $1
		ORDER BY name COLLATE "C"`, tenant)
	if err != nil {
		return nil, fmt.Errorf("reading the PIP declarations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []model.PIP{}
	for rows.Next() {
		var d sql.NullString
		var doc []byte
		var pip model.PIP
		if err := rows.Scan(&d, &doc); err != nil {
			return nil, fmt.Errorf("reading the PIP declarations: %w", err)
		}
		if err := json.Unmarshal(doc, &pip); err != nil {
			return nil, fmt.Errorf("reading a PIP declaration: %w", err)
		}
		if d.Valid {
			pip.Domain = &d.String
		} else {
			pip.Domain = nil
		}
		out = append(out, pip)
	}
	return out, rows.Err()
}

// importPIPs upserts incoming into tenant by name (POST /access/v1/pip/import),
// preserving stored productMapping on MAPPING declarations that omit it and
// stored unknown keys on replaced declarations, and returns the stored
// declarations decoded from canonical jsonb in request order.
func (s *store) importPIPs(ctx context.Context, tenant string, incoming []model.PIP) ([]model.PIP, []model.Error, error) {
	if len(incoming) == 0 {
		return []model.PIP{}, nil, nil
	}
	var out []model.PIP
	errs, err := s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		storedPIPs, err := readAllPIPs(ctx, tx, tenant)
		if err != nil {
			return err
		}
		storedSets, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		incomingNames := make(map[string]bool, len(incoming))
		for i := range incoming {
			incomingNames[incoming[i].Name] = true
		}
		var kept []storedPIP
		replacedPIPs := make([]model.PIP, 0, len(incoming))
		replacedByName := make(map[string]storedPIP, len(incoming))
		for _, r := range storedPIPs {
			if incomingNames[r.name] {
				replacedPIPs = append(replacedPIPs, r.pip)
				replacedByName[r.name] = r
			} else {
				kept = append(kept, r)
			}
		}
		for i := range incoming {
			if effectivePIPType(&incoming[i]) != "MAPPING" || len(incoming[i].ProductMapping) > 0 {
				continue
			}
			if old, ok := replacedByName[incoming[i].Name]; ok &&
				effectivePIPType(&old.pip) == "MAPPING" && len(old.pip.ProductMapping) > 0 {
				incoming[i].ProductMapping = bytes.Clone(old.pip.ProductMapping)
			}
		}
		model.CarryUnknownPIPs(replacedPIPs, incoming)

		docs := make([][]byte, len(incoming))
		domains := make([]sql.NullString, len(incoming))
		changed := make([]bool, len(incoming))
		var written []model.PIP
		var incomingBytes int64
		for i := range incoming {
			if docs[i], err = document(incoming[i]); err != nil {
				return fmt.Errorf("writing the PIP declaration %q: %w", incoming[i].Name, err)
			}
			sz, err := model.MeasurementBytes(docs[i])
			if err != nil {
				return fmt.Errorf("measuring the PIP declaration %q: %w", incoming[i].Name, err)
			}
			domains[i] = pipDomainCol(&incoming[i])
			incomingBytes += sz
			oldRow, existed := replacedByName[incoming[i].Name]
			if !existed || oldRow.domain != domains[i] || !bytes.Equal(oldRow.canonical, docs[i]) {
				changed[i] = true
				written = append(written, incoming[i])
			}
		}
		allPIPs := make(map[string]string, len(kept)+len(incoming))
		for i := range kept {
			allPIPs[kept[i].name] = effectivePIPType(&kept[i].pip)
		}
		for i := range incoming {
			allPIPs[incoming[i].Name] = effectivePIPType(&incoming[i])
		}
		checkedWritten := make(map[string]struct{}, len(written))
		for i := range written {
			checkedWritten[written[i].Name] = struct{}{}
		}
		refused := validate.PIPs(tenant, written, allPIPs)
		beforePIPs := make([]model.PIP, len(storedPIPs))
		for i := range storedPIPs {
			beforePIPs[i] = storedPIPs[i].pip
		}
		afterPIPs := make([]model.PIP, 0, len(kept)+len(incoming))
		for i := range kept {
			afterPIPs = append(afterPIPs, kept[i].pip)
		}
		afterPIPs = append(afterPIPs, incoming...)
		refused = append(refused, validate.PIPDependencies(beforePIPs, afterPIPs, checkedWritten)...)

		setsUsage := storedSetsUsage(storedSets)
		oldPIPsUsage := storedPIPsUsage(storedPIPs)
		keptPIPsUsage := storedPIPsUsage(kept)
		newPIPsUsage := validate.Usage{
			Bytes:    keptPIPsUsage.Bytes + incomingBytes,
			Elements: keptPIPsUsage.Elements + int64(len(incoming)),
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(setsUsage, oldPIPsUsage, newPIPsUsage, beforeTotal)
		afterPIPRows := make([]tenantPIPInput, 0, len(kept)+len(incoming))
		for _, r := range kept {
			afterPIPRows = append(afterPIPRows, tenantPIPInput{name: r.name, domain: r.domain, raw: r.canonical})
		}
		for i := range incoming {
			afterPIPRows = append(afterPIPRows, tenantPIPInput{name: incoming[i].Name, domain: domains[i], raw: docs[i]})
		}
		beforeCol, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, afterPIPRows, false)
		if err != nil {
			return err
		}
		refused = appendWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotal, afterTotal,
			collectionPIPs, beforeCol, afterCol, s.limits, false)
		if len(refused) > 0 {
			return &refusal{refused}
		}

		out = make([]model.PIP, len(docs))
		for i := range docs {
			if err := json.Unmarshal(docs[i], &out[i]); err != nil {
				return fmt.Errorf("decoding the PIP declaration %q: %w", incoming[i].Name, err)
			}
		}
		if len(written) == 0 {
			return nil
		}
		for i := range incoming {
			if !changed[i] {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO pips (tenant, name, domain, document)
				VALUES ($1, $2, $3, $4::jsonb)
				ON CONFLICT (tenant, name) DO UPDATE
				SET domain = EXCLUDED.domain, document = EXCLUDED.document`,
				tenant, incoming[i].Name, domains[i], string(docs[i])); err != nil {
				return fmt.Errorf("writing the PIP declaration %q: %w", incoming[i].Name, err)
			}
		}
		return updatePIPState(ctx, tx, tenant, afterTotal, afterTenantCol, afterCol)
	})
	return out, errs, err
}

// replaceAllPIPs atomically replaces every PIP declaration of tenant with
// incoming (PUT /access/v1/pip/replaceAll) and returns the stored declarations
// decoded from canonical jsonb in request order.
func (s *store) replaceAllPIPs(ctx context.Context, tenant string, incoming []model.PIP) ([]model.PIP, []model.Error, error) {
	var out []model.PIP
	errs, err := s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		storedPIPs, err := readAllPIPs(ctx, tx, tenant)
		if err != nil {
			return err
		}
		storedSets, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		storedList := make([]model.PIP, len(storedPIPs))
		storedCanonical := make(map[string]string, len(storedPIPs))
		storedDomain := make(map[string]sql.NullString, len(storedPIPs))
		for i, r := range storedPIPs {
			storedList[i] = r.pip
			storedCanonical[r.name] = string(r.canonical)
			storedDomain[r.name] = r.domain
		}
		model.CarryUnknownPIPs(storedList, incoming)

		docs := make([][]byte, len(incoming))
		domains := make([]sql.NullString, len(incoming))
		var written []model.PIP
		var incomingBytes int64
		same := len(incoming) == len(storedPIPs)
		domainMatches := true
		for i := range incoming {
			if docs[i], err = document(incoming[i]); err != nil {
				return fmt.Errorf("writing the PIP declaration %q: %w", incoming[i].Name, err)
			}
			sz, err := model.MeasurementBytes(docs[i])
			if err != nil {
				return fmt.Errorf("measuring the PIP declaration %q: %w", incoming[i].Name, err)
			}
			domains[i] = pipDomainCol(&incoming[i])
			incomingBytes += sz
			oldCanon, existed := storedCanonical[incoming[i].Name]
			oldDom := storedDomain[incoming[i].Name]
			if !existed || oldDom != domains[i] || oldCanon != string(docs[i]) {
				same = false
				written = append(written, incoming[i])
			}
			if !existed || oldDom != domains[i] {
				domainMatches = false
			}
		}
		removalOnly := domainMatches && model.RemovalOnlyPIPs(storedCanonical, incoming, docs)
		var refused []model.Error
		checkedWritten := map[string]struct{}{}
		if !removalOnly {
			allPIPs := make(map[string]string, len(incoming))
			for i := range incoming {
				allPIPs[incoming[i].Name] = effectivePIPType(&incoming[i])
			}
			for i := range written {
				checkedWritten[written[i].Name] = struct{}{}
			}
			refused = append(refused, validate.PIPs(tenant, written, allPIPs)...)
		}
		refused = append(refused, validate.PIPDependencies(storedList, incoming, checkedWritten)...)

		setsUsage := storedSetsUsage(storedSets)
		oldPIPsUsage := storedPIPsUsage(storedPIPs)
		newPIPsUsage := validate.Usage{
			Bytes:    incomingBytes,
			Elements: int64(len(incoming)),
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(setsUsage, oldPIPsUsage, newPIPsUsage, beforeTotal)
		afterPIPRows := make([]tenantPIPInput, len(incoming))
		for i := range incoming {
			afterPIPRows[i] = tenantPIPInput{name: incoming[i].Name, domain: domains[i], raw: docs[i]}
		}
		beforeCol, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, afterPIPRows, false)
		if err != nil {
			return err
		}
		refused = appendWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotal, afterTotal,
			collectionPIPs, beforeCol, afterCol, s.limits, removalOnly)
		if len(refused) > 0 {
			return &refusal{refused}
		}

		out = make([]model.PIP, len(docs))
		for i := range docs {
			if err := json.Unmarshal(docs[i], &out[i]); err != nil {
				return fmt.Errorf("decoding the PIP declaration %q: %w", incoming[i].Name, err)
			}
		}
		if same {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM pips WHERE tenant = $1`, tenant); err != nil {
			return fmt.Errorf("clearing the PIP declarations of tenant %q: %w", tenant, err)
		}
		for i := range incoming {
			if _, err := tx.ExecContext(ctx, `INSERT INTO pips (tenant, name, domain, document)
				VALUES ($1, $2, $3, $4::jsonb)`, tenant, incoming[i].Name, domains[i], string(docs[i])); err != nil {
				return fmt.Errorf("writing the PIP declaration %q: %w", incoming[i].Name, err)
			}
		}
		return updatePIPState(ctx, tx, tenant, afterTotal, afterTenantCol, afterCol)
	})
	return out, errs, err
}

// deletePIP removes the PIP declaration named name from tenant (DELETE
// /access/v1/pip/delete/{name}). When absent, it leaves the database and
// collection revision unchanged. Under ADR-0112 R20, it refuses the deletion
// when another remaining PIP of the tenant references this HEADER or TOKEN PIP.
func (s *store) deletePIP(ctx context.Context, tenant, name string) ([]model.Error, error) {
	return s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		stored, err := readAllPIPsRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		var targetSize int64
		found := false
		remaining := make([]tenantPIPInput, 0, len(stored))
		beforePIPs := make([]model.PIP, 0, len(stored))
		afterPIPs := make([]model.PIP, 0, len(stored))
		for _, r := range stored {
			var pip model.PIP
			decodable := json.Unmarshal(r.canonical, &pip) == nil
			if decodable {
				pip.Name = r.name
				beforePIPs = append(beforePIPs, pip)
			}
			if r.name == name {
				targetSize = r.size
				found = true
			} else {
				remaining = append(remaining, tenantPIPInput{name: r.name, domain: r.domain, raw: r.canonical})
				if decodable {
					afterPIPs = append(afterPIPs, pip)
				}
			}
		}
		if !found {
			return nil
		}
		if refused := validate.PIPDependencies(beforePIPs, afterPIPs, nil); len(refused) > 0 {
			return &refusal{refused}
		}
		_, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, remaining, true)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM pips WHERE tenant = $1 AND name = $2`, tenant, name); err != nil {
			return fmt.Errorf("deleting the PIP declaration %q: %w", name, err)
		}
		afterTotal := validate.Usage{
			Bytes:    beforeTotal.Bytes - targetSize,
			Elements: beforeTotal.Elements - 1,
		}
		return updatePIPState(ctx, tx, tenant, afterTotal, afterTenantCol, afterCol)
	})
}

// tenantDocument is one stored document and the tenant it belongs to.
type tenantDocument struct {
	tenant string
	name   string
	domain sql.NullString
	doc    []byte
}

// collectionRevision reads the current committed revision of collection from
// collection_state.
func (s *store) collectionRevision(ctx context.Context, collection string) (int64, error) {
	db, err := s.open(ctx)
	if err != nil {
		return 0, err
	}
	var rev int64
	if err := db.DB.QueryRowContext(ctx,
		`SELECT revision FROM collection_state WHERE collection = $1`, collection,
	).Scan(&rev); err != nil {
		return 0, fmt.Errorf("reading the revision of %s: %w", collection, err)
	}
	return rev, nil
}

// readSnapshotVector reads the global snapshot_revision and every collection
// revision from tx in a single snapshot (ADR-0109 R7, ADR-0110 R15).
func readSnapshotVector(ctx context.Context, tx *sql.Tx) (snapshotVector, error) {
	var vec snapshotVector
	if err := tx.QueryRowContext(ctx,
		`SELECT snapshot_revision FROM admin_state WHERE id = 1`,
	).Scan(&vec.global); err != nil {
		return snapshotVector{}, fmt.Errorf("reading global snapshot revision: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT collection, revision FROM collection_state`)
	if err != nil {
		return snapshotVector{}, fmt.Errorf("reading collection revisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var col string
		var rev int64
		if err := rows.Scan(&col, &rev); err != nil {
			return snapshotVector{}, fmt.Errorf("reading collection revisions: %w", err)
		}
		switch col {
		case collectionPolicySets:
			vec.policySets = rev
		case collectionPIPs:
			vec.pips = rev
		case "obligations":
			vec.obligations = rev
		}
	}
	return vec, rows.Err()
}

// snapshotVector reads the committed global snapshot revision and every
// collection revision in one REPEATABLE READ READ ONLY transaction (ADR-0110
// R8, R15).
func (s *store) snapshotVector(ctx context.Context) (snapshotVector, error) {
	db, err := s.open(ctx)
	if err != nil {
		return snapshotVector{}, err
	}
	var vec snapshotVector
	err = db.RunInTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true},
		func(ctx context.Context, tx bun.Tx) error {
			var err error
			vec, err = readSnapshotVector(ctx, tx.Tx)
			return err
		})
	return vec, err
}

// exported reads, in one REPEATABLE READ READ ONLY transaction, the snapshot
// vector, the last modification time of collection, and the documents query
// returns, so that the vector, time, and documents describe one committed
// state (ADR-0109 R7, ADR-0110 R8, R15). The transaction closes before
// exported returns. query returns the tenant, name, domain, and document of
// each row.
func (s *store) exported(ctx context.Context, collection, query string) (snapshotVector, time.Time, []tenantDocument, error) {
	db, err := s.open(ctx)
	if err != nil {
		return snapshotVector{}, time.Time{}, nil, err
	}
	var vec snapshotVector
	var last time.Time
	var docs []tenantDocument
	err = db.RunInTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true},
		func(ctx context.Context, tx bun.Tx) error {
			var err error
			vec, err = readSnapshotVector(ctx, tx.Tx)
			if err != nil {
				return err
			}
			if err := tx.Tx.QueryRowContext(ctx,
				`SELECT last_modified FROM collection_state WHERE collection = $1`,
				collection).Scan(&last); err != nil {
				return fmt.Errorf("reading the state of %s: %w", collection, err)
			}
			if s.afterRevision != nil {
				s.afterRevision()
			}
			rows, err := tx.Tx.QueryContext(ctx, query)
			if err != nil {
				return fmt.Errorf("reading %s: %w", collection, err)
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var d tenantDocument
				if err := rows.Scan(&d.tenant, &d.name, &d.domain, &d.doc); err != nil {
					return fmt.Errorf("reading %s: %w", collection, err)
				}
				docs = append(docs, d)
			}
			return rows.Err()
		})
	return vec, last, docs, err
}

// exportedPolicySets reads the ACTIVE top-level policy sets of every tenant, in
// the byte order of the tenants and then the order of the IDs.
func (s *store) exportedPolicySets(ctx context.Context) (snapshotVector, time.Time, []tenantDocument, error) {
	return s.exported(ctx, collectionPolicySets, `SELECT tenant, ''::text, domain, document::text FROM policy_sets
		WHERE status = 'ACTIVE' ORDER BY tenant COLLATE "C", id`)
}

// exportedPIPs reads the PIP declarations of every tenant, in the byte order
// of the tenants and then of the names.
func (s *store) exportedPIPs(ctx context.Context) (snapshotVector, time.Time, []tenantDocument, error) {
	return s.exported(ctx, collectionPIPs, `SELECT tenant, name, domain, document::text FROM pips
		ORDER BY tenant COLLATE "C", name COLLATE "C"`)
}

func computeUsageDelta(other, oldKind, newKind, beforeTotal validate.Usage) (beforeTenant, afterTenant, afterTotal validate.Usage) {
	beforeTenant = validate.Usage{
		Bytes:    other.Bytes + oldKind.Bytes,
		Elements: other.Elements + oldKind.Elements,
	}
	afterTenant = validate.Usage{
		Bytes:    other.Bytes + newKind.Bytes,
		Elements: other.Elements + newKind.Elements,
	}
	afterTotal = validate.Usage{
		Bytes:    beforeTotal.Bytes + (newKind.Bytes - oldKind.Bytes),
		Elements: beforeTotal.Elements + (newKind.Elements - oldKind.Elements),
	}
	return beforeTenant, afterTenant, afterTotal
}

func planPolicySetsV3Size(ctx context.Context, tx *sql.Tx, tenant string,
	beforeDocs, afterDocs [][]byte) (beforeCol, afterCol collectionSize, err error) {
	beforeCol, err = readCollectionSize(ctx, tx, collectionFormV3PolicySets)
	if err != nil {
		return collectionSize{}, collectionSize{}, err
	}
	tid, err := tenantID(tenant)
	if err != nil {
		return collectionSize{}, collectionSize{}, err
	}
	beforeV3, err := policySetsV3Size(beforeDocs, tid)
	if err != nil {
		return collectionSize{}, collectionSize{}, fmt.Errorf("sizing replaced policy sets: %w", err)
	}
	afterV3, err := policySetsV3Size(afterDocs, tid)
	if err != nil {
		return collectionSize{}, collectionSize{}, fmt.Errorf("sizing policy sets: %w", err)
	}
	afterCol = collectionSize{
		itemBytes: beforeCol.itemBytes + (afterV3.itemBytes - beforeV3.itemBytes),
		itemCount: beforeCol.itemCount + (afterV3.itemCount - beforeV3.itemCount),
	}
	return beforeCol, afterCol, nil
}

func buildDomainAfterPIPRows(base []storedPIP, domain string, next []model.PIP, docs [][]byte,
	otherDomain map[string]sql.NullString) []tenantPIPInput {
	rows := make([]tenantPIPInput, 0, len(base)+len(next))
	for _, r := range base {
		rows = append(rows, tenantPIPInput{name: r.name, domain: r.domain, raw: r.canonical})
	}
	domVal := sql.NullString{String: domain, Valid: true}
	for i := range next {
		if _, taken := otherDomain[next[i].Name]; !taken {
			rows = append(rows, tenantPIPInput{name: next[i].Name, domain: domVal, raw: docs[i]})
		}
	}
	return rows
}

func planTenantPIPsV3Size(ctx context.Context, tx *sql.Tx, tenant string, afterRows []tenantPIPInput,
	tolerant bool) (beforeCol, afterCol, afterTenantCol collectionSize, err error) {
	beforeCol, err = readCollectionSize(ctx, tx, collectionFormV3PIPs)
	if err != nil {
		return collectionSize{}, collectionSize{}, collectionSize{}, err
	}
	beforeTenantCol, err := readTenantCollectionSize(ctx, tx, tenant, collectionFormV3PIPs)
	if err != nil {
		return collectionSize{}, collectionSize{}, collectionSize{}, err
	}
	tid, err := tenantID(tenant)
	if err != nil {
		return collectionSize{}, collectionSize{}, collectionSize{}, err
	}
	afterTenantCol, err = tenantV3PIPsSize(tenant, afterRows, tid, tolerant)
	if err != nil {
		return collectionSize{}, collectionSize{}, collectionSize{}, fmt.Errorf("sizing PIP declarations: %w", err)
	}
	afterCol = collectionSize{
		itemBytes: beforeCol.itemBytes + (afterTenantCol.itemBytes - beforeTenantCol.itemBytes),
		itemCount: beforeCol.itemCount + (afterTenantCol.itemCount - beforeTenantCol.itemCount),
	}
	return beforeCol, afterCol, afterTenantCol, nil
}

func appendWriteLimitErrors(refused []model.Error, beforeTenant, afterTenant, beforeTotal, afterTotal validate.Usage,
	collection string, beforeCol, afterCol collectionSize, limits validate.Limits, removalOnly bool) []model.Error {
	refused = append(refused, validate.CheckLimits(beforeTenant, afterTenant, beforeTotal, afterTotal, limits, removalOnly)...)
	return append(refused, validate.CheckCollectionLimit(
		collection,
		v3ResponseBytes(collection, beforeCol.itemBytes, beforeCol.itemCount),
		v3ResponseBytes(collection, afterCol.itemBytes, afterCol.itemCount),
		limits,
		removalOnly,
	)...)
}

func insertDomainPIPs(ctx context.Context, tx *sql.Tx, tenant, domain string, next []model.PIP, docs [][]byte) error {
	for i := range next {
		if _, err := tx.ExecContext(ctx, `INSERT INTO pips (tenant, name, domain, document)
			VALUES ($1, $2, $3, $4::jsonb)`, tenant, next[i].Name, domain, string(docs[i])); err != nil {
			return fmt.Errorf("writing the PIP declaration %q: %w", next[i].Name, err)
		}
	}
	return nil
}

func updatePIPState(ctx context.Context, tx *sql.Tx, tenant string, afterTotal validate.Usage,
	afterTenantCol, afterCol collectionSize) error {
	if err := updateAdminState(ctx, tx, afterTotal); err != nil {
		return err
	}
	if err := updateTenantCollectionSize(ctx, tx, tenant, collectionFormV3PIPs, afterTenantCol); err != nil {
		return err
	}
	if err := updateCollectionSize(ctx, tx, collectionFormV3PIPs, afterCol); err != nil {
		return err
	}
	return bumpRevision(ctx, tx, collectionPIPs)
}
