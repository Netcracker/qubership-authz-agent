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
	"strings"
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
	collectionPolicySets  = "policySets"
	collectionPIPs        = "pips"
	collectionObligations = "obligations"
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
// Every query of a tenant administration route takes the tenant as a
// parameter; only the collection distribution reads (v1/v3/v4 policy-set
// exports, v1/v3 PIP exports, and v3 obligations export) read across all
// tenants (ADR-0109 R6).
// A write runs under READ COMMITTED and first locks the one row of
// admin_state, so the writes of all replicas take effect one after the other,
// each on what the previous one committed (ADR-0109 R7, R8; ADR-0112 R14).
type store struct {
	open   Open
	log    Logger
	limits validate.Limits

	// onCommit, when set, runs after a write transaction commits with at least
	// one collection_state revision increment.
	onCommit func()

	// afterRead, when set, runs in a write right after the read of the
	// tenant's stored state; tests use it.
	afterRead func()
	// afterReadSets, when set, runs in getAllDomains between reading
	// policy_sets and reading pips inside the REPEATABLE READ transaction;
	// tests use it.
	afterReadSets func()
	// afterRevision, when set, runs in a read of the v3 export between the
	// read of collection_state and the read of the documents; tests use it.
	afterRevision func()
	// onAssignPIPExceeded, when set, runs when assignPermissions enters its
	// Step 8 anyPIPExceeded measurement-overflow branch; tests use it.
	onAssignPIPExceeded func()
	// onAllDomainsStreamedV3, when set, runs when putAllDomains uses
	// planTenantPIPsV3SizeStreamed after hitting its encoded buffer cap;
	// tests use it.
	onAllDomainsStreamedV3 func()
}

// refusal is the error a write returns from its transaction to roll it back
// and refuse the body with errs.
type refusal struct {
	errs []model.Error
}

func (r *refusal) Error() string { return fmt.Sprintf("%d errors", len(r.errs)) }

// conflictRefusal is the error putAllDomains returns from its transaction to
// roll it back and answer 409 Conflict with errs.
type conflictRefusal struct {
	errs []model.Error
}

func (r *conflictRefusal) Error() string { return fmt.Sprintf("%d conflict errors", len(r.errs)) }

// revisionBumpedKey is the context key carrying a per-transaction *bool flag
// set by [bumpRevision] when a write increments collection_state.
type revisionBumpedKey struct{}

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
	var bumped bool
	txCtx := context.WithValue(ctx, revisionBumpedKey{}, &bumped)
	err = db.RunInTx(txCtx, &sql.TxOptions{Isolation: sql.LevelReadCommitted}, func(ctx context.Context, tx bun.Tx) error {
		var total validate.Usage
		if err := tx.Tx.QueryRowContext(ctx,
			`SELECT source_bytes, source_elements FROM admin_state WHERE id = 1 FOR UPDATE`,
		).Scan(&total.Bytes, &total.Elements); err != nil {
			return fmt.Errorf("locking admin_state: %w", err)
		}
		if _, err := tx.Tx.ExecContext(ctx, `SELECT set_config('authz.obligations_aware', '1', true)`); err != nil {
			return fmt.Errorf("marking transaction obligations-aware: %w", err)
		}
		if _, err := tx.Tx.ExecContext(ctx, `SELECT set_config('authz.v4_policysets_aware', '1', true)`); err != nil {
			return fmt.Errorf("marking transaction v4-policysets-aware: %w", err)
		}
		if _, err := tx.Tx.ExecContext(ctx, `SELECT set_config('authz.parity_sizes_aware', '1', true)`); err != nil {
			return fmt.Errorf("marking transaction parity-sizes-aware: %w", err)
		}
		if _, err := tx.Tx.ExecContext(ctx, `SELECT set_config('authz.bare_mapping_pips_aware', '1', true)`); err != nil {
			return fmt.Errorf("marking transaction bare-mapping-pips-aware: %w", err)
		}
		txCtx := context.WithValue(ctx, snapshotRevisionKey{}, &snapshotRevisionState{})
		return fn(txCtx, tx.Tx, total)
	})
	var r *refusal
	if errors.As(err, &r) {
		return r.errs, nil
	}
	if err == nil && bumped && s.onCommit != nil {
		s.onCommit()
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

// policySetsCollectionSizes pairs the v3 and v4 policySets collection size
// counters read from and written to collection_sizes.
type policySetsCollectionSizes struct {
	v3 collectionSize
	v4 collectionSize
}

func readPolicySetsSizes(ctx context.Context, tx *sql.Tx) (policySetsCollectionSizes, error) {
	v3, err := readCollectionSize(ctx, tx, collectionFormV3PolicySets)
	if err != nil {
		return policySetsCollectionSizes{}, err
	}
	v4, err := readCollectionSize(ctx, tx, collectionFormV4PolicySets)
	if err != nil {
		return policySetsCollectionSizes{}, err
	}
	return policySetsCollectionSizes{v3: v3, v4: v4}, nil
}

func updatePolicySetsCollectionSizes(ctx context.Context, tx *sql.Tx, sz policySetsCollectionSizes) error {
	if err := updateCollectionSize(ctx, tx, collectionFormV3PolicySets, sz.v3); err != nil {
		return err
	}
	return updateCollectionSize(ctx, tx, collectionFormV4PolicySets, sz.v4)
}

func policySetsSizesForSizing(canonDocs [][]byte, tenantJSON json.RawMessage, skipOversizedRewrite bool) (policySetsCollectionSizes, error) {
	var sz policySetsCollectionSizes
	for _, doc := range canonDocs {
		encodedV3, err := exportPolicySetBytesForSizing(doc, tenantJSON, skipOversizedRewrite)
		if err != nil {
			return policySetsCollectionSizes{}, err
		}
		encodedV4, err := model.ExportPolicySetV4Bytes(doc, tenantJSON)
		if err != nil {
			return policySetsCollectionSizes{}, err
		}
		sz.v3.itemBytes += int64(len(encodedV3))
		sz.v3.itemCount++
		sz.v4.itemBytes += int64(len(encodedV4))
		sz.v4.itemCount++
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
	res, err := tx.ExecContext(ctx, `UPDATE collection_state SET revision = revision + 1,
		last_modified = clock_timestamp() WHERE collection = $1`, collection)
	if err != nil {
		return fmt.Errorf("raising the revision of %s: %w", collection, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("checking revision update of %s: %w", collection, err)
	}
	if n != 1 {
		return fmt.Errorf("raising the revision of %s: updated %d rows, want 1", collection, n)
	}
	if flag, ok := ctx.Value(revisionBumpedKey{}).(*bool); ok && flag != nil {
		*flag = true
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
func readSets(ctx context.Context, q querier, tenant string) ([]storedSet, error) {
	rows, err := q.QueryContext(ctx, `SELECT id::text, status, type, domain, document::text FROM policy_sets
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

func rawPIPsUsage(rows []rawPIPRow) validate.Usage {
	var u validate.Usage
	for i := range rows {
		u.Bytes += rows[i].size
	}
	u.Elements = int64(len(rows))
	return u
}

// readObligationsUsageRaw reads every obligation row of tenant, sums its
// canonical stored byte size (with Elements == 0 per ADR-0112 R11), and
// returns drift = actualCanonicalBytes - sum(accounted_bytes) so R16 growth
// checks see actual tenant obligation bytes even if a stored obligation row
// drifted in length outside this service.
func readObligationsUsageRaw(ctx context.Context, tx *sql.Tx, tenant string) (usage validate.Usage, drift int64, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT accounted_bytes, document::text FROM obligations WHERE tenant = $1`, tenant)
	if err != nil {
		return validate.Usage{}, 0, fmt.Errorf("reading the obligations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var accountedSum int64
	for rows.Next() {
		var accounted int64
		var doc []byte
		if err := rows.Scan(&accounted, &doc); err != nil {
			return validate.Usage{}, 0, fmt.Errorf("reading the obligations: %w", err)
		}
		sz, err := model.MeasurementBytes(doc)
		if err != nil {
			return validate.Usage{}, 0, fmt.Errorf("measuring an obligation document: %w", err)
		}
		usage.Bytes += sz
		accountedSum += accounted
	}
	if err := rows.Err(); err != nil {
		return validate.Usage{}, 0, err
	}
	return usage, usage.Bytes - accountedSum, nil
}

func applyObligationsDrift(beforeTotal, afterTotal validate.Usage, oblDrift int64) (beforeCheck, afterCheck validate.Usage) {
	delta := afterTotal.Bytes - beforeTotal.Bytes
	beforeCheck = validate.Usage{
		Bytes:    max(int64(0), beforeTotal.Bytes+oblDrift),
		Elements: beforeTotal.Elements,
	}
	afterCheck = validate.Usage{
		Bytes:    max(int64(0), beforeCheck.Bytes+delta),
		Elements: afterTotal.Elements,
	}
	return beforeCheck, afterCheck
}

// extractRawPIPType decodes only the top-level "pipType" string member from
// canonical JSON bytes, returning "GENERAL" when absent, null, or non-string.
func extractRawPIPType(canonical []byte) string {
	var obj map[string]json.RawMessage
	if json.Unmarshal(canonical, &obj) != nil {
		return "GENERAL"
	}
	raw, ok := obj["pipType"]
	if !ok {
		return "GENERAL"
	}
	var pt *string
	if json.Unmarshal(raw, &pt) != nil || pt == nil {
		return "GENERAL"
	}
	return *pt
}

// resolveStoredRoot returns a copy of r.set with all four authoritative SQL
// root metadata columns (id, status, type, domain) applied so stale or omitted
// JSON fields cannot disagree with SQL state. A JSON policySetId that matches
// r.id case-insensitively keeps its stored case so no-op reads do not rewrite
// uppercase migrated UUIDs.
func resolveStoredRoot(r *storedSet) model.PolicySet {
	out := r.set
	model.ApplyStoredPolicySetMetadata(&out, r.id, r.status, r.typ, r.domain.String, r.domain.Valid)
	return out
}

// v3DocOfStoredSet returns the canonical JSON document of r aligned with SQL
// root metadata so v3 sizing matches buildPolicySetsSnapshot. When r.set
// already matches SQL metadata, it returns r.canonical without re-encoding.
func v3DocOfStoredSet(r *storedSet) ([]byte, error) {
	var domainMatches bool
	if r.domain.Valid {
		domainMatches = r.set.Domain != nil && *r.set.Domain == r.domain.String
	} else {
		domainMatches = r.set.Domain == nil || *r.set.Domain == ""
	}
	if (r.id == "" || (r.set.PolicySetID != "" && strings.EqualFold(r.set.PolicySetID, r.id))) &&
		(r.status == "" || r.set.Status == r.status) &&
		(r.typ == "" || r.set.Type == r.typ) &&
		domainMatches {
		return r.canonical, nil
	}
	return document(resolveStoredRoot(r))
}

func policySetDomainCol(ps *model.PolicySet) sql.NullString {
	if ps.Domain == nil || *ps.Domain == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: *ps.Domain, Valid: true}
}

func resolvedSets(rows []storedSet) []model.PolicySet {
	out := make([]model.PolicySet, len(rows))
	for i := range rows {
		out[i] = resolveStoredRoot(&rows[i])
	}
	return out
}

// readSetsUsageRaw reads the canonical byte size and element count of every
// policy set row of tenant without decoding into model.PolicySet, so PIP-only
// writes succeed even when an unrelated policy_sets row holds corrupt JSON
// fields.
func readSetsUsageRaw(ctx context.Context, tx *sql.Tx, tenant string) (validate.Usage, error) {
	rows, err := tx.QueryContext(ctx, `SELECT document::text FROM policy_sets WHERE tenant = $1`, tenant)
	if err != nil {
		return validate.Usage{}, fmt.Errorf("reading the policy sets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var u validate.Usage
	for rows.Next() {
		var doc []byte
		if err := rows.Scan(&doc); err != nil {
			return validate.Usage{}, fmt.Errorf("reading the policy sets: %w", err)
		}
		canon, err := model.Canonical(doc)
		if err != nil {
			return validate.Usage{}, fmt.Errorf("reading a policy set: %w", err)
		}
		sz, err := model.MeasurementBytes(doc)
		if err != nil {
			return validate.Usage{}, fmt.Errorf("measuring a policy set: %w", err)
		}
		u.Bytes += sz
		u.Elements += int64(countPolicySetElementsRaw(canon))
	}
	return u, rows.Err()
}

func countPolicySetElementsRaw(raw []byte) int {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return 1
	}
	n := 1
	if pRaw, ok := obj["policies"]; ok {
		var policies []json.RawMessage
		if json.Unmarshal(pRaw, &policies) == nil {
			for _, pr := range policies {
				var pObj map[string]json.RawMessage
				if json.Unmarshal(pr, &pObj) != nil || pObj == nil {
					continue
				}
				n++
				if rRaw, ok := pObj["rules"]; ok {
					var rules []json.RawMessage
					if json.Unmarshal(rRaw, &rules) == nil {
						for _, rr := range rules {
							var rObj map[string]json.RawMessage
							if json.Unmarshal(rr, &rObj) == nil && rObj != nil {
								n++
							}
						}
					}
				}
			}
		}
	}
	if psRaw, ok := obj["policySets"]; ok {
		var children []json.RawMessage
		if json.Unmarshal(psRaw, &children) == nil {
			for _, cr := range children {
				var cObj map[string]json.RawMessage
				if json.Unmarshal(cr, &cObj) == nil && cObj != nil {
					n += countPolicySetElementsRaw(cr)
				}
			}
		}
	}
	return n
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

func declaredPolicyPIPsRaw(rows []rawPIPRow) map[string]struct{} {
	declared := make(map[string]struct{}, len(rows))
	for i := range rows {
		if extractRawPIPType(rows[i].canonical) == "MAPPING" {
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
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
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
		removedSets := resolvedSets(removed)
		removalOnly := model.RemovalOnly(removedSets, next)
		if removalOnly {
			model.CarryUnknownForRemoval(removedSets, next)
		} else {
			model.CarryUnknown(removedSets, next)
		}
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
		var refused []model.Error
		if !removalOnly {
			refused = append(refused, model.StoredDuplicates(written, resolvedSets(kept))...)
			refused = append(refused, validate.PolicySets(tenant, written, declaredPolicyPIPs(storedPIPs), s.limits)...)
		}
		pipsUsage := storedPIPsUsage(storedPIPs)
		otherUsage := validate.Usage{Bytes: pipsUsage.Bytes + oblUsage.Bytes, Elements: pipsUsage.Elements}
		oldSetsUsage := storedSetsUsage(stored)
		keptSetsUsage := storedSetsUsage(kept)
		newSetsUsage := validate.Usage{
			Bytes:    keptSetsUsage.Bytes + nextSetsUsage.Bytes,
			Elements: keptSetsUsage.Elements + nextSetsUsage.Elements,
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(otherUsage, oldSetsUsage, newSetsUsage, beforeTotal)
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)
		removedDocs := make([][]byte, len(removed))
		for i := range removed {
			if removedDocs[i], err = v3DocOfStoredSet(&removed[i]); err != nil {
				return fmt.Errorf("preparing policy set %s for sizing: %w", removed[i].id, err)
			}
		}
		beforeCol, afterCol, err := planPolicySetsSizesWithSkip(ctx, tx, tenant, removedDocs, docs, len(refused) > 0)
		if err != nil {
			return err
		}
		refused = appendPolicySetsWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck,
			beforeCol, afterCol, s.limits, removalOnly)
		if len(refused) > 0 {
			return &refusal{refused}
		}
		if sameValues(removed, next, docs) {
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
		if err := updatePolicySetsCollectionSizes(ctx, tx, afterCol); err != nil {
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
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}

		storedSets := resolvedSets(stored)
		refused := model.FindStoredSimplifiedSetIDs(incoming, storedSets)
		model.ResolveImportStatuses(incoming, model.CollectSetStatuses(storedSets))

		incomingRootIDs := make(map[string]bool, len(incoming))
		rootCount := make(map[string]int, len(incoming))
		for i := range incoming {
			id := strings.ToLower(incoming[i].PolicySetID)
			incomingRootIDs[id] = true
			rootCount[id]++
		}

		type modifiedParent struct {
			old      storedSet
			next     model.PolicySet
			nextDoc  []byte
			nextSize int64
			excised  []model.ExcisedPolicySet
		}
		var replaced, keptUnchanged []storedSet
		var modifiedParents []modifiedParent
		for _, r := range stored {
			if incomingRootIDs[r.id] {
				replaced = append(replaced, r)
				continue
			}
			resolved := resolveStoredRoot(&r)
			updated, excised := model.ExcisePolicySetsLowerWithAncestors(&resolved, incomingRootIDs)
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

		replacedSets := resolvedSets(replaced)
		removalOnly := len(modifiedParents) == 0 && model.RemovalOnly(replacedSets, incoming)
		if removalOnly {
			model.CarryUnknownForRemoval(replacedSets, incoming)
		} else {
			var allExcised []model.ExcisedPolicySet
			for i := range modifiedParents {
				allExcised = append(allExcised, modifiedParents[i].excised...)
			}
			model.CarryUnknownWithExcised(replacedSets, allExcised, incoming)
		}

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
			id := strings.ToLower(incoming[i].PolicySetID)
			oldRow, existed := replacedByID[id]
			domainCol := policySetDomainCol(&incoming[i])
			if rootCount[id] == 1 && existed &&
				oldRow.status == incoming[i].Status && oldRow.typ == incoming[i].Type && oldRow.domain == domainCol &&
				bytes.Equal(oldRow.canonical, docs[i]) {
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
		unchangedSets = append(unchangedSets, resolvedSets(keptUnchanged)...)
		unchangedSets = append(unchangedSets, unchangedIncoming...)

		if removalOnly {
			refused = append(refused, model.CheckBodyDuplicates(incoming)...)
		} else {
			refused = append(refused, model.CheckImportDuplicates(incoming, writtenSets, unchangedSets)...)
			refused = append(refused, validate.PolicySets(tenant, writtenSets, declaredPolicyPIPs(storedPIPs), s.limits)...)
		}

		pipsUsage := storedPIPsUsage(storedPIPs)
		otherUsage := validate.Usage{Bytes: pipsUsage.Bytes + oblUsage.Bytes, Elements: pipsUsage.Elements}
		oldSetsUsage := storedSetsUsage(stored)
		newSetsUsage := storedSetsUsage(keptUnchanged)
		for i := range modifiedParents {
			newSetsUsage.Bytes += modifiedParents[i].nextSize
			newSetsUsage.Elements += int64(model.CountPolicySetElements(&modifiedParents[i].next))
		}
		newSetsUsage.Bytes += incomingUsage.Bytes
		newSetsUsage.Elements += incomingUsage.Elements

		beforeTenant, afterTenant, afterTotal := computeUsageDelta(otherUsage, oldSetsUsage, newSetsUsage, beforeTotal)
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)
		var beforeActiveDocs, afterActiveDocs [][]byte
		for i := range replaced {
			if replaced[i].status == statusActive {
				doc, err := v3DocOfStoredSet(&replaced[i])
				if err != nil {
					return fmt.Errorf("preparing policy set %s for sizing: %w", replaced[i].id, err)
				}
				beforeActiveDocs = append(beforeActiveDocs, doc)
			}
		}
		for i := range modifiedParents {
			mp := &modifiedParents[i]
			if mp.old.status == statusActive {
				doc, err := v3DocOfStoredSet(&mp.old)
				if err != nil {
					return fmt.Errorf("preparing policy set %s for sizing: %w", mp.old.id, err)
				}
				beforeActiveDocs = append(beforeActiveDocs, doc)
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
		beforeCol, afterCol, err := planPolicySetsSizesWithSkip(ctx, tx, tenant, beforeActiveDocs, afterActiveDocs, len(refused) > 0)
		if err != nil {
			return err
		}
		refused = appendPolicySetsWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck,
			beforeCol, afterCol, s.limits, removalOnly)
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
			domainCol := policySetDomainCol(ps)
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
			if err := updatePolicySetsCollectionSizes(ctx, tx, afterCol); err != nil {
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
		for i := range stored {
			if stored[i].status == statusActive {
				doc, err := v3DocOfStoredSet(&stored[i])
				if err != nil {
					return fmt.Errorf("preparing policy set %s for sizing: %w", stored[i].id, err)
				}
				activeDocs = append(activeDocs, doc)
			}
		}
		if len(activeDocs) > 0 {
			beforeCol, err := readPolicySetsSizes(ctx, tx)
			if err != nil {
				return err
			}
			tid, err := tenantID(tenant)
			if err != nil {
				return err
			}
			removedSizes, err := policySetsSizesForSizing(activeDocs, tid, false)
			if err != nil {
				return fmt.Errorf("sizing cleared policy sets: %w", err)
			}
			afterCol := policySetsCollectionSizes{
				v3: collectionSize{
					itemBytes: beforeCol.v3.itemBytes - removedSizes.v3.itemBytes,
					itemCount: beforeCol.v3.itemCount - removedSizes.v3.itemCount,
				},
				v4: collectionSize{
					itemBytes: beforeCol.v4.itemBytes - removedSizes.v4.itemBytes,
					itemCount: beforeCol.v4.itemCount - removedSizes.v4.itemCount,
				},
			}
			if err := updatePolicySetsCollectionSizes(ctx, tx, afterCol); err != nil {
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
				beforeCol, err := readPolicySetsSizes(ctx, tx)
				if err != nil {
					return err
				}
				tid, err := tenantID(tenant)
				if err != nil {
					return err
				}
				v3Doc, err := v3DocOfStoredSet(&r)
				if err != nil {
					return fmt.Errorf("preparing deleted policy set %s for sizing: %w", r.id, err)
				}
				removedV3, err := exportPolicySetBytes(v3Doc, tid)
				if err != nil {
					return fmt.Errorf("sizing deleted policy set %s: %w", r.id, err)
				}
				removedV4, err := model.ExportPolicySetV4Bytes(v3Doc, tid)
				if err != nil {
					return fmt.Errorf("sizing deleted v4 policy set %s: %w", r.id, err)
				}
				afterCol := policySetsCollectionSizes{
					v3: collectionSize{
						itemBytes: beforeCol.v3.itemBytes - int64(len(removedV3)),
						itemCount: beforeCol.v3.itemCount - 1,
					},
					v4: collectionSize{
						itemBytes: beforeCol.v4.itemBytes - int64(len(removedV4)),
						itemCount: beforeCol.v4.itemCount - 1,
					},
				}
				if err := updatePolicySetsCollectionSizes(ctx, tx, afterCol); err != nil {
					return err
				}
				return bumpRevision(ctx, tx, collectionPolicySets)
			}
			return nil
		}
		target := map[string]bool{strings.ToLower(id): true}
		var deltaBytes, deltaElems, deltaV3Bytes, deltaV4Bytes int64
		v3Changed := false
		var tid json.RawMessage
		for i := range stored {
			r := &stored[i]
			resolved := resolveStoredRoot(r)
			updated, excised := model.ExcisePolicySetsLower(&resolved, target)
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
				beforeDoc, err := v3DocOfStoredSet(r)
				if err != nil {
					return fmt.Errorf("preparing policy set %s before excision: %w", r.id, err)
				}
				beforeV3, err := exportPolicySetBytes(beforeDoc, tid)
				if err != nil {
					return fmt.Errorf("sizing policy set %s before excision: %w", r.id, err)
				}
				afterV3, err := exportPolicySetBytes(newDoc, tid)
				if err != nil {
					return fmt.Errorf("sizing policy set %s after excision: %w", r.id, err)
				}
				beforeV4, err := model.ExportPolicySetV4Bytes(beforeDoc, tid)
				if err != nil {
					return fmt.Errorf("sizing v4 policy set %s before excision: %w", r.id, err)
				}
				afterV4, err := model.ExportPolicySetV4Bytes(newDoc, tid)
				if err != nil {
					return fmt.Errorf("sizing v4 policy set %s after excision: %w", r.id, err)
				}
				deltaV3Bytes += int64(len(afterV3)) - int64(len(beforeV3))
				deltaV4Bytes += int64(len(afterV4)) - int64(len(beforeV4))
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
			beforeCol, err := readPolicySetsSizes(ctx, tx)
			if err != nil {
				return err
			}
			afterCol := policySetsCollectionSizes{
				v3: collectionSize{
					itemBytes: beforeCol.v3.itemBytes + deltaV3Bytes,
					itemCount: beforeCol.v3.itemCount,
				},
				v4: collectionSize{
					itemBytes: beforeCol.v4.itemBytes + deltaV4Bytes,
					itemCount: beforeCol.v4.itemCount,
				},
			}
			if err := updatePolicySetsCollectionSizes(ctx, tx, afterCol); err != nil {
				return err
			}
			return bumpRevision(ctx, tx, collectionPolicySets)
		}
		return nil
	})
	return found, err
}

// getPolicySet returns the policy set with id in tenant (top-level or nested,
// matching top-level rows before nested sets) without mutating stored state.
func (s *store) getPolicySet(ctx context.Context, tenant, id string) (model.PolicySet, bool, error) {
	db, err := s.open(ctx)
	if err != nil {
		return model.PolicySet{}, false, err
	}
	stored, err := readSets(ctx, db.DB, tenant)
	if err != nil {
		return model.PolicySet{}, false, err
	}
	for i := range stored {
		if stored[i].id == id {
			return resolveStoredRoot(&stored[i]), true, nil
		}
	}
	found, ok := model.FindPolicySet(resolvedSets(stored), id)
	return found, ok, nil
}

// createPolicySet inserts incoming as a new top-level policy set of tenant
// (POST /access/v1/policySets) and returns the stored policy set decoded from
// its canonical jsonb form.
func (s *store) createPolicySet(ctx context.Context, tenant string, incoming model.PolicySet) (model.PolicySet, []model.Error, error) {
	var out model.PolicySet
	errs, err := s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		stored, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		storedPIPs, err := readAllPIPsRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		doc, err := document(incoming)
		if err != nil {
			return fmt.Errorf("writing the policy set %s: %w", incoming.PolicySetID, err)
		}
		docSize, err := model.MeasurementBytes(doc)
		if err != nil {
			return fmt.Errorf("measuring the policy set %s: %w", incoming.PolicySetID, err)
		}
		refused := model.StoredDuplicates([]model.PolicySet{incoming}, resolvedSets(stored))
		refused = append(refused, validate.PolicySets(tenant, []model.PolicySet{incoming}, declaredPolicyPIPsRaw(storedPIPs), s.limits)...)

		oldSetsUsage := storedSetsUsage(stored)
		newSetsUsage := validate.Usage{
			Bytes:    oldSetsUsage.Bytes + docSize,
			Elements: oldSetsUsage.Elements + int64(model.CountPolicySetElements(&incoming)),
		}
		otherUsage := rawPIPsUsage(storedPIPs)
		otherUsage.Bytes += oblUsage.Bytes
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(otherUsage, oldSetsUsage, newSetsUsage, beforeTotal)
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)

		var afterActiveDocs [][]byte
		if incoming.Status == statusActive {
			afterActiveDocs = [][]byte{doc}
		}
		beforeCol, afterCol, err := planPolicySetsSizesWithSkip(ctx, tx, tenant, nil, afterActiveDocs, len(refused) > 0)
		if err != nil {
			return err
		}
		refused = appendPolicySetsWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck,
			beforeCol, afterCol, s.limits, false)
		if len(refused) > 0 {
			return &refusal{refused}
		}

		domainCol := policySetDomainCol(&incoming)
		if _, err := tx.ExecContext(ctx, `INSERT INTO policy_sets (tenant, id, status, type, domain, document)
			VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
			tenant, incoming.PolicySetID, incoming.Status, incoming.Type, domainCol, string(doc)); err != nil {
			return fmt.Errorf("writing the policy set %s: %w", incoming.PolicySetID, err)
		}
		if err := updateAdminState(ctx, tx, afterTotal); err != nil {
			return err
		}
		if incoming.Status == statusActive {
			if err := updatePolicySetsCollectionSizes(ctx, tx, afterCol); err != nil {
				return err
			}
			if err := bumpRevision(ctx, tx, collectionPolicySets); err != nil {
				return err
			}
		}
		if err := json.Unmarshal(doc, &out); err != nil {
			return fmt.Errorf("decoding the policy set %s: %w", incoming.PolicySetID, err)
		}
		return nil
	})
	return out, errs, err
}

// createChildPolicySet appends child under parentID in tenant (POST
// /access/v1/policySets/{id}), locating parentID top-level-first, and returns
// the stored child decoded from canonical jsonb, or parentMissing = true when
// parentID does not exist in tenant.
func (s *store) createChildPolicySet(ctx context.Context, tenant, parentID string, child model.PolicySet) (
	out model.PolicySet, parentMissing bool, errs []model.Error, err error) {
	errs, err = s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		stored, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		storedPIPs, err := readAllPIPsRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}

		matchIdx := -1
		var updatedRoot model.PolicySet
		var parentSimplified bool
		for i := range stored {
			if stored[i].id == parentID {
				resolved := resolveStoredRoot(&stored[i])
				var found bool
				updatedRoot, parentSimplified, found = model.AppendChildPolicySet(&resolved, parentID, child)
				if found {
					matchIdx = i
				}
				break
			}
		}
		if matchIdx < 0 {
			for i := range stored {
				resolved := resolveStoredRoot(&stored[i])
				var found bool
				updatedRoot, parentSimplified, found = model.AppendChildPolicySet(&resolved, parentID, child)
				if found {
					matchIdx = i
					break
				}
			}
		}
		if matchIdx < 0 {
			parentMissing = true
			return nil
		}
		if parentSimplified {
			return &refusal{[]model.Error{{
				Code:    model.FormatInvalid,
				Element: parentID,
				Record:  -1,
				Text:    "a SIMPLIFIED policy set is changed only through domainPolicies",
			}}}
		}

		oldRoot := &stored[matchIdx]
		otherRoots := make([]model.PolicySet, 0, len(stored)-1)
		for i := range stored {
			if i != matchIdx {
				otherRoots = append(otherRoots, resolveStoredRoot(&stored[i]))
			}
		}

		refused := model.CheckImportDuplicates(nil, []model.PolicySet{updatedRoot}, otherRoots)
		newRootDoc, err := document(updatedRoot)
		if err != nil {
			return fmt.Errorf("writing the policy set %s: %w", oldRoot.id, err)
		}
		newRootSize, err := model.MeasurementBytes(newRootDoc)
		if err != nil {
			return fmt.Errorf("measuring the policy set %s: %w", oldRoot.id, err)
		}
		childDoc, err := document(child)
		if err != nil {
			return fmt.Errorf("writing the policy set %s: %w", child.PolicySetID, err)
		}

		refused = append(refused, validate.PolicySets(tenant, []model.PolicySet{updatedRoot}, declaredPolicyPIPsRaw(storedPIPs), s.limits)...)

		oldSetsUsage := storedSetsUsage(stored)
		rootOldUsage := validate.Usage{
			Bytes:    oldRoot.size,
			Elements: int64(model.CountPolicySetElements(&oldRoot.set)),
		}
		rootNewUsage := validate.Usage{
			Bytes:    newRootSize,
			Elements: int64(model.CountPolicySetElements(&updatedRoot)),
		}
		newSetsUsage := validate.Usage{
			Bytes:    oldSetsUsage.Bytes - rootOldUsage.Bytes + rootNewUsage.Bytes,
			Elements: oldSetsUsage.Elements - rootOldUsage.Elements + rootNewUsage.Elements,
		}
		otherUsage := rawPIPsUsage(storedPIPs)
		otherUsage.Bytes += oblUsage.Bytes
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(otherUsage, oldSetsUsage, newSetsUsage, beforeTotal)
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)

		var beforeActiveDocs, afterActiveDocs [][]byte
		if oldRoot.status == statusActive {
			beforeDoc, err := v3DocOfStoredSet(oldRoot)
			if err != nil {
				return fmt.Errorf("preparing policy set %s for sizing: %w", oldRoot.id, err)
			}
			beforeActiveDocs = [][]byte{beforeDoc}
			afterActiveDocs = [][]byte{newRootDoc}
		}
		beforeCol, afterCol, err := planPolicySetsSizesWithSkip(ctx, tx, tenant, beforeActiveDocs, afterActiveDocs, len(refused) > 0)
		if err != nil {
			return err
		}
		refused = appendPolicySetsWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck,
			beforeCol, afterCol, s.limits, false)
		if len(refused) > 0 {
			return &refusal{refused}
		}

		if _, err := tx.ExecContext(ctx, `UPDATE policy_sets SET document = $3::jsonb WHERE tenant = $1 AND id = $2`,
			tenant, oldRoot.id, string(newRootDoc)); err != nil {
			return fmt.Errorf("updating the policy set %s: %w", oldRoot.id, err)
		}
		if err := updateAdminState(ctx, tx, afterTotal); err != nil {
			return err
		}
		if oldRoot.status == statusActive {
			if err := updatePolicySetsCollectionSizes(ctx, tx, afterCol); err != nil {
				return err
			}
			if err := bumpRevision(ctx, tx, collectionPolicySets); err != nil {
				return err
			}
		}
		if err := json.Unmarshal(childDoc, &out); err != nil {
			return fmt.Errorf("decoding the policy set %s: %w", child.PolicySetID, err)
		}
		return nil
	})
	return out, parentMissing, errs, err
}

// patchPolicySet updates mutable fields and/or status on policy set id in
// tenant (PATCH /access/v1/policySets/{id} and lifecycle routes), locating id
// top-level-first and returning found = false when id does not exist.
func (s *store) patchPolicySet(ctx context.Context, tenant, id string, patch model.PolicySetPatch) (
	out model.PolicySet, found bool, errs []model.Error, err error) {
	errs, err = s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		stored, err := readSets(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}

		matchIdx := -1
		var (
			updatedRoot   model.PolicySet
			updatedTarget model.PolicySet
			changed       bool
			isSimplified  bool
			transitionErr *model.Error
		)
		for i := range stored {
			if stored[i].id == id {
				resolved := resolveStoredRoot(&stored[i])
				var ok bool
				updatedRoot, updatedTarget, changed, isSimplified, transitionErr, ok = model.ApplyPolicySetPatch(&resolved, id, patch)
				if ok {
					matchIdx = i
				}
				break
			}
		}
		if matchIdx < 0 {
			for i := range stored {
				resolved := resolveStoredRoot(&stored[i])
				var ok bool
				updatedRoot, updatedTarget, changed, isSimplified, transitionErr, ok = model.ApplyPolicySetPatch(&resolved, id, patch)
				if ok {
					matchIdx = i
					break
				}
			}
		}
		if matchIdx < 0 {
			return nil
		}
		found = true
		if isSimplified {
			return &refusal{[]model.Error{{
				Code:    model.FormatInvalid,
				Element: id,
				Record:  -1,
				Text:    "a SIMPLIFIED policy set is changed only through domainPolicies",
			}}}
		}
		if transitionErr != nil {
			return &refusal{[]model.Error{*transitionErr}}
		}
		if !changed {
			out = updatedTarget
			return nil
		}

		oldRoot := &stored[matchIdx]
		newRootDoc, err := document(updatedRoot)
		if err != nil {
			return fmt.Errorf("writing the policy set %s: %w", oldRoot.id, err)
		}
		newRootSize, err := model.MeasurementBytes(newRootDoc)
		if err != nil {
			return fmt.Errorf("measuring the policy set %s: %w", oldRoot.id, err)
		}
		targetDoc, err := document(updatedTarget)
		if err != nil {
			return fmt.Errorf("writing the policy set %s: %w", id, err)
		}
		if err := json.Unmarshal(targetDoc, &out); err != nil {
			return fmt.Errorf("decoding the policy set %s: %w", id, err)
		}

		storedPIPs, err := readAllPIPsRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}

		oldRootResolved := resolveStoredRoot(oldRoot)
		removalOnly := model.RemovalOnly([]model.PolicySet{oldRootResolved}, []model.PolicySet{updatedRoot})
		if oldRoot.set.Status != "" && oldRoot.set.Status != statusActive && updatedRoot.Status == statusActive {
			removalOnly = false
		}
		var refused []model.Error
		if !removalOnly {
			otherRoots := make([]model.PolicySet, 0, len(stored)-1)
			for i := range stored {
				if i != matchIdx {
					otherRoots = append(otherRoots, resolveStoredRoot(&stored[i]))
				}
			}
			refused = append(refused, model.CheckImportDuplicates(nil, []model.PolicySet{updatedRoot}, otherRoots)...)
			refused = append(refused, validate.PolicySets(tenant, []model.PolicySet{updatedRoot}, declaredPolicyPIPsRaw(storedPIPs), s.limits)...)
		}

		oldSetsUsage := storedSetsUsage(stored)
		newSetsUsage := validate.Usage{
			Bytes:    oldSetsUsage.Bytes - oldRoot.size + newRootSize,
			Elements: oldSetsUsage.Elements,
		}
		otherUsage := rawPIPsUsage(storedPIPs)
		otherUsage.Bytes += oblUsage.Bytes
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(otherUsage, oldSetsUsage, newSetsUsage, beforeTotal)
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)

		var beforeActiveDocs, afterActiveDocs [][]byte
		if oldRoot.status == statusActive {
			beforeDoc, err := v3DocOfStoredSet(oldRoot)
			if err != nil {
				return fmt.Errorf("preparing policy set %s for sizing: %w", oldRoot.id, err)
			}
			beforeActiveDocs = [][]byte{beforeDoc}
		}
		if updatedRoot.Status == statusActive {
			afterActiveDocs = [][]byte{newRootDoc}
		}
		v3Changed := oldRoot.status == statusActive || updatedRoot.Status == statusActive
		beforeCol, afterCol, err := planPolicySetsSizesWithSkip(ctx, tx, tenant, beforeActiveDocs, afterActiveDocs, len(refused) > 0)
		if err != nil {
			return err
		}
		refused = appendPolicySetsWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck,
			beforeCol, afterCol, s.limits, removalOnly)
		if len(refused) > 0 {
			return &refusal{refused}
		}

		if _, err := tx.ExecContext(ctx, `UPDATE policy_sets SET status = $3, document = $4::jsonb WHERE tenant = $1 AND id = $2`,
			tenant, oldRoot.id, updatedRoot.Status, string(newRootDoc)); err != nil {
			return fmt.Errorf("updating the policy set %s: %w", oldRoot.id, err)
		}
		if err := updateAdminState(ctx, tx, afterTotal); err != nil {
			return err
		}
		if v3Changed {
			if err := updatePolicySetsCollectionSizes(ctx, tx, afterCol); err != nil {
				return err
			}
			return bumpRevision(ctx, tx, collectionPolicySets)
		}
		return nil
	})
	return out, found, errs, err
}

// getAllDomains reads all policy sets (resolved with their SQL metadata
// columns) and domain-scoped PIPs of tenant in one REPEATABLE READ READ ONLY
// transaction (GET /access/v1/simplifiedPolicies/allDomains).
func (s *store) getAllDomains(ctx context.Context, tenant, domainFilter string) ([]model.PolicySet, []model.PIP, error) {
	db, err := s.open(ctx)
	if err != nil {
		return nil, nil, err
	}
	var setsOut []model.PolicySet
	var pipsOut []model.PIP
	err = db.RunInTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true},
		func(ctx context.Context, tx bun.Tx) error {
			storedSets, err := readSets(ctx, tx.Tx, tenant)
			if err != nil {
				return err
			}
			setsOut = resolvedSets(storedSets)
			if s.afterReadSets != nil {
				s.afterReadSets()
			}

			var rows *sql.Rows
			if domainFilter == "" {
				rows, err = tx.Tx.QueryContext(ctx, `SELECT name, domain, document::text FROM pips
					WHERE tenant = $1 AND domain IS NOT NULL AND domain <> ''
					ORDER BY name COLLATE "C"`, tenant)
			} else {
				rows, err = tx.Tx.QueryContext(ctx, `SELECT name, domain, document::text FROM pips
					WHERE tenant = $1 AND domain = $2
					ORDER BY name COLLATE "C"`, tenant, domainFilter)
			}
			if err != nil {
				return fmt.Errorf("reading the PIP declarations: %w", err)
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var name string
				var d sql.NullString
				var doc []byte
				if err := rows.Scan(&name, &d, &doc); err != nil {
					return fmt.Errorf("reading the PIP declarations: %w", err)
				}
				if domainFilter == "" && (!d.Valid || strings.TrimSpace(d.String) == "") {
					continue
				}
				var pip model.PIP
				if err := json.Unmarshal(doc, &pip); err != nil {
					return fmt.Errorf("reading a PIP declaration: %w", err)
				}
				pip.Name = name
				dom := d.String
				pip.Domain = &dom
				pipsOut = append(pipsOut, pip)
			}
			return rows.Err()
		})
	return setsOut, pipsOut, err
}

// putAllDomains atomically replaces ACTIVE SIMPLIFIED policy sets for
// policyDomains and PIP declarations for pipDomains in tenant (PUT
// /access/v1/simplifiedPolicies/allDomains). When incomingPIPs collide with
// PIPs stored outside pipDomains (or without a domain), it rolls back and
// returns conflictErrs (for 409 Conflict) carrying both the conflicts and any
// independent validation/duplicate/limit errors.
func (s *store) putAllDomains(ctx context.Context, tenant string,
	policyDomains []string, setsByDomain map[string][]model.PolicySet, buildDupErrs []model.Error,
	pipDomains []string, incomingPIPs []model.PIP) (conflictErrs []model.Error, errs []model.Error, err error) {
	errs, err = s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		storedPIPs, err := readAllPIPsRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		var storedSets []storedSet
		var oldSetsUsage validate.Usage
		if len(policyDomains) > 0 {
			storedSets, err = readSets(ctx, tx, tenant)
			if err != nil {
				return err
			}
			oldSetsUsage = storedSetsUsage(storedSets)
		} else {
			oldSetsUsage, err = readSetsUsageRaw(ctx, tx, tenant)
			if err != nil {
				return err
			}
		}
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}

		policyDomainSet := make(map[string]bool, len(policyDomains))
		for _, d := range policyDomains {
			policyDomainSet[d] = true
		}
		pipDomainSet := make(map[string]bool, len(pipDomains))
		for _, d := range pipDomains {
			pipDomainSet[d] = true
		}
		storedPIPsByName := make(map[string]*rawPIPRow, len(storedPIPs))
		for i := range storedPIPs {
			storedPIPsByName[storedPIPs[i].name] = &storedPIPs[i]
		}

		// Record PIP conflicts without returning early so independent
		// errors are also collected (ADR-0112 R15).
		var conflicts []model.Error
		conflictingPIPNames := map[string]bool{}
		for i := range incomingPIPs {
			p := &incomingPIPs[i]
			r, exists := storedPIPsByName[p.Name]
			if !exists {
				continue
			}
			if !r.domain.Valid || !pipDomainSet[r.domain.String] {
				where := "without a domain"
				if r.domain.Valid {
					where = fmt.Sprintf("in the domain %q", r.domain.String)
				}
				conflicts = append(conflicts, model.Error{
					Code:    model.DuplicateElement,
					Element: p.Name,
					Record:  -1,
					Text:    "a PIP declaration with this name is stored " + where,
				})
				conflictingPIPNames[p.Name] = true
			}
		}

		// Plan PIP replacement.
		oldPIPsUsage := rawPIPsUsage(storedPIPs)
		var removedPIPs, keptPIPs []rawPIPRow
		var pipDocs [][]byte
		var pipEncodedBytes []int64
		var writtenPIPs []model.PIP
		var newPIPsUsage validate.Usage
		pipsSame := true
		pipsRemovalOnly := true
		anyBufExceeded := false
		anyMeasExceeded := false

		if len(pipDomains) > 0 {
			for _, r := range storedPIPs {
				if r.domain.Valid && pipDomainSet[r.domain.String] {
					removedPIPs = append(removedPIPs, r)
				} else {
					keptPIPs = append(keptPIPs, r)
				}
			}
			removedPIPValues := make([]model.PIP, 0, len(removedPIPs))
			for _, r := range removedPIPs {
				var p model.PIP
				if json.Unmarshal(r.canonical, &p) == nil {
					p.Name = r.name
					removedPIPValues = append(removedPIPValues, p)
				}
			}
			model.CarryUnknownPIPs(removedPIPValues, incomingPIPs)

			beforeTenantBytes := oldSetsUsage.Bytes + oldPIPsUsage.Bytes + oblUsage.Bytes
			maxPIPCanonBufBytes := max(s.limits.MaxTenantBytes, s.limits.MaxCollectionBytes, beforeTenantBytes) + 1
			remainingEncBuf := maxPIPCanonBufBytes
			remainingMeasBuf := maxPIPCanonBufBytes
			pipDocs = make([][]byte, len(incomingPIPs))
			pipEncodedBytes = make([]int64, len(incomingPIPs))
			var nextPIPsBytes int64
			pipsSame = len(incomingPIPs) == len(removedPIPs)
			for i := range incomingPIPs {
				p := &incomingPIPs[i]
				rawEnc, err := encode(*p)
				if err != nil {
					return fmt.Errorf("writing the PIP declaration %q: %w", p.Name, err)
				}
				var outDoc []byte
				var encodedBytes, measBytes int64
				var exceeded bool
				if !anyBufExceeded && remainingEncBuf > 0 && remainingMeasBuf > 0 {
					outDoc, encodedBytes, measBytes, exceeded, err = model.CanonicalBoundedDual(rawEnc, remainingEncBuf, remainingMeasBuf)
				} else {
					outDoc, encodedBytes, measBytes, exceeded, err = model.CanonicalBoundedDual(rawEnc, -1, -1)
				}
				if err != nil {
					return fmt.Errorf("writing the PIP declaration %q: %w", p.Name, err)
				}
				pipEncodedBytes[i] = encodedBytes
				nextPIPsBytes += measBytes
				if exceeded {
					if !anyBufExceeded {
						clear(pipDocs)
					}
					anyBufExceeded = true
					remainingEncBuf = 0
					remainingMeasBuf = 0
				} else {
					pipDocs[i] = outDoc
					remainingEncBuf -= encodedBytes
					remainingMeasBuf -= measBytes
				}

				dom := pipDomainCol(p)
				old, existed := storedPIPsByName[p.Name]
				inRemoved := existed && old.domain.Valid && pipDomainSet[old.domain.String]
				matchesOld := false
				if inRemoved && old.domain == dom {
					if !anyBufExceeded {
						matchesOld = bytes.Equal(old.canonical, pipDocs[i])
					} else if encodedBytes == int64(len(old.canonical)) {
						matchesOld, err = model.CanonicalEquals(rawEnc, old.canonical)
						if err != nil {
							return fmt.Errorf("comparing the PIP declaration %q: %w", p.Name, err)
						}
					}
				}
				if !matchesOld {
					pipsSame = false
					pipsRemovalOnly = false
					writtenPIPs = append(writtenPIPs, *p)
				}
			}
			anyMeasExceeded = nextPIPsBytes > maxPIPCanonBufBytes

			var keptPIPsUsage validate.Usage
			for _, r := range keptPIPs {
				if conflictingPIPNames[r.name] {
					continue
				}
				keptPIPsUsage.Bytes += r.size
				keptPIPsUsage.Elements++
			}
			newPIPsUsage = validate.Usage{
				Bytes:    keptPIPsUsage.Bytes + nextPIPsBytes,
				Elements: keptPIPsUsage.Elements + int64(len(incomingPIPs)),
			}
		} else {
			keptPIPs = storedPIPs
			newPIPsUsage = oldPIPsUsage
		}

		// Decide policy-set removal eligibility before unknown carry.
		var removedSets, keptSets []storedSet
		var resolvedRemovedSets, resolvedKeptSets []model.PolicySet
		var nextSets []model.PolicySet
		var setDocs [][]byte
		var writtenSets []model.PolicySet
		setsSame := true
		setsRemovalOnly := true
		newSetsUsage := oldSetsUsage

		if len(policyDomains) > 0 {
			for _, r := range storedSets {
				if r.typ == typeSimplified && r.status == statusActive && r.domain.Valid && policyDomainSet[r.domain.String] {
					removedSets = append(removedSets, r)
				} else {
					keptSets = append(keptSets, r)
				}
			}
			resolvedRemovedSets = resolvedSets(removedSets)
			resolvedKeptSets = resolvedSets(keptSets)
			for _, d := range policyDomains {
				nextSets = append(nextSets, setsByDomain[d]...)
			}
			setsRemovalOnly = model.RemovalOnly(resolvedRemovedSets, nextSets)
		}

		overallRemovalOnly := setsRemovalOnly && pipsRemovalOnly

		declaredPIPsAfter := make(map[string]struct{}, len(keptPIPs)+len(incomingPIPs))
		for _, r := range keptPIPs {
			if extractRawPIPType(r.canonical) != "MAPPING" {
				declaredPIPsAfter[r.name] = struct{}{}
			}
		}
		for i := range incomingPIPs {
			if effectivePIPType(&incomingPIPs[i]) != "MAPPING" {
				declaredPIPsAfter[incomingPIPs[i].Name] = struct{}{}
			}
		}
		var afterPIPsMap map[string]string
		if len(pipDomains) > 0 {
			afterPIPsMap = make(map[string]string, len(keptPIPs)+len(incomingPIPs))
			for _, r := range keptPIPs {
				afterPIPsMap[r.name] = extractRawPIPType(r.canonical)
			}
			for i := range incomingPIPs {
				afterPIPsMap[incomingPIPs[i].Name] = effectivePIPType(&incomingPIPs[i])
			}
		}

		if len(policyDomains) > 0 {
			if setsRemovalOnly {
				model.CarryUnknownForRemoval(resolvedRemovedSets, nextSets)
			} else {
				model.CarryUnknown(resolvedRemovedSets, nextSets)
			}
			removedByID := make(map[string]storedSet, len(removedSets))
			for _, r := range removedSets {
				removedByID[r.id] = r
			}
			nextRootCount := make(map[string]int, len(nextSets))
			for i := range nextSets {
				nextRootCount[nextSets[i].PolicySetID]++
			}
			setDocs = make([][]byte, len(nextSets))
			var nextSetsUsage validate.Usage
			for i := range nextSets {
				if setDocs[i], err = document(nextSets[i]); err != nil {
					return fmt.Errorf("writing the policy set %s: %w", nextSets[i].PolicySetID, err)
				}
				sz, err := model.MeasurementBytes(setDocs[i])
				if err != nil {
					return fmt.Errorf("measuring the policy set %s: %w", nextSets[i].PolicySetID, err)
				}
				nextSetsUsage.Bytes += sz
				nextSetsUsage.Elements += int64(model.CountPolicySetElements(&nextSets[i]))
				oldRow, existed := removedByID[nextSets[i].PolicySetID]
				if nextRootCount[nextSets[i].PolicySetID] > 1 || !existed ||
					!oldRow.domain.Valid || oldRow.domain.String != model.PolicySetDomain(&nextSets[i]) ||
					!bytes.Equal(oldRow.canonical, setDocs[i]) {
					writtenSets = append(writtenSets, nextSets[i])
				}
			}
			keptSetsUsage := storedSetsUsage(keptSets)
			newSetsUsage = validate.Usage{
				Bytes:    keptSetsUsage.Bytes + nextSetsUsage.Bytes,
				Elements: keptSetsUsage.Elements + nextSetsUsage.Elements,
			}
			setsSame = sameValues(removedSets, nextSets, setDocs)
		}

		// Joint validation.
		var refused []model.Error
		if len(buildDupErrs) > 0 {
			refused = append(refused, buildDupErrs...)
		}
		checkedWrittenPIPs := map[string]struct{}{}
		if !overallRemovalOnly {
			if len(pipDomains) > 0 {
				for i := range writtenPIPs {
					checkedWrittenPIPs[writtenPIPs[i].Name] = struct{}{}
				}
				refused = append(refused, validate.PIPs(tenant, writtenPIPs, afterPIPsMap)...)
			}
			if len(policyDomains) > 0 {
				refused = append(refused, model.StoredDuplicates(writtenSets, resolvedKeptSets)...)
				refused = append(refused, validate.PolicySets(tenant, writtenSets, declaredPIPsAfter, s.limits)...)
			}
		}
		if len(pipDomains) > 0 {
			beforePIPs := make([]model.PIP, 0, len(storedPIPs))
			for _, r := range storedPIPs {
				var p model.PIP
				if json.Unmarshal(r.canonical, &p) == nil {
					p.Name = r.name
					beforePIPs = append(beforePIPs, p)
				}
			}
			afterPIPs := make([]model.PIP, 0, len(keptPIPs)+len(incomingPIPs))
			for _, r := range keptPIPs {
				if conflictingPIPNames[r.name] {
					continue
				}
				var p model.PIP
				if json.Unmarshal(r.canonical, &p) == nil {
					p.Name = r.name
					afterPIPs = append(afterPIPs, p)
				}
			}
			afterPIPs = append(afterPIPs, incomingPIPs...)
			refused = append(refused, validate.PIPDependencies(beforePIPs, afterPIPs, checkedWrittenPIPs)...)
		}

		// Joint usage and limits.
		beforeTenant := validate.Usage{
			Bytes:    oldSetsUsage.Bytes + oldPIPsUsage.Bytes + oblUsage.Bytes,
			Elements: oldSetsUsage.Elements + oldPIPsUsage.Elements,
		}
		afterTenant := validate.Usage{
			Bytes:    newSetsUsage.Bytes + newPIPsUsage.Bytes + oblUsage.Bytes,
			Elements: newSetsUsage.Elements + newPIPsUsage.Elements,
		}
		afterTotal := validate.Usage{
			Bytes:    beforeTotal.Bytes + (afterTenant.Bytes - beforeTenant.Bytes),
			Elements: beforeTotal.Elements + (afterTenant.Elements - beforeTenant.Elements),
		}
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)
		refused = append(refused, validate.CheckLimits(beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck, s.limits, overallRemovalOnly)...)

		var afterSetCol policySetsCollectionSizes
		if len(policyDomains) > 0 {
			removedSetDocs := make([][]byte, len(removedSets))
			for i := range removedSets {
				if removedSetDocs[i], err = v3DocOfStoredSet(&removedSets[i]); err != nil {
					return fmt.Errorf("preparing policy set %s for sizing: %w", removedSets[i].id, err)
				}
			}
			var beforeSetCol policySetsCollectionSizes
			beforeSetCol, afterSetCol, err = planPolicySetsSizesWithSkip(ctx, tx, tenant, removedSetDocs, setDocs, len(refused) > 0 || len(conflicts) > 0)
			if err != nil {
				return err
			}
			refused = append(refused, checkPolicySetsCollectionLimits(beforeSetCol, afterSetCol, s.limits, overallRemovalOnly)...)
		}

		var afterPIPCol, afterTenantPIPCol collectionSize
		if len(pipDomains) > 0 && !anyMeasExceeded {
			var beforePIPCol collectionSize
			if !anyBufExceeded {
				afterPIPRows := make([]tenantPIPInput, 0, len(keptPIPs)+len(incomingPIPs))
				for _, r := range keptPIPs {
					if conflictingPIPNames[r.name] {
						continue
					}
					afterPIPRows = append(afterPIPRows, tenantPIPInput{name: r.name, domain: r.domain, raw: r.canonical})
				}
				for i := range incomingPIPs {
					afterPIPRows = append(afterPIPRows, tenantPIPInput{
						name:   incomingPIPs[i].Name,
						domain: pipDomainCol(&incomingPIPs[i]),
						raw:    pipDocs[i],
					})
				}
				beforePIPCol, afterPIPCol, afterTenantPIPCol, err = planTenantPIPsV3Size(ctx, tx, tenant, afterPIPRows, true)
			} else {
				if s.onAllDomainsStreamedV3 != nil {
					s.onAllDomainsStreamedV3()
				}
				beforePIPCol, afterPIPCol, afterTenantPIPCol, err = planTenantPIPsV3SizeStreamed(
					ctx, tx, tenant, keptPIPs, conflictingPIPNames, incomingPIPs, pipEncodedBytes,
				)
			}
			if err != nil {
				return err
			}
			refused = append(refused, validate.CheckCollectionLimit(
				collectionPIPs,
				v3ResponseBytes(collectionPIPs, beforePIPCol.itemBytes, beforePIPCol.itemCount),
				v3ResponseBytes(collectionPIPs, afterPIPCol.itemBytes, afterPIPCol.itemCount),
				s.limits,
				overallRemovalOnly,
			)...)
		}

		if len(conflicts) > 0 {
			return &conflictRefusal{errs: append(conflicts, refused...)}
		}
		if len(refused) > 0 {
			return &refusal{refused}
		}

		// Apply writes.
		setsChanged := len(policyDomains) > 0 && !setsSame
		pipsChanged := len(pipDomains) > 0 && !pipsSame
		if !setsChanged && !pipsChanged {
			return nil
		}
		if setsChanged {
			if len(removedSets) > 0 {
				ids := make([]string, len(removedSets))
				for i, r := range removedSets {
					ids[i] = r.id
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM policy_sets WHERE tenant = $1 AND id::text = ANY($2)`,
					tenant, ids); err != nil {
					return fmt.Errorf("removing the policy sets: %w", err)
				}
			}
			for i := range nextSets {
				if _, err := tx.ExecContext(ctx, `INSERT INTO policy_sets (tenant, id, status, type, domain, document)
					VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
					tenant, nextSets[i].PolicySetID, statusActive, typeSimplified, policySetDomainCol(&nextSets[i]), string(setDocs[i])); err != nil {
					return fmt.Errorf("writing the policy set %s: %w", nextSets[i].PolicySetID, err)
				}
			}
			if err := updatePolicySetsCollectionSizes(ctx, tx, afterSetCol); err != nil {
				return err
			}
			if err := bumpRevision(ctx, tx, collectionPolicySets); err != nil {
				return err
			}
		}
		if pipsChanged {
			if _, err := tx.ExecContext(ctx, `DELETE FROM pips WHERE tenant = $1 AND domain = ANY($2)`,
				tenant, pipDomains); err != nil {
				return fmt.Errorf("removing the PIP declarations: %w", err)
			}
			for i := range incomingPIPs {
				doc := pipDocs[i]
				if doc == nil {
					if doc, err = document(incomingPIPs[i]); err != nil {
						return fmt.Errorf("writing the PIP declaration %q: %w", incomingPIPs[i].Name, err)
					}
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO pips (tenant, name, domain, document)
					VALUES ($1, $2, $3, $4::jsonb)`,
					tenant, incomingPIPs[i].Name, pipDomainCol(&incomingPIPs[i]), string(doc)); err != nil {
					return fmt.Errorf("writing the PIP declaration %q: %w", incomingPIPs[i].Name, err)
				}
			}
			if err := updateTenantCollectionSize(ctx, tx, tenant, collectionFormV3PIPs, afterTenantPIPCol); err != nil {
				return err
			}
			if err := updateCollectionSize(ctx, tx, collectionFormV3PIPs, afterPIPCol); err != nil {
				return err
			}
			if err := bumpRevision(ctx, tx, collectionPIPs); err != nil {
				return err
			}
		}
		return updateAdminState(ctx, tx, afterTotal)
	})
	var cr *conflictRefusal
	if errors.As(err, &cr) {
		return cr.errs, nil, nil
	}
	return nil, errs, err
}

// sameValues reports whether the stored rows of removed match next and
// nextDocs as a multiset of (lowercase SQL id, SQL domain, canonical document)
// tuples.
func sameValues(removed []storedSet, next []model.PolicySet, nextDocs [][]byte) bool {
	if len(removed) != len(next) || len(next) != len(nextDocs) {
		return false
	}
	a := make([]string, len(removed))
	for i, r := range removed {
		a[i] = strings.ToLower(r.id) + "\x00" + r.domain.String + "\x00" + string(r.canonical)
	}
	b := make([]string, len(next))
	for i := range next {
		b[i] = strings.ToLower(next[i].PolicySetID) + "\x00" + model.PolicySetDomain(&next[i]) + "\x00" + string(nextDocs[i])
	}
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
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
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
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
				if _, taken := otherDomain[written[i].Name]; !taken {
					checkedWritten[written[i].Name] = struct{}{}
				}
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
		otherUsage := validate.Usage{Bytes: setsUsage.Bytes + oblUsage.Bytes, Elements: setsUsage.Elements}
		oldPIPsUsage := storedPIPsUsage(storedPIPs)
		keptPIPsUsage := storedPIPsUsage(kept)
		newPIPsUsage := validate.Usage{
			Bytes:    keptPIPsUsage.Bytes + nextPIPsBytes,
			Elements: keptPIPsUsage.Elements + int64(len(next)),
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(otherUsage, oldPIPsUsage, newPIPsUsage, beforeTotal)
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)
		afterPIPRows := buildDomainAfterPIPRows(kept, domain, next, docs, otherDomain)
		beforeCol, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, afterPIPRows, false)
		if err != nil {
			return err
		}
		refused = appendWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck,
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
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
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
		beforePIPs := make([]model.PIP, len(storedPIPs))
		for i := range storedPIPs {
			beforePIPs[i] = storedPIPs[i].pip
		}
		afterPIPs := make([]model.PIP, 0, len(storedPIPs)+len(next))
		afterPIPs = append(afterPIPs, beforePIPs...)
		checkedWritten := make(map[string]struct{}, len(next))
		for i := range next {
			if _, taken := otherDomain[next[i].Name]; !taken {
				afterPIPs = append(afterPIPs, next[i])
				checkedWritten[next[i].Name] = struct{}{}
			}
		}
		refused = append(refused, validate.PIPDependencies(beforePIPs, afterPIPs, checkedWritten)...)

		setsUsage := storedSetsUsage(storedSets)
		otherUsage := validate.Usage{Bytes: setsUsage.Bytes + oblUsage.Bytes, Elements: setsUsage.Elements}
		oldPIPsUsage := storedPIPsUsage(storedPIPs)
		newPIPsUsage := validate.Usage{
			Bytes:    oldPIPsUsage.Bytes + nextPIPsBytes,
			Elements: oldPIPsUsage.Elements + int64(len(next)),
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(otherUsage, oldPIPsUsage, newPIPsUsage, beforeTotal)
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)
		afterPIPRows := buildDomainAfterPIPRows(storedPIPs, domain, next, docs, otherDomain)
		beforeCol, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, afterPIPRows, false)
		if err != nil {
			return err
		}
		refused = appendWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck,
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
// PIP-to-PIP reference from another remaining PIP of the tenant or under
// ADR-0112 R13 with LIMIT_EXCEEDED if removing MAPPING declarations exposes a
// lone subject.permissions whose v3 projection grows v3_pips past
// MaxCollectionBytes, and reports whether any existed.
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
		refused := validate.PIPDependencies(beforePIPs, afterPIPs, nil)
		beforeCol, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, remaining, true)
		if err != nil {
			return err
		}
		refused = append(refused, validate.CheckCollectionLimit(
			collectionPIPs,
			v3ResponseBytes(collectionPIPs, beforeCol.itemBytes, beforeCol.itemCount),
			v3ResponseBytes(collectionPIPs, afterCol.itemBytes, afterCol.itemCount),
			s.limits,
			true,
		)...)
		if len(refused) > 0 {
			return &refusal{refused}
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
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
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
		otherUsage := validate.Usage{Bytes: setsUsage.Bytes + oblUsage.Bytes, Elements: setsUsage.Elements}
		oldPIPsUsage := storedPIPsUsage(storedPIPs)
		keptPIPsUsage := storedPIPsUsage(kept)
		newPIPsUsage := validate.Usage{
			Bytes:    keptPIPsUsage.Bytes + incomingBytes,
			Elements: keptPIPsUsage.Elements + int64(len(incoming)),
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(otherUsage, oldPIPsUsage, newPIPsUsage, beforeTotal)
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)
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
		refused = appendWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck,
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
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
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
		otherUsage := validate.Usage{Bytes: setsUsage.Bytes + oblUsage.Bytes, Elements: setsUsage.Elements}
		oldPIPsUsage := storedPIPsUsage(storedPIPs)
		newPIPsUsage := validate.Usage{
			Bytes:    incomingBytes,
			Elements: int64(len(incoming)),
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(otherUsage, oldPIPsUsage, newPIPsUsage, beforeTotal)
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)
		afterPIPRows := make([]tenantPIPInput, len(incoming))
		for i := range incoming {
			afterPIPRows[i] = tenantPIPInput{name: incoming[i].Name, domain: domains[i], raw: docs[i]}
		}
		beforeCol, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, afterPIPRows, false)
		if err != nil {
			return err
		}
		refused = appendWriteLimitErrors(refused, beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck,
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
// collection revision unchanged. It refuses the deletion under ADR-0112 R20
// when another remaining PIP of the tenant references this HEADER or TOKEN PIP,
// or under ADR-0112 R13 with LIMIT_EXCEEDED when removing a MAPPING declaration
// exposes a lone subject.permissions whose v3 projection grows v3_pips past
// MaxCollectionBytes.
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
		refused := validate.PIPDependencies(beforePIPs, afterPIPs, nil)
		beforeCol, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, remaining, true)
		if err != nil {
			return err
		}
		refused = append(refused, validate.CheckCollectionLimit(
			collectionPIPs,
			v3ResponseBytes(collectionPIPs, beforeCol.itemBytes, beforeCol.itemCount),
			v3ResponseBytes(collectionPIPs, afterCol.itemBytes, afterCol.itemCount),
			s.limits,
			true,
		)...)
		if len(refused) > 0 {
			return &refusal{refused}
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
	status string
	typ    string
	domain sql.NullString
	doc    []byte
}

const (
	queryExportedPolicySets = `SELECT tenant, id::text, status, type, domain, document::text FROM policy_sets
		WHERE status = 'ACTIVE' ORDER BY tenant COLLATE "C", id`
	queryExportedPIPs = `SELECT tenant, name, ''::text, ''::text, domain, document::text FROM pips
		ORDER BY tenant COLLATE "C", name COLLATE "C"`
	queryExportedObligations = `SELECT tenant, domain, ''::text, ''::text, NULL::text, document::text FROM obligations
		ORDER BY tenant COLLATE "C", domain COLLATE "C"`
)

// collectionRevisions holds the committed revision numbers of all three
// distribution collections read together from collection_state.
type collectionRevisions struct {
	policySets  int64
	pips        int64
	obligations int64
}

// allExportedCollections holds one REPEATABLE READ READ ONLY snapshot of all
// three distribution collections from PostgreSQL.
type allExportedCollections struct {
	vec             snapshotVector
	revs            collectionRevisions
	policySetsLast  time.Time
	pipsLast        time.Time
	obligationsLast time.Time
	policySetsDocs  []tenantDocument
	pipsDocs        []tenantDocument
	obligationsDocs []tenantDocument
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

// collectionRevisionsOnDB reads all three collection revisions from db in one
// query and returns an error if any collection_state row is missing.
func collectionRevisionsOnDB(ctx context.Context, db *bun.DB) (collectionRevisions, error) {
	rows, err := db.DB.QueryContext(ctx,
		`SELECT collection, revision FROM collection_state WHERE collection IN ($1, $2, $3)`,
		collectionPolicySets, collectionPIPs, collectionObligations,
	)
	if err != nil {
		return collectionRevisions{}, fmt.Errorf("reading collection revisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var (
		revs                      collectionRevisions
		seenPS, seenPIPs, seenObl bool
		found                     int
	)
	for rows.Next() {
		var name string
		var rev int64
		if err := rows.Scan(&name, &rev); err != nil {
			return collectionRevisions{}, fmt.Errorf("scanning collection revisions: %w", err)
		}
		switch name {
		case collectionPolicySets:
			if !seenPS {
				seenPS = true
				found++
			}
			revs.policySets = rev
		case collectionPIPs:
			if !seenPIPs {
				seenPIPs = true
				found++
			}
			revs.pips = rev
		case collectionObligations:
			if !seenObl {
				seenObl = true
				found++
			}
			revs.obligations = rev
		}
	}
	if err := rows.Err(); err != nil {
		return collectionRevisions{}, fmt.Errorf("reading collection revisions: %w", err)
	}
	if !seenPS || !seenPIPs || !seenObl {
		return collectionRevisions{}, fmt.Errorf("incomplete collection_state: found %d of 3 collections", found)
	}
	return revs, nil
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
		case collectionObligations:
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
	return s.exportedOnDB(ctx, db, collection, query)
}

func (s *store) exportedOnDB(ctx context.Context, db *bun.DB, collection, query string) (snapshotVector, time.Time, []tenantDocument, error) {
	var vec snapshotVector
	var last time.Time
	var docs []tenantDocument
	err := db.RunInTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true},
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
			docs, err = scanTenantDocuments(ctx, tx.Tx, collection, query)
			return err
		})
	return vec, last, docs, err
}

func scanTenantDocuments(ctx context.Context, tx *sql.Tx, collection, query string) ([]tenantDocument, error) {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", collection, err)
	}
	defer func() { _ = rows.Close() }()
	var docs []tenantDocument
	for rows.Next() {
		var d tenantDocument
		if err := rows.Scan(&d.tenant, &d.name, &d.status, &d.typ, &d.domain, &d.doc); err != nil {
			return nil, fmt.Errorf("reading %s: %w", collection, err)
		}
		docs = append(docs, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading %s: %w", collection, err)
	}
	return docs, nil
}

// exportedAllCollectionsOnDB reads all three collection_state rows and all
// three collections' documents from db in one REPEATABLE READ READ ONLY
// transaction, returning an error if any collection_state row is missing.
func (s *store) exportedAllCollectionsOnDB(ctx context.Context, db *bun.DB) (allExportedCollections, error) {
	var out allExportedCollections
	err := db.RunInTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true},
		func(ctx context.Context, tx bun.Tx) error {
			rows, err := tx.Tx.QueryContext(ctx,
				`SELECT collection, revision, last_modified FROM collection_state WHERE collection IN ($1, $2, $3)`,
				collectionPolicySets, collectionPIPs, collectionObligations,
			)
			if err != nil {
				return fmt.Errorf("reading collection states: %w", err)
			}
			var seenPS, seenPIPs, seenObl bool
			found := 0
			for rows.Next() {
				var name string
				var rev int64
				var last time.Time
				if err := rows.Scan(&name, &rev, &last); err != nil {
					_ = rows.Close()
					return fmt.Errorf("scanning collection states: %w", err)
				}
				switch name {
				case collectionPolicySets:
					if !seenPS {
						seenPS = true
						found++
					}
					out.revs.policySets = rev
					out.policySetsLast = last
				case collectionPIPs:
					if !seenPIPs {
						seenPIPs = true
						found++
					}
					out.revs.pips = rev
					out.pipsLast = last
				case collectionObligations:
					if !seenObl {
						seenObl = true
						found++
					}
					out.revs.obligations = rev
					out.obligationsLast = last
				}
			}
			closeErr := rows.Close()
			if err := rows.Err(); err != nil {
				return fmt.Errorf("reading collection states: %w", err)
			}
			if closeErr != nil {
				return fmt.Errorf("closing collection states: %w", closeErr)
			}
			if !seenPS || !seenPIPs || !seenObl {
				return fmt.Errorf("incomplete collection_state: found %d of 3 collections", found)
			}
			if err := tx.Tx.QueryRowContext(ctx,
				`SELECT snapshot_revision FROM admin_state WHERE id = 1`,
			).Scan(&out.vec.global); err != nil {
				return fmt.Errorf("reading global snapshot revision: %w", err)
			}
			out.vec.policySets = out.revs.policySets
			out.vec.pips = out.revs.pips
			out.vec.obligations = out.revs.obligations
			if s.afterRevision != nil {
				s.afterRevision()
			}
			if out.policySetsDocs, err = scanTenantDocuments(ctx, tx.Tx, collectionPolicySets, queryExportedPolicySets); err != nil {
				return err
			}
			if out.pipsDocs, err = scanTenantDocuments(ctx, tx.Tx, collectionPIPs, queryExportedPIPs); err != nil {
				return err
			}
			if out.obligationsDocs, err = scanTenantDocuments(ctx, tx.Tx, collectionObligations, queryExportedObligations); err != nil {
				return err
			}
			return nil
		})
	return out, err
}

// exportedPolicySets reads the ACTIVE top-level policy sets of every tenant, in
// the byte order of the tenants and then the order of the IDs.
func (s *store) exportedPolicySets(ctx context.Context) (snapshotVector, time.Time, []tenantDocument, error) {
	return s.exported(ctx, collectionPolicySets, queryExportedPolicySets)
}

func (s *store) exportedPolicySetsOnDB(ctx context.Context, db *bun.DB) (snapshotVector, time.Time, []tenantDocument, error) {
	return s.exportedOnDB(ctx, db, collectionPolicySets, queryExportedPolicySets)
}

// exportedPIPs reads the PIP declarations of every tenant, in the byte order
// of the tenants and then of the names.
func (s *store) exportedPIPs(ctx context.Context) (snapshotVector, time.Time, []tenantDocument, error) {
	return s.exported(ctx, collectionPIPs, queryExportedPIPs)
}

func (s *store) exportedPIPsOnDB(ctx context.Context, db *bun.DB) (snapshotVector, time.Time, []tenantDocument, error) {
	return s.exportedOnDB(ctx, db, collectionPIPs, queryExportedPIPs)
}

// exportedObligations reads the domain obligation arrays of every tenant, in
// the byte order of the tenants and then of the domains.
func (s *store) exportedObligations(ctx context.Context) (snapshotVector, time.Time, []tenantDocument, error) {
	return s.exported(ctx, collectionObligations, queryExportedObligations)
}

func (s *store) exportedObligationsOnDB(ctx context.Context, db *bun.DB) (snapshotVector, time.Time, []tenantDocument, error) {
	return s.exportedOnDB(ctx, db, collectionObligations, queryExportedObligations)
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

func planPolicySetsSizesWithSkip(ctx context.Context, tx *sql.Tx, tenant string,
	beforeDocs, afterDocs [][]byte, skipOversizedRewrite bool) (beforeCol, afterCol policySetsCollectionSizes, err error) {
	beforeCol, err = readPolicySetsSizes(ctx, tx)
	if err != nil {
		return policySetsCollectionSizes{}, policySetsCollectionSizes{}, err
	}
	tid, err := tenantID(tenant)
	if err != nil {
		return policySetsCollectionSizes{}, policySetsCollectionSizes{}, err
	}
	diffBefore, diffAfter := beforeDocs, afterDocs
	if len(beforeDocs) > 0 && len(afterDocs) > 0 {
		beforeCount := make(map[string]int, len(beforeDocs))
		for _, doc := range beforeDocs {
			beforeCount[string(doc)]++
		}
		diffAfter = make([][]byte, 0, len(afterDocs))
		for _, doc := range afterDocs {
			if beforeCount[string(doc)] > 0 {
				beforeCount[string(doc)]--
				continue
			}
			diffAfter = append(diffAfter, doc)
		}
		diffBefore = make([][]byte, 0, len(beforeDocs))
		for _, doc := range beforeDocs {
			if beforeCount[string(doc)] > 0 {
				beforeCount[string(doc)]--
				diffBefore = append(diffBefore, doc)
			}
		}
	}
	beforeSizes, err := policySetsSizesForSizing(diffBefore, tid, false)
	if err != nil {
		return policySetsCollectionSizes{}, policySetsCollectionSizes{}, fmt.Errorf("sizing replaced policy sets: %w", err)
	}
	afterSizes, err := policySetsSizesForSizing(diffAfter, tid, skipOversizedRewrite)
	if err != nil {
		return policySetsCollectionSizes{}, policySetsCollectionSizes{}, fmt.Errorf("sizing policy sets: %w", err)
	}
	afterCol = policySetsCollectionSizes{
		v3: collectionSize{
			itemBytes: beforeCol.v3.itemBytes + (afterSizes.v3.itemBytes - beforeSizes.v3.itemBytes),
			itemCount: beforeCol.v3.itemCount + (afterSizes.v3.itemCount - beforeSizes.v3.itemCount),
		},
		v4: collectionSize{
			itemBytes: beforeCol.v4.itemBytes + (afterSizes.v4.itemBytes - beforeSizes.v4.itemBytes),
			itemCount: beforeCol.v4.itemCount + (afterSizes.v4.itemCount - beforeSizes.v4.itemCount),
		},
	}
	return beforeCol, afterCol, nil
}

func checkPolicySetsCollectionLimits(before, after policySetsCollectionSizes, limits validate.Limits, removalOnly bool) []model.Error {
	errs := validate.CheckVersionedCollectionLimit(
		"v3",
		collectionPolicySets,
		v3ResponseBytes(collectionPolicySets, before.v3.itemBytes, before.v3.itemCount),
		v3ResponseBytes(collectionPolicySets, after.v3.itemBytes, after.v3.itemCount),
		limits,
		removalOnly,
	)
	return append(errs, validate.CheckVersionedCollectionLimit(
		"v4",
		collectionPolicySets,
		v3ResponseBytes(collectionPolicySets, before.v4.itemBytes, before.v4.itemCount),
		v3ResponseBytes(collectionPolicySets, after.v4.itemBytes, after.v4.itemCount),
		limits,
		removalOnly,
	)...)
}

func appendPolicySetsWriteLimitErrors(refused []model.Error, beforeTenant, afterTenant, beforeTotal, afterTotal validate.Usage,
	beforeCol, afterCol policySetsCollectionSizes, limits validate.Limits, removalOnly bool) []model.Error {
	refused = append(refused, validate.CheckLimits(beforeTenant, afterTenant, beforeTotal, afterTotal, limits, removalOnly)...)
	return append(refused, checkPolicySetsCollectionLimits(beforeCol, afterCol, limits, removalOnly)...)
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

// planTenantPIPsV3SizeStreamed computes the exact projected v3_pips collection
// size without buffering canonical documents for incoming non-MAPPING PIPs,
// using their counted encoded lengths plus the stamped tenantId suffix and
// merging MAPPING PIPs directly from their decoded structs.
func planTenantPIPsV3SizeStreamed(
	ctx context.Context,
	tx *sql.Tx,
	tenant string,
	keptPIPs []rawPIPRow,
	conflictingPIPNames map[string]bool,
	incomingPIPs []model.PIP,
	incomingEncodedBytes []int64,
) (beforeCol, afterCol, afterTenantCol collectionSize, err error) {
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

	var keptNonMapping []model.TenantPIPInput
	var allMapping []model.PIP
	for _, r := range keptPIPs {
		if conflictingPIPNames[r.name] {
			continue
		}
		var check model.PIP
		if json.Unmarshal(r.canonical, &check) != nil {
			continue
		}
		canonDoc, err := model.CanonicalPIPWithIdentity(r.canonical, r.name, r.domain.String, r.domain.Valid)
		if err != nil {
			continue
		}
		var pip model.PIP
		if json.Unmarshal(canonDoc, &pip) != nil {
			continue
		}
		if effectivePIPType(&pip) == "MAPPING" {
			allMapping = append(allMapping, pip)
		} else {
			keptNonMapping = append(keptNonMapping, model.TenantPIPInput{
				Name:      r.name,
				Domain:    r.domain.String,
				HasDomain: r.domain.Valid,
				Raw:       canonDoc,
			})
		}
	}

	var totalBytes, totalCount int64
	if len(keptNonMapping) > 0 {
		items, _, err := model.BuildTenantV3PIPs(tenant, keptNonMapping, true)
		if err != nil {
			return collectionSize{}, collectionSize{}, collectionSize{}, fmt.Errorf("sizing kept PIP declarations: %w", err)
		}
		for _, it := range items {
			totalBytes += int64(len(it))
		}
		totalCount += int64(len(items))
	}

	tenantIDSuffixBytes := int64(len(`,"tenantId":`)) + int64(len(tid))
	for i := range incomingPIPs {
		if effectivePIPType(&incomingPIPs[i]) == "MAPPING" {
			allMapping = append(allMapping, incomingPIPs[i])
		} else {
			totalBytes += incomingEncodedBytes[i] + tenantIDSuffixBytes
			totalCount++
		}
	}

	if merged := model.MergeMappingPIPs(allMapping); len(merged) == 1 {
		rawMerged, err := model.EncodeV3PIPWithTenant(merged[0], tid)
		if err != nil {
			return collectionSize{}, collectionSize{}, collectionSize{}, fmt.Errorf("sizing merged MAPPING PIP: %w", err)
		}
		totalBytes += int64(len(rawMerged))
		totalCount++
	}

	afterTenantCol = collectionSize{itemBytes: totalBytes, itemCount: totalCount}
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
