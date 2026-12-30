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

// Package schema holds the migrations of the PostgreSQL schema of
// authz-policy-admin.
package schema

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/migrate"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/roleform"
)

// stubTables creates the tables of the stub store: stub_domain_documents
// holds the body of the last PUT of each kind and domain, and stub_state the
// revision, which every PUT increments.
var stubTables = migration{
	name: "20261204000001_stub_tables",
	statements: []string{
		`CREATE TABLE IF NOT EXISTS stub_domain_documents (
			kind text NOT NULL CHECK (kind IN ('policies', 'pips')),
			domain text NOT NULL,
			body bytea NOT NULL,
			PRIMARY KEY (kind, domain)
		)`,
		`CREATE TABLE IF NOT EXISTS stub_state (
			id int PRIMARY KEY CHECK (id = 1),
			revision bigint NOT NULL
		)`,
		`INSERT INTO stub_state (id, revision) VALUES (1, 0) ON CONFLICT DO NOTHING`,
	},
}

// modelTables creates the tables of the stored model (ADR-0109 R4, R5, R6,
// R7; ADR-0110 R15): policy_sets holds each top-level policy set of a tenant
// as one jsonb document, with its status, type, and domain beside it for the
// queries; pips holds each PIP declaration of a tenant; the one row of
// admin_state is the lock that orders the writes and holds the global
// snapshot_revision and installation-wide source_bytes and source_elements
// counters (ADR-0112 R16); collection_state holds, for policySets and pips, a
// revision and the time of the last write that changed the collection;
// collection_sizes holds the installation-wide distributed item byte count and
// item count for each v3 collection (ADR-0112 R13); and tenant_collection_sizes
// holds each tenant's last-accounted contribution for reconciliation without
// cross-tenant reads. Key text columns use COLLATE "C" so equality and ordering
// depend only on UTF-8 byte values. The tables of the stub store stay until a
// later migration removes them (ADR-0109 R16).
var modelTables = migration{
	name: "20261208000001_policy_admin_model",
	statements: []string{
		`CREATE TABLE IF NOT EXISTS policy_sets (
			tenant text COLLATE "C" NOT NULL,
			id uuid NOT NULL,
			status text NOT NULL,
			type text NOT NULL,
			domain text COLLATE "C" NULL,
			document jsonb NOT NULL,
			PRIMARY KEY (tenant, id)
		)`,
		`CREATE INDEX IF NOT EXISTS policy_sets_by_status ON policy_sets (tenant, status, id)`,
		`CREATE INDEX IF NOT EXISTS policy_sets_by_domain ON policy_sets (tenant, domain, type, status, id)`,
		`CREATE TABLE IF NOT EXISTS pips (
			tenant text COLLATE "C" NOT NULL,
			name text COLLATE "C" NOT NULL,
			domain text COLLATE "C" NULL,
			document jsonb NOT NULL,
			PRIMARY KEY (tenant, name)
		)`,
		`CREATE INDEX IF NOT EXISTS pips_by_domain ON pips (tenant, domain, name)`,
		`CREATE TABLE IF NOT EXISTS admin_state (
			id integer PRIMARY KEY CHECK (id = 1),
			snapshot_revision bigint NOT NULL DEFAULT 0,
			source_bytes bigint NOT NULL DEFAULT 0,
			source_elements bigint NOT NULL DEFAULT 0
		)`,
		`INSERT INTO admin_state (id) VALUES (1) ON CONFLICT DO NOTHING`,
		`CREATE TABLE IF NOT EXISTS collection_state (
			collection text COLLATE "C" PRIMARY KEY,
			revision bigint NOT NULL,
			last_modified timestamptz NOT NULL
		)`,
		`INSERT INTO collection_state (collection, revision, last_modified)
			VALUES ('policySets', 0, now()), ('pips', 0, now()) ON CONFLICT DO NOTHING`,
		`CREATE TABLE IF NOT EXISTS collection_sizes (
			form text COLLATE "C" PRIMARY KEY,
			item_bytes bigint NOT NULL DEFAULT 0,
			item_count bigint NOT NULL DEFAULT 0
		)`,
		`INSERT INTO collection_sizes (form, item_bytes, item_count)
			VALUES ('v3_policySets', 0, 0), ('v3_pips', 0, 0) ON CONFLICT DO NOTHING`,
		`CREATE TABLE IF NOT EXISTS tenant_collection_sizes (
			tenant text COLLATE "C" NOT NULL,
			form text COLLATE "C" NOT NULL,
			item_bytes bigint NOT NULL DEFAULT 0,
			item_count bigint NOT NULL DEFAULT 0,
			PRIMARY KEY (tenant, form)
		)`,
	},
}

// reconcileV3PIPsIdentity aligns persisted JSON root metadata with SQL
// identity columns for both pips (JSON "name") and policy_sets (JSON
// "policySetId", "status", "type", and "domain") on decodable rows,
// reconciles admin_state.source_bytes, tenant_collection_sizes, and
// collection_sizes so cross-tenant MaxCollectionBytes enforcement and rolling
// upgrades with older replicas agree on the exact v3 projection, and advances
// collection_state.revision and collection_state.last_modified for a
// distributed collection when its v3 output changes (non-MAPPING PIP document
// or v3_pips size change for 'pips'; ACTIVE policy_sets document change for
// 'policySets'). Running it again on already-reconciled rows changes nothing.
var reconcileV3PIPsIdentity = migration{
	name: "20261218000001_reconcile_v3_pips_identity",
	fn:   reconcileV3PIPsIdentityTx,
}

func reconcileV3PIPsIdentityTx(ctx context.Context, tx bun.Tx) error {
	var lockID int
	if err := tx.Tx.QueryRowContext(ctx, `SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`).Scan(&lockID); err != nil {
		return fmt.Errorf("locking admin_state: %w", err)
	}
	for _, setting := range []string{
		"authz.obligations_aware",
		"authz.v4_policysets_aware",
		"authz.parity_sizes_aware",
		"authz.bare_mapping_pips_aware",
	} {
		if _, err := tx.Tx.ExecContext(ctx, `SELECT set_config($1, '1', true)`, setting); err != nil {
			return fmt.Errorf("setting %s: %w", setting, err)
		}
	}

	var sourceBytesDelta int64
	pipSourceDelta, pipsChanged, err := reconcilePIPIdentities(ctx, tx.Tx)
	if err != nil {
		return err
	}
	sourceBytesDelta += pipSourceDelta

	psSourceDelta, setsChanged, err := reconcilePolicySetIdentities(ctx, tx.Tx)
	if err != nil {
		return err
	}
	sourceBytesDelta += psSourceDelta

	if sourceBytesDelta != 0 {
		if _, err := tx.Tx.ExecContext(ctx,
			`UPDATE admin_state SET source_bytes = source_bytes + $1 WHERE id = 1`,
			sourceBytesDelta,
		); err != nil {
			return fmt.Errorf("updating admin_state source_bytes: %w", err)
		}
	}
	if pipsChanged {
		if _, err := tx.Tx.ExecContext(ctx,
			`UPDATE collection_state SET revision = revision + 1, last_modified = clock_timestamp() WHERE collection = 'pips'`,
		); err != nil {
			return fmt.Errorf("advancing collection_state for pips: %w", err)
		}
	}
	if setsChanged {
		if _, err := tx.Tx.ExecContext(ctx,
			`UPDATE collection_state SET revision = revision + 1, last_modified = clock_timestamp() WHERE collection = 'policySets'`,
		); err != nil {
			return fmt.Errorf("advancing collection_state for policySets: %w", err)
		}
	}
	return nil
}

func reconcilePIPIdentities(ctx context.Context, tx *sql.Tx) (int64, bool, error) {
	tenantRows, err := tx.QueryContext(ctx, `SELECT tenant FROM pips
		WHERE jsonb_typeof(document) = 'object'
		  AND name <> ''
		  AND (NOT (document ? 'name')
		       OR jsonb_typeof(document->'name') <> 'string'
		       OR document->>'name' <> name)
		GROUP BY tenant
		ORDER BY tenant COLLATE "C"`)
	if err != nil {
		return 0, false, fmt.Errorf("finding tenants with mismatched PIP names: %w", err)
	}
	var tenants []string
	for tenantRows.Next() {
		if err := ctx.Err(); err != nil {
			_ = tenantRows.Close()
			return 0, false, err
		}
		var tenant string
		if err := tenantRows.Scan(&tenant); err != nil {
			_ = tenantRows.Close()
			return 0, false, fmt.Errorf("scanning affected tenant: %w", err)
		}
		tenants = append(tenants, tenant)
	}
	if err := tenantRows.Err(); err != nil {
		_ = tenantRows.Close()
		return 0, false, fmt.Errorf("reading affected tenants: %w", err)
	}
	if err := tenantRows.Close(); err != nil {
		return 0, false, fmt.Errorf("closing affected tenants: %w", err)
	}
	if len(tenants) == 0 {
		return 0, false, nil
	}

	var sourceBytesDelta, deltaBytes, deltaCount int64
	var anyNonMappingUpdated bool
	for _, tenant := range tenants {
		if err := ctx.Err(); err != nil {
			return 0, false, err
		}
		var beforeBytes, beforeCount int64
		err := tx.QueryRowContext(ctx,
			`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = $1 AND form = 'v3_pips'`,
			tenant,
		).Scan(&beforeBytes, &beforeCount)
		if errors.Is(err, sql.ErrNoRows) {
			beforeBytes, beforeCount = 0, 0
			err = nil
		}
		if err != nil {
			return 0, false, fmt.Errorf("reading tenant_collection_sizes for %q: %w", tenant, err)
		}

		pipRows, err := tx.QueryContext(ctx,
			`SELECT name, domain, document::text FROM pips WHERE tenant = $1 ORDER BY name COLLATE "C"`,
			tenant,
		)
		if err != nil {
			return 0, false, fmt.Errorf("reading PIP declarations for %q: %w", tenant, err)
		}
		var inputs []model.TenantPIPInput
		for pipRows.Next() {
			if err := ctx.Err(); err != nil {
				_ = pipRows.Close()
				return 0, false, err
			}
			var name string
			var domain sql.NullString
			var raw []byte
			if err := pipRows.Scan(&name, &domain, &raw); err != nil {
				_ = pipRows.Close()
				return 0, false, fmt.Errorf("scanning PIP declaration for %q: %w", tenant, err)
			}
			inputs = append(inputs, model.TenantPIPInput{
				Name:      name,
				Domain:    domain.String,
				HasDomain: domain.Valid,
				Raw:       raw,
			})
		}
		if err := pipRows.Err(); err != nil {
			_ = pipRows.Close()
			return 0, false, fmt.Errorf("reading PIP declarations for %q: %w", tenant, err)
		}
		if err := pipRows.Close(); err != nil {
			return 0, false, fmt.Errorf("closing PIP declarations for %q: %w", tenant, err)
		}

		for i := range inputs {
			if err := ctx.Err(); err != nil {
				return 0, false, err
			}
			inp := &inputs[i]
			if inp.Name == "" {
				continue
			}
			var check model.PIP
			if json.Unmarshal(inp.Raw, &check) != nil {
				continue
			}
			if check.Name == inp.Name {
				continue
			}
			oldCanon, err := model.Canonical(inp.Raw)
			if err != nil {
				continue
			}
			newCanon, err := model.CanonicalPIPWithName(inp.Raw, inp.Name)
			if err != nil {
				continue
			}
			if bytes.Equal(newCanon, oldCanon) {
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE pips SET document = $3::jsonb WHERE tenant = $1 AND name = $2`,
				tenant, inp.Name, string(newCanon),
			); err != nil {
				return 0, false, fmt.Errorf("updating PIP document %q for %q: %w", inp.Name, tenant, err)
			}
			if check.PipType == nil || *check.PipType != "MAPPING" {
				anyNonMappingUpdated = true
			}
			oldSz, err := model.MeasurementBytes(oldCanon)
			if err != nil {
				return 0, false, fmt.Errorf("measuring pre-reconcile PIP %q: %w", inp.Name, err)
			}
			newSz, err := model.MeasurementBytes(newCanon)
			if err != nil {
				return 0, false, fmt.Errorf("measuring reconciled PIP %q: %w", inp.Name, err)
			}
			sourceBytesDelta += newSz - oldSz
			inp.Raw = newCanon
		}

		items, _, err := model.BuildTenantV3PIPsContext(ctx, tenant, inputs, true)
		if err != nil {
			return 0, false, fmt.Errorf("sizing v3 PIPs for %q: %w", tenant, err)
		}
		var afterBytes int64
		for _, item := range items {
			afterBytes += int64(len(item))
		}
		afterCount := int64(len(items))
		if afterBytes == beforeBytes && afterCount == beforeCount {
			continue
		}
		if afterBytes == 0 && afterCount == 0 {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM tenant_collection_sizes WHERE tenant = $1 AND form = 'v3_pips'`,
				tenant,
			); err != nil {
				return 0, false, fmt.Errorf("clearing tenant_collection_sizes for %q: %w", tenant, err)
			}
		} else {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count)
				 VALUES ($1, 'v3_pips', $2, $3)
				 ON CONFLICT (tenant, form) DO UPDATE
				 SET item_bytes = EXCLUDED.item_bytes, item_count = EXCLUDED.item_count`,
				tenant, afterBytes, afterCount,
			); err != nil {
				return 0, false, fmt.Errorf("updating tenant_collection_sizes for %q: %w", tenant, err)
			}
		}
		deltaBytes += afterBytes - beforeBytes
		deltaCount += afterCount - beforeCount
	}
	if deltaBytes != 0 || deltaCount != 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE collection_sizes SET item_bytes = item_bytes + $1, item_count = item_count + $2 WHERE form = 'v3_pips'`,
			deltaBytes, deltaCount,
		); err != nil {
			return 0, false, fmt.Errorf("updating collection_sizes for v3_pips: %w", err)
		}
	}
	return sourceBytesDelta, anyNonMappingUpdated || deltaBytes != 0 || deltaCount != 0, nil
}

func reconcilePolicySetIdentities(ctx context.Context, tx *sql.Tx) (int64, bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT tenant, id::text, status, type, domain, document::text FROM policy_sets
		WHERE jsonb_typeof(document) = 'object'
		  AND (NOT (document ? 'policySetId') OR jsonb_typeof(document->'policySetId') <> 'string' OR lower(document->>'policySetId') <> id::text
		       OR NOT (document ? 'status') OR jsonb_typeof(document->'status') <> 'string' OR document->>'status' <> status
		       OR NOT (document ? 'type') OR jsonb_typeof(document->'type') <> 'string' OR document->>'type' <> type
		       OR (domain IS NOT NULL AND (NOT (document ? 'domain') OR jsonb_typeof(document->'domain') <> 'string' OR document->>'domain' <> domain))
		       OR (domain IS NULL AND document ? 'domain' AND (jsonb_typeof(document->'domain') <> 'string' OR document->>'domain' <> '')))
		ORDER BY tenant COLLATE "C", id`)
	if err != nil {
		return 0, false, fmt.Errorf("finding policy sets with mismatched root metadata: %w", err)
	}
	type psRow struct {
		tenant string
		id     string
		status string
		typ    string
		domain sql.NullString
		raw    []byte
	}
	var affected []psRow
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			_ = rows.Close()
			return 0, false, err
		}
		var r psRow
		if err := rows.Scan(&r.tenant, &r.id, &r.status, &r.typ, &r.domain, &r.raw); err != nil {
			_ = rows.Close()
			return 0, false, fmt.Errorf("scanning affected policy set: %w", err)
		}
		affected = append(affected, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, false, fmt.Errorf("reading affected policy sets: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, false, fmt.Errorf("closing affected policy sets: %w", err)
	}
	if len(affected) == 0 {
		return 0, false, nil
	}

	var sourceBytesDelta, v3BytesDelta int64
	var activeChanged bool
	tenantJSONCache := make(map[string]json.RawMessage)
	for _, r := range affected {
		if err := ctx.Err(); err != nil {
			return 0, false, err
		}
		var check model.PolicySet
		if json.Unmarshal(r.raw, &check) != nil {
			continue
		}
		oldCanon, err := model.Canonical(r.raw)
		if err != nil {
			continue
		}
		newCanon, err := model.CanonicalPolicySetWithMetadata(r.raw, r.id, r.status, r.typ, r.domain.String, r.domain.Valid)
		if err != nil {
			continue
		}
		if bytes.Equal(newCanon, oldCanon) {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE policy_sets SET document = $3::jsonb WHERE tenant = $1 AND id = $2`,
			r.tenant, r.id, string(newCanon),
		); err != nil {
			return 0, false, fmt.Errorf("updating policy set document %s for %q: %w", r.id, r.tenant, err)
		}
		oldSz, err := model.MeasurementBytes(oldCanon)
		if err != nil {
			return 0, false, fmt.Errorf("measuring pre-reconcile policy set %s: %w", r.id, err)
		}
		newSz, err := model.MeasurementBytes(newCanon)
		if err != nil {
			return 0, false, fmt.Errorf("measuring reconciled policy set %s: %w", r.id, err)
		}
		sourceBytesDelta += newSz - oldSz
		if r.status == "ACTIVE" {
			activeChanged = true
			tid, ok := tenantJSONCache[r.tenant]
			if !ok {
				tid, err = model.TenantJSON(r.tenant)
				if err != nil {
					return 0, false, fmt.Errorf("encoding tenant %q: %w", r.tenant, err)
				}
				tenantJSONCache[r.tenant] = tid
			}
			oldV3, err := model.ExportPolicySetV3Bytes(oldCanon, tid, false)
			if errors.Is(err, roleform.ErrNoRoleForm) {
				v3BytesDelta += int64(len(newCanon)) - int64(len(oldCanon))
				continue
			}
			if err != nil {
				return 0, false, fmt.Errorf("sizing pre-reconcile policy set %s: %w", r.id, err)
			}
			newV3, err := model.ExportPolicySetV3Bytes(newCanon, tid, false)
			if errors.Is(err, roleform.ErrNoRoleForm) {
				v3BytesDelta += int64(len(newCanon)) - int64(len(oldCanon))
				continue
			}
			if err != nil {
				return 0, false, fmt.Errorf("sizing reconciled policy set %s: %w", r.id, err)
			}
			v3BytesDelta += int64(len(newV3)) - int64(len(oldV3))
		}
	}
	if v3BytesDelta != 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE collection_sizes SET item_bytes = item_bytes + $1 WHERE form = 'v3_policySets'`,
			v3BytesDelta,
		); err != nil {
			return 0, false, fmt.Errorf("updating collection_sizes for v3_policySets: %w", err)
		}
	}
	return sourceBytesDelta, activeChanged, nil
}

// obligationsTable creates the obligations table and the accounting and
// legacy-write barrier columns on admin_state (ADR-0109 R5, R6). Every
// obligations-aware write transaction sets authz.obligations_aware = '1' after
// locking admin_state FOR UPDATE; while obligations_count > 0, the trigger on
// admin_state rejects writes from pre-obligations replicas so they cannot
// bypass per-tenant MaxTenantBytes accounting.
var obligationsTable = migration{
	name: "20261221000001_obligations_table",
	statements: []string{
		`CREATE TABLE IF NOT EXISTS obligations (
			tenant text COLLATE "C" NOT NULL,
			domain text COLLATE "C" NOT NULL,
			document jsonb NOT NULL,
			accounted_bytes bigint NOT NULL DEFAULT 0,
			PRIMARY KEY (tenant, domain)
		)`,
		`ALTER TABLE admin_state
			ADD COLUMN IF NOT EXISTS obligations_count bigint NOT NULL DEFAULT 0,
			ADD COLUMN IF NOT EXISTS obligations_bytes bigint NOT NULL DEFAULT 0`,
		`INSERT INTO collection_state (collection, revision, last_modified)
			VALUES ('obligations', 0, now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO collection_sizes (form, item_bytes, item_count)
			VALUES ('v3_obligations', 0, 0) ON CONFLICT DO NOTHING`,
		`CREATE OR REPLACE FUNCTION reject_legacy_write_with_obligations()
		RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF current_setting('authz.obligations_aware', true) IS DISTINCT FROM '1'
			   AND OLD.obligations_count > 0 THEN
				RAISE EXCEPTION 'cannot write policy sets or PIPs from a pre-obligations replica while obligations exist';
			END IF;
			RETURN NEW;
		END $$`,
		`DROP TRIGGER IF EXISTS reject_legacy_write_with_obligations ON admin_state`,
		`CREATE TRIGGER reject_legacy_write_with_obligations
			BEFORE UPDATE ON admin_state
			FOR EACH ROW EXECUTE FUNCTION reject_legacy_write_with_obligations()`,
	},
}

// v4PolicySetsSize backfills the v4_policySets counter in collection_sizes
// from existing ACTIVE top-level policy sets and installs a fail-closed
// BEFORE UPDATE barrier on collection_sizes for v3_policySets (ADR-0112 R13).
// Every statement runs inside fn after locking admin_state FOR UPDATE so the
// lock order matches live writes (admin_state before collection_sizes).
var v4PolicySetsSize = migration{
	name: "20261222000001_v4_policysets_size",
	fn:   v4PolicySetsSizeTx,
}

func v4PolicySetsSizeTx(ctx context.Context, tx bun.Tx) error {
	var lockID int
	if err := tx.Tx.QueryRowContext(ctx, `SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`).Scan(&lockID); err != nil {
		return fmt.Errorf("locking admin_state: %w", err)
	}

	var exists bool
	if err := tx.Tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM collection_sizes WHERE form = 'v4_policySets')`,
	).Scan(&exists); err != nil {
		return fmt.Errorf("checking v4_policySets collection size row: %w", err)
	}

	if !exists {
		rows, err := tx.Tx.QueryContext(ctx,
			`SELECT tenant, id::text, status, type, domain, document::text
			 FROM policy_sets
			 WHERE status = 'ACTIVE'
			 ORDER BY tenant COLLATE "C", id`,
		)
		if err != nil {
			return fmt.Errorf("reading active policy sets for v4_policySets backfill: %w", err)
		}
		var itemBytes, itemCount int64
		tenantJSONCache := make(map[string]json.RawMessage)
		for rows.Next() {
			if err := ctx.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			var tenant, id, status, typ string
			var domain sql.NullString
			var raw []byte
			if err := rows.Scan(&tenant, &id, &status, &typ, &domain, &raw); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scanning active policy set for v4_policySets backfill: %w", err)
			}
			var check model.PolicySet
			if json.Unmarshal(raw, &check) != nil {
				continue
			}
			canonDoc, err := model.CanonicalPolicySetWithMetadata(raw, id, status, typ, domain.String, domain.Valid)
			if err != nil {
				continue
			}
			tid, ok := tenantJSONCache[tenant]
			if !ok {
				tid, err = model.TenantJSON(tenant)
				if err != nil {
					_ = rows.Close()
					return fmt.Errorf("encoding tenant %q: %w", tenant, err)
				}
				tenantJSONCache[tenant] = tid
			}
			encoded, err := model.ExportPolicySetV4Bytes(canonDoc, tid)
			if err != nil {
				continue
			}
			itemBytes += int64(len(encoded))
			itemCount++
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterating active policy sets for v4_policySets backfill: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("closing active policy sets cursor: %w", err)
		}

		if _, err := tx.Tx.ExecContext(ctx,
			`INSERT INTO collection_sizes (form, item_bytes, item_count)
			 VALUES ('v4_policySets', $1, $2)
			 ON CONFLICT (form) DO NOTHING`,
			itemBytes, itemCount,
		); err != nil {
			return fmt.Errorf("inserting v4_policySets collection size row: %w", err)
		}
	}

	barrierStmts := []string{
		`CREATE OR REPLACE FUNCTION reject_legacy_write_without_v4_policysets()
		RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF current_setting('authz.v4_policysets_aware', true) IS DISTINCT FROM '1' THEN
				RAISE EXCEPTION 'cannot update ACTIVE policy sets from a pre-v4-distribution replica after migration 20261222000001_v4_policysets_size';
			END IF;
			RETURN NEW;
		END $$`,
		`DROP TRIGGER IF EXISTS reject_legacy_write_without_v4_policysets ON collection_sizes`,
		`CREATE TRIGGER reject_legacy_write_without_v4_policysets
			BEFORE UPDATE ON collection_sizes
			FOR EACH ROW WHEN (NEW.form = 'v3_policySets')
			EXECUTE FUNCTION reject_legacy_write_without_v4_policysets()`,
	}
	for _, stmt := range barrierStmts {
		if _, err := tx.Tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("installing v4_policySets legacy-write barrier: %w", err)
		}
	}
	return nil
}

const reconcileParityMigrationName = "20261228000001_reconcile_parity_collection_sizes"

// reconcileParityCollectionSizes reconciles distributed collection_sizes and
// tenant_collection_sizes for v3_pips, v3_policySets, and v4_policySets after
// updating MergeMappingPIPs (ADR-0110 R1) and PolicySet.Domain omission, and
// installs a fail-closed BEFORE UPDATE barrier on collection_sizes for those
// three forms so pre-parity replicas cannot write stale deltas during a
// rolling upgrade. Every DDL and DML statement runs inside fn after locking
// admin_state FOR UPDATE.
var reconcileParityCollectionSizes = migration{
	name: reconcileParityMigrationName,
	fn:   reconcileParityCollectionSizesTx,
}

func reconcileParityCollectionSizesTx(ctx context.Context, tx bun.Tx) error {
	var lockID int
	if err := tx.Tx.QueryRowContext(ctx, `SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`).Scan(&lockID); err != nil {
		return fmt.Errorf("locking admin_state: %w", err)
	}
	for _, setting := range []string{
		`SELECT set_config('authz.obligations_aware', '1', true)`,
		`SELECT set_config('authz.v4_policysets_aware', '1', true)`,
		`SELECT set_config('authz.parity_sizes_aware', '1', true)`,
		`SELECT set_config('authz.bare_mapping_pips_aware', '1', true)`,
	} {
		if _, err := tx.Tx.ExecContext(ctx, setting); err != nil {
			return fmt.Errorf("setting migration awareness flag: %w", err)
		}
	}
	if _, err := tx.Tx.ExecContext(ctx,
		`ALTER TABLE admin_state ADD COLUMN IF NOT EXISTS parity_sizes_reconciled boolean NOT NULL DEFAULT false`,
	); err != nil {
		return fmt.Errorf("adding admin_state.parity_sizes_reconciled: %w", err)
	}

	barrierStmts := []string{
		`CREATE OR REPLACE FUNCTION reject_pre_parity_sizes_write()
		RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF current_setting('authz.parity_sizes_aware', true) IS DISTINCT FROM '1' THEN
				RAISE EXCEPTION 'cannot update distributed collection sizes from a pre-parity replica after migration 20261228000001_reconcile_parity_collection_sizes';
			END IF;
			RETURN NEW;
		END $$`,
		`DROP TRIGGER IF EXISTS reject_pre_parity_sizes_write ON collection_sizes`,
		`CREATE TRIGGER reject_pre_parity_sizes_write
			BEFORE UPDATE ON collection_sizes
			FOR EACH ROW WHEN (NEW.form IN ('v3_pips', 'v3_policySets', 'v4_policySets'))
			EXECUTE FUNCTION reject_pre_parity_sizes_write()`,
	}
	for _, stmt := range barrierStmts {
		if _, err := tx.Tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("installing parity collection_sizes legacy-write barrier: %w", err)
		}
	}

	var reconciled bool
	if err := tx.Tx.QueryRowContext(ctx,
		`SELECT parity_sizes_reconciled FROM admin_state WHERE id = 1`,
	).Scan(&reconciled); err != nil {
		return fmt.Errorf("checking admin_state.parity_sizes_reconciled: %w", err)
	}
	if reconciled {
		return nil
	}

	pipsChanged, err := reconcileParityV3PIPsSizes(ctx, tx.Tx)
	if err != nil {
		return err
	}
	setsChanged, err := reconcileParityPolicySetsSizes(ctx, tx.Tx)
	if err != nil {
		return err
	}

	if pipsChanged {
		if _, err := tx.Tx.ExecContext(ctx,
			`UPDATE collection_state SET revision = revision + 1, last_modified = clock_timestamp() WHERE collection = 'pips'`,
		); err != nil {
			return fmt.Errorf("bumping pips collection_state revision: %w", err)
		}
	}
	if setsChanged {
		if _, err := tx.Tx.ExecContext(ctx,
			`UPDATE collection_state SET revision = revision + 1, last_modified = clock_timestamp() WHERE collection = 'policySets'`,
		); err != nil {
			return fmt.Errorf("bumping policySets collection_state revision: %w", err)
		}
	}

	if pipsChanged || setsChanged {
		if _, err := tx.Tx.ExecContext(ctx,
			`UPDATE admin_state SET parity_sizes_reconciled = true, snapshot_revision = snapshot_revision + 1 WHERE id = 1`,
		); err != nil {
			return fmt.Errorf("marking parity sizes reconciled with snapshot bump: %w", err)
		}
	} else {
		if _, err := tx.Tx.ExecContext(ctx,
			`UPDATE admin_state SET parity_sizes_reconciled = true WHERE id = 1`,
		); err != nil {
			return fmt.Errorf("marking parity sizes reconciled: %w", err)
		}
	}
	return nil
}

func reconcileParityV3PIPsSizes(ctx context.Context, tx *sql.Tx) (bool, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT tenant FROM (
			SELECT DISTINCT tenant FROM pips
			UNION
			SELECT DISTINCT tenant FROM tenant_collection_sizes WHERE form = 'v3_pips'
		) t ORDER BY tenant COLLATE "C"`,
	)
	if err != nil {
		return false, fmt.Errorf("listing tenants for parity v3_pips reconciliation: %w", err)
	}
	var tenants []string
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			_ = rows.Close()
			return false, err
		}
		var tenant string
		if err := rows.Scan(&tenant); err != nil {
			_ = rows.Close()
			return false, fmt.Errorf("scanning tenant for parity v3_pips reconciliation: %w", err)
		}
		tenants = append(tenants, tenant)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return false, fmt.Errorf("iterating tenants for parity v3_pips reconciliation: %w", err)
	}
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("closing tenant list for parity v3_pips reconciliation: %w", err)
	}

	var totalBytes, totalCount int64
	changed := false
	for _, tenant := range tenants {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		var beforeBytes, beforeCount int64
		hasBefore := true
		if err := tx.QueryRowContext(ctx,
			`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = $1 AND form = 'v3_pips'`,
			tenant,
		).Scan(&beforeBytes, &beforeCount); err != nil {
			if err != sql.ErrNoRows {
				return false, fmt.Errorf("reading tenant_collection_sizes for %q: %w", tenant, err)
			}
			hasBefore = false
		}

		pipRows, err := tx.QueryContext(ctx,
			`SELECT name, domain, document::text FROM pips WHERE tenant = $1 ORDER BY name COLLATE "C"`,
			tenant,
		)
		if err != nil {
			return false, fmt.Errorf("reading pips for %q: %w", tenant, err)
		}
		var inputs []model.TenantPIPInput
		for pipRows.Next() {
			if err := ctx.Err(); err != nil {
				_ = pipRows.Close()
				return false, err
			}
			var name string
			var dom sql.NullString
			var raw []byte
			if err := pipRows.Scan(&name, &dom, &raw); err != nil {
				_ = pipRows.Close()
				return false, fmt.Errorf("scanning pip for %q: %w", tenant, err)
			}
			inputs = append(inputs, model.TenantPIPInput{
				Name:      name,
				Domain:    dom.String,
				HasDomain: dom.Valid,
				Raw:       raw,
			})
		}
		if err := pipRows.Err(); err != nil {
			_ = pipRows.Close()
			return false, fmt.Errorf("iterating pips for %q: %w", tenant, err)
		}
		if err := pipRows.Close(); err != nil {
			return false, fmt.Errorf("closing pips cursor for %q: %w", tenant, err)
		}

		items, _, err := model.BuildTenantV3PIPsContext(ctx, tenant, inputs, true)
		if err != nil {
			return false, fmt.Errorf("sizing v3 PIPs for %q: %w", tenant, err)
		}
		var afterBytes int64
		for _, item := range items {
			afterBytes += int64(len(item))
		}
		afterCount := int64(len(items))
		totalBytes += afterBytes
		totalCount += afterCount

		if afterBytes == 0 && afterCount == 0 {
			if hasBefore {
				if _, err := tx.ExecContext(ctx,
					`DELETE FROM tenant_collection_sizes WHERE tenant = $1 AND form = 'v3_pips'`,
					tenant,
				); err != nil {
					return false, fmt.Errorf("clearing tenant_collection_sizes for %q: %w", tenant, err)
				}
				if beforeBytes != 0 || beforeCount != 0 {
					changed = true
				}
			}
			continue
		}
		if !hasBefore || afterBytes != beforeBytes || afterCount != beforeCount {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count)
				 VALUES ($1, 'v3_pips', $2, $3)
				 ON CONFLICT (tenant, form) DO UPDATE
				 SET item_bytes = EXCLUDED.item_bytes, item_count = EXCLUDED.item_count`,
				tenant, afterBytes, afterCount,
			); err != nil {
				return false, fmt.Errorf("updating tenant_collection_sizes for %q: %w", tenant, err)
			}
			changed = true
		}
	}

	var curBytes, curCount int64
	if err := tx.QueryRowContext(ctx,
		`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`,
	).Scan(&curBytes, &curCount); err != nil {
		return false, fmt.Errorf("reading collection_sizes for v3_pips: %w", err)
	}
	if totalBytes != curBytes || totalCount != curCount {
		if _, err := tx.ExecContext(ctx,
			`UPDATE collection_sizes SET item_bytes = $1, item_count = $2 WHERE form = 'v3_pips'`,
			totalBytes, totalCount,
		); err != nil {
			return false, fmt.Errorf("updating collection_sizes for v3_pips: %w", err)
		}
		changed = true
	}
	return changed, nil
}

func reconcileParityPolicySetsSizes(ctx context.Context, tx *sql.Tx) (bool, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT tenant, id::text, status, type, domain, document::text
		 FROM policy_sets
		 WHERE status = 'ACTIVE'
		 ORDER BY tenant COLLATE "C", id`,
	)
	if err != nil {
		return false, fmt.Errorf("reading active policy sets for parity reconciliation: %w", err)
	}
	var v3BytesTotal, v3CountTotal, v4BytesTotal, v4CountTotal int64
	tenantJSONCache := make(map[string]json.RawMessage)
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			_ = rows.Close()
			return false, err
		}
		var tenant, id, status, typ string
		var domain sql.NullString
		var raw []byte
		if err := rows.Scan(&tenant, &id, &status, &typ, &domain, &raw); err != nil {
			_ = rows.Close()
			return false, fmt.Errorf("scanning active policy set for parity reconciliation: %w", err)
		}
		var check model.PolicySet
		if json.Unmarshal(raw, &check) != nil {
			continue
		}
		if field, runes, over := model.FirstOversizedExpr(&check); over {
			_ = rows.Close()
			return false, fmt.Errorf(
				"active policy set %s in tenant %q has %s exceeding %d runes (%d runes); shorten or deactivate it before running migration %s",
				id, tenant, field, model.MaxExprCharsForSizing, runes, reconcileParityMigrationName,
			)
		}
		canonDoc, err := model.CanonicalPolicySetWithMetadata(raw, id, status, typ, domain.String, domain.Valid)
		if err != nil {
			continue
		}
		tid, ok := tenantJSONCache[tenant]
		if !ok {
			tid, err = model.TenantJSON(tenant)
			if err != nil {
				_ = rows.Close()
				return false, fmt.Errorf("encoding tenant %q: %w", tenant, err)
			}
			tenantJSONCache[tenant] = tid
		}
		v4Encoded, err := model.ExportPolicySetV4Bytes(canonDoc, tid)
		if err != nil {
			continue
		}
		v3Encoded, err := model.ExportPolicySetV3BytesOrFallback(canonDoc, tid, false)
		if err != nil {
			continue
		}
		v3BytesTotal += int64(len(v3Encoded))
		v3CountTotal++
		v4BytesTotal += int64(len(v4Encoded))
		v4CountTotal++
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return false, fmt.Errorf("iterating active policy sets for parity reconciliation: %w", err)
	}
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("closing active policy sets cursor for parity reconciliation: %w", err)
	}

	changed := false
	for _, form := range []struct {
		name  string
		bytes int64
		count int64
	}{
		{"v3_policySets", v3BytesTotal, v3CountTotal},
		{"v4_policySets", v4BytesTotal, v4CountTotal},
	} {
		var curBytes, curCount int64
		if err := tx.QueryRowContext(ctx,
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = $1`,
			form.name,
		).Scan(&curBytes, &curCount); err != nil {
			return false, fmt.Errorf("reading collection_sizes for %s: %w", form.name, err)
		}
		if form.bytes != curBytes || form.count != curCount {
			if _, err := tx.ExecContext(ctx,
				`UPDATE collection_sizes SET item_bytes = $1, item_count = $2 WHERE form = $3`,
				form.bytes, form.count, form.name,
			); err != nil {
				return false, fmt.Errorf("updating collection_sizes for %s: %w", form.name, err)
			}
			changed = true
		}
	}
	return changed, nil
}

// reconcileBareMergedMappingPIPs reconciles v3_pips counters for databases that
// already completed 20261228000001_reconcile_parity_collection_sizes before
// MergeMappingPIPs began emitting merged subject.permissions entries for bare
// or empty suffixed MAPPING declarations (ADR-0110 R1), and installs a
// fail-closed BEFORE UPDATE barrier on collection_sizes for v3_pips so older
// replicas (including pre-bare-mapping-pips replicas that already set
// authz.parity_sizes_aware = '1') cannot overwrite reconciled v3_pips counters
// during a rolling upgrade. All work runs inside fn after locking admin_state
// FOR UPDATE.
var reconcileBareMergedMappingPIPs = migration{
	name: "20261229000001_reconcile_bare_merged_mapping_pips",
	fn:   reconcileBareMergedMappingPIPsTx,
}

func reconcileBareMergedMappingPIPsTx(ctx context.Context, tx bun.Tx) error {
	var lockID int
	if err := tx.Tx.QueryRowContext(ctx, `SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`).Scan(&lockID); err != nil {
		return fmt.Errorf("locking admin_state: %w", err)
	}
	for _, setting := range []string{
		`SELECT set_config('authz.obligations_aware', '1', true)`,
		`SELECT set_config('authz.parity_sizes_aware', '1', true)`,
		`SELECT set_config('authz.bare_mapping_pips_aware', '1', true)`,
	} {
		if _, err := tx.Tx.ExecContext(ctx, setting); err != nil {
			return fmt.Errorf("setting migration awareness flag: %w", err)
		}
	}
	if _, err := tx.Tx.ExecContext(ctx,
		`ALTER TABLE admin_state ADD COLUMN IF NOT EXISTS bare_mapping_pips_reconciled boolean NOT NULL DEFAULT false`,
	); err != nil {
		return fmt.Errorf("adding admin_state.bare_mapping_pips_reconciled: %w", err)
	}

	barrierStmts := []string{
		`CREATE OR REPLACE FUNCTION reject_pre_bare_mapping_pips_write()
		RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF current_setting('authz.bare_mapping_pips_aware', true) IS DISTINCT FROM '1' THEN
				RAISE EXCEPTION 'cannot update v3_pips collection sizes from a pre-bare-mapping-pips replica after migration 20261229000001_reconcile_bare_merged_mapping_pips';
			END IF;
			RETURN NEW;
		END $$`,
		`DROP TRIGGER IF EXISTS reject_pre_bare_mapping_pips_write ON collection_sizes`,
		`CREATE TRIGGER reject_pre_bare_mapping_pips_write
			BEFORE UPDATE ON collection_sizes
			FOR EACH ROW WHEN (NEW.form = 'v3_pips')
			EXECUTE FUNCTION reject_pre_bare_mapping_pips_write()`,
	}
	for _, stmt := range barrierStmts {
		if _, err := tx.Tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("installing bare-mapping-pips write barrier: %w", err)
		}
	}

	var reconciled bool
	if err := tx.Tx.QueryRowContext(ctx,
		`SELECT bare_mapping_pips_reconciled FROM admin_state WHERE id = 1`,
	).Scan(&reconciled); err != nil {
		return fmt.Errorf("checking admin_state.bare_mapping_pips_reconciled: %w", err)
	}
	if reconciled {
		return nil
	}

	pipsChanged, err := reconcileParityV3PIPsSizes(ctx, tx.Tx)
	if err != nil {
		return err
	}
	if pipsChanged {
		if _, err := tx.Tx.ExecContext(ctx,
			`UPDATE collection_state SET revision = revision + 1, last_modified = clock_timestamp() WHERE collection = 'pips'`,
		); err != nil {
			return fmt.Errorf("bumping pips collection_state revision: %w", err)
		}
		if _, err := tx.Tx.ExecContext(ctx,
			`UPDATE admin_state SET bare_mapping_pips_reconciled = true, snapshot_revision = snapshot_revision + 1 WHERE id = 1`,
		); err != nil {
			return fmt.Errorf("marking bare MAPPING PIPs reconciled with snapshot bump: %w", err)
		}
		return nil
	}
	if _, err := tx.Tx.ExecContext(ctx,
		`UPDATE admin_state SET bare_mapping_pips_reconciled = true WHERE id = 1`,
	); err != nil {
		return fmt.Errorf("marking bare MAPPING PIPs reconciled: %w", err)
	}
	return nil
}

// all lists the migrations in the order they apply.
var all = []migration{stubTables, modelTables, reconcileV3PIPsIdentity, obligationsTable, v4PolicySetsSize, reconcileParityCollectionSizes, reconcileBareMergedMappingPIPs}

// migration is one migration: its name, which the migrator records once the
// migration has committed, its statements, and an optional Go step run in the
// same transaction. Each migration can run again on a schema it has already
// changed and leaves the schema and the data as they were.
type migration struct {
	name       string
	statements []string
	fn         func(ctx context.Context, tx bun.Tx) error
}

// Migrations returns the migrations of the schema. Each runs its statements in
// one transaction on the database the migrator passes it and returns the error
// of the transaction, the error of its COMMIT included.
func Migrations() *migrate.Migrations {
	migrations := migrate.NewMigrations()
	for _, m := range all {
		migrations.Add(migrate.Migration{Name: m.name, Up: m.up})
	}
	return migrations
}

func (m migration) up(ctx context.Context, migrator *migrate.Migrator, _ *migrate.Migration) error {
	return migrator.DB().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		for _, statement := range m.statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		if m.fn != nil {
			return m.fn(ctx, tx)
		}
		return nil
	})
}
