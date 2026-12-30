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

package schema

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/migrate"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgstart"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
)

func TestMain(m *testing.M) {
	pgtest.Main(m)
}

// Each statement of each migration, run again on the schema it built and on
// data written after it, leaves the schema and every row as they were. A
// replica that stops between the COMMIT of a migration and its mark runs the
// migration again on its next start.
func TestMigrations_RunAgainChangeNothing(t *testing.T) {
	config := pgtest.Database(t)
	fence := &pgstart.Fence{}
	if err := pgstart.Run(context.Background(), pgstart.Config{
		Open:             pgstart.OpenWith(config, fence, nil),
		Fence:            fence,
		LockKey:          1,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     5 * time.Second,
		Migrations:       Migrations(),
	}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	conn := pgtest.Connect(t, config)
	tx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin seed tx: %v", err)
	}
	for _, s := range []string{
		`SELECT set_config('authz.obligations_aware', '1', true)`,
		`SELECT set_config('authz.v4_policysets_aware', '1', true)`,
		`SELECT set_config('authz.parity_sizes_aware', '1', true)`,
		`SELECT set_config('authz.bare_mapping_pips_aware', '1', true)`,
		`UPDATE stub_state SET revision = 7`,
		`INSERT INTO stub_domain_documents (kind, domain, body) VALUES ('policies', 'billing', '[]'), ('pips', 'orders', '[]')`,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document)
		 VALUES ('t', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing', '{"policySetId":"11111111-1111-1111-1111-111111111111","status":"ACTIVE","type":"SIMPLIFIED","domain":"billing","x": 1}')`,
		`INSERT INTO pips (tenant, name, domain, document) VALUES ('t', 'p', 'billing', '{"name": "p"}')`,
		`INSERT INTO obligations (tenant, domain, document, accounted_bytes) VALUES ('t', 'billing', '[]', 2)`,
		`UPDATE admin_state SET snapshot_revision = 3, source_bytes = 42, source_elements = 3, obligations_count = 1, obligations_bytes = 2 WHERE id = 1`,
		`UPDATE collection_state SET revision = 3, last_modified = '2026-01-01T00:00:00Z' WHERE collection = 'pips'`,
		`UPDATE collection_state SET revision = 4, last_modified = '2026-01-02T00:00:00Z' WHERE collection = 'obligations'`,
		`UPDATE collection_sizes SET item_bytes = 128, item_count = 2 WHERE form = 'v3_pips'`,
		`UPDATE collection_sizes SET item_bytes = 64, item_count = 1 WHERE form = 'v3_obligations'`,
		`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('t', 'v3_pips', 128, 2), ('t', 'v3_obligations', 64, 1)`,
	} {
		if _, err := tx.Exec(context.Background(), s); err != nil {
			_ = tx.Rollback(context.Background())
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("commit seed tx: %v", err)
	}
	before := state(t, conn)

	db := bun.NewDB(stdlib.OpenDB(*config), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	migrator := migrate.NewMigrator(db, Migrations())
	for _, m := range all {
		if err := m.up(context.Background(), migrator, nil); err != nil {
			t.Fatalf("migration %s, run again: %v", m.name, err)
		}
	}
	if after := state(t, conn); after != before {
		t.Errorf("after the migrations ran again the database holds\n%s\nwant what it held before\n%s", after, before)
	}
}

func TestMigrations_ReconcileV3PIPsIdentity(t *testing.T) {
	config := pgtest.Database(t)
	preUpgrade := migrate.NewMigrations()
	for _, m := range all[:2] {
		preUpgrade.Add(migrate.Migration{Name: m.name, Up: m.up})
	}
	fence := &pgstart.Fence{}
	if err := pgstart.Run(context.Background(), pgstart.Config{
		Open:             pgstart.OpenWith(config, fence, nil),
		Fence:            fence,
		LockKey:          1,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     5 * time.Second,
		Migrations:       preUpgrade,
	}); err != nil {
		t.Fatalf("pre-upgrade migrate: %v", err)
	}

	// Tenant "grow" has short JSON name vs long SQL name plus corrupt PIP rows (number name + non-object scalar);
	// tenant "shrink" has long JSON name vs short SQL name;
	// tenant "maponly" has a MAPPING PIP with mismatched JSON name length (v3 delta = 0, source_bytes delta != 0);
	// tenant "clean" has matching SQL and JSON names and must not be touched.
	growRaw := `{"cacheable":false,"claim":"g","domain":"d1","name":"s","pipType":"TOKEN","type":"UUID"}`
	growSQLName := "subject.very_long_sql_identity_name_for_grow"
	shrinkRaw := `{"cacheable":false,"claim":"k","domain":"d2","name":"subject.very_long_stale_json_name_for_shrink","pipType":"TOKEN","type":"UUID"}`
	shrinkSQLName := "subject.k"
	mapRaw := `{"domain":"dMap","name":"subject.short_map","pipType":"MAPPING","productMapping":{"R":{"view":["p1"]}}}`
	mapSQLName := "subject.very_long_mapping_sql_name"
	cleanRaw := `{"cacheable":false,"claim":"c","domain":"d3","name":"subject.clean","pipType":"TOKEN","type":"UUID"}`

	// Policy sets for metadata reconciliation:
	// - activeGrow: ACTIVE root with mismatched JSON policySetId, status (DRAFT->ACTIVE), and domain (short->long)
	// - activeShrink: ACTIVE root with SQL domain IS NULL and long stale JSON domain (shrinks v3_policySets and clears to "")
	// - activeNullDom: ACTIVE root with SQL domain IS NULL and JSON "domain": null (normalizes to "" and converges on rerun)
	// - activeSparse: ACTIVE sparse root with omitted policySetId/status/type/domain
	// - draftMismatch: non-ACTIVE root with mismatched JSON status (ACTIVE->DRAFT): updates document & source_bytes only, NOT v3_policySets
	// - corruptSet: non-decodable policy_sets row (policies:1) left untouched
	// - badMetaSet: ACTIVE row with malformed numeric metadata ("domain":123) left untouched
	const (
		psGrowID    = "10000000-0000-4000-8000-000000000001"
		psShrinkID  = "10000000-0000-4000-8000-000000000005"
		psNullDomID = "10000000-0000-4000-8000-000000000006"
		psSparseID  = "10000000-0000-4000-8000-000000000002"
		psDraftID   = "10000000-0000-4000-8000-000000000003"
		psCorruptID = "10000000-0000-4000-8000-000000000004"
		psBadMetaID = "10000000-0000-4000-8000-000000000007"
	)
	psGrowRaw := `{"combiningAlgorithm":"DENY_UNLESS_PERMIT","domain":"d","name":"G","policySetId":"99999999-0000-4000-8000-000000000099","status":"DRAFT","target":"true","type":"DEFAULT"}`
	psShrinkRaw := `{"combiningAlgorithm":"DENY_UNLESS_PERMIT","domain":"very_long_stale_json_domain_to_clear_on_null_sql_domain","name":"Sh","policySetId":"` + psShrinkID + `","status":"ACTIVE","target":"true","type":"DEFAULT"}`
	psNullDomRaw := `{"combiningAlgorithm":"DENY_UNLESS_PERMIT","domain":null,"name":"ND","policySetId":"` + psNullDomID + `","status":"ACTIVE","target":"true","type":"DEFAULT"}`
	psSparseRaw := `{"name":"Sp","target":"true"}`
	psDraftRaw := `{"combiningAlgorithm":"DENY_UNLESS_PERMIT","name":"D","policySetId":"` + psDraftID + `","status":"ACTIVE","target":"true","type":"DEFAULT"}`
	psCorruptRaw := `{"policySetId":"` + psCorruptID + `","policies":1,"status":"DRAFT","type":"DEFAULT"}`
	psBadMetaRaw := `{"combiningAlgorithm":"DENY_UNLESS_PERMIT","domain":123,"name":"BM","policySetId":"` + psBadMetaID + `","status":"ACTIVE","target":"true","type":"DEFAULT"}`

	oldSize := func(tenant, jsonName, domain, raw string) (int64, int64) {
		t.Helper()
		items, _, err := model.BuildTenantV3PIPs(tenant, []model.TenantPIPInput{
			{Name: jsonName, Domain: domain, HasDomain: true, Raw: []byte(raw)},
		}, true)
		if err != nil {
			t.Fatalf("old BuildTenantV3PIPs(%s): %v", tenant, err)
		}
		var b int64
		for _, it := range items {
			b += int64(len(it))
		}
		return b, int64(len(items))
	}
	growOldB, growOldC := oldSize("grow", "s", "d1", growRaw)
	shrinkOldB, shrinkOldC := oldSize("shrink", "subject.very_long_stale_json_name_for_shrink", "d2", shrinkRaw)
	mapOldItems, _, err := model.BuildTenantV3PIPs("maponly", []model.TenantPIPInput{
		{Name: "subject.short_map", Domain: "dMap", HasDomain: true, Raw: []byte(mapRaw)},
	}, true)
	if err != nil || len(mapOldItems) != 1 || !strings.Contains(string(mapOldItems[0]), `"subject.permissions"`) || !strings.Contains(string(mapOldItems[0]), `"p1"`) {
		t.Fatalf("maponly old projection = (%d items, err=%v), want 1 merged subject.permissions item with p1", len(mapOldItems), err)
	}
	mapOldB, mapOldC := int64(len(mapOldItems[0])), int64(len(mapOldItems))
	cleanOldB, cleanOldC := oldSize("clean", "subject.clean", "d3", cleanRaw)

	tidT1, err := model.TenantJSON("t1")
	if err != nil {
		t.Fatalf("TenantJSON: %v", err)
	}
	psGrowOldV3, err := model.ExportPolicySetV3Bytes([]byte(psGrowRaw), tidT1, false)
	if err != nil {
		t.Fatalf("psGrowOldV3: %v", err)
	}
	psShrinkOldV3, err := model.ExportPolicySetV3Bytes([]byte(psShrinkRaw), tidT1, false)
	if err != nil {
		t.Fatalf("psShrinkOldV3: %v", err)
	}
	psNullDomOldV3, err := model.ExportPolicySetV3Bytes([]byte(psNullDomRaw), tidT1, false)
	if err != nil {
		t.Fatalf("psNullDomOldV3: %v", err)
	}
	psSparseOldV3, err := model.ExportPolicySetV3Bytes([]byte(psSparseRaw), tidT1, false)
	if err != nil {
		t.Fatalf("psSparseOldV3: %v", err)
	}
	psOldV3Total := int64(len(psGrowOldV3) + len(psShrinkOldV3) + len(psNullDomOldV3) + len(psSparseOldV3))

	canonLen := func(raw string) int64 {
		c, err := model.Canonical([]byte(raw))
		if err != nil {
			t.Fatalf("Canonical: %v", err)
		}
		return int64(len(c))
	}
	initialSourceBytes := canonLen(growRaw) + canonLen(`{"name":123}`) + canonLen(`123`) +
		canonLen(shrinkRaw) + canonLen(mapRaw) + canonLen(cleanRaw) +
		canonLen(psGrowRaw) + canonLen(psShrinkRaw) + canonLen(psNullDomRaw) + canonLen(psSparseRaw) +
		canonLen(psDraftRaw) + canonLen(psCorruptRaw) + canonLen(psBadMetaRaw)

	conn := pgtest.Connect(t, config)
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO pips (tenant, name, domain, document) VALUES
			('grow', $1, 'd1', $2::jsonb),
			('grow', 'subject.badnum', 'd1', '{"name":123}'::jsonb),
			('grow', 'subject.badscalar', 'd1', '123'::jsonb),
			('shrink', $3, 'd2', $4::jsonb),
			('maponly', $5, 'dMap', $6::jsonb),
			('clean', 'subject.clean', 'd3', $7::jsonb)`,
			[]any{growSQLName, growRaw, shrinkSQLName, shrinkRaw, mapSQLName, mapRaw, cleanRaw}},
		{`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			('t1', $1, 'ACTIVE', 'DEFAULT', 'very_long_sql_domain', $2::jsonb),
			('t1', $3, 'ACTIVE', 'DEFAULT', NULL, $4::jsonb),
			('t1', $5, 'ACTIVE', 'DEFAULT', NULL, $6::jsonb),
			('t1', $7, 'ACTIVE', 'DEFAULT', 'spDom', $8::jsonb),
			('t1', $9, 'DRAFT', 'DEFAULT', NULL, $10::jsonb),
			('t1', $11, 'ACTIVE', 'DEFAULT', NULL, $12::jsonb),
			('t1', $13, 'ACTIVE', 'DEFAULT', NULL, $14::jsonb)`,
			[]any{psGrowID, psGrowRaw, psShrinkID, psShrinkRaw, psNullDomID, psNullDomRaw, psSparseID, psSparseRaw, psDraftID, psDraftRaw, psCorruptID, psCorruptRaw, psBadMetaID, psBadMetaRaw}},
		{`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES
			('grow', 'v3_pips', $1, $2),
			('shrink', 'v3_pips', $3, $4),
			('maponly', 'v3_pips', $5, $6),
			('clean', 'v3_pips', $7, $8)`,
			[]any{growOldB, growOldC, shrinkOldB, shrinkOldC, mapOldB, mapOldC, cleanOldB, cleanOldC}},
		{`UPDATE collection_sizes SET item_bytes = $1, item_count = $2 WHERE form = 'v3_pips'`,
			[]any{growOldB + shrinkOldB + mapOldB + cleanOldB, growOldC + shrinkOldC + mapOldC + cleanOldC}},
		{`UPDATE collection_sizes SET item_bytes = $1, item_count = 4 WHERE form = 'v3_policySets'`,
			[]any{psOldV3Total}},
		{`UPDATE admin_state SET source_bytes = $1, source_elements = 13 WHERE id = 1`,
			[]any{initialSourceBytes}},
		{`UPDATE collection_state SET revision = 0, last_modified = '2026-01-01T00:00:00Z'`, nil},
	} {
		if _, err := conn.Exec(context.Background(), stmt.q, stmt.args...); err != nil {
			t.Fatalf("seed %s: %v", stmt.q, err)
		}
	}

	// Upgrade by running full Migrations() including reconcile_v3_pips_identity.
	fence2 := &pgstart.Fence{}
	if err := pgstart.Run(context.Background(), pgstart.Config{
		Open:             pgstart.OpenWith(config, fence2, nil),
		Fence:            fence2,
		LockKey:          1,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     5 * time.Second,
		Migrations:       Migrations(),
	}); err != nil {
		t.Fatalf("upgrade migrate: %v", err)
	}

	// Verify persisted pips.document->>'name' updated for valid mismatched rows while corrupt rows stay untouched.
	for _, tc := range []struct {
		tenant, name, wantJSONName string
	}{
		{"grow", growSQLName, growSQLName},
		{"shrink", shrinkSQLName, shrinkSQLName},
		{"maponly", mapSQLName, mapSQLName},
		{"clean", "subject.clean", "subject.clean"},
	} {
		var got string
		if err := conn.QueryRow(context.Background(),
			`SELECT document->>'name' FROM pips WHERE tenant = $1 AND name = $2`, tc.tenant, tc.name).Scan(&got); err != nil || got != tc.wantJSONName {
			t.Errorf("pips(%s, %s) document->>'name' = %q (%v), want %q", tc.tenant, tc.name, got, err, tc.wantJSONName)
		}
	}
	var badNumType, badScalarType string
	if err := conn.QueryRow(context.Background(),
		`SELECT jsonb_typeof(document->'name') FROM pips WHERE tenant = 'grow' AND name = 'subject.badnum'`).Scan(&badNumType); err != nil || badNumType != "number" {
		t.Errorf("corrupt subject.badnum was mutated: typeof(name)=%q (%v), want number", badNumType, err)
	}
	if err := conn.QueryRow(context.Background(),
		`SELECT jsonb_typeof(document) FROM pips WHERE tenant = 'grow' AND name = 'subject.badscalar'`).Scan(&badScalarType); err != nil || badScalarType != "number" {
		t.Errorf("corrupt subject.badscalar was mutated: typeof=%q (%v), want number", badScalarType, err)
	}

	// Verify policy_sets.document aligned for valid rows while corrupt policy_sets row stays untouched.
	var psGrowIDOut, psGrowStatusOut, psGrowDomOut, psDraftStatusOut, psCorruptStatusOut string
	if err := conn.QueryRow(context.Background(),
		`SELECT document->>'policySetId', document->>'status', document->>'domain' FROM policy_sets WHERE tenant = 't1' AND id = $1`, psGrowID).Scan(&psGrowIDOut, &psGrowStatusOut, &psGrowDomOut); err != nil ||
		psGrowIDOut != psGrowID || psGrowStatusOut != "ACTIVE" || psGrowDomOut != "very_long_sql_domain" {
		t.Errorf("reconciled psGrow = (%q %q %q, err=%v), want (%q ACTIVE very_long_sql_domain)", psGrowIDOut, psGrowStatusOut, psGrowDomOut, err, psGrowID)
	}
	if err := conn.QueryRow(context.Background(),
		`SELECT document->>'status' FROM policy_sets WHERE tenant = 't1' AND id = $1`, psDraftID).Scan(&psDraftStatusOut); err != nil || psDraftStatusOut != "DRAFT" {
		t.Errorf("reconciled psDraft status = %q (%v), want DRAFT", psDraftStatusOut, err)
	}
	if err := conn.QueryRow(context.Background(),
		`SELECT document->>'status' FROM policy_sets WHERE tenant = 't1' AND id = $1`, psCorruptID).Scan(&psCorruptStatusOut); err != nil || psCorruptStatusOut != "DRAFT" {
		t.Errorf("corrupt policy_sets row was mutated: status=%q (%v), want DRAFT", psCorruptStatusOut, err)
	}
	var psBadMetaDomType string
	if err := conn.QueryRow(context.Background(),
		`SELECT jsonb_typeof(document->'domain') FROM policy_sets WHERE tenant = 't1' AND id = $1`, psBadMetaID).Scan(&psBadMetaDomType); err != nil || psBadMetaDomType != "number" {
		t.Errorf("malformed-metadata policy_sets row was mutated: typeof(domain)=%q (%v), want number", psBadMetaDomType, err)
	}
	var psNullDomHasDomain bool
	if err := conn.QueryRow(context.Background(),
		`SELECT document ? 'domain' FROM policy_sets WHERE tenant = 't1' AND id = $1`, psNullDomID).Scan(&psNullDomHasDomain); err != nil || psNullDomHasDomain {
		t.Errorf("reconciled psNullDom has domain = (%t, err=%v), want (false, nil)", psNullDomHasDomain, err)
	}

	// Verify collection_state advanced for both pips and policySets.
	for _, col := range []string{"pips", "policySets"} {
		var rev int64
		var lastMod time.Time
		if err := conn.QueryRow(context.Background(),
			`SELECT revision, last_modified FROM collection_state WHERE collection = $1`, col).Scan(&rev, &lastMod); err != nil {
			t.Fatalf("read collection_state(%s): %v", col, err)
		}
		if rev != 1 || !lastMod.After(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("collection_state(%s) = (rev=%d, last_modified=%v), want rev=1 and advanced timestamp", col, rev, lastMod)
		}
	}

	newSize := func(tenant, sqlName, domain, raw string) (int64, int64) {
		t.Helper()
		items, _, err := model.BuildTenantV3PIPs(tenant, []model.TenantPIPInput{
			{Name: sqlName, Domain: domain, HasDomain: true, Raw: []byte(raw)},
		}, true)
		if err != nil {
			t.Fatalf("new BuildTenantV3PIPs(%s): %v", tenant, err)
		}
		var b int64
		for _, it := range items {
			b += int64(len(it))
		}
		return b, int64(len(items))
	}
	growNewB, growNewC := newSize("grow", growSQLName, "d1", growRaw)
	shrinkNewB, shrinkNewC := newSize("shrink", shrinkSQLName, "d2", shrinkRaw)
	mapNewB, mapNewC := newSize("maponly", mapSQLName, "dMap", mapRaw)
	if growNewB <= growOldB || shrinkNewB >= shrinkOldB || mapOldC != 1 || mapNewC != 1 || mapOldB <= 0 || mapNewB != mapOldB {
		t.Fatalf("unexpected pip deltas: grow %d->%d, shrink %d->%d, map (%d,%d)->(%d,%d)",
			growOldB, growNewB, shrinkOldB, shrinkNewB, mapOldB, mapOldC, mapNewB, mapNewC)
	}

	for _, tc := range []struct {
		tenant    string
		wantBytes int64
		wantCount int64
	}{
		{"grow", growNewB, growNewC},
		{"shrink", shrinkNewB, shrinkNewC},
		{"maponly", mapNewB, mapNewC},
		{"clean", cleanOldB, cleanOldC},
	} {
		var gotB, gotC int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = $1 AND form = 'v3_pips'`,
			tc.tenant).Scan(&gotB, &gotC); err != nil {
			t.Fatalf("read tenant_collection_sizes(%s): %v", tc.tenant, err)
		}
		if gotB != tc.wantBytes || gotC != tc.wantCount {
			t.Errorf("tenant %s counters = (%d, %d), want (%d, %d)", tc.tenant, gotB, gotC, tc.wantBytes, tc.wantCount)
		}
	}
	var totalB, totalC int64
	if err := conn.QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&totalB, &totalC); err != nil {
		t.Fatalf("read collection_sizes v3_pips: %v", err)
	}
	if totalB != growNewB+shrinkNewB+mapNewB+cleanOldB || totalC != growNewC+shrinkNewC+mapNewC+cleanOldC {
		t.Errorf("collection_sizes v3_pips = (%d, %d), want (%d, %d)",
			totalB, totalC, growNewB+shrinkNewB+mapNewB+cleanOldB, growNewC+shrinkNewC+mapNewC+cleanOldC)
	}

	psGrowNewCanon, _ := model.CanonicalPolicySetWithMetadata([]byte(psGrowRaw), psGrowID, "ACTIVE", "DEFAULT", "very_long_sql_domain", true)
	psShrinkNewCanon, _ := model.CanonicalPolicySetWithMetadata([]byte(psShrinkRaw), psShrinkID, "ACTIVE", "DEFAULT", "", false)
	psNullDomNewCanon, _ := model.CanonicalPolicySetWithMetadata([]byte(psNullDomRaw), psNullDomID, "ACTIVE", "DEFAULT", "", false)
	psSparseNewCanon, _ := model.CanonicalPolicySetWithMetadata([]byte(psSparseRaw), psSparseID, "ACTIVE", "DEFAULT", "spDom", true)
	psDraftNewCanon, _ := model.CanonicalPolicySetWithMetadata([]byte(psDraftRaw), psDraftID, "DRAFT", "DEFAULT", "", false)
	psGrowNewV3, _ := model.ExportPolicySetV3Bytes(psGrowNewCanon, tidT1, false)
	psShrinkNewV3, _ := model.ExportPolicySetV3Bytes(psShrinkNewCanon, tidT1, false)
	psNullDomNewV3, _ := model.ExportPolicySetV3Bytes(psNullDomNewCanon, tidT1, false)
	psSparseNewV3, _ := model.ExportPolicySetV3Bytes(psSparseNewCanon, tidT1, false)
	if len(psGrowNewV3) <= len(psGrowOldV3) || len(psShrinkNewV3) >= len(psShrinkOldV3) {
		t.Fatalf("expected policy_sets growth and shrink: grow %d->%d, shrink %d->%d",
			len(psGrowOldV3), len(psGrowNewV3), len(psShrinkOldV3), len(psShrinkNewV3))
	}
	var psShrinkHasDomain bool
	if err := conn.QueryRow(context.Background(),
		`SELECT document ? 'domain' FROM policy_sets WHERE tenant = 't1' AND id = $1`, psShrinkID).Scan(&psShrinkHasDomain); err != nil || psShrinkHasDomain {
		t.Errorf("reconciled psShrink has domain = (%t, err=%v), want (false, nil)", psShrinkHasDomain, err)
	}
	var psColB, psColC int64
	if err := conn.QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_policySets'`).Scan(&psColB, &psColC); err != nil {
		t.Fatalf("read collection_sizes v3_policySets: %v", err)
	}
	if wantPSB := int64(len(psGrowNewV3) + len(psShrinkNewV3) + len(psNullDomNewV3) + len(psSparseNewV3)); psColB != wantPSB || psColC != 4 {
		t.Errorf("collection_sizes v3_policySets = (%d, %d), want (%d, 4)", psColB, psColC, wantPSB)
	}

	growNewCanon, _ := model.CanonicalPIPWithName([]byte(growRaw), growSQLName)
	shrinkNewCanon, _ := model.CanonicalPIPWithName([]byte(shrinkRaw), shrinkSQLName)
	mapNewCanon, _ := model.CanonicalPIPWithName([]byte(mapRaw), mapSQLName)
	wantSourceBytes := int64(len(growNewCanon)) + canonLen(`{"name":123}`) + canonLen(`123`) +
		int64(len(shrinkNewCanon)) + int64(len(mapNewCanon)) + canonLen(cleanRaw) +
		int64(len(psGrowNewCanon)) + int64(len(psShrinkNewCanon)) + int64(len(psNullDomNewCanon)) +
		int64(len(psSparseNewCanon)) + int64(len(psDraftNewCanon)) + canonLen(psCorruptRaw) + canonLen(psBadMetaRaw)
	var gotSourceBytes int64
	if err := conn.QueryRow(context.Background(), `SELECT source_bytes FROM admin_state WHERE id = 1`).Scan(&gotSourceBytes); err != nil {
		t.Fatalf("read admin_state: %v", err)
	}
	if gotSourceBytes != wantSourceBytes {
		t.Errorf("admin_state.source_bytes = %d, want %d", gotSourceBytes, wantSourceBytes)
	}

	// Re-running the reconciliation migration again changes nothing (including collection_state).
	beforeRerun := state(t, conn)
	db := bun.NewDB(stdlib.OpenDB(*config), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	migrator := migrate.NewMigrator(db, Migrations())
	if err := reconcileV3PIPsIdentity.up(context.Background(), migrator, nil); err != nil {
		t.Fatalf("rerun reconcile_v3_pips_identity: %v", err)
	}
	if afterRerun := state(t, conn); afterRerun != beforeRerun {
		t.Errorf("rerunning reconcile_v3_pips_identity mutated state:\nbefore:\n%s\nafter:\n%s", beforeRerun, afterRerun)
	}

	// Negative control: reconciling ONLY a non-ACTIVE (DRAFT) policy set must NOT advance
	// collection_state for policySets (or pips).
	t.Run("non-ACTIVE policy set reconciliation does not bump collection_state", func(t *testing.T) {
		cfg2 := pgtest.Database(t)
		pre2 := migrate.NewMigrations()
		for _, m := range all[:2] {
			pre2.Add(migrate.Migration{Name: m.name, Up: m.up})
		}
		f := &pgstart.Fence{}
		if err := pgstart.Run(context.Background(), pgstart.Config{
			Open: pgstart.OpenWith(cfg2, f, nil), Fence: f, LockKey: 1,
			MigrationTimeout: 10 * time.Second, TableLockTimeout: 5 * time.Second, LockPoll: 50 * time.Millisecond, CheckTimeout: 5 * time.Second,
			Migrations: pre2,
		}); err != nil {
			t.Fatalf("pre2 migrate: %v", err)
		}
		c2 := pgtest.Connect(t, cfg2)
		const draftOnlyID = "20000000-0000-4000-8000-000000000001"
		if _, err := c2.Exec(context.Background(),
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			 ('t1', $1, 'DRAFT', 'DEFAULT', NULL, '{"policySetId":"`+draftOnlyID+`","name":"D","status":"ACTIVE","type":"DEFAULT","target":"true"}')`,
			draftOnlyID); err != nil {
			t.Fatalf("seed draft-only: %v", err)
		}
		if _, err := c2.Exec(context.Background(),
			`UPDATE collection_state SET revision = 5, last_modified = '2026-01-01T00:00:00Z'`); err != nil {
			t.Fatalf("seed collection_state: %v", err)
		}
		f2 := &pgstart.Fence{}
		if err := pgstart.Run(context.Background(), pgstart.Config{
			Open: pgstart.OpenWith(cfg2, f2, nil), Fence: f2, LockKey: 1,
			MigrationTimeout: 10 * time.Second, TableLockTimeout: 5 * time.Second, LockPoll: 50 * time.Millisecond, CheckTimeout: 5 * time.Second,
			Migrations: Migrations(),
		}); err != nil {
			t.Fatalf("upgrade2 migrate: %v", err)
		}
		var st string
		if err := c2.QueryRow(context.Background(),
			`SELECT document->>'status' FROM policy_sets WHERE tenant = 't1' AND id = $1`, draftOnlyID).Scan(&st); err != nil || st != "DRAFT" {
			t.Errorf("draft-only document status = %q (%v), want DRAFT", st, err)
		}
		for _, col := range []string{"pips", "policySets"} {
			var rev int64
			var lastMod time.Time
			if err := c2.QueryRow(context.Background(),
				`SELECT revision, last_modified FROM collection_state WHERE collection = $1`, col).Scan(&rev, &lastMod); err != nil {
				t.Fatalf("read collection_state(%s): %v", col, err)
			}
			if rev != 5 || !lastMod.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("collection_state(%s) changed on DRAFT-only reconciliation: rev=%d ts=%v", col, rev, lastMod)
			}
		}
	})

	// Negative control: reconciling ONLY a MAPPING PIP whose JSON name differs from its SQL name
	// updates pips.document and admin_state.source_bytes without advancing collection_state,
	// because v3_pips merges MAPPING PIPs into subject.permissions without individual names.
	t.Run("MAPPING-only PIP reconciliation does not bump collection_state", func(t *testing.T) {
		cfg3 := pgtest.Database(t)
		pre3 := migrate.NewMigrations()
		for _, m := range all[:2] {
			pre3.Add(migrate.Migration{Name: m.name, Up: m.up})
		}
		f := &pgstart.Fence{}
		if err := pgstart.Run(context.Background(), pgstart.Config{
			Open: pgstart.OpenWith(cfg3, f, nil), Fence: f, LockKey: 1,
			MigrationTimeout: 10 * time.Second, TableLockTimeout: 5 * time.Second, LockPoll: 50 * time.Millisecond, CheckTimeout: 5 * time.Second,
			Migrations: pre3,
		}); err != nil {
			t.Fatalf("pre3 migrate: %v", err)
		}
		c3 := pgtest.Connect(t, cfg3)
		const (
			mRaw     = `{"domain":"dMap","name":"subject.short_map","pipType":"MAPPING","productMapping":{"R":{"view":["p1"]}}}`
			mSQLName = "subject.very_long_mapping_sql_name"
		)
		mItems, _, err := model.BuildTenantV3PIPs("t1", []model.TenantPIPInput{{
			Name: mSQLName, Domain: "dMap", HasDomain: true, Raw: []byte(mRaw),
		}}, true)
		if err != nil || len(mItems) != 1 {
			t.Fatalf("BuildTenantV3PIPs(map-only) = (%d, %v), want 1 item", len(mItems), err)
		}
		mBytes := int64(len(mItems[0]))
		if _, err := c3.Exec(context.Background(),
			`INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', $1, 'dMap', $2::jsonb)`,
			mSQLName, mRaw); err != nil {
			t.Fatalf("seed map-only pip: %v", err)
		}
		if _, err := c3.Exec(context.Background(),
			`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('t1', 'v3_pips', $1, 1)`,
			mBytes); err != nil {
			t.Fatalf("seed tenant_collection_sizes: %v", err)
		}
		if _, err := c3.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_pips'`,
			mBytes); err != nil {
			t.Fatalf("seed collection_sizes: %v", err)
		}
		if _, err := c3.Exec(context.Background(),
			`UPDATE collection_state SET revision = 7, last_modified = '2026-01-01T00:00:00Z'`); err != nil {
			t.Fatalf("seed collection_state: %v", err)
		}
		f3 := &pgstart.Fence{}
		if err := pgstart.Run(context.Background(), pgstart.Config{
			Open: pgstart.OpenWith(cfg3, f3, nil), Fence: f3, LockKey: 1,
			MigrationTimeout: 10 * time.Second, TableLockTimeout: 5 * time.Second, LockPoll: 50 * time.Millisecond, CheckTimeout: 5 * time.Second,
			Migrations: Migrations(),
		}); err != nil {
			t.Fatalf("upgrade3 migrate: %v", err)
		}
		var docName string
		if err := c3.QueryRow(context.Background(),
			`SELECT document->>'name' FROM pips WHERE tenant = 't1' AND name = $1`, mSQLName).Scan(&docName); err != nil || docName != mSQLName {
			t.Errorf("map-only document name = %q (%v), want %q", docName, err, mSQLName)
		}
		for _, col := range []string{"pips", "policySets"} {
			var rev int64
			var lastMod time.Time
			if err := c3.QueryRow(context.Background(),
				`SELECT revision, last_modified FROM collection_state WHERE collection = $1`, col).Scan(&rev, &lastMod); err != nil {
				t.Fatalf("read collection_state(%s): %v", col, err)
			}
			if rev != 7 || !lastMod.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("collection_state(%s) changed on MAPPING-only reconciliation: rev=%d ts=%v, want rev=7", col, rev, lastMod)
			}
		}
	})

	openPreReconcileDB := func(t *testing.T) (*pgx.ConnConfig, *pgx.Conn) {
		t.Helper()
		cfg := pgtest.Database(t)
		pre := migrate.NewMigrations()
		for _, m := range all[:2] {
			pre.Add(migrate.Migration{Name: m.name, Up: m.up})
		}
		f := &pgstart.Fence{}
		if err := pgstart.Run(context.Background(), pgstart.Config{
			Open: pgstart.OpenWith(cfg, f, nil), Fence: f, LockKey: 1,
			MigrationTimeout: 10 * time.Second, TableLockTimeout: 5 * time.Second, LockPoll: 50 * time.Millisecond, CheckTimeout: 5 * time.Second,
			Migrations: pre,
		}); err != nil {
			t.Fatalf("pre-reconcile migrate: %v", err)
		}
		return cfg, pgtest.Connect(t, cfg)
	}
	runReconcileMigrations := func(t *testing.T, cfg *pgx.ConnConfig) {
		t.Helper()
		f := &pgstart.Fence{}
		if err := pgstart.Run(context.Background(), pgstart.Config{
			Open: pgstart.OpenWith(cfg, f, nil), Fence: f, LockKey: 1,
			MigrationTimeout: 10 * time.Second, TableLockTimeout: 5 * time.Second, LockPoll: 50 * time.Millisecond, CheckTimeout: 5 * time.Second,
			Migrations: Migrations(),
		}); err != nil {
			t.Fatalf("reconcile migrate: %v", err)
		}
	}

	t.Run("omitted pipType defaults to non-MAPPING and advances collection_state", func(t *testing.T) {
		cfg, conn := openPreReconcileDB(t)
		// Same length SQL name vs JSON name so v3 byte delta is 0, isolating check.PipType == nil.
		const (
			genRaw     = `{"domain":"dG","name":"subject.old1","url":"http://x"}`
			genSQLName = "subject.new1"
		)
		genItems, _, err := model.BuildTenantV3PIPs("t1", []model.TenantPIPInput{{
			Name: genSQLName, Domain: "dG", HasDomain: true, Raw: []byte(genRaw),
		}}, true)
		if err != nil || len(genItems) != 1 {
			t.Fatalf("BuildTenantV3PIPs(omitted pipType) = (%d, %v), want 1", len(genItems), err)
		}
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', $1, 'dG', $2::jsonb)`,
			genSQLName, genRaw); err != nil {
			t.Fatalf("seed omitted-pipType pip: %v", err)
		}
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('t1', 'v3_pips', $1, 1)`,
			int64(len(genItems[0]))); err != nil {
			t.Fatalf("seed tenant_collection_sizes: %v", err)
		}
		if _, err := conn.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_pips'`,
			int64(len(genItems[0]))); err != nil {
			t.Fatalf("seed collection_sizes: %v", err)
		}
		if _, err := conn.Exec(context.Background(),
			`UPDATE collection_state SET revision = 9, last_modified = '2026-01-01T00:00:00Z'`); err != nil {
			t.Fatalf("seed collection_state: %v", err)
		}
		runReconcileMigrations(t, cfg)
		var rev int64
		if err := conn.QueryRow(context.Background(),
			`SELECT revision FROM collection_state WHERE collection = 'pips'`).Scan(&rev); err != nil || rev != 10 {
			t.Errorf("collection_state(pips) revision = %d (%v), want 10", rev, err)
		}
	})

	t.Run("malformed MAPPING with stale tenant_collection_sizes clears row and adjusts collection_sizes", func(t *testing.T) {
		cfg, conn := openPreReconcileDB(t)
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', 'subject.empty_sql', 'dE', '{"domain":"dE","name":"subject.empty_old","pipType":"MAPPING","productMapping":"bad"}'::jsonb)`); err != nil {
			t.Fatalf("seed malformed-mapping pip: %v", err)
		}
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('t1', 'v3_pips', 50, 1)`); err != nil {
			t.Fatalf("seed stale tenant_collection_sizes: %v", err)
		}
		if _, err := conn.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = 50, item_count = 1 WHERE form = 'v3_pips'`); err != nil {
			t.Fatalf("seed stale collection_sizes: %v", err)
		}
		if _, err := conn.Exec(context.Background(),
			`UPDATE collection_state SET revision = 11, last_modified = '2026-01-01T00:00:00Z'`); err != nil {
			t.Fatalf("seed collection_state: %v", err)
		}
		runReconcileMigrations(t, cfg)
		var tcsCount int
		if err := conn.QueryRow(context.Background(),
			`SELECT count(*) FROM tenant_collection_sizes WHERE tenant = 't1' AND form = 'v3_pips'`).Scan(&tcsCount); err != nil || tcsCount != 0 {
			t.Errorf("tenant_collection_sizes row count = %d (%v), want 0 (deleted)", tcsCount, err)
		}
		var colBytes, colCount int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&colBytes, &colCount); err != nil || colBytes != 0 || colCount != 0 {
			t.Errorf("collection_sizes(v3_pips) = (%d, %d) (%v), want (0, 0)", colBytes, colCount, err)
		}
		var rev int64
		if err := conn.QueryRow(context.Background(),
			`SELECT revision FROM collection_state WHERE collection = 'pips'`).Scan(&rev); err != nil || rev != 12 {
			t.Errorf("collection_state(pips) revision = %d (%v), want 12 (v3 size changed)", rev, err)
		}
	})

	t.Run("bare suffixed MAPPING reconciles tenant_collection_sizes and collection_sizes to emitted merged size", func(t *testing.T) {
		cfg, conn := openPreReconcileDB(t)
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', 'subject.permissions.empty', 'dE', '{"domain":"dE","name":"subject.permissions.empty","pipType":"MAPPING"}'::jsonb)`); err != nil {
			t.Fatalf("seed bare-mapping pip: %v", err)
		}
		if _, err := conn.Exec(context.Background(),
			`UPDATE collection_state SET revision = 11, last_modified = '2026-01-01T00:00:00Z'`); err != nil {
			t.Fatalf("seed collection_state: %v", err)
		}
		runReconcileMigrations(t, cfg)
		wantBytes := int64(len(`{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"cacheable":true,"tenantId":"t1"}`))
		var tcsBytes, tcsCount int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = 't1' AND form = 'v3_pips'`).Scan(&tcsBytes, &tcsCount); err != nil || tcsBytes != wantBytes || tcsCount != 1 {
			t.Errorf("tenant_collection_sizes(t1, v3_pips) = (%d, %d) (%v), want (%d, 1)", tcsBytes, tcsCount, err, wantBytes)
		}
		var colBytes, colCount int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&colBytes, &colCount); err != nil || colBytes != wantBytes || colCount != 1 {
			t.Errorf("collection_sizes(v3_pips) = (%d, %d) (%v), want (%d, 1)", colBytes, colCount, err, wantBytes)
		}
		var rev int64
		if err := conn.QueryRow(context.Background(),
			`SELECT revision FROM collection_state WHERE collection = 'pips'`).Scan(&rev); err != nil || rev != 12 {
			t.Errorf("collection_state(pips) revision = %d (%v), want 12 (v3 size changed)", rev, err)
		}
	})
}

// The model migration leaves policy_sets and pips empty, and admin_state and
// collection_state with only the rows it inserts (ADR-0108 R8).
func TestMigrations_StartWithAnEmptyModel(t *testing.T) {
	config := pgtest.Database(t)
	fence := &pgstart.Fence{}
	if err := pgstart.Run(context.Background(), pgstart.Config{
		Open:             pgstart.OpenWith(config, fence, nil),
		Fence:            fence,
		LockKey:          1,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     5 * time.Second,
		Migrations:       Migrations(),
	}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	conn := pgtest.Connect(t, config)
	for query, want := range map[string]string{
		`SELECT count(*)::text FROM policy_sets`: "0",
		`SELECT count(*)::text FROM pips`:        "0",
		`SELECT count(*)::text FROM obligations`: "0",
		`SELECT string_agg(id || ':' || snapshot_revision || ':' || source_bytes || ':' || source_elements || ':' || obligations_count || ':' || obligations_bytes, ',') FROM admin_state`: "1:0:0:0:0:0",
		`SELECT string_agg(collection || ':' || revision, ',' ORDER BY collection) FROM collection_state`:                                                                                  "obligations:0,pips:0,policySets:0",
		`SELECT string_agg(form || ':' || item_bytes || ':' || item_count, ',' ORDER BY form) FROM collection_sizes`:                                                                       "v3_obligations:0:0,v3_pips:0:0,v3_policySets:0:0,v4_policySets:0:0",
		`SELECT count(*)::text FROM tenant_collection_sizes`:                                                                                                                               "0",
	} {
		var got string
		if err := conn.QueryRow(context.Background(), query).Scan(&got); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		if got != want {
			t.Errorf("%s = %s, want %s", query, got, want)
		}
	}
}

// ADR-0109 R11: a migration makes its changes in one transaction, so a
// statement that fails leaves nothing of the statements before it.
func TestMigration_LeavesNothingWhenAStatementFails(t *testing.T) {
	config := pgtest.Database(t)
	failing := migration{name: "20260101000001_fails", statements: []string{
		`CREATE TABLE first_statement (id int)`,
		`SELECT 1 / 0`,
	}}
	migrations := migrate.NewMigrations()
	migrations.Add(migrate.Migration{Name: failing.name, Up: failing.up})
	fence := &pgstart.Fence{}
	err := pgstart.Run(context.Background(), pgstart.Config{
		Open:             pgstart.OpenWith(config, fence, nil),
		Fence:            fence,
		LockKey:          1,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     5 * time.Second,
		Migrations:       migrations,
	})
	if err == nil || !strings.Contains(err.Error(), "division by zero") {
		t.Fatalf("migrate = %v, want the error of the second statement", err)
	}
	var exists bool
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT to_regclass('public.first_statement') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatalf("look up the table: %v", err)
	}
	if exists {
		t.Error("the table of the first statement exists, want it rolled back with the failed statement")
	}
}

// Upgrade from the prior three migrations creates the obligations table,
// seeds its collection_state and collection_sizes rows, installs the
// legacy-write barrier trigger, and enforces mixed-version safety while
// allowing the documented SQL maintenance rollback transaction.
func TestMigrations_ObligationsTableAndLegacyWriteBarrier(t *testing.T) {
	ctx := context.Background()
	config := pgtest.Database(t)
	preUpgrade := migrate.NewMigrations()
	for _, m := range all[:3] {
		preUpgrade.Add(migrate.Migration{Name: m.name, Up: m.up})
	}
	fence := &pgstart.Fence{}
	if err := pgstart.Run(ctx, pgstart.Config{
		Open:             pgstart.OpenWith(config, fence, nil),
		Fence:            fence,
		LockKey:          1,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     5 * time.Second,
		Migrations:       preUpgrade,
	}); err != nil {
		t.Fatalf("pre-upgrade migrate: %v", err)
	}

	conn := pgtest.Connect(t, config)
	if _, err := conn.Exec(ctx, `UPDATE admin_state SET source_bytes = 100, source_elements = 2 WHERE id = 1`); err != nil {
		t.Fatalf("seed admin_state: %v", err)
	}

	// Upgrade to the full migration set.
	fence2 := &pgstart.Fence{}
	if err := pgstart.Run(ctx, pgstart.Config{
		Open:             pgstart.OpenWith(config, fence2, nil),
		Fence:            fence2,
		LockKey:          1,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     5 * time.Second,
		Migrations:       Migrations(),
	}); err != nil {
		t.Fatalf("upgrade migrate: %v", err)
	}

	// Rolling upgrade: while obligations_count == 0, legacy writes succeed.
	if _, err := conn.Exec(ctx, `UPDATE admin_state SET source_bytes = 120 WHERE id = 1`); err != nil {
		t.Fatalf("legacy UPDATE with obligations_count = 0 failed: %v", err)
	}

	// Store an obligation row and bump obligations_count/obligations_bytes with authz.obligations_aware = '1'.
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin seed obligations tx: %v", err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('authz.obligations_aware', '1', true)`); err != nil {
		t.Fatalf("set_config: %v", err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO obligations (tenant, domain, document, accounted_bytes) VALUES ('t1', 'billing', '[{"id":"11111111-1111-4111-8111-111111111111"}]'::jsonb, 47)`); err != nil {
		t.Fatalf("insert obligation: %v", err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('t1', 'v3_obligations', 150, 1)`); err != nil {
		t.Fatalf("insert tenant_collection_sizes: %v", err)
	}
	if _, err := tx.Exec(ctx,
		`UPDATE collection_sizes SET item_bytes = 150, item_count = 1 WHERE form = 'v3_obligations'`); err != nil {
		t.Fatalf("update collection_sizes: %v", err)
	}
	if _, err := tx.Exec(ctx,
		`UPDATE admin_state SET source_bytes = 167, obligations_count = 1, obligations_bytes = 47 WHERE id = 1`); err != nil {
		t.Fatalf("update admin_state with obligations_aware: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit seed obligations tx: %v", err)
	}

	// Rerunning the obligations migration leaves populated data intact.
	beforeRerun := state(t, conn)
	db := bun.NewDB(stdlib.OpenDB(*config), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	migrator := migrate.NewMigrator(db, Migrations())
	if err := obligationsTable.up(ctx, migrator, nil); err != nil {
		t.Fatalf("rerun obligationsTable: %v", err)
	}
	if afterRerun := state(t, conn); afterRerun != beforeRerun {
		t.Errorf("rerunning obligationsTable mutated state:\nbefore:\n%s\nafter:\n%s", beforeRerun, afterRerun)
	}

	// Legacy write without authz.obligations_aware must be rejected when OLD.obligations_count > 0.
	if _, err := conn.Exec(ctx, `UPDATE admin_state SET source_bytes = 999 WHERE id = 1`); err == nil ||
		!strings.Contains(err.Error(), "cannot write policy sets or PIPs from a pre-obligations replica while obligations exist") {
		t.Fatalf("legacy UPDATE with obligations_count > 0 = %v, want barrier trigger error", err)
	}
	var gotSourceBytes int64
	if err := conn.QueryRow(ctx, `SELECT source_bytes FROM admin_state WHERE id = 1`).Scan(&gotSourceBytes); err != nil {
		t.Fatalf("read source_bytes after rejected legacy write: %v", err)
	}
	if gotSourceBytes != 167 {
		t.Errorf("source_bytes after rejected legacy write = %d, want 167", gotSourceBytes)
	}

	// Obligations-aware write succeeds when OLD.obligations_count > 0.
	tx2, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin aware tx: %v", err)
	}
	if _, err := tx2.Exec(ctx, `SELECT set_config('authz.obligations_aware', '1', true)`); err != nil {
		t.Fatalf("set_config aware tx: %v", err)
	}
	if _, err := tx2.Exec(ctx, `UPDATE admin_state SET source_bytes = 170 WHERE id = 1`); err != nil {
		t.Fatalf("aware UPDATE failed: %v", err)
	}
	if err := tx2.Commit(ctx); err != nil {
		t.Fatalf("commit aware tx: %v", err)
	}

	// Documented SQL maintenance rollback transaction clears obligations and
	// re-enables legacy writes cleanly.
	tx3, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin rollback maintenance tx: %v", err)
	}
	var sb, se, oc, ob int64
	if err := tx3.QueryRow(ctx,
		`SELECT source_bytes, source_elements, obligations_count, obligations_bytes FROM admin_state WHERE id = 1 FOR UPDATE`).
		Scan(&sb, &se, &oc, &ob); err != nil {
		t.Fatalf("lock admin_state: %v", err)
	}
	if sb != 170 || se != 2 || oc != 1 || ob != 47 {
		t.Fatalf("admin_state before rollback = (%d,%d,%d,%d), want (170,2,1,47)", sb, se, oc, ob)
	}
	if _, err := tx3.Exec(ctx, `SELECT set_config('authz.obligations_aware', '1', true)`); err != nil {
		t.Fatalf("set_config rollback tx: %v", err)
	}
	if _, err := tx3.Exec(ctx, `DELETE FROM obligations`); err != nil {
		t.Fatalf("delete obligations: %v", err)
	}
	if _, err := tx3.Exec(ctx, `DELETE FROM tenant_collection_sizes WHERE form = 'v3_obligations'`); err != nil {
		t.Fatalf("delete tenant_collection_sizes: %v", err)
	}
	if _, err := tx3.Exec(ctx, `UPDATE collection_sizes SET item_bytes = 0, item_count = 0 WHERE form = 'v3_obligations'`); err != nil {
		t.Fatalf("zero collection_sizes: %v", err)
	}
	if _, err := tx3.Exec(ctx,
		`UPDATE admin_state SET source_bytes = GREATEST(0, source_bytes - obligations_bytes), obligations_bytes = 0, obligations_count = 0 WHERE id = 1`); err != nil {
		t.Fatalf("zero admin_state obligations counters: %v", err)
	}
	if err := tx3.Commit(ctx); err != nil {
		t.Fatalf("commit rollback maintenance tx: %v", err)
	}

	// Legacy writes work again and source_bytes reflects the subtracted obligations_bytes.
	if _, err := conn.Exec(ctx, `UPDATE admin_state SET source_bytes = source_bytes + 10 WHERE id = 1`); err != nil {
		t.Fatalf("legacy UPDATE after rollback maintenance failed: %v", err)
	}
	if err := conn.QueryRow(ctx, `SELECT source_bytes, obligations_count, obligations_bytes FROM admin_state WHERE id = 1`).
		Scan(&sb, &oc, &ob); err != nil {
		t.Fatalf("read admin_state after legacy write: %v", err)
	}
	if sb != 133 || oc != 0 || ob != 0 {
		t.Errorf("admin_state after legacy write = (source_bytes=%d, obligations_count=%d, obligations_bytes=%d), want (133, 0, 0)", sb, oc, ob)
	}
}

// ADR-0109 R6: key text columns compare by UTF-8 byte equality (COLLATE "C")
// regardless of the database default collation.
func TestMigrations_KeyColumnsUseByteOrderCollation(t *testing.T) {
	config := pgtest.Database(t)
	fence := &pgstart.Fence{}
	if err := pgstart.Run(context.Background(), pgstart.Config{
		Open:             pgstart.OpenWith(config, fence, nil),
		Fence:            fence,
		LockKey:          1,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     5 * time.Second,
		Migrations:       Migrations(),
	}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	conn := pgtest.Connect(t, config)
	for _, col := range []struct{ table, column string }{
		{"policy_sets", "tenant"},
		{"policy_sets", "domain"},
		{"pips", "tenant"},
		{"pips", "name"},
		{"pips", "domain"},
		{"obligations", "tenant"},
		{"obligations", "domain"},
		{"collection_state", "collection"},
		{"collection_sizes", "form"},
		{"tenant_collection_sizes", "tenant"},
		{"tenant_collection_sizes", "form"},
	} {
		var got string
		err := conn.QueryRow(context.Background(), `SELECT coalesce(collation_name, '')
			FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2`,
			col.table, col.column).Scan(&got)
		if err != nil {
			t.Fatalf("read collation of %s.%s: %v", col.table, col.column, err)
		}
		if got != "C" {
			t.Errorf("collation of %s.%s = %q, want %q", col.table, col.column, got, "C")
		}
	}
}

// cancelAfterErrContext cancels after remaining Err() checks made by
// authz-policy-admin code (ignoring background database/sql Rows.awaitDone and
// driver Err() calls) so Go-loop cancellation is deterministic and flake-free.
type cancelAfterErrContext struct {
	context.Context
	remaining atomic.Int32
}

func newCancelAfterErrContext(n int32) *cancelAfterErrContext {
	c := &cancelAfterErrContext{Context: context.Background()}
	c.remaining.Store(n)
	return c
}

func (c *cancelAfterErrContext) Err() error {
	if pc, _, _, ok := runtime.Caller(1); ok {
		if fn := runtime.FuncForPC(pc); fn != nil && !strings.HasPrefix(fn.Name(), "authz-agent/components/authz-policy-admin/") {
			return nil
		}
	}
	if c.remaining.Add(-1) < 0 {
		return context.Canceled
	}
	return nil
}

func openExecModeDB(t *testing.T, config *pgx.ConnConfig) *sql.DB {
	t.Helper()
	execCfg := config.Copy()
	execCfg.DefaultQueryExecMode = pgx.QueryExecModeExec
	db := stdlib.OpenDB(*execCfg)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestMigrations_CooperativeGoLoopCancellation(t *testing.T) {
	t.Run("reconcilePolicySetIdentities stops in affected loop with zero post-SELECT SQL", func(t *testing.T) {
		config := pgtest.Database(t)
		runMigrationsSet(t, config, all)

		db := openExecModeDB(t, config)
		tx, err := db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		defer func() { _ = tx.Rollback() }()

		// Seed 6 rows matching the SQL filter (object with non-string policySetId)
		// that fail json.Unmarshal(&model.PolicySet) and therefore execute zero UPDATEs.
		for i := range 6 {
			id := fmt.Sprintf("11111111-1111-4111-8111-1111111111%02d", i)
			if _, err := tx.ExecContext(context.Background(),
				`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', $1, 'ACTIVE', 'POLICY_SET', 'd1', '{"policySetId": 123}'::jsonb)`,
				id); err != nil {
				t.Fatalf("seed policy_set %d: %v", i, err)
			}
		}

		// Cancel on row 1 of rows.Next() (check #1) and assert no further ctx.Err() check ran.
		scanCtx := newCancelAfterErrContext(0)
		_, _, err = reconcilePolicySetIdentities(scanCtx, tx)
		if err != context.Canceled {
			t.Errorf("reconcilePolicySetIdentities(rows.Next cancel) = %v, want bare context.Canceled", err)
		}
		if got := scanCtx.remaining.Load(); got != -1 {
			t.Errorf("reconcilePolicySetIdentities(rows.Next cancel) remaining = %d, want -1", got)
		}

		// Cancel at 6 (all rows.Next() checks) + 2 (iteration 3 of affected loop).
		affectedCtx := newCancelAfterErrContext(8)
		_, _, err = reconcilePolicySetIdentities(affectedCtx, tx)
		if err != context.Canceled {
			t.Errorf("reconcilePolicySetIdentities(affected loop cancel) = %v, want bare context.Canceled", err)
		}
		if got := affectedCtx.remaining.Load(); got != -1 {
			t.Errorf("reconcilePolicySetIdentities(affected loop cancel) remaining = %d, want -1", got)
		}
	})

	t.Run("v4PolicySetsSizeTx stops mid-scan loop before post-loop SQL", func(t *testing.T) {
		config := pgtest.Database(t)
		runMigrationsSet(t, config, all)

		bunDB := bun.NewDB(openExecModeDB(t, config), pgdialect.New())
		tx, err := bunDB.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := tx.Tx.ExecContext(context.Background(), `DELETE FROM collection_sizes WHERE form = 'v4_policySets'`); err != nil {
			t.Fatalf("delete v4_policySets size row: %v", err)
		}
		for i := range 6 {
			id := fmt.Sprintf("22222222-2222-4222-8222-2222222222%02d", i)
			if _, err := tx.Tx.ExecContext(context.Background(),
				`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', $1, 'ACTIVE', 'POLICY_SET', 'd1', '{"policySetId": 123}'::jsonb)`,
				id); err != nil {
				t.Fatalf("seed active policy_set %d: %v", i, err)
			}
		}

		// Under QueryExecModeExec (0 driver Err() checks), remaining=2 cancels on row 3 of rows.Next().
		err = v4PolicySetsSizeTx(newCancelAfterErrContext(2), tx)
		if err != context.Canceled {
			t.Errorf("v4PolicySetsSizeTx(mid-scan cancel) = %v, want bare context.Canceled", err)
		}
	})

	t.Run("reconcileParityPolicySetsSizes stops mid-scan loop before post-loop SQL", func(t *testing.T) {
		config := pgtest.Database(t)
		runMigrationsSet(t, config, all)

		db := openExecModeDB(t, config)
		tx, err := db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		defer func() { _ = tx.Rollback() }()

		for i := range 6 {
			id := fmt.Sprintf("33333333-3333-4333-8333-3333333333%02d", i)
			if _, err := tx.ExecContext(context.Background(),
				`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', $1, 'ACTIVE', 'POLICY_SET', 'd1', '{"policySetId": 123}'::jsonb)`,
				id); err != nil {
				t.Fatalf("seed active policy_set %d: %v", i, err)
			}
		}

		_, err = reconcileParityPolicySetsSizes(newCancelAfterErrContext(2), tx)
		if err != context.Canceled {
			t.Errorf("reconcileParityPolicySetsSizes(mid-scan cancel) = %v, want bare context.Canceled", err)
		}
	})
	t.Run("reconcilePIPIdentities stops in Go loop with zero post-SELECT SQL", func(t *testing.T) {
		config := pgtest.Database(t)
		pre := migrate.NewMigrations()
		for _, m := range all[:2] {
			pre.Add(migrate.Migration{Name: m.name, Up: m.up})
		}
		fence := &pgstart.Fence{}
		if err := pgstart.Run(context.Background(), pgstart.Config{
			Open:             pgstart.OpenWith(config, fence, nil),
			Fence:            fence,
			LockKey:          1,
			MigrationTimeout: 10 * time.Second,
			TableLockTimeout: 5 * time.Second,
			LockPoll:         50 * time.Millisecond,
			CheckTimeout:     5 * time.Second,
			Migrations:       pre,
		}); err != nil {
			t.Fatalf("pre migrate: %v", err)
		}

		// Seed one row with non-string "name": 123 (matches SQL filter
		// jsonb_typeof(document->'name') <> 'string' so the tenant is selected,
		// while Go json.Unmarshal skips it with zero UPDATEs) plus multiple
		// already-matching rows and matching tenant_collection_sizes so zero
		// SQL runs after pipRows.Close().
		conn := pgtest.Connect(t, config)
		var expectedInputs []model.TenantPIPInput
		for i := range 6 {
			name := fmt.Sprintf("subject.good%d", i)
			raw := fmt.Sprintf(`{"cacheable":false,"claim":"c","domain":"d1","name":%q,"pipType":"TOKEN","type":"UUID"}`, name)
			expectedInputs = append(expectedInputs, model.TenantPIPInput{
				Name: name, Domain: "d1", HasDomain: true, Raw: []byte(raw),
			})
			if _, err := conn.Exec(context.Background(),
				`INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', $1, 'd1', $2::jsonb)`, name, raw); err != nil {
				t.Fatalf("seed good pip %d: %v", i, err)
			}
		}
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', 'subject.badnum', 'd1', '{"name":123}'::jsonb)`); err != nil {
			t.Fatalf("seed non-string name pip: %v", err)
		}
		items, _, err := model.BuildTenantV3PIPs("t1", expectedInputs, true)
		if err != nil {
			t.Fatalf("BuildTenantV3PIPs: %v", err)
		}
		var wantBytes int64
		for _, it := range items {
			wantBytes += int64(len(it))
		}
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('t1', 'v3_pips', $1, $2)`,
			wantBytes, int64(len(items))); err != nil {
			t.Fatalf("seed tenant_collection_sizes: %v", err)
		}

		db := openExecModeDB(t, config)
		tx, err := db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		defer func() { _ = tx.Rollback() }()

		// Under QueryExecModeExec (0 driver Err() checks):
		// #1 tenantRows.Next(), #2 for _, tenant, #3-#9 pipRows.Next(),
		// #10-#16 inputs loop, #17 BuildTenantV3PIPsContext.
		for _, stage := range []struct {
			name      string
			remaining int32
		}{
			{"tenantRows.Next", 0},
			{"tenant loop", 1},
			{"pipRows.Next", 2},
			{"inputs loop", 12},
		} {
			stageCtx := newCancelAfterErrContext(stage.remaining)
			_, _, err = reconcilePIPIdentities(stageCtx, tx)
			if err != context.Canceled {
				t.Errorf("reconcilePIPIdentities(%s cancel) = %v, want bare context.Canceled", stage.name, err)
			}
			if got := stageCtx.remaining.Load(); got != -1 {
				t.Errorf("reconcilePIPIdentities(%s cancel) remaining = %d, want -1", stage.name, got)
			}
		}

		_, _, err = reconcilePIPIdentities(newCancelAfterErrContext(16), tx)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "sizing v3 PIPs") {
			t.Errorf("reconcilePIPIdentities(projection cancel) = %v, want wrapped sizing v3 PIPs context.Canceled", err)
		}
	})

	t.Run("reconcileParityV3PIPsSizes stops independently at tenant scan, tenant loop, PIP scan, and projection", func(t *testing.T) {
		t.Run("tenant scan and tenant iteration loops on zero-PIP tenants", func(t *testing.T) {
			config := pgtest.Database(t)
			runMigrationsSet(t, config, all)

			db := openExecModeDB(t, config)
			tx, err := db.BeginTx(context.Background(), nil)
			if err != nil {
				t.Fatalf("BeginTx: %v", err)
			}
			defer func() { _ = tx.Rollback() }()

			// Seed 2 zero-PIP tenants (only in tenant_collection_sizes, 0 rows in pips):
			// under QueryExecModeExec (0 driver Err() checks), check #1-#2 are
			// tenantRows.Next(), check #3 is for _, tenant (t1), and check #4 is
			// t1's wrapped BuildTenantV3PIPsContext.
			for _, tenant := range []string{"t1", "t2"} {
				if _, err := tx.ExecContext(context.Background(),
					`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ($1, 'v3_pips', 10, 1)`,
					tenant); err != nil {
					t.Fatalf("seed tenant_collection_sizes %s: %v", tenant, err)
				}
			}

			// Cancel at check #2 (2nd tenantRows.Next() row): asserting remaining == -1
			// ensures tenantRows.Next() returned immediately rather than continuing into for _, tenant.
			tenantScanCtx := newCancelAfterErrContext(1)
			if _, err := reconcileParityV3PIPsSizes(tenantScanCtx, tx); err != context.Canceled {
				t.Errorf("reconcileParityV3PIPsSizes(tenant scan cancel) = %v, want bare context.Canceled", err)
			}
			if got := tenantScanCtx.remaining.Load(); got != -1 {
				t.Errorf("reconcileParityV3PIPsSizes(tenant scan cancel) remaining = %d, want -1", got)
			}

			// Cancel at check #3 (for _, tenant iteration 1): removing tenant-loop
			// check moves check #3 into t1's wrapped BuildTenantV3PIPsContext.
			tenantLoopCtx := newCancelAfterErrContext(2)
			if _, err := reconcileParityV3PIPsSizes(tenantLoopCtx, tx); err != context.Canceled {
				t.Errorf("reconcileParityV3PIPsSizes(tenant loop cancel) = %v, want bare context.Canceled", err)
			}
			if got := tenantLoopCtx.remaining.Load(); got != -1 {
				t.Errorf("reconcileParityV3PIPsSizes(tenant loop cancel) remaining = %d, want -1", got)
			}
		})

		t.Run("PIP scan loop and BuildTenantV3PIPsContext projection on 1-tenant 3-PIP seed", func(t *testing.T) {
			config := pgtest.Database(t)
			runMigrationsSet(t, config, all)

			db := openExecModeDB(t, config)
			tx, err := db.BeginTx(context.Background(), nil)
			if err != nil {
				t.Fatalf("BeginTx: %v", err)
			}
			defer func() { _ = tx.Rollback() }()

			for i := range 3 {
				name := fmt.Sprintf("subject.p%d", i)
				raw := fmt.Sprintf(`{"cacheable":false,"claim":"c","domain":"d1","name":%q,"pipType":"TOKEN","type":"UUID"}`, name)
				if _, err := tx.ExecContext(context.Background(),
					`INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', $1, 'd1', $2::jsonb)`, name, raw); err != nil {
					t.Fatalf("seed pip %d: %v", i, err)
				}
			}

			// Under QueryExecModeExec (0 driver Err() checks):
			// #1 tenantRows.Next(), #2 for _, tenant, #3-#5 pipRows.Next(),
			// #6 BuildTenantV3PIPsContext (wrapped "sizing v3 PIPs").
			if _, err := reconcileParityV3PIPsSizes(newCancelAfterErrContext(4), tx); err != context.Canceled {
				t.Errorf("reconcileParityV3PIPsSizes(PIP scan cancel) = %v, want bare context.Canceled", err)
			}
			_, err = reconcileParityV3PIPsSizes(newCancelAfterErrContext(5), tx)
			if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "sizing v3 PIPs") {
				t.Errorf("reconcileParityV3PIPsSizes(projection cancel) = %v, want wrapped sizing v3 PIPs context.Canceled", err)
			}
		})
	})
}

// state renders the columns, constraints, and indexes of the public schema
// and the rows of the tables of the stub store.
func state(t *testing.T, conn *pgx.Conn) string {
	t.Helper()
	var b strings.Builder
	for _, q := range []string{
		`SELECT table_name, column_name, data_type, is_nullable, column_default, coalesce(collation_name, '')
		 FROM information_schema.columns WHERE table_schema = 'public' ORDER BY 1, 2`,
		`SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid)
		 FROM pg_constraint WHERE connamespace = 'public'::regnamespace ORDER BY 1, 2`,
		`SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'public' ORDER BY 1`,
		`SELECT tgname, pg_get_triggerdef(oid)
		 FROM pg_trigger WHERE NOT tgisinternal AND tgrelid = 'admin_state'::regclass ORDER BY 1`,
		`SELECT kind, domain, encode(body, 'hex') FROM stub_domain_documents ORDER BY 1, 2`,
		`SELECT id, revision FROM stub_state ORDER BY 1`,
		`SELECT tenant, id::text, status, type, domain, document::text FROM policy_sets ORDER BY 1, 2`,
		`SELECT tenant, name, domain, document::text FROM pips ORDER BY 1, 2`,
		`SELECT tenant, domain, accounted_bytes, document::text FROM obligations ORDER BY tenant COLLATE "C", domain COLLATE "C"`,
		`SELECT to_jsonb(admin_state)::text FROM admin_state ORDER BY id`,
		`SELECT collection, revision, last_modified::text FROM collection_state ORDER BY 1`,
		`SELECT form, item_bytes, item_count FROM collection_sizes ORDER BY 1`,
		`SELECT tenant, form, item_bytes, item_count FROM tenant_collection_sizes ORDER BY 1, 2`,
	} {
		rows, err := conn.Query(context.Background(), q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		for rows.Next() {
			values, err := rows.Values()
			if err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			fmt.Fprintln(&b, values...)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		b.WriteString("\n")
	}
	return b.String()
}
