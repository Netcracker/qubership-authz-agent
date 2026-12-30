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
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun/migrate"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgstart"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/roleform"
)

const wantParityBarrierErr = "cannot update distributed collection sizes from a pre-parity replica after migration 20261228000001_reconcile_parity_collection_sizes"

func TestMigration_ReconcileParityCollectionSizesStatementsEmpty(t *testing.T) {
	if len(reconcileParityCollectionSizes.statements) != 0 {
		t.Errorf("reconcileParityCollectionSizes.statements has %d entries, want 0 (all DDL must run inside fn after admin_state FOR UPDATE)",
			len(reconcileParityCollectionSizes.statements))
	}
	if reconcileParityCollectionSizes.fn == nil {
		t.Fatalf("reconcileParityCollectionSizes.fn is nil")
	}
}

func TestMigration_ReconcileParityCollectionSizesUpgradeBarrierAndRollback(t *testing.T) {
	preParity := all[:5]

	config := pgtest.Database(t)
	runMigrationsSet(t, config, preParity)
	conn := pgtest.Connect(t, config)

	const (
		corruptID = "00000000-0000-4000-8000-000000000001"
		sparseID  = "11111111-1111-4111-8111-111111111111"
		nestedID  = "22222222-2222-4222-8222-222222222222"
		childID   = "33333333-3333-4333-8333-333333333333"
		m2mID     = "44444444-4444-4444-8444-444444444444"
		projM2MID = "66666666-6666-4666-8666-666666666666"
		draftID   = "55555555-5555-4555-8555-555555555555"
	)

	corruptDoc := `{"policySetId":"` + corruptID + `","policies":1}`
	sparseDoc := `{"policySetId":"` + sparseID + `","name":"Sparse","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`
	nestedDoc := `{"policySetId":"` + nestedID + `","name":"Parent","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policySets":[{"policySetId":"` + childID + `","name":"Child","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}]}`
	// subject.serviceAccount IS NULL fails roleform.ToRoleForm with ErrNoRoleForm, exercising the v4 fallback.
	m2mDoc := `{"policySetId":"` + m2mID + `","name":"NoRoleForm","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"subject.serviceAccount IS NULL"}`
	// subject.isM2M == true rewrites to role form with a different byte length than v4, separating v3_policySets from v4_policySets.
	projM2MDoc := `{"policySetId":"` + projM2MID + `","name":"RoleFormM2M","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"subject.isM2M == true"}`
	draftDoc := `{"policySetId":"` + draftID + `","name":"Draft","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`

	lonePIPDoc := `{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","domain":"billing","cacheable":false}`
	suffixedPIPDoc := `{"name":"subject.permissions.m","pipType":"MAPPING","type":"UUID","domain":"billing","customMapping":{"subject.roles":{"ADMIN":["p1"]}},"cacheable":true}`

	// Seed pre-parity DB with obligations (obligations_count > 0), two PIP tenants,
	// ACTIVE domainless/nested/non-projectable/corrupt policy sets, and stale counters.
	tx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin seed tx: %v", err)
	}
	for _, stmt := range []string{
		`SELECT set_config('authz.obligations_aware', '1', true)`,
		`SELECT set_config('authz.v4_policysets_aware', '1', true)`,
		`INSERT INTO obligations (tenant, domain, document, accounted_bytes) VALUES ('t1', 'billing', '[]'::jsonb, 2)`,
		`UPDATE admin_state SET snapshot_revision = 10, obligations_count = 1, obligations_bytes = 2 WHERE id = 1`,
		`INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', 'subject.permissions', 'billing', '` + lonePIPDoc + `'::jsonb)`,
		`INSERT INTO pips (tenant, name, domain, document) VALUES ('t2', 'subject.permissions.m', 'billing', '` + suffixedPIPDoc + `'::jsonb)`,
		`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('t1', 'v3_pips', 0, 0), ('t2', 'v3_pips', 5, 1), ('ghost', 'v3_pips', 99, 1)`,
		`UPDATE collection_sizes SET item_bytes = 104, item_count = 2 WHERE form = 'v3_pips'`,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', '` + corruptID + `', 'ACTIVE', 'DEFAULT', NULL, '` + corruptDoc + `'::jsonb)`,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', '` + sparseID + `', 'ACTIVE', 'DEFAULT', NULL, '` + sparseDoc + `'::jsonb)`,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', '` + nestedID + `', 'ACTIVE', 'DEFAULT', NULL, '` + nestedDoc + `'::jsonb)`,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', '` + m2mID + `', 'ACTIVE', 'DEFAULT', NULL, '` + m2mDoc + `'::jsonb)`,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', '` + projM2MID + `', 'ACTIVE', 'DEFAULT', NULL, '` + projM2MDoc + `'::jsonb)`,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', '` + draftID + `', 'DRAFT', 'DEFAULT', NULL, '` + draftDoc + `'::jsonb)`,
		`UPDATE collection_sizes SET item_bytes = 999, item_count = 9 WHERE form = 'v3_policySets'`,
		`UPDATE collection_sizes SET item_bytes = 888, item_count = 8 WHERE form = 'v4_policySets'`,
		`UPDATE collection_state SET revision = 2, last_modified = '2026-01-01T00:00:00Z' WHERE collection IN ('pips', 'policySets')`,
	} {
		if _, err := tx.Exec(context.Background(), stmt); err != nil {
			_ = tx.Rollback(context.Background())
			t.Fatalf("seed %s: %v", stmt, err)
		}
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("commit seed: %v", err)
	}

	// Run migrations through 20261228000001_reconcile_parity_collection_sizes to
	// isolate its barrier, forced-replay, and rollback checks from later barriers.
	throughParity := all[:6]
	runMigrationsSet(t, config, throughParity)

	// Compute expected exact counters.
	t1Items, _, err := model.BuildTenantV3PIPs("t1", []model.TenantPIPInput{
		{Name: "subject.permissions", Domain: "billing", HasDomain: true, Raw: []byte(lonePIPDoc)},
	}, true)
	if err != nil {
		t.Fatalf("BuildTenantV3PIPs(t1): %v", err)
	}
	t2Items, _, err := model.BuildTenantV3PIPs("t2", []model.TenantPIPInput{
		{Name: "subject.permissions.m", Domain: "billing", HasDomain: true, Raw: []byte(suffixedPIPDoc)},
	}, true)
	if err != nil {
		t.Fatalf("BuildTenantV3PIPs(t2): %v", err)
	}
	wantT1Bytes := int64(len(t1Items[0]))
	wantT2Bytes := int64(len(t2Items[0]))

	tidT1, _ := model.TenantJSON("t1")
	var wantV3PSBytes, wantV4PSBytes int64
	for _, pair := range []struct {
		id         string
		raw        string
		noRoleForm bool
	}{
		{sparseID, sparseDoc, false},
		{nestedID, nestedDoc, false},
		{m2mID, m2mDoc, true},
		{projM2MID, projM2MDoc, false},
	} {
		canon, err := model.CanonicalPolicySetWithMetadata([]byte(pair.raw), pair.id, "ACTIVE", "DEFAULT", "", false)
		if err != nil {
			t.Fatalf("canon %s: %v", pair.id, err)
		}
		v4b, err := model.ExportPolicySetV4Bytes(canon, tidT1)
		if err != nil {
			t.Fatalf("v4 %s: %v", pair.id, err)
		}
		wantV4PSBytes += int64(len(v4b))
		v3b, err := model.ExportPolicySetV3Bytes(canon, tidT1, false)
		if pair.noRoleForm {
			if !errors.Is(err, roleform.ErrNoRoleForm) {
				t.Fatalf("ExportPolicySetV3Bytes(%s) = %v, want roleform.ErrNoRoleForm", pair.id, err)
			}
			wantV3PSBytes += int64(len(v4b))
			continue
		}
		if err != nil {
			t.Fatalf("v3 %s: %v", pair.id, err)
		}
		wantV3PSBytes += int64(len(v3b))
	}

	// Verify exact tenant_collection_sizes (including deleted ghost tenant) and collection_sizes.
	for _, tc := range []struct {
		tenant    string
		wantBytes int64
		wantCount int64
	}{
		{"t1", wantT1Bytes, 1},
		{"t2", wantT2Bytes, 1},
	} {
		var gotB, gotC int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = $1 AND form = 'v3_pips'`,
			tc.tenant).Scan(&gotB, &gotC); err != nil || gotB != tc.wantBytes || gotC != tc.wantCount {
			t.Errorf("tenant_collection_sizes(%s) = (%d, %d, %v), want (%d, %d, nil)", tc.tenant, gotB, gotC, err, tc.wantBytes, tc.wantCount)
		}
	}
	var ghostCount int
	if err := conn.QueryRow(context.Background(),
		`SELECT count(*) FROM tenant_collection_sizes WHERE tenant = 'ghost' AND form = 'v3_pips'`).Scan(&ghostCount); err != nil || ghostCount != 0 {
		t.Errorf("ghost tenant_collection_sizes count = (%d, %v), want (0, nil)", ghostCount, err)
	}

	if wantV3PSBytes == wantV4PSBytes {
		t.Fatalf("expected distinct v3 and v4 byte totals with projectable M2M set, got both %d", wantV3PSBytes)
	}
	for _, tc := range []struct {
		form      string
		wantBytes int64
		wantCount int64
	}{
		{"v3_pips", wantT1Bytes + wantT2Bytes, 2},
		{"v3_policySets", wantV3PSBytes, 4},
		{"v4_policySets", wantV4PSBytes, 4},
	} {
		var gotB, gotC int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = $1`, tc.form).Scan(&gotB, &gotC); err != nil || gotB != tc.wantBytes || gotC != tc.wantCount {
			t.Errorf("collection_sizes(%s) = (%d, %d, %v), want (%d, %d, nil)", tc.form, gotB, gotC, err, tc.wantBytes, tc.wantCount)
		}
	}

	// Verify snapshot_revision incremented AT MOST ONCE (10 -> 11) even though both pips and policySets changed.
	var snapRev int64
	var reconciled bool
	if err := conn.QueryRow(context.Background(),
		`SELECT snapshot_revision, parity_sizes_reconciled FROM admin_state WHERE id = 1`).Scan(&snapRev, &reconciled); err != nil || snapRev != 11 || !reconciled {
		t.Errorf("admin_state = (snapshot_revision=%d, parity_sizes_reconciled=%t, err=%v), want (11, true, nil)", snapRev, reconciled, err)
	}
	for _, col := range []string{"pips", "policySets"} {
		var rev int64
		var lastMod time.Time
		if err := conn.QueryRow(context.Background(),
			`SELECT revision, last_modified FROM collection_state WHERE collection = $1`, col).Scan(&rev, &lastMod); err != nil || rev != 3 || !lastMod.After(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("collection_state(%s) = (rev=%d, last_modified=%v, err=%v), want rev=3 and advanced timestamp", col, rev, lastMod, err)
		}
	}

	// Verify fail-closed barrier blocks unaware updates on v3_pips, v3_policySets, v4_policySets
	// (simulating a pre-parity Stage-5/6 replica that sets authz.v4_policysets_aware = '1'
	// without authz.parity_sizes_aware = '1'), while leaving v3_obligations and
	// obligations-aware admin_state updates allowed.
	for _, form := range []string{"v3_pips", "v3_policySets", "v4_policySets"} {
		preTx, err := conn.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin pre-parity tx (%s): %v", form, err)
		}
		if _, err := preTx.Exec(context.Background(), `SELECT set_config('authz.v4_policysets_aware', '1', true)`); err != nil {
			_ = preTx.Rollback(context.Background())
			t.Fatalf("set v4_policysets_aware (%s): %v", form, err)
		}
		_, err = preTx.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = item_bytes WHERE form = $1`, form)
		_ = preTx.Rollback(context.Background())
		if err == nil || !strings.Contains(err.Error(), wantParityBarrierErr) {
			t.Errorf("unaware update on %s err = %v, want %q", form, err, wantParityBarrierErr)
		}
	}
	if _, err := conn.Exec(context.Background(),
		`UPDATE collection_sizes SET item_bytes = item_bytes WHERE form = 'v3_obligations'`); err != nil {
		t.Errorf("unaware update on v3_obligations failed: %v", err)
	}
	adminOnlyTx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin adminOnlyTx: %v", err)
	}
	if _, err := adminOnlyTx.Exec(context.Background(), `SELECT set_config('authz.obligations_aware', '1', true)`); err != nil {
		t.Fatalf("set obligations_aware: %v", err)
	}
	if _, err := adminOnlyTx.Exec(context.Background(), `UPDATE admin_state SET source_bytes = source_bytes WHERE id = 1`); err != nil {
		t.Errorf("admin_state update without parity_sizes_aware failed: %v", err)
	}
	_ = adminOnlyTx.Rollback(context.Background())

	// Forced replay after deleting bun_migrations row must be a no-op (parity_sizes_reconciled is already true).
	if _, err := conn.Exec(context.Background(),
		`DELETE FROM bun_migrations WHERE name = '20261228000001_reconcile_parity_collection_sizes'`); err != nil {
		t.Fatalf("delete bun_migrations row: %v", err)
	}
	beforeReplay := state(t, conn)
	runMigrationsSet(t, config, throughParity)
	if afterReplay := state(t, conn); afterReplay != beforeReplay {
		t.Errorf("forced replay altered state:\nbefore:\n%s\nafter:\n%s", beforeReplay, afterReplay)
	}

	// Documented rollback teardown (with authz.obligations_aware = '1' because obligations_count > 0)
	// removes the barrier and allows re-upgrade to reconcile again cleanly.
	rbTx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin rollback tx: %v", err)
	}
	for _, stmt := range []string{
		`SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`,
		`SELECT set_config('authz.obligations_aware', '1', true)`,
		`DROP TRIGGER IF EXISTS reject_pre_parity_sizes_write ON collection_sizes`,
		`DROP FUNCTION IF EXISTS reject_pre_parity_sizes_write()`,
		`UPDATE admin_state SET parity_sizes_reconciled = false WHERE id = 1`,
		`DELETE FROM bun_migrations WHERE name = '20261228000001_reconcile_parity_collection_sizes'`,
	} {
		if _, err := rbTx.Exec(context.Background(), stmt); err != nil {
			_ = rbTx.Rollback(context.Background())
			t.Fatalf("rollback %s: %v", stmt, err)
		}
	}
	if err := rbTx.Commit(context.Background()); err != nil {
		t.Fatalf("commit rollback: %v", err)
	}

	// Simulated stale pre-parity update succeeds after teardown, then re-upgrade restores exact counters and barrier.
	if _, err := conn.Exec(context.Background(),
		`UPDATE collection_sizes SET item_bytes = 7, item_count = 1 WHERE form = 'v3_pips'`); err != nil {
		t.Fatalf("post-rollback update v3_pips failed: %v", err)
	}
	runMigrationsSet(t, config, throughParity)

	var gotB, gotC int64
	if err := conn.QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&gotB, &gotC); err != nil || gotB != wantT1Bytes+wantT2Bytes || gotC != 2 {
		t.Errorf("post re-upgrade v3_pips = (%d, %d, %v), want (%d, 2, nil)", gotB, gotC, err, wantT1Bytes+wantT2Bytes)
	}
	if _, err := conn.Exec(context.Background(),
		`UPDATE collection_sizes SET item_bytes = item_bytes WHERE form = 'v3_pips'`); err == nil || !strings.Contains(err.Error(), wantParityBarrierErr) {
		t.Errorf("restored barrier on v3_pips err = %v, want %q", err, wantParityBarrierErr)
	}
}

func TestMigration_ReconcileParityCollectionSizesRejectsOversizedActiveExpr(t *testing.T) {
	preParity := all[:5]
	overExpr := "resource.x == '" + strings.Repeat("a", model.MaxExprCharsForSizing-15) + "'"
	exactExpr := "resource.x == '" + strings.Repeat("b", model.MaxExprCharsForSizing-16) + "'"

	const (
		activeRootID   = "11111111-1111-4111-8111-111111111101"
		activeNestedID = "11111111-1111-4111-8111-111111111102"
		childID        = "11111111-1111-4111-8111-111111111103"
		draftID        = "11111111-1111-4111-8111-111111111104"
		exactID        = "11111111-1111-4111-8111-111111111105"
	)

	cases := []struct {
		name      string
		id        string
		doc       string
		wantField string
	}{
		{
			name:      "active root target over limit",
			id:        activeRootID,
			doc:       `{"policySetId":"` + activeRootID + `","name":"BigTarget","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"` + overExpr + `"}`,
			wantField: "target",
		},
		{
			name:      "active nested rule condition over limit",
			id:        activeNestedID,
			doc:       `{"policySetId":"` + activeNestedID + `","name":"Parent","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","policySets":[{"policySetId":"` + childID + `","name":"Child","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"p1","name":"P1","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"r1","name":"R1","effect":"PERMIT","condition":"` + overExpr + `"}]}]}]}`,
			wantField: "policySet " + childID + " rule r1 condition",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := pgtest.Database(t)
			runMigrationsSet(t, config, preParity)
			conn := pgtest.Connect(t, config)

			seedTx, err := conn.Begin(context.Background())
			if err != nil {
				t.Fatalf("begin seed tx: %v", err)
			}
			if _, err := seedTx.Exec(context.Background(), `SELECT set_config('authz.v4_policysets_aware', '1', true)`); err != nil {
				_ = seedTx.Rollback(context.Background())
				t.Fatalf("set v4_policysets_aware: %v", err)
			}
			if _, err := seedTx.Exec(context.Background(),
				`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
				tc.id, tc.doc); err != nil {
				_ = seedTx.Rollback(context.Background())
				t.Fatalf("seed oversized active set: %v", err)
			}
			if _, err := seedTx.Exec(context.Background(),
				`UPDATE collection_sizes SET item_bytes = 777, item_count = 7 WHERE form = 'v3_policySets'`); err != nil {
				_ = seedTx.Rollback(context.Background())
				t.Fatalf("seed stale collection_sizes: %v", err)
			}
			if err := seedTx.Commit(context.Background()); err != nil {
				t.Fatalf("commit seed tx: %v", err)
			}

			migs := migrate.NewMigrations()
			for _, m := range all {
				migs.Add(migrate.Migration{Name: m.name, Up: m.up})
			}
			fence := &pgstart.Fence{}
			err = pgstart.Run(context.Background(), pgstart.Config{
				Open:             pgstart.OpenWith(config, fence, nil),
				Fence:            fence,
				LockKey:          1,
				MigrationTimeout: 10 * time.Second,
				TableLockTimeout: 5 * time.Second,
				LockPoll:         50 * time.Millisecond,
				CheckTimeout:     5 * time.Second,
				Migrations:       migs,
			})
			if err == nil || !strings.Contains(err.Error(), tc.id) || !strings.Contains(err.Error(), tc.wantField) ||
				!strings.Contains(err.Error(), "exceeding 65536 runes") {
				t.Fatalf("migration error = %v, want actionable error naming %s, %q, and 65536 runes", err, tc.id, tc.wantField)
			}

			// Verify rollback left collection_sizes and bun_migrations untouched.
			var curB, curC int64
			if err := conn.QueryRow(context.Background(),
				`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_policySets'`).Scan(&curB, &curC); err != nil || curB != 777 || curC != 7 {
				t.Errorf("collection_sizes after failed migration = (%d, %d, %v), want (777, 7, nil)", curB, curC, err)
			}
			var applied int
			if err := conn.QueryRow(context.Background(),
				`SELECT count(*) FROM bun_migrations WHERE name = '20261228000001_reconcile_parity_collection_sizes'`).Scan(&applied); err != nil || applied != 0 {
				t.Errorf("bun_migrations recorded failed migration: count=%d err=%v", applied, err)
			}
		})
	}

	t.Run("exact 65536-rune ACTIVE and oversized DRAFT succeed", func(t *testing.T) {
		config := pgtest.Database(t)
		runMigrationsSet(t, config, preParity)
		conn := pgtest.Connect(t, config)

		exactDoc := `{"policySetId":"` + exactID + `","name":"Exact","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"` + exactExpr + `"}`
		draftDoc := `{"policySetId":"` + draftID + `","name":"BigDraft","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"` + overExpr + `"}`
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			 ('t1', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb),
			 ('t1', $3, 'DRAFT', 'DEFAULT', NULL, $4::jsonb)`,
			exactID, exactDoc, draftID, draftDoc); err != nil {
			t.Fatalf("seed exact active and oversized draft: %v", err)
		}

		runMigrationsSet(t, config, all)

		tidT1, _ := model.TenantJSON("t1")
		canon, _ := model.CanonicalPolicySetWithMetadata([]byte(exactDoc), exactID, "ACTIVE", "DEFAULT", "", false)
		wantV3, err := model.ExportPolicySetV3Bytes(canon, tidT1, false)
		if err != nil {
			t.Fatalf("ExportPolicySetV3Bytes: %v", err)
		}
		var gotB, gotC int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_policySets'`).Scan(&gotB, &gotC); err != nil || gotB != int64(len(wantV3)) || gotC != 1 {
			t.Errorf("collection_sizes(v3_policySets) = (%d, %d, %v), want (%d, 1, nil)", gotB, gotC, err, len(wantV3))
		}
	})
}

func TestMigration_ReconcileBareMergedMappingPIPsAfterParitySizes(t *testing.T) {
	if len(reconcileBareMergedMappingPIPs.statements) != 0 || reconcileBareMergedMappingPIPs.fn == nil {
		t.Fatalf("reconcileBareMergedMappingPIPs must run exclusively inside fn after admin_state FOR UPDATE")
	}

	throughParityPR1 := all[:6]
	config := pgtest.Database(t)
	runMigrationsSet(t, config, throughParityPR1)
	conn := pgtest.Connect(t, config)

	// Simulate a DB that already ran 20261228000001_reconcile_parity_collection_sizes
	// on PR #557 (parity_sizes_reconciled = true) with a bare suffixed MAPPING PIP
	// whose v3_pips counters were reconciled to (0, 0) under the old omission rule.
	bareDoc := `{"name":"subject.permissions.bare","pipType":"MAPPING","type":"UUID","domain":"billing","cacheable":false}`
	tx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin seed tx: %v", err)
	}
	for _, stmt := range []string{
		`SELECT set_config('authz.obligations_aware', '1', true)`,
		`SELECT set_config('authz.v4_policysets_aware', '1', true)`,
		`SELECT set_config('authz.parity_sizes_aware', '1', true)`,
		`INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', 'subject.permissions.bare', 'billing', '` + bareDoc + `'::jsonb)`,
		`DELETE FROM tenant_collection_sizes WHERE form = 'v3_pips'`,
		`UPDATE collection_sizes SET item_bytes = 0, item_count = 0 WHERE form = 'v3_pips'`,
		`UPDATE admin_state SET snapshot_revision = 20, obligations_count = 1, parity_sizes_reconciled = true WHERE id = 1`,
		`UPDATE collection_state SET revision = 5, last_modified = '2026-01-01T00:00:00Z' WHERE collection = 'pips'`,
	} {
		if _, err := tx.Exec(context.Background(), stmt); err != nil {
			_ = tx.Rollback(context.Background())
			t.Fatalf("seed %s: %v", stmt, err)
		}
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("commit seed: %v", err)
	}

	// Upgrading runs 20261229000001_reconcile_bare_merged_mapping_pips even though parity_sizes_reconciled is already true.
	runMigrationsSet(t, config, all)

	wantItems, _, err := model.BuildTenantV3PIPs("t1", []model.TenantPIPInput{
		{Name: "subject.permissions.bare", Domain: "billing", HasDomain: true, Raw: []byte(bareDoc)},
	}, true)
	if err != nil || len(wantItems) != 1 {
		t.Fatalf("BuildTenantV3PIPs(t1) = (%d items, %v), want 1 item", len(wantItems), err)
	}
	wantBytes := int64(len(wantItems[0]))

	var tcsB, tcsC int64
	if err := conn.QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = 't1' AND form = 'v3_pips'`).Scan(&tcsB, &tcsC); err != nil || tcsB != wantBytes || tcsC != 1 {
		t.Errorf("tenant_collection_sizes(t1, v3_pips) = (%d, %d, %v), want (%d, 1, nil)", tcsB, tcsC, err, wantBytes)
	}
	var colB, colC int64
	if err := conn.QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&colB, &colC); err != nil || colB != wantBytes || colC != 1 {
		t.Errorf("collection_sizes(v3_pips) = (%d, %d, %v), want (%d, 1, nil)", colB, colC, err, wantBytes)
	}
	var snapRev, pipsRev int64
	var bareReconciled bool
	if err := conn.QueryRow(context.Background(),
		`SELECT snapshot_revision, bare_mapping_pips_reconciled FROM admin_state WHERE id = 1`).Scan(&snapRev, &bareReconciled); err != nil || snapRev != 21 || !bareReconciled {
		t.Errorf("admin_state(id=1) = (snapshot_revision=%d, bare_mapping_pips_reconciled=%v, err=%v), want (21, true, nil)",
			snapRev, bareReconciled, err)
	}
	if err := conn.QueryRow(context.Background(), `SELECT revision FROM collection_state WHERE collection = 'pips'`).Scan(&pipsRev); err != nil || pipsRev != 6 {
		t.Errorf("collection_state(pips).revision = (%d, %v), want (6, nil)", pipsRev, err)
	}

	// Re-running on an already-reconciled DB (even after deleting the bun_migrations row) is a pure no-op.
	if _, err := conn.Exec(context.Background(),
		`DELETE FROM bun_migrations WHERE name = '20261229000001_reconcile_bare_merged_mapping_pips'`); err != nil {
		t.Fatalf("delete bun_migrations row: %v", err)
	}
	beforeReplay := state(t, conn)
	runMigrationsSet(t, config, all)
	if afterReplay := state(t, conn); afterReplay != beforeReplay {
		t.Errorf("replaying 20261229000001_reconcile_bare_merged_mapping_pips altered already-reconciled DB:\nbefore:\n%s\nafter:\n%s", beforeReplay, afterReplay)
	}

	const wantBareBarrierErr = "cannot update v3_pips collection sizes from a pre-bare-mapping-pips replica after migration 20261229000001_reconcile_bare_merged_mapping_pips"

	// Simulated PR #557 replica (sets obligations_aware, v4_policysets_aware,
	// and parity_sizes_aware, but NOT bare_mapping_pips_aware) is rejected on v3_pips
	// while still allowed on v3_policySets by this trigger.
	pr557Tx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin pr557 tx: %v", err)
	}
	for _, stmt := range []string{
		`SELECT set_config('authz.obligations_aware', '1', true)`,
		`SELECT set_config('authz.v4_policysets_aware', '1', true)`,
		`SELECT set_config('authz.parity_sizes_aware', '1', true)`,
	} {
		if _, err := pr557Tx.Exec(context.Background(), stmt); err != nil {
			_ = pr557Tx.Rollback(context.Background())
			t.Fatalf("pr557 %s: %v", stmt, err)
		}
	}
	if _, err := pr557Tx.Exec(context.Background(),
		`UPDATE collection_sizes SET item_bytes = item_bytes WHERE form = 'v3_policySets'`); err != nil {
		_ = pr557Tx.Rollback(context.Background())
		t.Errorf("PR #557 tx update on v3_policySets failed unexpectedly: %v", err)
	}
	_, err = pr557Tx.Exec(context.Background(),
		`UPDATE collection_sizes SET item_bytes = item_bytes WHERE form = 'v3_pips'`)
	_ = pr557Tx.Rollback(context.Background())
	if err == nil || !strings.Contains(err.Error(), wantBareBarrierErr) {
		t.Errorf("PR #557 tx update on v3_pips err = %v, want %q", err, wantBareBarrierErr)
	}

	// Aware replica setting both parity_sizes_aware and bare_mapping_pips_aware succeeds on v3_pips.
	awareTx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin aware tx: %v", err)
	}
	for _, stmt := range []string{
		`SELECT set_config('authz.parity_sizes_aware', '1', true)`,
		`SELECT set_config('authz.bare_mapping_pips_aware', '1', true)`,
	} {
		if _, err := awareTx.Exec(context.Background(), stmt); err != nil {
			_ = awareTx.Rollback(context.Background())
			t.Fatalf("aware %s: %v", stmt, err)
		}
	}
	if _, err := awareTx.Exec(context.Background(),
		`UPDATE collection_sizes SET item_bytes = item_bytes WHERE form = 'v3_pips'`); err != nil {
		t.Errorf("aware tx update on v3_pips failed: %v", err)
	}
	_ = awareTx.Rollback(context.Background())

	// Documented rollback teardown removes the bare-mapping-pips barrier,
	// allows a PR #557 write to v3_pips, and re-upgrading restores counters and barrier.
	rbTx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin bare rollback tx: %v", err)
	}
	for _, stmt := range []string{
		`SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`,
		`SELECT set_config('authz.obligations_aware', '1', true)`,
		`DROP TRIGGER IF EXISTS reject_pre_bare_mapping_pips_write ON collection_sizes`,
		`DROP FUNCTION IF EXISTS reject_pre_bare_mapping_pips_write()`,
		`UPDATE admin_state SET bare_mapping_pips_reconciled = false WHERE id = 1`,
		`DELETE FROM bun_migrations WHERE name = '20261229000001_reconcile_bare_merged_mapping_pips'`,
	} {
		if _, err := rbTx.Exec(context.Background(), stmt); err != nil {
			_ = rbTx.Rollback(context.Background())
			t.Fatalf("bare rollback %s: %v", stmt, err)
		}
	}
	if err := rbTx.Commit(context.Background()); err != nil {
		t.Fatalf("commit bare rollback: %v", err)
	}

	// Simulated stale PR #557 write (with parity_sizes_aware) succeeds after teardown.
	staleTx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin stale tx: %v", err)
	}
	if _, err := staleTx.Exec(context.Background(), `SELECT set_config('authz.parity_sizes_aware', '1', true)`); err != nil {
		_ = staleTx.Rollback(context.Background())
		t.Fatalf("set parity_sizes_aware: %v", err)
	}
	if _, err := staleTx.Exec(context.Background(), `UPDATE collection_sizes SET item_bytes = 0, item_count = 0 WHERE form = 'v3_pips'`); err != nil {
		_ = staleTx.Rollback(context.Background())
		t.Fatalf("post-rollback PR #557 update v3_pips failed: %v", err)
	}
	if err := staleTx.Commit(context.Background()); err != nil {
		t.Fatalf("commit stale tx: %v", err)
	}

	runMigrationsSet(t, config, all)
	if err := conn.QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v3_pips'`).Scan(&colB, &colC); err != nil || colB != wantBytes || colC != 1 {
		t.Errorf("post re-upgrade collection_sizes(v3_pips) = (%d, %d, %v), want (%d, 1, nil)", colB, colC, err, wantBytes)
	}
	reCheckTx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin reCheck tx: %v", err)
	}
	if _, err := reCheckTx.Exec(context.Background(), `SELECT set_config('authz.parity_sizes_aware', '1', true)`); err != nil {
		_ = reCheckTx.Rollback(context.Background())
		t.Fatalf("set parity_sizes_aware: %v", err)
	}
	_, err = reCheckTx.Exec(context.Background(), `UPDATE collection_sizes SET item_bytes = item_bytes WHERE form = 'v3_pips'`)
	_ = reCheckTx.Rollback(context.Background())
	if err == nil || !strings.Contains(err.Error(), wantBareBarrierErr) {
		t.Errorf("restored bare-mapping-pips barrier err = %v, want %q", err, wantBareBarrierErr)
	}
}
