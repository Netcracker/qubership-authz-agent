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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/uptrace/bun/migrate"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgstart"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
)

const wantV4BarrierErr = "cannot update ACTIVE policy sets from a pre-v4-distribution replica after migration 20261222000001_v4_policysets_size"

func waitForLockWaits(t *testing.T, config *pgx.ConnConfig, want int) {
	t.Helper()
	admin := pgtest.Admin(t)
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := admin.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = $1 AND wait_event_type = 'Lock'`, config.Database).Scan(&waiting); err != nil {
			t.Fatalf("read pg_stat_activity: %v", err)
		}
		if waiting >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d session(s) waiting on lock after 10s, want >= %d", waiting, want)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func runMigrationsSet(t *testing.T, config *pgx.ConnConfig, list []migration) {
	t.Helper()
	migs := migrate.NewMigrations()
	for _, m := range list {
		migs.Add(migrate.Migration{Name: m.name, Up: m.up})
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
		Migrations:       migs,
	}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
}

func TestMigration_V4PolicySetsSizeLockOrderStatementsEmpty(t *testing.T) {
	if len(v4PolicySetsSize.statements) != 0 {
		t.Errorf("v4PolicySetsSize.statements has %d entries, want 0 (all DDL must run inside fn after admin_state FOR UPDATE)",
			len(v4PolicySetsSize.statements))
	}
	if v4PolicySetsSize.fn == nil {
		t.Fatalf("v4PolicySetsSize.fn is nil")
	}
}

func TestMigration_V4PolicySetsSizeBackfillBarrierAndRollbackRoundTrip(t *testing.T) {
	preV4 := []migration{stubTables, modelTables, reconcileV3PIPsIdentity, obligationsTable}
	throughV4 := all[:5]

	t.Run("upgrade backfills exact v4 bytes skipping corrupt and non-ACTIVE rows and is idempotent", func(t *testing.T) {
		config := pgtest.Database(t)
		runMigrationsSet(t, config, preV4)
		conn := pgtest.Connect(t, config)

		const corruptID = "00000000-0000-4000-8000-000000000001" // sorts before activeID so break instead of continue drops activeID
		const activeID = "11111111-1111-4111-8111-111111111111"
		const draftID = "22222222-2222-4222-8222-222222222222"
		const badMetaID = "44444444-4444-4444-8444-444444444444"
		const inactiveID = "55555555-5555-4555-8555-555555555555"
		const archivedID = "66666666-6666-4666-8666-666666666666"

		activeDoc := `{"policySetId":"` + activeID + `","name":"M2M","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"subject.isM2M IN true , false"}`
		draftDoc := `{"policySetId":"` + draftID + `","name":"Draft","type":"DEFAULT","status":"DRAFT","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`
		inactiveDoc := `{"policySetId":"` + inactiveID + `","name":"Inactive","type":"DEFAULT","status":"INACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`
		archivedDoc := `{"policySetId":"` + archivedID + `","name":"Archived","type":"DEFAULT","status":"ARCHIVED","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`
		corruptDoc := `{"policySetId":"` + corruptID + `","policies":1}`
		badMetaDoc := `{"policySetId":"` + badMetaID + `","domain":123,"name":"BadMeta","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`

		for _, q := range []string{
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '` + activeID + `', 'ACTIVE', 'DEFAULT', NULL, '` + activeDoc + `'::jsonb)`,
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '` + draftID + `', 'DRAFT', 'DEFAULT', NULL, '` + draftDoc + `'::jsonb)`,
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '` + inactiveID + `', 'INACTIVE', 'DEFAULT', NULL, '` + inactiveDoc + `'::jsonb)`,
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '` + archivedID + `', 'ARCHIVED', 'DEFAULT', NULL, '` + archivedDoc + `'::jsonb)`,
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '` + corruptID + `', 'ACTIVE', 'DEFAULT', NULL, '` + corruptDoc + `'::jsonb)`,
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '` + badMetaID + `', 'ACTIVE', 'DEFAULT', NULL, '` + badMetaDoc + `'::jsonb)`,
		} {
			if _, err := conn.Exec(context.Background(), q); err != nil {
				t.Fatalf("seed %s: %v", q, err)
			}
		}

		canon, err := model.CanonicalPolicySetWithMetadata([]byte(activeDoc), activeID, "ACTIVE", "DEFAULT", "", false)
		if err != nil {
			t.Fatalf("CanonicalPolicySetWithMetadata: %v", err)
		}
		tid, _ := model.TenantJSON("acme")
		wantV4, err := model.ExportPolicySetV4Bytes(canon, tid)
		if err != nil {
			t.Fatalf("ExportPolicySetV4Bytes: %v", err)
		}
		wantV3, err := model.ExportPolicySetV3Bytes(canon, tid, false)
		if err != nil {
			t.Fatalf("ExportPolicySetV3Bytes: %v", err)
		}
		if len(wantV4) == len(wantV3) {
			t.Fatalf("fixture v4 (%d) and v3 (%d) lengths unexpectedly equal", len(wantV4), len(wantV3))
		}

		runMigrationsSet(t, config, throughV4)

		var gotBytes, gotCount int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v4_policySets'`,
		).Scan(&gotBytes, &gotCount); err != nil {
			t.Fatalf("read v4_policySets: %v", err)
		}
		if gotBytes != int64(len(wantV4)) || gotCount != 1 {
			t.Errorf("v4_policySets = (%d, %d), want (%d, 1)", gotBytes, gotCount, len(wantV4))
		}

		// Forced replay after commit but before Bun recorded success: delete ONLY the
		// bun_migrations row while retaining collection_sizes ('v4_policySets') and the
		// barrier trigger, then rerun the migrator so v4PolicySetsSizeTx actually
		// re-executes on its exists==true + idempotent DDL path.
		if _, err := conn.Exec(context.Background(),
			`DELETE FROM bun_migrations WHERE name = '20261222000001_v4_policysets_size'`,
		); err != nil {
			t.Fatalf("delete bun_migrations row: %v", err)
		}
		runMigrationsSet(t, config, throughV4)
		var recorded int
		if err := conn.QueryRow(context.Background(),
			`SELECT count(*) FROM bun_migrations WHERE name = '20261222000001_v4_policysets_size'`,
		).Scan(&recorded); err != nil || recorded != 1 {
			t.Errorf("bun_migrations recorded count after replay = (%d, %v), want (1, nil)", recorded, err)
		}
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v4_policySets'`,
		).Scan(&gotBytes, &gotCount); err != nil || gotBytes != int64(len(wantV4)) || gotCount != 1 {
			t.Errorf("after forced replay v4_policySets = (%d, %d, %v), want (%d, 1, nil)", gotBytes, gotCount, err, len(wantV4))
		}

		// Fail-closed barrier rejects v3_policySets updates without authz.v4_policysets_aware = '1',
		// allows updates with it, and still allows v3_pips / v3_obligations updates without it.
		if _, err := conn.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = item_bytes + 1 WHERE form = 'v3_policySets'`,
		); err == nil || !strings.Contains(err.Error(), wantV4BarrierErr) {
			t.Errorf("legacy update on v3_policySets err = %v, want %q", err, wantV4BarrierErr)
		}
		for _, otherForm := range []string{"v3_pips", "v3_obligations"} {
			if _, err := conn.Exec(context.Background(),
				`UPDATE collection_sizes SET item_bytes = item_bytes WHERE form = $1`, otherForm,
			); err != nil {
				t.Errorf("updating %s without authz.v4_policysets_aware failed: %v", otherForm, err)
			}
		}
		tx, err := conn.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin aware tx: %v", err)
		}
		if _, err := tx.Exec(context.Background(), `SELECT set_config('authz.v4_policysets_aware', '1', true)`); err != nil {
			t.Fatalf("set_config: %v", err)
		}
		if _, err := tx.Exec(context.Background(), `UPDATE collection_sizes SET item_bytes = item_bytes WHERE form = 'v3_policySets'`); err != nil {
			t.Errorf("aware update on v3_policySets failed: %v", err)
		}
		if err := tx.Commit(context.Background()); err != nil {
			t.Fatalf("commit aware tx: %v", err)
		}
		// After commit on the same reused connection, PostgreSQL may retain an empty
		// custom-setting placeholder (''); an unaware update must still be rejected.
		if _, err := conn.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = item_bytes + 1 WHERE form = 'v3_policySets'`,
		); err == nil || !strings.Contains(err.Error(), wantV4BarrierErr) {
			t.Errorf("post-commit unaware update on same conn err = %v, want %q", err, wantV4BarrierErr)
		}
		for _, badVal := range []string{"0", ""} {
			badTx, err := conn.Begin(context.Background())
			if err != nil {
				t.Fatalf("begin non-1 tx (%q): %v", badVal, err)
			}
			if _, err := badTx.Exec(context.Background(), `SELECT set_config('authz.v4_policysets_aware', $1, true)`, badVal); err != nil {
				t.Fatalf("set_config(%q): %v", badVal, err)
			}
			if _, err := badTx.Exec(context.Background(), `UPDATE collection_sizes SET item_bytes = item_bytes WHERE form = 'v3_policySets'`); err == nil || !strings.Contains(err.Error(), wantV4BarrierErr) {
				t.Errorf("update with authz.v4_policysets_aware=%q err = %v, want %q", badVal, err, wantV4BarrierErr)
			}
			_ = badTx.Rollback(context.Background())
		}
	})

	t.Run("all-skipped rows still seed (0, 0) v4_policySets row", func(t *testing.T) {
		config := pgtest.Database(t)
		runMigrationsSet(t, config, preV4)
		conn := pgtest.Connect(t, config)
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			 ('acme', '55555555-5555-4555-8555-555555555555', 'ACTIVE', 'DEFAULT', NULL, '{"policies":1}'::jsonb)`,
		); err != nil {
			t.Fatalf("seed corrupt row: %v", err)
		}
		runMigrationsSet(t, config, throughV4)
		var gotBytes, gotCount int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v4_policySets'`,
		).Scan(&gotBytes, &gotCount); err != nil || gotBytes != 0 || gotCount != 0 {
			t.Errorf("all-skipped v4_policySets = (%d, %d, %v), want (0, 0, nil)", gotBytes, gotCount, err)
		}
	})

	t.Run("documented rollback followed by legacy ACTIVE write and re-upgrade restores exact v4 accounting and barrier", func(t *testing.T) {
		config := pgtest.Database(t)
		runMigrationsSet(t, config, throughV4)
		conn := pgtest.Connect(t, config)

		const id1 = "66666666-6666-4666-8666-666666666666"
		const id2 = "77777777-7777-4777-8777-777777777777"
		doc1 := `{"policySetId":"` + id1 + `","name":"Initial","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"subject.isM2M IN true , false"}`
		doc2 := `{"policySetId":"` + id2 + `","name":"LegacyWrite","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"subject.isM2M == true"}`

		// Seed initial ACTIVE row while migrated.
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
			id1, doc1,
		); err != nil {
			t.Fatalf("seed id1: %v", err)
		}

		// Perform the exact documented rollback teardown under admin_state FOR UPDATE.
		tx, err := conn.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin rollback tx: %v", err)
		}
		for _, stmt := range []string{
			`SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`,
			`DROP TRIGGER IF EXISTS reject_legacy_write_without_v4_policysets ON collection_sizes`,
			`DROP FUNCTION IF EXISTS reject_legacy_write_without_v4_policysets()`,
			`DELETE FROM collection_sizes WHERE form = 'v4_policySets'`,
			`DELETE FROM bun_migrations WHERE name = '20261222000001_v4_policysets_size'`,
		} {
			if _, err := tx.Exec(context.Background(), stmt); err != nil {
				t.Fatalf("rollback %s: %v", stmt, err)
			}
		}
		if err := tx.Commit(context.Background()); err != nil {
			t.Fatalf("commit rollback: %v", err)
		}

		// Commit a simulated pre-v4 ACTIVE policy-set write without authz.v4_policysets_aware.
		if _, err := conn.Exec(context.Background(),
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
			id2, doc2,
		); err != nil {
			t.Fatalf("legacy insert id2: %v", err)
		}
		if _, err := conn.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = item_bytes + 123, item_count = item_count + 1 WHERE form = 'v3_policySets'`,
		); err != nil {
			t.Fatalf("legacy update v3_policySets after rollback failed: %v", err)
		}

		// Re-run migrator and verify exact v4 accounting (both rows) and restored barrier.
		runMigrationsSet(t, config, throughV4)

		tid, _ := model.TenantJSON("acme")
		var wantBytes int64
		for _, pair := range []struct{ id, doc string }{{id1, doc1}, {id2, doc2}} {
			canon, err := model.CanonicalPolicySetWithMetadata([]byte(pair.doc), pair.id, "ACTIVE", "DEFAULT", "", false)
			if err != nil {
				t.Fatalf("canon %s: %v", pair.id, err)
			}
			enc, err := model.ExportPolicySetV4Bytes(canon, tid)
			if err != nil {
				t.Fatalf("v4 %s: %v", pair.id, err)
			}
			wantBytes += int64(len(enc))
		}
		var gotBytes, gotCount int64
		if err := conn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v4_policySets'`,
		).Scan(&gotBytes, &gotCount); err != nil {
			t.Fatalf("read v4_policySets after re-upgrade: %v", err)
		}
		if gotBytes != wantBytes || gotCount != 2 {
			t.Errorf("v4_policySets after re-upgrade = (%d, %d), want (%d, 2)", gotBytes, gotCount, wantBytes)
		}
		if _, err := conn.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = item_bytes + 1 WHERE form = 'v3_policySets'`,
		); err == nil || !strings.Contains(err.Error(), wantV4BarrierErr) {
			t.Errorf("restored barrier err = %v, want %q", err, wantV4BarrierErr)
		}
	})
}

func TestMigration_V4PolicySetsSizeRealMigrationRaceWithLegacyWrite(t *testing.T) {
	preV4 := []migration{stubTables, modelTables, reconcileV3PIPsIdentity, obligationsTable}
	throughV4 := all[:5]
	const (
		doc1ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		doc2ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	)
	doc1 := `{"policySetId":"` + doc1ID + `","name":"Seed","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"resourceType == 'Order'"}`
	doc2 := `{"policySetId":"` + doc2ID + `","name":"Overflow","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"subject.isM2M IN true , false"}`

	tid, _ := model.TenantJSON("acme")
	sizePair := func(t *testing.T, id, raw string) (int64, int64) {
		t.Helper()
		canon, err := model.CanonicalPolicySetWithMetadata([]byte(raw), id, "ACTIVE", "DEFAULT", "", false)
		if err != nil {
			t.Fatalf("canon %s: %v", id, err)
		}
		v3Enc, err := model.ExportPolicySetV3Bytes(canon, tid, false)
		if err != nil {
			t.Fatalf("v3 %s: %v", id, err)
		}
		v4Enc, err := model.ExportPolicySetV4Bytes(canon, tid)
		if err != nil {
			t.Fatalf("v4 %s: %v", id, err)
		}
		return int64(len(v3Enc)), int64(len(v4Enc))
	}
	v3Doc1, v4Doc1 := sizePair(t, doc1ID, doc1)
	v3Doc2, v4Doc2 := sizePair(t, doc2ID, doc2)
	if v4Doc2 <= v3Doc2 {
		t.Fatalf("expected v4(doc2) (%d) > v3(doc2) (%d)", v4Doc2, v3Doc2)
	}

	t.Run("migration wins admin_state lock and blocks paused legacy v4-overflow write with exact barrier error", func(t *testing.T) {
		config := pgtest.Database(t)
		runMigrationsSet(t, config, preV4)
		seedConn := pgtest.Connect(t, config)
		if _, err := seedConn.Exec(context.Background(),
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
			doc1ID, doc1,
		); err != nil {
			t.Fatalf("seed doc1: %v", err)
		}
		if _, err := seedConn.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_policySets'`, v3Doc1,
		); err != nil {
			t.Fatalf("seed v3_policySets: %v", err)
		}

		// Hold admin_state FOR UPDATE so real migration queues first, then legacy write queues second.
		holderConn := pgtest.Connect(t, config)
		holderTx, err := holderConn.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin holderTx: %v", err)
		}
		defer func() { _ = holderTx.Rollback(context.Background()) }()
		if _, err := holderTx.Exec(context.Background(), `SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`); err != nil {
			t.Fatalf("holderTx lock admin_state: %v", err)
		}

		migDone := make(chan error, 1)
		var migWG sync.WaitGroup
		migWG.Add(1)
		go func() {
			defer migWG.Done()
			migs := migrate.NewMigrations()
			for _, m := range throughV4 {
				migs.Add(migrate.Migration{Name: m.name, Up: m.up})
			}
			fence := &pgstart.Fence{}
			migDone <- pgstart.Run(context.Background(), pgstart.Config{
				Open:             pgstart.OpenWith(config, fence, nil),
				Fence:            fence,
				LockKey:          1,
				MigrationTimeout: 10 * time.Second,
				TableLockTimeout: 5 * time.Second,
				LockPoll:         20 * time.Millisecond,
				CheckTimeout:     5 * time.Second,
				Migrations:       migs,
			})
		}()
		waitForLockWaits(t, config, 1)

		legacyConn := pgtest.Connect(t, config)
		legacyDone := make(chan error, 1)
		var legacyWG sync.WaitGroup
		legacyWG.Add(1)
		go func() {
			defer legacyWG.Done()
			tx, err := legacyConn.Begin(context.Background())
			if err != nil {
				legacyDone <- err
				return
			}
			var runErr error
			defer func() {
				_ = tx.Rollback(context.Background())
				legacyDone <- runErr
			}()
			if _, err := tx.Exec(context.Background(), `SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`); err != nil {
				runErr = err
				return
			}
			if _, err := tx.Exec(context.Background(),
				`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
				doc2ID, doc2,
			); err != nil {
				runErr = err
				return
			}
			if _, err := tx.Exec(context.Background(),
				`UPDATE collection_sizes SET item_bytes = item_bytes + $1, item_count = item_count + 1 WHERE form = 'v3_policySets'`, v3Doc2,
			); err != nil {
				runErr = err
				return
			}
			runErr = tx.Commit(context.Background())
		}()
		waitForLockWaits(t, config, 2)

		if err := holderTx.Commit(context.Background()); err != nil {
			t.Fatalf("commit holderTx: %v", err)
		}
		if err := <-migDone; err != nil {
			t.Fatalf("real migration failed: %v", err)
		}
		migWG.Wait()
		legacyErr := <-legacyDone
		legacyWG.Wait()
		if legacyErr == nil || !strings.Contains(legacyErr.Error(), wantV4BarrierErr) {
			t.Fatalf("paused legacy write err = %v, want %q", legacyErr, wantV4BarrierErr)
		}

		// Only doc1 remains in policy_sets and collection_sizes reflects doc1 exactly.
		var psCount int
		if err := seedConn.QueryRow(context.Background(), `SELECT count(*) FROM policy_sets`).Scan(&psCount); err != nil || psCount != 1 {
			t.Errorf("policy_sets count = (%d, %v), want (1, nil)", psCount, err)
		}
		var gotV4Bytes, gotV4Count int64
		if err := seedConn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v4_policySets'`,
		).Scan(&gotV4Bytes, &gotV4Count); err != nil || gotV4Bytes != v4Doc1 || gotV4Count != 1 {
			t.Errorf("v4_policySets = (%d, %d, %v), want (%d, 1, nil)", gotV4Bytes, gotV4Count, err, v4Doc1)
		}
	})

	t.Run("legacy write holding admin_state completes before real migration backfills both rows", func(t *testing.T) {
		config := pgtest.Database(t)
		runMigrationsSet(t, config, preV4)
		seedConn := pgtest.Connect(t, config)
		if _, err := seedConn.Exec(context.Background(),
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
			doc1ID, doc1,
		); err != nil {
			t.Fatalf("seed doc1: %v", err)
		}
		if _, err := seedConn.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_policySets'`, v3Doc1,
		); err != nil {
			t.Fatalf("seed v3_policySets: %v", err)
		}

		legacyConn := pgtest.Connect(t, config)
		legacyTx, err := legacyConn.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin legacyTx: %v", err)
		}
		defer func() { _ = legacyTx.Rollback(context.Background()) }()
		if _, err := legacyTx.Exec(context.Background(), `SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`); err != nil {
			t.Fatalf("legacyTx lock admin_state: %v", err)
		}
		if _, err := legacyTx.Exec(context.Background(),
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
			doc2ID, doc2,
		); err != nil {
			t.Fatalf("legacyTx insert doc2: %v", err)
		}
		if _, err := legacyTx.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = item_bytes + $1, item_count = item_count + 1 WHERE form = 'v3_policySets'`, v3Doc2,
		); err != nil {
			t.Fatalf("legacyTx update v3_policySets: %v", err)
		}

		migDone := make(chan error, 1)
		var migWG sync.WaitGroup
		migWG.Add(1)
		go func() {
			defer migWG.Done()
			migs := migrate.NewMigrations()
			for _, m := range throughV4 {
				migs.Add(migrate.Migration{Name: m.name, Up: m.up})
			}
			fence := &pgstart.Fence{}
			migDone <- pgstart.Run(context.Background(), pgstart.Config{
				Open:             pgstart.OpenWith(config, fence, nil),
				Fence:            fence,
				LockKey:          1,
				MigrationTimeout: 10 * time.Second,
				TableLockTimeout: 5 * time.Second,
				LockPoll:         20 * time.Millisecond,
				CheckTimeout:     5 * time.Second,
				Migrations:       migs,
			})
		}()
		// Proves v4PolicySetsSizeTx blocks on admin_state FOR UPDATE while legacyTx runs.
		waitForLockWaits(t, config, 1)

		if err := legacyTx.Commit(context.Background()); err != nil {
			t.Fatalf("commit legacyTx: %v", err)
		}
		if err := <-migDone; err != nil {
			t.Fatalf("real migration failed after legacyTx commit: %v", err)
		}
		migWG.Wait()

		var gotV4Bytes, gotV4Count int64
		if err := seedConn.QueryRow(context.Background(),
			`SELECT item_bytes, item_count FROM collection_sizes WHERE form = 'v4_policySets'`,
		).Scan(&gotV4Bytes, &gotV4Count); err != nil || gotV4Bytes != v4Doc1+v4Doc2 || gotV4Count != 2 {
			t.Errorf("v4_policySets = (%d, %d, %v), want (%d, 2, nil)", gotV4Bytes, gotV4Count, err, v4Doc1+v4Doc2)
		}
		if _, err := seedConn.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = item_bytes + 1 WHERE form = 'v3_policySets'`,
		); err == nil || !strings.Contains(err.Error(), wantV4BarrierErr) {
			t.Errorf("subsequent unaware update err = %v, want %q", err, wantV4BarrierErr)
		}
	})
}
