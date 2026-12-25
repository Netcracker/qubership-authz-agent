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
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/uptrace/bun/migrate"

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
		Open:         pgstart.OpenWith(config, fence, nil),
		Fence:        fence,
		LockKey:      1,
		LockWait:     10 * time.Second,
		LockPoll:     50 * time.Millisecond,
		CheckTimeout: 5 * time.Second,
		Migrations:   Migrations(),
	}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	conn := pgtest.Connect(t, config)
	for _, s := range []string{
		`UPDATE stub_state SET revision = 7`,
		`INSERT INTO stub_domain_documents (kind, domain, body) VALUES ('policies', 'billing', '[]'), ('pips', 'orders', '[]')`,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document)
		 VALUES ('t', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing', '{"x": 1}')`,
		`INSERT INTO pips (tenant, name, domain, document) VALUES ('t', 'p', 'billing', '{"name": "p"}')`,
		`UPDATE admin_state SET snapshot_revision = 3, source_bytes = 42, source_elements = 3 WHERE id = 1`,
		`UPDATE collection_state SET revision = 3, last_modified = '2026-01-01T00:00:00Z' WHERE collection = 'pips'`,
		`UPDATE collection_sizes SET item_bytes = 128, item_count = 2 WHERE form = 'v3_pips'`,
		`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('t', 'v3_pips', 128, 2)`,
	} {
		if _, err := conn.Exec(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	before := state(t, conn)

	for _, m := range all {
		for _, s := range m.statements {
			if _, err := conn.Exec(context.Background(), s); err != nil {
				t.Fatalf("migration %s, run again: %s: %v", m.name, s, err)
			}
		}
	}
	if after := state(t, conn); after != before {
		t.Errorf("after the migrations ran again the database holds\n%s\nwant what it held before\n%s", after, before)
	}
}

// The model migration leaves policy_sets and pips empty, and admin_state and
// collection_state with only the rows it inserts (ADR-0108 R8).
func TestMigrations_StartWithAnEmptyModel(t *testing.T) {
	config := pgtest.Database(t)
	fence := &pgstart.Fence{}
	if err := pgstart.Run(context.Background(), pgstart.Config{
		Open:         pgstart.OpenWith(config, fence, nil),
		Fence:        fence,
		LockKey:      1,
		LockWait:     10 * time.Second,
		LockPoll:     50 * time.Millisecond,
		CheckTimeout: 5 * time.Second,
		Migrations:   Migrations(),
	}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	conn := pgtest.Connect(t, config)
	for query, want := range map[string]string{
		`SELECT count(*)::text FROM policy_sets`:                                                          "0",
		`SELECT count(*)::text FROM pips`:                                                                 "0",
		`SELECT string_agg(id || ':' || snapshot_revision || ':' || source_bytes || ':' || source_elements, ',') FROM admin_state`: "1:0:0:0",
		`SELECT string_agg(collection || ':' || revision, ',' ORDER BY collection) FROM collection_state`: "pips:0,policySets:0",
		`SELECT string_agg(form || ':' || item_bytes || ':' || item_count, ',' ORDER BY form) FROM collection_sizes`: "v3_pips:0:0,v3_policySets:0:0",
		`SELECT count(*)::text FROM tenant_collection_sizes`:                                                         "0",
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
		Open:         pgstart.OpenWith(config, fence, nil),
		Fence:        fence,
		LockKey:      1,
		LockWait:     10 * time.Second,
		LockPoll:     50 * time.Millisecond,
		CheckTimeout: 5 * time.Second,
		Migrations:   migrations,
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

// ADR-0109 R6: key text columns compare by UTF-8 byte equality (COLLATE "C")
// regardless of the database default collation.
func TestMigrations_KeyColumnsUseByteOrderCollation(t *testing.T) {
	config := pgtest.Database(t)
	fence := &pgstart.Fence{}
	if err := pgstart.Run(context.Background(), pgstart.Config{
		Open:         pgstart.OpenWith(config, fence, nil),
		Fence:        fence,
		LockKey:      1,
		LockWait:     10 * time.Second,
		LockPoll:     50 * time.Millisecond,
		CheckTimeout: 5 * time.Second,
		Migrations:   Migrations(),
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
		`SELECT kind, domain, encode(body, 'hex') FROM stub_domain_documents ORDER BY 1, 2`,
		`SELECT id, revision FROM stub_state ORDER BY 1`,
		`SELECT tenant, id::text, status, type, domain, document::text FROM policy_sets ORDER BY 1, 2`,
		`SELECT tenant, name, domain, document::text FROM pips ORDER BY 1, 2`,
		`SELECT id, snapshot_revision, source_bytes, source_elements FROM admin_state ORDER BY 1`,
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
