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
	"context"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/migrate"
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

// all lists the migrations in the order they apply.
var all = []migration{stubTables, modelTables}

// migration is one migration: its name, which the migrator records once the
// migration has committed, and its statements. Each statement can run again
// on a schema it has already changed and leaves the schema and the data as
// they were.
type migration struct {
	name       string
	statements []string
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
		return nil
	})
}
