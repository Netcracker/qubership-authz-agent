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

// all lists the migrations in the order they apply.
var all = []migration{stubTables}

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
