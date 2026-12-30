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
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"authz-agent/components/authz-policy-admin/internal/pgstart"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/schema"
)

func TestMain(m *testing.M) {
	// Initialize the shared tokentest JWT issuer before any test or
	// testing/synctest bubble starts so its HTTP listener and goroutines live
	// outside every synctest bubble.
	getTestAuth()
	pgtest.Main(m)
}

// migratedDatabase creates an empty database and applies the migrations of
// the schema to it.
func migratedDatabase(t *testing.T) *pgx.ConnConfig {
	t.Helper()
	config := pgtest.Database(t)
	fence := &pgstart.Fence{}
	err := pgstart.Run(context.Background(), pgstart.Config{
		Open:             pgstart.OpenWith(config, fence, nil),
		Fence:            fence,
		LockKey:          1,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     5 * time.Second,
		Migrations:       schema.Migrations(),
	})
	if err != nil {
		t.Fatalf("migrate database %s: %v", config.Database, err)
	}
	return config
}

// poolOn returns an Open that gives one pool on config, closed when t ends.
func poolOn(t *testing.T, config *pgx.ConnConfig) Open {
	t.Helper()
	db := bun.NewDB(stdlib.OpenDB(*config), pgdialect.New())
	db.SetMaxOpenConns(20)
	t.Cleanup(func() { _ = db.Close() })
	return func(context.Context) (*bun.DB, error) { return db, nil }
}

// newTestServer returns the public routes of a server over a new migrated
// database.
func newTestServer(t *testing.T) http.Handler {
	t.Helper()
	return serverOn(t, migratedDatabase(t), discardLog{})
}

// serverOn returns the public routes of a server with its own pool on config,
// as a replica of the service has.
func serverOn(t *testing.T, config *pgx.ConnConfig, log Logger) http.Handler {
	t.Helper()
	return handlerFor(t, newServer(t, poolOn(t, config), log, "acme").PublicPort())
}

// asRole returns config for a new login role that holds the privileges of
// grants on the tables of the database. Roles are global to the container, so
// the name of the role carries the name of the database.
func asRole(t *testing.T, config *pgx.ConnConfig, name string, grants ...string) *pgx.ConnConfig {
	t.Helper()
	role := name + "_" + config.Database
	admin := pgtest.Connect(t, config)
	statements := append([]string{fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD 'test'", role)}, grants...)
	for _, s := range statements {
		if _, err := admin.Exec(context.Background(), strings.ReplaceAll(s, "{role}", role)); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	roleConfig := config.Copy()
	roleConfig.User = role
	roleConfig.Password = "test"
	return roleConfig
}

// discardLog drops every line.
type discardLog struct{}

func (discardLog) Infof(string, ...any)  {}
func (discardLog) Warnf(string, ...any)  {}
func (discardLog) Errorf(string, ...any) {}

// recordLog keeps every warning and every error line.
type recordLog struct {
	mu       sync.Mutex
	errors   []string
	warnings []string
}

func (*recordLog) Infof(string, ...any) {}
func (l *recordLog) Warnf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.warnings = append(l.warnings, fmt.Sprintf(format, args...))
}
func (l *recordLog) Errorf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.errors = append(l.errors, fmt.Sprintf(format, args...))
}

func (l *recordLog) warned() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.warnings...)
}

func (l *recordLog) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.errors...)
}

func do(t *testing.T, mux http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", testAuthHeader())
	if method == http.MethodPut || (method == http.MethodPost && body != "") {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}
