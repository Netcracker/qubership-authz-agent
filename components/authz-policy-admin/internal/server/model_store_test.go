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
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
)

const (
	policiesPath = "/access/v1/simplifiedPolicies/domainPolicies/"
	pipsPath     = "/access/v1/simplifiedPolicies/domainPIPs/"
	// defaultTenantPath is the path of the default tenant, which the test
	// servers serve as acme.
	defaultTenantPath      = "/access/v1/technical/defaultTenant"
	v3PolicySetsPath       = "/access/v3/config/policySets"
	v4PolicySetsPath       = "/access/v4/config/policySets"
	v3PIPsPath             = "/access/v3/config/pips"
	v3ObligationsPath      = "/access/v3/config/obligations"
	v1ActivePolicySetsPath = "/access/v1/config/export/all/active"
	v1AllPIPsPath          = "/access/v1/pip/export/all"
	apiVersionPath         = "/api-version"
)

const billingPolicies = `[
  {"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}
]`

const ordersPolicies = `[
  {"component":"orders","resourceType":"Ticket","operation":"UPDATE","roles":["ROLE_ENGINEER"]}
]`

const tenantPIP = `[{"name":"subject.tenant","pipType":"TOKEN","claim":"tenant_id"}]`

// exec runs each statement on the database of config as its superuser.
func exec(t *testing.T, config *pgx.ConnConfig, statements ...string) {
	t.Helper()
	conn := pgtest.Connect(t, config)
	for _, s := range statements {
		if _, err := conn.Exec(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// execV4Aware runs statements inside one transaction after setting
// authz.v4_policysets_aware = '1', authz.parity_sizes_aware = '1', and
// authz.bare_mapping_pips_aware = '1' so test fixtures can seed or reset
// collection_sizes across the write barriers.
func execV4Aware(t *testing.T, config *pgx.ConnConfig, statements ...string) {
	t.Helper()
	conn := pgtest.Connect(t, config)
	tx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin v4-aware tx: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(context.Background(), `SELECT set_config('authz.v4_policysets_aware', '1', true)`); err != nil {
		t.Fatalf("set authz.v4_policysets_aware: %v", err)
	}
	if _, err := tx.Exec(context.Background(), `SELECT set_config('authz.parity_sizes_aware', '1', true)`); err != nil {
		t.Fatalf("set authz.parity_sizes_aware: %v", err)
	}
	if _, err := tx.Exec(context.Background(), `SELECT set_config('authz.bare_mapping_pips_aware', '1', true)`); err != nil {
		t.Fatalf("set authz.bare_mapping_pips_aware: %v", err)
	}
	for _, s := range statements {
		if _, err := tx.Exec(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("commit v4-aware tx: %v", err)
	}
}

// execV4AwareArgs runs one parameterized SQL statement inside a transaction
// with authz.v4_policysets_aware = '1', authz.parity_sizes_aware = '1', and
// authz.bare_mapping_pips_aware = '1'.
func execV4AwareArgs(t *testing.T, config *pgx.ConnConfig, statement string, args ...any) {
	t.Helper()
	conn := pgtest.Connect(t, config)
	tx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin v4-aware tx: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(context.Background(), `SELECT set_config('authz.v4_policysets_aware', '1', true)`); err != nil {
		t.Fatalf("set authz.v4_policysets_aware: %v", err)
	}
	if _, err := tx.Exec(context.Background(), `SELECT set_config('authz.parity_sizes_aware', '1', true)`); err != nil {
		t.Fatalf("set authz.parity_sizes_aware: %v", err)
	}
	if _, err := tx.Exec(context.Background(), `SELECT set_config('authz.bare_mapping_pips_aware', '1', true)`); err != nil {
		t.Fatalf("set authz.bare_mapping_pips_aware: %v", err)
	}
	if _, err := tx.Exec(context.Background(), statement, args...); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("commit v4-aware tx: %v", err)
	}
}

// stored renders every row of policy_sets, pips, obligations, admin_state,
// collection_state, collection_sizes, and tenant_collection_sizes.
func stored(t *testing.T, config *pgx.ConnConfig) string {
	t.Helper()
	conn := pgtest.Connect(t, config)
	var b strings.Builder
	for _, q := range []string{
		`SELECT tenant, id::text, status, type, coalesce(domain, '-'), document::text FROM policy_sets
		 ORDER BY tenant COLLATE "C", id`,
		`SELECT tenant, name, coalesce(domain, '-'), document::text FROM pips ORDER BY tenant COLLATE "C", name COLLATE "C"`,
		`SELECT tenant, domain, accounted_bytes::text, document::text FROM obligations ORDER BY tenant COLLATE "C", domain COLLATE "C"`,
		`SELECT id::text, snapshot_revision::text, source_bytes::text, source_elements::text, obligations_count::text, obligations_bytes::text FROM admin_state ORDER BY id`,
		`SELECT collection, revision::text, last_modified::text FROM collection_state ORDER BY collection`,
		`SELECT form, item_bytes::text, item_count::text FROM collection_sizes ORDER BY form`,
		`SELECT tenant, form, item_bytes::text, item_count::text FROM tenant_collection_sizes ORDER BY tenant COLLATE "C", form`,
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
	}
	return b.String()
}

// answered renders the answers of mux to a GET of each route that reads,
// for the domains billing and orders of the default tenant.
func answered(t *testing.T, mux http.Handler) string {
	t.Helper()
	var b strings.Builder
	for _, path := range []string{policiesPath + "billing", policiesPath + "orders", pipsPath + "billing",
		pipsPath + "orders", v3PolicySetsPath, v3PIPsPath} {
		rec := do(t, mux, http.MethodGet, path, "")
		fmt.Fprintf(&b, "%s %d %s\n", path, rec.Code, rec.Body)
	}
	return b.String()
}

// seed writes billing and orders policies and PIPs through mux and fails t on
// an answer other than the one each PUT owes.
func seed(t *testing.T, mux http.Handler) {
	t.Helper()
	for _, w := range []struct {
		path, body string
		status     int
	}{
		{policiesPath + "billing", billingPolicies, http.StatusOK},
		{policiesPath + "orders", ordersPolicies, http.StatusOK},
		{pipsPath + "billing", tenantPIP, http.StatusCreated},
		{pipsPath + "orders", `[{"name":"subject.region","pipType":"TOKEN","claim":"region"}]`, http.StatusCreated},
	} {
		if rec := do(t, mux, http.MethodPut, w.path, w.body); rec.Code != w.status {
			t.Fatalf("PUT %s = %d %s, want %d", w.path, rec.Code, rec.Body, w.status)
		}
	}
}

// A new server over the database of an earlier one, as after a restart or on
// another replica, answers every read as the first one does, the time of the
// last write in the v3 export included.
func TestRestart_ServesWhatTheDatabaseHolds(t *testing.T) {
	config := migratedDatabase(t)
	first := serverOn(t, config, discardLog{})
	seed(t, first)
	before := answered(t, first)
	if got := answered(t, serverOn(t, config, discardLog{})); got != before {
		t.Errorf("a new server answers\n%s\nwant what the first one answered\n%s", got, before)
	}
}

// Two replicas write one rule ID into two domains of one tenant at the same
// time. The first write stops right after it read the tenant; the second
// starts then. Exactly one of them is refused: the second waits for the
// first, reads what it committed, and finds the ID stored. Without the lock
// both would read the tenant before either wrote, and both would pass.
func TestWrites_TakeEffectOneAfterTheOther(t *testing.T) {
	config := migratedDatabase(t)
	const rule = `"id":"11111111-1111-1111-1111-111111111111","roles":["ROLE_ADMIN"]}]`
	first := newServer(t, poolOn(t, config), discardLog{}, "acme")
	read, release := make(chan struct{}), make(chan struct{})
	first.st.afterRead = func() {
		close(read)
		<-release
	}
	second := serverOn(t, config, discardLog{})

	codes := make(chan int, 2)
	go func() {
		codes <- do(t, handlerFor(t, first.PublicPort()), http.MethodPut, policiesPath+"billing",
			`[{"component":"billing","resourceType":"Invoice","operation":"READ",`+rule).Code
	}()
	<-read
	go func() {
		codes <- do(t, second, http.MethodPut, policiesPath+"orders",
			`[{"component":"orders","resourceType":"Ticket","operation":"READ",`+rule).Code
	}()
	waitForLockWait(t, config)
	close(release)

	got := map[int]int{<-codes: 1}
	got[<-codes]++
	if got[http.StatusOK] != 1 || got[http.StatusBadRequest] != 1 {
		t.Errorf("the two writes answered %v, want one 200 and one 400", got)
	}
}

// waitForLockWait waits until a session on the database of config waits for
// a lock.
func waitForLockWait(t *testing.T, config *pgx.ConnConfig) {
	t.Helper()
	admin := pgtest.Admin(t)
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := admin.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = $1 AND wait_event_type = 'Lock'`, config.Database).Scan(&waiting); err != nil {
			t.Fatalf("read pg_stat_activity: %v", err)
		}
		if waiting > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no session waits for a lock after 10 s")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A write whose transaction fails, at the raise of the revision after the
// documents changed or at its COMMIT, answers 500, and the database keeps
// what it held before the write.
func TestPut_AFailedWriteLeavesTheStoredState(t *testing.T) {
	failures := map[string]func(t *testing.T, config *pgx.ConnConfig){
		"the raise of the revision is refused": func(t *testing.T, config *pgx.ConnConfig) {
			exec(t, config, `CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN RAISE EXCEPTION 'refused revision'; END $$`,
				`CREATE TRIGGER refuse_revision BEFORE UPDATE ON collection_state FOR EACH ROW EXECUTE FUNCTION refuse()`)
		},
		"the commit is refused": func(t *testing.T, config *pgx.ConnConfig) {
			exec(t, config, `CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN RAISE EXCEPTION 'refused at commit'; END $$`,
				`CREATE CONSTRAINT TRIGGER refuse_policy_sets AFTER INSERT OR DELETE ON policy_sets
				 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse()`,
				`CREATE CONSTRAINT TRIGGER refuse_pips AFTER INSERT OR UPDATE OR DELETE ON pips
				 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse()`,
				`CREATE CONSTRAINT TRIGGER refuse_obligations AFTER INSERT OR UPDATE OR DELETE ON obligations
				 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse()`)
		},
	}
	writes := []struct{ name, method, path, body string }{
		{"put billing policies", http.MethodPut, policiesPath + "billing", ordersPolicies},
		{"put fresh policies", http.MethodPut, policiesPath + "fresh", ordersPolicies},
		{"put billing pips empty", http.MethodPut, pipsPath + "billing", `[]`},
		{"put fresh pips", http.MethodPut, pipsPath + "fresh", `[{"name":"subject.fresh","pipType":"TOKEN","claim":"fresh"}]`},
		{"post fresh pips", http.MethodPost, pipsPath + "fresh", `[{"name":"subject.fresh","pipType":"TOKEN","claim":"fresh"}]`},
		{"delete billing pips", http.MethodDelete, pipsPath + "billing", ""},
		{"import pips update existing", http.MethodPost, pipImportPath, `[{"name":"subject.tenant","pipType":"TOKEN","claim":"changed","domain":"billing"}]`},
		{"import pips insert new", http.MethodPost, pipImportPath, `[{"name":"subject.added","pipType":"TOKEN","claim":"added"}]`},
		{"replaceAll pips", http.MethodPut, pipReplaceAllPath, `[{"name":"subject.replaced","pipType":"TOKEN","claim":"replaced"}]`},
		{"delete single pip", http.MethodDelete, pipDeleteBase + "subject.tenant", ""},
		{"put billing obligations replace", http.MethodPut, "/access/v2/obligations/domainObligations/billing", `[{"id":"22222222-2222-4222-8222-222222222222","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["a"]}]`},
		{"put billing obligations clear", http.MethodPut, "/access/v2/obligations/domainObligations/billing", `[]`},
		{"put fresh obligations insert", http.MethodPut, "/access/v2/obligations/domainObligations/fresh", `[{"id":"33333333-3333-4333-8333-333333333333","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"FULL_ACCESS"}]`},
		{"post permissions assign multi-pip and auto-create", http.MethodPost, permissionsAssignPath, `{"role":"ROLE_ADMIN","mapping":[{"permission":"p2","pipNames":["subject.permissions.billing"]},{"permission":"p3"}]}`},
	}
	for name, failure := range failures {
		for _, w := range writes {
			t.Run(name+" "+w.name, func(t *testing.T) {
				config := migratedDatabase(t)
				mux := serverOn(t, config, discardLog{})
				seed(t, mux)
				if rec := do(t, mux, http.MethodPut, "/access/v2/obligations/domainObligations/billing",
					`[{"id":"11111111-1111-4111-8111-111111111111","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`); rec.Code != http.StatusOK {
					t.Fatalf("seed billing obligations = %d %s", rec.Code, rec.Body)
				}
				if rec := do(t, mux, http.MethodPut, pipsPath+"perm",
					`[{"name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_ADMIN":["p1"]}}}]`); rec.Code != http.StatusCreated {
					t.Fatalf("seed perm PIP = %d %s", rec.Code, rec.Body)
				}
				before := stored(t, config)
				failure(t, config)
				rec := do(t, serverOn(t, config, discardLog{}), w.method, w.path, w.body)
				if rec.Code != http.StatusInternalServerError || rec.Body.String() != internalErrorBody {
					t.Errorf("%s %s = %d %q, want 500 %q", w.method, w.path, rec.Code, rec.Body, internalErrorBody)
				}
				if got := stored(t, config); got != before {
					t.Errorf("after the failed %s %s the database holds\n%s\nwant the state before it\n%s",
						w.method, w.path, got, before)
				}
			})
		}
	}
}

// internalErrorBody is the whole body of a 500 the store caused.
const internalErrorBody = `{"message":"internal error","errors":[]}`

// serviceUnavailableBody is the whole body of a 503 a v3 DB read failure caused.
const serviceUnavailableBody = `{"message":"service unavailable","errors":[]}`

type route struct{ method, path, body string }

// northboundStoreRoutes are the northbound routes that call the store (500 on
// DB error).
var northboundStoreRoutes = []route{
	{http.MethodGet, policiesPath + "billing", ""},
	{http.MethodPut, policiesPath + "billing", billingPolicies},
	{http.MethodGet, pipsPath + "billing", ""},
	{http.MethodPut, pipsPath + "billing", `[]`},
	{http.MethodPost, pipsPath + "fresh", `[{"name":"subject.fresh","pipType":"TOKEN","claim":"fresh"}]`},
	{http.MethodDelete, pipsPath + "billing", ""},
	{http.MethodPost, pipImportPath, `[{"name":"subject.fresh","pipType":"TOKEN","claim":"fresh"}]`},
	{http.MethodGet, pipExportPath, ""},
	{http.MethodPut, pipReplaceAllPath, `[]`},
	{http.MethodDelete, pipDeleteBase + "b", ""},
}

// v3StoreRoutes are the v3 distribution routes (503 on DB error per ADR-0110 R12).
var v3StoreRoutes = []route{
	{http.MethodGet, v3PolicySetsPath, ""},
	{http.MethodGet, v3PIPsPath, ""},
}

// A route whose store call fails answers 500 on northbound routes and 503 on v3
// distribution routes (ADR-0110 R12) with a body that carries no text of the
// error, and logs the error. The failure is a query PostgreSQL refuses, a pool
// that cannot be had at all, or a pool lookup that ends only with the context
// of the service, from which the context of each request derives.
func TestRoutes_AStoreErrorAnswers500WithoutItsText(t *testing.T) {
	failures := map[string]struct {
		open   func(t *testing.T) Open
		logHas string
		// deadline, when set, ends the context of the service that long after
		// the application is built.
		deadline time.Duration
	}{
		"PostgreSQL refuses every query": {
			open: func(t *testing.T) Open {
				return poolOn(t, asRole(t, migratedDatabase(t), "noaccess"))
			},
			logHas: "permission denied",
		},
		"PostgreSQL refuses the documents but not the state": {
			open: func(t *testing.T) Open {
				return poolOn(t, asRole(t, migratedDatabase(t), "stateonly",
					"GRANT SELECT, UPDATE ON admin_state, collection_state, collection_sizes TO {role}",
					"GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_collection_sizes TO {role}"))
			},
			logHas: "permission denied",
		},
		"no pool": {
			open: func(*testing.T) Open {
				return func(context.Context) (*bun.DB, error) { return nil, errors.New("no pool in this test") }
			},
			logHas: "no pool in this test",
		},
		"the pool lookup outlasts the context of the service": {
			open: func(*testing.T) Open {
				return func(ctx context.Context) (*bun.DB, error) {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(5 * time.Second):
						return nil, errors.New("the context of the request did not reach Open")
					}
				}
			},
			logHas:   "context deadline exceeded",
			deadline: 500 * time.Millisecond,
		},
	}
	for name, failure := range failures {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if failure.deadline != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, failure.deadline)
				t.Cleanup(cancel)
			}
			log := &recordLog{}
			mux := handlerWithContext(t, ctx, newServer(t, failure.open(t), log, "acme").PublicPort())
			answerStoreFailure(t, mux, log, northboundStoreRoutes, v3StoreRoutes, failure.logHas)
		})
	}
}

// A read of the documents that fails after its first row came, here at the
// second policy set and the second PIP, which a row-level security policy
// refuses, answers 500 on northbound routes and 503 on v3 routes rather than
// the rows before the failure.
func TestRoutes_AReadThatFailsMidwayAnswers500(t *testing.T) {
	config := migratedDatabase(t)
	exec(t, config,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		 ('acme', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing', '{"policySetId":"11111111-1111-1111-1111-111111111111"}'),
		 ('acme', '22222222-2222-2222-2222-222222222222', 'ACTIVE', 'SIMPLIFIED', 'billing', '{"policySetId":"22222222-2222-2222-2222-222222222222"}')`,
		`INSERT INTO pips (tenant, name, domain, document) VALUES
		 ('acme', 'a', 'billing', '{"name":"a"}'), ('acme', 'b', 'billing', '{"name":"b"}')`,
		`CREATE FUNCTION refuse_row(key text) RETURNS boolean LANGUAGE plpgsql AS $$
		 BEGIN
		   IF key IN ('22222222-2222-2222-2222-222222222222', 'b') THEN RAISE EXCEPTION 'refused row'; END IF;
		   RETURN true;
		 END $$`,
		`ALTER TABLE policy_sets ENABLE ROW LEVEL SECURITY`,
		`CREATE POLICY reads ON policy_sets FOR SELECT USING (refuse_row(id::text))`,
		`ALTER TABLE pips ENABLE ROW LEVEL SECURITY`,
		`CREATE POLICY reads ON pips FOR SELECT USING (refuse_row(name))`,
	)
	reader := asRole(t, config, "midway",
		"GRANT SELECT, INSERT, DELETE ON policy_sets, pips TO {role}",
		"GRANT SELECT, UPDATE ON admin_state, collection_state, collection_sizes TO {role}",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_collection_sizes TO {role}")
	log := &recordLog{}
	answerStoreFailure(t, serverOn(t, reader, log), log, northboundStoreRoutes, v3StoreRoutes, "refused row")
}

// answerStoreFailure checks 500 with [internalErrorBody] for nbRoutes, 503 with
// [serviceUnavailableBody] for v3Routes, and verifies one logged error line per
// request containing logHas.
func answerStoreFailure(t *testing.T, mux http.Handler, log *recordLog, nbRoutes, v3Routes []route, logHas string) {
	t.Helper()
	for _, r := range nbRoutes {
		rec := do(t, mux, r.method, r.path, r.body)
		if rec.Code != http.StatusInternalServerError || rec.Body.String() != internalErrorBody {
			t.Errorf("%s %s = %d %q, want 500 %q", r.method, r.path, rec.Code, rec.Body, internalErrorBody)
		}
	}
	for _, r := range v3Routes {
		rec := do(t, mux, r.method, r.path, r.body)
		if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != serviceUnavailableBody {
			t.Errorf("%s %s = %d %q, want 503 %q", r.method, r.path, rec.Code, rec.Body, serviceUnavailableBody)
		}
	}
	lines := log.lines()
	total := len(nbRoutes) + len(v3Routes)
	if len(lines) != total {
		t.Errorf("logged %d errors for %d failed requests: %q", len(lines), total, lines)
	}
	for _, line := range lines {
		if !strings.Contains(line, logHas) {
			t.Errorf("logged %q, want the error, with %q", line, logHas)
		}
	}
}

// answer500 sends each of routes to mux and fails t unless each answers 500
// with [internalErrorBody] and log holds one error line for each. Every line
// must contain logHas.
func answer500(t *testing.T, mux http.Handler, log *recordLog, routes []route, logHas string) {
	t.Helper()
	for _, r := range routes {
		rec := do(t, mux, r.method, r.path, r.body)
		if rec.Code != http.StatusInternalServerError || rec.Body.String() != internalErrorBody {
			t.Errorf("%s %s = %d %q, want 500 %q", r.method, r.path, rec.Code, rec.Body, internalErrorBody)
		}
	}
	lines := log.lines()
	if len(lines) != len(routes) {
		t.Errorf("logged %d errors for %d failed requests: %q", len(lines), len(routes), lines)
	}
	for _, line := range lines {
		if !strings.Contains(line, logHas) {
			t.Errorf("logged %q, want the error, with %q", line, logHas)
		}
	}
}

// A stored document that the model cannot read, as a policy set whose
// policies is a number, answers 500 on the v3 route that serves it.
func TestV3_AStoredDocumentOutsideTheModelAnswers500(t *testing.T) {
	config := migratedDatabase(t)
	exec(t, config,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		 ('acme', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing',
		  '{"policySetId":"11111111-1111-1111-1111-111111111111","policies":1}')`,
		`INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'a', 'billing', '{"name":1}')`)
	log := &recordLog{}
	answer500(t, serverOn(t, config, log), log,
		[]route{{http.MethodGet, v3PolicySetsPath, ""}, {http.MethodGet, v3PIPsPath, ""}}, "cannot unmarshal")
}

func TestV3DocOfStoredSet_SQLDomainEmptyPreservesExplicitEmptyAndOmitsAbsent(t *testing.T) {
	const id = "11111111-1111-4111-8111-111111111111"

	// SQL domain = '' (Valid=true, String="") with absent JSON "domain" must NOT hit
	// the fast path; it re-encodes with explicit "domain":"" matching SQL.
	absent := model.PolicySet{PolicySetID: id, Name: "Absent", Status: "ACTIVE", Type: "DEFAULT"}
	absentCanon, err := document(absent)
	if err != nil {
		t.Fatalf("document(absent): %v", err)
	}
	gotSQLEmpty, err := v3DocOfStoredSet(&storedSet{
		id:        id,
		status:    "ACTIVE",
		typ:       "DEFAULT",
		domain:    sql.NullString{String: "", Valid: true},
		set:       absent,
		canonical: absentCanon,
	})
	if err != nil {
		t.Fatalf("v3DocOfStoredSet(absent, sql=\"\") error = %v", err)
	}
	if !strings.Contains(string(gotSQLEmpty), `"domain":""`) {
		t.Errorf("v3DocOfStoredSet(absent, sql=\"\") = %s, want domain:\"\"", gotSQLEmpty)
	}

	// SQL domain = NULL with absent JSON "domain" keeps "domain" omitted.
	gotSQLNullAbsent, err := v3DocOfStoredSet(&storedSet{
		id:        id,
		status:    "ACTIVE",
		typ:       "DEFAULT",
		domain:    sql.NullString{},
		set:       absent,
		canonical: absentCanon,
	})
	if err != nil {
		t.Fatalf("v3DocOfStoredSet(absent, sql=NULL) error = %v", err)
	}
	if strings.Contains(string(gotSQLNullAbsent), `"domain"`) {
		t.Errorf("v3DocOfStoredSet(absent, sql=NULL) = %s, want domain omitted", gotSQLNullAbsent)
	}

	// SQL domain = NULL with explicit JSON "domain":"" preserves "domain":"".
	emptyStr := ""
	explicitEmpty := model.PolicySet{PolicySetID: id, Name: "Empty", Status: "ACTIVE", Type: "DEFAULT", Domain: &emptyStr}
	emptyCanon, err := document(explicitEmpty)
	if err != nil {
		t.Fatalf("document(explicitEmpty): %v", err)
	}
	gotSQLNullEmpty, err := v3DocOfStoredSet(&storedSet{
		id:        id,
		status:    "ACTIVE",
		typ:       "DEFAULT",
		domain:    sql.NullString{},
		set:       explicitEmpty,
		canonical: emptyCanon,
	})
	if err != nil {
		t.Fatalf("v3DocOfStoredSet(explicitEmpty, sql=NULL) error = %v", err)
	}
	if !strings.Contains(string(gotSQLNullEmpty), `"domain":""`) {
		t.Errorf("v3DocOfStoredSet(explicitEmpty, sql=NULL) = %s, want domain:\"\"", gotSQLNullEmpty)
	}

	// SQL domain = NULL with stale non-empty JSON "domain":"stale" clears "domain".
	stale := "stale"
	staleSet := model.PolicySet{PolicySetID: id, Name: "Stale", Status: "ACTIVE", Type: "DEFAULT", Domain: &stale}
	staleCanon, err := document(staleSet)
	if err != nil {
		t.Fatalf("document(stale): %v", err)
	}
	gotStale, err := v3DocOfStoredSet(&storedSet{
		id:        id,
		status:    "ACTIVE",
		typ:       "DEFAULT",
		domain:    sql.NullString{},
		set:       staleSet,
		canonical: staleCanon,
	})
	if err != nil {
		t.Fatalf("v3DocOfStoredSet(stale, sql=NULL) error = %v", err)
	}
	if strings.Contains(string(gotStale), `"domain"`) {
		t.Errorf("v3DocOfStoredSet(stale, sql=NULL) = %s, want stale domain cleared", gotStale)
	}
}
