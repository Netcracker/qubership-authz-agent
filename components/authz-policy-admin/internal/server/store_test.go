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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/pgtest"
)

const (
	policiesPath = "/access/v1/simplifiedPolicies/domainPolicies/"
	pipsPath     = "/access/v1/simplifiedPolicies/domainPIPs/"
	// defaultTenantPath is the path of the default tenant, which the test
	// servers serve as acme.
	defaultTenantPath = "/access/v1/technical/defaultTenant"
)

const bssPolicies = `[
  {"component":"BSS","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}
]`

const ossPolicies = `[
  {"component":"OSS","resourceType":"Ticket","operation":"UPDATE","roles":["ROLE_ENGINEER"]}
]`

// Uploading one domain must not disturb another. This is the whole reason the
// store is keyed by the domain from the request path rather than holding one flat
// list: access-control scopes `PUT .../domainPolicies/BSS` to BSS, and the export
// the agent pulls is the union.
func TestDomainsAreIndependentAndExportIsTheUnion(t *testing.T) {
	mux := newTestServer(t)

	if rec := do(t, mux, http.MethodPut, policiesPath+"BSS", bssPolicies); rec.Code != http.StatusOK {
		t.Fatalf("BSS upload: got %d, body %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, mux, http.MethodPut, policiesPath+"OSS", ossPolicies); rec.Code != http.StatusOK {
		t.Fatalf("OSS upload: got %d, body %s", rec.Code, rec.Body.String())
	}

	// Each domain still reads back its own content.
	for domain, want := range map[string]string{"BSS": "Invoice", "OSS": "Ticket"} {
		rec := do(t, mux, http.MethodGet, policiesPath+domain, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: got %d", domain, rec.Code)
		}
		var items []simplifiedPolicy
		decode(t, rec.Body.Bytes(), &items)
		if len(items) != 1 || items[0].ResourceType != want {
			t.Errorf("GET %s returned %+v, want one policy on %s", domain, items, want)
		}
	}

	// The v3 export carries both, so the agent applies both.
	var resp v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "").Body.Bytes(), &resp)
	domains := map[string]bool{}
	for _, ps := range resp.PolicySets {
		domains[ps.Domain] = true
	}
	if !domains["BSS"] || !domains["OSS"] {
		t.Errorf("v3 export covers %v, want both BSS and OSS", domains)
	}
}

// An unknown domain reads as an empty collection, which is what access-control
// answers for a domain nobody has uploaded yet.
func TestUnknownDomainReadsEmpty(t *testing.T) {
	mux := newTestServer(t)
	rec := do(t, mux, http.MethodGet, policiesPath+"NOPE", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rec.Code)
	}
	var items []simplifiedPolicy
	decode(t, rec.Body.Bytes(), &items)
	if len(items) != 0 {
		t.Errorf("got %d policies for an unused domain, want 0", len(items))
	}
}

// The hash identifies content, not upload count: re-uploading the same policies
// formatted differently must not make the puller re-apply them.
func TestHashIsContentBased(t *testing.T) {
	mux := newTestServer(t)

	do(t, mux, http.MethodPut, policiesPath+"BSS", bssPolicies)
	original := hashOf(t, mux)

	reformatted := `[{"operation":"READ","roles":["ROLE_ADMIN"],"resourceType":"Invoice","component":"BSS"}]`
	do(t, mux, http.MethodPut, policiesPath+"BSS", reformatted)
	if got := hashOf(t, mux); got != original {
		t.Errorf("hash changed on a semantically identical upload: %q → %q", original, got)
	}

	changed := `[{"component":"BSS","resourceType":"Invoice","operation":"UPDATE","roles":["ROLE_ADMIN"]}]`
	do(t, mux, http.MethodPut, policiesPath+"BSS", changed)
	if got := hashOf(t, mux); got == original {
		t.Errorf("hash unchanged after the policies changed: %q", got)
	}
}

// Policies and PIPs carry independent hashes, so a PIP upload does not make the
// puller believe the policy set changed.
func TestPolicyAndPIPHashesAreIndependent(t *testing.T) {
	mux := newTestServer(t)

	do(t, mux, http.MethodPut, policiesPath+"BSS", bssPolicies)
	policiesHash := hashOf(t, mux)

	do(t, mux, http.MethodPut, pipsPath+"BSS", `[{"name":"tenant","pipType":"TOKEN","claim":"tenant_id"}]`)
	if got := hashOf(t, mux); got != policiesHash {
		t.Errorf("policy hash moved on a PIP upload: %q → %q", policiesHash, got)
	}

	var pipsResp v3PIPsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/pips", "").Body.Bytes(), &pipsResp)
	if pipsResp.Hash == policiesHash {
		t.Error("PIP and policy hashes are identical; they must be computed per collection")
	}
}

// A domain outside the pattern of domain names is refused rather than changed
// into a domain the caller did not name.
func TestInvalidDomainIsRejected(t *testing.T) {
	mux := newTestServer(t)

	// Reach the handler and fail validation.
	for _, domain := range []string{"has%20space", "sub%2Fdir", "quote%27", strings.Repeat("x", 65)} {
		rec := do(t, mux, http.MethodPut, policiesPath+domain, bssPolicies)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("domain %q: got %d, want 400", domain, rec.Code)
		}
	}

	// `.` and `..` never reach the handler: the server removes them from the
	// path, and the path left matches no route.
	for _, domain := range []string{".", ".."} {
		rec := do(t, mux, http.MethodPut, policiesPath+domain, bssPolicies)
		if rec.Code != http.StatusNotFound {
			t.Errorf("domain %q: got %d, want 404", domain, rec.Code)
		}
	}
}

// access-control serves POST / PATCH / DELETE on the PIP path. This stub does
// not, and says so with 405 and an Allow header instead of a silent 404.
func TestUnsupportedMethodsAnswer405(t *testing.T) {
	mux := newTestServer(t)
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, pipsPath + "BSS"},
		{http.MethodPatch, pipsPath + "BSS"},
		{http.MethodDelete, pipsPath + "BSS"},
		{http.MethodPost, policiesPath + "BSS"},
	} {
		rec := do(t, mux, tc.method, tc.path, `[]`)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: got %d, want 405", tc.method, tc.path, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != "GET, PUT, HEAD" {
			t.Errorf("%s %s: Allow header %q, want \"GET, PUT, HEAD\"", tc.method, tc.path, allow)
		}
	}
}

// The v3 export is the agent's entry point and must keep rejecting an anonymous
// caller, because the real access-control does.
func TestV3ExportRequiresAuthorizationHeader(t *testing.T) {
	mux := newTestServer(t)
	for _, p := range []string{"/access/v3/config/policySets", "/access/v3/config/pips"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without Authorization: got %d, want 401", p, rec.Code)
		}
	}
}

// A new server over the database of an earlier one, as after a restart or on
// another replica, serves the same documents under the same hashes and
// revision. The puller keeps the hash it applied, so a hash that changed
// with no change of the documents makes it fetch again for nothing.
func TestRestart_ServesWhatTheDatabaseHolds(t *testing.T) {
	config := migratedDatabase(t)
	first := serverOn(t, config, discardLog{})
	for path, body := range map[string]string{
		policiesPath + "SALES": bssPolicies,
		policiesPath + "OSS":   ossPolicies,
		pipsPath + "SALES":     `[{"name":"tenant","pipType":"TOKEN","claim":"tenant_id"}]`,
		pipsPath + "OSS":       `[{"name":"region","pipType":"TOKEN","claim":"region"}]`,
	} {
		if rec := do(t, first, http.MethodPut, path, body); rec.Code != http.StatusOK {
			t.Fatalf("PUT %s = %d %s", path, rec.Code, rec.Body)
		}
	}
	before := snapshot(t, first)

	if got := snapshot(t, serverOn(t, config, discardLog{})); got != before {
		t.Errorf("a new server answers\n%s\nwant what the first one answered\n%s", got, before)
	}

	var body string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT convert_from(body, 'UTF8') FROM stub_domain_documents WHERE kind = 'policies' AND domain = 'SALES'`,
	).Scan(&body); err != nil {
		t.Fatalf("read the stored body: %v", err)
	}
	if body != bssPolicies {
		t.Errorf("stored body = %q, want the body of the PUT byte for byte, %q", body, bssPolicies)
	}
}

// Two servers on one database, as two replicas are, write at the same time.
// Each PUT gets a revision of its own, none is lost, and both servers then
// report the same state, whatever isolation level the database defaults to.
func TestReplicas_WritingTogetherLoseNoRevision(t *testing.T) {
	for _, isolation := range []string{"read committed", "serializable"} {
		t.Run(isolation, func(t *testing.T) {
			config := migratedDatabase(t)
			config.RuntimeParams["default_transaction_isolation"] = isolation
			writeTogether(t, config)
		})
	}
}

func writeTogether(t *testing.T, config *pgx.ConnConfig) {
	const putsPerReplica = 20
	replicas := []http.Handler{serverOn(t, config, discardLog{}), serverOn(t, config, discardLog{})}

	var (
		mu        sync.Mutex
		revisions []int64
		wg        sync.WaitGroup
	)
	for r, mux := range replicas {
		for i := range putsPerReplica {
			wg.Add(1)
			go func() {
				defer wg.Done()
				path := fmt.Sprintf("%sR%d-%d", policiesPath, r, i)
				rec := do(t, mux, http.MethodPut, path, bssPolicies)
				var got struct {
					Revision int64 `json:"revision"`
				}
				if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
					t.Errorf("PUT %s = %d %s", path, rec.Code, rec.Body)
					return
				}
				mu.Lock()
				revisions = append(revisions, got.Revision)
				mu.Unlock()
			}()
		}
	}
	wg.Wait()

	slices.Sort(revisions)
	want := make([]int64, 2*putsPerReplica)
	for i := range want {
		want[i] = int64(i + 1)
	}
	if !slices.Equal(revisions, want) {
		t.Errorf("the PUTs answered revisions %v, want each of 1 to %d once", revisions, len(want))
	}
	first, second := statusOf(t, replicas[0]), statusOf(t, replicas[1])
	if first != second {
		t.Errorf("the replicas report different states:\n%s\n%s", first, second)
	}
	var st struct {
		Revision int64    `json:"revision"`
		Domains  []string `json:"domains"`
	}
	decode(t, []byte(first), &st)
	if st.Revision != int64(len(want)) || len(st.Domains) != len(want) {
		t.Errorf("status = %s, want revision %d and %d domains", first, len(want), len(want))
	}
}

// GET /authz-policy-admin/hash reads the revision and the documents with two
// queries, and reports the state of one moment when a PUT commits between
// them: its revision, its hashes, and its domains all leave the PUT out.
func TestHash_ReportsOneCommittedState(t *testing.T) {
	config := migratedDatabase(t)
	writer := serverOn(t, config, discardLog{})
	if rec := do(t, writer, http.MethodPut, policiesPath+"SALES", bssPolicies); rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	srv := New(poolOn(t, config), discardLog{}, "acme")
	reader := handlerFor(t, srv.PublicPort())
	before := statusOf(t, reader)

	var once sync.Once
	srv.st.afterRevision = func() {
		once.Do(func() {
			if rec := do(t, writer, http.MethodPut, pipsPath+"OSS", `[]`); rec.Code != http.StatusOK {
				t.Errorf("PUT between the two queries = %d %s", rec.Code, rec.Body)
			}
		})
	}
	if got := statusOf(t, reader); got != before {
		t.Errorf("with a PUT committed between its queries, the status route answered\n%s\nwant the state before the PUT\n%s",
			got, before)
	}
	srv.st.afterRevision = nil
	if got := statusOf(t, reader); got == before {
		t.Errorf("after the PUT the status route still answers %s", got)
	}
}

// A PUT whose transaction fails, at the write of the document after the
// revision was incremented or at its COMMIT, answers 500, and the database
// keeps the documents and the revision it held before the PUT. Another
// server, which has none of the first one's memory, reports the earlier
// state.
func TestPut_AFailedWriteLeavesTheStoredState(t *testing.T) {
	failures := map[string]func(t *testing.T, config *pgx.ConnConfig) *pgx.ConnConfig{
		"the write of the document is refused": refuseDocumentWrites,
		"the commit is refused":                refuseCommits,
	}
	for name, failure := range failures {
		for _, path := range []string{policiesPath + "SALES", policiesPath + "FRESH", pipsPath + "SALES", pipsPath + "FRESH"} {
			t.Run(name+"/"+path, func(t *testing.T) {
				config := migratedDatabase(t)
				healthy := serverOn(t, config, discardLog{})
				do(t, healthy, http.MethodPut, policiesPath+"SALES", bssPolicies)
				do(t, healthy, http.MethodPut, pipsPath+"SALES", `[{"name":"tenant","pipType":"TOKEN","claim":"tenant_id"}]`)
				before := snapshot(t, healthy)

				failing := serverOn(t, failure(t, config), discardLog{})
				rec := do(t, failing, http.MethodPut, path, ossPolicies)
				if rec.Code != http.StatusInternalServerError || rec.Body.String() != internalErrorBody {
					t.Errorf("PUT %s = %d %q, want 500 %q", path, rec.Code, rec.Body, internalErrorBody)
				}
				if got := snapshot(t, serverOn(t, config, discardLog{})); got != before {
					t.Errorf("after the failed PUT the database holds\n%s\nwant the state before it\n%s", got, before)
				}
			})
		}
	}
}

// refuseDocumentWrites returns a configuration for config's database whose
// role may read the documents but not write them.
func refuseDocumentWrites(t *testing.T, config *pgx.ConnConfig) *pgx.ConnConfig {
	return asRole(t, config, "nowrite",
		"GRANT SELECT ON stub_domain_documents TO {role}",
		"GRANT SELECT, UPDATE ON stub_state TO {role}")
}

// refuseCommits makes config's database refuse to commit a transaction that
// inserted or updated a document, and returns config.
func refuseCommits(t *testing.T, config *pgx.ConnConfig) *pgx.ConnConfig {
	admin := pgtest.Connect(t, config)
	for _, s := range []string{
		`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN RAISE EXCEPTION 'refused at commit'; END $$`,
		`CREATE CONSTRAINT TRIGGER refuse_at_commit AFTER INSERT OR UPDATE ON stub_domain_documents
		 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse()`,
	} {
		if _, err := admin.Exec(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return config
}

// internalErrorBody is the whole body of a 500 the store caused.
const internalErrorBody = `{"message":"internal error","errors":[]}`

// A route whose store call fails answers 500 with a body that carries no text
// of the error, and logs the error. The failure is a query PostgreSQL
// refuses, a pool that cannot be had at all, or a pool lookup that ends only
// with the context of the service, from which the context of each request
// derives.
func TestRoutes_AStoreErrorAnswers500WithoutItsText(t *testing.T) {
	routes := []route{
		{http.MethodGet, policiesPath + "SALES", ""},
		{http.MethodPut, policiesPath + "SALES", bssPolicies},
		{http.MethodGet, pipsPath + "SALES", ""},
		{http.MethodPut, pipsPath + "SALES", `[]`},
		{http.MethodGet, "/access/v3/config/policySets", ""},
		{http.MethodGet, "/access/v3/config/pips", ""},
		{http.MethodGet, "/authz-policy-admin/hash", ""},
	}
	failures := map[string]struct {
		open   func(t *testing.T) Open
		logHas string
		// deadline, when set, ends the context of the service that long after
		// the application is built.
		deadline time.Duration
	}{
		"PostgreSQL refuses the query": {
			open: func(t *testing.T) Open {
				return poolOn(t, asRole(t, migratedDatabase(t), "noaccess"))
			},
			logHas: "permission denied",
		},
		"PostgreSQL refuses the documents but not the revision": {
			open: func(t *testing.T) Open {
				return poolOn(t, asRole(t, migratedDatabase(t), "stateonly", "GRANT SELECT, UPDATE ON stub_state TO {role}"))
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
			answer500(t, handlerWithContext(t, ctx, New(failure.open(t), log, "acme").PublicPort()), log, routes, failure.logHas)
		})
	}
}

// A read of the documents that fails after its first row came, here at the
// rows of OSS, which a row-level security policy refuses after those of CRM,
// answers 500 rather than the rows before the failure.
func TestRoutes_AReadThatFailsMidwayAnswers500(t *testing.T) {
	config := migratedDatabase(t)
	admin := pgtest.Connect(t, config)
	for _, s := range []string{
		`INSERT INTO stub_domain_documents (kind, domain, body) VALUES ('` + kindPolicies + `', 'CRM', '[]'), ('` +
			kindPIPs + `', 'CRM', '[]'), ('` + kindPolicies + `', 'OSS', '[]'), ('` + kindPIPs + `', 'OSS', '[]')`,
		`CREATE FUNCTION refuse_row(domain text) RETURNS boolean LANGUAGE plpgsql AS $$
		 BEGIN
		   IF domain = 'OSS' THEN RAISE EXCEPTION 'refused row'; END IF;
		   RETURN true;
		 END $$`,
		`ALTER TABLE stub_domain_documents ENABLE ROW LEVEL SECURITY`,
		`CREATE POLICY reads ON stub_domain_documents FOR SELECT USING (refuse_row(domain))`,
		`CREATE POLICY inserts ON stub_domain_documents FOR INSERT WITH CHECK (true)`,
		`CREATE POLICY updates ON stub_domain_documents FOR UPDATE USING (true)`,
	} {
		if _, err := admin.Exec(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	reader := asRole(t, config, "midway",
		"GRANT SELECT, INSERT, UPDATE ON stub_domain_documents TO {role}",
		"GRANT SELECT, UPDATE ON stub_state TO {role}")
	log := &recordLog{}
	answer500(t, serverOn(t, reader, log), log, []route{
		{http.MethodGet, "/access/v3/config/policySets", ""},
		{http.MethodGet, "/access/v3/config/pips", ""},
		{http.MethodGet, "/authz-policy-admin/hash", ""},
		{http.MethodPut, policiesPath + "SALES", ossPolicies},
	}, "refused row")
}

type route struct{ method, path, body string }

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

// A stored body that does not parse takes only its own domain out of what the
// server serves: the export, the domains of the status route, and a GET of
// the domain, which reads as an empty array. A body that is valid JSON with
// one item of the wrong type counts as malformed too, although the decoder
// fills in the items around it.
func TestMalformedStoredBodySkipsOnlyThatDomain(t *testing.T) {
	config := migratedDatabase(t)
	admin := pgtest.Connect(t, config)
	for _, row := range []struct{ kind, domain, body string }{
		{kindPolicies, "SALES", `[{"component":"SALES","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`},
		{kindPolicies, "BROKEN", "{not json"},
		{kindPolicies, "PARTIAL", `[{"component":"PARTIAL","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}, 5]`},
		{kindPIPs, "BROKEN", "{not json"},
	} {
		if _, err := admin.Exec(context.Background(),
			`INSERT INTO stub_domain_documents (kind, domain, body) VALUES ($1, $2, $3)`,
			row.kind, row.domain, []byte(row.body)); err != nil {
			t.Fatalf("seed %s of %s: %v", row.kind, row.domain, err)
		}
	}
	log := &recordLog{}
	mux := serverOn(t, config, log)

	var resp v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "").Body.Bytes(), &resp)
	if len(resp.PolicySets) != 1 || resp.PolicySets[0].Domain != "SALES" {
		t.Errorf("the export holds %+v, want only the SALES policy set", resp.PolicySets)
	}
	var st struct {
		Domains []string `json:"domains"`
	}
	decode(t, []byte(statusOf(t, mux)), &st)
	if !slices.Equal(st.Domains, []string{"SALES"}) {
		t.Errorf("domains = %q, want [SALES]", st.Domains)
	}
	for _, path := range []string{policiesPath + "PARTIAL", pipsPath + "BROKEN"} {
		if rec := do(t, mux, http.MethodGet, path, ""); rec.Code != http.StatusOK || rec.Body.String() != "[]" {
			t.Errorf("GET %s = %d %q, want 200 []", path, rec.Code, rec.Body)
		}
	}
	if lines := log.lines(); len(lines) == 0 || !strings.Contains(strings.Join(lines, "\n"), `domain "PARTIAL"`) {
		t.Errorf("logged %q, want a line that names the domain PARTIAL", lines)
	}
}

// statusOf returns the body of GET /authz-policy-admin/hash.
func statusOf(t *testing.T, mux http.Handler) string {
	t.Helper()
	rec := do(t, mux, http.MethodGet, "/authz-policy-admin/hash", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /authz-policy-admin/hash = %d %s", rec.Code, rec.Body)
	}
	return rec.Body.String()
}

// snapshot returns what every read route of mux answers for the domains SALES,
// OSS, and FRESH, with the time of the v3 answers removed.
func snapshot(t *testing.T, mux http.Handler) string {
	t.Helper()
	var b strings.Builder
	for _, path := range []string{
		"/authz-policy-admin/hash", "/access/v3/config/policySets", "/access/v3/config/pips",
		policiesPath + "SALES", policiesPath + "OSS", policiesPath + "FRESH",
		pipsPath + "SALES", pipsPath + "OSS", pipsPath + "FRESH",
	} {
		rec := do(t, mux, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body)
		}
		b.WriteString(path + " " + goldenTimestamp.ReplaceAllString(rec.Body.String(), "") + "\n")
	}
	return b.String()
}

// The status route reports the domains the store holds, which is the first
// thing anyone debugging "my policies did not arrive" wants to see.
func TestHashEndpointListsDomains(t *testing.T) {
	mux := newTestServer(t)
	do(t, mux, http.MethodPut, policiesPath+"SALES", ossPolicies)
	do(t, mux, http.MethodPut, pipsPath+"OSS", `[]`)

	var status struct {
		Domains []string `json:"domains"`
		Hash    string   `json:"hash"`
	}
	decode(t, do(t, mux, http.MethodGet, "/authz-policy-admin/hash", "").Body.Bytes(), &status)
	if fmt.Sprint(status.Domains) != "[OSS SALES]" {
		t.Errorf("domains %v, want [OSS SALES]", status.Domains)
	}
	if status.Hash == "" {
		t.Error("hash is empty")
	}
}

func hashOf(t *testing.T, mux http.Handler) string {
	t.Helper()
	var resp v3PolicySetsResponse
	decode(t, do(t, mux, http.MethodGet, "/access/v3/config/policySets", "").Body.Bytes(), &resp)
	return resp.Hash
}

func decode(t *testing.T, raw []byte, into any) {
	t.Helper()
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("decode response: %v (%s)", err, raw)
	}
}
