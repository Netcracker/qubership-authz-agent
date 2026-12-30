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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/internal/acconfig"
	"authz-agent/internal/simplifiedpolicies"
)

// envelope is a v3 answer, its list kept as the bytes the answer holds.
type envelope struct {
	Hash                      string          `json:"hash"`
	LastModificationTimestamp string          `json:"lastModificationTimestamp"`
	PolicySets                json.RawMessage `json:"policySets"`
	PIPs                      json.RawMessage `json:"pips"`
}

// v3 GETs path from mux and fails t unless it answers 200 with an envelope.
func v3(t *testing.T, mux http.Handler, path string) envelope {
	t.Helper()
	rec := request(t, mux, http.MethodGet, path, "")
	var e envelope
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &e) != nil {
		t.Fatalf("GET %s = %d %s, want 200 with an envelope", path, rec.Code, rec.Body)
	}
	return e
}

// modified returns the time of e.
func (e envelope) modified(t *testing.T) time.Time {
	t.Helper()
	at, err := time.Parse("2006-01-02T15:04:05.000000", e.LastModificationTimestamp)
	if err != nil {
		t.Fatalf("lastModificationTimestamp %q: %v", e.LastModificationTimestamp, err)
	}
	return at
}

// A PUT that leaves the served values as they are changes neither the
// revision nor the v3 answer; one that changes them changes the revision, the
// hash, and the time, and the time does not go back.
func TestV3_ChangesOnlyWithTheServedValues(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	seed(t, mux)
	first := v3(t, mux, v3PolicySetsPath)
	rev := revision(t, config, collectionPolicySets)

	request(t, mux, http.MethodPut, policiesPath+"billing", billingPolicies)
	if again := v3(t, mux, v3PolicySetsPath); again.Hash != first.Hash ||
		again.LastModificationTimestamp != first.LastModificationTimestamp ||
		string(again.PolicySets) != string(first.PolicySets) || revision(t, config, collectionPolicySets) != rev {
		t.Errorf("after the same PUT again, v3 = %+v, revision %d, want %+v, revision %d",
			again, revision(t, config, collectionPolicySets), first, rev)
	}

	time.Sleep(2 * time.Millisecond)
	request(t, mux, http.MethodPut, policiesPath+"billing",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_OTHER"]}]`)
	changed := v3(t, mux, v3PolicySetsPath)
	if changed.Hash == first.Hash || !changed.modified(t).After(first.modified(t)) ||
		revision(t, config, collectionPolicySets) != rev+1 {
		t.Errorf("after a PUT that changes billing, v3 = %+v and revision %d, want a new hash, a later time than %s, and revision %d",
			changed, revision(t, config, collectionPolicySets), first.LastModificationTimestamp, rev+1)
	}

	request(t, mux, http.MethodPut, policiesPath+"orders", `[]`)
	if got := revision(t, config, collectionPolicySets); got != rev+2 {
		t.Errorf("after PUT [] of the seeded orders, revision = %d, want %d", got, rev+2)
	}
}

// A PUT that waits for the lock of the writes records a time no earlier than
// the end of its wait.
func TestV3_TimeOfAWriteIsNotBeforeItsWaitForTheLock(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	holder := pgtest.Connect(t, config)
	tx, err := holder.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := tx.Exec(context.Background(), `SELECT 1 FROM admin_state WHERE id = 1 FOR UPDATE`); err != nil {
		t.Fatalf("lock admin_state: %v", err)
	}
	done := make(chan int)
	go func() { done <- do(t, mux, http.MethodPut, policiesPath+"billing", billingPolicies).Code }()
	waitForLockWait(t, config)
	var released time.Time
	if err := tx.QueryRow(context.Background(), `SELECT clock_timestamp()`).Scan(&released); err != nil {
		t.Fatalf("read clock_timestamp: %v", err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if code := <-done; code != http.StatusOK {
		t.Fatalf("PUT = %d, want 200", code)
	}
	if got := v3(t, mux, v3PolicySetsPath).modified(t); got.Before(released.UTC().Truncate(time.Microsecond)) {
		t.Errorf("lastModificationTimestamp = %s, want no earlier than the release of the lock, %s", got, released.UTC())
	}
}

// v3 answers the time and the policy sets of one committed state when a PUT
// commits between its read of the time and its read of the policy sets.
func TestV3_AnswersOneCommittedState(t *testing.T) {
	config := migratedDatabase(t)
	writer := serverOn(t, config, discardLog{})
	seed(t, writer)
	// Capture before from writer so reader's snapshot cache stays cold and
	// runs the REPEATABLE READ rebuild with afterRevision attached.
	before := request(t, writer, http.MethodGet, v3PolicySetsPath, "").Body.String()

	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	reader := handlerFor(t, srv.PublicPort())

	var once sync.Once
	srv.st.afterRevision = func() {
		once.Do(func() {
			if rec := do(t, writer, http.MethodPut, policiesPath+"orders", `[]`); rec.Code != http.StatusOK {
				t.Errorf("PUT between the two reads = %d %s", rec.Code, rec.Body)
			}
		})
	}
	if got := request(t, reader, http.MethodGet, v3PolicySetsPath, "").Body.String(); got != before {
		t.Errorf("with a PUT committed between its reads, v3 answered\n%s\nwant the state before the PUT\n%s", got, before)
	}
	srv.st.afterRevision = nil
	if got := request(t, reader, http.MethodGet, v3PolicySetsPath, "").Body.String(); got == before {
		t.Errorf("after the PUT v3 still answers %s", got)
	}
}

// v3 serves the ACTIVE roots of every tenant, a nested policy set in any
// status, each set, policy, and rule with the tenant of its row as tenantId,
// targets and conditions in the role form, and the 64-character canonical
// SHA-256 hex hash of the distributed content.
func TestV3_ServesThePolicySetsOfEveryTenant(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	request(t, mux, http.MethodPut, policiesPath+"billing?tenant_id=t2",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],"allowM2MAccess":true}]`)
	rule := `{"ruleId":"r","ruleType":"DEFAULT","effect":"ALLOW","target":"subject.isM2M","tenantId":"other"}`
	nested := func(id, status string) string {
		return `{"policySetId":"` + id + `","name":"n","type":"SIMPLIFIED","status":"` + status +
			`","combiningAlgorithm":"DENY_UNLESS_PERMIT"}`
	}
	exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('t1', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing',
		 '{"policySetId":"11111111-1111-1111-1111-111111111111","name":"s","type":"SIMPLIFIED","status":"ACTIVE",`+
		`"combiningAlgorithm":"DENY_UNLESS_PERMIT","tenantId":"other","policies":[{"policyId":"p","name":"p",`+
		`"combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[`+rule+`]}],"policySets":[`+
		nested("22222222-2222-2222-2222-222222222222", "INACTIVE")+`]}')`)
	served := v3(t, mux, v3PolicySetsPath)
	var sets []map[string]any
	if err := json.Unmarshal(served.PolicySets, &sets); err != nil {
		t.Fatalf("policySets: %v", err)
	}
	if len(sets) != 2 || sets[0]["tenantId"] != "t1" || sets[1]["tenantId"] != "t2" {
		t.Fatalf("policySets = %s, want the root of t1, then that of t2", served.PolicySets)
	}
	if n := strings.Count(string(served.PolicySets), `"tenantId"`); n != 7 {
		t.Errorf("policySets holds tenantId %d times, want once on each of 3 sets, 2 policies, 2 rules: %s",
			n, served.PolicySets)
	}
	if !strings.Contains(string(served.PolicySets), `"target":"subject.roles CONTAINS 'ROLE_M2M'"`) ||
		!strings.Contains(string(served.PolicySets), `"policySets":[]`) {
		t.Errorf("policySets = %s, want the target of each rule in the role form and an empty list of nested sets",
			served.PolicySets)
	}
	if len(served.Hash) != 64 {
		t.Errorf("len(hash) = %d (%q), want 64 hex characters", len(served.Hash), served.Hash)
	}
	// Verify hash equals SHA-256 of canonical SQL-aligned stored [tenant, doc] pairs (not the roleform output bytes).
	rows, err := pgtest.Connect(t, config).Query(context.Background(),
		`SELECT tenant, id::text, status, type, domain, document::text FROM policy_sets WHERE status = 'ACTIVE' ORDER BY tenant COLLATE "C", id`)
	if err != nil {
		t.Fatalf("read stored active sets: %v", err)
	}
	var preimage []byte
	preimage = append(preimage, '[')
	for i := 0; rows.Next(); i++ {
		var tenant, id, status, typ string
		var domain *string
		var raw []byte
		if err := rows.Scan(&tenant, &id, &status, &typ, &domain, &raw); err != nil {
			t.Fatalf("scan active set: %v", err)
		}
		domVal := ""
		hasDom := domain != nil
		if hasDom {
			domVal = *domain
		}
		canon, err := model.CanonicalPolicySetWithMetadata(raw, id, status, typ, domVal, hasDom)
		if err != nil {
			t.Fatalf("canonicalize active set: %v", err)
		}
		tJSON, _ := json.Marshal(tenant)
		v4Enc, err := model.ExportPolicySetV4Bytes(canon, tJSON)
		if err != nil {
			t.Fatalf("export v4 active set: %v", err)
		}
		v4Canon, err := model.Canonical(v4Enc)
		if err != nil {
			t.Fatalf("canonicalize v4 active set: %v", err)
		}
		if i > 0 {
			preimage = append(preimage, ',')
		}
		preimage = append(preimage, '[')
		preimage = append(preimage, tJSON...)
		preimage = append(preimage, ',')
		preimage = append(preimage, v4Canon...)
		preimage = append(preimage, ']')
	}
	rows.Close()
	preimage = append(preimage, ']')
	sum := sha256.Sum256(preimage)
	if want := hex.EncodeToString(sum[:]); served.Hash != want {
		t.Errorf("hash = %s, want %s (SHA-256 of canonical stored policy sets)", served.Hash, want)
	}

	// Verify an INACTIVE root leaves the hash unchanged even on a fresh server cache rebuild.
	exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('t1', '33333333-3333-3333-3333-333333333333', 'INACTIVE', 'SIMPLIFIED', 'billing', '`+
		nested("33333333-3333-3333-3333-333333333333", "INACTIVE")+`')`)
	fresh := serverOn(t, config, discardLog{})
	if got := v3(t, fresh, v3PolicySetsPath); got.Hash != served.Hash {
		t.Errorf("an INACTIVE root changed the hash from %s to %s", served.Hash, got.Hash)
	}
}

// ADR-0110 R4: a stored expression referencing subject.isM2M or
// subject.serviceAccount that cannot be projected into the role form makes
// GET /access/v3/config/policySets answer 503 and log a diagnostic naming
// the tenant and element, while an unparseable non-M2M expression is served
// as stored.
func TestV3_NonProjectableM2MReturns503AndLogsDiagnostic(t *testing.T) {
	tests := []struct {
		name        string
		doc         string
		wantElement string
		wantField   string
	}{
		{
			name: "policy set target",
			doc: `{"policySetId":"11111111-1111-1111-1111-111111111111","name":"s","type":"SIMPLIFIED",` +
				`"status":"ACTIVE","target":"subject.serviceAccount MATCH svc*","combiningAlgorithm":"DENY_UNLESS_PERMIT"}`,
			wantElement: "11111111-1111-1111-1111-111111111111",
			wantField:   "target",
		},
		{
			name: "policy target",
			doc: `{"policySetId":"11111111-1111-1111-1111-111111111111","name":"s","type":"SIMPLIFIED",` +
				`"status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"p-bad",` +
				`"name":"p","target":"subject.serviceAccount IN '','svc'","combiningAlgorithm":"DENY_UNLESS_PERMIT"}]}`,
			wantElement: "p-bad",
			wantField:   "target",
		},
		{
			name: "rule target",
			doc: `{"policySetId":"11111111-1111-1111-1111-111111111111","name":"s","type":"SIMPLIFIED",` +
				`"status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"p","name":"p",` +
				`"combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"r-bad","ruleType":"DEFAULT",` +
				`"effect":"ALLOW","target":"subject.isM2M IS NULL"}]}]}`,
			wantElement: "r-bad",
			wantField:   "target",
		},
		{
			name: "rule condition",
			doc: `{"policySetId":"11111111-1111-1111-1111-111111111111","name":"s","type":"SIMPLIFIED",` +
				`"status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"p","name":"p",` +
				`"combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"r-cond","ruleType":"DEFAULT",` +
				`"effect":"ALLOW","condition":"subject.serviceAccount =="}]}]}`,
			wantElement: "r-cond",
			wantField:   "condition",
		},
		{
			name: "nested policy set target",
			doc: `{"policySetId":"11111111-1111-1111-1111-111111111111","name":"s","type":"SIMPLIFIED",` +
				`"status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","policySets":[{"policySetId":"22222222-2222-2222-2222-222222222222",` +
				`"name":"nested","type":"SIMPLIFIED","status":"INACTIVE","target":"subject.serviceAccount != ''",` +
				`"combiningAlgorithm":"DENY_UNLESS_PERMIT"}]}`,
			wantElement: "22222222-2222-2222-2222-222222222222",
			wantField:   "target",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := migratedDatabase(t)
			log := &recordLog{}
			mux := serverOn(t, config, log)
			exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
				('t-bad', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing', '`+
				strings.ReplaceAll(tt.doc, "'", "''")+`')`)
			rec := do(t, mux, http.MethodGet, v3PolicySetsPath, "")
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("GET %s = %d %s, want 503", v3PolicySetsPath, rec.Code, rec.Body)
			}
			lines := log.lines()
			if len(lines) != 1 || !strings.Contains(lines[0], "t-bad") ||
				!strings.Contains(lines[0], tt.wantElement) || !strings.Contains(lines[0], tt.wantField) {
				t.Errorf("error log = %q, want one line naming tenant %q, element %q, and field %q",
					lines, "t-bad", tt.wantElement, tt.wantField)
			}
		})
	}

	t.Run("unparseable non-M2M expression is served as stored", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})
		exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			('t-legacy', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing',
			 '{"policySetId":"11111111-1111-1111-1111-111111111111","name":"s","type":"SIMPLIFIED",`+
			`"status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"p","name":"p",`+
			`"combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"r","ruleType":"DEFAULT",`+
			`"effect":"ALLOW","condition":"resource.x MATCH O''Brien"}]}]}')`)
		served := v3(t, mux, v3PolicySetsPath)
		if !strings.Contains(string(served.PolicySets), `"condition":"resource.x MATCH O'Brien"`) {
			t.Errorf("policySets = %s, want unparseable non-M2M condition preserved", served.PolicySets)
		}
	})
}

// v3 serves the target of a policy set and of a policy and the condition of
// a rule in the role form, and keeps the unknown keys of each object beside
// its tenantId. A PIP declaration takes its domain from the domain it is
// stored under.
func TestV3_ServesStoredFormsInTheRoleFormWithTheirUnknownKeys(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('acme', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing',
		 '{"policySetId":"11111111-1111-1111-1111-111111111111","name":"s","type":"SIMPLIFIED","status":"ACTIVE",`+
		`"target":"subject.isM2M","combiningAlgorithm":"DENY_UNLESS_PERMIT","x":1,"y":2,"policies":[{"policyId":"p",`+
		`"name":"p","target":"subject.isM2M","combiningAlgorithm":"DENY_UNLESS_PERMIT","z":3,"rules":[{"ruleId":"r",`+
		`"ruleType":"DEFAULT","effect":"ALLOW","condition":"subject.isM2M","w":4}]}]}')`,
		`INSERT INTO pips (tenant, name, domain, document) VALUES
		('acme', 'subject.p', 'billing', '{"name":"subject.p","pipType":"TOKEN","claim":"c","x":1,"y":2}')`)
	roleForm := `"subject.roles CONTAINS 'ROLE_M2M'"`
	var sets []struct {
		Target   string `json:"target"`
		X        int    `json:"x"`
		Y        int    `json:"y"`
		Policies []struct {
			Target string `json:"target"`
			Z      int    `json:"z"`
			Rules  []struct {
				Condition string `json:"condition"`
				W         int    `json:"w"`
			} `json:"rules"`
		} `json:"policies"`
	}
	served := v3(t, mux, v3PolicySetsPath)
	if err := json.Unmarshal(served.PolicySets, &sets); err != nil || len(sets) != 1 || len(sets[0].Policies) != 1 ||
		len(sets[0].Policies[0].Rules) != 1 {
		t.Fatalf("policySets = %s, want one set with one policy with one rule", served.PolicySets)
	}
	set, policy, rule := sets[0], sets[0].Policies[0], sets[0].Policies[0].Rules[0]
	if want := roleForm[1 : len(roleForm)-1]; set.Target != want || policy.Target != want || rule.Condition != want {
		t.Errorf("targets of the set and the policy and the condition of the rule = %q, %q, %q, want each %q",
			set.Target, policy.Target, rule.Condition, want)
	}
	if set.X != 1 || set.Y != 2 || policy.Z != 3 || rule.W != 4 {
		t.Errorf("policySets = %s, want the unknown keys x and y of the set, z of the policy, and w of the rule",
			served.PolicySets)
	}
	pips := v3(t, mux, v3PIPsPath)
	want := `[{"name":"subject.p","pipType":"TOKEN","domain":"billing","claim":"c","tenantId":"acme","x":1,"y":2}]`
	if !jsonEqual(t, pips.PIPs, want) {
		t.Errorf("pips = %s, want %s", pips.PIPs, want)
	}
}

// jsonEqual reports whether got and want are JSON texts of one value.
func jsonEqual(t *testing.T, got json.RawMessage, want string) bool {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("%s: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("%s: %v", want, err)
	}
	return reflect.DeepEqual(g, w)
}

// For each tenant, v3 pips merges multiple or suffixed MAPPING PIP declarations
// into one subject.permissions entry with no domain (including bare/empty
// MAPPING declarations as productMapping:{}). GET domainPIPs keeps returning
// the individual declarations of each domain.
func TestV3PIPs_MergesMappingPIPsPerTenant(t *testing.T) {
	mux := newTestServer(t)
	for _, w := range []struct{ path, body string }{
		{pipsPath + "billing?tenant_id=t1", `[
		  {"name":"subject.a","pipType":"TOKEN","claim":"a"},
		  {"name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ADMIN":["p2","p1"]}},"customMapping":{"subject.roles":{"ADMIN":["c1"]}}},
		  {"name":"subject.permissions.empty","pipType":"MAPPING"}
		]`},
		{pipsPath + "orders?tenant_id=t1", `[
		  {"name":"subject.z","pipType":"TOKEN","claim":"z"},
		  {"name":"subject.permissions.orders","pipType":"MAPPING","productMapping":{"subject.roles":{"ADMIN":["p1","p3"],"USER":["u1"]}},"customMapping":{}}
		]`},
		{pipsPath + "billing?tenant_id=t2", `[
		  {"name":"subject.only","pipType":"TOKEN","claim":"only"},
		  {"name":"subject.permissions.t2empty","pipType":"MAPPING","productMapping":{}}
		]`},
	} {
		if rec := request(t, mux, http.MethodPut, w.path, w.body); rec.Code != http.StatusCreated {
			t.Fatalf("PUT %s = %d %s, want 201", w.path, rec.Code, rec.Body)
		}
	}

	// GET domainPIPs keeps returning the individual MAPPING declarations.
	gotDomain := request(t, mux, http.MethodGet, pipsPath+"billing?tenant_id=t1", "")
	if gotDomain.Code != http.StatusOK || !strings.Contains(gotDomain.Body.String(), `"name":"subject.permissions.billing"`) ||
		!strings.Contains(gotDomain.Body.String(), `"name":"subject.permissions.empty"`) {
		t.Errorf("GET domainPIPs t1/billing = %d %s, want both MAPPING PIPs individually", gotDomain.Code, gotDomain.Body)
	}

	served := v3(t, mux, v3PIPsPath)
	want := `[
	  {"name":"subject.a","pipType":"TOKEN","type":"UUID","domain":"billing","claim":"a","cacheable":false,"tenantId":"t1"},
	  {"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{"subject.roles":{"ADMIN":["p1","p2","p3"],"USER":["u1"]}},"customMapping":{"subject.roles":{"ADMIN":["c1"]}},"cacheable":true,"tenantId":"t1"},
	  {"name":"subject.z","pipType":"TOKEN","type":"UUID","domain":"orders","claim":"z","cacheable":false,"tenantId":"t1"},
	  {"name":"subject.only","pipType":"TOKEN","type":"UUID","domain":"billing","claim":"only","cacheable":false,"tenantId":"t2"},
	  {"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"cacheable":true,"tenantId":"t2"}
	]`
	if !jsonEqual(t, served.PIPs, want) {
		t.Errorf("v3 pips = %s\nwant %s", served.PIPs, want)
	}
	if strings.Contains(string(served.PIPs), `"subject.permissions","pipType":"MAPPING","type":"UUID","domain"`) {
		t.Errorf("merged subject.permissions must not carry domain: %s", served.PIPs)
	}
}

// A GET of a domain whose every rule a record restores logs no warning.
func TestGetDomainPolicies_WarnsOfNothingWhenItSkipsNoRule(t *testing.T) {
	config := migratedDatabase(t)
	log := &recordLog{}
	mux := serverOn(t, config, log)
	seed(t, mux)
	if rec := request(t, mux, http.MethodGet, policiesPath+"billing", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body)
	}
	if warned := log.warned(); len(warned) != 0 {
		t.Errorf("warnings = %q, want none", warned)
	}
}

// discardWarnings drops what the converter of the agent reports.
type discardWarnings struct{}

func (discardWarnings) Warnf(string, ...any) {}

// What v3 serves, the converter of the agent reads back: each record as a
// policy with its roles, allowM2MAccess as ROLE_M2M and a service account s
// as ROLE_s, and each PIP of a type the agent serves by its name; it skips a
// PERMISSION_SCOPE declaration by its own rule.
func TestV3_TheAgentReadsWhatItServes(t *testing.T) {
	mux := newTestServer(t)
	pips := `[
	  {"name":"subject.tenantId","pipType":"TOKEN","type":"UUID","claim":"tenant_id"},
	  {"name":"subject.header","pipType":"HEADER","type":"UUID","header":"X-Org-Id"},
	  {"name":"subject.general","pipType":"GENERAL","type":"JSON","url":"http://pip:8090","httpMethod":"POST",
	   "jsonPath":"$.value","requestAttributes":{"resourceType":"Invoice"}},
	  {"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","type":"UUID","url":"http://pip:8090","cacheable":true,
	   "cachePeriod":1}
	]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", pips); rec.Code != http.StatusCreated {
		t.Fatalf("PUT PIPs = %d %s", rec.Code, rec.Body)
	}

	records := `[
	  {"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]},
	  {"component":"billing","resourceType":"Invoice","operation":"UPDATE","roles":["ROLE_ADMIN"],
	   "condition":"subject.tenantId == resource.tenantId"},
	  {"component":"billing","resourceType":"Invoice","operation":"LIST","roles":["ROLE_USER"],
	   "rsqlPredicate":"ownerId==${subject.id}"},
	  {"component":"billing","resourceType":"Invoice","operation":"CREATE","roles":[],"allowM2MAccess":true},
	  {"component":"billing","resourceType":"Invoice","operation":"DELETE","roles":[],"serviceAccounts":["svc-e2e"]}
	]`
	if rec := request(t, mux, http.MethodPut, policiesPath+"billing", records); rec.Code != http.StatusOK {
		t.Fatalf("PUT policies = %d %s", rec.Code, rec.Body)
	}
	raw := request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.Bytes()
	got, _, err := acconfig.ConvertPolicySets(raw, discardWarnings{})
	if err != nil {
		t.Fatalf("ConvertPolicySets: %v", err)
	}
	if _, err := simplifiedpolicies.NormalizePolicies(got); err != nil {
		t.Fatalf("NormalizePolicies: %v", err)
	}
	roles := map[string][]string{}
	for _, p := range got {
		for _, r := range p.Roles {
			roles[p.Operation] = append(roles[p.Operation], r.(string))
		}
	}
	want := map[string][]string{"READ": {"ROLE_ADMIN"}, "UPDATE": {"ROLE_ADMIN"}, "LIST": {"ROLE_USER"},
		"CREATE": {"ROLE_M2M"}, "DELETE": {"ROLE_svc-e2e"}}
	for op, w := range want {
		if !slices.Equal(roles[op], w) {
			t.Errorf("roles of %s = %q, want %q (all: %+v)", op, roles[op], w, got)
		}
	}

	converted, err := acconfig.ConvertPIPs(request(t, mux, http.MethodGet, v3PIPsPath, "").Body.Bytes(), discardWarnings{})
	if err != nil {
		t.Fatalf("ConvertPIPs: %v", err)
	}
	var names []string
	for _, p := range converted {
		names = append(names, p.Name)
	}
	if want := []string{"subject.general", "subject.header", "subject.tenantId"}; !slices.Equal(names, want) {
		t.Errorf("converted PIP names = %q, want %q", names, want)
	}
}

// GET domainPolicies filters on applicableForFrontend only for the value
// true, in any case, and answers the records in the order of the IDs of their
// policy sets.
func TestGetDomainPolicies_FiltersOnlyOnTrue(t *testing.T) {
	mux := newTestServer(t)
	request(t, mux, http.MethodPut, policiesPath+"billing", `[
	  {"component":"billing","resourceType":"Zeta","operation":"READ","roles":["ROLE_A"],"applicableForFrontend":true},
	  {"component":"billing","resourceType":"Alpha","operation":"READ","roles":["ROLE_B"]}]`)
	count := func(query string) int {
		var records []model.Record
		rec := request(t, mux, http.MethodGet, policiesPath+"billing"+query, "")
		if err := json.Unmarshal(rec.Body.Bytes(), &records); err != nil {
			t.Fatalf("GET %s = %d %s", query, rec.Code, rec.Body)
		}
		return len(records)
	}
	for query, want := range map[string]int{"": 2, "?applicableForFrontend=TRUE": 1, "?applicableForFrontend=true": 1,
		"?applicableForFrontend=1": 2, "?applicableForFrontend=false": 2} {
		if got := count(query); got != want {
			t.Errorf("GET %s answered %d records, want %d", query, got, want)
		}
	}
}

// Twelve rules that no record restores give one warning that counts them
// and names the first ten.
func TestGetDomainPolicies_WarnsOnceOfTheRulesItSkips(t *testing.T) {
	config := migratedDatabase(t)
	log := &recordLog{}
	mux := serverOn(t, config, log)
	rules := make([]string, 12)
	for i := range rules {
		rules[i] = `{"ruleId":"rule-` + string(rune('a'+i)) + `","ruleType":"DEFAULT","effect":"DENY"}`
	}
	exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
		('acme', '11111111-1111-1111-1111-111111111111', 'ACTIVE', 'SIMPLIFIED', 'billing',
		 '{"policySetId":"11111111-1111-1111-1111-111111111111","name":"s","type":"SIMPLIFIED","domain":"billing",`+
		`"status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"p","name":"p",`+
		`"combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[`+strings.Join(rules, ",")+`]}]}')`)
	if rec := request(t, mux, http.MethodGet, policiesPath+"billing", ""); rec.Code != http.StatusOK || rec.Body.String() != "[]" {
		t.Errorf("GET = %d %s, want 200 []", rec.Code, rec.Body)
	}
	warned := log.warned()
	if len(warned) != 1 || !strings.Contains(warned[0], ": 12 rules") || !strings.Contains(warned[0], `"rule-j"]`) ||
		strings.Contains(warned[0], "rule-k") {
		t.Errorf("warnings = %q, want one that counts 12 rules and names rule-a to rule-j", warned)
	}
}

// A PUT keeps the unknown keys of the stored set, policy, and rule it
// rewrites, numbers included, as numeric holds them, and leaves another
// domain as it was.
func TestPutPolicies_KeepsTheUnknownKeysOfWhatItRewrites(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	seed(t, mux)
	big := "1" + strings.Repeat("0", 400)
	exec(t, config, `UPDATE policy_sets SET document = jsonb_set(jsonb_set(jsonb_set(document, '{x}', '9007199254740993'),
		'{policies,0,x}', '`+big+`'), '{policies,0,rules,0,x}', '"kept"') WHERE domain = 'billing'`)
	read := func(domain string) string {
		var doc string
		if err := pgtest.Connect(t, config).QueryRow(context.Background(),
			`SELECT document::text FROM policy_sets WHERE domain = $1`, domain).Scan(&doc); err != nil {
			t.Fatalf("read the document of %s: %v", domain, err)
		}
		return doc
	}
	orders := read("orders")
	rec := request(t, mux, http.MethodPut, policiesPath+"billing",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"],"reason":"a"}]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	doc := read("billing")
	for _, want := range []string{`"x": 9007199254740993`, `"x": ` + big, `"x": "kept"`, `"name": "a"`} {
		if !strings.Contains(doc, want) {
			t.Errorf("stored document = %s, want it to hold %s", doc, want)
		}
	}
	if got := read("orders"); got != orders {
		t.Errorf("the document of orders = %s, want it as it was, %s", got, orders)
	}
}

// For each number, the check of the body refuses it exactly when PostgreSQL
// refuses it as jsonb, and the form [model.NumericText] gives is the text
// PostgreSQL writes back.
func TestNumbers_AsPostgreSQLStoresThem(t *testing.T) {
	conn := pgtest.Connect(t, migratedDatabase(t))
	numbers := []string{"1.50", "1.50e1", "1.5e1", "1E+2", "-0", "-0.0", "0.000", "1e-7", "123.456e-2",
		"9007199254740993", "0e1073741823", "0e1073741824", "0e2000000000", "0e-16383", "0e-16384",
		"1e131071", "1e131072", "1e-16383", "1e-16384", "1." + strings.Repeat("0", 16383), "1." + strings.Repeat("0", 16384)}
	for _, n := range numbers {
		var text string
		err := conn.QueryRow(context.Background(), `SELECT $1::jsonb::text`, n).Scan(&text)
		body := []byte(`[{"name":"subject.p","defaultValue":` + n + `}]`)
		refused := model.CheckStorable(body, model.PIPBody, 1<<20) != nil
		if refused != (err != nil) {
			t.Errorf("%.40s: CheckStorable refuses it %t, PostgreSQL refuses it %t (%v)", n, refused, err != nil, err)
		}
		if err == nil && model.NumericText(n) != text {
			t.Errorf("NumericText(%.40s) = %.60s, want %.60s as PostgreSQL writes it", n, model.NumericText(n), text)
		}
	}
}
