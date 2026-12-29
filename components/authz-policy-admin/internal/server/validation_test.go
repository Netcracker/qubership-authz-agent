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
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

func serverWithLimits(t *testing.T, config *pgx.ConnConfig, lim validate.Limits) http.Handler {
	t.Helper()
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	srv.st.limits = lim
	return handlerFor(t, srv.PublicPort())
}

func adminCounters(t *testing.T, config *pgx.ConnConfig) validate.Usage {
	t.Helper()
	var u validate.Usage
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT source_bytes, source_elements FROM admin_state WHERE id = 1`,
	).Scan(&u.Bytes, &u.Elements); err != nil {
		t.Fatalf("read admin_state counters: %v", err)
	}
	return u
}

// admin_state tracks exact canonical byte and element deltas across inserts,
// updates, no-ops, rollbacks, deletes, and U+2028/U+2029 object keys without
// counter drift.
func TestAdminStateCounters_TrackWritesDeletesNoOpsAndUnicodeKeys(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	if got := adminCounters(t, config); got != (validate.Usage{}) {
		t.Fatalf("initial admin_state = %+v, want zero", got)
	}

	pipBody := `[{"name":"subject.u","pipType":"TOKEN","claim":"sub","requestAttributes":{"\u2028":0,"\u2029":1}}]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", pipBody); rec.Code != http.StatusCreated {
		t.Fatalf("PUT PIP = %d %s, want 201", rec.Code, rec.Body)
	}
	afterPIP := adminCounters(t, config)
	if afterPIP.Bytes <= 0 || afterPIP.Elements != 1 {
		t.Fatalf("after PIP insert admin_state = %+v, want Bytes>0 Elements=1", afterPIP)
	}

	// Repeating the exact same PUT is a no-op and does not drift counters.
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", pipBody); rec.Code != http.StatusCreated {
		t.Fatalf("repeat PUT PIP = %d %s, want 201", rec.Code, rec.Body)
	}
	if got := adminCounters(t, config); got != afterPIP {
		t.Errorf("after no-op PUT admin_state = %+v, want %+v", got, afterPIP)
	}

	// Refused write rolls back and leaves counters unchanged (ADR-0112 R14).
	refusedWith(t, request(t, mux, http.MethodPut, policiesPath+"billing",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],"condition":"subject.missing == 'x'"}]`),
		"PIP_NOT_DECLARED 7001be0b-2f56-0ea4-26c1-3d9fea00aa71")
	if got := adminCounters(t, config); got != afterPIP {
		t.Errorf("after refused PUT admin_state = %+v, want %+v", got, afterPIP)
	}

	// Insert policy on second tenant, verify both tenants add to installation counters.
	if rec := request(t, mux, http.MethodPut, policiesPath+"orders?tenant_id=t2", ordersPolicies); rec.Code != http.StatusOK {
		t.Fatalf("PUT t2 policies = %d %s, want 200", rec.Code, rec.Body)
	}
	afterBoth := adminCounters(t, config)
	// One simplified policy creates 1 set + 1 policy + 1 rule = 3 elements.
	if afterBoth.Bytes <= afterPIP.Bytes || afterBoth.Elements != 4 {
		t.Fatalf("after t2 policies admin_state = %+v, want Bytes>%d Elements=4", afterBoth, afterPIP.Bytes)
	}

	// Update PIP with U+2028/U+2029 keys, then delete both domains: counters return to 0.
	updatedPIP := `[{"name":"subject.u","pipType":"TOKEN","claim":"email","requestAttributes":{"\u2028":2,"\u2029":3}}]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", updatedPIP); rec.Code != http.StatusCreated {
		t.Fatalf("update PUT PIP = %d %s, want 201", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", `[]`); rec.Code != http.StatusCreated {
		t.Fatalf("delete PIP = %d %s, want 201", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodPut, policiesPath+"orders?tenant_id=t2", `[]`); rec.Code != http.StatusOK {
		t.Fatalf("delete t2 policies = %d %s, want 200", rec.Code, rec.Body)
	}
	if got := adminCounters(t, config); got != (validate.Usage{}) {
		t.Errorf("after deleting all rows admin_state = %+v, want zero (no drift)", got)
	}
}

// Concurrent writes across two tenants under admin_state FOR UPDATE keep the
// installation counters equal to the sum of the two tenants.
func TestAdminStateCounters_ConcurrentWritesStayExact(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	var wg sync.WaitGroup
	errs := make(chan string, 2)
	for _, tc := range []struct{ tenant, body string }{
		{"t1", billingPolicies},
		{"t2", ordersPolicies},
	} {
		wg.Add(1)
		go func(tenant, body string) {
			defer wg.Done()
			if rec := request(t, mux, http.MethodPut, policiesPath+"d?tenant_id="+tenant, body); rec.Code != http.StatusOK {
				errs <- fmt.Sprintf("%s: PUT = %d %s, want 200", tenant, rec.Code, rec.Body)
			}
		}(tc.tenant, tc.body)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
	if got := adminCounters(t, config); got.Elements != 6 {
		t.Errorf("after two concurrent writes admin_state.Elements = %d, want 6", got.Elements)
	}
	// Clearing both returns counters to exactly zero.
	for _, tenant := range []string{"t1", "t2"} {
		if rec := request(t, mux, http.MethodPut, policiesPath+"d?tenant_id="+tenant, `[]`); rec.Code != http.StatusOK {
			t.Fatalf("clear %s = %d %s", tenant, rec.Code, rec.Body)
		}
	}
	if got := adminCounters(t, config); got != (validate.Usage{}) {
		t.Errorf("after clearing concurrent writes admin_state = %+v, want zero", got)
	}
}

// Tenant element/byte limits (R11, R12) count policy sets and PIPs together,
// installation limits (R16) refuse growth in another tenant once full, and
// shrinking or removal-only writes succeed even when over a limit (R11, R12, R16, R17).
func TestWriteLimits_TenantAndInstallationBoundsAndRemovalOnly(t *testing.T) {
	config := migratedDatabase(t)
	lim := validate.DefaultLimits
	lim.MaxTenantElements = 4
	lim.MaxTotalElements = 5
	lim.MaxTenantBytes = 10 << 20
	lim.MaxTotalBytes = 10 << 20
	mux := serverWithLimits(t, config, lim)

	// Tenant acme: 1 PIP (1 elem) + 1 policy (3 elems) = 4 elems (at tenant limit 4).
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", tenantPIP); rec.Code != http.StatusCreated {
		t.Fatalf("PUT PIP = %d %s", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodPut, policiesPath+"billing", billingPolicies); rec.Code != http.StatusOK {
		t.Fatalf("PUT policy at tenant limit = %d %s", rec.Code, rec.Body)
	}

	// Adding a second PIP in acme exceeds tenant element limit (5 > 4).
	refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"orders",
		`[{"name":"subject.region","pipType":"TOKEN","claim":"region"}]`), "LIMIT_EXCEEDED")

	// Tenant t2 has 0 elements, yet adding 1 policy (3 elems) would raise
	// installation total to 7 > 5 (R16).
	refusedWith(t, request(t, mux, http.MethodPut, policiesPath+"orders?tenant_id=t2", ordersPolicies),
		"LIMIT_EXCEEDED")

	// Raise tenant acme over byte limit via a stricter server instance, then
	// verify shrinking (removing the PIP or policy) still succeeds (R12, R16, R17).
	tightBytes := validate.DefaultLimits
	tightBytes.MaxTenantBytes = 10
	tightBytes.MaxTotalBytes = 10
	tightMux := serverWithLimits(t, config, tightBytes)
	// Growing bytes is refused with both tenant and installation LIMIT_EXCEEDED.
	refusedWith(t, request(t, tightMux, http.MethodPut, pipsPath+"orders",
		`[{"name":"subject.region","pipType":"TOKEN","claim":"region"}]`), "LIMIT_EXCEEDED", "LIMIT_EXCEEDED")
	// Removal-only PUT [] succeeds despite being over R12 and R16 byte limits.
	if rec := request(t, tightMux, http.MethodPut, pipsPath+"billing", `[]`); rec.Code != http.StatusCreated {
		t.Errorf("removal-only PUT PIPs [] over byte limit = %d %s, want 201", rec.Code, rec.Body)
	}
	if rec := request(t, tightMux, http.MethodPut, policiesPath+"billing", `[]`); rec.Code != http.StatusOK {
		t.Errorf("removal-only PUT policies [] over byte limit = %d %s, want 200", rec.Code, rec.Body)
	}
}

// Removing or replacing a PIP never fails because an existing stored policy set
// reads it (ADR-0112 R3), and a broken element stored in another domain never
// blocks writes to an unrelated domain (ADR-0112 R1).
func TestValidation_R3PIPDeletionAndR1UnchangedIsolationAndR17Removal(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", tenantPIP); rec.Code != http.StatusCreated {
		t.Fatalf("PUT PIP = %d %s", rec.Code, rec.Body)
	}
	polWithPIP := `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],` +
		`"condition":"subject.tenant == resource.tenant","id":"` + ruleA + `"},` +
		`{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_B"],` +
		`"condition":"subject.tenant == resource.tenant","id":"` + ruleB + `"}]`
	if rec := request(t, mux, http.MethodPut, policiesPath+"billing", polWithPIP); rec.Code != http.StatusOK {
		t.Fatalf("PUT policies with PIP = %d %s", rec.Code, rec.Body)
	}

	// R3: replacing subject.tenant with another PIP (removalOnly == false) and
	// then deleting all PIPs via PUT [] both succeed even though billing policies
	// still read subject.tenant.
	otherPIP := `[{"name":"subject.other","pipType":"TOKEN","claim":"other"}]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", otherPIP); rec.Code != http.StatusCreated {
		t.Fatalf("REPLACE PIP (R3) = %d %s, want 201", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", `[]`); rec.Code != http.StatusCreated {
		t.Fatalf("DELETE PIP via PUT [] (R3) = %d %s, want 201", rec.Code, rec.Body)
	}

	// R1: writing to orders domain succeeds while billing holds a policy reading removed PIP.
	if rec := request(t, mux, http.MethodPut, policiesPath+"orders", ordersPolicies); rec.Code != http.StatusOK {
		t.Fatalf("PUT unrelated domain (R1) = %d %s, want 200", rec.Code, rec.Body)
	}

	// R17: removing one rule from billing succeeds without repairing the missing PIP.
	onlyFirst := `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],` +
		`"condition":"subject.tenant == resource.tenant","id":"` + ruleA + `"}]`
	if rec := request(t, mux, http.MethodPut, policiesPath+"billing", onlyFirst); rec.Code != http.StatusOK {
		t.Fatalf("removal-only PUT policies (R17) = %d %s, want 200", rec.Code, rec.Body)
	}

	// R17 for PIPs: inject a pre-existing broken PIP directly in DB and verify
	// removing a sibling (leaving the broken one untouched) and clearing [] both pass.
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
		('acme', 'subject.bad1', 'legacy', '{"name":"subject.bad1","pipType":"GENERAL","type":"UUID","domain":"legacy","cacheable":true}'),
		('acme', 'subject.bad2', 'legacy', '{"name":"subject.bad2","pipType":"GENERAL","type":"UUID","domain":"legacy","cacheable":true}')`)
	keepOne := `[{"name":"subject.bad1","pipType":"GENERAL","type":"UUID","cacheable":true}]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"legacy", keepOne); rec.Code != http.StatusCreated {
		t.Fatalf("removal-only PUT PIPs keeping one broken PIP (R17) = %d %s, want 201", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodPut, pipsPath+"legacy", `[]`); rec.Code != http.StatusCreated {
		t.Fatalf("PUT PIPs [] clearing legacy domain (R17) = %d %s, want 201", rec.Code, rec.Body)
	}
}

// A single write that violates several rules reports every error in one 400
// response (ADR-0112 R15), including R4 duplicates, R1/R2 content errors, and
// R11/R12/R16 limits together.
func TestValidation_R15ReportsMultipleIndependentErrorsTogether(t *testing.T) {
	t.Run("PUT domainPIPs combines R4 duplicate, semantic FORMAT_INVALID, and R11 LIMIT_EXCEEDED", func(t *testing.T) {
		config := migratedDatabase(t)
		lim := validate.DefaultLimits
		lim.MaxTenantElements = 1
		mux := serverWithLimits(t, config, lim)

		if rec := request(t, mux, http.MethodPut, pipsPath+"orders", tenantPIP); rec.Code != http.StatusCreated {
			t.Fatalf("seed orders PIP = %d %s", rec.Code, rec.Body)
		}
		// In billing: subject.tenant collides with orders (DUPLICATE_ELEMENT),
		// subject.badHeader has prohibited Authorization header (FORMAT_INVALID),
		// and total tenant elements become 3 > 1 (LIMIT_EXCEEDED).
		body := `[
			{"name":"subject.tenant","pipType":"TOKEN","claim":"tenant_id"},
			{"name":"subject.badHeader","pipType":"HEADER","header":"Authorization"}
		]`
		refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"billing", body),
			"DUPLICATE_ELEMENT subject.tenant",
			"FORMAT_INVALID subject.badHeader",
			"LIMIT_EXCEEDED",
		)
	})

	t.Run("PUT domainPolicies combines R4 duplicate, R2 PIP_NOT_DECLARED, and R11 LIMIT_EXCEEDED", func(t *testing.T) {
		config := migratedDatabase(t)
		lim := validate.DefaultLimits
		lim.MaxTenantElements = 3
		mux := serverWithLimits(t, config, lim)

		// Seed orders with ruleID ruleA (3 elements: 1 set + 1 policy + 1 rule).
		seedOrders := `[{"component":"orders","resourceType":"Order","operation":"READ","roles":["ROLE_A"],"id":"` + ruleA + `"}]`
		if rec := request(t, mux, http.MethodPut, policiesPath+"orders", seedOrders); rec.Code != http.StatusOK {
			t.Fatalf("seed orders policy = %d %s", rec.Code, rec.Body)
		}
		// In billing: reuses ruleA (DUPLICATE_ELEMENT), references undeclared
		// subject.missing (PIP_NOT_DECLARED), and grows tenant to 6 > 3 (LIMIT_EXCEEDED).
		body := `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],` +
			`"condition":"subject.missing == 'x'","id":"` + ruleA + `"}]`
		rec := request(t, mux, http.MethodPut, policiesPath+"billing", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT policies = %d %s, want 400", rec.Code, rec.Body)
		}
		var env struct {
			Errors []struct {
				Code    string `json:"code"`
				Element string `json:"element"`
			} `json:"errors"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("unmarshal error body %s: %v", rec.Body, err)
		}
		gotCodes := map[string]bool{}
		for _, e := range env.Errors {
			gotCodes[e.Code] = true
		}
		for _, want := range []string{"DUPLICATE_ELEMENT", "PIP_NOT_DECLARED", "LIMIT_EXCEEDED"} {
			if !gotCodes[want] {
				t.Errorf("PUT policies errors = %+v, missing code %s", env.Errors, want)
			}
		}
	})
}

// Multi-element tenant accounting sums every stored policy set and PIP across
// domains, and cross-domain / same-request PIP references resolve against the
// post-write tenant PIP map.
func TestValidation_MultiElementAccountingAndCrossDomainPIPReferences(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Two PIPs in billing (one TOKEN, one GENERAL), and two policy sets in billing.
	twoPIPs := `[
		{"name":"subject.tok1","pipType":"TOKEN","claim":"c1"},
		{"name":"subject.gen1","pipType":"GENERAL","url":"http://p/1"}
	]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", twoPIPs); rec.Code != http.StatusCreated {
		t.Fatalf("PUT 2 PIPs = %d %s", rec.Code, rec.Body)
	}
	// Two PIPs in orders: first is TOKEN, second is GENERAL referencing both
	// billing's subject.tok1 (kept) and orders' subject.tok2 (same PUT).
	crossDomainPIPs := `[
		{"name":"subject.tok2","pipType":"TOKEN","claim":"c2"},
		{"name":"subject.gen2","pipType":"GENERAL","url":"http://p/2",
		 "requestAttributes":{"a":"${subject.tok1}","b":"${subject.tok2}"}}
	]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"orders", crossDomainPIPs); rec.Code != http.StatusCreated {
		t.Fatalf("PUT cross-domain PIPs = %d %s, want 201", rec.Code, rec.Body)
	}
	// Referencing billing's GENERAL PIP subject.gen1 in orders must fail with FORMAT_INVALID.
	badCrossDomain := `[{"name":"subject.gen3","pipType":"GENERAL","url":"http://p/3","requestAttributes":{"a":"${subject.gen1}"}}]`
	refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"extra", badCrossDomain), "FORMAT_INVALID subject.gen3")

	// Second PIP in body colliding with billing must still be caught after a clean first PIP.
	dupSecond := `[
		{"name":"subject.clean","pipType":"TOKEN","claim":"c"},
		{"name":"subject.tok1","pipType":"TOKEN","claim":"c1"}
	]`
	refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"extra", dupSecond), "DUPLICATE_ELEMENT subject.tok1")

	// Two policy sets in billing (2 sets + 2 policies + 2 rules = 6 elements).
	twoSets := `[
		{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"]},
		{"component":"billing","resourceType":"Receipt","operation":"READ","roles":["ROLE_B"]}
	]`
	if rec := request(t, mux, http.MethodPut, policiesPath+"billing", twoSets); rec.Code != http.StatusOK {
		t.Fatalf("PUT 2 policy sets = %d %s", rec.Code, rec.Body)
	}
	// Total now: 4 PIPs + 6 policy elements = 10 elements.
	total := adminCounters(t, config)
	if total.Elements != 10 {
		t.Fatalf("admin_state.Elements = %d, want 10", total.Elements)
	}

	// PutPolicies must include stored PIPs in both tenant element and tenant byte checks.
	// Current tenant has 4 PIPs + 6 policy elems = 10 elems, total.Bytes bytes.
	// Adding a 3rd policy set (3 elems -> 13 > 11) must be refused by MaxTenantElements=11,
	// whereas without counting PIPs (6+3=9 <= 11) it would slip through!
	limElems := validate.DefaultLimits
	limElems.MaxTenantElements = 11
	refusedWith(t, request(t, serverWithLimits(t, config, limElems), http.MethodPut, policiesPath+"orders", ordersPolicies),
		"LIMIT_EXCEEDED")

	// Similarly for tenant bytes on PUT domainPolicies: set MaxTenantBytes to
	// total.Bytes (which is > setsBytes alone, so only setsBytes + pipsBytes exceeds it on growth).
	limBytes := validate.DefaultLimits
	limBytes.MaxTenantBytes = total.Bytes
	refusedWith(t, request(t, serverWithLimits(t, config, limBytes), http.MethodPut, policiesPath+"orders", ordersPolicies),
		"LIMIT_EXCEEDED")
	// And for tenant bytes on PUT domainPIPs: set MaxTenantBytes to total.Bytes so
	// only setsBytes + pipsBytes triggers LIMIT_EXCEEDED when adding one more PIP.
	refusedWith(t, request(t, serverWithLimits(t, config, limBytes), http.MethodPut, pipsPath+"extra",
		`[{"name":"subject.oneMore","pipType":"TOKEN","claim":"x"}]`), "LIMIT_EXCEEDED")

	// Multi-element next-bytes accumulation: writing 2 policy sets into a fresh
	// domain or 2 PIPs into a fresh domain must sum BOTH elements' bytes, not
	// overwrite with the last element's bytes.
	oneSetLim := validate.DefaultLimits
	oneSetLim.MaxTenantBytes = total.Bytes + 450
	twoNewSets := `[
		{"component":"extra","resourceType":"InvoiceExtra","operation":"READ","roles":["ROLE_A"]},
		{"component":"extra","resourceType":"ReceiptExtra","operation":"READ","roles":["ROLE_B"]}
	]`
	refusedWith(t, request(t, serverWithLimits(t, config, oneSetLim), http.MethodPut, policiesPath+"extra", twoNewSets),
		"LIMIT_EXCEEDED")

	onePIPLim := validate.DefaultLimits
	onePIPLim.MaxTenantBytes = total.Bytes + 120
	twoNewPIPs := `[
		{"name":"subject.extraOne","pipType":"TOKEN","claim":"e1"},
		{"name":"subject.extraTwo","pipType":"TOKEN","claim":"e2"}
	]`
	refusedWith(t, request(t, serverWithLimits(t, config, onePIPLim), http.MethodPut, pipsPath+"extra", twoNewPIPs),
		"LIMIT_EXCEEDED")

	// Non-growing / shrinking writes when the tenant holds BOTH policy sets and
	// PIPs and is already over MaxTenantBytes and MaxTenantElements must be
	// allowed for both PUT domainPolicies and PUT domainPIPs (ADR-0112 R11, R12).
	overLim := validate.DefaultLimits
	overLim.MaxTenantBytes = 1
	overLim.MaxTenantElements = 1
	overMux := serverWithLimits(t, config, overLim)
	// Same-size replacement of billing's 2 sets (equal bytes & elements) succeeds
	// only when oldTenant includes both oldSetsUsage and pipsUsage.
	if rec := request(t, overMux, http.MethodPut, policiesPath+"billing", twoSets); rec.Code != http.StatusOK {
		t.Fatalf("non-growing PUT domainPolicies over limit = %d %s, want 200", rec.Code, rec.Body)
	}
	if rec := request(t, overMux, http.MethodPut, pipsPath+"billing", twoPIPs); rec.Code != http.StatusCreated {
		t.Fatalf("non-growing PUT domainPIPs over limit = %d %s, want 201", rec.Code, rec.Body)
	}
}

// A pre-existing database PIP row whose JSON omits pipType defaults to GENERAL
// when resolved by later writes, so another PIP's requestAttributes cannot
// reference it as a HEADER or TOKEN PIP.
func TestValidation_LegacyDBPIPWithoutPipTypeDefaultsToGeneral(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
		('acme', 'subject.implicitGen', 'legacy', '{"name":"subject.implicitGen","url":"http://p/g"}')`)
	refImplicitGen := `[{"name":"subject.refImp","pipType":"GENERAL","url":"http://p/r","requestAttributes":{"a":"${subject.implicitGen}"}}]`
	refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"extra", refImplicitGen), "FORMAT_INVALID subject.refImp")
}

// ADR-0112 R2: MAPPING PIP declarations are merged into subject.permissions on
// export, so a policy referencing a stored MAPPING PIP name is refused with
// PIP_NOT_DECLARED while subject.permissions itself is allowed.
func TestValidation_ConsumedMappingPIPNameIsRefusedInPolicies(t *testing.T) {
	mux := newTestServer(t)
	mappingPIP := `[{"name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ADMIN":["p1"]}}}]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", mappingPIP); rec.Code != http.StatusCreated {
		t.Fatalf("PUT mapping PIP = %d %s", rec.Code, rec.Body)
	}
	refMapping := `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],` +
		`"condition":"subject.permissions.billing CONTAINS 'p1'"}]`
	rec := request(t, mux, http.MethodPut, policiesPath+"billing", refMapping)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"PIP_NOT_DECLARED"`) {
		t.Errorf("PUT policy referencing MAPPING PIP name = %d %s, want 400 PIP_NOT_DECLARED", rec.Code, rec.Body)
	}
	refBuiltIn := `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],` +
		`"condition":"subject.permissions CONTAINS 'p1'"}]`
	if rec := request(t, mux, http.MethodPut, policiesPath+"billing", refBuiltIn); rec.Code != http.StatusOK {
		t.Errorf("PUT policy referencing subject.permissions = %d %s, want 200", rec.Code, rec.Body)
	}
}

// ADR-0112 R20 and R17: removing or re-typing a HEADER/TOKEN PIP referenced by
// another remaining PIP in the tenant is refused even on a removal-only PUT.
func TestValidation_RemovingOrRetypingReferencedHeaderTokenPIPIsRefused(t *testing.T) {
	mux := newTestServer(t)
	hdr := `[{"name":"subject.hdr","pipType":"HEADER","header":"X-Hdr"}]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"base", hdr); rec.Code != http.StatusCreated {
		t.Fatalf("PUT base header PIP = %d %s", rec.Code, rec.Body)
	}
	gen := `[{"name":"subject.gen","pipType":"GENERAL","url":"http://p/g","requestAttributes":{"h":"${subject.hdr}"}}]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", gen); rec.Code != http.StatusCreated {
		t.Fatalf("PUT billing general PIP = %d %s", rec.Code, rec.Body)
	}
	// Removal-only PUT [] on base must be refused because billing's subject.gen references subject.hdr.
	refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"base", `[]`), "PIP_NOT_DECLARED subject.gen")
	// Re-typing subject.hdr to GENERAL must be refused with FORMAT_INVALID.
	retype := `[{"name":"subject.hdr","pipType":"GENERAL","url":"http://p/h"}]`
	refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"base", retype), "FORMAT_INVALID subject.gen")
	// Re-typing subject.hdr to TOKEN is accepted.
	toToken := `[{"name":"subject.hdr","pipType":"TOKEN","claim":"hdr"}]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"base", toToken); rec.Code != http.StatusCreated {
		t.Errorf("re-typing HEADER -> TOKEN = %d %s, want 201", rec.Code, rec.Body)
	}
}

// ADR-0112 R6 and R18: an oversized number in an unknown dropped field is
// ignored, while an oversized number in a stored field is refused.
func TestValidation_R18NumbersCheckedAfterR6DropsUnknownMembers(t *testing.T) {
	mux := newTestServer(t)
	unknownBigPolicy := `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],"extra":1e131072}]`
	if rec := request(t, mux, http.MethodPut, policiesPath+"billing", unknownBigPolicy); rec.Code != http.StatusOK {
		t.Errorf("PUT policy with oversized number in unknown field = %d %s, want 200", rec.Code, rec.Body)
	}
	unknownBigPIP := `[{"name":"subject.tok","pipType":"TOKEN","claim":"c","extra":1e131072}]`
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing", unknownBigPIP); rec.Code != http.StatusCreated {
		t.Errorf("PUT PIP with oversized number in unknown field = %d %s, want 201", rec.Code, rec.Body)
	}
	storedBigPIP := `[{"name":"subject.tok","pipType":"TOKEN","claim":"c","requestAttributes":{"n":1e131072}}]`
	refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"billing", storedBigPIP), "FORMAT_INVALID subject.tok")
}
