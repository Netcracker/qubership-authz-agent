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
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
)

// request sends method path with body to mux, with Authorization, with
// Content-Type application/json on a PUT, and then with each pair of header,
// a name and a value; an empty value removes the header.
func request(t *testing.T, mux http.Handler, method, path, body string, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", testAuthHeader())
	if method == http.MethodPut || ((method == http.MethodPost || method == http.MethodPatch) && body != "") {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(header); i += 2 {
		if header[i+1] == "" {
			req.Header.Del(header[i])
		} else {
			req.Header.Set(header[i], header[i+1])
		}
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// refusal is the body of a 400.
type refusalBody struct {
	Message string `json:"message"`
	Errors  []struct {
		Code    string `json:"code"`
		Text    string `json:"text"`
		Element string `json:"element"`
	} `json:"errors"`
}

// refusedWith fails t unless rec is a 400 whose errors have, in order, the
// codes and the elements of want, each as "CODE element" or "CODE" for an
// error without an element. It returns the body.
func refusedWith(t *testing.T, rec *httptest.ResponseRecorder, want ...string) refusalBody {
	t.Helper()
	var body refusalBody
	if rec.Code != http.StatusBadRequest || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
		t.Fatalf("answer = %d %s, want 400 with errors %q", rec.Code, rec.Body, want)
	}
	got := make([]string, len(body.Errors))
	for i, e := range body.Errors {
		got[i] = strings.TrimSpace(e.Code + " " + e.Element)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("errors = %q (%s), want %q", got, rec.Body, want)
	}
	return body
}

// revision returns the revision of collection.
func revision(t *testing.T, config *pgx.ConnConfig, collection string) int64 {
	t.Helper()
	var r int64
	if err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT revision FROM collection_state WHERE collection = $1`, collection).Scan(&r); err != nil {
		t.Fatalf("read the revision of %s: %v", collection, err)
	}
	return r
}

// Each simplified route reads and writes the data of the tenant the request
// selects, by the query parameter tenant_id or the header Tenant, and no
// other tenant's.
func TestSimplifiedRoutes_KeepEachTenantApart(t *testing.T) {
	mux := newTestServer(t)
	byQuery := func(path string) string { return path + "?tenant_id=t1" }
	byHeader := []string{"Tenant", "t2"}
	t1Policies := `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ONE"]}]`
	t2Policies := `[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_TWO"]}]`
	for _, w := range []*httptest.ResponseRecorder{
		request(t, mux, http.MethodPut, byQuery(policiesPath+"billing"), t1Policies),
		request(t, mux, http.MethodPut, policiesPath+"billing", t2Policies, byHeader...),
		request(t, mux, http.MethodPut, byQuery(pipsPath+"billing"), `[{"name":"subject.one","pipType":"TOKEN","claim":"a"}]`),
		request(t, mux, http.MethodPut, pipsPath+"billing", `[{"name":"subject.two","pipType":"TOKEN","claim":"b"}]`, byHeader...),
	} {
		if w.Code != http.StatusOK && w.Code != http.StatusCreated {
			t.Fatalf("seed PUT = %d %s", w.Code, w.Body)
		}
	}
	for _, c := range []struct {
		name     string
		rec      *httptest.ResponseRecorder
		has, not string
	}{
		{"policies of t1", request(t, mux, http.MethodGet, byQuery(policiesPath+"billing"), ""), "ROLE_ONE", "ROLE_TWO"},
		{"policies of t2", request(t, mux, http.MethodGet, policiesPath+"billing", "", byHeader...), "ROLE_TWO", "ROLE_ONE"},
		{"PIPs of t1", request(t, mux, http.MethodGet, byQuery(pipsPath+"billing"), ""), "subject.one", "subject.two"},
		{"PIPs of t2", request(t, mux, http.MethodGet, pipsPath+"billing", "", byHeader...), "subject.two", "subject.one"},
	} {
		if body := c.rec.Body.String(); c.rec.Code != http.StatusOK || !strings.Contains(body, c.has) || strings.Contains(body, c.not) {
			t.Errorf("%s = %d %s, want 200 with %s and without %s", c.name, c.rec.Code, body, c.has, c.not)
		}
	}
	if rec := request(t, mux, http.MethodGet, policiesPath+"billing", ""); rec.Code != http.StatusOK || rec.Body.String() != "[]" {
		t.Errorf("policies of the default tenant = %d %s, want 200 []", rec.Code, rec.Body)
	}

	request(t, mux, http.MethodPut, byQuery(policiesPath+"billing"), `[]`)
	request(t, mux, http.MethodPut, byQuery(pipsPath+"billing"), `[]`)
	if rec := request(t, mux, http.MethodGet, policiesPath+"billing", "", byHeader...); !strings.Contains(rec.Body.String(), "ROLE_TWO") {
		t.Errorf("after PUT [] of t1, the policies of t2 = %d %s, want ROLE_TWO kept", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodGet, pipsPath+"billing", "", byHeader...); !strings.Contains(rec.Body.String(), "subject.two") {
		t.Errorf("after PUT [] of t1, the PIPs of t2 = %d %s, want subject.two kept", rec.Code, rec.Body)
	}
}

// The query parameter tenant_id selects the tenant where it is not empty,
// then the header Tenant, then the default tenant. Both non-empty selectors
// are validated against OpenAPI tenant syntax (ADR-0111 R3), and a value
// refused names where it came from.
func TestSimplifiedRoutes_SelectTheTenantOfTheRequest(t *testing.T) {
	mux := newTestServer(t)
	for _, tenant := range []string{"q", "h", "acme"} {
		body := `[{"name":"subject.p","pipType":"TOKEN","claim":"` + tenant + `"}]`
		if rec := request(t, mux, http.MethodPut, pipsPath+"billing?tenant_id="+tenant, body); rec.Code != http.StatusCreated {
			t.Fatalf("seed tenant %s = %d %s", tenant, rec.Code, rec.Body)
		}
	}
	long := strings.Repeat("x", 129)
	cases := []struct {
		name   string
		query  string
		header string
		claim  string
		refuse string
	}{
		{"the parameter before the header", "?tenant_id=q", "h", "q", ""},
		{"the header where the parameter is empty", "?tenant_id=", "h", "h", ""},
		{"the default tenant where neither is set", "", "", "acme", ""},
		{"an invalid header is still refused when the parameter is valid", "?tenant_id=q", long, "", "the header Tenant is longer than 128 bytes"},
		{"a parameter of 129 bytes", "?tenant_id=" + long, "", "", "the query parameter tenant_id is longer than 128 bytes"},
		{"a header of 129 bytes", "", long, "", "the header Tenant is longer than 128 bytes"},
		{"a parameter that is not UTF-8", "?tenant_id=%FF", "", "", "the query parameter tenant_id is not valid UTF-8"},
		{"a parameter with a control character", "?tenant_id=a%7Fb", "", "", "the query parameter tenant_id holds a control character"},
		{"a header that is not UTF-8", "", "a\xffb", "", "the header Tenant is not valid UTF-8"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := request(t, mux, http.MethodGet, pipsPath+"billing"+c.query, "", "Tenant", c.header)
			if c.refuse == "" {
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"claim":"`+c.claim+`"`) {
					t.Errorf("GET = %d %s, want the PIP of tenant %s", rec.Code, rec.Body, c.claim)
				}
				return
			}
			body := refusedWith(t, rec, "FORMAT_INVALID")
			if len(body.Errors) == 1 && body.Errors[0].Text != c.refuse {
				t.Errorf("error text = %q, want %q", body.Errors[0].Text, c.refuse)
			}
		})
	}
	if rec := request(t, mux, http.MethodGet, pipsPath+"billing?tenant_id="+strings.Repeat("x", 128), ""); rec.Code != http.StatusNotFound {
		t.Errorf("GET with a tenant of 128 bytes = %d %s, want 404 of an empty tenant", rec.Code, rec.Body)
	}
}

// A PUT whose tenant is refused answers 400 and stores nothing, though its
// body is one the route stores.
func TestPuts_RefuseTheTenantBeforeTheBody(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	long := strings.Repeat("x", 129)
	for path, body := range map[string]string{policiesPath + "billing": billingPolicies, pipsPath + "billing": tenantPIP} {
		before := stored(t, config)
		refusedWith(t, request(t, mux, http.MethodPut, path+"?tenant_id="+long, body), "FORMAT_INVALID")
		if stored(t, config) != before {
			t.Errorf("PUT %s with a refused tenant changed the database", path)
		}
	}
}

// Both PUTs take a body only as application/json, parameters and case aside,
// and store nothing of a body they refuse with 415.
func TestPuts_TakeOnlyAJSONBody(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	writes := map[string]string{policiesPath + "billing": billingPolicies, pipsPath + "billing": tenantPIP}
	for path, body := range writes {
		for _, contentType := range []string{"text/plain", "", "application/jsonx", "application/x-www-form-urlencoded"} {
			before := stored(t, config)
			rec := request(t, mux, http.MethodPut, path, body, "Content-Type", contentType)
			if rec.Code != http.StatusUnsupportedMediaType {
				t.Errorf("PUT %s with Content-Type %q = %d %s, want 415", path, contentType, rec.Code, rec.Body)
			}
			if stored(t, config) != before {
				t.Errorf("PUT %s with Content-Type %q changed the database", path, contentType)
			}
		}
		for _, contentType := range []string{"application/json; charset=UTF-8", "Application/JSON"} {
			if rec := request(t, mux, http.MethodPut, path, body, "Content-Type", contentType); rec.Code >= 300 {
				t.Errorf("PUT %s with Content-Type %q = %d %s, want it stored", path, contentType, rec.Code, rec.Body)
			}
		}
	}
}

// A PUT whose body the checks of the model refuse answers 400 with one error
// for each refused element and stores nothing. One case for each check shows
// that the route calls it and passes its errors on.
func TestPuts_RefuseABodyAsTheModelDoes(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	seed(t, mux)
	const id = "11111111-1111-1111-1111-111111111111"
	record := func(members string) string {
		return `{"component":"billing","resourceType":"Invoice","operation":"READ",` + members + `}`
	}
	deep := strings.Repeat(`{"a":`, 65) + `1` + strings.Repeat(`}`, 65)
	cases := []struct {
		name, path, body string
		want             []string
	}{
		{"a member name in another case", policiesPath + "billing",
			`[{"component":"billing","ResourceType":"Invoice","operation":"READ","roles":["ROLE_A"],"id":"` + id + `"}]`,
			[]string{"FORMAT_INVALID " + id}},
		{"a record without a subject", policiesPath + "billing", `[` + record(`"id":"`+id+`"`) + `]`,
			[]string{"FORMAT_INVALID " + id}},
		{"two records, each with an error, one without an id", policiesPath + "billing",
			`[` + record(`"roles":"ROLE_A"`) + `,` + record(`"id":"`+id+`"`) + `]`,
			[]string{"FORMAT_INVALID", "FORMAT_INVALID " + id}},
		{"one id in two records", policiesPath + "billing",
			`[` + record(`"roles":["ROLE_A"],"id":"`+id+`"`) + `,` + record(`"roles":["ROLE_B"],"id":"`+id+`"`) + `]`,
			[]string{"DUPLICATE_ELEMENT " + id}},
		{"two records that build one policy", policiesPath + "billing",
			`[{"component":"billing","resourceType":"Invoice","operation":"ALL","roles":["ROLE_A"],"id":"` + id + `"},` +
				`{"component":"billing","resourceType":"Invoice","operation":"ALL","roles":["ROLE_A"],` +
				`"id":"22222222-2222-2222-2222-222222222222"}]`,
			[]string{"DUPLICATE_ELEMENT ff488b92-b622-ae13-7b29-9d09b1d59d4e"}},
		{"a body nested 65 levels", policiesPath + "billing", `[` + deep + `]`, []string{"FORMAT_INVALID"}},
		{"a byte that is not UTF-8", policiesPath + "billing", "[" + record(`"roles":["ROLE_`+"\xff"+`"]`) + "]",
			[]string{"FORMAT_INVALID"}},
		{"a PIP without a name", pipsPath + "billing", `[{"pipType":"TOKEN","claim":"a"}]`, []string{"FORMAT_INVALID"}},
		{"a member twice", policiesPath + "billing",
			`[` + record(`"roles":["ROLE_A"],"id":"`+id+`","x":1,"x":2`) + `]`, []string{"FORMAT_INVALID " + id}},
		{"the escape \\u0000", pipsPath + "billing", `[{"name":"subject.p","pipType":"TOKEN","claim":"a\u0000"}]`,
			[]string{"FORMAT_INVALID subject.p"}},
		{"a lone surrogate", pipsPath + "billing", `[{"name":"subject.p","pipType":"TOKEN","claim":"\ud800"}]`,
			[]string{"FORMAT_INVALID subject.p"}},
		{"a number PostgreSQL does not take", pipsPath + "billing",
			`[{"name":"subject.p","pipType":"TOKEN","claim":"a","requestAttributes":{"n":0e2000000000}}]`, []string{"FORMAT_INVALID subject.p"}},
		{"a number longer than 64 characters", pipsPath + "billing",
			`[{"name":"subject.p","pipType":"TOKEN","claim":"a","requestAttributes":{"n":1` + strings.Repeat("0", 64) + `}}]`,
			[]string{"FORMAT_INVALID subject.p"}},
		{"an error of the stored form and of the format in one record", policiesPath + "billing",
			`[` + record(`"id":"`+id+`","x":"\u0000"`) + `]`, []string{"FORMAT_INVALID " + id, "FORMAT_INVALID " + id}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := stored(t, config)
			refusedWith(t, request(t, mux, http.MethodPut, c.path, c.body), c.want...)
			if got := stored(t, config); got != before {
				t.Errorf("the refused PUT changed the database to\n%s\nfrom\n%s", got, before)
			}
		})
	}
}

// Rule IDs for the tests of IDs stored in another policy set.
const (
	ruleA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	ruleB = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	ruleC = "cccccccc-cccc-cccc-cccc-cccccccccccc"
)

// billingRecord returns a record of billing for READ on Invoice with id and
// the role role.
func billingRecord(id, role, more string) string {
	return `{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["` + role + `"],"id":"` + id + `"` +
		more + `}`
}

// storeInactiveRoot writes an INACTIVE root of billing, set, whose one policy
// holds a rule of each ID of ruleIDs.
func storeInactiveRoot(t *testing.T, config *pgx.ConnConfig, set string, ruleIDs ...string) {
	t.Helper()
	rules := make([]string, len(ruleIDs))
	for i, id := range ruleIDs {
		rules[i] = `{"ruleId":"` + id + `","ruleType":"DEFAULT","effect":"ALLOW"}`
	}
	exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '`+set+
		`', 'INACTIVE', 'SIMPLIFIED', 'billing', '{"policySetId":"`+set+`","name":"inactive","type":"SIMPLIFIED",`+
		`"domain":"billing","status":"INACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":`+
		`"`+strings.Replace(set, "0", "9", 1)+`","name":"p","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[`+
		strings.Join(rules, ",")+`]}]}')`)
}

// A PUT of billing that writes an element whose ID a policy set it keeps
// already holds, for the same kind of element, is refused with the ID. A PUT
// that only removes elements is not checked, and neither is a policy set the
// PUT leaves as it was stored.
func TestPutPolicies_RefusesAnIDAKeptPolicySetHolds(t *testing.T) {
	const inactive = "00000000-0000-0000-0000-00000000000a"
	cases := []struct {
		name      string
		stored    string
		inactive  string
		body      string
		want      []string
		writes    bool
		unchanged bool
	}{
		{"a rule ID of an inactive root of the domain", `[]`, ruleA,
			`[` + billingRecord(ruleA, "ROLE_A", "") + `]`, []string{"DUPLICATE_ELEMENT " + ruleA}, false, false},
		{"a rule ID of the active root the PUT replaces", `[` + billingRecord(ruleA, "ROLE_A", "") + `]`, "",
			`[` + billingRecord(ruleA, "ROLE_OTHER", "") + `]`, nil, true, false},
		{"the policy set as stored", `[` + billingRecord(ruleA, "ROLE_A", "") + `,` + billingRecord(ruleB, "ROLE_B", "") + `]`,
			ruleA, `[` + billingRecord(ruleA, "ROLE_A", "") + `,` + billingRecord(ruleB, "ROLE_B", "") + `]`, nil, false, true},
		{"a rule removed", `[` + billingRecord(ruleA, "ROLE_A", "") + `,` + billingRecord(ruleB, "ROLE_B", "") + `]`,
			ruleA, `[` + billingRecord(ruleA, "ROLE_A", "") + `]`, nil, true, false},
		{"a rule added", `[` + billingRecord(ruleA, "ROLE_A", "") + `,` + billingRecord(ruleB, "ROLE_B", "") + `]`,
			ruleA, `[` + billingRecord(ruleA, "ROLE_A", "") + `,` + billingRecord(ruleB, "ROLE_B", "") + `,` +
				billingRecord(ruleC, "ROLE_C", "") + `]`, []string{"DUPLICATE_ELEMENT " + ruleA}, false, false},
		{"the record that creates the set removed, the rest under new IDs",
			`[` + billingRecord(ruleA, "ROLE_A", "") + `,` + billingRecord(ruleB, "ROLE_B", "") + `]`,
			ruleB, `[` + billingRecord(ruleB, "ROLE_B", "") + `]`, []string{"DUPLICATE_ELEMENT " + ruleB}, false, false},
		{"the record that creates the set removed, the rest under the same IDs",
			`[` + billingRecord(ruleA, "ROLE_A", "") + `,` + billingRecord(ruleB, "ROLE_A", `,"reason":"b"`) + `]`,
			ruleB, `[` + billingRecord(ruleB, "ROLE_A", `,"reason":"b"`) + `]`, nil, true, false},
		{"two rules swapped", `[` + billingRecord(ruleA, "ROLE_A", "") + `,` + billingRecord(ruleB, "ROLE_B", "") + `,` +
			billingRecord(ruleC, "ROLE_C", "") + `]`, ruleB, `[` + billingRecord(ruleA, "ROLE_A", "") + `,` +
			billingRecord(ruleC, "ROLE_C", "") + `,` + billingRecord(ruleB, "ROLE_B", "") + `]`,
			[]string{"DUPLICATE_ELEMENT " + ruleB}, false, false},
		{"an unchanged second policy set alongside a changed first skips duplicate check on the unchanged set",
			`[{"component":"billing","resourceType":"Alpha","operation":"READ","roles":["ROLE_A"],"id":"` + ruleA + `"},` +
				`{"component":"billing","resourceType":"Beta","operation":"READ","roles":["ROLE_B"],"id":"` + ruleB + `"}]`,
			ruleB,
			`[{"component":"billing","resourceType":"Alpha","operation":"READ","roles":["ROLE_OTHER"],"id":"` + ruleA + `"},` +
				`{"component":"billing","resourceType":"Beta","operation":"READ","roles":["ROLE_B"],"id":"` + ruleB + `"}]`,
			nil, true, false},
		{"an unchanged first policy set alongside a changed second skips duplicate check on the unchanged set",
			`[{"component":"billing","resourceType":"Alpha","operation":"READ","roles":["ROLE_A"],"id":"` + ruleA + `"},` +
				`{"component":"billing","resourceType":"Beta","operation":"READ","roles":["ROLE_B"],"id":"` + ruleB + `"}]`,
			ruleA,
			`[{"component":"billing","resourceType":"Alpha","operation":"READ","roles":["ROLE_A"],"id":"` + ruleA + `"},` +
				`{"component":"billing","resourceType":"Beta","operation":"READ","roles":["ROLE_OTHER"],"id":"` + ruleB + `"}]`,
			nil, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			config := migratedDatabase(t)
			mux := serverOn(t, config, discardLog{})
			if rec := request(t, mux, http.MethodPut, policiesPath+"billing", c.stored); rec.Code != http.StatusOK {
				t.Fatalf("seed = %d %s", rec.Code, rec.Body)
			}
			if c.inactive != "" {
				storeInactiveRoot(t, config, inactive, c.inactive)
			}
			before, rev := stored(t, config), revision(t, config, collectionPolicySets)
			rec := request(t, mux, http.MethodPut, policiesPath+"billing", c.body)
			if c.want != nil {
				refusedWith(t, rec, c.want...)
			} else if rec.Code != http.StatusOK {
				t.Fatalf("PUT = %d %s, want 200", rec.Code, rec.Body)
			}
			got, gotRev := stored(t, config), revision(t, config, collectionPolicySets)
			switch {
			case c.writes && gotRev != rev+1:
				t.Errorf("revision = %d after the PUT, want %d", gotRev, rev+1)
			case !c.writes && got != before:
				t.Errorf("the PUT changed the database to\n%s\nfrom\n%s", got, before)
			}
		})
	}
}

// IDs are compared within one kind of element: a policy set whose ID a kept
// rule holds is written.
func TestPutPolicies_TakesAPolicySetIDThatAKeptRuleHolds(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	body := `[` + billingRecord(ruleA, "ROLE_A", "") + `]`
	request(t, mux, http.MethodPut, policiesPath+"billing", body)
	var setID string
	if err := pgtest.Connect(t, config).QueryRow(context.Background(), `SELECT id::text FROM policy_sets`).Scan(&setID); err != nil {
		t.Fatalf("read the policy set ID: %v", err)
	}
	request(t, mux, http.MethodPut, policiesPath+"billing", `[]`)
	storeInactiveRoot(t, config, "00000000-0000-0000-0000-00000000000a", setID)
	if rec := request(t, mux, http.MethodPut, policiesPath+"billing", body); rec.Code != http.StatusOK {
		t.Errorf("PUT of a policy set %s that a kept rule ID equals = %d %s, want 200", setID, rec.Code, rec.Body)
	}
}

// A PIP declared in another domain of the tenant, or with no domain, is
// refused with its name.
func TestPutPIPs_RefusesANameDeclaredElsewhere(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	seed(t, mux)
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('acme', 'subject.nodomain', NULL, '{"name":"subject.nodomain"}')`)
	for _, name := range []string{"subject.region", "subject.nodomain"} {
		before := stored(t, config)
		refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"billing",
			`[{"name":"`+name+`","pipType":"TOKEN","claim":"a"}]`), "DUPLICATE_ELEMENT "+name)
		if stored(t, config) != before {
			t.Errorf("the refused PUT of %s changed the database", name)
		}
	}
}

// PUT domainPIPs answers 201 with the declarations of the domain as the next
// GET answers them: in the byte order of the names, in the domain of the
// path, with the numbers and strings the database gives back, and with the
// unknown keys kept from the stored declarations. The same PUT again writes
// nothing and answers the same.
func TestPutPIPs_AnswersWhatTheNextGETAnswers(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	exec(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES
		('acme', 'subject.a', 'billing', '{"name":"subject.a","pipType":"TOKEN","claim":"a","kept":true}')`)
	body := `[{"name":"subject.z","pipType":"TOKEN","claim":"z","defaultValue":"\u00e9<&>","domain":"other"},` +
		`{"name":"subject.a","pipType":"TOKEN","claim":"a","requestAttributes":{"n":1e2}}]`
	put := request(t, mux, http.MethodPut, pipsPath+"billing", body)
	get := request(t, mux, http.MethodGet, pipsPath+"billing", "")
	want := `[{"name":"subject.a","pipType":"TOKEN","type":"UUID","domain":"billing","claim":"a","requestAttributes":{"n":100},"cacheable":false,"kept":true},` +
		`{"name":"subject.z","pipType":"TOKEN","type":"UUID","domain":"billing","claim":"z","defaultValue":"` + "\u00e9" + `<&>","cacheable":false}]`
	if put.Code != http.StatusCreated || put.Body.String() != want {
		t.Errorf("PUT = %d %s, want 201 %s", put.Code, put.Body, want)
	}
	if get.Code != http.StatusOK || get.Body.String() != put.Body.String() {
		t.Errorf("GET = %d %s, want 200 with the body of the PUT", get.Code, get.Body)
	}
	rev := revision(t, config, collectionPIPs)
	if again := request(t, mux, http.MethodPut, pipsPath+"billing", body); again.Code != http.StatusCreated || again.Body.String() != want {
		t.Errorf("the same PUT again = %d %s, want 201 %s", again.Code, again.Body, want)
	}
	if got := revision(t, config, collectionPIPs); got != rev {
		t.Errorf("the same PUT again raised the revision from %d to %d", rev, got)
	}
}

// PUT [] empties the domain and answers 201 with [], again on the empty
// domain too; a GET of a domain with no PIP answers 404 with no body.
func TestPutPIPs_EmptiesTheDomain(t *testing.T) {
	mux := newTestServer(t)
	seed(t, mux)
	for range 2 {
		if rec := request(t, mux, http.MethodPut, pipsPath+"billing", `[]`); rec.Code != http.StatusCreated || rec.Body.String() != "[]" {
			t.Errorf("PUT [] = %d %q, want 201 []", rec.Code, rec.Body)
		}
		rec := request(t, mux, http.MethodGet, pipsPath+"billing", "")
		if rec.Code != http.StatusNotFound || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
			t.Errorf("GET after PUT [] = %d %q, Content-Type %q, want 404 with no body and no Content-Type",
				rec.Code, rec.Body, rec.Header().Get("Content-Type"))
		}
	}
}

// A name of 256 ASCII identifier characters, of a tenant of 128 bytes, is
// stored: the keys of pips take it.
func TestPutPIPs_StoresTheLongestNameOfTheLongestTenant(t *testing.T) {
	mux := newTestServer(t)
	name := "subject." + strings.Repeat("a", 248)
	rec := request(t, mux, http.MethodPut, pipsPath+"billing?tenant_id="+strings.Repeat("t", 128),
		`[{"name":"`+name+`","pipType":"TOKEN","claim":"a"}]`)
	if rec.Code != http.StatusCreated {
		t.Errorf("PUT = %d %s, want 201", rec.Code, rec.Body)
	}
}

// The answers write "<", ">", and "&" as they are, as the existing service
// does, not as <, >, and &.
func TestRoutes_WriteHTMLCharactersAsTheyAre(t *testing.T) {
	mux := newTestServer(t)
	if rec := request(t, mux, http.MethodPut, policiesPath+"billing",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],"condition":"resource.a < 1 AND resource.b > 2 AND resource.c == 'x&y'"}]`); rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s, want 200", rec.Code, rec.Body)
	}
	for _, rec := range []*httptest.ResponseRecorder{
		request(t, mux, http.MethodGet, policiesPath+"billing", ""),
		request(t, mux, http.MethodPut, policiesPath+"billing",
			`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_A"],"<&>":"\u0000"}]`),
	} {
		if body := rec.Body.String(); !strings.Contains(body, "<") || !strings.Contains(body, "&") ||
			strings.Contains(body, `\u003c`) || strings.Contains(body, `\u0026`) {
			t.Errorf("answer %d %s, want < and & as they are", rec.Code, body)
		}
	}
}

// PUT domainPIPs applies PIP defaults and normalization, keeps description and
// deprecated, and refuses values of the wrong JSON type without coercion.
func TestPutPIPs_NormalizesDefaultsAndEnforcesStrictTypes(t *testing.T) {
	mux := newTestServer(t)
	body := `[
	  {"name":"subject.general","type":" JSON ","url":"http://pip/a","httpMethod":"POST","jsonPath":"$.x","description":"dept lookup","deprecated":true},
	  {"name":"subject.token","pipType":"TOKEN","claim":"sub","httpMethod":"GET","cacheable":true},
	  {"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"http://pip/s","cacheable":false,"httpMethod":"POST"}
	]`
	put := request(t, mux, http.MethodPut, pipsPath+"billing", body)
	want := `[{"name":"subject.general","pipType":"GENERAL","type":"JSON","domain":"billing","url":"http://pip/a","httpMethod":"POST","jsonPath":"$.x","description":"dept lookup","deprecated":true,"cacheable":true},` +
		`{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","type":"UUID","domain":"billing","url":"http://pip/s","cacheable":true,"cachePeriod":60},` +
		`{"name":"subject.token","pipType":"TOKEN","type":"UUID","domain":"billing","claim":"sub","cacheable":false}]`
	if put.Code != http.StatusCreated || put.Body.String() != want {
		t.Errorf("PUT = %d %s, want 201 %s", put.Code, put.Body, want)
	}
	get := request(t, mux, http.MethodGet, pipsPath+"billing", "")
	if get.Code != http.StatusOK || get.Body.String() != want {
		t.Errorf("GET = %d %s, want 200 %s", get.Code, get.Body, want)
	}

	for _, bad := range []struct {
		name, body string
	}{
		{"numeric description", `[{"name":"subject.bad","description":5}]`},
		{"string deprecated", `[{"name":"subject.bad","deprecated":"false"}]`},
		{"numeric headers", `[{"name":"subject.bad","headers":5}]`},
		{"string cacheable", `[{"name":"subject.bad","cacheable":"true"}]`},
		{"string cachePeriod", `[{"name":"subject.bad","cachePeriod":"60"}]`},
	} {
		t.Run(bad.name, func(t *testing.T) {
			refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"billing", bad.body), "FORMAT_INVALID subject.bad")
		})
	}
}

// Legacy componentless SIMPLIFIED sets remain readable on GET (omitting
// component) and on v3 policySets without _null_, while PUT domainPolicies
// refuses omitted, null, or blank component without mutating stored state.
func TestPutPolicies_LegacyComponentlessReadableAndWriteRequiresComponent(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})
	sets, errs := model.Build("billing", []model.Record{{
		ResourceType: "Invoice",
		Operation:    "READ",
		Roles:        []string{"ROLE_ADMIN"},
	}})
	if len(errs) != 0 || len(sets) != 1 {
		t.Fatalf("model.Build(legacy componentless) = (%+v, %+v)", sets, errs)
	}
	raw, err := document(sets[0])
	if err != nil {
		t.Fatalf("document(legacy): %v", err)
	}
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'billing', $2::jsonb)`,
		sets[0].PolicySetID, string(raw))

	get := request(t, mux, http.MethodGet, policiesPath+"billing", "")
	if get.Code != http.StatusOK || strings.Contains(get.Body.String(), `"component"`) {
		t.Errorf("GET = %d %s, want 200 without component", get.Code, get.Body)
	}
	v3Body := request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.String()
	if strings.Contains(v3Body, "_null_") || !strings.Contains(v3Body, `"name":"billing_Invoice_PolicySet"`) ||
		!strings.Contains(v3Body, `"name":"billing_Invoice_READ_Policy"`) {
		t.Errorf("v3 policySets = %s, want clean names without _null_", v3Body)
	}

	before := stored(t, config)
	refusedWith(t, request(t, mux, http.MethodPut, policiesPath+"billing", get.Body.String()), "FORMAT_INVALID "+sets[0].Policies[0].Rules[0].RuleID)
	assertDBUnchanged(t, "re-PUT legacy componentless", stored(t, config), before)

	for _, bad := range []struct {
		name, body string
	}{
		{"omitted component", `[{"resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`},
		{"null component", `[{"component":null,"resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`},
		{"empty component", `[{"component":"","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`},
		{"NBSP component", `[{"component":"\u00a0","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]`},
	} {
		t.Run(bad.name, func(t *testing.T) {
			refusedWith(t, request(t, mux, http.MethodPut, policiesPath+"billing", bad.body), "FORMAT_INVALID")
		})
	}
}

// Simplified routes accept UTF-8 domain names up to 128 bytes with spaces or
// non-Latin letters (storing the percent-decoded name) and refuse control
// characters, slashes, invalid UTF-8, invalid percent escapes, and names
// longer than 128 bytes.
func TestSimplifiedRoutes_AcceptUTF8DomainsAndRefuseInvalidOnes(t *testing.T) {
	mux := newTestServer(t)
	for _, tc := range []struct{ encoded, decoded string }{
		{"my%20domain", "my domain"},
		{"a%C2%A0b", "a\u00a0b"},
		{"%D0%BF%D1%80", "\u043f\u0440"},
		{strings.Repeat("d", 128), strings.Repeat("d", 128)},
	} {
		if rec := request(t, mux, http.MethodPut, policiesPath+tc.encoded, billingPolicies); rec.Code != http.StatusOK {
			t.Errorf("PUT policies %s = %d %s, want 200", tc.encoded, rec.Code, rec.Body)
		}
		if rec := request(t, mux, http.MethodGet, policiesPath+tc.encoded, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ROLE_ADMIN") {
			t.Errorf("GET policies %s = %d %s, want 200 with ROLE_ADMIN", tc.encoded, rec.Code, rec.Body)
		}
		if rec := request(t, mux, http.MethodGet, v3PolicySetsPath, ""); !strings.Contains(rec.Body.String(), `"domain":"`+tc.decoded+`"`) {
			t.Errorf("v3 policySets after PUT %s = %s, want decoded domain %q", tc.encoded, rec.Body, tc.decoded)
		}
	}
	for _, encoded := range []string{"bad%0Aname", "bad%7Fname", "bad%2Fname", "bad%FFname", strings.Repeat("d", 129)} {
		if rec := request(t, mux, http.MethodGet, policiesPath+encoded, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("GET policies %s = %d %s, want 400", encoded, rec.Code, rec.Body)
		}
	}
	// A malformed percent escape cannot be built with httptest.NewRequest; send it on the wire.
	resp, body := exchange(t, serve(t, context.Background(), newServer(t, nil, discardLog{}, "acme").PublicPort(), discardLog{}),
		http.MethodGet, writeString("GET "+policiesPath+"bad%ZZname HTTP/1.1\r\nHost: authz-policy-admin.test\r\nAuthorization: "+testAuthHeader()+"\r\n\r\n"))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("GET policies bad%%ZZname = %d %s, want 400", resp.StatusCode, body)
	}
}

// Both PUT routes preserve non-space whitespace verbatim in string values and
// JSON object keys.
func TestPuts_PreserveWhitespaceVerbatim(t *testing.T) {
	mux := newTestServer(t)
	if rec := request(t, mux, http.MethodPut, policiesPath+"billing",
		`[{"component":"bill\ting","resourceType":"In\nvoice","operation":"READ","roles":["ROLE_ADMIN"],"reason":"line1\r\nline2\u00a0end"}]`); rec.Code != http.StatusOK {
		t.Fatalf("PUT policies = %d %s, want 200", rec.Code, rec.Body)
	}
	gotPol := request(t, mux, http.MethodGet, policiesPath+"billing", "").Body.String()
	for _, want := range []string{`"component":"bill\ting"`, `"resourceType":"In\nvoice"`, `"reason":"line1\r\nline2` + "\u00a0" + `end"`} {
		if !strings.Contains(gotPol, want) {
			t.Errorf("GET policies = %s, want %s", gotPol, want)
		}
	}
	if rec := request(t, mux, http.MethodPut, pipsPath+"billing",
		`[{"name":"subject.ws","pipType":"GENERAL","url":"http://pip/ws","description":"a\nb\tc","requestAttributes":{"k\tn":"v\n1"}}]`); rec.Code != http.StatusCreated {
		t.Fatalf("PUT pips = %d %s, want 201", rec.Code, rec.Body)
	}
	gotPIP := request(t, mux, http.MethodGet, pipsPath+"billing", "").Body.String()
	if !strings.Contains(gotPIP, `"description":"a\nb\tc"`) || !strings.Contains(gotPIP, `"requestAttributes":{"k\tn":"v\n1"}`) {
		t.Errorf("GET pips = %s, want verbatim whitespace in description and requestAttributes", gotPIP)
	}
}

// Re-uploading a previously stored invalid simplified condition (including a
// condition with a bracketed JSONPath key and operation.) is still refused
// even when the incoming record matches the stored rule (ADR-0112 R3 applies
// only to cross-object semantic checks, not format validation), while a new
// write with a condition longer than MaxExprCharsForSizing is refused with
// LIMIT_EXCEEDED under ADR-0112 R10.
func TestPutPolicies_RefusesNoOpReplayOfStoredInvalidCondition(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	storedCond := "resource['k[0]'] == 'ok' AND operation. == 'READ'"
	sets, errs := model.Build("billing", []model.Record{{
		Component:    strPtr("billing"),
		ResourceType: "Invoice",
		Operation:    "READ",
		Roles:        []string{"ROLE_ADMIN"},
		Condition:    &storedCond,
	}})
	if len(errs) != 0 || len(sets) != 1 {
		t.Fatalf("Build(stored invalid condition) = (%+v, %+v)", sets, errs)
	}
	raw, err := document(sets[0])
	if err != nil {
		t.Fatalf("document: %v", err)
	}
	execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', 'billing', $2::jsonb)`,
		sets[0].PolicySetID, string(raw))

	get := request(t, mux, http.MethodGet, policiesPath+"billing", "")
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "operation.") {
		t.Fatalf("GET stored invalid condition = %d len=%d, want 200 containing condition", get.Code, get.Body.Len())
	}
	before := stored(t, config)
	rec := request(t, mux, http.MethodPut, policiesPath+"billing", get.Body.String())
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "operation is not supported in condition") {
		t.Errorf("no-op PUT replay of stored operation. condition = %d %s, want 400 FORMAT_INVALID", rec.Code, rec.Body)
	}
	assertDBUnchanged(t, "refused replay of stored invalid condition", stored(t, config), before)

	overCond := "resource.big == '" + strings.Repeat("a", model.MaxExprCharsForSizing+100) + "' AND operation == 'READ'"
	recOver := request(t, mux, http.MethodPut, policiesPath+"other",
		`[{"component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"],"condition":"`+overCond+`"}]`)
	if recOver.Code != http.StatusBadRequest || !strings.Contains(recOver.Body.String(), "LIMIT_EXCEEDED") {
		t.Errorf("PUT new oversized condition = %d %s, want 400 LIMIT_EXCEEDED", recOver.Code, recOver.Body)
	}
	assertDBUnchanged(t, "refused new oversized condition", stored(t, config), before)

	// No-op PUT replay of stored simplified rules containing unquoted separator tabs
	// after punctuation-apostrophe tokens (MATCH paren-apostrophe and non-MATCH comma-apostrophe)
	// must be refused with 400 FORMAT_INVALID rather than succeeding on unchanged replay.
	for _, tc := range []struct {
		domain string
		cond   string
	}{
		{"replay-match-paren", "resource.x MATCH foo('bar \tOR resource.y == 'ok'"},
		{"replay-match-wildcard", "resource.x MATCH /1/'b \tOR resource.y == 'ok'"},
		{"replay-comma-attr", "resource.foo,'bar \tOR resource.y == 'ok'"},
	} {
		t.Run("no_op_replay_"+tc.domain, func(t *testing.T) {
			c := tc.cond
			s, bErrs := model.Build(tc.domain, []model.Record{{
				Component:    strPtr(tc.domain),
				ResourceType: "Invoice",
				Operation:    "READ",
				Roles:        []string{"ROLE_ADMIN"},
				Condition:    &c,
			}})
			if len(bErrs) != 0 || len(s) != 1 {
				t.Fatalf("Build(%s) = (%+v, %+v)", tc.domain, s, bErrs)
			}
			docRaw, err := document(s[0])
			if err != nil {
				t.Fatalf("document: %v", err)
			}
			execArgs(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', $1, 'ACTIVE', 'SIMPLIFIED', $2, $3::jsonb)`,
				s[0].PolicySetID, tc.domain, string(docRaw))
			getResp := request(t, mux, http.MethodGet, policiesPath+tc.domain, "")
			if getResp.Code != http.StatusOK {
				t.Fatalf("GET %s = %d %s", tc.domain, getResp.Code, getResp.Body)
			}
			snapBefore := stored(t, config)
			putResp := request(t, mux, http.MethodPut, policiesPath+tc.domain, getResp.Body.String())
			if putResp.Code != http.StatusBadRequest || !strings.Contains(putResp.Body.String(), "non-space whitespace") {
				t.Errorf("no-op PUT replay %s = %d %s, want 400 FORMAT_INVALID non-space whitespace", tc.domain, putResp.Code, putResp.Body)
			}
			assertDBUnchanged(t, "refused replay "+tc.domain, stored(t, config), snapBefore)
		})
	}
}
