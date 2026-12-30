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
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	"github.com/gofiber/fiber/v3"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgstart"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/schema"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

func startPublicTCPServer(t *testing.T, port Port) (addr string, shutdown func()) {
	t.Helper()
	app, err := App(context.Background(), port, discardLog{})
	if err != nil {
		t.Fatalf("App: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true})
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = app.ShutdownWithTimeout(3 * time.Second)
			_ = ln.Close()
			<-done
		})
	}
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

func doNoAuth(mux http.Handler, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func buildTestObligationsSnapshot(t *testing.T, tenant string, docs [][]byte, capBytes int64) (*model.TenantV3ObligationsSnapshot, *obligationsSnapshot) {
	t.Helper()
	h := sha256.New()
	_, _ = h.Write(obligationsHashHeader)
	_, _ = h.Write([]byte{'['})
	cw := &commaHashWriter{w: h}
	ts, err := model.BuildTenantV3ObligationsSnapshotWithHashWriter(tenant, docs, false, capBytes, cw)
	if err != nil {
		t.Fatalf("BuildTenantV3ObligationsSnapshotWithHashWriter: %v", err)
	}
	_, _ = h.Write([]byte{']'})
	var tenants []*model.TenantV3ObligationsSnapshot
	if len(ts.Roles) > 0 {
		tenants = []*model.TenantV3ObligationsSnapshot{ts}
	}
	return ts, &obligationsSnapshot{
		lastModified: time.Unix(0, 0).UTC(),
		hash:         hex.EncodeToString(h.Sum(nil)),
		tenants:      tenants,
	}
}

func TestApiVersion_ServesStaticDocumentWithoutAuthOrDB(t *testing.T) {
	const wantBody = `{"specs":[{"specRootUrl":"/access","major":4,"minor":0,"supportedMajors":[1,2,3,4]}]}`
	srv := newServer(t, func(context.Context) (*bun.DB, error) {
		return nil, errors.New("database is down")
	}, discardLog{}, "acme")
	mux := handlerFor(t, srv.PublicPort())

	t.Run("GET succeeds without Authorization even when DB is down", func(t *testing.T) {
		rec := doNoAuth(mux, http.MethodGet, apiVersionPath)
		if rec.Code != http.StatusOK || rec.Body.String() != wantBody {
			t.Fatalf("GET %s = %d %s, want 200 %s", apiVersionPath, rec.Code, rec.Body, wantBody)
		}
		if got := rec.Header().Get("Content-Type"); got != fiber.MIMEApplicationJSONCharsetUTF8 {
			t.Errorf("Content-Type = %q, want %q", got, fiber.MIMEApplicationJSONCharsetUTF8)
		}
	})

	t.Run("HEAD returns 200 with exact Content-Length and empty body", func(t *testing.T) {
		rec := do(t, mux, http.MethodHead, apiVersionPath, "")
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Fatalf("HEAD %s = %d len=%d, want 200 len=0", apiVersionPath, rec.Code, rec.Body.Len())
		}
		if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(wantBody)) {
			t.Errorf("HEAD Content-Length = %q, want %d", got, len(wantBody))
		}
	})

	t.Run("POST returns 405 with Allow GET, HEAD", func(t *testing.T) {
		rec := do(t, mux, http.MethodPost, apiVersionPath, "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s = %d %s, want 405", apiVersionPath, rec.Code, rec.Body)
		}
		if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
			t.Errorf("Allow = %q, want %q", got, "GET, HEAD")
		}
	})
}

func TestV4AndV1PolicySets_M2MPreservationSharedCacheFilteringAndHashInvariance(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	var rebuilds atomic.Int64
	srv.policySetsCache.onRebuild = func() { rebuilds.Add(1) }
	mux := handlerFor(t, srv.PublicPort())

	const (
		rootM2MID   = "11111111-1111-4111-8111-111111111111"
		nestedID    = "22222222-2222-4222-8222-222222222222"
		policyID    = "33333333-3333-4333-8333-333333333333"
		ruleID      = "44444444-4444-4444-8444-444444444444"
		draftRootID = "55555555-5555-4555-8555-555555555555"
		otherRootID = "66666666-6666-4666-8666-666666666666"
	)

	// Seed an ACTIVE root with M2M predicates at root, nested set (with INACTIVE
	// status inside ACTIVE root), policy, and rule target + condition depths, plus
	// a top-level DRAFT root (excluded) and a second tenant's ACTIVE root.
	t1Body := `[
		{
			"policySetId": "` + rootM2MID + `",
			"name": "M2MRoot",
			"type": "DEFAULT",
			"status": "ACTIVE",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "subject.isM2M == true AND resourceType == 'Order'",
			"policies": [{
				"policyId": "` + policyID + `",
				"name": "M2MPolicy",
				"combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"target": "subject.isM2M == false",
				"rules": [{
					"ruleId": "` + ruleID + `",
					"name": "M2MRule",
					"effect": "ALLOW",
					"target": "subject.serviceAccount == 'svc-billing'",
					"condition": "subject.serviceAccount != 'svc-denied'"
				}]
			}],
			"policySets": [{
				"policySetId": "` + nestedID + `",
				"name": "NestedInactive",
				"type": "DEFAULT",
				"status": "INACTIVE",
				"combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"target": "subject.isM2M != true"
			}]
		},
		{
			"policySetId": "` + draftRootID + `",
			"name": "TopDraft",
			"type": "DEFAULT",
			"status": "DRAFT",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"target": "resourceType == 'Order'"
		}
	]`
	if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", t1Body); rec.Code != http.StatusOK {
		t.Fatalf("import t1 = %d %s", rec.Code, rec.Body)
	}
	t2Body := `[{
		"policySetId": "` + otherRootID + `",
		"name": "T2FalseTarget",
		"type": "DEFAULT",
		"status": "ACTIVE",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"target": "false"
	}]`
	if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t2", t2Body); rec.Code != http.StatusOK {
		t.Fatalf("import t2 = %d %s", rec.Code, rec.Body)
	}

	// One shared singleflight rebuild serves v3, v4, and v1 at the same revision.
	v3Rec := request(t, mux, http.MethodGet, v3PolicySetsPath+"?tenant_id=t1", "")
	v4Rec := request(t, mux, http.MethodGet, v4PolicySetsPath+"?tenant_id=t1", "")
	v1Rec := request(t, mux, http.MethodGet, v1ActivePolicySetsPath+"?tenant_id=t1", "")
	for _, r := range []struct {
		name string
		code int
		body string
	}{
		{"v3", v3Rec.Code, v3Rec.Body.String()},
		{"v4", v4Rec.Code, v4Rec.Body.String()},
		{"v1", v1Rec.Code, v1Rec.Body.String()},
	} {
		if r.code != http.StatusOK {
			t.Fatalf("GET %s = %d %s, want 200", r.name, r.code, r.body)
		}
	}
	if got := rebuilds.Load(); got != 1 {
		t.Errorf("shared policySetsCache rebuilds across v3+v4+v1 = %d, want 1", got)
	}

	var v3Env, v4Env struct {
		Hash                      string            `json:"hash"`
		LastModificationTimestamp string            `json:"lastModificationTimestamp"`
		PolicySets                []json.RawMessage `json:"policySets"`
	}
	if err := json.Unmarshal(v3Rec.Body.Bytes(), &v3Env); err != nil {
		t.Fatalf("decode v3: %v", err)
	}
	if err := json.Unmarshal(v4Rec.Body.Bytes(), &v4Env); err != nil {
		t.Fatalf("decode v4: %v", err)
	}
	if v3Env.Hash != v4Env.Hash || v3Env.LastModificationTimestamp != v4Env.LastModificationTimestamp {
		t.Errorf("v4 metadata (%s, %s) != v3 (%s, %s)",
			v4Env.Hash, v4Env.LastModificationTimestamp, v3Env.Hash, v3Env.LastModificationTimestamp)
	}

	// Both t1 and t2 ACTIVE roots are returned (caller-independent); top-level DRAFT is excluded.
	var v1Arr []json.RawMessage
	if err := json.Unmarshal(v1Rec.Body.Bytes(), &v1Arr); err != nil {
		t.Fatalf("decode v1 array: %v", err)
	}
	if len(v3Env.PolicySets) != 2 || len(v4Env.PolicySets) != 2 || len(v1Arr) != 2 {
		t.Fatalf("counts v3=%d v4=%d v1=%d, want 2 each", len(v3Env.PolicySets), len(v4Env.PolicySets), len(v1Arr))
	}
	// v1 array equals v3 policySets array byte-for-byte.
	v3ItemsJSON, _ := json.Marshal(v3Env.PolicySets)
	if strings.TrimSpace(v1Rec.Body.String()) != string(v3ItemsJSON) {
		t.Errorf("v1 body != v3 policySets array:\nv1=%s\nv3=%s", v1Rec.Body.String(), string(v3ItemsJSON))
	}

	// v4 preserves stored M2M expressions at all depths; v3 and v1 rewrite them to role form.
	v4Str := v4Rec.Body.String()
	v3Str := v3Rec.Body.String()
	v1Str := v1Rec.Body.String()
	for _, wantInV4 := range []string{
		`subject.isM2M == true`,
		`subject.isM2M == false`,
		`subject.serviceAccount == 'svc-billing'`,
		`subject.serviceAccount != 'svc-denied'`,
		`subject.isM2M != true`,
		`"policySetId":"` + nestedID + `"`,
		`"status":"INACTIVE"`,
		`"tenantId":"t1"`,
		`"tenantId":"t2"`,
	} {
		if !strings.Contains(v4Str, wantInV4) {
			t.Errorf("v4 missing %q in %s", wantInV4, v4Str)
		}
	}
	for _, forbiddenInRoleForm := range []string{"subject.isM2M", "subject.serviceAccount"} {
		if strings.Contains(v3Str, forbiddenInRoleForm) {
			t.Errorf("v3 still contains %q: %s", forbiddenInRoleForm, v3Str)
		}
		if strings.Contains(v1Str, forbiddenInRoleForm) {
			t.Errorf("v1 still contains %q: %s", forbiddenInRoleForm, v1Str)
		}
	}
	if strings.Contains(v4Str, draftRootID) || strings.Contains(v1Str, draftRootID) {
		t.Errorf("top-level DRAFT %s leaked into export", draftRootID)
	}
	for _, wantRoleForm := range []string{`'ROLE_M2M'`, `'ROLE_svc-billing'`, `'ROLE_svc-denied'`} {
		if !strings.Contains(v1Str, wantRoleForm) {
			t.Errorf("v1 missing rewritten role-form token %s in %s", wantRoleForm, v1Str)
		}
	}

	// Conservative resource_types filtering on v4 and v1: target "false" is always included,
	// Order root is included for Order and omitted for Invoice, hash stays identical.
	v4Invoice := request(t, mux, http.MethodGet, v4PolicySetsPath+"?resource_types=Invoice", "")
	v1Invoice := request(t, mux, http.MethodGet, v1ActivePolicySetsPath+"?resource_types=Invoice", "")
	var v4InvEnv struct {
		Hash       string            `json:"hash"`
		PolicySets []json.RawMessage `json:"policySets"`
	}
	if err := json.Unmarshal(v4Invoice.Body.Bytes(), &v4InvEnv); err != nil {
		t.Fatalf("decode v4 filtered: %v", err)
	}
	if v4InvEnv.Hash != v4Env.Hash {
		t.Errorf("filtered v4 hash = %q, want unfiltered %q", v4InvEnv.Hash, v4Env.Hash)
	}
	if len(v4InvEnv.PolicySets) != 1 || !strings.Contains(string(v4InvEnv.PolicySets[0]), otherRootID) {
		t.Errorf("v4 ?resource_types=Invoice = %s, want only target:false root %s", v4Invoice.Body, otherRootID)
	}
	var v1InvArr []json.RawMessage
	if err := json.Unmarshal(v1Invoice.Body.Bytes(), &v1InvArr); err != nil {
		t.Fatalf("decode v1 filtered: %v", err)
	}
	if len(v1InvArr) != 1 || !strings.Contains(string(v1InvArr[0]), otherRootID) {
		t.Errorf("v1 ?resource_types=Invoice = %s, want only target:false root %s", v1Invoice.Body, otherRootID)
	}

	// Hash invariance for omitted policySets vs explicit "policySets": [] on both v3 and v4.
	t2WithEmptyPolicySets := `[{
		"policySetId": "` + otherRootID + `",
		"name": "T2FalseTarget",
		"type": "DEFAULT",
		"status": "ACTIVE",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"target": "false",
		"policySets": []
	}]`
	if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t2", t2WithEmptyPolicySets); rec.Code != http.StatusOK {
		t.Fatalf("reimport t2 with policySets:[] = %d %s", rec.Code, rec.Body)
	}
	var v3After, v4After struct {
		Hash string `json:"hash"`
	}
	_ = json.Unmarshal(request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.Bytes(), &v3After)
	_ = json.Unmarshal(request(t, mux, http.MethodGet, v4PolicySetsPath, "").Body.Bytes(), &v4After)
	if v3After.Hash != v3Env.Hash || v4After.Hash != v4Env.Hash {
		t.Errorf("toggling omitted policySets vs [] changed hash: before=%s, after v3=%s v4=%s",
			v3Env.Hash, v3After.Hash, v4After.Hash)
	}
}

func TestV4PolicySetsLimit_RefusesWhenV4ExceedsWhileV3FitsAndAll8WritersStayExact(t *testing.T) {
	t.Run("v4-only limit refusal with subject.isM2M IN true , false", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		// Verify the candidate passes ordinary validation under default limits first.
		const m2mSet = `{"policySetId":"11111111-1111-4111-8111-111111111111","name":"V4Longer","status":"ACTIVE","target":"subject.isM2M IN true , false"}`
		if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[`+m2mSet+`]`); rec.Code != http.StatusOK {
			t.Fatalf("default-limit import of M2M candidate = %d %s, want 200", rec.Code, rec.Body)
		}
		v3Len := int64(request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.Len())
		v4Len := int64(request(t, mux, http.MethodGet, v4PolicySetsPath, "").Body.Len())
		if v4Len <= v3Len {
			t.Fatalf("expected v4Len (%d) > v3Len (%d) for subject.isM2M IN true , false", v4Len, v3Len)
		}

		// Clear and set MaxCollectionBytes strictly between v3Len and v4Len.
		if rec := request(t, mux, http.MethodPost, clearPath+"?tenant_id=t1", ""); rec.Code != http.StatusOK {
			t.Fatalf("clear = %d", rec.Code)
		}
		srv.st.limits.MaxCollectionBytes = v3Len
		rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[`+m2mSet+`]`)
		refusedWith(t, rec, "LIMIT_EXCEEDED")
		if !strings.Contains(rec.Body.String(), "v4 policySets") {
			t.Errorf("expected single LIMIT_EXCEEDED naming v4 policySets, got %s", rec.Body)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV4PolicySets); sz != (collectionSize{}) {
			t.Errorf("v4_policySets after refused write = %+v, want zero", sz)
		}

		// Lower below both v3Len and v4Len -> dual LIMIT_EXCEEDED naming both v3 and v4.
		srv.st.limits.MaxCollectionBytes = v3Len - 1
		recBoth := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[`+m2mSet+`]`)
		refusedWith(t, recBoth, "LIMIT_EXCEEDED", "LIMIT_EXCEEDED")
		if !strings.Contains(recBoth.Body.String(), "v3 policySets") || !strings.Contains(recBoth.Body.String(), "v4 policySets") {
			t.Errorf("expected both v3 and v4 LIMIT_EXCEEDED messages, got %s", recBoth.Body)
		}
	})

	t.Run("v4-only limit refusal through PUT allDomains leaves DB unchanged", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		// Seed a standalone ACTIVE M2M set whose v4 encoding is strictly larger than v3.
		const m2mSet = `{"policySetId":"11111111-1111-4111-8111-111111111111","name":"V4Longer","status":"ACTIVE","target":"subject.isM2M IN true , false"}`
		if rec := request(t, mux, http.MethodPost, importPath, `[`+m2mSet+`]`); rec.Code != http.StatusOK {
			t.Fatalf("seed M2M set = %d %s", rec.Code, rec.Body)
		}
		const allDomainsBody = `{"domainPolicies":[{"domain":"billing","component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]}]}`

		// Measure exact v3 and v4 collection lengths with the allDomains policy present.
		if rec := request(t, mux, http.MethodPut, allDomainsPath, allDomainsBody); rec.Code != http.StatusOK {
			t.Fatalf("measure PUT allDomains = %d %s", rec.Code, rec.Body)
		}
		v3After := int64(request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.Len())
		v4After := int64(request(t, mux, http.MethodGet, v4PolicySetsPath, "").Body.Len())
		if v4After <= v3After {
			t.Fatalf("expected v4After (%d) > v3After (%d)", v4After, v3After)
		}

		// Remove the billing domain policy so only the base M2M set remains, then pin
		// MaxCollectionBytes strictly between v3After and v4After.
		if rec := request(t, mux, http.MethodPut, policiesPath+"billing", `[]`); rec.Code != http.StatusOK {
			t.Fatalf("remove billing domain = %d %s", rec.Code, rec.Body)
		}
		srv.st.limits.MaxCollectionBytes = v3After
		before := stored(t, config)

		rec := request(t, mux, http.MethodPut, allDomainsPath, allDomainsBody)
		refusedWith(t, rec, "LIMIT_EXCEEDED")
		if !strings.Contains(rec.Body.String(), "v4 policySets") || strings.Contains(rec.Body.String(), "v3 policySets") {
			t.Errorf("expected v4-only LIMIT_EXCEEDED from PUT allDomains, got %s", rec.Body)
		}
		assertDBUnchanged(t, "refused v4-only PUT allDomains", stored(t, config), before)
	})

	t.Run("all 8 policy-set writers keep v3_policySets and v4_policySets exact and respect R17", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		assertExactBoth := func(step string) {
			t.Helper()
			v3Len := int64(request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.Len())
			v4Len := int64(request(t, mux, http.MethodGet, v4PolicySetsPath, "").Body.Len())
			v3Sz := readDBCollectionSize(t, config, collectionFormV3PolicySets)
			v4Sz := readDBCollectionSize(t, config, collectionFormV4PolicySets)
			if got := v3ResponseBytes(collectionPolicySets, v3Sz.itemBytes, v3Sz.itemCount); got != v3Len {
				t.Errorf("%s: v3_policySets size = %d, want exact %d", step, got, v3Len)
			}
			if got := v3ResponseBytes(collectionPolicySets, v4Sz.itemBytes, v4Sz.itemCount); got != v4Len {
				t.Errorf("%s: v4_policySets size = %d, want exact %d", step, got, v4Len)
			}
		}

		// 1. putPolicies (create + replace + remove)
		if rec := request(t, mux, http.MethodPut, policiesPath+"billing", billingPolicies); rec.Code != http.StatusOK {
			t.Fatalf("putPolicies = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("putPolicies create")
		if rec := request(t, mux, http.MethodPut, policiesPath+"billing", ordersPolicies); rec.Code != http.StatusOK {
			t.Fatalf("putPolicies replace = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("putPolicies replace")
		if rec := request(t, mux, http.MethodPut, policiesPath+"billing", `[]`); rec.Code != http.StatusOK {
			t.Fatalf("putPolicies clear = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("putPolicies clear")

		// 2. putAllDomains
		if rec := request(t, mux, http.MethodPut, allDomainsPath, `{"domainPolicies":[{"domain":"billing","component":"billing","resourceType":"Invoice","operation":"READ","roles":["ROLE_ADMIN"]},{"domain":"orders","component":"orders","resourceType":"Ticket","operation":"UPDATE","roles":["ROLE_ENGINEER"]}]}`); rec.Code != http.StatusOK {
			t.Fatalf("putAllDomains = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("putAllDomains")

		// 3. createPolicySet
		const rootID = "11111111-1111-4111-8111-111111111111"
		const childID = "22222222-2222-4222-8222-222222222222"
		if rec := request(t, mux, http.MethodPost, policySetsPath,
			`{"policySetId":"`+rootID+`","name":"Created","status":"ACTIVE","target":"subject.isM2M IN true , false"}`); rec.Code != http.StatusOK {
			t.Fatalf("createPolicySet = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("createPolicySet")

		// 4. createChildPolicySet
		if rec := request(t, mux, http.MethodPost, policySetBase+rootID,
			`{"policySetId":"`+childID+`","name":"Child","status":"ACTIVE","target":"subject.serviceAccount == 'svc-a'"}`); rec.Code != http.StatusOK {
			t.Fatalf("createChildPolicySet = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("createChildPolicySet")

		// 5. patchPolicySet (lifecycle + update)
		if rec := request(t, mux, http.MethodPatch, policySetBase+rootID+"/deactivate", ""); rec.Code != http.StatusOK {
			t.Fatalf("deactivate = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("patchPolicySet deactivate")
		if rec := request(t, mux, http.MethodPatch, policySetBase+rootID+"/activate", ""); rec.Code != http.StatusOK {
			t.Fatalf("activate = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("patchPolicySet activate")
		if rec := request(t, mux, http.MethodPatch, policySetBase+rootID,
			`{"name":"Patched","target":"subject.isM2M == true"}`); rec.Code != http.StatusOK {
			t.Fatalf("patchPolicySet = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("patchPolicySet body")

		// 6. deletePolicySet nested excision & top-level delete (under R17 lowered limit)
		srv.st.limits.MaxCollectionBytes = 100
		if rec := request(t, mux, http.MethodDelete, policySetBase+childID, ""); rec.Code != http.StatusOK {
			t.Fatalf("deletePolicySet nested under R17 = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("deletePolicySet nested R17")
		if rec := request(t, mux, http.MethodDelete, policySetBase+rootID, ""); rec.Code != http.StatusOK {
			t.Fatalf("deletePolicySet root under R17 = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("deletePolicySet root R17")

		// 7. clearPolicySets (under R17 lowered limit)
		if rec := request(t, mux, http.MethodPost, clearPath, ""); rec.Code != http.StatusOK {
			t.Fatalf("clearPolicySets under R17 = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("clearPolicySets R17")

		// 8. importPolicySets
		srv.st.limits = validate.DefaultLimits
		if rec := request(t, mux, http.MethodPost, importPath,
			`[{"policySetId":"`+rootID+`","name":"Imported","status":"ACTIVE","target":"subject.isM2M IN true , false"}]`); rec.Code != http.StatusOK {
			t.Fatalf("importPolicySets = %d %s", rec.Code, rec.Body)
		}
		assertExactBoth("importPolicySets")
	})

	t.Run("fail-closed barrier blocks unaware v4-overflow write with exact error while Stage-5 enforces v4 limit", func(t *testing.T) {
		const wantBarrierErr = "cannot update ACTIVE policy sets from a pre-v4-distribution replica after migration 20261222000001_v4_policysets_size"
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		// Measure exact v3 and v4 sizes for the M2M set where v4 > v3.
		const m2mSet = `{"policySetId":"99999999-9999-4999-8999-999999999999","name":"Stage5","status":"ACTIVE","target":"subject.isM2M IN true , false"}`
		if rec := request(t, mux, http.MethodPost, importPath, `[`+m2mSet+`]`); rec.Code != http.StatusOK {
			t.Fatalf("measure import = %d %s", rec.Code, rec.Body)
		}
		v3Len := int64(request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.Len())
		v4Len := int64(request(t, mux, http.MethodGet, v4PolicySetsPath, "").Body.Len())
		if v4Len <= v3Len {
			t.Fatalf("expected v4Len (%d) > v3Len (%d)", v4Len, v3Len)
		}
		if rec := request(t, mux, http.MethodPost, clearPath, ""); rec.Code != http.StatusOK {
			t.Fatalf("clear = %d", rec.Code)
		}

		// Place MaxCollectionBytes strictly between v3Len and v4Len: an unaware legacy
		// transaction attempting the v4-overflow write without authz.v4_policysets_aware
		// is rejected by the PostgreSQL trigger with the exact barrier error.
		srv.st.limits.MaxCollectionBytes = v3Len
		before := stored(t, config)
		legacyConn := pgtest.Connect(t, config)
		tx, err := legacyConn.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin legacy tx: %v", err)
		}
		if _, err := tx.Exec(context.Background(),
			`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES
			 ('acme', '99999999-9999-4999-8999-999999999999', 'ACTIVE', 'DEFAULT', NULL, $1::jsonb)`,
			m2mSet,
		); err != nil {
			t.Fatalf("legacy insert: %v", err)
		}
		_, barrierErr := tx.Exec(context.Background(),
			`UPDATE collection_sizes SET item_bytes = item_bytes + $1, item_count = item_count + 1 WHERE form = 'v3_policySets'`,
			v3Len,
		)
		_ = tx.Rollback(context.Background())
		if barrierErr == nil || !strings.Contains(barrierErr.Error(), wantBarrierErr) {
			t.Fatalf("unaware legacy write err = %v, want %q", barrierErr, wantBarrierErr)
		}
		assertDBUnchanged(t, "rejected unaware v4-overflow write", stored(t, config), before)

		// Stage-5 HTTP write at the same boundary enforces the v4 limit.
		refused := request(t, mux, http.MethodPost, importPath, `[`+m2mSet+`]`)
		refusedWith(t, refused, "LIMIT_EXCEEDED")
		if !strings.Contains(refused.Body.String(), "v4 policySets") {
			t.Errorf("expected v4 policySets LIMIT_EXCEEDED, got %s", refused.Body)
		}

		// Once MaxCollectionBytes allows v4Len, Stage-5 write succeeds and updates both counters accurately.
		srv.st.limits.MaxCollectionBytes = v4Len
		if rec := request(t, mux, http.MethodPost, importPath, `[`+m2mSet+`]`); rec.Code != http.StatusOK {
			t.Fatalf("Stage-5 write within v4 limit = %d %s", rec.Code, rec.Body)
		}
		v3Sz := readDBCollectionSize(t, config, collectionFormV3PolicySets)
		v4Sz := readDBCollectionSize(t, config, collectionFormV4PolicySets)
		if v3ResponseBytes(collectionPolicySets, v3Sz.itemBytes, v3Sz.itemCount) != v3Len ||
			v3ResponseBytes(collectionPolicySets, v4Sz.itemBytes, v4Sz.itemCount) != v4Len {
			t.Errorf("counters mismatch after Stage-5 write: v3=%+v (len %d), v4=%+v (len %d)", v3Sz, v3Len, v4Sz, v4Len)
		}
	})
}

func TestV1ExportAllPIPs_BareArrayTenantIDAndMergedMappingVariants(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	var rebuilds atomic.Int64
	srv.pipsCache.onRebuild = func() { rebuilds.Add(1) }
	mux := handlerFor(t, srv.PublicPort())

	// Seed 5 tenants exercising every MAPPING merge variant:
	// t1: productMapping + customMapping + TOKEN
	// t2: productMapping only (customMapping omitted)
	// t3: customMapping only (merged suffixed MAPPING emits empty productMapping: {})
	// t4: empty customMapping {} (merged suffixed MAPPING emits empty productMapping: {} and customMapping: {})
	// t5: neither mapping (merged suffixed MAPPING emits subject.permissions with empty productMapping: {} and no customMapping)
	for _, w := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPut, pipsPath + "billing?tenant_id=t1", `[{"name":"subject.tok","pipType":"TOKEN","claim":"sub"},{"name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p1"]}},"customMapping":{"subject.roles":{"ROLE_B":["c1"]}}}]`, http.StatusCreated},
		{http.MethodPut, pipsPath + "billing?tenant_id=t2", `[{"name":"subject.permissions.billing","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p2"]}}}]`, http.StatusCreated},
		{http.MethodPost, pipImportPath + "?tenant_id=t3", `[{"name":"subject.permissions.billing","pipType":"MAPPING","customMapping":{"subject.roles":{"ROLE_B":["c3"]}}}]`, http.StatusOK},
		{http.MethodPost, pipImportPath + "?tenant_id=t4", `[{"name":"subject.permissions.billing","pipType":"MAPPING","customMapping":{}}]`, http.StatusOK},
		{http.MethodPut, pipsPath + "billing?tenant_id=t5", `[{"name":"subject.permissions.billing","pipType":"MAPPING"}]`, http.StatusCreated},
	} {
		if rec := request(t, mux, w.method, w.path, w.body); rec.Code != w.want {
			t.Fatalf("%s %s = %d %s, want %d", w.method, w.path, rec.Code, rec.Body, w.want)
		}
	}

	v3Rec := request(t, mux, http.MethodGet, v3PIPsPath, "")
	v1Rec := request(t, mux, http.MethodGet, v1AllPIPsPath, "")
	if v3Rec.Code != http.StatusOK || v1Rec.Code != http.StatusOK {
		t.Fatalf("GET v3=%d, v1=%d", v3Rec.Code, v1Rec.Code)
	}
	if got := rebuilds.Load(); got != 1 {
		t.Errorf("shared pipsCache rebuilds across v3+v1 = %d, want 1", got)
	}

	var v3Env struct {
		PIPs []json.RawMessage `json:"pips"`
	}
	if err := json.Unmarshal(v3Rec.Body.Bytes(), &v3Env); err != nil {
		t.Fatalf("decode v3 pips: %v", err)
	}
	v3Arr, _ := json.Marshal(v3Env.PIPs)
	if strings.TrimSpace(v1Rec.Body.String()) != string(v3Arr) {
		t.Errorf("v1 PIPs array != v3 pips array:\nv1=%s\nv3=%s", v1Rec.Body.String(), string(v3Arr))
	}

	var items []map[string]any
	if err := json.Unmarshal(v1Rec.Body.Bytes(), &items); err != nil {
		t.Fatalf("decode v1 pips: %v", err)
	}
	if len(items) != 6 {
		t.Fatalf("len(v1 pips) = %d, want 6; body=%s", len(items), v1Rec.Body)
	}
	byKey := map[string]map[string]any{}
	for _, item := range items {
		key := fmt.Sprintf("%v/%v", item["tenantId"], item["name"])
		byKey[key] = item
	}
	if _, ok := byKey["t1/subject.tok"]; !ok {
		t.Errorf("missing t1/subject.tok in %s", v1Rec.Body)
	}
	// t1 has both productMapping and customMapping.
	if p1 := byKey["t1/subject.permissions"]; p1 == nil || p1["productMapping"] == nil || p1["customMapping"] == nil {
		t.Errorf("t1/subject.permissions = %#v, want both productMapping and customMapping", p1)
	}
	// t2 has productMapping only (customMapping omitted).
	if p2 := byKey["t2/subject.permissions"]; p2 == nil || p2["productMapping"] == nil {
		t.Errorf("t2/subject.permissions = %#v, want productMapping", p2)
	} else if _, hasCust := p2["customMapping"]; hasCust {
		t.Errorf("t2/subject.permissions has customMapping, want omitted: %#v", p2)
	}
	// t3 has customMapping only (merged suffixed MAPPING emits empty productMapping:{}).
	if p3 := byKey["t3/subject.permissions"]; p3 == nil || p3["customMapping"] == nil {
		t.Errorf("t3/subject.permissions = %#v, want customMapping", p3)
	} else if pm, ok := p3["productMapping"].(map[string]any); !ok || len(pm) != 0 {
		t.Errorf("t3/subject.permissions productMapping = %#v, want empty {}", p3["productMapping"])
	}
	// t4 has empty customMapping {} and empty productMapping {}.
	if p4 := byKey["t4/subject.permissions"]; p4 == nil {
		t.Errorf("missing t4/subject.permissions")
	} else {
		if cm, ok := p4["customMapping"].(map[string]any); !ok || len(cm) != 0 {
			t.Errorf("t4/subject.permissions customMapping = %#v, want empty {}", p4["customMapping"])
		}
		if pm, ok := p4["productMapping"].(map[string]any); !ok || len(pm) != 0 {
			t.Errorf("t4/subject.permissions productMapping = %#v, want empty {}", p4["productMapping"])
		}
	}
	// t5 has a bare suffixed MAPPING declaration -> merged subject.permissions with empty productMapping:{} and no customMapping.
	if p5 := byKey["t5/subject.permissions"]; p5 == nil {
		t.Errorf("missing t5/subject.permissions; body=%s", v1Rec.Body)
	} else {
		if pm, ok := p5["productMapping"].(map[string]any); !ok || len(pm) != 0 {
			t.Errorf("t5/subject.permissions productMapping = %#v, want empty {}", p5["productMapping"])
		}
		if _, hasCust := p5["customMapping"]; hasCust {
			t.Errorf("t5/subject.permissions has customMapping, want omitted: %#v", p5)
		}
	}

	// Missing Authorization -> 401 on all 4 new collection routes.
	for _, p := range []string{v1AllPIPsPath, v1ActivePolicySetsPath, v4PolicySetsPath, v3ObligationsPath} {
		if rec := doNoAuth(mux, http.MethodGet, p); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without Authorization = %d, want 401", p, rec.Code)
		}
	}
}

func TestV3Obligations_EmptyHashGoldenEmptyArrayRowAndFramingNonCollision(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Golden hash vector for empty collection: sha256("obligations-hash-v1\n[]").
	wantEmptySum := sha256.Sum256([]byte("obligations-hash-v1\n[]"))
	wantEmptyHash := hex.EncodeToString(wantEmptySum[:])

	recEmpty := request(t, mux, http.MethodGet, v3ObligationsPath, "")
	if recEmpty.Code != http.StatusOK {
		t.Fatalf("empty GET %s = %d %s, want 200", v3ObligationsPath, recEmpty.Code, recEmpty.Body)
	}
	var envEmpty struct {
		Hash                      string            `json:"hash"`
		LastModificationTimestamp string            `json:"lastModificationTimestamp"`
		Obligations               []json.RawMessage `json:"obligations"`
	}
	if err := json.Unmarshal(recEmpty.Body.Bytes(), &envEmpty); err != nil {
		t.Fatalf("decode empty obligations: %v", err)
	}
	if envEmpty.Hash != wantEmptyHash || len(envEmpty.Obligations) != 0 || envEmpty.LastModificationTimestamp == "" {
		t.Errorf("empty obligations = %+v, want hash %s and 0 obligations", envEmpty, wantEmptyHash)
	}

	// An explicit empty-array row ('t', 'billing', '[]', 2) produces the exact same hash.
	exec(t, config,
		`INSERT INTO obligations (tenant, domain, document, accounted_bytes) VALUES ('t', 'billing', '[]'::jsonb, 2)`,
		`UPDATE collection_state SET revision = revision + 1 WHERE collection = 'obligations'`,
	)
	recEmptyRow := request(t, mux, http.MethodGet, v3ObligationsPath, "")
	var envEmptyRow struct {
		Hash        string            `json:"hash"`
		Obligations []json.RawMessage `json:"obligations"`
	}
	if err := json.Unmarshal(recEmptyRow.Body.Bytes(), &envEmptyRow); err != nil {
		t.Fatalf("decode empty-row obligations: %v", err)
	}
	if envEmptyRow.Hash != wantEmptyHash || len(envEmptyRow.Obligations) != 0 {
		t.Errorf("empty-array row hash=%q len=%d, want hash=%q len=0", envEmptyRow.Hash, len(envEmptyRow.Obligations), wantEmptyHash)
	}

	// Framing non-collision: ['ab','c'] vs ['a','bc'] must produce distinct hashes.
	_, snap1 := buildTestObligationsSnapshot(t, "t", [][]byte{
		[]byte(`[{"component":"c","resourceType":"Order","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["ab","c"]}]`),
	}, 0)
	_, snap2 := buildTestObligationsSnapshot(t, "t", [][]byte{
		[]byte(`[{"component":"c","resourceType":"Order","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["a","bc"]}]`),
	}, 0)
	if snap1.hash == snap2.hash {
		t.Errorf("framing collision: ['ab','c'] and ['a','bc'] produced identical hash %s", snap1.hash)
	}

	// Independent exact multi-tenant hash vector: two non-empty tenants ("t1", "t3")
	// with an empty-array tenant ("t2") between them verifies ordering, comma placement,
	// empty-tenant omission, whitelist framing, and FULL_ACCESS framing.
	mtCfg := migratedDatabase(t)
	mtMux := serverOn(t, mtCfg, discardLog{})
	if rec := request(t, mtMux, http.MethodPut, obligationsBase+"d1?tenant_id=t1",
		`[{"component":"c","resourceType":"Order","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f1"]}]`); rec.Code != http.StatusOK {
		t.Fatalf("put t1 = %d %s", rec.Code, rec.Body)
	}
	exec(t, mtCfg,
		`INSERT INTO obligations (tenant, domain, document, accounted_bytes) VALUES ('t2', 'd1', '[]'::jsonb, 2)`,
		`UPDATE collection_state SET revision = revision + 1 WHERE collection = 'obligations'`,
	)
	if rec := request(t, mtMux, http.MethodPut, obligationsBase+"d1?tenant_id=t3",
		`[{"component":"c","resourceType":"all","roles":["R2"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`); rec.Code != http.StatusOK {
		t.Fatalf("put t3 = %d %s", rec.Code, rec.Body)
	}
	d0 := sha512.Sum512([]byte("v1:obl:field:0:f1"))
	d1 := sha512.Sum512([]byte("v1:obl:field:1:f1"))
	f1Hex := hex.EncodeToString(d0[:]) + hex.EncodeToString(d1[:])
	zeroHex := strings.Repeat("0", 256)
	wantMultiFramed := "obligations-hash-v1\n[" +
		`["t1",["Order"],[["R1",0,null,null,[["Order",["W",1,5,"` + f1Hex + `"],["W",0,0,"` + zeroHex + `"]]]]]],` +
		`["t3",[],[["R2",1,"F",["W",0,0,"` + zeroHex + `"],[]]]]` +
		"]"
	wantMultiSum := sha256.Sum256([]byte(wantMultiFramed))
	wantMultiHash := hex.EncodeToString(wantMultiSum[:])

	recMulti := request(t, mtMux, http.MethodGet, v3ObligationsPath, "")
	if recMulti.Code != http.StatusOK {
		t.Fatalf("GET multi-tenant obligations = %d %s", recMulti.Code, recMulti.Body)
	}
	var envMulti struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(recMulti.Body.Bytes(), &envMulti); err != nil {
		t.Fatalf("decode multi-tenant obligations: %v", err)
	}
	if envMulti.Hash != wantMultiHash {
		t.Errorf("multi-tenant hash = %s, want exact independently framed %s", envMulti.Hash, wantMultiHash)
	}
}

func TestV3Obligations_MergeFilteringAndHashSensitivityInvariance(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Tenant t1: multi-domain merge, canonical spelling ("ORDER" < "Order"), ALL expansion,
	// FULL_ACCESS dominance, wildcard + concrete role + non-wildcard role.
	if rec := request(t, mux, http.MethodPut, obligationsBase+"d1?tenant_id=t1", `[
		{"component":"c","resourceType":"Order","roles":["R_WILD"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["b"]},
		{"component":"c","resourceType":"all","roles":["R_WILD"],"fieldPolicyOperation":"ALL","fieldPolicyType":"WHITELIST","fields":["w"]},
		{"component":"c","resourceType":"Invoice","roles":["R_ONLY"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"FULL_ACCESS"}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("put t1/d1 = %d %s", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodPut, obligationsBase+"d2?tenant_id=t1", `[
		{"component":"c","resourceType":"ORDER","roles":["R_WILD"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["a"]}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("put t1/d2 = %d %s", rec.Code, rec.Body)
	}
	// Tenant t2: wildcard-only tenant (no concrete RTs -> unfiltered emits "all").
	if rec := request(t, mux, http.MethodPut, obligationsBase+"d1?tenant_id=t2", `[
		{"component":"c","resourceType":"all","roles":["R_T2"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["t2f"]}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("put t2/d1 = %d %s", rec.Code, rec.Body)
	}

	type oblItem struct {
		ResourceType string              `json:"resourceType"`
		Read         model.V3FieldPolicy `json:"read"`
		Write        model.V3FieldPolicy `json:"write"`
		TenantID     string              `json:"tenantId"`
		Role         string              `json:"role"`
	}
	type oblEnv struct {
		Hash                      string    `json:"hash"`
		LastModificationTimestamp string    `json:"lastModificationTimestamp"`
		Obligations               []oblItem `json:"obligations"`
	}
	fetch := func(query string) oblEnv {
		t.Helper()
		rec := request(t, mux, http.MethodGet, v3ObligationsPath+query, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s%s = %d %s, want 200", v3ObligationsPath, query, rec.Code, rec.Body)
		}
		var env oblEnv
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode %s: %v", query, err)
		}
		return env
	}

	unfiltered := fetch("")
	// Expect (ADR-0110 R3 retains "all" alongside concrete resource types):
	// t1/R_ONLY/Invoice (read: empty WL, write: FULL_ACCESS)
	// t1/R_WILD/Invoice (read: [w], write: [w])
	// t1/R_WILD/ORDER (read: [a,b,w], write: [w])
	// t1/R_WILD/all (read: [w], write: [w])
	// t2/R_T2/all (read: [t2f], write: empty WL)
	if len(unfiltered.Obligations) != 5 {
		t.Fatalf("unfiltered obligations count = %d, want 5: %+v", len(unfiltered.Obligations), unfiltered.Obligations)
	}
	if unfiltered.Obligations[2].ResourceType != "ORDER" ||
		strings.Join(unfiltered.Obligations[2].Read.Whitelist.Fields, ",") != "a,b,w" ||
		strings.Join(unfiltered.Obligations[2].Write.Whitelist.Fields, ",") != "w" {
		t.Errorf("t1/R_WILD/ORDER = %+v", unfiltered.Obligations[2])
	}
	if unfiltered.Obligations[3].TenantID != "t1" || unfiltered.Obligations[3].Role != "R_WILD" || unfiltered.Obligations[3].ResourceType != "all" {
		t.Errorf("retained t1 wildcard item = %+v, want t1/R_WILD/all", unfiltered.Obligations[3])
	}
	if unfiltered.Obligations[4].TenantID != "t2" || unfiltered.Obligations[4].ResourceType != "all" {
		t.Errorf("wildcard-only tenant item = %+v, want tenantId=t2 resourceType=all", unfiltered.Obligations[4])
	}

	// Filtering rules:
	// 1. Case-insensitive dedup keeps first requested spelling for unlisted RT.
	// 2. Matched concrete RT uses tenant's canonical spelling ("ORDER").
	// 3. Unlisted RT expands wildcard roles only, omitting non-wildcard R_ONLY.
	// 4. Requesting ALL emits wildcard entries under "all".
	// 5. Hash and lastModificationTimestamp are identical to unfiltered.
	filtered := fetch("?resource_types=" + url.QueryEscape("Customer,CUSTOMER,order,ALL"))
	if filtered.Hash != unfiltered.Hash || filtered.LastModificationTimestamp != unfiltered.LastModificationTimestamp {
		t.Errorf("filtered metadata (%s, %s) != unfiltered (%s, %s)",
			filtered.Hash, filtered.LastModificationTimestamp, unfiltered.Hash, unfiltered.LastModificationTimestamp)
	}
	// t1 has only R_WILD matching Customer, ORDER, all (3 items; R_ONLY omitted);
	// t2 has R_T2 matching Customer, order, all (3 items).
	if len(filtered.Obligations) != 6 {
		t.Fatalf("filtered obligations = %d, want 6: %+v", len(filtered.Obligations), filtered.Obligations)
	}
	var gotKeys []string
	for _, it := range filtered.Obligations {
		gotKeys = append(gotKeys, it.TenantID+"/"+it.Role+"/"+it.ResourceType)
	}
	wantKeys := []string{
		"t1/R_WILD/Customer",
		"t1/R_WILD/ORDER",
		"t1/R_WILD/all",
		"t2/R_T2/Customer",
		"t2/R_T2/all",
		"t2/R_T2/order",
	}
	if strings.Join(gotKeys, ",") != strings.Join(wantKeys, ",") {
		t.Errorf("filtered keys = %v, want %v", gotKeys, wantKeys)
	}

	// "*" or blank disables filtering.
	for _, q := range []string{"?resource_types=*", "?resource_types=Order,*", "?resource_types=%20,%20"} {
		got := fetch(q)
		if len(got.Obligations) != len(unfiltered.Obligations) || got.Hash != unfiltered.Hash {
			t.Errorf("query %s returned %d items (hash %s), want unfiltered %d (hash %s)",
				q, len(got.Obligations), got.Hash, len(unfiltered.Obligations), unfiltered.Hash)
		}
	}

	// Hash invariance & sensitivity matrix:
	// A. Rewriting same obligations in different domain/array/field order keeps hash unchanged.
	baseHash := unfiltered.Hash
	if rec := request(t, mux, http.MethodPut, obligationsBase+"d1?tenant_id=t1", `[
		{"component":"c","resourceType":"ORDER","roles":["R_WILD"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["a","b"]},
		{"component":"c","resourceType":"Invoice","roles":["R_ONLY"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"FULL_ACCESS"}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("reorder d1 = %d %s", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodPut, obligationsBase+"d2?tenant_id=t1", `[
		{"component":"c","resourceType":"all","roles":["R_WILD"],"fieldPolicyOperation":"ALL","fieldPolicyType":"WHITELIST","fields":["w"]}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("reorder d2 = %d %s", rec.Code, rec.Body)
	}
	if got := fetch("").Hash; got != baseHash {
		t.Errorf("hash changed after equivalent cross-domain reorder: got %s, want %s", got, baseHash)
	}

	// B. Adding a redundant concrete obligation matching a role's wildcard on an existing
	// concrete RT with the same canonical spelling keeps hash unchanged.
	if rec := request(t, mux, http.MethodPut, obligationsBase+"d3?tenant_id=t1", `[
		{"component":"c","resourceType":"Invoice","roles":["R_WILD"],"fieldPolicyOperation":"ALL","fieldPolicyType":"WHITELIST","fields":["w"]}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("add redundant concrete = %d %s", rec.Code, rec.Body)
	}
	if got := fetch("").Hash; got != baseHash {
		t.Errorf("hash changed after adding redundant concrete matching wildcard on existing RT: got %s, want %s", got, baseHash)
	}

	// C. Adding first concrete Order obligation to wildcard-only tenant t2 changes hash.
	if rec := request(t, mux, http.MethodPut, obligationsBase+"d2?tenant_id=t2", `[
		{"component":"c","resourceType":"Order","roles":["R_T2"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["t2f"]}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("add first concrete to t2 = %d %s", rec.Code, rec.Body)
	}
	afterFirstConcrete := fetch("").Hash
	if afterFirstConcrete == baseHash {
		t.Errorf("adding first concrete RT to wildcard-only tenant did not change hash")
	}

	// D. Adding lexicographically smaller spelling "ORDER" to t2 holding "Order" changes hash.
	if rec := request(t, mux, http.MethodPut, obligationsBase+"d3?tenant_id=t2", `[
		{"component":"c","resourceType":"ORDER","roles":["R_T2"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["t2f"]}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("add ORDER spelling to t2 = %d %s", rec.Code, rec.Body)
	}
	afterSpellingChange := fetch("").Hash
	if afterSpellingChange == afterFirstConcrete {
		t.Errorf("changing canonical RT spelling from Order to ORDER did not change hash")
	}

	// E. Updating a wildcard obligation shadowed by FULL_ACCESS on all concrete RTs still changes hash.
	if rec := request(t, mux, http.MethodPut, obligationsBase+"d2?tenant_id=t2", `[
		{"component":"c","resourceType":"ORDER","roles":["R_T2"],"fieldPolicyOperation":"ALL","fieldPolicyType":"FULL_ACCESS"}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("shadow t2 concrete with FULL_ACCESS = %d %s", rec.Code, rec.Body)
	}
	beforeWildEdit := fetch("").Hash
	if rec := request(t, mux, http.MethodPut, obligationsBase+"d1?tenant_id=t2", `[
		{"component":"c","resourceType":"all","roles":["R_T2"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["t2f_changed"]}
	]`); rec.Code != http.StatusOK {
		t.Fatalf("update shadowed wildcard = %d %s", rec.Code, rec.Body)
	}
	if got := fetch("").Hash; got == beforeWildEdit {
		t.Errorf("updating shadowed wildcard did not change hash")
	}
}

func TestV3Obligations_SparseNonWildcardWildcardHeadAndDenseDisjointZeroVisits(t *testing.T) {
	t.Run("sparse 10000 non-wildcard roles each with 1 distinct concrete RT", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteByte('[')
		const n = 10000
		for i := range n {
			if i > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, `{"component":"c","resourceType":"RT_%05d","roles":["R_%05d"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f1"]}`, i, i)
		}
		sb.WriteByte(']')
		_, snap := buildTestObligationsSnapshot(t, "t", [][]byte{[]byte(sb.String())}, maxObligationsPolicyPoolBytes)

		// Filtered query for 1 RT visits exactly 1 override and matches exact streamed byte count.
		req, err := parseResourceTypesOrdered([][]byte{[]byte("RT_05000")})
		if err != nil {
			t.Fatalf("parseResourceTypesOrdered: %v", err)
		}
		var visited int64
		sz, err := snap.responseSize(req, &visited)
		if err != nil {
			t.Fatalf("responseSize filtered: %v", err)
		}
		if visited != 1 {
			t.Errorf("filtered sparse visitedOverrides = %d, want 1", visited)
		}
		rdr, err := newObligationsStreamReader(snap, req, 0)
		if err != nil {
			t.Fatalf("newObligationsStreamReader: %v", err)
		}
		body, err := io.ReadAll(rdr)
		if err != nil {
			t.Fatalf("ReadAll filtered: %v", err)
		}
		if int64(len(body)) != sz {
			t.Errorf("filtered streamed bytes = %d, want %d", len(body), sz)
		}
		if !strings.Contains(string(body), `"R_05000"`) || strings.Contains(string(body), `"R_00000"`) {
			t.Errorf("filtered body unexpected: %s", body)
		}

		// Unfiltered size equals streamed bytes and completes linearly.
		szAll, err := snap.responseSize(nil, nil)
		if err != nil {
			t.Fatalf("responseSize unfiltered: %v", err)
		}
		rdrAll, err := newObligationsStreamReader(snap, nil, 0)
		if err != nil {
			t.Fatalf("newObligationsStreamReader unfiltered: %v", err)
		}
		nAll, err := io.Copy(io.Discard, rdrAll)
		if err != nil {
			t.Fatalf("Copy unfiltered: %v", err)
		}
		if nAll != szAll {
			t.Errorf("unfiltered streamed bytes = %d, want %d", nAll, szAll)
		}
	})

	t.Run("wildcard HEAD and dense disjoint 250x250 query visits zero unmatched overrides", func(t *testing.T) {
		const nRoles = 250
		const nOverrideRTs = 250
		const nDisjointRTs = 250

		var sb strings.Builder
		sb.WriteByte('[')
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("WR_%03d", i)
		}
		rolesJSON, _ := json.Marshal(roles)
		// Every role has a wildcard obligation.
		fmt.Fprintf(&sb, `{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["wf"]}`, rolesJSON)
		// Every role has overrides on all 250 OVR_xxx concrete RTs (250 * 250 = 62,500 overrides).
		for rt := range nOverrideRTs {
			fmt.Fprintf(&sb, `,{"component":"c","resourceType":"OVR_%03d","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["ov_%03d"]}`, rt, rolesJSON, rt)
		}
		// Seed 250 disjoint concrete RTs owned by a separate role so they exist in ConcreteRTs with zero overrides for WR_xxx.
		for rt := range nDisjointRTs {
			fmt.Fprintf(&sb, `,{"component":"c","resourceType":"DIS_%03d","roles":["OTHER"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["df"]}`, rt)
		}
		sb.WriteByte(']')

		_, snap := buildTestObligationsSnapshot(t, "t", [][]byte{[]byte(sb.String())}, maxObligationsPolicyPoolBytes)

		// Request 250 unlisted RTs (disjoint from all 62,500 overrides).
		var reqNames []string
		for i := range nDisjointRTs {
			reqNames = append(reqNames, fmt.Sprintf("UNLISTED_%03d", i))
		}
		req, err := parseResourceTypesOrdered([][]byte{[]byte(strings.Join(reqNames, ","))})
		if err != nil {
			t.Fatalf("parseResourceTypesOrdered: %v", err)
		}
		var sorts atomic.Int64
		onResolveTenantRTSort = func() { sorts.Add(1) }
		t.Cleanup(func() { onResolveTenantRTSort = nil })

		var visited int64
		sz, err := snap.responseSize(req, &visited)
		if err != nil {
			t.Fatalf("responseSize disjoint: %v", err)
		}
		if visited != 0 {
			t.Errorf("disjoint 250x250 query visitedOverrides = %d, want 0", visited)
		}
		if sorts.Load() != 0 {
			t.Errorf("filtered responseSize performed %d sort(s), want 0", sorts.Load())
		}

		// Verify HEAD over real Fiber handler returns exact Content-Length with zero sorts.
		srv := newServer(t, nil, discardLog{}, "acme")
		app, err := App(context.Background(), Port{Routes: []Route{
			{http.MethodGet, v3ObligationsPath, func(c fiber.Ctx) error {
				reqRTs, err := parseResourceTypesOrdered(c.Request().URI().QueryArgs().PeekMulti("resource_types"))
				if err != nil {
					return err
				}
				return snap.sendStream(c, reqRTs, 0, "", srv.obligationsStreamWriteTimeout, nil)
			}},
		}}, discardLog{})
		if err != nil {
			t.Fatalf("App: %v", err)
		}
		reqHTTP, _ := http.NewRequest(http.MethodHead, v3ObligationsPath+"?resource_types="+strings.Join(reqNames, ","), nil)
		resp, err := app.Test(reqHTTP)
		if err != nil {
			t.Fatalf("app.Test HEAD: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("HEAD status = %d, want 200", resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Length"); got != strconv.FormatInt(sz, 10) {
			t.Errorf("HEAD Content-Length = %q, want %d", got, sz)
		}
		if sorts.Load() != 0 {
			t.Errorf("HEAD performed %d sort(s), want 0", sorts.Load())
		}
		// Spot-check streamed byte count equals sz.
		rdr, err := newObligationsStreamReader(snap, req, 0)
		if err != nil {
			t.Fatalf("newObligationsStreamReader: %v", err)
		}
		nStreamed, err := io.Copy(io.Discard, rdr)
		if err != nil {
			t.Fatalf("Copy: %v", err)
		}
		if nStreamed != sz {
			t.Errorf("streamed bytes = %d, want %d", nStreamed, sz)
		}
	})

	t.Run("mixed sparse 10000 concrete roles plus 1 wildcard role streams in O(wild + matched)", func(t *testing.T) {
		const n = 10000
		var sb strings.Builder
		sb.WriteByte('[')
		for i := range n {
			if i > 0 {
				sb.WriteByte(',')
			}
			rt := fmt.Sprintf("RT_%05d", i)
			// Assign two roles (before and after R_05000_WILD) to RT_SHARED to verify merge order.
			if i == 2500 || i == 7500 {
				rt = "RT_SHARED"
			}
			fmt.Fprintf(&sb, `{"component":"c","resourceType":%q,"roles":["R_%05d"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f_%05d"]}`, rt, i, i)
		}
		// One wildcard role sorted in the middle of R_00000..R_09999.
		sb.WriteString(`,{"component":"c","resourceType":"all","roles":["R_05000_WILD"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["wild_f"]}]`)

		_, snap := buildTestObligationsSnapshot(t, "t", [][]byte{[]byte(sb.String())}, maxObligationsPolicyPoolBytes)

		// 1. Unlisted RT emits only R_05000_WILD with 2 filtered merge steps (emit + done).
		reqUnlisted, err := parseResourceTypesOrdered([][]byte{[]byte("UNLISTED_RT")})
		if err != nil {
			t.Fatalf("parseResourceTypesOrdered: %v", err)
		}
		szUnlisted, err := snap.responseSize(reqUnlisted, nil)
		if err != nil {
			t.Fatalf("responseSize unlisted: %v", err)
		}
		rdrUnlisted, err := newObligationsStreamReader(snap, reqUnlisted, 0)
		if err != nil {
			t.Fatalf("newObligationsStreamReader unlisted: %v", err)
		}
		bodyUnlisted, err := io.ReadAll(rdrUnlisted)
		if err != nil {
			t.Fatalf("ReadAll unlisted: %v", err)
		}
		if int64(len(bodyUnlisted)) != szUnlisted {
			t.Errorf("unlisted streamed len = %d, want %d", len(bodyUnlisted), szUnlisted)
		}
		if rdrUnlisted.roleSteps != 2 {
			t.Errorf("unlisted roleSteps = %d, want 2 (output-proportional merge without scanning 10,000 concrete roles)", rdrUnlisted.roleSteps)
		}

		// 2. Matched concrete RT shared by R_02500 (before wild) and R_07500 (after wild)
		// emits [R_02500, R_05000_WILD, R_07500] in exact sorted role order in <= 5 steps.
		reqShared, err := parseResourceTypesOrdered([][]byte{[]byte("RT_SHARED")})
		if err != nil {
			t.Fatalf("parseResourceTypesOrdered: %v", err)
		}
		szShared, err := snap.responseSize(reqShared, nil)
		if err != nil {
			t.Fatalf("responseSize shared: %v", err)
		}
		rdrShared, err := newObligationsStreamReader(snap, reqShared, 0)
		if err != nil {
			t.Fatalf("newObligationsStreamReader shared: %v", err)
		}
		bodyShared, err := io.ReadAll(rdrShared)
		if err != nil {
			t.Fatalf("ReadAll shared: %v", err)
		}
		if int64(len(bodyShared)) != szShared {
			t.Errorf("shared streamed len = %d, want %d", len(bodyShared), szShared)
		}
		if rdrShared.roleSteps > 5 {
			t.Errorf("shared roleSteps = %d, want <= 5", rdrShared.roleSteps)
		}
		var env struct {
			Obligations []struct {
				Role         string `json:"role"`
				ResourceType string `json:"resourceType"`
			} `json:"obligations"`
		}
		if err := json.Unmarshal(bodyShared, &env); err != nil {
			t.Fatalf("decode shared body: %v", err)
		}
		if len(env.Obligations) != 3 ||
			env.Obligations[0].Role != "R_02500" ||
			env.Obligations[1].Role != "R_05000_WILD" ||
			env.Obligations[2].Role != "R_07500" {
			t.Errorf("shared emitted roles = %+v, want [R_02500, R_05000_WILD, R_07500]", env.Obligations)
		}
	})
}

func TestV3Obligations_ServerNewDefaultsAndRealTCPStreamingDisconnectAndStalledReaderGC(t *testing.T) {
	t.Run("Server.New initializes production pool cap and stream write timeout", func(t *testing.T) {
		srv := newServer(t, nil, discardLog{}, "acme")
		if srv.obligationsPolicyPoolCap != maxObligationsPolicyPoolBytes {
			t.Errorf("obligationsPolicyPoolCap = %d, want %d", srv.obligationsPolicyPoolCap, maxObligationsPolicyPoolBytes)
		}
		if srv.obligationsStreamWriteTimeout != defaultWriteTimeout {
			t.Errorf("obligationsStreamWriteTimeout = %v, want %v", srv.obligationsStreamWriteTimeout, defaultWriteTimeout)
		}
	})

	t.Run("R17 >24 MiB state and uncached multi-name expansion stream incrementally over TCP", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		// Seed R17-expanded > 24 MiB state (100 concrete RTs x 100 wildcard roles x 300 fields ~ 31.5 MiB).
		var rtsSB strings.Builder
		rtsSB.WriteByte('[')
		for i := range 100 {
			if i > 0 {
				rtsSB.WriteByte(',')
			}
			fmt.Fprintf(&rtsSB, `{"component":"c","resourceType":"RT_%03d","roles":["R_SEED"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`, i)
		}
		rtsSB.WriteByte(']')
		if rec := request(t, mux, http.MethodPut, obligationsBase+"r17rts", rtsSB.String()); rec.Code != http.StatusOK {
			t.Fatalf("seed r17rts = %d %s", rec.Code, rec.Body)
		}
		wildRoles := make([]string, 100)
		for i := range 100 {
			wildRoles[i] = fmt.Sprintf("WR_%03d", i)
		}
		wildFields := make([]string, 300)
		for i := range 300 {
			wildFields[i] = fmt.Sprintf("field_%04d", i)
		}
		wlObs := map[string]any{
			"id":                   "11111111-1111-4111-8111-111111111111",
			"component":            "c",
			"resourceType":         "all",
			"roles":                wildRoles,
			"fieldPolicyOperation": "READ",
			"fieldPolicyType":      "WHITELIST",
			"fields":               wildFields,
		}
		faObs := map[string]any{
			"id":                   "22222222-2222-4222-8222-222222222222",
			"component":            "c",
			"resourceType":         "all",
			"roles":                wildRoles,
			"fieldPolicyOperation": "READ",
			"fieldPolicyType":      "FULL_ACCESS",
		}
		rawMasked, _ := json.Marshal([]any{wlObs, faObs})
		if rec := request(t, mux, http.MethodPut, obligationsBase+"r17exp", string(rawMasked)); rec.Code != http.StatusOK {
			t.Fatalf("seed masked = %d %s", rec.Code, rec.Body)
		}
		rawExpanded, _ := json.Marshal([]any{wlObs})
		// Under ADR-0112 R13/R17, removing FULL_ACCESS when it expands v3 obligations past 24 MiB is refused.
		if rec := request(t, mux, http.MethodPut, obligationsBase+"r17exp", string(rawExpanded)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "LIMIT_EXCEEDED") {
			t.Fatalf("R17 expand over 24 MiB = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
		}
		// Seed >24 MiB pre-existing obligations state by temporarily raising the collection limit.
		savedLimit := srv.st.limits.MaxCollectionBytes
		srv.st.limits.MaxCollectionBytes = 256 << 20
		if rec := request(t, mux, http.MethodPut, obligationsBase+"r17exp", string(rawExpanded)); rec.Code != http.StatusOK {
			t.Fatalf("seed >24 MiB state = %d %s", rec.Code, rec.Body)
		}
		srv.st.limits.MaxCollectionBytes = savedLimit

		addr, _ := startPublicTCPServer(t, srv.PublicPort())
		client := &http.Client{Timeout: 30 * time.Second}

		// Stream the >24 MiB unfiltered response incrementally with json.NewDecoder.
		streamCheck := func(path string, minBytes int64, wantItems int) {
			t.Helper()
			req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Authorization", testAuthHeader())
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET %s: %v", path, err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", path, resp.StatusCode)
			}
			if resp.ContentLength < minBytes {
				t.Fatalf("GET %s Content-Length = %d, want >= %d", path, resp.ContentLength, minBytes)
			}
			var counted int64
			cr := &countingReader{r: resp.Body, n: &counted}
			dec := json.NewDecoder(cr)
			// Parse top-level object incrementally: {"hash":..., "lastModificationTimestamp":..., "obligations":[...]}
			tok, err := dec.Token()
			if err != nil || tok != json.Delim('{') {
				t.Fatalf("expected '{', got %v, %v", tok, err)
			}
			var gotItems int
			for dec.More() {
				key, err := dec.Token()
				if err != nil {
					t.Fatalf("read key: %v", err)
				}
				switch key {
				case "hash", "lastModificationTimestamp":
					var s string
					if err := dec.Decode(&s); err != nil || s == "" {
						t.Fatalf("decode %v: %q, %v", key, s, err)
					}
				case "obligations":
					tok, err := dec.Token()
					if err != nil || tok != json.Delim('[') {
						t.Fatalf("expected '[', got %v, %v", tok, err)
					}
					for dec.More() {
						var item struct {
							ResourceType string `json:"resourceType"`
							TenantID     string `json:"tenantId"`
							Role         string `json:"role"`
						}
						if err := dec.Decode(&item); err != nil {
							t.Fatalf("decode item %d: %v", gotItems, err)
						}
						if item.ResourceType == "" || item.TenantID == "" || item.Role == "" {
							t.Fatalf("item %d missing fields: %+v", gotItems, item)
						}
						gotItems++
					}
					if _, err := dec.Token(); err != nil {
						t.Fatalf("closing ']': %v", err)
					}
				default:
					t.Fatalf("unexpected key %v", key)
				}
			}
			if _, err := dec.Token(); err != nil {
				t.Fatalf("closing '}': %v", err)
			}
			if gotItems != wantItems {
				t.Errorf("GET %s decoded %d items, want %d", path, gotItems, wantItems)
			}
			if counted != resp.ContentLength {
				t.Errorf("GET %s streamed %d bytes, want Content-Length %d", path, counted, resp.ContentLength)
			}
		}

		// Verify default Server.New caches policies on the snapshot (non-empty CachedPolicies).
		// 100 concrete R_C* items + 100 wild roles x (100 concrete RTs + 1 retained "all").
		streamCheck(v3ObligationsPath, 24<<20, 100+100*101)
		srv.obligationsCache.mu.Lock()
		cachedSnap := srv.obligationsCache.snap
		srv.obligationsCache.mu.Unlock()
		if cachedSnap == nil || len(cachedSnap.tenants) != 1 || len(cachedSnap.tenants[0].CachedPolicies) == 0 {
			t.Errorf("expected Server.New default pool cap to cache policies on snapshot")
		}
		// Warmed second stream over TCP must keep live heap delta well below the >24 MiB body.
		runtime.GC()
		var beforeHeap, afterHeap runtime.MemStats
		runtime.ReadMemStats(&beforeHeap)
		reqStream, _ := http.NewRequest(http.MethodGet, "http://"+addr+v3ObligationsPath, nil)
		reqStream.Header.Set("Authorization", testAuthHeader())
		respStream, err := client.Do(reqStream)
		if err != nil {
			t.Fatalf("second GET >24 MiB: %v", err)
		}
		nDiscarded, err := io.Copy(io.Discard, respStream.Body)
		_ = respStream.Body.Close()
		if err != nil || nDiscarded != respStream.ContentLength {
			t.Fatalf("discard >24 MiB = (%d, %v), want %d", nDiscarded, err, respStream.ContentLength)
		}
		runtime.ReadMemStats(&afterHeap)
		if afterHeap.TotalAlloc-beforeHeap.TotalAlloc >= uint64(respStream.ContentLength) {
			t.Errorf("warmed >24 MiB TCP stream allocated %d bytes >= response size %d",
				afterHeap.TotalAlloc-beforeHeap.TotalAlloc, respStream.ContentLength)
		}

		// Also verify uncached-policy multi-name ?resource_types=... expansion over real TCP.
		srvUncached := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srvUncached.obligationsPolicyPoolCap = 0
		addrUncached, _ := startPublicTCPServer(t, srvUncached.PublicPort())
		addr = addrUncached
		streamCheck(v3ObligationsPath+"?resource_types=U1,U2,U3,U4,U5", 1<<20, 100*5)
	})

	t.Run("disconnect calls server-side Close before EOF with zero reads after Close", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		srv.obligationsPolicyPoolCap = 0
		mux := handlerFor(t, srv.PublicPort())

		// Seed ~2 MiB uncached obligations expansion so it spans many TCP chunks.
		wildRoles := make([]string, 50)
		for i := range 50 {
			wildRoles[i] = fmt.Sprintf("WR_%02d", i)
		}
		wildFields := make([]string, 300)
		for i := range 300 {
			wildFields[i] = fmt.Sprintf("disconnect_field_%04d", i)
		}
		raw, _ := json.Marshal([]any{map[string]any{
			"component":            "c",
			"resourceType":         "all",
			"roles":                wildRoles,
			"fieldPolicyOperation": "READ",
			"fieldPolicyType":      "WHITELIST",
			"fields":               wildFields,
		}})
		if rec := request(t, mux, http.MethodPut, obligationsBase+"disc", string(raw)); rec.Code != http.StatusOK {
			t.Fatalf("seed disc = %d %s", rec.Code, rec.Body)
		}

		firstChunkServed := make(chan struct{})
		releaseGate := make(chan struct{})
		var gateOnce sync.Once
		release := func() { gateOnce.Do(func() { close(releaseGate) }) }
		t.Cleanup(release)

		closedCh := make(chan struct{})
		var streamedBytes atomic.Int64
		var closed atomic.Bool
		var readsAfterClose atomic.Int64

		srv.obligationsStreamWrap = func(inner io.ReadCloser) io.ReadCloser {
			return &gatedTrackReader{
				inner:            inner,
				firstChunkServed: firstChunkServed,
				releaseGate:      releaseGate,
				closedCh:         closedCh,
				streamedBytes:    &streamedBytes,
				closed:           &closed,
				readsAfterClose:  &readsAfterClose,
			}
		}

		addr, _ := startPublicTCPServer(t, srv.PublicPort())
		var reqRTs []string
		for i := range 30 {
			reqRTs = append(reqRTs, fmt.Sprintf("D_%02d", i))
		}
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		_, err = fmt.Fprintf(conn, "GET %s?resource_types=%s HTTP/1.1\r\nHost: localhost\r\nAuthorization: "+testAuthHeader()+"\r\n\r\n",
			v3ObligationsPath, strings.Join(reqRTs, ","))
		if err != nil {
			_ = conn.Close()
			t.Fatalf("write request: %v", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			_ = conn.Close()
			t.Fatalf("ReadResponse: %v", err)
		}
		exactBytes := resp.ContentLength
		if exactBytes < 2<<20 {
			_ = conn.Close()
			t.Fatalf("expected large stream (>= 2 MiB), got %d bytes", exactBytes)
		}
		// Read one small chunk, wait until the reader hits the gate, then close the client socket
		// and explicitly release the gate so fasthttp hits write error and closes the stream.
		buf := make([]byte, 512)
		if _, err := io.ReadFull(resp.Body, buf); err != nil {
			_ = conn.Close()
			t.Fatalf("read first chunk: %v", err)
		}
		<-firstChunkServed
		_ = conn.Close()
		release()

		select {
		case <-closedCh:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for server-side Close() after client disconnect")
		}
		if got := streamedBytes.Load(); got >= exactBytes {
			t.Errorf("streamedBytes = %d, want < exactBytes %d (closed before EOF)", got, exactBytes)
		}
		if got := readsAfterClose.Load(); got != 0 {
			t.Errorf("readsAfterClose = %d, want 0", got)
		}
	})

	t.Run("stalled reader honors port-only WriteTimeout, closes stream, and allows obsolete snapshot GC", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		// Leave srv.obligationsStreamWriteTimeout at its 30s Server.New default so
		// this test proves Port.WriteTimeout alone bounds stalled obligations streams.
		mux := handlerFor(t, srv.PublicPort())

		// Seed ~6 MiB obligations response so socket send buffers fill and stall when client stops reading.
		wildRoles := make([]string, 80)
		for i := range 80 {
			wildRoles[i] = fmt.Sprintf("STALL_%02d", i)
		}
		wildFields := make([]string, 400)
		for i := range 400 {
			wildFields[i] = fmt.Sprintf("stall_field_padding_%04d", i)
		}
		raw1, _ := json.Marshal([]any{map[string]any{
			"component":            "c",
			"resourceType":         "all",
			"roles":                wildRoles,
			"fieldPolicyOperation": "READ",
			"fieldPolicyType":      "WHITELIST",
			"fields":               wildFields,
		}})
		if rec := request(t, mux, http.MethodPut, obligationsBase+"stall", string(raw1)); rec.Code != http.StatusOK {
			t.Fatalf("seed rev1 = %d %s", rec.Code, rec.Body)
		}

		// Warm revision 1 and capture a weak pointer to its snapshot.
		if rec := request(t, mux, http.MethodGet, v3ObligationsPath+"?resource_types=S1", ""); rec.Code != http.StatusOK {
			t.Fatalf("warm rev1 = %d", rec.Code)
		}
		srv.obligationsCache.mu.Lock()
		weakRev1 := weak.Make(srv.obligationsCache.snap)
		srv.obligationsCache.mu.Unlock()
		if weakRev1.Value() == nil {
			t.Fatal("rev1 snapshot unexpectedly nil before stall")
		}

		closedCh := make(chan struct{})
		var closeOnce sync.Once
		var innerReader *obligationsStreamReader
		var innerMu sync.Mutex
		var streamedBytes atomic.Int64
		var wrapOnce sync.Once

		// Instrument ONLY the stalled rev 1 request so the subsequent rev 2 request
		// does not trigger closedCh prematurely.
		srv.obligationsStreamWrap = func(inner io.ReadCloser) io.ReadCloser {
			wrapped := inner
			wrapOnce.Do(func() {
				if r, ok := inner.(*obligationsStreamReader); ok {
					innerMu.Lock()
					innerReader = r
					innerMu.Unlock()
				}
				wrapped = &trackCloseReader{
					inner:         inner,
					streamedBytes: &streamedBytes,
					onClose:       func() { closeOnce.Do(func() { close(closedCh) }) },
				}
			})
			return wrapped
		}

		port := srv.PublicPort()
		port.WriteTimeout = 150 * time.Millisecond
		addr, _ := startPublicTCPServer(t, port)

		// Open TCP connection, request a large ~20 MiB expansion of rev 1 (under the 24 MiB R16 filtered cap),
		// read only headers + 256 bytes, and keep the socket open without reading further.
		var overRTs []string
		for i := range 60 {
			overRTs = append(overRTs, fmt.Sprintf("ST_%02d", i))
		}
		if rec := request(t, mux, http.MethodGet, v3ObligationsPath+"?resource_types="+strings.Join(overRTs, ","), ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
			t.Fatalf("GET filtered obligations over 24 MiB = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
		}
		var reqRTs []string
		for i := range 25 {
			reqRTs = append(reqRTs, fmt.Sprintf("ST_%02d", i))
		}
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("Dial stalled client: %v", err)
		}
		defer func() { _ = conn.Close() }()
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(4096)
		}
		_, err = fmt.Fprintf(conn, "GET %s?resource_types=%s HTTP/1.1\r\nHost: localhost\r\nAuthorization: "+testAuthHeader()+"\r\n\r\n",
			v3ObligationsPath, strings.Join(reqRTs, ","))
		if err != nil {
			t.Fatalf("write stalled request: %v", err)
		}
		br := bufio.NewReaderSize(conn, 1024)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("ReadResponse stalled: %v", err)
		}
		exactBytes := resp.ContentLength
		headBuf := make([]byte, 256)
		if _, err := io.ReadFull(resp.Body, headBuf); err != nil {
			t.Fatalf("read first 256 bytes: %v", err)
		}

		// Commit revision 2 and serve a revision-2 request so cache replaces rev 1 with rev 2.
		if rec := request(t, mux, http.MethodPut, obligationsBase+"stall", `[{"component":"c","resourceType":"Order","roles":["R2"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`); rec.Code != http.StatusOK {
			t.Fatalf("write rev2 = %d %s", rec.Code, rec.Body)
		}
		if rec := request(t, mux, http.MethodGet, v3ObligationsPath, ""); rec.Code != http.StatusOK {
			t.Fatalf("GET rev2 = %d %s", rec.Code, rec.Body)
		}

		// Server must abort the stalled write and invoke Close() within bounded time.
		select {
		case <-closedCh:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for stalled-reader write timeout to close stream")
		}
		if got := streamedBytes.Load(); got >= exactBytes {
			t.Errorf("stalled stream transferred %d >= %d bytes; expected timeout before EOF", got, exactBytes)
		}

		// Verify reader dropped its snapshot reference and allow rev 1 snapshot to be collected.
		innerMu.Lock()
		r := innerReader
		innerReader = nil
		innerMu.Unlock()
		if r != nil && r.snap != nil {
			t.Errorf("obligationsStreamReader.snap still non-nil after Close()")
		}
		r = nil

		collected := false
		for range 30 {
			runtime.GC()
			if weakRev1.Value() == nil {
				collected = true
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !collected {
			t.Errorf("obsolete rev 1 obligationsSnapshot was not garbage-collected after stalled reader timed out")
		}
	})

	t.Run("effectiveWriteTimeout honors Port.WriteTimeout below and above defaultWriteTimeout", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			portWT   time.Duration
			bareApp  bool
			fallback time.Duration
			want     time.Duration
		}{
			{"port below default", 150 * time.Millisecond, false, defaultWriteTimeout, 150 * time.Millisecond},
			{"port above default", 60 * time.Second, false, defaultWriteTimeout, 60 * time.Second},
			{"port zero uses defaultWriteTimeout", 0, false, defaultWriteTimeout, defaultWriteTimeout},
			{"bare fiber app with zero timeout uses fallback", 0, true, defaultWriteTimeout, defaultWriteTimeout},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var got time.Duration
				handler := func(c fiber.Ctx) error {
					got = effectiveWriteTimeout(c, tc.fallback)
					return c.SendStatus(http.StatusOK)
				}
				var app *fiber.App
				var err error
				if tc.bareApp {
					app = fiber.New()
					app.Get("/probe", handler)
				} else {
					app, err = App(context.Background(), Port{
						Routes:       []Route{{http.MethodGet, "/probe", handler}},
						WriteTimeout: tc.portWT,
					}, discardLog{})
					if err != nil {
						t.Fatalf("App: %v", err)
					}
				}
				req, _ := http.NewRequest(http.MethodGet, "/probe", nil)
				resp, err := app.Test(req)
				if err != nil {
					t.Fatalf("app.Test: %v", err)
				}
				_ = resp.Body.Close()
				if got != tc.want {
					t.Errorf("effectiveWriteTimeout = %v, want %v", got, tc.want)
				}
			})
		}
	})

	t.Run("O(1) framing memory streams 512 KiB role across 60 RTs (~31 MiB) without per-item copies", func(t *testing.T) {
		bigRole := "ROLE_" + strings.Repeat("X", 512*1024)
		raw, _ := json.Marshal([]any{map[string]any{
			"component":            "c",
			"resourceType":         "all",
			"roles":                []string{bigRole},
			"fieldPolicyOperation": "READ",
			"fieldPolicyType":      "WHITELIST",
			"fields":               []string{"f1", "f2"},
		}})
		_, snap := buildTestObligationsSnapshot(t, "t", [][]byte{raw}, maxObligationsPolicyPoolBytes)
		var names []string
		for i := range 60 {
			names = append(names, fmt.Sprintf("RT_%02d", i))
		}
		req, err := parseResourceTypesOrdered([][]byte{[]byte(strings.Join(names, ","))})
		if err != nil {
			t.Fatalf("parseResourceTypesOrdered: %v", err)
		}
		exactBytes, err := snap.responseSize(req, nil)
		if err != nil {
			t.Fatalf("responseSize: %v", err)
		}
		if exactBytes < 30<<20 {
			t.Fatalf("expected >30 MiB response, got %d", exactBytes)
		}

		// Measure TotalAlloc while streaming all ~31 MiB through a 4 KiB buffer.
		runtime.GC()
		var beforeMem, afterMem runtime.MemStats
		runtime.ReadMemStats(&beforeMem)
		rdr, err := newObligationsStreamReader(snap, req, 0)
		if err != nil {
			t.Fatalf("newObligationsStreamReader: %v", err)
		}
		buf := make([]byte, 4096)
		var streamed int64
		for {
			n, rerr := rdr.Read(buf)
			streamed += int64(n)
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				t.Fatalf("Read: %v", rerr)
			}
		}
		_ = rdr.Close()
		runtime.ReadMemStats(&afterMem)
		if streamed != exactBytes {
			t.Errorf("streamed = %d, want exactBytes %d", streamed, exactBytes)
		}
		allocDelta := afterMem.TotalAlloc - beforeMem.TotalAlloc
		if allocDelta > 2<<20 {
			t.Errorf("streaming ~31 MiB allocated %d bytes (> 2 MiB); per-item framing must stay O(1)", allocDelta)
		}

		// Also verify tiny 1-byte and 7-byte reads produce valid JSON with exact length.
		smallReq, err := parseResourceTypesOrdered([][]byte{[]byte("z_unlisted,all,a_unlisted")})
		if err != nil {
			t.Fatalf("parseResourceTypesOrdered: %v", err)
		}
		smallExact, err := snap.responseSize(smallReq, nil)
		if err != nil {
			t.Fatalf("small responseSize: %v", err)
		}
		for _, chunkSz := range []int{1, 7} {
			rTiny, err := newObligationsStreamReader(snap, smallReq, 0)
			if err != nil {
				t.Fatalf("newObligationsStreamReader: %v", err)
			}
			var sb strings.Builder
			b := make([]byte, chunkSz)
			for {
				n, rerr := rTiny.Read(b)
				sb.Write(b[:n])
				if errors.Is(rerr, io.EOF) {
					break
				}
				if rerr != nil {
					t.Fatalf("chunk=%d Read: %v", chunkSz, rerr)
				}
			}
			_ = rTiny.Close()
			if int64(sb.Len()) != smallExact {
				t.Errorf("chunk=%d len = %d, want %d", chunkSz, sb.Len(), smallExact)
			}
			if !json.Valid([]byte(sb.String())) {
				t.Errorf("chunk=%d produced invalid JSON", chunkSz)
			}
		}
	})

	t.Run("unfiltered 10000 wildcard roles responseSize runs in O(tenants) and unsorted mixed filter matches streamed bytes", func(t *testing.T) {
		roles := make([]string, 10000)
		for i := range roles {
			roles[i] = fmt.Sprintf("W_%05d", i)
		}
		raw, _ := json.Marshal([]any{map[string]any{
			"component":            "c",
			"resourceType":         "all",
			"roles":                roles,
			"fieldPolicyOperation": "READ",
			"fieldPolicyType":      "WHITELIST",
			"fields":               []string{"f1"},
		}})
		ts, snap := buildTestObligationsSnapshot(t, "t", [][]byte{raw}, maxObligationsPolicyPoolBytes)
		var visited int64
		sz, err := snap.responseSize(nil, &visited)
		if err != nil {
			t.Fatalf("responseSize: %v", err)
		}
		if visited != 0 {
			t.Errorf("unfiltered responseSize visitedOverrides = %d, want 0", visited)
		}
		rdr, err := newObligationsStreamReader(snap, nil, 0)
		if err != nil {
			t.Fatalf("newObligationsStreamReader: %v", err)
		}
		n, err := io.Copy(io.Discard, rdr)
		if err != nil {
			t.Fatalf("Copy: %v", err)
		}
		if n != sz {
			t.Errorf("streamed %d != responseSize %d", n, sz)
		}
		// Structural proof that unfiltered responseSize is O(tenants) and does not scan ts.Roles:
		// a shallow copy with Roles cleared still returns the exact same precomputed byte length.
		tsNoRoles := *ts
		tsNoRoles.Roles = nil
		snapNoRoles := &obligationsSnapshot{
			lastModified: snap.lastModified,
			hash:         snap.hash,
			tenants:      []*model.TenantV3ObligationsSnapshot{&tsNoRoles},
		}
		if szNoRoles, err := snapNoRoles.responseSize(nil, nil); err != nil || szNoRoles != sz {
			t.Errorf("unfiltered responseSize without Roles = (%d, %v), want (%d, nil)", szNoRoles, err, sz)
		}

		// Unsorted mixed concrete + unlisted + "all" query matches exact streamed GET length with 0 sorts in responseSize.
		_, mixedSnap := buildTestObligationsSnapshot(t, "t", [][]byte{[]byte(`[
			{"component":"c","resourceType":"all","roles":["R_W"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["wf"]},
			{"component":"c","resourceType":"ORDER","roles":["R_W"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["of"]},
			{"component":"c","resourceType":"Invoice","roles":["R_ONLY"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"FULL_ACCESS"}
		]`)}, maxObligationsPolicyPoolBytes)
		var mixSorts atomic.Int64
		onResolveTenantRTSort = func() { mixSorts.Add(1) }
		t.Cleanup(func() { onResolveTenantRTSort = nil })

		unsortedReq, err := parseResourceTypesOrdered([][]byte{[]byte("z_unlisted,all,order,a_unlisted,Invoice")})
		if err != nil {
			t.Fatalf("parseResourceTypesOrdered: %v", err)
		}
		mixedSz, err := mixedSnap.responseSize(unsortedReq, nil)
		if err != nil {
			t.Fatalf("mixed responseSize: %v", err)
		}
		if mixSorts.Load() != 0 {
			t.Errorf("mixed filtered responseSize performed %d sort(s), want 0", mixSorts.Load())
		}
		mixedRdr, err := newObligationsStreamReader(mixedSnap, unsortedReq, 0)
		if err != nil {
			t.Fatalf("newObligationsStreamReader mixed: %v", err)
		}
		mixedBody, err := io.ReadAll(mixedRdr)
		if err != nil {
			t.Fatalf("ReadAll mixed: %v", err)
		}
		if int64(len(mixedBody)) != mixedSz {
			t.Errorf("mixed streamed len = %d, want responseSize %d", len(mixedBody), mixedSz)
		}
		if mixSorts.Load() != 1 {
			t.Errorf("mixed GET emission performed %d sort(s), want 1", mixSorts.Load())
		}
	})

	t.Run("rollback restore with revision bump invalidates warmed empty obligations cache", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		// 1. Seed obligations and record their state before rollback export.
		if rec := request(t, mux, http.MethodPut, obligationsBase+"billing",
			`[{"component":"c","resourceType":"Order","roles":["R_RESTORE"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f1"]}]`); rec.Code != http.StatusOK {
			t.Fatalf("seed obligations = %d %s", rec.Code, rec.Body)
		}
		conn := pgtest.Connect(t, config)
		var savedDoc string
		var savedAccounted, savedItemBytes, savedItemCount, savedRev, savedOblBytes, savedOblCount int64
		if err := conn.QueryRow(context.Background(), `SELECT document::text, accounted_bytes FROM obligations WHERE tenant='acme' AND domain='billing'`).Scan(&savedDoc, &savedAccounted); err != nil {
			t.Fatalf("export obligations: %v", err)
		}
		if err := conn.QueryRow(context.Background(), `SELECT item_bytes, item_count FROM collection_sizes WHERE form='v3_obligations'`).Scan(&savedItemBytes, &savedItemCount); err != nil {
			t.Fatalf("export collection_sizes: %v", err)
		}
		if err := conn.QueryRow(context.Background(), `SELECT revision FROM collection_state WHERE collection='obligations'`).Scan(&savedRev); err != nil {
			t.Fatalf("export collection_state: %v", err)
		}
		if err := conn.QueryRow(context.Background(), `SELECT obligations_bytes, obligations_count FROM admin_state WHERE id=1`).Scan(&savedOblBytes, &savedOblCount); err != nil {
			t.Fatalf("export admin_state: %v", err)
		}

		// 2. Simulate rollback clear (without advancing obligations revision).
		txClear, err := conn.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin clear: %v", err)
		}
		for _, stmt := range []string{
			`SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`,
			`SELECT set_config('authz.obligations_aware', '1', true)`,
			`DELETE FROM obligations`,
			`DELETE FROM tenant_collection_sizes WHERE form = 'v3_obligations'`,
			`UPDATE collection_sizes SET item_bytes = 0, item_count = 0 WHERE form = 'v3_obligations'`,
			`UPDATE admin_state SET source_bytes = GREATEST(0, source_bytes - obligations_bytes), obligations_bytes = 0, obligations_count = 0 WHERE id = 1`,
		} {
			if _, err := txClear.Exec(context.Background(), stmt); err != nil {
				t.Fatalf("clear %s: %v", stmt, err)
			}
		}
		if err := txClear.Commit(context.Background()); err != nil {
			t.Fatalf("commit clear: %v", err)
		}

		// 3. Commit an intervening policy write while obligations are cleared during rollback,
		// and warm an empty obligations cache at savedRev before restore.
		if rec := request(t, mux, http.MethodPut, policiesPath+"billing", billingPolicies); rec.Code != http.StatusOK {
			t.Fatalf("intervening policy write = %d %s", rec.Code, rec.Body)
		}
		var interveningSourceBytes int64
		if err := conn.QueryRow(context.Background(), `SELECT source_bytes FROM admin_state WHERE id=1`).Scan(&interveningSourceBytes); err != nil {
			t.Fatalf("read intervening source_bytes: %v", err)
		}
		if interveningSourceBytes <= 0 {
			t.Fatalf("interveningSourceBytes = %d, want > 0", interveningSourceBytes)
		}

		recEmpty := request(t, mux, http.MethodGet, v3ObligationsPath, "")
		if recEmpty.Code != http.StatusOK || !strings.Contains(recEmpty.Body.String(), `"obligations":[]`) {
			t.Fatalf("warm empty cache before restore = %d %s", recEmpty.Code, recEmpty.Body)
		}

		// 4. Negative control: restoring rows while keeping revision == savedRev does NOT
		// invalidate the warmed cache (demonstrating why the +1 revision bump is required).
		txSame, err := conn.Begin(context.Background())
		if err != nil {
			t.Fatalf("begin restore same rev: %v", err)
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`SELECT id FROM admin_state WHERE id = 1 FOR UPDATE`, nil},
			{`SELECT set_config('authz.obligations_aware', '1', true)`, nil},
			{`INSERT INTO obligations (tenant, domain, document, accounted_bytes) VALUES ('acme', 'billing', $1::jsonb, $2)`, []any{savedDoc, savedAccounted}},
			{`INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('acme', 'v3_obligations', $1, $2)`, []any{savedItemBytes, savedItemCount}},
			{`UPDATE collection_sizes SET item_bytes = $1, item_count = $2 WHERE form = 'v3_obligations'`, []any{savedItemBytes, savedItemCount}},
			{`UPDATE admin_state SET source_bytes = source_bytes + $1, obligations_bytes = $1, obligations_count = $2 WHERE id = 1`, []any{savedOblBytes, savedOblCount}},
			{`UPDATE collection_state SET revision = $1 WHERE collection = 'obligations'`, []any{savedRev}},
		} {
			if _, err := txSame.Exec(context.Background(), q.sql, q.args...); err != nil {
				t.Fatalf("restore same rev %s: %v", q.sql, err)
			}
		}
		if err := txSame.Commit(context.Background()); err != nil {
			t.Fatalf("commit restore same rev: %v", err)
		}
		var restoredSourceBytes, restoredOblBytes, restoredOblCount int64
		if err := conn.QueryRow(context.Background(), `SELECT source_bytes, obligations_bytes, obligations_count FROM admin_state WHERE id=1`).Scan(&restoredSourceBytes, &restoredOblBytes, &restoredOblCount); err != nil {
			t.Fatalf("read restored admin_state: %v", err)
		}
		if want := interveningSourceBytes + savedOblBytes; restoredSourceBytes != want || restoredOblBytes != savedOblBytes || restoredOblCount != savedOblCount {
			t.Errorf("restored admin_state = (source=%d, oblBytes=%d, oblCount=%d), want (source=%d, oblBytes=%d, oblCount=%d)",
				restoredSourceBytes, restoredOblBytes, restoredOblCount, want, savedOblBytes, savedOblCount)
		}
		recStale := request(t, mux, http.MethodGet, v3ObligationsPath, "")
		if !strings.Contains(recStale.Body.String(), `"obligations":[]`) {
			t.Errorf("negative control expected stale cached empty response before revision bump, got %s", recStale.Body)
		}

		// 5. Documented revision bump: GREATEST(revision, savedRev) + 1 invalidates the warmed cache immediately.
		if _, err := conn.Exec(context.Background(),
			`UPDATE collection_state SET revision = GREATEST(revision, $1) + 1, last_modified = now() WHERE collection = 'obligations'`,
			savedRev,
		); err != nil {
			t.Fatalf("bump revision: %v", err)
		}
		recRestored := request(t, mux, http.MethodGet, v3ObligationsPath, "")
		if recRestored.Code != http.StatusOK || !strings.Contains(recRestored.Body.String(), `"R_RESTORE"`) {
			t.Errorf("after documented revision bump, GET obligations = %d %s, want restored R_RESTORE", recRestored.Code, recRestored.Body)
		}
	})
}

func TestObligationsStreamReader_DeadlineExpiryReleasesSnapshotAndIsIdempotent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Uncached (cap=0) multi-source READ + wildcard & concrete WRITE on the first
		// emitted role forces V3FieldPolicyReader into active loser-tree stream mode
		// with populated pending write source slices before deadline expiry.
		doc := []byte(`[
			{"component":"c","resourceType":"all","roles":["R_ACTIVE"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["r_wild_0001","r_wild_0002","r_wild_0003","r_wild_0004","r_wild_0005","r_wild_0006"]},
			{"component":"c","resourceType":"Order","roles":["R_ACTIVE"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["r_conc_0001","r_conc_0002","r_conc_0003","r_conc_0004","r_conc_0005","r_conc_0006"]},
			{"component":"c","resourceType":"all","roles":["R_ACTIVE"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"WHITELIST","fields":["w_wild_0001","w_wild_0002"]},
			{"component":"c","resourceType":"Order","roles":["R_ACTIVE"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"WHITELIST","fields":["w_conc_0001","w_conc_0002"]}
		]`)
		_, snap := buildTestObligationsSnapshot(t, "t1", [][]byte{doc}, 0)
		req, err := parseResourceTypesOrdered([][]byte{[]byte("Order,Unlisted")})
		if err != nil {
			t.Fatalf("parseResourceTypesOrdered: %v", err)
		}
		r, err := newObligationsStreamReader(snap, req, 150*time.Millisecond)
		if err != nil {
			t.Fatalf("newObligationsStreamReader: %v", err)
		}

		// Read 226 bytes: past envelopePrefix (147 B) + Order item prefix (31 B) +
		// fieldPolicyPrefix (43 B) = 221 B, advancing nextField into the first field
		// ("r_conc_0001") so curStr is non-empty inside oblStageReadPolicy before WRITE.
		head := make([]byte, 226)
		n, err := io.ReadFull(r, head)
		if err != nil || n != 226 {
			t.Fatalf("initial ReadFull(226) = (%d, %v), want (226, nil)", n, err)
		}
		if !strings.HasSuffix(string(head), `"fields":["r_co`) {
			t.Fatalf("initial head suffix = %q, want suffix %q (must advance into active field name)", string(head[len(head)-24:]), `"fields":["r_co`)
		}
		if r.stage != oblStageReadPolicy ||
			r.curTS == nil ||
			r.curTenantJSON == nil ||
			r.curRoleJSON == nil ||
			r.curRTJSON == nil ||
			r.requested == nil ||
			r.resolvedRTs == nil ||
			len(r.matched) == 0 ||
			len(r.curWriteWild) == 0 ||
			len(r.curWriteConc) == 0 ||
			reflect.ValueOf(r.fieldReader).IsZero() {
			t.Fatalf("expected active mid-item loser-tree reader state before expiry: stage=%d curTS=%v curTenant=%v curRole=%v curRT=%v req=%v resRT=%v matched=%d wWild=%d wConc=%d frZero=%v",
				r.stage, r.curTS != nil, r.curTenantJSON != nil, r.curRoleJSON != nil, r.curRTJSON != nil,
				r.requested != nil, r.resolvedRTs != nil, len(r.matched), len(r.curWriteWild), len(r.curWriteConc),
				reflect.ValueOf(r.fieldReader).IsZero())
		}

		// Advance virtual clock past the 150ms stream write deadline.
		time.Sleep(151 * time.Millisecond)

		buf := make([]byte, 64)
		n, err = r.Read(buf)
		if n != 0 || !errors.Is(err, errStreamWriteLimit) {
			t.Fatalf("Read after deadline expiry = (%d, %v), want (0, errStreamWriteLimit)", n, err)
		}
		if !r.closed ||
			r.stage != oblStageDone ||
			r.snap != nil ||
			r.requested != nil ||
			r.curTS != nil ||
			r.curTenantJSON != nil ||
			r.curRoleJSON != nil ||
			r.curRTJSON != nil ||
			r.curWriteWild != nil ||
			r.curWriteConc != nil ||
			r.resolvedRTs != nil ||
			r.matched != nil ||
			r.buf != nil ||
			!reflect.ValueOf(r.fieldReader).IsZero() {
			t.Errorf("reader did not clear all references on deadline expiry: closed=%v stage=%d snap=%v req=%v curTS=%v curTenant=%v curRole=%v curRT=%v wWild=%v wConc=%v resRT=%v matched=%v buf=%v frZero=%v",
				r.closed, r.stage, r.snap != nil, r.requested != nil, r.curTS != nil, r.curTenantJSON != nil,
				r.curRoleJSON != nil, r.curRTJSON != nil, r.curWriteWild != nil, r.curWriteConc != nil,
				r.resolvedRTs != nil, r.matched != nil, r.buf != nil, reflect.ValueOf(r.fieldReader).IsZero())
		}
		if n2, err2 := r.Read(buf); n2 != 0 || !errors.Is(err2, io.EOF) {
			t.Errorf("subsequent Read after close = (%d, %v), want (0, io.EOF)", n2, err2)
		}
		if err := r.Close(); err != nil {
			t.Errorf("first explicit Close() after timeout = %v, want nil", err)
		}
		if err := r.Close(); err != nil {
			t.Errorf("second explicit Close() = %v, want nil", err)
		}
	})
}

type countingReader struct {
	r io.Reader
	n *int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	*c.n += int64(n)
	return n, err
}

type gatedTrackReader struct {
	inner            io.ReadCloser
	firstChunkServed chan struct{}
	firstOnce        sync.Once
	releaseGate      chan struct{}
	closedCh         chan struct{}
	closeOnce        sync.Once
	streamedBytes    *atomic.Int64
	closed           *atomic.Bool
	readsAfterClose  *atomic.Int64
}

func (g *gatedTrackReader) Read(p []byte) (int, error) {
	if g.closed.Load() {
		g.readsAfterClose.Add(1)
		return 0, io.EOF
	}
	if g.streamedBytes.Load() > 0 {
		g.firstOnce.Do(func() { close(g.firstChunkServed) })
		<-g.releaseGate
		if g.closed.Load() {
			g.readsAfterClose.Add(1)
			return 0, io.EOF
		}
	}
	n, err := g.inner.Read(p)
	g.streamedBytes.Add(int64(n))
	return n, err
}

func (g *gatedTrackReader) Close() error {
	g.closed.Store(true)
	err := g.inner.Close()
	g.closeOnce.Do(func() { close(g.closedCh) })
	return err
}

type trackCloseReader struct {
	inner         io.ReadCloser
	streamedBytes *atomic.Int64
	onClose       func()
}

func (r *trackCloseReader) Read(p []byte) (int, error) {
	n, err := r.inner.Read(p)
	r.streamedBytes.Add(int64(n))
	return n, err
}

func (r *trackCloseReader) Close() error {
	err := r.inner.Close()
	if r.onClose != nil {
		r.onClose()
	}
	return err
}

func TestV3Obligations_ColdRebuildDBFailureCoalescingInvalidationAndReadOnlyInvariance(t *testing.T) {
	t.Run("cold-cache rebuild DB failure after collectionRevision answers 503", func(t *testing.T) {
		config := migratedDatabase(t)
		fence := &pgstart.Fence{}
		open := pgstart.OpenWith(config, fence, nil)
		// Open once to verify schema is ready, then configure a wrapper that fails
		// on the second Open call (collectionRevision succeeds on 1st, exportedObligations fails on 2nd).
		var calls atomic.Int32
		srv := newServer(t, func(ctx context.Context) (*bun.DB, error) {
			if calls.Add(1) >= 2 {
				return nil, errors.New("connection refused during cold rebuild")
			}
			return open(ctx)
		}, discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		rec := request(t, mux, http.MethodGet, v3ObligationsPath, "")
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("cold-cache rebuild DB failure = %d %s, want 503", rec.Code, rec.Body)
		}
	})

	t.Run("singleflight coalescing and revision invalidation on PUT domainObligations", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		var rebuilds atomic.Int64
		srv.obligationsCache.onRebuild = func() { rebuilds.Add(1) }
		mux := handlerFor(t, srv.PublicPort())

		initial := request(t, mux, http.MethodGet, v3ObligationsPath, "")
		if initial.Code != http.StatusOK || rebuilds.Load() != 1 {
			t.Fatalf("warm GET = %d, rebuilds=%d", initial.Code, rebuilds.Load())
		}
		for range 5 {
			if rec := request(t, mux, http.MethodGet, v3ObligationsPath, ""); rec.Code != http.StatusOK || rec.Body.String() != initial.Body.String() {
				t.Fatalf("cached GET mismatch: %d %s", rec.Code, rec.Body)
			}
		}
		if rebuilds.Load() != 1 {
			t.Fatalf("rebuilds after 5 cache hits = %d, want 1", rebuilds.Load())
		}

		if rec := request(t, mux, http.MethodPut, obligationsBase+"billing",
			`[{"component":"c","resourceType":"Order","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f1"]}]`); rec.Code != http.StatusOK {
			t.Fatalf("PUT domainObligations = %d %s", rec.Code, rec.Body)
		}

		const n = 50
		entered := make(chan struct{})
		release := make(chan struct{})
		var waiters sync.WaitGroup
		waiters.Add(n - 1)
		srv.obligationsCache.onWait = waiters.Done
		var once sync.Once
		srv.st.afterRevision = func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		}

		bodies := make([]string, n)
		codes := make([]int, n)
		var wg sync.WaitGroup
		wg.Add(n)
		for i := range n {
			go func(idx int) {
				defer wg.Done()
				rec := request(t, mux, http.MethodGet, v3ObligationsPath, "")
				codes[idx] = rec.Code
				bodies[idx] = rec.Body.String()
			}(i)
		}
		<-entered
		waiters.Wait()
		close(release)
		wg.Wait()

		if got := rebuilds.Load(); got != 2 {
			t.Errorf("rebuilds after %d concurrent GETs = %d, want 2", n, got)
		}
		for i := range n {
			if codes[i] != http.StatusOK || bodies[i] != bodies[0] || bodies[i] == initial.Body.String() {
				t.Errorf("caller %d = %d %s", i, codes[i], bodies[i])
			}
		}
	})

	t.Run("read-only invariance across all 5 new routes", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})
		seed(t, mux)
		if rec := request(t, mux, http.MethodPut, obligationsBase+"billing",
			`[{"component":"c","resourceType":"Order","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`); rec.Code != http.StatusOK {
			t.Fatalf("seed obligations = %d %s", rec.Code, rec.Body)
		}
		before := stored(t, config)
		for _, p := range []string{
			v4PolicySetsPath,
			v4PolicySetsPath + "?resource_types=Invoice",
			v1ActivePolicySetsPath,
			v1ActivePolicySetsPath + "?resource_types=Invoice",
			v1AllPIPsPath,
			v3ObligationsPath,
			v3ObligationsPath + "?resource_types=Order",
			apiVersionPath,
		} {
			rec := request(t, mux, http.MethodGet, p, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d %s, want 200", p, rec.Code, rec.Body)
			}
		}
		assertDBUnchanged(t, "all 5 new distribution routes", stored(t, config), before)
	})

	t.Run("schema.Migrate seeds v4_policySets on fresh DB", func(t *testing.T) {
		config := pgtest.Database(t)
		fence := &pgstart.Fence{}
		if err := pgstart.Run(context.Background(), pgstart.Config{
			Open:             pgstart.OpenWith(config, fence, nil),
			Fence:            fence,
			LockKey:          1,
			MigrationTimeout: 10 * time.Second,
			TableLockTimeout: 5 * time.Second,
			LockPoll:         50 * time.Millisecond,
			CheckTimeout:     5 * time.Second,
			Migrations:       schema.Migrations(),
		}); err != nil {
			t.Fatalf("Migrate: %v", err)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV4PolicySets); sz != (collectionSize{}) {
			t.Errorf("fresh DB v4_policySets = %+v, want (0, 0)", sz)
		}
	})
}

func TestDistributionStage5_SnapshotHeadersAndFilteredLimits(t *testing.T) {
	config := migratedDatabase(t)
	srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
	mux := handlerFor(t, srv.PublicPort())

	if rec := request(t, mux, http.MethodPut, policiesPath+"billing", billingPolicies); rec.Code != http.StatusOK {
		t.Fatalf("PUT policies = %d %s", rec.Code, rec.Body)
	}
	if rec := request(t, mux, http.MethodPut, obligationsBase+"billing",
		`[{"component":"c","resourceType":"all","roles":["ROLE_A"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f1"]}]`); rec.Code != http.StatusOK {
		t.Fatalf("PUT obligations = %d %s", rec.Code, rec.Body)
	}

	const wantVec = "rev=2; policySets=1; pips=0; obligations=1"
	for _, p := range []string{v3PolicySetsPath, v4PolicySetsPath, v3PIPsPath, v3ObligationsPath} {
		rec := request(t, mux, http.MethodGet, p, "")
		if rec.Code != http.StatusOK || rec.Header().Get(snapshotHeaderName) != wantVec {
			t.Errorf("GET %s = %d hdr=%q, want 200 %q", p, rec.Code, rec.Header().Get(snapshotHeaderName), wantVec)
		}
	}

	// Filtered response exceeding MaxCollectionBytes answers 400 LIMIT_EXCEEDED across v3, v4, v1, and obligations (ADR-0110 R16).
	srv.st.limits.MaxCollectionBytes = 100
	for _, p := range []string{
		v3PolicySetsPath + "?resource_types=Invoice",
		v4PolicySetsPath + "?resource_types=Invoice",
		v1ActivePolicySetsPath + "?resource_types=Invoice",
		v3ObligationsPath + "?resource_types=Invoice",
	} {
		rec := request(t, mux, http.MethodGet, p, "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
			t.Errorf("GET %s over MaxCollectionBytes = %d %s, want 400 LIMIT_EXCEEDED", p, rec.Code, rec.Body)
		}
	}
}

func TestV3Obligations_UnfilteredAllInsertPosStartAndMiddleStreaming(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		wantOvrRTs []string
		wantWild   []string
	}{
		{
			name: "all_at_start_before_lowercase_concrete_RTs",
			body: `[
				{"component":"c","resourceType":"all","roles":["R_OVR","R_WILD"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["common"]},
				{"component":"c","resourceType":"billing","roles":["R_OVR"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["bill"]},
				{"component":"c","resourceType":"zebra","roles":["R_ZEBRA"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"WHITELIST","fields":["z"]}
			]`,
			wantOvrRTs: []string{"all", "billing", "zebra"},
			wantWild:   []string{"all", "billing", "zebra"},
		},
		{
			name: "all_in_middle_between_uppercase_and_lowercase_concrete_RTs",
			body: `[
				{"component":"c","resourceType":"all","roles":["R_OVR","R_WILD"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["common"]},
				{"component":"c","resourceType":"Invoice","roles":["R_OVR"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["inv"]},
				{"component":"c","resourceType":"zebra","roles":["R_OVR"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"WHITELIST","fields":["z"]}
			]`,
			wantOvrRTs: []string{"Invoice", "all", "zebra"},
			wantWild:   []string{"Invoice", "all", "zebra"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := migratedDatabase(t)
			mux := serverOn(t, config, discardLog{})

			if rec := request(t, mux, http.MethodPut, obligationsBase+"d1", tc.body); rec.Code != http.StatusOK {
				t.Fatalf("PUT obligations = %d %s", rec.Code, rec.Body)
			}
			rec := request(t, mux, http.MethodGet, v3ObligationsPath, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET obligations = %d %s", rec.Code, rec.Body)
			}
			var env struct {
				Obligations []model.V3RoleObligation `json:"obligations"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
				t.Fatalf("unmarshal streamed obligations: %v (body=%s)", err, rec.Body)
			}
			var ovrRTs, wildRTs []string
			for _, it := range env.Obligations {
				switch it.Role {
				case "R_OVR":
					ovrRTs = append(ovrRTs, it.ResourceType)
				case "R_WILD":
					wildRTs = append(wildRTs, it.ResourceType)
				}
			}
			if !slices.Equal(ovrRTs, tc.wantOvrRTs) {
				t.Errorf("R_OVR resourceType order = %v, want %v", ovrRTs, tc.wantOvrRTs)
			}
			if !slices.Equal(wildRTs, tc.wantWild) {
				t.Errorf("R_WILD resourceType order = %v, want %v", wildRTs, tc.wantWild)
			}
		})
	}
}
