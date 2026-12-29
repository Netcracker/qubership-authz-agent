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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/access"
)

// ADR-0111 R4: a tenant administrator of tenant A who submits write payloads
// naming tenantId "tenant-b" on top-level and nested elements must store and
// distribute every element under tenant "tenant-a", leaving "tenant-b"
// untouched.
func TestADR0111R4_TenantAdminWriteIgnoresBodyTenantID(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	adminATok := testSignToken(map[string]any{
		"tenant-id":    "tenant-a",
		"realm_access": map[string]any{"roles": []string{access.DefaultTenantAdminRole}},
	})
	adminBTok := testSignToken(map[string]any{
		"tenant-id":    "tenant-b",
		"realm_access": map[string]any{"roles": []string{access.DefaultTenantAdminRole}},
	})

	doAs := func(tok, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Import policy set naming tenantId "tenant-b" on top-level set, policy, and rule.
	psBody := `[{
		"policySetId": "11111111-1111-4111-8111-111111111111",
		"tenantId": "tenant-b",
		"name": "SetA",
		"status": "ACTIVE",
		"combiningAlgorithm": "DENY_OVERRIDES",
		"target": "resourceType == 'Order'",
		"policies": [{
			"policyId": "22222222-2222-4222-8222-222222222222",
			"tenantId": "tenant-b",
			"name": "PolA",
			"combiningAlgorithm": "DENY_OVERRIDES",
			"rules": [{
				"ruleId": "33333333-3333-4333-8333-333333333333",
				"tenantId": "tenant-b",
				"name": "RuleA",
				"effect": "ALLOW",
				"condition": "'ROLE_A' IN subject.roles"
			}]
		}]
	}]`
	if rec := doAs(adminATok, http.MethodPost, "/access/v1/config/import", psBody); rec.Code != http.StatusOK {
		t.Fatalf("import policy set as admin A = %d %s, want 200", rec.Code, rec.Body)
	}

	// Import PIP naming tenantId "tenant-b".
	pipBody := `[{"name":"subject.org","pipType":"TOKEN","claim":"org","tenantId":"tenant-b"}]`
	if rec := doAs(adminATok, http.MethodPost, "/access/v1/pip/import", pipBody); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("import PIP as admin A = %d %s, want 200/201", rec.Code, rec.Body)
	}

	// Put obligation naming tenantId "tenant-b".
	oblBody := `[{"id":"44444444-4444-4444-8444-444444444444","tenantId":"tenant-b","component":"billing","resourceType":"Order","roles":["ROLE_A"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["id"]}]`
	if rec := doAs(adminATok, http.MethodPut, "/access/v2/obligations/domainObligations/billing", oblBody); rec.Code != http.StatusOK {
		t.Fatalf("put obligations as admin A = %d %s, want 200", rec.Code, rec.Body)
	}

	// 1. Readback for tenant-a returns the written policy set and PIP.
	if rec := doAs(adminATok, http.MethodGet, "/access/v1/config/export", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SetA") {
		t.Errorf("export policy sets for tenant-a = %d %s, want SetA", rec.Code, rec.Body)
	}
	if rec := doAs(adminATok, http.MethodGet, "/access/v1/pip/export", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "subject.org") {
		t.Errorf("export PIPs for tenant-a = %d %s, want subject.org", rec.Code, rec.Body)
	}

	// 2. Tenant-b remains empty.
	if rec := doAs(adminBTok, http.MethodGet, "/access/v1/config/export", ""); rec.Code != http.StatusOK || rec.Body.String() != "[]" {
		t.Errorf("export policy sets for tenant-b = %d %s, want []", rec.Code, rec.Body)
	}
	if rec := doAs(adminBTok, http.MethodGet, "/access/v1/pip/export", ""); rec.Code != http.StatusOK || rec.Body.String() != "[]" {
		t.Errorf("export PIPs for tenant-b = %d %s, want []", rec.Code, rec.Body)
	}

	// 3. Distribution responses stamp tenant-a on every top-level and nested
	// element, never tenant-b.
	for _, psPath := range []string{"/access/v3/config/policySets", "/access/v4/config/policySets"} {
		rec := do(t, mux, http.MethodGet, psPath, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s, want 200", psPath, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), `"tenant-b"`) {
			t.Errorf("GET %s leaked body tenantId \"tenant-b\": %s", psPath, rec.Body.String())
		}
		var doc struct {
			PolicySets []struct {
				PolicySetID string `json:"policySetId"`
				TenantID    string `json:"tenantId"`
				Policies    []struct {
					PolicyID string `json:"policyId"`
					TenantID string `json:"tenantId"`
					Rules    []struct {
						RuleID   string `json:"ruleId"`
						TenantID string `json:"tenantId"`
					} `json:"rules"`
				} `json:"policies"`
			} `json:"policySets"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal %s: %v\nbody: %s", psPath, err, rec.Body.String())
		}
		if len(doc.PolicySets) != 1 {
			t.Fatalf("GET %s policySets count = %d, want 1", psPath, len(doc.PolicySets))
		}
		ps := doc.PolicySets[0]
		if ps.PolicySetID != "11111111-1111-4111-8111-111111111111" || ps.TenantID != "tenant-a" {
			t.Errorf("GET %s policySet = (%q, tenantId=%q), want (11111111-..., tenant-a)", psPath, ps.PolicySetID, ps.TenantID)
		}
		if len(ps.Policies) != 1 {
			t.Fatalf("GET %s policies count = %d, want 1", psPath, len(ps.Policies))
		}
		pol := ps.Policies[0]
		if pol.PolicyID != "22222222-2222-4222-8222-222222222222" || pol.TenantID != "tenant-a" {
			t.Errorf("GET %s policy = (%q, tenantId=%q), want (22222222-..., tenant-a)", psPath, pol.PolicyID, pol.TenantID)
		}
		if len(pol.Rules) != 1 {
			t.Fatalf("GET %s rules count = %d, want 1", psPath, len(pol.Rules))
		}
		rule := pol.Rules[0]
		if rule.RuleID != "33333333-3333-4333-8333-333333333333" || rule.TenantID != "tenant-a" {
			t.Errorf("GET %s rule = (%q, tenantId=%q), want (33333333-..., tenant-a)", psPath, rule.RuleID, rule.TenantID)
		}
	}

	{
		rec := do(t, mux, http.MethodGet, "/access/v3/config/pips", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /access/v3/config/pips = %d %s, want 200", rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), `"tenant-b"`) {
			t.Errorf("GET /access/v3/config/pips leaked \"tenant-b\": %s", rec.Body.String())
		}
		var doc struct {
			PIPs []struct {
				Name     string `json:"name"`
				TenantID string `json:"tenantId"`
			} `json:"pips"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal v3 pips: %v\nbody: %s", err, rec.Body.String())
		}
		if len(doc.PIPs) != 1 || doc.PIPs[0].Name != "subject.org" || doc.PIPs[0].TenantID != "tenant-a" {
			t.Errorf("GET /access/v3/config/pips = %+v, want [{Name:subject.org TenantID:tenant-a}]", doc.PIPs)
		}
	}

	{
		rec := do(t, mux, http.MethodGet, "/access/v3/config/obligations", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /access/v3/config/obligations = %d %s, want 200", rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), `"tenant-b"`) {
			t.Errorf("GET /access/v3/config/obligations leaked \"tenant-b\": %s", rec.Body.String())
		}
		var doc struct {
			Obligations []struct {
				ResourceType string `json:"resourceType"`
				Role         string `json:"role"`
				TenantID     string `json:"tenantId"`
			} `json:"obligations"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal v3 obligations: %v\nbody: %s", err, rec.Body.String())
		}
		if len(doc.Obligations) != 1 || doc.Obligations[0].ResourceType != "Order" || doc.Obligations[0].Role != "ROLE_A" || doc.Obligations[0].TenantID != "tenant-a" {
			t.Errorf("GET /access/v3/config/obligations = %+v, want [{ResourceType:Order Role:ROLE_A TenantID:tenant-a}]", doc.Obligations)
		}
	}
}

// Receipt-time hold budget and post-expiry straddling behavior on GET and HEAD
// /access/v3/config/polling (ADR-0110 R8, R10, R11).
func TestPolling_ReceiptTimeAndPostExpiryStraddling(t *testing.T) {
	config := migratedDatabase(t)

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			t.Run("already_expired_matching_returns_204_without_poll_slot", func(t *testing.T) {
				base := time.Now()
				var mu sync.Mutex
				now := base
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return now
				}
				advance := func(d time.Duration) {
					mu.Lock()
					now = now.Add(d)
					mu.Unlock()
				}

				dt := staticDefaultTenant("acme")
				// Guard captures receivedAt = base during Authenticate, then we
				// advance the clock by 2s inside a custom verifier-like wrapper
				// by advancing right after Authenticate records receivedAt.
				g, err := access.New(access.Config{
					Verifier:           getTestAuth().verifier,
					DefaultTenant:      dt,
					PolicyManagerRoles: []string{testPolicyManagerRole},
					RefusalLog:         discardLog{},
					AuditLog:           discardLog{},
					CEFLog:             discardLog{},
					Registerer:         prometheus.NewRegistry(),
					Now: func() time.Time {
						t0 := clock()
						// Simulate slow on-demand JWKS load past the 1s hold.
						advance(2 * time.Second)
						return t0
					},
				})
				if err != nil {
					t.Fatalf("access.New: %v", err)
				}
				srv := New(poolOn(t, config), discardLog{}, g, dt)
				srv.pollNow = clock
				srv.pollMaxHold = time.Second
				srv.pollMaxConcurrent = 1
				// Occupy the single poll slot to prove already-expired does NOT take a slot.
				srv.heldPolls.Store(1)
				mux := handlerFor(t, srv.PublicPort())

				// Fetch current hashes first.
				hashes := fetchWiringV3Hashes(t, mux)
				var comparisons int
				srv.onPollAfterPolicySets = func() {
					comparisons++
				}
				pollPath := "/access/v3/config/polling?policy_sets_hash=" + hashes.ps + "&pips_hash=" + hashes.pip + "&obligations_hash=" + hashes.obl + "&timeout=1"
				rec := do(t, mux, method, pollPath, "")
				if rec.Code != http.StatusNoContent {
					t.Errorf("%s already-expired matching = %d %s, want 204", method, rec.Code, rec.Body)
				}
				if comparisons != 1 {
					t.Errorf("%s already-expired matching comparisons = %d, want 1", method, comparisons)
				}
			})

			t.Run("already_expired_changed_returns_200", func(t *testing.T) {
				base := time.Now()
				var mu sync.Mutex
				now := base
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return now
				}
				dt := staticDefaultTenant("acme")
				g, err := access.New(access.Config{
					Verifier:           getTestAuth().verifier,
					DefaultTenant:      dt,
					PolicyManagerRoles: []string{testPolicyManagerRole},
					RefusalLog:         discardLog{},
					AuditLog:           discardLog{},
					CEFLog:             discardLog{},
					Registerer:         prometheus.NewRegistry(),
					Now: func() time.Time {
						mu.Lock()
						t0 := now
						now = now.Add(2 * time.Second)
						mu.Unlock()
						return t0
					},
				})
				if err != nil {
					t.Fatalf("access.New: %v", err)
				}
				srv := New(poolOn(t, config), discardLog{}, g, dt)
				srv.pollNow = clock
				srv.pollMaxHold = time.Second
				mux := handlerFor(t, srv.PublicPort())

				rec := do(t, mux, method, "/access/v3/config/polling?timeout=1", "")
				if rec.Code != http.StatusOK {
					t.Errorf("%s already-expired changed = %d %s, want 200", method, rec.Code, rec.Body)
				}
			})

			t.Run("already_expired_db_timeout_returns_503", func(t *testing.T) {
				base := time.Now()
				var mu sync.Mutex
				now := base
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return now
				}
				advance := func(d time.Duration) {
					mu.Lock()
					now = now.Add(d)
					mu.Unlock()
				}
				dt := staticDefaultTenant("acme")
				g, err := access.New(access.Config{
					Verifier:           getTestAuth().verifier,
					DefaultTenant:      dt,
					PolicyManagerRoles: []string{testPolicyManagerRole},
					RefusalLog:         discardLog{},
					AuditLog:           discardLog{},
					CEFLog:             discardLog{},
					Registerer:         prometheus.NewRegistry(),
					Now: func() time.Time {
						t0 := clock()
						advance(2 * time.Second)
						return t0
					},
				})
				if err != nil {
					t.Fatalf("access.New: %v", err)
				}
				srv := New(poolOn(t, config), discardLog{}, g, dt)
				srv.pollNow = clock
				srv.pollMaxHold = time.Second
				srv.pollInitialCheckTimeout = 5 * time.Second
				srv.pollFinalCheckTimeout = 500 * time.Millisecond
				var comparisons int
				srv.onPollAfterPolicySets = func() {
					comparisons++
					// Advance 600ms: exceeds pollFinalCheckTimeout (500ms) while
					// staying under pollInitialCheckTimeout (5s).
					advance(600 * time.Millisecond)
				}
				mux := handlerFor(t, srv.PublicPort())

				rec := do(t, mux, method, "/access/v3/config/polling?timeout=1", "")
				if rec.Code != http.StatusServiceUnavailable {
					t.Errorf("%s already-expired DB timeout = %d %s, want 503", method, rec.Code, rec.Body)
				}
				if comparisons != 1 {
					t.Errorf("%s already-expired DB timeout comparisons = %d, want 1", method, comparisons)
				}
			})

			t.Run("straddling_holdEnd_runs_final_check_without_slot_and_bounds_by_finalDeadline", func(t *testing.T) {
				base := time.Now()
				var mu sync.Mutex
				now := base
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return now
				}
				advance := func(d time.Duration) {
					mu.Lock()
					now = now.Add(d)
					mu.Unlock()
				}
				dt := staticDefaultTenant("acme")
				g, err := access.New(access.Config{
					Verifier:           getTestAuth().verifier,
					DefaultTenant:      dt,
					PolicyManagerRoles: []string{testPolicyManagerRole},
					RefusalLog:         discardLog{},
					AuditLog:           discardLog{},
					CEFLog:             discardLog{},
					Registerer:         prometheus.NewRegistry(),
					Now: func() time.Time {
						t0 := clock()
						// Leave 100ms remaining (< pollFinalCheckTimeout 500ms).
						advance(900 * time.Millisecond)
						return t0
					},
				})
				if err != nil {
					t.Fatalf("access.New: %v", err)
				}
				srv := New(poolOn(t, config), discardLog{}, g, dt)
				srv.pollNow = clock
				srv.pollMaxHold = time.Second
				srv.pollFinalCheckTimeout = 500 * time.Millisecond
				srv.pollMaxConcurrent = 1
				srv.heldPolls.Store(1) // Occupy all slots.

				var rechecks int
				srv.onPollReCheck = func(reason pollCheckReason) {
					if reason == pollCheckFinal {
						rechecks++
					}
				}
				// Fetch current hashes using a fresh un-clock-skewed server.
				hashes := fetchWiringV3Hashes(t, handlerFor(t, newServer(t, poolOn(t, config), discardLog{}, "acme").PublicPort()))

				// Advance clock across holdEnd (still before finalDeadline) on the
				// first DB open call to simulate the initial check straddling holdEnd.
				var openOnce sync.Once
				baseOpen := poolOn(t, config)
				srv.SetPollOpen(func(ctx context.Context) (*bun.DB, error) {
					openOnce.Do(func() { advance(200 * time.Millisecond) }) // now = base + 1.1s (holdEnd=1.0s, finalDeadline=1.5s)
					return baseOpen(ctx)
				})

				mux := handlerFor(t, srv.PublicPort())
				pollPath := "/access/v3/config/polling?policy_sets_hash=" + hashes.ps + "&pips_hash=" + hashes.pip + "&obligations_hash=" + hashes.obl + "&timeout=1"
				rec := do(t, mux, method, pollPath, "")
				if rec.Code != http.StatusNoContent {
					t.Errorf("%s straddling unchanged = %d %s, want 204", method, rec.Code, rec.Body)
				}
				if rechecks != 1 {
					t.Errorf("%s straddling final rechecks = %d, want 1", method, rechecks)
				}
			})

			t.Run("straddling_past_finalDeadline_returns_503", func(t *testing.T) {
				base := time.Now()
				var mu sync.Mutex
				now := base
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return now
				}
				advance := func(d time.Duration) {
					mu.Lock()
					now = now.Add(d)
					mu.Unlock()
				}
				dt := staticDefaultTenant("acme")
				g, err := access.New(access.Config{
					Verifier:           getTestAuth().verifier,
					DefaultTenant:      dt,
					PolicyManagerRoles: []string{testPolicyManagerRole},
					RefusalLog:         discardLog{},
					AuditLog:           discardLog{},
					CEFLog:             discardLog{},
					Registerer:         prometheus.NewRegistry(),
					Now: func() time.Time {
						t0 := clock()
						// Leave 100ms remaining (holdEnd=base+1.0s, initialDeadline=base+1.4s, finalDeadline=base+1.5s).
						advance(900 * time.Millisecond)
						return t0
					},
				})
				if err != nil {
					t.Fatalf("access.New: %v", err)
				}
				srv := New(poolOn(t, config), discardLog{}, g, dt)
				srv.pollNow = clock
				srv.pollMaxHold = time.Second
				srv.pollFinalCheckTimeout = 500 * time.Millisecond

				hashes := fetchWiringV3Hashes(t, handlerFor(t, newServer(t, poolOn(t, config), discardLog{}, "acme").PublicPort()))

				var (
					rechecks    int
					initialOnce sync.Once
				)
				srv.onPollReCheck = func(reason pollCheckReason) {
					if reason == pollCheckFinal {
						rechecks++
						// Advance 400ms to base+1.5s (>= finalDeadline base+1.5s,
						// strictly less than base+1.1s+500ms) right before
						// pollCollectionHashes(ctx, finalDeadline), proving the
						// original finalDeadline bounds the post-expiry check
						// rather than initialDeadline or a fresh 500ms window.
						advance(400 * time.Millisecond)
					}
				}
				baseOpen := poolOn(t, config)
				srv.SetPollOpen(func(ctx context.Context) (*bun.DB, error) {
					// Initial check crosses holdEnd to base+1.1s (< initialDeadline base+1.4s).
					initialOnce.Do(func() { advance(200 * time.Millisecond) })
					return baseOpen(ctx)
				})

				mux := handlerFor(t, srv.PublicPort())
				pollPath := "/access/v3/config/polling?policy_sets_hash=" + hashes.ps + "&pips_hash=" + hashes.pip + "&obligations_hash=" + hashes.obl + "&timeout=1"
				rec := do(t, mux, method, pollPath, "")
				if rec.Code != http.StatusServiceUnavailable {
					t.Errorf("%s straddling past finalDeadline = %d %s, want 503", method, rec.Code, rec.Body)
				}
				if rechecks != 1 {
					t.Errorf("%s straddling past finalDeadline rechecks = %d, want 1", method, rechecks)
				}
			})

			t.Run("straddling_past_finalDeadline_before_guard_returns_503_with_zero_rechecks", func(t *testing.T) {
				base := time.Now()
				var (
					mu            sync.Mutex
					now           = base
					initialDone   bool
					exitCheckSeen bool
				)
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					t0 := now
					if initialDone && !exitCheckSeen {
						// Return base+1.1s to pollCollectionHashes's exit check so
						// the initial comparison succeeds (< initialDeadline 1.4s),
						// then jump to base+1.5s (>= finalDeadline) before
						// handleV3Polling checks holdEnd and finalDeadline.
						exitCheckSeen = true
						now = base.Add(1500 * time.Millisecond)
					}
					return t0
				}
				dt := staticDefaultTenant("acme")
				g, err := access.New(access.Config{
					Verifier:           getTestAuth().verifier,
					DefaultTenant:      dt,
					PolicyManagerRoles: []string{testPolicyManagerRole},
					RefusalLog:         discardLog{},
					AuditLog:           discardLog{},
					CEFLog:             discardLog{},
					Registerer:         prometheus.NewRegistry(),
					Now: func() time.Time {
						mu.Lock()
						defer mu.Unlock()
						t0 := now
						// holdEnd=base+1.0s, initialDeadline=base+1.4s, finalDeadline=base+1.5s.
						now = now.Add(900 * time.Millisecond)
						return t0
					},
				})
				if err != nil {
					t.Fatalf("access.New: %v", err)
				}
				srv := New(poolOn(t, config), discardLog{}, g, dt)
				srv.pollNow = clock
				srv.pollMaxHold = time.Second
				srv.pollFinalCheckTimeout = 500 * time.Millisecond

				hashes := fetchWiringV3Hashes(t, handlerFor(t, newServer(t, poolOn(t, config), discardLog{}, "acme").PublicPort()))

				var (
					comparisons int
					rechecks    int
				)
				srv.onPollAfterPolicySets = func() {
					mu.Lock()
					comparisons++
					now = base.Add(1100 * time.Millisecond)
					initialDone = true
					mu.Unlock()
				}
				srv.onPollReCheck = func(reason pollCheckReason) {
					if reason == pollCheckFinal {
						rechecks++
					}
				}

				mux := handlerFor(t, srv.PublicPort())
				pollPath := "/access/v3/config/polling?policy_sets_hash=" + hashes.ps + "&pips_hash=" + hashes.pip + "&obligations_hash=" + hashes.obl + "&timeout=1"
				rec := do(t, mux, method, pollPath, "")
				if rec.Code != http.StatusServiceUnavailable {
					t.Errorf("%s straddling past finalDeadline before guard = %d %s, want 503", method, rec.Code, rec.Body)
				}
				if comparisons != 1 {
					t.Errorf("%s straddling past finalDeadline before guard comparisons = %d, want 1", method, comparisons)
				}
				if rechecks != 0 {
					t.Errorf("%s straddling past finalDeadline before guard rechecks = %d, want 0", method, rechecks)
				}
			})

			t.Run("straddling_between_initial_and_final_deadline_returns_204", func(t *testing.T) {
				base := time.Now()
				var mu sync.Mutex
				now := base
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return now
				}
				advance := func(d time.Duration) {
					mu.Lock()
					now = now.Add(d)
					mu.Unlock()
				}
				dt := staticDefaultTenant("acme")
				g, err := access.New(access.Config{
					Verifier:           getTestAuth().verifier,
					DefaultTenant:      dt,
					PolicyManagerRoles: []string{testPolicyManagerRole},
					RefusalLog:         discardLog{},
					AuditLog:           discardLog{},
					CEFLog:             discardLog{},
					Registerer:         prometheus.NewRegistry(),
					Now: func() time.Time {
						t0 := clock()
						// holdEnd=base+1.0s, initialDeadline=base+1.4s, finalDeadline=base+1.5s.
						advance(900 * time.Millisecond)
						return t0
					},
				})
				if err != nil {
					t.Fatalf("access.New: %v", err)
				}
				srv := New(poolOn(t, config), discardLog{}, g, dt)
				srv.pollNow = clock
				srv.pollMaxHold = time.Second
				srv.pollFinalCheckTimeout = 500 * time.Millisecond

				hashes := fetchWiringV3Hashes(t, handlerFor(t, newServer(t, poolOn(t, config), discardLog{}, "acme").PublicPort()))

				var (
					rechecks    int
					initialOnce sync.Once
				)
				srv.onPollReCheck = func(reason pollCheckReason) {
					if reason == pollCheckFinal {
						rechecks++
						// Advance 350ms to base+1.45s (> initialDeadline base+1.4s,
						// < finalDeadline base+1.5s), proving the post-expiry check
						// uses finalDeadline rather than initialDeadline.
						advance(350 * time.Millisecond)
					}
				}
				baseOpen := poolOn(t, config)
				srv.SetPollOpen(func(ctx context.Context) (*bun.DB, error) {
					initialOnce.Do(func() { advance(200 * time.Millisecond) })
					return baseOpen(ctx)
				})

				mux := handlerFor(t, srv.PublicPort())
				pollPath := "/access/v3/config/polling?policy_sets_hash=" + hashes.ps + "&pips_hash=" + hashes.pip + "&obligations_hash=" + hashes.obl + "&timeout=1"
				rec := do(t, mux, method, pollPath, "")
				if rec.Code != http.StatusNoContent {
					t.Errorf("%s straddling between initialDeadline and finalDeadline = %d %s, want 204", method, rec.Code, rec.Body)
				}
				if rechecks != 1 {
					t.Errorf("%s straddling between initialDeadline and finalDeadline rechecks = %d, want 1", method, rechecks)
				}
			})

			t.Run("straddling_intervening_commit_returns_200", func(t *testing.T) {
				subCfg := migratedDatabase(t)
				base := time.Now()
				var mu sync.Mutex
				now := base
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return now
				}
				advance := func(d time.Duration) {
					mu.Lock()
					now = now.Add(d)
					mu.Unlock()
				}
				dt := staticDefaultTenant("acme")
				g, err := access.New(access.Config{
					Verifier:           getTestAuth().verifier,
					DefaultTenant:      dt,
					PolicyManagerRoles: []string{testPolicyManagerRole},
					RefusalLog:         discardLog{},
					AuditLog:           discardLog{},
					CEFLog:             discardLog{},
					Registerer:         prometheus.NewRegistry(),
					Now: func() time.Time {
						t0 := clock()
						advance(900 * time.Millisecond)
						return t0
					},
				})
				if err != nil {
					t.Fatalf("access.New: %v", err)
				}
				srv := New(poolOn(t, subCfg), discardLog{}, g, dt)
				srv.pollNow = clock
				srv.pollMaxHold = time.Second
				srv.pollFinalCheckTimeout = 500 * time.Millisecond

				writerMux := handlerFor(t, newServer(t, poolOn(t, subCfg), discardLog{}, "acme").PublicPort())
				hashes := fetchWiringV3Hashes(t, writerMux)

				var (
					rechecks    int
					initialOnce sync.Once
				)
				srv.onPollReCheck = func(reason pollCheckReason) {
					if reason == pollCheckFinal {
						rechecks++
						// Commit a policy change before the post-expiry check reads.
						wrec := do(t, writerMux, http.MethodPut, "/access/v1/simplifiedPolicies/domainPolicies/straddle",
							`[{"component":"straddle","resourceType":"ORDER","operation":"READ","roles":["ROLE_READ"]}]`)
						if wrec.Code != http.StatusOK {
							t.Errorf("intervening PUT status = %d %s, want 200", wrec.Code, wrec.Body)
						}
					}
				}
				baseOpen := poolOn(t, subCfg)
				srv.SetPollOpen(func(ctx context.Context) (*bun.DB, error) {
					initialOnce.Do(func() { advance(200 * time.Millisecond) })
					return baseOpen(ctx)
				})

				mux := handlerFor(t, srv.PublicPort())
				pollPath := "/access/v3/config/polling?policy_sets_hash=" + hashes.ps + "&pips_hash=" + hashes.pip + "&obligations_hash=" + hashes.obl + "&timeout=1"
				rec := do(t, mux, method, pollPath, "")
				if rec.Code != http.StatusOK {
					t.Errorf("%s straddling intervening commit = %d %s, want 200", method, rec.Code, rec.Body)
				}
				if rechecks != 1 {
					t.Errorf("%s straddling intervening commit rechecks = %d, want 1", method, rechecks)
				}
				if method == http.MethodGet && !strings.Contains(rec.Body.String(), `"policySetsUpdated":true`) {
					t.Errorf("GET straddling 200 body = %q, want policySetsUpdated:true", rec.Body.String())
				}
				if method == http.MethodHead && rec.Body.Len() != 0 {
					t.Errorf("HEAD straddling 200 body = %q, want empty", rec.Body.String())
				}
			})

			t.Run("straddling_shutdown_returns_204_with_connection_close", func(t *testing.T) {
				base := time.Now()
				var mu sync.Mutex
				now := base
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return now
				}
				advance := func(d time.Duration) {
					mu.Lock()
					now = now.Add(d)
					mu.Unlock()
				}
				dt := staticDefaultTenant("acme")
				g, err := access.New(access.Config{
					Verifier:           getTestAuth().verifier,
					DefaultTenant:      dt,
					PolicyManagerRoles: []string{testPolicyManagerRole},
					RefusalLog:         discardLog{},
					AuditLog:           discardLog{},
					CEFLog:             discardLog{},
					Registerer:         prometheus.NewRegistry(),
					Now: func() time.Time {
						t0 := clock()
						advance(900 * time.Millisecond)
						return t0
					},
				})
				if err != nil {
					t.Fatalf("access.New: %v", err)
				}
				srv := New(poolOn(t, config), discardLog{}, g, dt)
				srv.pollNow = clock
				srv.pollMaxHold = time.Second
				srv.pollFinalCheckTimeout = 500 * time.Millisecond

				hashes := fetchWiringV3Hashes(t, handlerFor(t, newServer(t, poolOn(t, config), discardLog{}, "acme").PublicPort()))

				var (
					rechecks    int
					initialOnce sync.Once
				)
				srv.onPollReCheck = func(reason pollCheckReason) {
					if reason == pollCheckFinal {
						rechecks++
						srv.Stop()
					}
				}
				baseOpen := poolOn(t, config)
				srv.SetPollOpen(func(ctx context.Context) (*bun.DB, error) {
					initialOnce.Do(func() { advance(200 * time.Millisecond) })
					return baseOpen(ctx)
				})

				ln := serve(t, context.Background(), srv.PublicPort(), discardLog{})
				pollPath := "/access/v3/config/polling?policy_sets_hash=" + hashes.ps + "&pips_hash=" + hashes.pip + "&obligations_hash=" + hashes.obl + "&timeout=1"
				client := &http.Client{
					Transport: &http.Transport{
						DialContext: func(context.Context, string, string) (net.Conn, error) {
							return ln.Dial()
						},
					},
				}
				req, err := http.NewRequest(method, "http://policy-admin"+pollPath, nil)
				if err != nil {
					t.Fatalf("NewRequest: %v", err)
				}
				req.Header.Set("Authorization", testAuthHeader())
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("%s straddling shutdown: %v", method, err)
				}
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNoContent {
					t.Errorf("%s straddling shutdown = %d %s, want 204", method, resp.StatusCode, raw)
				}
				if rechecks != 1 {
					t.Errorf("%s straddling shutdown rechecks = %d, want 1", method, rechecks)
				}
				if len(raw) != 0 {
					t.Errorf("%s straddling shutdown body = %q, want empty", method, raw)
				}
				if !resp.Close {
					t.Errorf("%s straddling shutdown resp.Close = false, want true (Connection: close)", method)
				}
			})

			t.Run("normal_remaining_budget_returns_503_at_capacity", func(t *testing.T) {
				srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
				srv.pollMaxConcurrent = 1
				srv.heldPolls.Store(1)
				mux := handlerFor(t, srv.PublicPort())
				hashes := fetchWiringV3Hashes(t, mux)
				pollPath := "/access/v3/config/polling?policy_sets_hash=" + hashes.ps + "&pips_hash=" + hashes.pip + "&obligations_hash=" + hashes.obl + "&timeout=5"
				rec := do(t, mux, method, pollPath, "")
				if rec.Code != http.StatusServiceUnavailable {
					t.Errorf("%s normal budget at capacity = %d %s, want 503", method, rec.Code, rec.Body)
				}
			})
		})
	}
}

type v3HashTriple struct {
	ps  string
	pip string
	obl string
}

func fetchWiringV3Hashes(t *testing.T, mux http.Handler) v3HashTriple {
	t.Helper()
	hashOf := func(path string) string {
		rec := do(t, mux, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s, want 200", path, rec.Code, rec.Body)
		}
		var env struct {
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || len(env.Hash) != v3HashHexLen {
			t.Fatalf("GET %s invalid hash %q: %v", path, env.Hash, err)
		}
		return env.Hash
	}
	return v3HashTriple{
		ps:  hashOf("/access/v3/config/policySets"),
		pip: hashOf("/access/v3/config/pips"),
		obl: hashOf("/access/v3/config/obligations"),
	}
}
