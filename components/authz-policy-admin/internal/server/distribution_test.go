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
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/pgstart"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/schema"
	"authz-agent/components/authz-policy-admin/internal/validate"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/policyir"
)

func strPtr(s string) *string { return &s }

func readDBCollectionSizeConn(t *testing.T, conn *pgx.Conn, form string) collectionSize {
	t.Helper()
	var sz collectionSize
	if err := conn.QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM collection_sizes WHERE form = $1`, form,
	).Scan(&sz.itemBytes, &sz.itemCount); err != nil {
		t.Fatalf("read collection_sizes %s: %v", form, err)
	}
	return sz
}

func readDBCollectionSize(t *testing.T, config *pgx.ConnConfig, form string) collectionSize {
	t.Helper()
	return readDBCollectionSizeConn(t, pgtest.Connect(t, config), form)
}

func readDBTenantCollectionSize(t *testing.T, config *pgx.ConnConfig, tenant, form string) (collectionSize, bool) {
	t.Helper()
	var sz collectionSize
	err := pgtest.Connect(t, config).QueryRow(context.Background(),
		`SELECT item_bytes, item_count FROM tenant_collection_sizes WHERE tenant = $1 AND form = $2`,
		tenant, form,
	).Scan(&sz.itemBytes, &sz.itemCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return collectionSize{}, false
	}
	if err != nil {
		t.Fatalf("read tenant_collection_sizes (%s, %s): %v", tenant, form, err)
	}
	return sz, true
}

func TestV3Cache_SingleflightCoalesces100ConcurrentRequests(t *testing.T) {
	for _, tc := range []struct {
		name        string
		writeMethod string
		writePath   string
		writeBody   string
		wantWrite   int
		v3Path      string
	}{
		{
			name:        "policySets",
			writeMethod: http.MethodPut,
			writePath:   policiesPath + "billing",
			writeBody:   billingPolicies,
			wantWrite:   http.StatusOK,
			v3Path:      v3PolicySetsPath,
		},
		{
			name:        "pips",
			writeMethod: http.MethodPut,
			writePath:   pipsPath + "billing",
			writeBody:   tenantPIP,
			wantWrite:   http.StatusCreated,
			v3Path:      v3PIPsPath,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := migratedDatabase(t)
			srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
			var rebuilds atomic.Int64
			if tc.name == "policySets" {
				srv.policySetsCache.onRebuild = func() { rebuilds.Add(1) }
			} else {
				srv.pipsCache.onRebuild = func() { rebuilds.Add(1) }
			}
			mux := handlerFor(t, srv.PublicPort())

			// Warm cache at revision 0.
			initial := request(t, mux, http.MethodGet, tc.v3Path, "")
			if initial.Code != http.StatusOK {
				t.Fatalf("initial GET %s = %d %s, want 200", tc.v3Path, initial.Code, initial.Body)
			}
			if got := rebuilds.Load(); got != 1 {
				t.Fatalf("rebuilds after warm = %d, want 1", got)
			}

			// Repeated reads without a write perform zero rebuilds.
			for range 5 {
				rec := request(t, mux, http.MethodGet, tc.v3Path, "")
				if rec.Code != http.StatusOK || rec.Body.String() != initial.Body.String() {
					t.Fatalf("cached GET %s = %d %s, want 200 %s", tc.v3Path, rec.Code, rec.Body, initial.Body)
				}
			}
			if got := rebuilds.Load(); got != 1 {
				t.Fatalf("rebuilds after 5 cache hits = %d, want 1", got)
			}

			// Commit a write so revision advances to 1.
			if rec := request(t, mux, tc.writeMethod, tc.writePath, tc.writeBody); rec.Code != tc.wantWrite {
				t.Fatalf("write %s = %d %s, want %d", tc.writePath, rec.Code, rec.Body, tc.wantWrite)
			}

			// Hold the first rebuild briefly inside afterRevision so all 100
			// concurrent callers coalesce on one singleflight rebuild.
			const n = 100
			entered := make(chan struct{})
			release := make(chan struct{})
			var waitersAttached sync.WaitGroup
			waitersAttached.Add(n - 1)
			if tc.name == "policySets" {
				srv.policySetsCache.onWait = waitersAttached.Done
			} else {
				srv.pipsCache.onWait = waitersAttached.Done
			}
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
					rec := request(t, mux, http.MethodGet, tc.v3Path, "")
					codes[idx] = rec.Code
					bodies[idx] = rec.Body.String()
				}(i)
			}
			<-entered
			waitersAttached.Wait()
			close(release)
			wg.Wait()

			if got := rebuilds.Load(); got != 2 {
				t.Errorf("rebuilds after 100 concurrent GETs = %d (total), want 2 (1 initial + 1 post-write)", got)
			}
			wantBody := bodies[0]
			if wantBody == initial.Body.String() {
				t.Errorf("post-write GET body equals pre-write body %s", wantBody)
			}
			for i := range n {
				if codes[i] != http.StatusOK || bodies[i] != wantBody {
					t.Errorf("caller %d got %d %s, want 200 %s", i, codes[i], bodies[i], wantBody)
				}
			}
		})
	}
}

func TestV3Cache_EdgeCasesAndConcurrency(t *testing.T) {
	t.Run("write committing mid-rebuild triggers fresh rebuild and newer snapshot is never replaced", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		var rebuilds atomic.Int64
		srv.policySetsCache.onRebuild = func() { rebuilds.Add(1) }
		mux := handlerFor(t, srv.PublicPort())

		if rec := request(t, mux, http.MethodPut, policiesPath+"billing", billingPolicies); rec.Code != http.StatusOK {
			t.Fatalf("seed billing = %d %s", rec.Code, rec.Body)
		}

		// Pause the first rebuild inside REPEATABLE READ, commit a second write
		// (orders), then let a second caller arrive needing revision 2.
		inBuild := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		srv.st.afterRevision = func() {
			once.Do(func() {
				close(inBuild)
				<-release
			})
		}

		firstCh := make(chan string, 1)
		go func() {
			firstCh <- request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.String()
		}()
		<-inBuild

		secondAttached := make(chan struct{})
		srv.policySetsCache.onWait = func() { close(secondAttached) }

		if rec := request(t, mux, http.MethodPut, policiesPath+"orders", ordersPolicies); rec.Code != http.StatusOK {
			t.Fatalf("seed orders = %d %s", rec.Code, rec.Body)
		}
		secondCh := make(chan string, 1)
		go func() {
			secondCh <- request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.String()
		}()
		<-secondAttached
		close(release)

		firstBody := <-firstCh
		secondBody := <-secondCh
		if strings.Contains(firstBody, "Ticket") {
			t.Errorf("first rebuild (started before orders PUT) saw Ticket: %s", firstBody)
		}
		if !strings.Contains(secondBody, "Ticket") {
			t.Errorf("second caller (started after orders PUT) missed Ticket: %s", secondBody)
		}
		if got := rebuilds.Load(); got != 2 {
			t.Errorf("rebuilds = %d, want 2", got)
		}
		// Cache must now hold revision 2, not revision 1.
		after := request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.String()
		if after != secondBody {
			t.Errorf("cached snapshot after both rebuilds = %s, want revision 2 %s", after, secondBody)
		}
	})

	t.Run("leader DB error fails all concurrent waiters in one wave", func(t *testing.T) {
		var cache collectionCache[int]
		var calls atomic.Int64
		started := make(chan struct{})
		release := make(chan struct{})
		dbErr := wrapDBUnavailable(errors.New("db timeout: " + context.DeadlineExceeded.Error()))

		const n = 10
		var waitersAttached sync.WaitGroup
		waitersAttached.Add(n - 1)
		cache.onWait = waitersAttached.Done
		errs := make([]error, n)
		var wg sync.WaitGroup
		wg.Add(n)
		for i := range n {
			go func(idx int) {
				defer wg.Done()
				_, errs[idx] = cache.get(context.Background(), 1, func(context.Context) (*int, int64, error) {
					if calls.Add(1) == 1 {
						close(started)
						<-release
					}
					return nil, 0, dbErr
				})
			}(i)
		}
		<-started
		waitersAttached.Wait()
		close(release)
		wg.Wait()

		if got := calls.Load(); got != 1 {
			t.Errorf("build calls = %d, want 1 (all waiters fail together in one wave)", got)
		}
		for i, err := range errs {
			if !errors.Is(err, dbErr) {
				t.Errorf("waiter %d err = %v, want %v", i, err, dbErr)
			}
		}
	})

	t.Run("leader context cancellation lets active waiter retry and succeed", func(t *testing.T) {
		var cache collectionCache[int]
		var calls atomic.Int64
		leaderStarted := make(chan struct{})
		leaderCtx, cancelLeader := context.WithCancel(context.Background())

		build := func(ctx context.Context) (*int, int64, error) {
			if calls.Add(1) == 1 {
				close(leaderStarted)
				<-ctx.Done()
				return nil, 0, wrapDBUnavailable(ctx.Err())
			}
			v := 42
			return &v, 1, nil
		}

		leaderErrCh := make(chan error, 1)
		go func() {
			_, err := cache.get(leaderCtx, 1, build)
			leaderErrCh <- err
		}()
		<-leaderStarted

		waiterAttached := make(chan struct{})
		cache.onWait = func() { close(waiterAttached) }
		waiterValCh := make(chan int, 1)
		waiterErrCh := make(chan error, 1)
		go func() {
			v, err := cache.get(context.Background(), 1, build)
			if err != nil {
				waiterErrCh <- err
				return
			}
			waiterValCh <- *v
		}()
		<-waiterAttached
		cancelLeader()

		if err := <-leaderErrCh; !errors.Is(err, context.Canceled) {
			t.Errorf("leader err = %v, want context.Canceled", err)
		}
		select {
		case err := <-waiterErrCh:
			t.Fatalf("active waiter failed after leader cancel: %v", err)
		case val := <-waiterValCh:
			if val != 42 {
				t.Errorf("waiter value = %d, want 42", val)
			}
		}
		if got := calls.Load(); got != 2 {
			t.Errorf("build calls = %d, want 2", got)
		}
	})

	t.Run("waiter cancellation returns promptly without aborting leader", func(t *testing.T) {
		var cache collectionCache[int]
		started := make(chan struct{})
		release := make(chan struct{})
		build := func(context.Context) (*int, int64, error) {
			close(started)
			<-release
			v := 7
			return &v, 1, nil
		}

		leaderVal := make(chan int, 1)
		go func() {
			v, err := cache.get(context.Background(), 1, build)
			if err == nil && v != nil {
				leaderVal <- *v
			}
		}()
		<-started

		waiterAttached := make(chan struct{})
		cache.onWait = func() { close(waiterAttached) }
		waiterCtx, cancelWaiter := context.WithCancel(context.Background())
		waiterErr := make(chan error, 1)
		go func() {
			_, err := cache.get(waiterCtx, 1, build)
			waiterErr <- err
		}()
		<-waiterAttached
		cancelWaiter()

		err := <-waiterErr
		var unavail dbUnavailableError
		if !errors.As(err, &unavail) || !errors.Is(err, context.Canceled) {
			t.Errorf("canceled waiter err = %v, want dbUnavailableError wrapping context.Canceled", err)
		}
		close(release)
		if got := <-leaderVal; got != 7 {
			t.Errorf("leader val = %d, want 7", got)
		}
	})

	t.Run("leader panic unblocks waiters with error and does not poison cache", func(t *testing.T) {
		var cache collectionCache[int]
		started := make(chan struct{})
		release := make(chan struct{})

		leaderPanicked := make(chan any, 1)
		go func() {
			defer func() {
				leaderPanicked <- recover()
			}()
			_, _ = cache.get(context.Background(), 0, func(context.Context) (*int, int64, error) {
				close(started)
				<-release
				panic("boom")
			})
		}()
		<-started

		waiterAttached := make(chan struct{})
		cache.onWait = func() { close(waiterAttached) }
		waiterErr := make(chan error, 1)
		go func() {
			_, err := cache.get(context.Background(), 0, func(context.Context) (*int, int64, error) {
				t.Error("waiter unexpectedly ran build before leader panicked")
				return nil, 0, nil
			})
			waiterErr <- err
		}()
		<-waiterAttached
		close(release)

		if r := <-leaderPanicked; r != "boom" {
			t.Errorf("leader panic = %v, want boom", r)
		}
		if err := <-waiterErr; err == nil || !strings.Contains(err.Error(), "panicked") {
			t.Errorf("waiter err = %v, want panic error", err)
		}
		// Cache must remain cold (not poisoned with nil at rev 0); next call rebuilds cleanly.
		v, err := cache.get(context.Background(), 0, func(context.Context) (*int, int64, error) {
			val := 99
			return &val, 0, nil
		})
		if err != nil || v == nil || *v != 99 {
			t.Errorf("subsequent get after panic = (%v, %v), want (99, nil)", v, err)
		}
	})

	t.Run("fast-path cache hits overlap concurrent snapshot installation without data race", func(t *testing.T) {
		var cache collectionCache[int]
		v0 := 1
		if _, err := cache.get(context.Background(), 1, func(context.Context) (*int, int64, error) {
			return &v0, 1, nil
		}); err != nil {
			t.Fatalf("seed cache: %v", err)
		}

		var wg sync.WaitGroup
		stop := make(chan struct{})
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
						v, err := cache.get(context.Background(), 1, func(context.Context) (*int, int64, error) {
							return &v0, 1, nil
						})
						if err != nil || v == nil || *v < 1 {
							t.Errorf("fast-path get = (%v, %v), want >= 1", v, err)
							return
						}
					}
				}
			}()
		}
		for rev := int64(2); rev <= 25; rev++ {
			r := rev
			if _, err := cache.get(context.Background(), r, func(context.Context) (*int, int64, error) {
				val := int(r)
				return &val, r, nil
			}); err != nil {
				t.Fatalf("install rev %d: %v", r, err)
			}
		}
		close(stop)
		wg.Wait()
	})

	t.Run("older rebuild never replaces a newer cached snapshot", func(t *testing.T) {
		var cache collectionCache[int]
		v2 := 20
		if got, err := cache.get(context.Background(), 2, func(context.Context) (*int, int64, error) {
			return &v2, 2, nil
		}); err != nil || *got != 20 {
			t.Fatalf("install rev 2 = (%v, %v), want (20, nil)", got, err)
		}
		// Force a rebuild requesting rev 3 whose build returns a stale rev 1 snapshot.
		v1 := 10
		if got, err := cache.get(context.Background(), 3, func(context.Context) (*int, int64, error) {
			return &v1, 1, nil
		}); err != nil || *got != 10 {
			t.Fatalf("stale leader build = (%v, %v), want (10, nil)", got, err)
		}
		// Cache must still serve rev 2 (20), not the stale rev 1 (10).
		if got, err := cache.get(context.Background(), 2, func(context.Context) (*int, int64, error) {
			t.Fatal("unexpected rebuild when rev 2 is still cached")
			return nil, 0, nil
		}); err != nil || *got != 20 {
			t.Errorf("cached snapshot after stale rebuild = (%v, %v), want (20, nil)", got, err)
		}
	})
}

func TestV3_CachedSnapshotIsNotServedWhenCollectionStateUnreadable(t *testing.T) {
	config := migratedDatabase(t)
	var failOpen atomic.Bool
	baseOpen := poolOn(t, config)
	srv := newServer(t, func(ctx context.Context) (*bun.DB, error) {
		if failOpen.Load() {
			return nil, errors.New("database unreachable after warm")
		}
		return baseOpen(ctx)
	}, discardLog{}, "acme")
	mux := handlerFor(t, srv.PublicPort())

	// Warm all three collection caches (policySets, pips, obligations).
	for _, path := range []string{v3PolicySetsPath, v4PolicySetsPath, v1ActivePolicySetsPath, v3PIPsPath, v1AllPIPsPath, v3ObligationsPath} {
		if rec := request(t, mux, http.MethodGet, path, ""); rec.Code != http.StatusOK {
			t.Fatalf("warm %s = %d %s", path, rec.Code, rec.Body)
		}
	}

	// Once DB is unreachable, ADR-0110 R8 and R12 require 503 on every
	// collection route rather than stale cache, while /api-version stays 200.
	failOpen.Store(true)
	for _, path := range []string{v3PolicySetsPath, v4PolicySetsPath, v1ActivePolicySetsPath, v3PIPsPath, v1AllPIPsPath, v3ObligationsPath} {
		rec := request(t, mux, http.MethodGet, path, "")
		if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != serviceUnavailableBody {
			t.Errorf("GET %s with unreachable DB = %d %q, want 503 %q", path, rec.Code, rec.Body, serviceUnavailableBody)
		}
	}
	if rec := request(t, mux, http.MethodGet, apiVersionPath, ""); rec.Code != http.StatusOK {
		t.Errorf("GET %s with unreachable DB = %d %q, want 200", apiVersionPath, rec.Code, rec.Body)
	}
}

func TestV3Hash_CanonicalPropertiesAndVectors(t *testing.T) {
	// Empty collection SHA-256 of "[]".
	const wantEmptyHash = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"

	t.Run("empty collections match SHA-256 of []", func(t *testing.T) {
		mux := newTestServer(t)
		ps := v3(t, mux, v3PolicySetsPath)
		pips := v3(t, mux, v3PIPsPath)
		if ps.Hash != wantEmptyHash {
			t.Errorf("empty policySets hash = %q, want %q", ps.Hash, wantEmptyHash)
		}
		if pips.Hash != wantEmptyHash {
			t.Errorf("empty pips hash = %q, want %q", pips.Hash, wantEmptyHash)
		}
	})

	t.Run("policySets hash uses stored canonical form, ignores upload order and resource_types, detects unknown keys and tenants", func(t *testing.T) {
		const (
			setA = `{"policySetId":"11111111-1111-4111-8111-111111111111","name":"A","type":"DEFAULT","domain":"d","status":"ACTIVE","target":"resourceType == 'Order'","combiningAlgorithm":"DENY_UNLESS_PERMIT","policies":[{"policyId":"11111111-1111-4111-8111-111111111112","name":"P","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT","rules":[{"ruleId":"11111111-1111-4111-8111-111111111113","ruleType":"DEFAULT","target":"subject.isM2M","condition":"true","effect":"ALLOW"}]}]}`
			setB = `{"policySetId":"22222222-2222-4222-8222-222222222222","name":"B","type":"DEFAULT","domain":"d","status":"ACTIVE","target":"resourceType == 'Invoice'","combiningAlgorithm":"DENY_UNLESS_PERMIT"}`
		)

		// Compute fixed vector directly from canonical v4 exported JSON (normalized
		// stored-expression form including tenantId and policySets:[]).
		canonA := `{"combiningAlgorithm":"DENY_UNLESS_PERMIT","domain":"d","name":"A","policies":[{"combiningAlgorithm":"DENY_UNLESS_PERMIT","name":"P","policyId":"11111111-1111-4111-8111-111111111112","rules":[{"condition":"true","effect":"ALLOW","ruleId":"11111111-1111-4111-8111-111111111113","ruleType":"DEFAULT","target":"subject.isM2M","tenantId":"acme"}],"target":"true","tenantId":"acme"}],"policySetId":"11111111-1111-4111-8111-111111111111","policySets":[],"status":"ACTIVE","target":"resourceType == 'Order'","tenantId":"acme","type":"DEFAULT"}`
		wantSumA := sha256.Sum256([]byte(`[["acme",` + canonA + `]]`))
		wantHashA := hex.EncodeToString(wantSumA[:])

		c1 := migratedDatabase(t)
		m1 := serverOn(t, c1, discardLog{})
		if rec := request(t, m1, http.MethodPost, importPath, `[`+setA+`]`); rec.Code != http.StatusOK {
			t.Fatalf("import setA = %d %s", rec.Code, rec.Body)
		}
		gotA := v3(t, m1, v3PolicySetsPath)
		if gotA.Hash != wantHashA {
			t.Errorf("fixed policy set hash = %s, want %s", gotA.Hash, wantHashA)
		}

		// Filtered request must carry the exact same collection hash and timestamp.
		gotFiltered := v3(t, m1, v3PolicySetsPath+"?resource_types=Invoice")
		if gotFiltered.Hash != gotA.Hash {
			t.Errorf("filtered hash = %s, want collection hash %s", gotFiltered.Hash, gotA.Hash)
		}
		if gotFiltered.LastModificationTimestamp != gotA.LastModificationTimestamp {
			t.Errorf("filtered lastModificationTimestamp = %q, want %q",
				gotFiltered.LastModificationTimestamp, gotA.LastModificationTimestamp)
		}
		if string(gotFiltered.PolicySets) != "[]" {
			t.Errorf("filtered policySets = %s, want []", gotFiltered.PolicySets)
		}

		// Same document under a different tenant produces a distinct hash.
		cOtherTenant := migratedDatabase(t)
		mOther := serverOn(t, cOtherTenant, discardLog{})
		if rec := request(t, mOther, http.MethodPost, importPath+"?tenant_id=other", `[`+setA+`]`); rec.Code != http.StatusOK {
			t.Fatalf("import setA for other tenant = %d %s", rec.Code, rec.Body)
		}
		if gotOther := v3(t, mOther, v3PolicySetsPath); gotOther.Hash == gotA.Hash {
			t.Errorf("different tenant produced same hash %s", gotOther.Hash)
		}

		// Upload order [A, B] vs [B, A] produces identical hash.
		if rec := request(t, m1, http.MethodPost, importPath, `[`+setA+`,`+setB+`]`); rec.Code != http.StatusOK {
			t.Fatalf("import [A,B] = %d %s", rec.Code, rec.Body)
		}
		c2 := migratedDatabase(t)
		m2 := serverOn(t, c2, discardLog{})
		if rec := request(t, m2, http.MethodPost, importPath, `[`+setB+`,`+setA+`]`); rec.Code != http.StatusOK {
			t.Fatalf("import [B,A] = %d %s", rec.Code, rec.Body)
		}
		hAB := v3(t, m1, v3PolicySetsPath).Hash
		hBA := v3(t, m2, v3PolicySetsPath).Hash
		if hAB != hBA {
			t.Errorf("hash([A,B]) = %s != hash([B,A]) = %s", hAB, hBA)
		}

		// Adding an unknown key changes the hash (and adjacent releases hash the same raw canonical JSON).
		exec(t, c1, `UPDATE policy_sets SET document = jsonb_set(document, '{futureKey}', '"v1"'::jsonb) WHERE id = '11111111-1111-4111-8111-111111111111'`)
		exec(t, c1, `UPDATE collection_state SET revision = revision + 1 WHERE collection = 'policySets'`)
		hUnk := v3(t, m1, v3PolicySetsPath).Hash
		if hUnk == hAB {
			t.Errorf("adding unknown key left hash unchanged (%s)", hUnk)
		}
	})

	t.Run("pips hash merges MAPPING, emits bare MAPPING, includes unknown keys", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})

		// A bare suffixed MAPPING PIP (no productMapping or customMapping) emits a merged
		// subject.permissions entry with productMapping:{} in v3 and its hash.
		if rec := request(t, mux, http.MethodPost, pipImportPath,
			`[{"name":"subject.permissions.empty","pipType":"MAPPING"}]`); rec.Code != http.StatusOK {
			t.Fatalf("import empty MAPPING = %d %s", rec.Code, rec.Body)
		}
		emptyMergedCanon := `{"cacheable":true,"name":"subject.permissions","pipType":"MAPPING","productMapping":{},"type":"UUID"}`
		wantBareSum := sha256.Sum256([]byte(`[["acme",` + emptyMergedCanon + `]]`))
		wantBareHash := hex.EncodeToString(wantBareSum[:])
		wantBarePIPs := `[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"cacheable":true,"tenantId":"acme"}]`
		if got := v3(t, mux, v3PIPsPath); got.Hash != wantBareHash || string(got.PIPs) != wantBarePIPs {
			t.Errorf("empty MAPPING v3 = (%s, %s), want (%s, %s)", got.Hash, got.PIPs, wantBareHash, wantBarePIPs)
		}

		// Add a non-empty MAPPING PIP and TOKEN PIPs sorting both before and after subject.permissions.
		if rec := request(t, mux, http.MethodPost, pipImportPath, `[
			{"name":"subject.alpha","pipType":"TOKEN","claim":"alpha"},
			{"name":"subject.permissions.a","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p1"]}}},
			{"name":"subject.region","pipType":"TOKEN","claim":"region","domain":"core"}
		]`); rec.Code != http.StatusOK {
			t.Fatalf("import pips = %d %s", rec.Code, rec.Body)
		}
		alphaCanon := `{"cacheable":false,"claim":"alpha","name":"subject.alpha","pipType":"TOKEN","type":"UUID"}`
		mergedCanon := `{"cacheable":true,"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p1"]}},"type":"UUID"}`
		tokenCanon := `{"cacheable":false,"claim":"region","domain":"core","name":"subject.region","pipType":"TOKEN","type":"UUID"}`
		wantSum := sha256.Sum256([]byte(`[["acme",` + alphaCanon + `],["acme",` + mergedCanon + `],["acme",` + tokenCanon + `]]`))
		wantHash := hex.EncodeToString(wantSum[:])
		got := v3(t, mux, v3PIPsPath)
		if got.Hash != wantHash {
			t.Errorf("pips hash = %s, want %s", got.Hash, wantHash)
		}

		// Delete subject.region so merged subject.permissions sorts after all remaining non-MAPPING PIPs.
		if rec := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.region", ""); rec.Code != http.StatusOK {
			t.Fatalf("delete subject.region = %d", rec.Code)
		}
		wantSumTail := sha256.Sum256([]byte(`[["acme",` + alphaCanon + `],["acme",` + mergedCanon + `]]`))
		if gotTail := v3(t, mux, v3PIPsPath); gotTail.Hash != hex.EncodeToString(wantSumTail[:]) {
			t.Errorf("pips hash with trailing subject.permissions = %s, want %s",
				gotTail.Hash, hex.EncodeToString(wantSumTail[:]))
		}

		// Adding an unknown key on subject.alpha changes the hash.
		exec(t, config, `UPDATE pips SET document = jsonb_set(document, '{futureFlag}', 'true'::jsonb) WHERE name = 'subject.alpha'`)
		exec(t, config, `UPDATE collection_state SET revision = revision + 1 WHERE collection = 'pips'`)
		if gotUnk := v3(t, mux, v3PIPsPath); gotUnk.Hash == hex.EncodeToString(wantSumTail[:]) {
			t.Errorf("adding unknown key to PIP left hash unchanged (%s)", gotUnk.Hash)
		}
	})
}

func TestV3PolicySets_ResourceTypesFilterMatrix(t *testing.T) {
	config := migratedDatabase(t)
	mux := serverOn(t, config, discardLog{})

	// Seed a rich set of ACTIVE root policy sets spanning every target shape.
	sets := []struct {
		tenant string
		id     string
		name   string
		target *string
	}{
		{"t1", "10000000-0000-4000-8000-000000000001", "eq-order", strPtr("resourceType == 'Order'")},
		{"t1", "10000000-0000-4000-8000-000000000002", "rev-eq-invoice", strPtr("'Invoice' == resourceType")},
		{"t1", "10000000-0000-4000-8000-000000000003", "ne-order", strPtr("resourceType != 'Order'")},
		{"t1", "10000000-0000-4000-8000-000000000004", "in-single", strPtr("resourceType IN 'Ticket'")},
		{"t1", "10000000-0000-4000-8000-000000000005", "in-list", strPtr("resourceType IN 'Order', 'Payment'")},
		{"t1", "10000000-0000-4000-8000-000000000006", "not-in-list", strPtr("resourceType NOT IN 'Order', 'Invoice'")},
		{"t1", "10000000-0000-4000-8000-000000000007", "and-with-op", strPtr("resourceType == 'Order' AND operation == 'READ'")},
		{"t1", "10000000-0000-4000-8000-000000000008", "and-contradiction", strPtr("resourceType == 'Order' AND resourceType == 'Invoice'")},
		{"t1", "10000000-0000-4000-8000-000000000009", "and-in-ne", strPtr("resourceType IN 'Order', 'Invoice' AND resourceType != 'Order'")},
		{"t1", "10000000-0000-4000-8000-000000000010", "and-eq-ne-same", strPtr("resourceType == 'Order' AND resourceType != 'Order'")},
		{"t1", "10000000-0000-4000-8000-000000000011", "and-false", strPtr("resourceType == 'Order' AND false")},
		{"t1", "10000000-0000-4000-8000-000000000012", "and-two-ne", strPtr("resourceType != 'Order' AND resourceType != 'Invoice'")},
		{"t1", "10000000-0000-4000-8000-000000000013", "or-two-eq", strPtr("resourceType == 'Order' OR resourceType == 'Ticket'")},
		{"t1", "10000000-0000-4000-8000-000000000014", "or-with-op", strPtr("resourceType == 'Order' OR operation == 'READ'")},
		{"t1", "10000000-0000-4000-8000-000000000015", "match-pattern", strPtr("resourceType MATCH Order.*")},
		{"t1", "10000000-0000-4000-8000-000000000016", "not-match-pattern", strPtr("resourceType NOT MATCH Order.*")},
		{"t1", "10000000-0000-4000-8000-000000000017", "rt-eq-rt", strPtr("resourceType == resourceType")},
		{"t1", "10000000-0000-4000-8000-000000000018", "rt-ne-rt", strPtr("resourceType != resourceType")},
		{"t1", "10000000-0000-4000-8000-000000000019", "dynamic-eq", strPtr("resourceType == subject.type")},
		{"t1", "10000000-0000-4000-8000-000000000020", "target-nil", nil},
		{"t1", "10000000-0000-4000-8000-000000000021", "target-true", strPtr("true")},
		{"t1", "10000000-0000-4000-8000-000000000022", "target-false", strPtr("false")},
		{"t1", "10000000-0000-4000-8000-000000000023", "unparseable", strPtr("resourceType &&& 'Order'")},
		{"t1", "10000000-0000-4000-8000-000000000024", "and-eq-match", strPtr("resourceType == 'Invoice' AND resourceType MATCH Invoice.*")},
		{"t1", "10000000-0000-4000-8000-000000000025", "or-eq-match", strPtr("resourceType == 'Invoice' OR resourceType MATCH Order.*")},
		{"t1", "10000000-0000-4000-8000-000000000026", "and-mixed-case-eq", strPtr("resourceType == 'Order' AND resourceType == 'order'")},
		{"t1", "10000000-0000-4000-8000-000000000027", "and-mixed-case-eq-ne", strPtr("resourceType == 'Order' AND resourceType != 'order'")},
		{"t2", "20000000-0000-4000-8000-000000000001", "t2-order", strPtr("resourceType == 'Order'")},
	}

	for _, s := range sets {
		doc := map[string]any{
			"policySetId":        s.id,
			"name":               s.name,
			"type":               "DEFAULT",
			"domain":             "d",
			"status":             "ACTIVE",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT",
		}
		if s.target != nil {
			doc["target"] = *s.target
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal %s: %v", s.name, err)
		}
		exec(t, config, `INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('`+
			s.tenant+`', '`+s.id+`', 'ACTIVE', 'DEFAULT', 'd', '`+strings.ReplaceAll(string(raw), "'", "''")+`'::jsonb)`)
	}
	exec(t, config, `UPDATE collection_state SET revision = revision + 1 WHERE collection = 'policySets'`)

	namesOf := func(query string) ([]string, string) {
		resp := v3(t, mux, v3PolicySetsPath+query)
		var decoded []struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(resp.PolicySets, &decoded); err != nil {
			t.Fatalf("unmarshal %s: %v", query, err)
		}
		names := make([]string, len(decoded))
		for i, d := range decoded {
			names[i] = d.Name
		}
		return names, resp.Hash
	}

	allNames, baseHash := namesOf("")
	if len(allNames) != len(sets) {
		t.Fatalf("unfiltered count = %d, want %d", len(allNames), len(sets))
	}

	// Unfiltered aliases: empty, blank/commas, *, Order,*.
	for _, q := range []string{"?resource_types=", "?resource_types=%20,%20", "?resource_types=*", "?resource_types=Order,*"} {
		got, h := namesOf(q)
		if !slices.Equal(got, allNames) || h != baseHash {
			t.Errorf("GET %s = (%v, %s), want all %d sets and hash %s", q, got, h, len(allNames), baseHash)
		}
	}

	// Sets always conservatively included for every non-empty resource_types filter
	// (including target: "false" and resourceType != resourceType per ADR-0110 R2).
	alwaysIncluded := []string{
		"or-with-op", "match-pattern", "not-match-pattern", "rt-eq-rt",
		"rt-ne-rt", "dynamic-eq", "target-nil", "target-true", "target-false",
		"unparseable", "or-eq-match",
	}
	// Contradictory exact quoted-string membership constraints excluded whenever any filter is active.
	neverIncluded := []string{
		"and-contradiction", "and-eq-ne-same", "and-mixed-case-eq-ne",
	}

	checkQuery := func(query string, want []string) {
		t.Helper()
		got, h := namesOf(query)
		if h != baseHash {
			t.Errorf("GET %s hash = %s, want unchanged collection hash %s", query, h, baseHash)
		}
		if !slices.Equal(got, want) {
			t.Errorf("GET %s = %v, want %v", query, got, want)
		}
		for _, bad := range neverIncluded {
			if slices.Contains(got, bad) {
				t.Errorf("GET %s included unsatisfiable set %q", query, bad)
			}
		}
		for _, req := range alwaysIncluded {
			if !slices.Contains(got, req) {
				t.Errorf("GET %s dropped conservatively-included set %q", query, req)
			}
		}
	}

	// Case-insensitive Order (also verifies t1 precedes t2, mixed-case conjunction
	// and-mixed-case-eq matches, and-false matches Order via its exact constraint,
	// and duplicate folded tokens Order,order still exclude ne-order).
	wantOrder := []string{
		"eq-order", "in-list", "and-with-op", "and-false", "or-two-eq",
		"or-with-op", "match-pattern", "not-match-pattern", "rt-eq-rt",
		"rt-ne-rt", "dynamic-eq", "target-nil", "target-true", "target-false",
		"unparseable", "or-eq-match", "and-mixed-case-eq",
		"t2-order",
	}
	for _, q := range []string{"?resource_types=Order", "?resource_types=order", "?resource_types=ORDER", "?resource_types=Order,order"} {
		checkQuery(q, wantOrder)
	}

	// Case-insensitive Invoice (includes rev-eq-invoice, ne-order, and-in-ne, and-eq-match;
	// omits and-false because its exact resourceType == 'Order' excludes Invoice).
	wantInvoice := []string{
		"rev-eq-invoice", "ne-order", "and-in-ne",
		"or-with-op", "match-pattern", "not-match-pattern", "rt-eq-rt",
		"rt-ne-rt", "dynamic-eq", "target-nil", "target-true", "target-false",
		"unparseable", "and-eq-match", "or-eq-match",
	}
	for _, q := range []string{"?resource_types=Invoice", "?resource_types=invoice", "?resource_types=INVOICE"} {
		checkQuery(q, wantInvoice)
	}

	// Multiple values via comma with spaces AND via repeated query params.
	wantOrderAndTicket := []string{
		"eq-order", "ne-order", "in-single", "in-list", "not-in-list",
		"and-with-op", "and-false", "and-two-ne", "or-two-eq",
		"or-with-op", "match-pattern", "not-match-pattern", "rt-eq-rt",
		"rt-ne-rt", "dynamic-eq", "target-nil", "target-true", "target-false",
		"unparseable", "or-eq-match", "and-mixed-case-eq",
		"t2-order",
	}
	checkQuery("?resource_types=%20Order%20,%20Ticket%20", wantOrderAndTicket)
	checkQuery("?resource_types=Order&resource_types=Ticket", wantOrderAndTicket)
}

func TestCollectionSizes_RandomizedWriteSequenceMatchesExactV3Bytes(t *testing.T) {
	const seed uint64 = 20261215
	rng := rand.New(rand.NewPCG(seed, 1))

	config := migratedDatabase(t)
	conn := pgtest.Connect(t, config)
	mux := serverOn(t, config, discardLog{})

	tenants := []string{"acme", "tenant-b", "tenant-c"}
	domains := []string{"billing", "orders", "core"}
	setIDs := []string{
		"10000000-0000-4000-8000-000000000001",
		"10000000-0000-4000-8000-000000000002",
		"10000000-0000-4000-8000-000000000003",
	}
	nestedIDs := []string{
		"20000000-0000-4000-8000-000000000001",
		"20000000-0000-4000-8000-000000000002",
	}

	assertExact := func(step int, op string) {
		t.Helper()
		psRec := request(t, mux, http.MethodGet, v3PolicySetsPath, "")
		if psRec.Code != http.StatusOK {
			t.Fatalf("seed=%d step=%d (%s): GET v3 policySets = %d %s", seed, step, op, psRec.Code, psRec.Body)
		}
		psSz := readDBCollectionSizeConn(t, conn, collectionFormV3PolicySets)
		gotPS := v3ResponseBytes(collectionPolicySets, psSz.itemBytes, psSz.itemCount)
		if wantPS := int64(len(psRec.Body.Bytes())); gotPS != wantPS {
			t.Fatalf("seed=%d step=%d (%s): v3_policySets tracked=%d (bytes=%d count=%d), actual=%d\nbody=%s",
				seed, step, op, gotPS, psSz.itemBytes, psSz.itemCount, wantPS, psRec.Body)
		}

		v4Rec := request(t, mux, http.MethodGet, v4PolicySetsPath, "")
		if v4Rec.Code != http.StatusOK {
			t.Fatalf("seed=%d step=%d (%s): GET v4 policySets = %d %s", seed, step, op, v4Rec.Code, v4Rec.Body)
		}
		v4Sz := readDBCollectionSizeConn(t, conn, collectionFormV4PolicySets)
		gotV4 := v3ResponseBytes(collectionPolicySets, v4Sz.itemBytes, v4Sz.itemCount)
		if wantV4 := int64(len(v4Rec.Body.Bytes())); gotV4 != wantV4 {
			t.Fatalf("seed=%d step=%d (%s): v4_policySets tracked=%d (bytes=%d count=%d), actual=%d\nbody=%s",
				seed, step, op, gotV4, v4Sz.itemBytes, v4Sz.itemCount, wantV4, v4Rec.Body)
		}

		pipRec := request(t, mux, http.MethodGet, v3PIPsPath, "")
		if pipRec.Code != http.StatusOK {
			t.Fatalf("seed=%d step=%d (%s): GET v3 pips = %d %s", seed, step, op, pipRec.Code, pipRec.Body)
		}
		pipSz := readDBCollectionSizeConn(t, conn, collectionFormV3PIPs)
		gotPIPs := v3ResponseBytes(collectionPIPs, pipSz.itemBytes, pipSz.itemCount)
		if wantPIPs := int64(len(pipRec.Body.Bytes())); gotPIPs != wantPIPs {
			t.Fatalf("seed=%d step=%d (%s): v3_pips tracked=%d (bytes=%d count=%d), actual=%d\nbody=%s",
				seed, step, op, gotPIPs, pipSz.itemBytes, pipSz.itemCount, wantPIPs, pipRec.Body)
		}
	}

	assertExact(0, "initial")

	for step := 1; step <= 80; step++ {
		tenant := tenants[rng.IntN(len(tenants))]
		dom := domains[rng.IntN(len(domains))]
		tq := "?tenant_id=" + tenant
		op := ""
		switch rng.IntN(12) {
		case 0: // PUT domainPolicies (non-empty or empty, occasionally identical)
			op = "putPolicies " + tenant + "/" + dom
			if rng.IntN(3) == 0 {
				request(t, mux, http.MethodPut, policiesPath+dom+tq, `[]`)
			} else {
				role := fmt.Sprintf("ROLE_%d", rng.IntN(3))
				rt := []string{"Invoice", "Order", "Ticket"}[rng.IntN(3)]
				body := fmt.Sprintf(`[{"component":%q,"resourceType":%q,"operation":"READ","roles":[%q],"allowM2MAccess":%t}]`,
					dom, rt, role, rng.IntN(2) == 0)
				request(t, mux, http.MethodPut, policiesPath+dom+tq, body)
			}
		case 1: // POST /access/v1/config/import (ACTIVE/INACTIVE, nested set, unknown key)
			op = "importPolicySets " + tenant
			id := setIDs[rng.IntN(len(setIDs))]
			status := []string{"ACTIVE", "INACTIVE", "DRAFT"}[rng.IntN(3)]
			nested := ""
			if rng.IntN(2) == 0 {
				nid := nestedIDs[rng.IntN(len(nestedIDs))]
				nested = fmt.Sprintf(`,"policySets":[{"policySetId":%q,"name":"N","status":"ACTIVE","target":"resourceType == 'Order'"}]`, nid)
			}
			body := fmt.Sprintf(`[{"policySetId":%q,"name":"S-%d","status":%q,"target":"resourceType == 'Order'","policies":[{"name":"P","rules":[{"effect":"ALLOW","target":"subject.isM2M","condition":"true"}]}]%s}]`,
				id, rng.IntN(4), status, nested)
			request(t, mux, http.MethodPost, importPath+tq, body)
		case 2: // POST /access/v1/config/clear
			op = "clearPolicySets " + tenant
			request(t, mux, http.MethodPost, clearPath+tq, "")
		case 3: // DELETE /access/v1/policySets/{id} (root or nested)
			id := setIDs[rng.IntN(len(setIDs))]
			if rng.IntN(2) == 0 {
				id = nestedIDs[rng.IntN(len(nestedIDs))]
			}
			op = "deletePolicySet " + tenant + "/" + id
			request(t, mux, http.MethodDelete, policySetBase+id+tq, "")
		case 4: // PUT domainPIPs (TOKEN, MAPPING, or empty)
			op = "putPIPs " + tenant + "/" + dom
			switch rng.IntN(3) {
			case 0:
				request(t, mux, http.MethodPut, pipsPath+dom+tq, `[]`)
			case 1:
				body := fmt.Sprintf(`[{"name":"subject.tok_%s","pipType":"TOKEN","claim":"c_%d"}]`, dom, rng.IntN(3))
				request(t, mux, http.MethodPut, pipsPath+dom+tq, body)
			case 2:
				body := fmt.Sprintf(`[{"name":"subject.permissions.%s","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p_%d"]}}}]`, dom, rng.IntN(3))
				request(t, mux, http.MethodPut, pipsPath+dom+tq, body)
			}
		case 5: // POST domainPIPs (201 or 409)
			op = "postDomainPIPs " + tenant + "/" + dom
			body := fmt.Sprintf(`[{"name":"subject.post_%s","pipType":"HEADER","header":"X-%s"}]`, dom, dom)
			request(t, mux, http.MethodPost, pipsPath+dom+tq, body)
		case 6: // DELETE domainPIPs (200 or 404)
			op = "deleteDomainPIPs " + tenant + "/" + dom
			request(t, mux, http.MethodDelete, pipsPath+dom+tq, "")
		case 7: // POST /access/v1/pip/import (including MAPPING productMapping preservation & domainless)
			op = "importPIPs " + tenant
			if rng.IntN(2) == 0 {
				body := fmt.Sprintf(`[{"name":"subject.permissions.%s","pipType":"MAPPING","customMapping":{"subject.roles":{"ROLE_B":["c_%d"]}}}]`, dom, rng.IntN(3))
				request(t, mux, http.MethodPost, pipImportPath+tq, body)
			} else {
				body := fmt.Sprintf(`[{"name":"subject.imp_%d","pipType":"TOKEN","claim":"imp_%d"}]`, rng.IntN(3), rng.IntN(3))
				request(t, mux, http.MethodPost, pipImportPath+tq, body)
			}
		case 8: // PUT /access/v1/pip/replaceAll
			op = "replaceAllPIPs " + tenant
			if rng.IntN(2) == 0 {
				request(t, mux, http.MethodPut, pipReplaceAllPath+tq, `[]`)
			} else {
				body := fmt.Sprintf(`[{"name":"subject.rep","pipType":"TOKEN","claim":"r_%d","domain":%q},{"name":"subject.permissions.rep","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_R":["pr_%d"]}}}]`,
					rng.IntN(3), dom, rng.IntN(3))
				request(t, mux, http.MethodPut, pipReplaceAllPath+tq, body)
			}
		case 9: // DELETE /access/v1/pip/delete/{name}
			names := []string{"subject.tok_" + dom, "subject.permissions." + dom, "subject.imp_0", "subject.rep", "subject.permissions.rep", "subject.missing"}
			name := names[rng.IntN(len(names))]
			op = "deletePIP " + tenant + "/" + name
			request(t, mux, http.MethodDelete, pipDeleteBase+name+tq, "")
		case 10: // Intentionally refused policy write (must leave collection_sizes untouched)
			op = "refused policy write " + tenant
			request(t, mux, http.MethodPost, importPath+tq, `[{"policySetId":"not-a-uuid","name":"Bad"}]`)
		case 11: // Intentionally refused PIP write (must leave collection_sizes untouched)
			op = "refused pip write " + tenant
			request(t, mux, http.MethodPost, pipImportPath+tq, `[{"name":"subject.bad","pipType":"HEADER"}]`)
		}
		assertExact(step, op)
	}
}

func TestCollectionSizes_R13LimitEnforcementAndR17Exemption(t *testing.T) {
	t.Run("policySets exact boundary, 1-byte-over refusal, multi-tenant growth refusal, and R17 deactivation", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		// Measure exact v3 response size of one active policy set in tenant t1.
		const set1 = `{"policySetId":"11111111-1111-4111-8111-111111111111","name":"Set1","status":"ACTIVE","target":"resourceType == 'Order'"}`
		if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[`+set1+`]`); rec.Code != http.StatusOK {
			t.Fatalf("measure import = %d %s", rec.Code, rec.Body)
		}
		exactBytes := int64(len(request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.Bytes()))

		// Reset and test exact limit (succeeds) and 1 byte below exact limit (refused).
		if rec := request(t, mux, http.MethodPost, clearPath+"?tenant_id=t1", ""); rec.Code != http.StatusOK {
			t.Fatalf("clear = %d", rec.Code)
		}
		srv.st.limits.MaxCollectionBytes = exactBytes - 1
		refusedWith(t, request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[`+set1+`]`), "LIMIT_EXCEEDED", "LIMIT_EXCEEDED")
		if sz := readDBCollectionSize(t, config, collectionFormV3PolicySets); sz != (collectionSize{}) {
			t.Errorf("collection_sizes after refused import = %+v, want zero", sz)
		}

		srv.st.limits.MaxCollectionBytes = exactBytes
		if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[`+set1+`]`); rec.Code != http.StatusOK {
			t.Fatalf("import at exact MaxCollectionBytes (%d) = %d %s, want 200", exactBytes, rec.Code, rec.Body)
		}

		// A second tenant adding an active policy set grows installation v3 and v4 responses past limit -> refused.
		const set2 = `{"policySetId":"22222222-2222-4222-8222-222222222222","name":"Set2","status":"ACTIVE","target":"resourceType == 'Invoice'"}`
		refusedWith(t, request(t, mux, http.MethodPost, importPath+"?tenant_id=t2", `[`+set2+`]`), "LIMIT_EXCEEDED", "LIMIT_EXCEEDED")
		refusedWith(t, request(t, mux, http.MethodPut, policiesPath+"billing?tenant_id=t2", billingPolicies), "LIMIT_EXCEEDED", "LIMIT_EXCEEDED")

		// Lower limit below current response size and verify R17 deactivation (ACTIVE -> INACTIVE) still succeeds.
		srv.st.limits.MaxCollectionBytes = 100
		deact := strings.Replace(set1, `"ACTIVE"`, `"INACTIVE"`, 1)
		if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[`+deact+`]`); rec.Code != http.StatusOK {
			t.Fatalf("R17 deactivation while over MaxCollectionBytes = %d %s, want 200", rec.Code, rec.Body)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV3PolicySets); sz != (collectionSize{}) {
			t.Errorf("collection_sizes after deactivation = %+v, want zero", sz)
		}

		// Deterministic nested excision on an ACTIVE root updates collection_sizes to exact v3 length.
		srv.st.limits = validate.DefaultLimits
		const withNested = `{"policySetId":"33333333-3333-4333-8333-333333333333","name":"Parent","status":"ACTIVE","target":"resourceType == 'Order'","policySets":[{"policySetId":"44444444-4444-4444-8444-444444444444","name":"Child","status":"ACTIVE","target":"resourceType == 'Order'"}]}`
		if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[`+withNested+`]`); rec.Code != http.StatusOK {
			t.Fatalf("import parent with nested = %d %s", rec.Code, rec.Body)
		}
		if rec := request(t, mux, http.MethodDelete, policySetBase+"44444444-4444-4444-8444-444444444444?tenant_id=t1", ""); rec.Code != http.StatusOK {
			t.Fatalf("delete nested policy set = %d %s", rec.Code, rec.Body)
		}
		afterNested := request(t, mux, http.MethodGet, v3PolicySetsPath, "")
		szNested := readDBCollectionSize(t, config, collectionFormV3PolicySets)
		if got, want := v3ResponseBytes(collectionPolicySets, szNested.itemBytes, szNested.itemCount), int64(len(afterNested.Body.Bytes())); got != want {
			t.Errorf("collection_sizes after nested excision = %d, want exact v3 length %d", got, want)
		}
		if szNested.itemCount != 1 {
			t.Errorf("collection_sizes itemCount after nested excision = %d, want 1", szNested.itemCount)
		}

		// Replacing an existing domain via PUT domainPolicies subtracts the old domain's v3 size before checking the limit.
		if rec := request(t, mux, http.MethodPost, clearPath+"?tenant_id=t1", ""); rec.Code != http.StatusOK {
			t.Fatalf("clear before domain replace = %d", rec.Code)
		}
		if rec := request(t, mux, http.MethodPut, policiesPath+"billing?tenant_id=t1", billingPolicies); rec.Code != http.StatusOK {
			t.Fatalf("seed domainPolicies = %d %s", rec.Code, rec.Body)
		}
		domainBytes := int64(len(request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.Bytes()))
		srv.st.limits.MaxCollectionBytes = domainBytes
		// Same-size replacement in the same domain must succeed at exact limit because the old domain is subtracted.
		sameSizeReplacement := strings.Replace(billingPolicies, `"Invoice"`, `"Receipt"`, 1)
		if rec := request(t, mux, http.MethodPut, policiesPath+"billing?tenant_id=t1", sameSizeReplacement); rec.Code != http.StatusOK {
			t.Fatalf("same-size PUT domainPolicies at exact MaxCollectionBytes (%d) = %d %s, want 200", domainBytes, rec.Code, rec.Body)
		}
		// 1-byte larger replacement in the same domain must be refused.
		largerReplacement := strings.Replace(billingPolicies, `"Invoice"`, `"InvoiceX"`, 1)
		refusedWith(t, request(t, mux, http.MethodPut, policiesPath+"billing?tenant_id=t1", largerReplacement), "LIMIT_EXCEEDED", "LIMIT_EXCEEDED")
		// Lower limit below current size; removal via PUT domainPolicies [] must still succeed (R17).
		srv.st.limits.MaxCollectionBytes = 100
		if rec := request(t, mux, http.MethodPut, policiesPath+"billing?tenant_id=t1", `[]`); rec.Code != http.StatusOK {
			t.Fatalf("R17 PUT domainPolicies [] while over MaxCollectionBytes = %d %s, want 200", rec.Code, rec.Body)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV3PolicySets); sz != (collectionSize{}) {
			t.Errorf("collection_sizes after PUT domainPolicies [] = %+v, want zero", sz)
		}

		// Import [INACTIVE, ACTIVE] batch, excise nested ID out of ACTIVE parent on import,
		// and verify deletePolicySet and clearPolicySets keep exact non-zero itemCount when other active sets remain.
		srv.st.limits = validate.DefaultLimits
		if rec := request(t, mux, http.MethodPost, clearPath+"?tenant_id=t1", ""); rec.Code != http.StatusOK {
			t.Fatalf("clear t1 = %d", rec.Code)
		}
		const batchInactiveThenActive = `[` +
			`{"policySetId":"55555555-5555-4555-8555-555555555555","name":"InactiveFirst","status":"INACTIVE","target":"resourceType == 'Order'"},` +
			`{"policySetId":"66666666-6666-4666-8666-666666666666","name":"ActiveSecond","status":"ACTIVE","target":"resourceType == 'Order'"}` +
			`]`
		if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", batchInactiveThenActive); rec.Code != http.StatusOK {
			t.Fatalf("import [INACTIVE, ACTIVE] = %d %s", rec.Code, rec.Body)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV3PolicySets); sz.itemCount != 1 {
			t.Errorf("collection_sizes after [INACTIVE, ACTIVE] = %+v, want itemCount 1", sz)
		}
		// Import parent with nested child, then import child as top-level (excising it from ACTIVE parent).
		if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[`+withNested+`]`); rec.Code != http.StatusOK {
			t.Fatalf("import parent with nested = %d %s", rec.Code, rec.Body)
		}
		const promotedChild = `{"policySetId":"44444444-4444-4444-8444-444444444444","name":"ChildPromoted","status":"ACTIVE","target":"resourceType == 'Invoice'"}`
		if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t1", `[`+promotedChild+`]`); rec.Code != http.StatusOK {
			t.Fatalf("promote nested child via import = %d %s", rec.Code, rec.Body)
		}
		afterPromote := request(t, mux, http.MethodGet, v3PolicySetsPath, "")
		szPromote := readDBCollectionSize(t, config, collectionFormV3PolicySets)
		if got, want := v3ResponseBytes(collectionPolicySets, szPromote.itemBytes, szPromote.itemCount), int64(len(afterPromote.Body.Bytes())); got != want || szPromote.itemCount != 3 {
			t.Errorf("after nested-child import: size=%d (want %d), count=%d (want 3)", got, want, szPromote.itemCount)
		}
		// Delete one active set while two remain: itemCount must drop from 3 to 2 (not 0).
		if rec := request(t, mux, http.MethodDelete, policySetBase+"66666666-6666-4666-8666-666666666666?tenant_id=t1", ""); rec.Code != http.StatusOK {
			t.Fatalf("delete one active set = %d %s", rec.Code, rec.Body)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV3PolicySets); sz.itemCount != 2 {
			t.Errorf("collection_sizes after deleting 1 of 3 active sets = %+v, want itemCount 2", sz)
		}
		// Seed a second tenant with 1 active set and clear t1: itemCount must drop from 3 to 1 (not 0).
		if rec := request(t, mux, http.MethodPost, importPath+"?tenant_id=t2", `[`+set2+`]`); rec.Code != http.StatusOK {
			t.Fatalf("import t2 set = %d %s", rec.Code, rec.Body)
		}
		if rec := request(t, mux, http.MethodPost, clearPath+"?tenant_id=t1", ""); rec.Code != http.StatusOK {
			t.Fatalf("clear t1 with t2 present = %d %s", rec.Code, rec.Body)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV3PolicySets); sz.itemCount != 1 {
			t.Errorf("collection_sizes after clearing t1 while t2 has 1 active set = %+v, want itemCount 1", sz)
		}
	})

	t.Run("pips exact boundary, 1-byte-over refusal across write routes, and R17 removal exemption", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		const pip1 = `[{"name":"subject.one","pipType":"TOKEN","claim":"c1"}]`
		if rec := request(t, mux, http.MethodPost, pipImportPath+"?tenant_id=t1", pip1); rec.Code != http.StatusOK {
			t.Fatalf("measure pip import = %d %s", rec.Code, rec.Body)
		}
		exactBytes := int64(len(request(t, mux, http.MethodGet, v3PIPsPath, "").Body.Bytes()))

		if rec := request(t, mux, http.MethodPut, pipReplaceAllPath+"?tenant_id=t1", `[]`); rec.Code != http.StatusOK {
			t.Fatalf("clear pips = %d", rec.Code)
		}

		srv.st.limits.MaxCollectionBytes = exactBytes - 1
		refusedWith(t, request(t, mux, http.MethodPost, pipImportPath+"?tenant_id=t1", pip1), "LIMIT_EXCEEDED")
		refusedWith(t, request(t, mux, http.MethodPut, pipReplaceAllPath+"?tenant_id=t1", pip1), "LIMIT_EXCEEDED")
		refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"d1?tenant_id=t1", pip1), "LIMIT_EXCEEDED")
		refusedWith(t, request(t, mux, http.MethodPost, pipsPath+"d1?tenant_id=t1", pip1), "LIMIT_EXCEEDED")

		srv.st.limits.MaxCollectionBytes = exactBytes
		if rec := request(t, mux, http.MethodPost, pipImportPath+"?tenant_id=t1", pip1); rec.Code != http.StatusOK {
			t.Fatalf("pip import at exact MaxCollectionBytes = %d %s, want 200", rec.Code, rec.Body)
		}

		// Lower limit below current size; removal via replaceAll [] and PUT domainPIPs [] must still succeed.
		srv.st.limits.MaxCollectionBytes = 100
		if rec := request(t, mux, http.MethodPut, pipReplaceAllPath+"?tenant_id=t1", `[]`); rec.Code != http.StatusOK {
			t.Fatalf("R17 replaceAll [] while over MaxCollectionBytes = %d %s, want 200", rec.Code, rec.Body)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV3PIPs); sz != (collectionSize{}) {
			t.Errorf("collection_sizes v3_pips after replaceAll [] = %+v, want zero", sz)
		}

		srv.st.limits = validate.DefaultLimits
		if rec := request(t, mux, http.MethodPut, pipsPath+"d1?tenant_id=t1", pip1); rec.Code != http.StatusCreated {
			t.Fatalf("seed domainPIPs for R17 removal = %d %s", rec.Code, rec.Body)
		}
		srv.st.limits.MaxCollectionBytes = 100
		if rec := request(t, mux, http.MethodPut, pipsPath+"d1?tenant_id=t1", `[]`); rec.Code != http.StatusCreated {
			t.Fatalf("R17 PUT domainPIPs [] while over MaxCollectionBytes = %d %s, want 201", rec.Code, rec.Body)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV3PIPs); sz != (collectionSize{}) {
			t.Errorf("collection_sizes v3_pips after PUT domainPIPs [] = %+v, want zero", sz)
		}
	})
}

func TestPIPs_CorruptionTolerantDeletionReconcilesCounters(t *testing.T) {
	t.Run("DELETE /access/v1/pip/delete/{name} removes corrupt API-created PIP and leaves exact zero counters", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		const pipBody = `[{"name":"subject.corrupt","pipType":"TOKEN","claim":"c1"}]`
		if rec := request(t, mux, http.MethodPost, pipImportPath, pipBody); rec.Code != http.StatusOK {
			t.Fatalf("create pip = %d %s", rec.Code, rec.Body)
		}
		exactBytes := int64(len(request(t, mux, http.MethodGet, v3PIPsPath, "").Body.Bytes()))
		if sz := readDBCollectionSize(t, config, collectionFormV3PIPs); sz.itemCount != 1 || sz.itemBytes == 0 {
			t.Fatalf("collection_sizes after create = %+v, want 1 item", sz)
		}

		// Corrupt the stored document out-of-band so json.Unmarshal into model.PIP fails.
		if rec := request(t, mux, http.MethodPost, pipImportPath, `[{"name":"subject.healthy","pipType":"TOKEN","claim":"c2"}]`); rec.Code != http.StatusOK {
			t.Fatalf("create healthy sibling pip = %d %s", rec.Code, rec.Body)
		}
		exec(t, config, `UPDATE pips SET document = '{"name":1}'::jsonb WHERE tenant = 'acme' AND name = 'subject.corrupt'`)
		exec(t, config, `UPDATE collection_state SET revision = revision + 1 WHERE collection = 'pips'`)
		if rec := request(t, mux, http.MethodGet, v3PIPsPath, ""); rec.Code != http.StatusInternalServerError {
			t.Fatalf("GET v3 pips while corrupt = %d, want 500", rec.Code)
		}

		// Delete the healthy sibling while a corrupt sibling exists: must succeed via tolerant sizing.
		if rec := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.healthy", ""); rec.Code != http.StatusOK {
			t.Fatalf("DELETE healthy sibling pip while another is corrupt = %d %s, want 200", rec.Code, rec.Body)
		}

		// Delete the corrupt PIP: must succeed, reconcile collection_sizes and tenant_collection_sizes to zero,
		// and restore GET /access/v3/config/pips to 200 [].
		if rec := request(t, mux, http.MethodDelete, pipDeleteBase+"subject.corrupt", ""); rec.Code != http.StatusOK {
			t.Fatalf("DELETE corrupt pip = %d %s, want 200", rec.Code, rec.Body)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV3PIPs); sz != (collectionSize{}) {
			t.Errorf("collection_sizes after deleting corrupt pip = %+v, want {0 0}", sz)
		}
		if tsz, exists := readDBTenantCollectionSize(t, config, "acme", collectionFormV3PIPs); exists {
			t.Errorf("tenant_collection_sizes still present (%+v), want deleted", tsz)
		}
		if got := v3(t, mux, v3PIPsPath); string(got.PIPs) != "[]" {
			t.Errorf("v3 pips after recovery = %s, want []", got.PIPs)
		}

		// Subsequent write right at exactBytes must succeed with no phantom bytes causing false LIMIT_EXCEEDED.
		srv.st.limits.MaxCollectionBytes = exactBytes
		if rec := request(t, mux, http.MethodPost, pipImportPath, pipBody); rec.Code != http.StatusOK {
			t.Errorf("re-import at exact MaxCollectionBytes after corruption recovery = %d %s, want 200", rec.Code, rec.Body)
		}
	})

	t.Run("DELETE domainPIPs removes corrupt API-created PIP and tolerates unrelated corrupt sibling", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		if rec := request(t, mux, http.MethodPost, pipsPath+"d1",
			`[{"name":"subject.one","pipType":"TOKEN","claim":"c1"}]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed d1 = %d %s", rec.Code, rec.Body)
		}
		if rec := request(t, mux, http.MethodPost, pipsPath+"d2",
			`[{"name":"subject.two","pipType":"TOKEN","claim":"c2"}]`); rec.Code != http.StatusCreated {
			t.Fatalf("seed d2 = %d %s", rec.Code, rec.Body)
		}

		// Corrupt d1's PIP; deleting healthy d2 must still succeed and reconcile counters.
		exec(t, config, `UPDATE pips SET document = '{"name":1}'::jsonb WHERE tenant = 'acme' AND name = 'subject.one'`)
		if rec := request(t, mux, http.MethodDelete, pipsPath+"d2", ""); rec.Code != http.StatusOK {
			t.Fatalf("DELETE healthy d2 while d1 is corrupt = %d %s, want 200", rec.Code, rec.Body)
		}
		// Now delete corrupt d1: must succeed, leave zero counters, and restore v3 pips.
		if rec := request(t, mux, http.MethodDelete, pipsPath+"d1", ""); rec.Code != http.StatusOK {
			t.Fatalf("DELETE corrupt d1 = %d %s, want 200", rec.Code, rec.Body)
		}
		if sz := readDBCollectionSize(t, config, collectionFormV3PIPs); sz != (collectionSize{}) {
			t.Errorf("collection_sizes after deleting d2 and corrupt d1 = %+v, want {0 0}", sz)
		}
		if tsz, exists := readDBTenantCollectionSize(t, config, "acme", collectionFormV3PIPs); exists {
			t.Errorf("tenant_collection_sizes still present (%+v), want deleted", tsz)
		}
		if got := v3(t, mux, v3PIPsPath); string(got.PIPs) != "[]" {
			t.Errorf("v3 pips after domain recovery = %s, want []", got.PIPs)
		}
	})
}

func TestCanonicalJSONWithIdentity(t *testing.T) {
	t.Run("preserves 64-bit integer precision in unknown fields and sets domain and name", func(t *testing.T) {
		raw := []byte(`{"name":"subject.stale","big":9007199254740993}`)
		got, err := canonicalJSONWithIdentity(raw, "subject.id", sql.NullString{String: "billing", Valid: true})
		if err != nil {
			t.Fatalf("canonicalJSONWithIdentity = %v", err)
		}
		const want = `{"big":9007199254740993,"domain":"billing","name":"subject.id"}`
		if string(got) != want {
			t.Errorf("canonicalJSONWithIdentity = %s, want %s", got, want)
		}
	})

	t.Run("deletes stale domain when SQL domain is NULL", func(t *testing.T) {
		raw := []byte(`{"name":"subject.id","domain":"stale"}`)
		got, err := canonicalJSONWithIdentity(raw, "", sql.NullString{})
		if err != nil {
			t.Fatalf("canonicalJSONWithIdentity = %v", err)
		}
		const want = `{"name":"subject.id"}`
		if string(got) != want {
			t.Errorf("canonicalJSONWithIdentity = %s, want %s", got, want)
		}
	})

	t.Run("rejects JSON null document without panicking", func(t *testing.T) {
		if _, err := canonicalJSONWithIdentity([]byte(`null`), "subject.id", sql.NullString{String: "billing", Valid: true}); err == nil {
			t.Fatal("canonicalJSONWithIdentity(null) = nil, want error")
		}
	})
}

func TestBuildTenantPIPs_SortsUnsortedRows(t *testing.T) {
	rows := []tenantPIPInput{
		{name: "subject.z", raw: []byte(`{"name":"subject.z","pipType":"TOKEN","claim":"z"}`)},
		{name: "subject.a", raw: []byte(`{"name":"subject.a","pipType":"TOKEN","claim":"a"}`)},
	}
	items, hashEntries, err := buildTenantPIPs("acme", rows, json.RawMessage(`"acme"`), false)
	if err != nil {
		t.Fatalf("buildTenantPIPs = %v", err)
	}
	if len(items) != 2 || len(hashEntries) != 2 {
		t.Fatalf("got %d items and %d hash entries, want 2 each", len(items), len(hashEntries))
	}
	if !strings.Contains(string(items[0]), `"name":"subject.a"`) || !strings.Contains(string(items[1]), `"name":"subject.z"`) {
		t.Errorf("items order = [%s, %s], want subject.a before subject.z", items[0], items[1])
	}
}

func TestCollectionCache_ColdStartAtRevisionZeroCachesSnapshot(t *testing.T) {
	var cache collectionCache[string]
	var builds atomic.Int32
	build := func(context.Context) (*string, int64, error) {
		builds.Add(1)
		s := "rev0"
		return &s, 0, nil
	}
	for range 2 {
		snap, err := cache.get(context.Background(), 0, build)
		if err != nil {
			t.Fatalf("cache.get(0) = %v", err)
		}
		if *snap != "rev0" {
			t.Fatalf("snap = %q, want rev0", *snap)
		}
	}
	if got := builds.Load(); got != 1 {
		t.Errorf("build calls at revision 0 = %d, want 1", got)
	}
}

func TestResourceFilter_EdgeCases(t *testing.T) {
	t.Run("leading empty token does not stop parsing and folds keys", func(t *testing.T) {
		got, err := parseResourceTypesQuery([][]byte{[]byte(",Invoice, ,Order,order")})
		if err != nil {
			t.Fatalf("parseResourceTypesQuery unexpected error: %v", err)
		}
		if _, ok := got["invoice"]; !ok {
			t.Errorf("got %v, want folded invoice", got)
		}
		if _, ok := got["order"]; !ok {
			t.Errorf("got %v, want folded order", got)
		}
		if len(got) != 2 {
			t.Errorf("len = %d (%v), want 2", len(got), got)
		}
	})

	t.Run("resource_types count boundary accepts 1000 and rejects 1001 (ADR-0110 R16)", func(t *testing.T) {
		parts := make([]string, maxResourceTypesFilter)
		for i := range parts {
			parts[i] = fmt.Sprintf("T%d", i)
		}
		atLimit := strings.Join(parts, ",")
		got, err := parseResourceTypesQuery([][]byte{[]byte(atLimit)})
		if err != nil || len(got) != maxResourceTypesFilter {
			t.Fatalf("parseResourceTypesQuery(%d entries) = (len=%d, %v), want (%d, nil)",
				maxResourceTypesFilter, len(got), err, maxResourceTypesFilter)
		}
		overLimit := atLimit + ",Overflow"
		if _, err := parseResourceTypesQuery([][]byte{[]byte(overLimit)}); !errors.Is(err, errResourceTypesLimit) {
			t.Errorf("parseResourceTypesQuery(%d entries) err = %v, want errResourceTypesLimit",
				maxResourceTypesFilter+1, err)
		}
		// Even with "*" present, more than maxResourceTypesFilter entries is rejected.
		if _, err := parseResourceTypesQuery([][]byte{[]byte(atLimit + ",*")}); !errors.Is(err, errResourceTypesLimit) {
			t.Errorf("parseResourceTypesQuery(%d entries with *) err = %v, want errResourceTypesLimit",
				maxResourceTypesFilter+1, err)
		}
	})

	t.Run("whitespace-only target admits all", func(t *testing.T) {
		m := buildResourceTypeMatcher(strPtr("   \t "))
		if !m.matchesAny(map[string]struct{}{legacyvalue.Fold("Anything"): {}}) {
			t.Error("whitespace-only target should match any resourceType")
		}
	})

	t.Run("MATCH conjunction and disjunction parse cleanly without parse-error fallback", func(t *testing.T) {
		for _, expr := range []string{
			"resourceType == 'Invoice' AND resourceType MATCH Invoice.*",
			"resourceType == 'Invoice' OR resourceType MATCH Order.*",
		} {
			if _, err := policyir.ParseCondition(expr, policyir.PlaceSetTarget, ""); err != nil {
				t.Fatalf("ParseCondition(%q) = %v, want nil", expr, err)
			}
		}
	})

	t.Run("finite-finite non-empty intersection, cofinite-finite intersection, reversed not-equal, and Unicode fold", func(t *testing.T) {
		cases := []struct {
			target string
			want   map[string]bool
		}{
			{
				target: "resourceType == 'Invoice' AND resourceType IN 'Invoice', 'Order'",
				want:   map[string]bool{"Invoice": true, "invoice": true, "Order": false, "Ticket": false},
			},
			{
				target: "resourceType != 'Order' AND resourceType IN 'Invoice', 'Order'",
				want:   map[string]bool{"Invoice": true, "INVOICE": true, "Order": false, "order": false, "Ticket": false},
			},
			{
				target: "'Order' != resourceType",
				want:   map[string]bool{"Invoice": true, "Order": false, "ORDER": false},
			},
			{
				target: "resourceType == 'Caf\u00e9'",
				want:   map[string]bool{"Caf\u00e9": true, "CAF\u00c9": true, "Other": false},
			},
		}
		for _, tc := range cases {
			m := buildResourceTypeMatcher(strPtr(tc.target))
			for rt, want := range tc.want {
				got := m.matchesAny(map[string]struct{}{legacyvalue.Fold(rt): {}})
				if got != want {
					t.Errorf("target %q matches %q = %v, want %v", tc.target, rt, got, want)
				}
			}
		}
	})

	t.Run("matchesAny branches for empty, finite smaller/larger, and cofinite pigeonhole/exact", func(t *testing.T) {
		reqSet := func(names ...string) map[string]struct{} {
			out := make(map[string]struct{}, len(names))
			for _, n := range names {
				out[legacyvalue.Fold(n)] = struct{}{}
			}
			return out
		}
		if m := buildResourceTypeMatcher(nil); m.matchesAny(map[string]struct{}{}) {
			t.Error("admitsAll matcher must return false for empty requested set")
		}
		// Finite |d| < |req| (hit and miss).
		mSmall := buildResourceTypeMatcher(strPtr("resourceType == 'Invoice'"))
		if !mSmall.matchesAny(reqSet("Order", "invoice", "Ticket")) {
			t.Error("finite |d|<|req| hit = false, want true")
		}
		if mSmall.matchesAny(reqSet("Order", "Ticket", "Payment")) {
			t.Error("finite |d|<|req| miss = true, want false")
		}
		// Finite |d| > |req| (hit and miss).
		mLarge := buildResourceTypeMatcher(strPtr("resourceType IN 'Invoice', 'Order', 'Ticket'"))
		if !mLarge.matchesAny(reqSet("ORDER")) {
			t.Error("finite |d|>|req| hit = false, want true")
		}
		if mLarge.matchesAny(reqSet("Payment")) {
			t.Error("finite |d|>|req| miss = true, want false")
		}
		// Cofinite |req| > |d| (pigeonhole hit), |req| <= |d| all-excluded (miss) and partial-overlap (hit).
		mCofin := buildResourceTypeMatcher(strPtr("resourceType NOT IN 'Order', 'Invoice'"))
		if !mCofin.matchesAny(reqSet("Order", "Invoice", "Ticket")) {
			t.Error("cofinite |req|>|d| pigeonhole = false, want true")
		}
		if mCofin.matchesAny(reqSet("order", "INVOICE")) {
			t.Error("cofinite |req|==|d| all-excluded = true, want false")
		}
		if !mCofin.matchesAny(reqSet("order", "Ticket")) {
			t.Error("cofinite |req|==|d| partial-overlap = false, want true")
		}
	})

	t.Run("non-string or reversed IN/NOT IN falls back to conservative admits-all", func(t *testing.T) {
		cases := []struct {
			name string
			atom policyir.Atom
		}{
			{
				name: "reversed IN",
				atom: policyir.Compare{Left: policyir.String{Value: "Order"}, Op: policyir.OpIn, Right: policyir.ResourceType{}},
			},
			{
				name: "non-list right operand",
				atom: policyir.Compare{Left: policyir.ResourceType{}, Op: policyir.OpIn, Right: policyir.String{Value: "Order"}},
			},
			{
				name: "non-string list item",
				atom: policyir.Compare{Left: policyir.ResourceType{}, Op: policyir.OpIn, Right: policyir.List{Items: []policyir.Literal{policyir.Number{Text: "1"}}}},
			},
		}
		for _, tc := range cases {
			c := atomResourceTypeConstraint(tc.atom)
			if !c.admitsAll() {
				t.Errorf("%s (%#v): constraint = %+v, want admitsAll", tc.name, tc.atom, c)
			}
		}
	})

	t.Run("large exclusion conjunction after unconstrained atom compiles in place without quadratic map copies", func(t *testing.T) {
		reqSet := func(names ...string) map[string]struct{} {
			m := make(map[string]struct{}, len(names))
			for _, n := range names {
				m[legacyvalue.Fold(n)] = struct{}{}
			}
			return m
		}
		const nExcl = 2000
		var sb strings.Builder
		sb.WriteString("false")
		for i := range nExcl {
			// Lowercase ASCII avoids per-atom strings.ToLower allocations so AllocsPerRun
			// isolates map growth (~32 allocs in place vs >4,000 maps with quadratic copying).
			fmt.Fprintf(&sb, " AND resourceType != 'r%d'", i)
		}
		cond, err := policyir.ParseCondition(sb.String(), policyir.PlaceSetTarget, "")
		if err != nil {
			t.Fatalf("ParseCondition: %v", err)
		}
		m := compileResourceTypeCondition(cond)
		if m.admitsAll {
			t.Fatal("matcher.admitsAll = true, want false")
		}
		if m.matchesAny(reqSet("R0", "R1999")) {
			t.Error("matchesAny(excluded R0, R1999) = true, want false")
		}
		if !m.matchesAny(reqSet("R0", "R2000")) {
			t.Error("matchesAny(R0, R2000) = false, want true")
		}
		if allocs := testing.AllocsPerRun(5, func() { _ = compileResourceTypeCondition(cond) }); allocs > 200 {
			t.Errorf("compileResourceTypeCondition(2000 !=) allocs = %.0f, want <= 200", allocs)
		}

		// Finite IN followed by 500 != exclusions also narrows in place without quadratic copying.
		var sbIn strings.Builder
		sbIn.WriteString("resourceType IN ")
		for i := range 600 {
			if i > 0 {
				sbIn.WriteString(", ")
			}
			fmt.Fprintf(&sbIn, "'f%d'", i)
		}
		for i := range 500 {
			fmt.Fprintf(&sbIn, " AND resourceType != 'f%d'", i)
		}
		condIn, err := policyir.ParseCondition(sbIn.String(), policyir.PlaceSetTarget, "")
		if err != nil {
			t.Fatalf("ParseCondition(IN+NE): %v", err)
		}
		mIn := compileResourceTypeCondition(condIn)
		if mIn.matchesAny(reqSet("F0", "F499")) {
			t.Error("IN+NE matchesAny(F0, F499) = true, want false")
		}
		if !mIn.matchesAny(reqSet("F500")) {
			t.Error("IN+NE matchesAny(F500) = false, want true")
		}
		if allocs := testing.AllocsPerRun(5, func() { _ = compileResourceTypeCondition(condIn) }); allocs > 200 {
			t.Errorf("compileResourceTypeCondition(IN+500 !=) allocs = %.0f, want <= 200", allocs)
		}
	})

	t.Run("mixed-type NOT IN after exclusion leaves prior exclusions unmodified", func(t *testing.T) {
		cond := &policyir.Condition{
			Disjuncts: [][]policyir.Atom{
				{
					policyir.Compare{Left: policyir.ResourceType{}, Op: policyir.OpNE, Right: policyir.String{Value: "R0"}},
					policyir.Compare{
						Left: policyir.ResourceType{},
						Op:   policyir.OpNotIn,
						Right: policyir.List{
							Items: []policyir.Literal{
								policyir.String{Value: "R1"},
								policyir.Number{Text: "1"},
							},
						},
					},
				},
			},
		}
		m := compileResourceTypeCondition(cond)
		if m.admitsAll {
			t.Fatal("matcher.admitsAll = true, want false (R0 exclusion must be preserved)")
		}
		if m.matchesAny(map[string]struct{}{legacyvalue.Fold("r0"): {}}) {
			t.Error("matchesAny(r0) = true, want false")
		}
		if !m.matchesAny(map[string]struct{}{legacyvalue.Fold("R1"): {}}) {
			t.Error("matchesAny(R1) = false, want true (mixed-type NOT IN must not mutate exclusions)")
		}
	})

	t.Run("order-dependent IN/EQ/NE/NOT IN intersections", func(t *testing.T) {
		reqSet := func(names ...string) map[string]struct{} {
			m := make(map[string]struct{}, len(names))
			for _, n := range names {
				m[legacyvalue.Fold(n)] = struct{}{}
			}
			return m
		}
		cases := []struct {
			name   string
			target string
			admit  []string
			reject []string
		}{
			{
				name:   "IN followed by case-folded matching EQ narrows to singleton",
				target: "resourceType IN 'Order', 'Invoice' AND resourceType == 'order'",
				admit:  []string{"Order", "ORDER"},
				reject: []string{"Invoice", "Ticket"},
			},
			{
				name:   "IN followed by non-matching EQ admits nothing",
				target: "resourceType IN 'Order', 'Invoice' AND resourceType == 'Ticket'",
				reject: []string{"Order", "Invoice", "Ticket"},
			},
			{
				name:   "NE followed by case-folded excluded EQ admits nothing",
				target: "resourceType != 'Order' AND resourceType == 'order'",
				reject: []string{"Order", "Invoice"},
			},
			{
				name:   "NE followed by non-excluded EQ narrows to singleton",
				target: "resourceType != 'Order' AND resourceType == 'Invoice'",
				admit:  []string{"invoice"},
				reject: []string{"Order", "Ticket"},
			},
			{
				name:   "finite IN followed by quoted-string NOT IN narrows case-insensitively",
				target: "resourceType IN 'Order', 'Invoice', 'Ticket' AND resourceType NOT IN 'order', 'TICKET'",
				admit:  []string{"INVOICE"},
				reject: []string{"Order", "Ticket", "Payment"},
			},
			{
				name:   "finite IN followed by quoted-string NOT IN covering all elements admits nothing",
				target: "resourceType IN 'Order', 'Invoice' AND resourceType NOT IN 'order', 'invoice'",
				reject: []string{"Order", "Invoice", "Ticket"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := buildResourceTypeMatcher(strPtr(tc.target))
				for _, rt := range tc.admit {
					if !m.matchesAny(reqSet(rt)) {
						t.Errorf("target %q: matchesAny(%q) = false, want true", tc.target, rt)
					}
				}
				for _, rt := range tc.reject {
					if m.matchesAny(reqSet(rt)) {
						t.Errorf("target %q: matchesAny(%q) = true, want false", tc.target, rt)
					}
				}
			})
		}
	})
}

func TestV3PIPsUpgradeReconcilesCountersForOtherTenants(t *testing.T) {
	runUpgradeCase := func(t *testing.T, sqlName, jsonName string) (*pgx.ConnConfig, int64, int64) {
		t.Helper()
		config := migratedDatabase(t)
		// Roll back the migration marker for reconcile_v3_pips_identity to simulate a pre-upgrade DB.
		exec(t, config, `DELETE FROM bun_migrations WHERE name = '20261218000001_reconcile_v3_pips_identity'`)

		raw := `{"cacheable":false,"claim":"c","domain":"d1","name":"` + jsonName + `","pipType":"TOKEN","type":"UUID"}`
		oldItems, _, err := model.BuildTenantV3PIPs("t1", []model.TenantPIPInput{
			{Name: jsonName, Domain: "d1", HasDomain: true, Raw: []byte(raw)},
		}, true)
		if err != nil {
			t.Fatalf("old BuildTenantV3PIPs: %v", err)
		}
		oldBytes := int64(len(oldItems[0]))
		execArgs(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', $1, 'd1', $2::jsonb)`, sqlName, raw)
		execArgs(t, config, `INSERT INTO tenant_collection_sizes (tenant, form, item_bytes, item_count) VALUES ('t1', 'v3_pips', $1, 1)`, oldBytes)
		execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_pips'`, oldBytes)

		// Apply upgrade migrations.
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
			t.Fatalf("upgrade migrate: %v", err)
		}

		newItems, _, err := model.BuildTenantV3PIPs("t1", []model.TenantPIPInput{
			{Name: sqlName, Domain: "d1", HasDomain: true, Raw: []byte(raw)},
		}, true)
		if err != nil {
			t.Fatalf("new BuildTenantV3PIPs: %v", err)
		}

		// Simulate a rolling-upgrade old replica writing another domain (d1b) of t1 after the
		// migration ran: the old replica retains d1's persisted document and sizes it with the
		// old JSON-name projection (leaving Name="" so JSON "name" is not overwritten). Because
		// the migration reconciled pips.document->>'name' to sqlName, the old replica must compute
		// the exact same contribution for d1 and not regress collection_sizes.
		var persistedD1 []byte
		if err := pgtest.Connect(t, config).QueryRow(context.Background(),
			`SELECT document::text FROM pips WHERE tenant = 't1' AND name = $1`, sqlName).Scan(&persistedD1); err != nil {
			t.Fatalf("read persisted d1 PIP after migration: %v", err)
		}
		t1OtherRaw := `{"cacheable":false,"claim":"o","domain":"d1b","name":"subject.t1other","pipType":"TOKEN","type":"UUID"}`
		execArgs(t, config, `INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', 'subject.t1other', 'd1b', $1::jsonb)`, t1OtherRaw)
		oldReplicaItems, _, err := model.BuildTenantV3PIPs("t1", []model.TenantPIPInput{
			{Name: "", Domain: "d1", HasDomain: true, Raw: persistedD1},
			{Name: "", Domain: "d1b", HasDomain: true, Raw: []byte(t1OtherRaw)},
		}, true)
		if err != nil {
			t.Fatalf("old-replica BuildTenantV3PIPs: %v", err)
		}
		var oldRepBytes int64
		for _, it := range oldReplicaItems {
			oldRepBytes += int64(len(it))
		}
		t1OtherItems, _, err := model.BuildTenantV3PIPs("t1", []model.TenantPIPInput{
			{Name: "subject.t1other", Domain: "d1b", HasDomain: true, Raw: []byte(t1OtherRaw)},
		}, true)
		if err != nil {
			t.Fatalf("t1Other BuildTenantV3PIPs: %v", err)
		}
		wantAfterOldRep := int64(len(newItems[0])) + int64(len(t1OtherItems[0]))
		if oldRepBytes != wantAfterOldRep || len(oldReplicaItems) != 2 {
			t.Fatalf("old-replica projection after migration = (%d, %d), want (%d, 2)", oldRepBytes, len(oldReplicaItems), wantAfterOldRep)
		}
		// Persist the old-replica counter update and then delete d1b back so t1 has just d1,
		// verifying the old replica cannot drift collection_sizes off the SQL-aligned value.
		execArgs(t, config, `UPDATE tenant_collection_sizes SET item_bytes = $1, item_count = 2 WHERE tenant = 't1' AND form = 'v3_pips'`, oldRepBytes)
		execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 2 WHERE form = 'v3_pips'`, oldRepBytes)
		exec(t, config, `DELETE FROM pips WHERE tenant = 't1' AND domain = 'd1b'`)
		oldRepBackItems, _, err := model.BuildTenantV3PIPs("t1", []model.TenantPIPInput{
			{Name: "", Domain: "d1", HasDomain: true, Raw: persistedD1},
		}, true)
		if err != nil {
			t.Fatalf("old-replica restore BuildTenantV3PIPs: %v", err)
		}
		oldRepBackBytes := int64(len(oldRepBackItems[0]))
		execArgs(t, config, `UPDATE tenant_collection_sizes SET item_bytes = $1, item_count = 1 WHERE tenant = 't1' AND form = 'v3_pips'`, oldRepBackBytes)
		execV4AwareArgs(t, config, `UPDATE collection_sizes SET item_bytes = $1, item_count = 1 WHERE form = 'v3_pips'`, oldRepBackBytes)

		return config, oldBytes, int64(len(newItems[0]))
	}

	t2Body := `[{"name":"subject.t2pip","pipType":"TOKEN","claim":"two"}]`
	t2Canon := `{"cacheable":false,"claim":"two","domain":"d2","name":"subject.t2pip","pipType":"TOKEN","type":"UUID"}`
	t2Items, _, err := model.BuildTenantV3PIPs("t2", []model.TenantPIPInput{
		{Name: "subject.t2pip", Domain: "d2", HasDomain: true, Raw: []byte(t2Canon)},
	}, true)
	if err != nil {
		t.Fatalf("t2 BuildTenantV3PIPs: %v", err)
	}
	t2ItemBytes := int64(len(t2Items[0]))

	t.Run("growth rejects other tenant write exceeding true v3 size", func(t *testing.T) {
		config, oldT1, newT1 := runUpgradeCase(t, "subject.very_long_sql_identity_name_after_upgrade", "s")
		if newT1 <= oldT1 {
			t.Fatalf("expected growth: old=%d new=%d", oldT1, newT1)
		}
		srv := newServer(t, poolOn(t, config), discardLog{}, "t2")
		mux := handlerFor(t, srv.PublicPort())

		// Set MaxCollectionBytes strictly between old-counter projection and true reconciled projection:
		// without reconciliation this write would wrongly succeed; with reconciliation it must fail LIMIT_EXCEEDED.
		oldResp := v3ResponseBytes(collectionPIPs, oldT1+t2ItemBytes, 2)
		trueResp := v3ResponseBytes(collectionPIPs, newT1+t2ItemBytes, 2)
		srv.st.limits.MaxCollectionBytes = (oldResp + trueResp) / 2
		refusedWith(t, request(t, mux, http.MethodPut, pipsPath+"d2", t2Body), "LIMIT_EXCEEDED")

		// Raising limit to trueResp allows t2's write and collection_sizes matches GET /access/v3/config/pips exactly.
		srv.st.limits.MaxCollectionBytes = trueResp
		if r := request(t, mux, http.MethodPut, pipsPath+"d2", t2Body); r.Code != http.StatusCreated {
			t.Fatalf("PUT t2 at exact trueResp = %d %s, want 201", r.Code, r.Body)
		}
		v3Body := request(t, mux, http.MethodGet, v3PIPsPath, "").Body.Bytes()
		sz := readDBCollectionSize(t, config, collectionFormV3PIPs)
		if got := v3ResponseBytes(collectionPIPs, sz.itemBytes, sz.itemCount); got != int64(len(v3Body)) || got != trueResp {
			t.Errorf("collection_sizes respBytes = %d, v3Body = %d, want %d", got, len(v3Body), trueResp)
		}
	})

	t.Run("shrink accepts other tenant write that fits true v3 size", func(t *testing.T) {
		config, oldT1, newT1 := runUpgradeCase(t, "s", "subject.very_long_stale_json_identity_name_before_upgrade")
		if newT1 >= oldT1 {
			t.Fatalf("expected shrink: old=%d new=%d", oldT1, newT1)
		}
		srv := newServer(t, poolOn(t, config), discardLog{}, "t2")
		mux := handlerFor(t, srv.PublicPort())

		// Set MaxCollectionBytes strictly between true reconciled projection and stale oversized projection:
		// without reconciliation this write would be falsely refused; with reconciliation it must succeed.
		trueResp := v3ResponseBytes(collectionPIPs, newT1+t2ItemBytes, 2)
		oldResp := v3ResponseBytes(collectionPIPs, oldT1+t2ItemBytes, 2)
		srv.st.limits.MaxCollectionBytes = (trueResp + oldResp) / 2
		if r := request(t, mux, http.MethodPut, pipsPath+"d2", t2Body); r.Code != http.StatusCreated {
			t.Fatalf("PUT t2 after shrink reconciliation = %d %s, want 201", r.Code, r.Body)
		}
		v3Body := request(t, mux, http.MethodGet, v3PIPsPath, "").Body.Bytes()
		sz := readDBCollectionSize(t, config, collectionFormV3PIPs)
		if got := v3ResponseBytes(collectionPIPs, sz.itemBytes, sz.itemCount); got != int64(len(v3Body)) || got != trueResp {
			t.Errorf("collection_sizes respBytes = %d, v3Body = %d, want %d", got, len(v3Body), trueResp)
		}
	})
}

func TestMigrationReconcile_InvalidatesPrewarmedV3Caches(t *testing.T) {
	config := migratedDatabase(t)
	exec(t, config, `DELETE FROM bun_migrations WHERE name = '20261218000001_reconcile_v3_pips_identity'`)

	// Seed same-length mismatched identities in both pips (subject.real vs subject.old1) and
	// ACTIVE policy_sets (sqlID vs staleID) so byte counts stay identical while distributed identity changes.
	const (
		sqlID   = "70000000-0000-4000-8000-000000000001"
		staleID = "70000000-0000-4000-8000-000000000002"
	)
	execArgs(t, config,
		`INSERT INTO pips (tenant, name, domain, document) VALUES ('t1', 'subject.real', 'd1', '{"cacheable":false,"claim":"c","domain":"d1","name":"subject.old1","pipType":"TOKEN","type":"UUID"}'::jsonb)`)
	execArgs(t, config,
		`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('t1', $1, 'ACTIVE', 'DEFAULT', NULL, $2::jsonb)`,
		sqlID, `{"combiningAlgorithm":"DENY_UNLESS_PERMIT","domain":"","name":"S","policySetId":"`+staleID+`","status":"ACTIVE","target":"true","type":"DEFAULT"}`)
	exec(t, config, `UPDATE collection_state SET revision = 0, last_modified = '2026-01-01T00:00:00Z'`)

	srv := newServer(t, poolOn(t, config), discardLog{}, "t1")
	mux := handlerFor(t, srv.PublicPort())

	// Seed simulated pre-upgrade stale snapshots at snapRev=0 into both caches (representing an
	// already-running older replica during a rolling upgrade) and attach rebuild counters.
	oldStamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	staleHash := strings.Repeat("0", 64)
	stalePIPsBody, _ := v3Envelope("pips", staleHash, oldStamp, []byte(`[{"name":"subject.old1"}]`))
	staleSetsBody, _ := v3Envelope("policySets", staleHash, oldStamp, []byte(`[{"policySetId":"`+staleID+`"}]`))
	var pipRebuilds, setRebuilds atomic.Int32
	srv.pipsCache.mu.Lock()
	srv.pipsCache.hasSnap = true
	srv.pipsCache.snapRev = 0
	srv.pipsCache.snap = &pipsSnapshot{allBody: stalePIPsBody}
	srv.pipsCache.onRebuild = func() { pipRebuilds.Add(1) }
	srv.pipsCache.mu.Unlock()

	srv.policySetsCache.mu.Lock()
	srv.policySetsCache.hasSnap = true
	srv.policySetsCache.snapRev = 0
	srv.policySetsCache.snap = &policySetsSnapshot{lastModified: oldStamp, hash: staleHash, v3AllBody: staleSetsBody, v4AllBody: staleSetsBody}
	srv.policySetsCache.onRebuild = func() { setRebuilds.Add(1) }
	srv.policySetsCache.mu.Unlock()

	// Confirm the prewarmed caches serve the stale rev=0 snapshots before migration runs.
	if got := request(t, mux, http.MethodGet, v3PIPsPath, "").Body.String(); !strings.Contains(got, `"subject.old1"`) {
		t.Fatalf("prewarmed pips cache did not return stale snapshot: %s", got)
	}
	if got := request(t, mux, http.MethodGet, v3PolicySetsPath, "").Body.String(); !strings.Contains(got, staleID) {
		t.Fatalf("prewarmed policySets cache did not return stale snapshot: %s", got)
	}
	if pipRebuilds.Load() != 0 || setRebuilds.Load() != 0 {
		t.Fatalf("unexpected rebuild before migration: pips=%d sets=%d", pipRebuilds.Load(), setRebuilds.Load())
	}

	// Run upgrade migrations: collection_state advances, invalidating both prewarmed caches.
	fence := &pgstart.Fence{}
	if err := pgstart.Run(context.Background(), pgstart.Config{
		Open: pgstart.OpenWith(config, fence, nil), Fence: fence, LockKey: 1,
		MigrationTimeout: 10 * time.Second, TableLockTimeout: 5 * time.Second, LockPoll: 50 * time.Millisecond, CheckTimeout: 5 * time.Second,
		Migrations: schema.Migrations(),
	}); err != nil {
		t.Fatalf("upgrade migrate: %v", err)
	}

	afterPIPs := v3(t, mux, v3PIPsPath)
	afterSets := v3(t, mux, v3PolicySetsPath)
	if pipRebuilds.Load() != 1 || setRebuilds.Load() != 1 {
		t.Errorf("cache rebuild counts after migration = (pips=%d, sets=%d), want (1, 1)", pipRebuilds.Load(), setRebuilds.Load())
	}
	if !strings.Contains(string(afterPIPs.PIPs), `"name":"subject.real"`) || afterPIPs.Hash == staleHash || afterPIPs.LastModificationTimestamp == oldStamp.Format(v3TimestampLayout) {
		t.Errorf("v3 pips after migration = %+v, want reconciled subject.real, new hash, and advanced timestamp", afterPIPs)
	}
	if !strings.Contains(string(afterSets.PolicySets), `"policySetId":"`+sqlID+`"`) || afterSets.Hash == staleHash || afterSets.LastModificationTimestamp == oldStamp.Format(v3TimestampLayout) {
		t.Errorf("v3 policySets after migration = %+v, want reconciled %s, new hash, and advanced timestamp", afterSets, sqlID)
	}
}

func TestV3PolicySets_RejectsMalformedNumericMetadata(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
	}{
		{"numeric domain", `{"policySetId":"71000000-0000-4000-8000-000000000001","name":"Bad","type":"DEFAULT","status":"ACTIVE","domain":123,"combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`},
		{"numeric policySetId", `{"policySetId":123,"name":"Bad","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := migratedDatabase(t)
			mux := serverOn(t, config, discardLog{})
			execArgs(t, config,
				`INSERT INTO policy_sets (tenant, id, status, type, domain, document) VALUES ('acme', '71000000-0000-4000-8000-000000000001', 'ACTIVE', 'DEFAULT', NULL, $1::jsonb)`,
				tc.doc)
			if r := request(t, mux, http.MethodGet, v3PolicySetsPath, ""); r.Code != http.StatusInternalServerError {
				t.Errorf("GET v3 policySets with %s = %d %s, want 500", tc.name, r.Code, r.Body)
			}
		})
	}
}

func TestV3Distribution_SnapshotHeaderAndFilteredLimits(t *testing.T) {
	t.Run("X-Authz-Snapshot reflects cross-collection revisions across writes and cache hits (ADR-0110 R15)", func(t *testing.T) {
		config := migratedDatabase(t)
		mux := serverOn(t, config, discardLog{})

		r0 := request(t, mux, http.MethodGet, v3PolicySetsPath, "")
		if r0.Code != http.StatusOK || r0.Header().Get(snapshotHeaderName) != "rev=0; policySets=0; pips=0; obligations=0" {
			t.Fatalf("initial GET v3 policySets = %d hdr=%q, want 200 rev=0; policySets=0; pips=0; obligations=0",
				r0.Code, r0.Header().Get(snapshotHeaderName))
		}

		// Write policies -> global rev=1, policySets=1, pips=0.
		if rec := request(t, mux, http.MethodPut, policiesPath+"billing", billingPolicies); rec.Code != http.StatusOK {
			t.Fatalf("PUT policies = %d %s", rec.Code, rec.Body)
		}
		r1 := request(t, mux, http.MethodGet, v3PolicySetsPath, "")
		if r1.Code != http.StatusOK || r1.Header().Get(snapshotHeaderName) != "rev=1; policySets=1; pips=0; obligations=0" {
			t.Errorf("after PUT policies: GET v3 policySets hdr = %q, want rev=1; policySets=1; pips=0; obligations=0",
				r1.Header().Get(snapshotHeaderName))
		}

		// Write PIPs -> global rev=2, policySets=1, pips=1.
		// Cached policySets GET must report the latest committed vector (rev=2; policySets=1; pips=1).
		if rec := request(t, mux, http.MethodPut, pipsPath+"billing", tenantPIP); rec.Code != http.StatusCreated {
			t.Fatalf("PUT pips = %d %s", rec.Code, rec.Body)
		}
		r2Sets := request(t, mux, http.MethodGet, v3PolicySetsPath, "")
		r2PIPs := request(t, mux, http.MethodGet, v3PIPsPath, "")
		const wantVec = "rev=2; policySets=1; pips=1; obligations=0"
		if r2Sets.Header().Get(snapshotHeaderName) != wantVec || r2PIPs.Header().Get(snapshotHeaderName) != wantVec {
			t.Errorf("after PUT pips: headers = (%q, %q), want both %q",
				r2Sets.Header().Get(snapshotHeaderName), r2PIPs.Header().Get(snapshotHeaderName), wantVec)
		}
	})

	t.Run("resource_types count over 1000 and filtered response over MaxCollectionBytes answer 400 LIMIT_EXCEEDED (ADR-0110 R16)", func(t *testing.T) {
		config := migratedDatabase(t)
		srv := newServer(t, poolOn(t, config), discardLog{}, "acme")
		mux := handlerFor(t, srv.PublicPort())

		if rec := request(t, mux, http.MethodPut, policiesPath+"billing", billingPolicies); rec.Code != http.StatusOK {
			t.Fatalf("PUT policies = %d %s", rec.Code, rec.Body)
		}

		// 1001 entries in resource_types -> 400 LIMIT_EXCEEDED.
		parts := make([]string, maxResourceTypesFilter+1)
		for i := range parts {
			parts[i] = fmt.Sprintf("T%d", i)
		}
		rec := request(t, mux, http.MethodGet, v3PolicySetsPath+"?resource_types="+strings.Join(parts, ","), "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
			t.Errorf("GET v3 policySets with 1001 resource_types = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
		}

		// Filtered response exceeding MaxCollectionBytes -> 400 LIMIT_EXCEEDED without buffering unbounded body.
		srv.st.limits.MaxCollectionBytes = 200
		rec = request(t, mux, http.MethodGet, v3PolicySetsPath+"?resource_types=Invoice", "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"LIMIT_EXCEEDED"`) {
			t.Errorf("GET filtered v3 policySets over MaxCollectionBytes = %d %s, want 400 LIMIT_EXCEEDED", rec.Code, rec.Body)
		}
	})
}
