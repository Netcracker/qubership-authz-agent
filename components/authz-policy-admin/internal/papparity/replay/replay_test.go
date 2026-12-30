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

package replay_test

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/netcracker/qubership-core-lib-go-fiber-server-utils/v3/security"
	"github.com/netcracker/qubership-core-lib-go/v3/serviceloader"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"authz-agent/components/authz-policy-admin/internal/access"
	"authz-agent/components/authz-policy-admin/internal/papparity"
	"authz-agent/components/authz-policy-admin/internal/pgstart"
	"authz-agent/components/authz-policy-admin/internal/pgtest"
	"authz-agent/components/authz-policy-admin/internal/schema"
	"authz-agent/components/authz-policy-admin/internal/server"
	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/tokentest"
	"authz-agent/internal/token/verify"
)

const testPolicyManagerRole = "ROLE_POLICY_MANAGER"

func init() {
	serviceloader.Register(1, &security.DummyFiberServerSecurityMiddleware{})
}

type discardLog struct{}

func (discardLog) Infof(string, ...any)           {}
func (discardLog) Warnf(string, ...any)           {}
func (discardLog) Errorf(string, ...any)          {}
func (discardLog) InfoC(context.Context, string)  {}
func (discardLog) WarnC(context.Context, string)  {}
func (discardLog) ErrorC(context.Context, string) {}
func (discardLog) Debugf(string, ...any)          {}

type fixedDefaultTenant string

func (d fixedDefaultTenant) ID() string { return string(d) }

type replayAuth struct {
	issuer   *tokentest.Issuer
	verifier *verify.Verifier
	guard    *access.Guard
	token    string
}

var sharedAuth *replayAuth

func TestMain(m *testing.M) {
	auth, err := startReplayAuth()
	if err != nil {
		panic("startReplayAuth: " + err.Error())
	}
	sharedAuth = auth
	// pgtest.Main terminates the process via os.Exit, releasing the loopback
	// issuer listener on exit.
	pgtest.Main(m)
}

func startReplayAuth() (*replayAuth, error) {
	issuer := tokentest.NewIssuer()
	set, err := keys.New(issuer.Config(), keys.Options{Log: discardLog{}})
	if err != nil {
		issuer.Close()
		return nil, fmt.Errorf("keys.New: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		set.Run(ctx)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(set.Unmet()) > 0 {
		if time.Now().After(deadline) {
			cancel()
			<-done
			issuer.Close()
			return nil, fmt.Errorf("tokentest keys did not load within 5s")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done

	verifier := verify.New(set, verify.Options{})
	guard, err := access.New(access.Config{
		Verifier:           verifier,
		DefaultTenant:      fixedDefaultTenant(papparity.DefaultTenant),
		PolicyManagerRoles: []string{testPolicyManagerRole},
		Registerer:         prometheus.NewRegistry(),
		RefusalLog:         discardLog{},
		AuditLog:           discardLog{},
		CEFLog:             discardLog{},
	})
	if err != nil {
		issuer.Close()
		return nil, fmt.Errorf("access.New: %w", err)
	}
	now := time.Now()
	claims := issuer.Claims()
	claims["iat"] = now.Add(-time.Minute).Unix()
	claims["exp"] = now.Add(24 * time.Hour).Unix()
	maps.Copy(claims, map[string]any{
		"realm_access": map[string]any{"roles": []string{"ROLE_M2M", testPolicyManagerRole}},
	})
	return &replayAuth{
		issuer:   issuer,
		verifier: verifier,
		guard:    guard,
		token:    issuer.Sign(claims),
	}, nil
}

type fileHarness struct {
	file   papparity.LoadedFile
	db     *bun.DB
	srv    *server.Server
	app    *fiber.App
	closed sync.Once
}

func (h *fileHarness) close() {
	h.closed.Do(func() {
		if h.srv != nil {
			h.srv.Stop()
		}
		if h.app != nil {
			_ = h.app.ShutdownWithTimeout(5 * time.Second)
		}
		if h.db != nil {
			_ = h.db.Close()
		}
	})
}

func (h *fileHarness) do(_ context.Context, req *http.Request) (papparity.HTTPResponse, error) {
	resp, err := h.app.Test(req, fiber.TestConfig{
		Timeout:       30 * time.Second,
		FailOnTimeout: true,
	})
	if err != nil {
		return papparity.HTTPResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return papparity.HTTPResponse{}, fmt.Errorf("read response body: %w", err)
	}
	return papparity.HTTPResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        body,
	}, nil
}

func repoTestdataDir(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	for {
		candidate := filepath.Join(dir, "test", "parity", "suite", "testdata")
		if _, err := os.Stat(filepath.Join(candidate, "pap-operations.json")); err == nil {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate test/parity/suite/testdata above working directory")
		}
		dir = parent
	}
}

func buildFileHarnesses(t *testing.T, files []papparity.LoadedFile) []*fileHarness {
	t.Helper()
	ctx := context.Background()

	// Migrate one template database. pgstart.Run closes its own migrator pool
	// before returning, so the template DB can be cloned immediately.
	tmplCfg := pgtest.Database(t)
	fence := &pgstart.Fence{}
	if err := pgstart.Run(ctx, pgstart.Config{
		Open:             pgstart.OpenWith(tmplCfg, fence, nil),
		Fence:            fence,
		LockKey:          1,
		MigrationTimeout: 10 * time.Second,
		TableLockTimeout: 5 * time.Second,
		LockPoll:         50 * time.Millisecond,
		CheckTimeout:     5 * time.Second,
		Migrations:       schema.Migrations(),
	}); err != nil {
		t.Fatalf("migrate template database %s: %v", tmplCfg.Database, err)
	}

	admin := pgtest.Admin(t)
	harnesses := make([]*fileHarness, 0, len(files))

	// Sequential setup pass: clone every per-file database and build every
	// server.New + server.App sequentially so ctxmanager.Register never races.
	for i, lf := range files {
		dbName := tmplCfg.Database + "_f" + strconv.Itoa(i+1)
		if _, err := admin.Exec(ctx, "CREATE DATABASE "+dbName+" TEMPLATE "+tmplCfg.Database); err != nil {
			t.Fatalf("clone database %s for %s: %v", dbName, lf.Rel, err)
		}
		cfg := tmplCfg.Copy()
		cfg.Database = dbName
		cfg.RuntimeParams["application_name"] = dbName

		db := bun.NewDB(stdlib.OpenDB(*cfg), pgdialect.New())
		db.SetMaxOpenConns(2)
		db.SetMaxIdleConns(1)

		open := func(context.Context) (*bun.DB, error) { return db, nil }
		srv := server.New(open, discardLog{}, sharedAuth.guard, fixedDefaultTenant(papparity.DefaultTenant))
		app, err := server.App(ctx, srv.PublicPort(), discardLog{})
		if err != nil {
			srv.Stop()
			_ = db.Close()
			_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
			t.Fatalf("server.App for %s: %v", lf.Rel, err)
		}

		h := &fileHarness{file: lf, db: db, srv: srv, app: app}
		nameCopy := dbName
		t.Cleanup(func() {
			h.close()
			_, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+nameCopy+" WITH (FORCE)")
		})
		harnesses = append(harnesses, h)
	}
	return harnesses
}

func runHarnesses(
	ctx context.Context,
	harnesses []*fileHarness,
	byKey map[string]papparity.ExpectedObservation,
	allowlist *papparity.ValidatedAllowlist,
	expectedCodes map[string][]string,
) []papparity.FileRunResult {
	workers := min(runtime.GOMAXPROCS(0), 6)
	if workers < 1 {
		workers = 1
	}
	results := make([]papparity.FileRunResult, len(harnesses))
	jobs := make(chan int, len(harnesses))
	for i := range harnesses {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				h := harnesses[idx]
				func() {
					defer h.close()
					results[idx] = papparity.RunFile(ctx, h.file, byKey, sharedAuth.token, h.do, allowlist, expectedCodes)
				}()
			}
		}()
	}
	wg.Wait()
	return results
}

func TestPAPParity(t *testing.T) {
	_, files, err := papparity.LoadCorpus(repoTestdataDir(t))
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	ordered, byKey, err := papparity.ExpectedObservations(files)
	if err != nil {
		t.Fatalf("ExpectedObservations: %v", err)
	}

	ad, err := papparity.LoadAllowedDifferences("allowed-differences.yaml")
	if err != nil {
		t.Fatalf("LoadAllowedDifferences: %v", err)
	}
	allowlist, err := papparity.ValidateAllowlist(files, ordered, byKey, ad)
	if err != nil {
		t.Fatalf("ValidateAllowlist: %v", err)
	}

	codeManifest, err := papparity.LoadExpectedErrorCodes("expected-error-codes.yaml")
	if err != nil {
		t.Fatalf("LoadExpectedErrorCodes: %v", err)
	}
	expectedCodes, err := papparity.ValidateExpectedErrorCodes(codeManifest, byKey)
	if err != nil {
		t.Fatalf("ValidateExpectedErrorCodes: %v", err)
	}

	harnesses := buildFileHarnesses(t, files)
	results := runHarnesses(context.Background(), harnesses, byKey, allowlist, expectedCodes)

	problems := papparity.ValidateCoverage(ordered, byKey, results, allowlist, expectedCodes)
	for _, p := range problems {
		t.Errorf("parity coverage failure: %s", p)
	}
}
