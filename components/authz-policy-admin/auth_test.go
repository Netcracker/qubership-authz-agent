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

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/components/authz-policy-admin/internal/access"
	"authz-agent/components/authz-policy-admin/internal/server"
	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/tokentest"
	"authz-agent/internal/token/verify"
)

const testPolicyManagerRole = "ROLE_POLICY_MANAGER"

type mainTestAuth struct {
	issuer   *tokentest.Issuer
	verifier *verify.Verifier
	pmToken  string
}

var (
	mainAuthOnce sync.Once
	mainAuth     *mainTestAuth
)

func getMainTestAuth() *mainTestAuth {
	mainAuthOnce.Do(func() {
		issuer := tokentest.NewIssuer()
		set, err := keys.New(issuer.Config(), keys.Options{Log: discardDiagLog{}})
		if err != nil {
			panic("keys.New(tokentest): " + err.Error())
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
				panic("tokentest keys did not load within 5s")
			}
			time.Sleep(time.Millisecond)
		}
		cancel()
		<-done

		verifier := verify.New(set, verify.Options{})
		now := time.Now()
		claims := issuer.Claims()
		claims["iat"] = now.Add(-time.Minute).Unix()
		claims["exp"] = now.Add(24 * time.Hour).Unix()
		claims["realm_access"] = map[string]any{"roles": []string{"ROLE_M2M", testPolicyManagerRole}}
		mainAuth = &mainTestAuth{
			issuer:   issuer,
			verifier: verifier,
			pmToken:  issuer.Sign(claims),
		}
	})
	return mainAuth
}

type discardDiagLog struct{}

func (discardDiagLog) Infof(string, ...any) {}
func (discardDiagLog) Warnf(string, ...any) {}

type staticDefaultTenant string

func (s staticDefaultTenant) ID() string { return string(s) }

func mainTestAuthHeader() string {
	return "Bearer " + getMainTestAuth().pmToken
}

func mainTestGuard(t testing.TB, defaultTenant access.DefaultTenantProvider) *access.Guard {
	t.Helper()
	g, err := access.New(access.Config{
		Verifier:           getMainTestAuth().verifier,
		DefaultTenant:      defaultTenant,
		PolicyManagerRoles: []string{testPolicyManagerRole},
		RefusalLog:         discardDiagLog{},
		AuditLog:           discardDiagLog{},
		CEFLog:             discardDiagLog{},
		Registerer:         prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("access.New() = %v", err)
	}
	return g
}

// writeTestProvidersDir writes a schema-valid single identity-provider file
// pointing at the shared tokentest.Issuer into a temp directory for subprocess
// tests.
func writeTestProvidersDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	issuer := getMainTestAuth().issuer
	doc := map[string]any{
		"providers": map[string]any{
			"identity-provider": map[string]any{
				"type":     "single",
				"issuer":   issuer.URL(),
				"jwksUri":  issuer.URL() + "/jwks",
				"audience": map[string]any{"mode": "ignore"},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal providers.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "providers.json"), raw, 0o600); err != nil {
		t.Fatalf("write providers.json: %v", err)
	}
	return dir
}

func readyStatus(ready bool) func() server.ReadyStatus {
	return func() server.ReadyStatus {
		return server.ReadyStatus{Ready: ready}
	}
}
