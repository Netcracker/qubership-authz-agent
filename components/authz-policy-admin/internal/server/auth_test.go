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
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/components/authz-policy-admin/internal/access"
	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/tokentest"
	"authz-agent/internal/token/verify"
)

const testPolicyManagerRole = "ROLE_POLICY_MANAGER"

type testAuth struct {
	issuer           *tokentest.Issuer
	verifier         *verify.Verifier
	pmToken          string
	readonlyM2MToken string
}

var (
	sharedAuthOnce sync.Once
	sharedAuth     *testAuth
)

func getTestAuth() *testAuth {
	sharedAuthOnce.Do(func() {
		issuer := tokentest.NewIssuer()
		set, err := keys.New(issuer.Config(), keys.Options{Log: discardLog{}})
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
		sign := func(extra map[string]any) string {
			claims := issuer.Claims()
			claims["iat"] = now.Add(-time.Minute).Unix()
			claims["exp"] = now.Add(24 * time.Hour).Unix()
			maps.Copy(claims, extra)
			return issuer.Sign(claims)
		}
		sharedAuth = &testAuth{
			issuer:   issuer,
			verifier: verifier,
			pmToken: sign(map[string]any{
				"realm_access": map[string]any{"roles": []string{"ROLE_M2M", testPolicyManagerRole}},
			}),
			readonlyM2MToken: sign(map[string]any{
				"realm_access": map[string]any{"roles": []string{"ROLE_M2M"}},
			}),
		}
	})
	return sharedAuth
}

func testAuthHeader() string {
	return "Bearer " + getTestAuth().pmToken
}

func testReadonlyAuthHeader() string {
	return "Bearer " + getTestAuth().readonlyM2MToken
}

func testSignToken(extra map[string]any) string {
	a := getTestAuth()
	claims := a.issuer.Claims()
	now := time.Now()
	claims["iat"] = now.Add(-time.Minute).Unix()
	claims["exp"] = now.Add(24 * time.Hour).Unix()
	maps.Copy(claims, extra)
	return a.issuer.Sign(claims)
}

func testGuard(t testing.TB, defaultTenant access.DefaultTenantProvider) *access.Guard {
	t.Helper()
	g, err := access.New(access.Config{
		Verifier:           getTestAuth().verifier,
		DefaultTenant:      defaultTenant,
		PolicyManagerRoles: []string{testPolicyManagerRole},
		RefusalLog:         discardLog{},
		AuditLog:           discardLog{},
		CEFLog:             discardLog{},
		Registerer:         prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("access.New() = %v", err)
	}
	return g
}

type staticDefaultTenant string

func (s staticDefaultTenant) ID() string { return string(s) }

// newServer builds a Server backed by a real tokentest-verified access.Guard
// and static defaultTenant for unit and integration tests.
func newServer(t testing.TB, open Open, log Logger, defaultTenant string) *Server {
	t.Helper()
	dt := staticDefaultTenant(defaultTenant)
	return New(open, log, testGuard(t, dt), dt)
}

func readyBool(ready func() bool) func() ReadyStatus {
	return func() ReadyStatus {
		return ReadyStatus{Ready: ready()}
	}
}
