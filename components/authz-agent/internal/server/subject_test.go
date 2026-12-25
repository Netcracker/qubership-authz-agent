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
	"cmp"
	"fmt"
	"net/http"
	"testing"

	"github.com/gofiber/fiber/v2"

	"authz-agent/internal/token/tokentest"
	"authz-agent/internal/token/verify"
)

// subjectApp is the public surface over sets, which verifies tokens and whose
// default tenant is a.
func subjectApp(t *testing.T, tokens tokenClaims, sets string) *fiber.App {
	t.Helper()
	return newPublicAppOver(t, tokens, inTenantA(registry(t, `{"policySets": [`+sets+`]}`)))
}

// subjectSet is a set of the tenant a with one rule of effect for the operation
// read on a doc.
func subjectSet(algorithm, effect, condition string) string {
	return fmt.Sprintf(`{"policySetId": "s", "name": "s", "status": "ACTIVE", "tenantId": "a",
		"target": "resourceType == 'doc'", "combiningAlgorithm": %[1]q,
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": %[1]q, "tenantId": "a",
			"rules": [{"ruleId": "r", "target": "operation == 'read'", "condition": %[2]q, "effect": %[3]q,
				"tenantId": "a"}]}]}`, algorithm, condition, effect)
}

// The answers are those the legacy service gave to these tokens, recorded in
// the rounds 69, 72, and 73 of the goldens. Where user is set, the token of the
// record is the caller's, and user is the claims of Incoming-Token.
func TestDecide_TheSubjectOfATokenIsTheOneOfTheRecordedAnswers(t *testing.T) {
	const (
		service = `{"sub": "5e0c", "azp": "parity-ts-service", "client_id": "parity-ts-service",
			"preferred_username": "service-account-parity-ts-service"}`
		role = `{"sub": "5e0c", "preferred_username": "parity-r72-role-m2m",
			"realm_access": {"roles": ["ROLE_PARITY_READER", "ROLE_M2M"]}}`
		external   = `{"sub": "5e0c", "preferred_username": "parity-r72-level", "level": "external"}`
		keyManager = `{"sub": "5e0c", "preferred_username": "parity-r72-level", "level": "key-manager"}`
		m2m        = `{"sub": "5e0c", "azp": "parity-m2m", "preferred_username": "service-account-parity-m2m",
			"realm_access": {"roles": ["ROLE_M2M"]}}`
		reader = `{"sub": "9d1f", "preferred_username": "parity-reader",
			"realm_access": {"roles": ["ROLE_PARITY_READER"]}}`
	)
	for _, tc := range []struct {
		record, claims string
		user           string
		anonymous      bool
		condition      string
		holds          bool
	}{
		{"ts72-service", service, "", false, "subject.id == 'parity-ts-service'", false},
		{"ts72-service", service, "", false, "subject.id IS NULL", false},
		{"ts72-service", service, "", false, "subject.type == 'SERVICE'", false},
		{"ts72-service", service, "", false, "subject.type == 'USER'", true},
		{"ts72-role-m2m", role, "", false, "subject.type == 'SERVICE'", true},
		{"ts72-role-m2m", role, "", false, "subject.type == 'USER'", false},
		{"ts72-level-external", external, "", false, "subject.type == 'SERVICE'", true},
		{"ts72-level-external", external, "", false, "subject.type == 'USER'", false},
		{"ts72-level-key-manager", keyManager, "", false, "subject.type == 'SERVICE'", true},
		{"ts72-level-key-manager", keyManager, "", false, "subject.type == 'USER'", false},
		{"ts73-m2m", m2m, "", false, "subject.id == 'parity-m2m'", false},
		{"ts73-m2m", m2m, "", false, "subject.id == ''", false},
		{"ts73-m2m", m2m, "", false, "subject.id IS NOT NULL", false},
		{"ts73-m2m", m2m, "", false, "subject.id IS NULL", true},
		{"ts73-anon-m2m", m2m, "", true, "subject.id == 'parity-m2m'", false},
		{"ts73-anon-m2m", m2m, "", true, "subject.id == ''", false},
		{"ts73-anon-m2m", m2m, "", true, "subject.id IS NOT NULL", true},
		{"ts73-anon-m2m", m2m, "", true, "subject.id IS NULL", false},
		{"ts73-anon-m2m", m2m, "", true, "subject.type == 'ANONYMOUS'", true},
		{"op69-anon-m2m", m2m, "", true, "subject.type == 'ANONYMOUS'", true},
		{"op69-anon-m2m", m2m, "", true, "subject.type == 'USER'", false},
		{"op69-anon-m2m", m2m, "", true, "subject.type == 'SERVICE'", false},
		{"op69-anon-m2m", m2m, "", true, "subject.type IS NULL", false},
		{"op69-anon-user", m2m, reader, true, "subject.type == 'ANONYMOUS'", false},
		{"op69-anon-user", m2m, reader, true, "subject.type == 'USER'", true},
		{"op69-anon-user", m2m, reader, true, "subject.type == 'SERVICE'", false},
		{"op69-anon-user", m2m, reader, true, "subject.type IS NULL", false},
	} {
		for _, rule := range []struct {
			algorithm, effect string
			allowed           bool
		}{{"DENY_UNLESS_PERMIT", "ALLOW", tc.holds}, {"PERMIT_UNLESS_DENY", "DENY", !tc.holds}} {
			t.Run(tc.record+"/"+rule.effect+" "+tc.condition, func(t *testing.T) {
				app := subjectApp(t, tokenClaims{"t": tc.claims, "user": cmp.Or(tc.user, "{}")}, subjectSet(rule.algorithm, rule.effect, tc.condition))
				headers := map[string]string{"Authorization": "Bearer t"}
				if tc.user != "" {
					headers["Incoming-Token"] = "Bearer user"
				}
				if tc.anonymous {
					headers["Authorization-Type"] = "anonymous"
				}

				code, got, _ := call(t, app, http.MethodPost, "/access/v1/check/resource?tenant_id=a",
					`{"type": "doc", "operation": "read", "resource": {}}`, headers)

				if want := fmt.Sprint(rule.allowed); code != http.StatusOK || got != want {
					t.Errorf("a check of the token %s = %d %s, want 200 %s", tc.claims, code, got, want)
				}
			})
		}
	}
}

func TestDecide_EachRouteReadsTheSubjectFromTheSubjectToken(t *testing.T) {
	tokens := tokenClaims{
		"user":         `{"sub": "u1", "client_id": "web", "preferred_username": "alice"}`,
		"prefix":       `{"sub": "u1", "client_id": "web", "preferred_username": "service-account-web"}`,
		"m2m":          `{"sub": "s1", "client_id": "c1", "realm_access": {"roles": ["ROLE_M2M"]}}`,
		"no-client-id": `{"sub": "s1", "realm_access": {"roles": ["ROLE_M2M"]}}`,
		"key-manager":  `{"sub": "s1", "client_id": "c1", "level": "key-manager"}`,
		"external":     `{"sub": "s1", "client_id": "c1", "level": "external"}`,
	}
	for _, tc := range []struct {
		name, caller, subject string
		anonymous             bool
		condition             string
		m2m                   bool
	}{
		{"a user", "user", "", false,
			"subject.type == 'USER' AND subject.id == 'u1'", false},
		{"a user named as a service account", "prefix", "", false,
			"subject.type == 'USER' AND subject.id == 'u1'", false},
		{"the role ROLE_M2M", "m2m", "", false,
			"subject.type == 'SERVICE' AND subject.id == 'c1'", true},
		{"the role ROLE_M2M without client_id", "no-client-id", "", false,
			"subject.type == 'SERVICE' AND subject.id IS NULL", true},
		{"level key-manager", "key-manager", "", false,
			"subject.type == 'SERVICE' AND subject.id == 'c1'", true},
		{"level external", "external", "", false,
			"subject.type == 'SERVICE' AND subject.id == 'c1'", false},
		{"an anonymous request with the role ROLE_M2M", "m2m", "", true,
			"subject.type == 'ANONYMOUS' AND subject.id == 's1'", true},
		{"a service that calls for a user", "m2m", "user", false,
			"subject.type == 'USER' AND subject.id == 'u1'", false},
		{"a user that calls for a service", "user", "m2m", false,
			"subject.type == 'SERVICE' AND subject.id == 'c1'", true},
	} {
		for _, rule := range []struct {
			condition string
			holds     bool
		}{{tc.condition, true}, {"subject.isM2M", tc.m2m}} {
			t.Run(tc.name+"/"+rule.condition, func(t *testing.T) {
				app := subjectApp(t, tokens, subjectSet("DENY_UNLESS_PERMIT", "ALLOW", rule.condition))
				headers := map[string]string{"Authorization": "Bearer " + tc.caller}
				if tc.subject != "" {
					headers["Incoming-Token"] = "Bearer " + tc.subject
				}
				if tc.anonymous {
					headers["Authorization-Type"] = "anonymous"
				}
				answers := [3]string{`true`, `["x","y"]`, `"ALLOW"`}
				if !rule.holds {
					answers = [3]string{`false`, `[]`, `"DENY"`}
				}
				headers["Tenant"] = "a"
				for i, route := range []struct{ method, path, body, want string }{
					{http.MethodPost, "/access/v1/check/resource", `{"type": "doc", "operation": "read"}`, `%s`},
					{http.MethodPost, "/access/v1/check/resource/bulk",
						`[{"id": "x", "type": "doc", "operation": "read"}, {"id": "y", "type": "doc", "operation": "read"}]`, `%s`},
					{http.MethodGet, "/access/v1/check/filter?resourceType=doc&operation=read", "",
						`{"calculationResult":%s,"filterCondition":null,"mongodbFilterCondition":null,` +
							`"rsqlFilterCondition":null,"sqlFilterCondition":null,"customFilterCondition":null}`},
				} {
					code, got, _ := call(t, app, route.method, route.path, route.body, headers)
					if want := fmt.Sprintf(route.want, answers[i]); code != http.StatusOK || got != want {
						t.Errorf("%s = %d %s, want 200 %s", route.path, code, got, want)
					}
				}
			})
		}
	}
}

func TestDecide_AnAnonymousServiceHasTheRolesOfItsToken(t *testing.T) {
	tokens := tokenClaims{"m2m": `{"sub": "s1", "client_id": "c1", "realm_access": {"roles": ["ROLE_M2M", "READER"]}}`}
	headers := map[string]string{"Authorization": "Bearer m2m", "Authorization-Type": "anonymous", "Tenant": "a"}
	for role, want := range map[string]string{"READER": "true", "WRITER": "false"} {
		t.Run(role, func(t *testing.T) {
			app := subjectApp(t, tokens, subjectSet("DENY_UNLESS_PERMIT", "ALLOW", "subject.roles CONTAINS '"+role+"'"))
			code, got, _ := call(t, app, http.MethodPost, "/access/v1/check/resource", `{"type": "doc", "operation": "read"}`, headers)
			if code != http.StatusOK || got != want {
				t.Errorf("a check that a rule allows to %s = %d %s, want 200 %s", role, code, got, want)
			}
		})
	}
}

func TestDecide_OnlyAKubernetesTokenNamesItsServiceAccount(t *testing.T) {
	issuer := tokentest.NewIssuer()
	t.Cleanup(issuer.Close)
	raw := issuer.Sign(claimsWith(t, issuer, `{"sub": "system:serviceaccount:ns:app", "aud": "`+tokentest.Audience+`", "level": "m2m",
		"kubernetes.io": {"namespace": "ns", "serviceaccount": {"name": "app"}}}`))
	cluster := verify.New(issuer.KubernetesKeys(), verify.Options{Admit: func(*verify.Token) *verify.Error { return nil }})
	for _, tc := range []struct {
		name     string
		verifier *verify.Verifier
		want     string
	}{
		{"the provider kubernetes", cluster, "true"},
		{"the provider identity-provider", verifierOn(t, issuer), "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sets := subjectSet("DENY_UNLESS_PERMIT", "ALLOW", "subject.serviceAccount == 'app'")
			app := publicApp(tc.verifier, inTenantA(registry(t, `{"policySets": [`+sets+`]}`)))
			code, got, _ := call(t, app, http.MethodPost, "/access/v1/check/resource", `{"type": "doc", "operation": "read"}`,
				map[string]string{"Authorization": "Bearer " + raw, "Tenant": "a"})
			if code != http.StatusOK || got != tc.want {
				t.Errorf("a check that a rule allows to the service account app = %d %s, want 200 %s", code, got, tc.want)
			}
		})
	}
}
