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
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"authz-agent/internal/token/m2m"
)

func TestReadSettings_Accepts(t *testing.T) {
	defaultSettings := func() settings {
		return settings{
			publicPort:        "18090",
			namespace:         "authz-test",
			defaultTenantName: "default",
			tenantAdminRole:   "ROLE_TENANT-ADMIN",
		}
	}
	for _, tt := range []struct {
		name string
		env  []string
		want func(*settings)
	}{
		{"nothing set", []string{"PATH=/bin"}, nil},
		{"empty values", []string{"AUTHZ_POLICY_ADMIN_PORT=", "LOG_LEVEL=", "AUTHZ_TENANT_ADMIN_ROLE=", "AUTHZ_POLICY_MANAGER_ROLES="}, nil},
		{"a port", []string{"AUTHZ_POLICY_ADMIN_PORT=19000"}, func(s *settings) { s.publicPort = "19000" }},
		{"the lowest port", []string{"AUTHZ_POLICY_ADMIN_PORT=1"}, func(s *settings) { s.publicPort = "1" }},
		{"the highest port", []string{"AUTHZ_POLICY_ADMIN_PORT=65535"}, func(s *settings) { s.publicPort = "65535" }},
		{"the port below the internal port", []string{"AUTHZ_POLICY_ADMIN_PORT=8180"}, func(s *settings) { s.publicPort = "8180" }},
		{"the port above the internal port", []string{"AUTHZ_POLICY_ADMIN_PORT=8182"}, func(s *settings) { s.publicPort = "8182" }},
		{"a port with a plus sign and leading zeros", []string{"AUTHZ_POLICY_ADMIN_PORT=+019000"}, func(s *settings) { s.publicPort = "19000" }},
		{"a log level in upper case", []string{"LOG_LEVEL=FATAL"}, nil},
		{"the variables of the Service authz-policy-admin", []string{
			"AUTHZ_POLICY_ADMIN_SERVICE_HOST=10.0.0.1",
			"AUTHZ_POLICY_ADMIN_SERVICE_PORT_WEB=18090",
			"AUTHZ_POLICY_ADMIN_PORT_18090_TCP=tcp://10.0.0.1:18090",
			"AUTHZ_POLICY_ADMIN_PORT_18090_TCP_PROTO=tcp",
		}, nil},
		{"the address variable of a Service named authz-policy-admin-db", []string{"AUTHZ_POLICY_ADMIN_DB_PORT=tcp://10.0.0.2:5432"}, nil},
		{"a variable of the agent", []string{"AUTHZ_PUBLIC_ADDR=0.0.0.0:8080"}, nil},
		{"an empty default tenant", []string{"AUTHZ_DEFAULT_TENANT="}, nil},
		{"a default tenant", []string{"AUTHZ_DEFAULT_TENANT=acme"}, func(s *settings) { s.defaultTenantName = "acme" }},
		{"a default tenant outside ASCII without tenant-manager", []string{"AUTHZ_DEFAULT_TENANT=\u0442\u0435\u043d\u0430\u043d\u0442"},
			func(s *settings) { s.defaultTenantName = "\u0442\u0435\u043d\u0430\u043d\u0442" }},
		{"a default tenant of 128 bytes", []string{"AUTHZ_DEFAULT_TENANT=" + strings.Repeat("a", 128)},
			func(s *settings) { s.defaultTenantName = strings.Repeat("a", 128) }},
		{"a default tenant with a space at each end without tenant-manager", []string{"AUTHZ_DEFAULT_TENANT= acme "},
			func(s *settings) { s.defaultTenantName = " acme " }},
		{"a blank tenant-manager URL ignores outbound M2M settings", []string{
			"AUTHZ_TENANT_MANAGER_URL=  ",
			"M2M_AUTH_MODE=bogus",
			"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=ftp://ignored",
		}, nil},
		{"whitespace-only tenant admin role uses default", []string{"AUTHZ_TENANT_ADMIN_ROLE=   \t "}, nil},
		{"custom tenant admin role kept verbatim", []string{"AUTHZ_TENANT_ADMIN_ROLE= Custom Admin "},
			func(s *settings) { s.tenantAdminRole = " Custom Admin " }},
		{"policy manager roles trimmed skipped and deduplicated", []string{"AUTHZ_POLICY_MANAGER_ROLES= ROLE_A , , ROLE_B, ROLE_A "},
			func(s *settings) { s.policyManagerRoles = []string{"ROLE_A", "ROLE_B"} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readSettings(append(tt.env, identity...))
			if err != nil {
				t.Fatalf("readSettings(%q) = %v", tt.env, err)
			}
			want := defaultSettings()
			if tt.want != nil {
				tt.want(&want)
			}
			if got.publicPort != want.publicPort ||
				got.namespace != want.namespace ||
				got.defaultTenantName != want.defaultTenantName ||
				got.managerURL != want.managerURL ||
				got.tenantAdminRole != want.tenantAdminRole ||
				!slices.Equal(got.policyManagerRoles, want.policyManagerRoles) ||
				got.m2mMode != want.m2mMode {
				t.Errorf("readSettings(%q) = %+v, want %+v", tt.env, got, want)
			}
		})
	}
}

// A refusal names the variable. It leaves out the value of a name the command
// does not read, and never quotes a URL containing '@' so passwords cannot
// leak into startup errors.
func TestReadSettings_Refuses(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  []string
		want []string
	}{
		{"a port that is not a number", []string{"AUTHZ_POLICY_ADMIN_PORT=web"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535"}},
		{"port zero", []string{"AUTHZ_POLICY_ADMIN_PORT=0"}, []string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535"}},
		{"a port above 65535", []string{"AUTHZ_POLICY_ADMIN_PORT=65536"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535"}},
		{"the internal port", []string{"AUTHZ_POLICY_ADMIN_PORT=8181"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535 other than 8181"}},
		{"the internal port with a sign and a leading zero", []string{"AUTHZ_POLICY_ADMIN_PORT=+08181"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535 other than 8181"}},
		{"a port with a space", []string{"AUTHZ_POLICY_ADMIN_PORT= 19000"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535"}},
		{"the address Kubernetes passes for the Service authz-policy-admin", []string{"AUTHZ_POLICY_ADMIN_PORT=tcp://10.0.0.1:18090"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT holds an address", "enableServiceLinks: false"}},
		{"an unknown log level", []string{"LOG_LEVEL=verbose"}, []string{"LOG_LEVEL accepts debug, info, warn, error, fatal"}},
		{"a misspelled name", []string{"AUTHZ_POLICY_ADMIN_DATADIR=s3cr3t"},
			[]string{"AUTHZ_POLICY_ADMIN_DATADIR is not a variable of authz-policy-admin"}},
		{"an unknown name in lower case", []string{"authz_policy_admin_data_dir=s3cr3t"},
			[]string{"authz_policy_admin_data_dir is not a variable of authz-policy-admin"}},
		{"an unknown name with an empty value", []string{"AUTHZ_POLICY_ADMIN_TIMEOUT="},
			[]string{"AUTHZ_POLICY_ADMIN_TIMEOUT is not a variable of authz-policy-admin"}},
		{"an unknown name beside a name of the table", []string{"AUTHZ_POLICY_ADMIN_PORT=19000", "AUTHZ_POLICY_ADMIN_TIMEOUT=5"},
			[]string{"AUTHZ_POLICY_ADMIN_TIMEOUT is not a variable of authz-policy-admin"}},
		{"two variables", []string{"AUTHZ_POLICY_ADMIN_PORT=web", "AUTHZ_POLICY_ADMIN_DATADIR=/data"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts", "AUTHZ_POLICY_ADMIN_DATADIR is not a variable"}},
		{"the data directory of the file store", []string{"AUTHZ_POLICY_ADMIN_DATA_DIR=/data"},
			[]string{"AUTHZ_POLICY_ADMIN_DATA_DIR is not a variable of authz-policy-admin"}},
		{"a default tenant of 129 bytes", []string{"AUTHZ_DEFAULT_TENANT=" + strings.Repeat("a", 129)},
			[]string{"AUTHZ_DEFAULT_TENANT: default tenant", "1 to 128 bytes of UTF-8 text without control characters"}},
		{"a default tenant with a line break", []string{"AUTHZ_DEFAULT_TENANT=ac\nme"},
			[]string{"AUTHZ_DEFAULT_TENANT: default tenant", "1 to 128 bytes of UTF-8 text without control characters"}},
		{"a tenant-manager URL with userinfo redacts password", []string{"AUTHZ_TENANT_MANAGER_URL=http://admin:s3cr3t@tenant-manager:8080"},
			[]string{"AUTHZ_TENANT_MANAGER_URL has a user"}},
		{"a tenant-manager URL with query", []string{"AUTHZ_TENANT_MANAGER_URL=http://tenant-manager:8080?x=1"},
			[]string{"AUTHZ_TENANT_MANAGER_URL has a query"}},
		{"a tenant-manager URL with fragment", []string{"AUTHZ_TENANT_MANAGER_URL=http://tenant-manager:8080#frag"},
			[]string{"AUTHZ_TENANT_MANAGER_URL has a fragment"}},
		{"a tenant-manager URL with non-http scheme", []string{"AUTHZ_TENANT_MANAGER_URL=ftp://tenant-manager:8080"},
			[]string{"AUTHZ_TENANT_MANAGER_URL has no http or https scheme"}},
		{"a tenant-manager URL with leading-zero port", []string{"AUTHZ_TENANT_MANAGER_URL=http://tenant-manager:080"},
			[]string{"AUTHZ_TENANT_MANAGER_URL has a port outside 1 to 65535"}},
		{"a tenant-manager URL with empty trailing port", []string{"AUTHZ_TENANT_MANAGER_URL=http://tenant-manager:"},
			[]string{"AUTHZ_TENANT_MANAGER_URL has an empty port"}},
		{"a tenant-manager URL with port above 65535", []string{"AUTHZ_TENANT_MANAGER_URL=http://tenant-manager:65536"},
			[]string{"AUTHZ_TENANT_MANAGER_URL has a port outside 1 to 65535"}},
		{"a tenant-manager URL with no host", []string{"AUTHZ_TENANT_MANAGER_URL=http:///path"},
			[]string{"AUTHZ_TENANT_MANAGER_URL has no host"}},
		{"a tenant-manager URL starting with disallowed char without secret reports char and position 1", []string{"AUTHZ_TENANT_MANAGER_URL= http://tenant-manager:8080"},
			[]string{`AUTHZ_TENANT_MANAGER_URL has " " at position 1, which RFC 3986 does not allow`}},
		{"a tenant-manager URL failing url.Parse without secret includes parse detail", []string{"AUTHZ_TENANT_MANAGER_URL=http://tenant-manager:8080/%ZZ"},
			[]string{"AUTHZ_TENANT_MANAGER_URL does not parse as a URL ("}},
		{"a tenant-manager URL failing url.Parse with secret omits parse detail and redacts secret", []string{"AUTHZ_TENANT_MANAGER_URL=http://admin:s3cr3t@tenant-manager:8080/%ZZ"},
			[]string{"AUTHZ_TENANT_MANAGER_URL does not parse as a URL"}},
		{"a tenant-manager URL with disallowed char and secret redacts secret", []string{"AUTHZ_TENANT_MANAGER_URL=http://admin:s3cr3t@tenant-manager:8080/ bad"},
			[]string{"AUTHZ_TENANT_MANAGER_URL has a character that RFC 3986 does not allow"}},
		{"non-ASCII default tenant refused when tenant-manager URL is set", []string{
			"AUTHZ_DEFAULT_TENANT=\u0442\u0435\u043d\u0430\u043d\u0442",
			"AUTHZ_TENANT_MANAGER_URL=http://tenant-manager:8080",
		}, []string{"AUTHZ_DEFAULT_TENANT: default tenant", "1 to 128 ASCII letters, digits"}},
		{"verbatim-valid non-ASCII default tenant still checked under tenant-manager rules when manager URL is invalid", []string{
			"AUTHZ_DEFAULT_TENANT=\u0442\u0435\u043d\u0430\u043d\u0442",
			"AUTHZ_TENANT_MANAGER_URL=ftp://tenant-manager:8080",
		}, []string{"AUTHZ_DEFAULT_TENANT: default tenant", "1 to 128 ASCII letters, digits", "AUTHZ_TENANT_MANAGER_URL has no http or https scheme"}},
		{"aggregated errors for bad default tenant, bad tenant-manager URL, and bad port", []string{
			"AUTHZ_DEFAULT_TENANT=ac\nme", "AUTHZ_TENANT_MANAGER_URL=ftp://tenant-manager:8080", "AUTHZ_POLICY_ADMIN_PORT=web",
		}, []string{"AUTHZ_DEFAULT_TENANT: default tenant", "AUTHZ_TENANT_MANAGER_URL has no http or https scheme", "AUTHZ_POLICY_ADMIN_PORT accepts"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readSettingsWithTokenFile(append(tt.env, identity...), filepath.Join(t.TempDir(), "absent-token"))
			if err == nil {
				t.Fatalf("readSettings(%q) = nil, want an error with %q", tt.env, tt.want)
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("readSettings(%q) = %q, want it to contain %q", tt.env, err, want)
				}
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Errorf("readSettings(%q) = %q, which carries the secret value", tt.env, err)
			}
			if strings.Contains(tt.name, "omits parse detail") && strings.Contains(err.Error(), "does not parse as a URL (") {
				t.Errorf("readSettings(%q) = %q, must omit url.Parse detail when URL contains '@'", tt.env, err)
			}
		})
	}
}

func TestReadSettings_OutgoingM2MSelection(t *testing.T) {
	dir := t.TempDir()
	idFile := filepath.Join(dir, "username")
	secretFile := filepath.Join(dir, "password")
	tokenFile := filepath.Join(dir, "token")
	blankFile := filepath.Join(dir, "blank")
	unreadableFile := filepath.Join(dir, "unreadable")
	regularParent := filepath.Join(dir, "not-a-dir")
	for path, content := range map[string]string{
		idFile:        "client-a\n",
		secretFile:    "secret-a\n",
		tokenFile:     "jwt-token-value\n",
		blankFile:     "  \n\t ",
		regularParent: "x",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	if err := os.WriteFile(unreadableFile, []byte("secret"), 0o000); err != nil {
		t.Fatalf("write %s: %v", unreadableFile, err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadableFile, 0o600) })

	baseEnv := func(extra ...string) []string {
		return append(append([]string{"AUTHZ_TENANT_MANAGER_URL=http://tenant-manager:8080"}, identity...), extra...)
	}

	t.Run("legacy default case-insensitive with valid files and max renewBefore", func(t *testing.T) {
		env := baseEnv(
			"M2M_AUTH_MODE=LEGACY",
			"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=https://idp/token",
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+idFile,
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+secretFile,
			"AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS="+strconv.FormatInt(maxSeconds, 10),
		)
		got, err := readSettingsWithTokenFile(env, filepath.Join(dir, "absent"))
		if err != nil {
			t.Fatalf("readSettingsWithTokenFile() = %v", err)
		}
		if got.m2mMode != legacyMode || got.m2m.Origin != m2m.FromClientCredentials {
			t.Errorf("mode=%q origin=%v, want legacy/FromClientCredentials", got.m2mMode, got.m2m.Origin)
		}
		if got.m2m.TokenURL != "https://idp/token" {
			t.Errorf("TokenURL = %q, want https://idp/token", got.m2m.TokenURL)
		}
		if got.m2m.WatchInterval != m2m.DefaultWatchInterval {
			t.Errorf("WatchInterval = %v, want %v", got.m2m.WatchInterval, m2m.DefaultWatchInterval)
		}
		if got.m2m.RenewBefore != time.Duration(maxSeconds)*time.Second {
			t.Errorf("RenewBefore = %v, want %v", got.m2m.RenewBefore, time.Duration(maxSeconds)*time.Second)
		}
		if got.tokenChoice() != "" {
			t.Errorf("tokenChoice() in legacy = %q, want empty", got.tokenChoice())
		}
	})

	t.Run("unset M2M_AUTH_MODE defaults to legacy with portless https URL and zero renewBefore", func(t *testing.T) {
		env := append([]string{
			"AUTHZ_TENANT_MANAGER_URL=https://tenant-manager",
			"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=https://idp/token",
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE=" + idFile,
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE=" + secretFile,
			"AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS=0",
		}, identity...)
		got, err := readSettingsWithTokenFile(env, filepath.Join(dir, "absent"))
		if err != nil {
			t.Fatalf("readSettingsWithTokenFile(unset mode) = %v", err)
		}
		if got.m2mMode != legacyMode || got.m2m.RenewBefore != 0 || got.managerURL != "https://tenant-manager" {
			t.Errorf("got mode=%q renew=%v managerURL=%q", got.m2mMode, got.m2m.RenewBefore, got.managerURL)
		}
	})

	t.Run("unset M2M_AUTH_MODE missing token URL names legacy as default", func(t *testing.T) {
		env := baseEnv(
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+idFile,
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+secretFile,
		)
		_, err := readSettingsWithTokenFile(env, filepath.Join(dir, "absent"))
		if err == nil || !strings.Contains(err.Error(), "M2M_AUTH_MODE is legacy, its default") {
			t.Errorf("readSettingsWithTokenFile(unset mode, missing URL) = %v, want default legacy wording", err)
		}
	})

	t.Run("renewBefore bounds refused for negative, non-integer, and maxSeconds+1", func(t *testing.T) {
		for _, raw := range []string{"-1", "abc", strconv.FormatInt(maxSeconds+1, 10)} {
			env := baseEnv(
				"M2M_AUTH_MODE=k8s",
				"AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS="+raw,
			)
			_, err := readSettingsWithTokenFile(env, tokenFile)
			if err == nil || !strings.Contains(err.Error(), envClientRenewBefore) {
				t.Errorf("readSettingsWithTokenFile(renew=%q) = %v, want %s error", raw, err, envClientRenewBefore)
			}
		}
	})

	t.Run("invalid client-credentials token URL refused without missing-URL error", func(t *testing.T) {
		env := baseEnv(
			"M2M_AUTH_MODE=legacy",
			"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=ftp://idp:8080/token",
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+idFile,
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+secretFile,
		)
		_, err := readSettingsWithTokenFile(env, filepath.Join(dir, "absent"))
		if err == nil || !strings.Contains(err.Error(), "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL has no http or https scheme") {
			t.Errorf("readSettingsWithTokenFile(invalid token URL) = %v, want scheme error", err)
		}
		if err != nil && strings.Contains(err.Error(), "is unset or empty") {
			t.Errorf("readSettingsWithTokenFile(invalid token URL) = %v, must not also report unset/empty", err)
		}
	})

	t.Run("k8s mode case-insensitive reads StartToken", func(t *testing.T) {
		got, err := readSettingsWithTokenFile(baseEnv("M2M_AUTH_MODE=K8S"), tokenFile)
		if err != nil {
			t.Fatalf("readSettingsWithTokenFile(K8S) = %v", err)
		}
		if got.m2mMode != k8sMode || got.m2m.Origin != m2m.FromFile || got.m2m.StartToken != "jwt-token-value" {
			t.Errorf("got mode=%q origin=%v startToken=%q", got.m2mMode, got.m2m.Origin, got.m2m.StartToken)
		}
		if got.tokenChoice() != "" {
			t.Errorf("tokenChoice() in k8s = %q, want empty", got.tokenChoice())
		}
	})

	t.Run("hybrid present and valid selects FromFile and logs choice", func(t *testing.T) {
		got, err := readSettingsWithTokenFile(baseEnv("M2M_AUTH_MODE=Hybrid"), tokenFile)
		if err != nil {
			t.Fatalf("readSettingsWithTokenFile(Hybrid present) = %v", err)
		}
		if got.m2m.Origin != m2m.FromFile || got.m2m.StartToken != "jwt-token-value" {
			t.Errorf("origin=%v startToken=%q", got.m2m.Origin, got.m2m.StartToken)
		}
		if choice := got.tokenChoice(); !strings.Contains(choice, tokenFile) || !strings.Contains(choice, "present") {
			t.Errorf("tokenChoice() = %q, want present tokenFile message", choice)
		}
	})

	t.Run("hybrid present and blank refuses without falling back", func(t *testing.T) {
		env := baseEnv(
			"M2M_AUTH_MODE=hybrid",
			"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=http://idp:8080/token",
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+idFile,
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+secretFile,
		)
		_, err := readSettingsWithTokenFile(env, blankFile)
		if err == nil || !strings.Contains(err.Error(), "M2M_AUTH_MODE=hybrid with its token file present") {
			t.Errorf("readSettingsWithTokenFile(hybrid blank) = %v, want present token file error", err)
		}
	})

	t.Run("hybrid present and unreadable refuses without falling back", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as root ignores chmod 0000")
		}
		env := baseEnv(
			"M2M_AUTH_MODE=hybrid",
			"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=http://idp:8080/token",
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+idFile,
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+secretFile,
		)
		_, err := readSettingsWithTokenFile(env, unreadableFile)
		if err == nil || !strings.Contains(err.Error(), "M2M_AUTH_MODE=hybrid with its token file present") {
			t.Errorf("readSettingsWithTokenFile(hybrid unreadable) = %v, want present token file error", err)
		}
	})

	t.Run("hybrid absent selects FromClientCredentials and logs choice", func(t *testing.T) {
		absentPath := filepath.Join(dir, "absent-token")
		env := baseEnv(
			"M2M_AUTH_MODE=hybrid",
			"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=http://idp:8080/token",
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+idFile,
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+secretFile,
		)
		got, err := readSettingsWithTokenFile(env, absentPath)
		if err != nil {
			t.Fatalf("readSettingsWithTokenFile(hybrid absent) = %v", err)
		}
		if got.m2m.Origin != m2m.FromClientCredentials {
			t.Errorf("origin = %v, want FromClientCredentials", got.m2m.Origin)
		}
		if choice := got.tokenChoice(); !strings.Contains(choice, absentPath) || !strings.Contains(choice, "absent") {
			t.Errorf("tokenChoice() = %q, want absent tokenFile message", choice)
		}
	})

	t.Run("hybrid absent missing client credentials refuses", func(t *testing.T) {
		absentPath := filepath.Join(dir, "absent-token")
		env := baseEnv(
			"M2M_AUTH_MODE=hybrid",
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+filepath.Join(dir, "missing-id"),
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+filepath.Join(dir, "missing-secret"),
		)
		_, err := readSettingsWithTokenFile(env, absentPath)
		if err == nil {
			t.Fatal("expected error for hybrid absent without client credentials")
		}
		for _, want := range []string{"M2M_AUTH_MODE is hybrid and no file is present at " + absentPath, envClientTokenURL, envClientIDFile, envClientSecretFile} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("err = %q, want %q", err, want)
			}
		}
	})

	t.Run("hybrid indeterminate path refuses", func(t *testing.T) {
		indeterminate := filepath.Join(regularParent, "token")
		_, err := readSettingsWithTokenFile(baseEnv("M2M_AUTH_MODE=hybrid"), indeterminate)
		if err == nil || !strings.Contains(err.Error(), "cannot be resolved") {
			t.Errorf("readSettingsWithTokenFile(hybrid indeterminate) = %v, want cannot be resolved error", err)
		}
	})

	t.Run("unsupported M2M_AUTH_MODE refused when tenant-manager URL is set", func(t *testing.T) {
		env := baseEnv(
			"M2M_AUTH_MODE=bogus",
			"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL=http://idp:8080/token",
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+idFile,
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+secretFile,
		)
		_, err := readSettingsWithTokenFile(env, tokenFile)
		if err == nil || !strings.Contains(err.Error(), "expected one of legacy, hybrid, k8s") {
			t.Errorf("readSettingsWithTokenFile(bogus) = %v, want expected one of legacy, hybrid, k8s", err)
		}
	})

	t.Run("legacy missing token URL and credential files refused", func(t *testing.T) {
		env := baseEnv(
			"M2M_AUTH_MODE=legacy",
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE="+filepath.Join(dir, "missing-id"),
			"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE="+filepath.Join(dir, "missing-secret"),
		)
		_, err := readSettingsWithTokenFile(env, tokenFile)
		if err == nil {
			t.Fatal("expected error for missing client credentials")
		}
		for _, want := range []string{envClientTokenURL, envClientIDFile, envClientSecretFile, "M2M_AUTH_MODE is legacy:"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("err = %q, want %q", err, want)
			}
		}
		if strings.Contains(err.Error(), "its default") {
			t.Errorf("err = %q, explicit legacy must not say 'its default'", err)
		}
	})
}

// The DBaaS client needs the name and the namespace of the service, and
// panics without them, so the start refuses an unset or empty one first.
func TestReadSettings_RefusesAMissingIdentity(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  []string
		want []string
	}{
		{"neither", nil, []string{"MICROSERVICE_NAME is not set", "MICROSERVICE_NAMESPACE is not set"}},
		{"no name", []string{"MICROSERVICE_NAMESPACE=authz-test"}, []string{"MICROSERVICE_NAME is not set"}},
		{"an empty namespace", []string{"MICROSERVICE_NAME=authz-policy-admin", "MICROSERVICE_NAMESPACE="},
			[]string{"MICROSERVICE_NAMESPACE is not set"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readSettings(tt.env)
			if err == nil {
				t.Fatalf("readSettings(%q) = nil, want an error with %q", tt.env, tt.want)
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("readSettings(%q) = %q, want it to contain %q", tt.env, err, want)
				}
			}
			if n := strings.Count(err.Error(), "is not set"); n != len(tt.want) {
				t.Errorf("readSettings(%q) = %q, which refuses %d variables as unset, want %d", tt.env, err, n, len(tt.want))
			}
		})
	}
}
