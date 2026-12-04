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
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"authz-agent/components/authz-agent/internal/authn"
	"authz-agent/components/authz-agent/internal/m2m"
	"authz-agent/components/authz-agent/internal/pull"
	"authz-agent/internal/pips"
)

// environ turns values into the entries of an environment, NAME=value, in the
// order of their names.
func environ(values map[string]string) []string {
	var entries []string
	for name, value := range values {
		entries = append(entries, name+"="+value)
	}
	slices.Sort(entries)
	return entries
}

// tokenFile writes a token file into a new directory and returns its path.
func tokenFile(t *testing.T) string {
	t.Helper()
	return writeFile(t, "token", "token-from-file\n")
}

// writeFile writes content to the file name in a new directory and returns
// its path.
func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// clientCredentials are the settings of a client credentials token that the
// agent can use: a token endpoint, and a client id file and a client secret
// file that each hold a value.
func clientCredentials(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{
		"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL":          "http://idp:8080/token",
		"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE":     writeFile(t, "username", "agent\n"),
		"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE": writeFile(t, "password", "secret\n"),
	}
}

// withK8sMode is values with M2M_AUTH_MODE=k8s where values sets no
// M2M_AUTH_MODE. With a token file, that mode needs no setting for the
// agent's token, so a test of another setting depends on none of them.
func withK8sMode(values map[string]string) map[string]string {
	if _, set := values["M2M_AUTH_MODE"]; set {
		return values
	}
	with := map[string]string{"M2M_AUTH_MODE": "k8s"}
	maps.Copy(with, values)
	return with
}

// mustLoad is loadConfig over values in k8s mode, as withK8sMode gives it,
// with a token file; a refused value fails the test.
func mustLoad(t *testing.T, values map[string]string) config {
	t.Helper()
	cfg, err := loadConfig(environ(withK8sMode(values)), tokenFile(t))
	if err != nil {
		t.Fatalf("loadConfig(%v) error = %v, want none", values, err)
	}
	return cfg
}

// refusal is the error of loadConfig over values in k8s mode, as withK8sMode
// gives it, with a token file; a configuration that loadConfig accepts fails
// the test.
func refusal(t *testing.T, values map[string]string) string {
	t.Helper()
	_, err := loadConfig(environ(withK8sMode(values)), tokenFile(t))
	if err == nil {
		t.Fatalf("loadConfig(%v) error = nil, want a refusal", values)
	}
	return err.Error()
}

// TestLoadConfig_EnvironmentOnly: the settings come from the environment
// keys, with the service defaults behind them.
func TestLoadConfig_EnvironmentOnly(t *testing.T) {
	cfg := mustLoad(t, map[string]string{})
	if cfg.Addr != "0.0.0.0:8181" || cfg.PublicAddr != "0.0.0.0:8080" {
		t.Fatalf("default addresses: %+v", cfg)
	}
	cfg = mustLoad(t, map[string]string{
		"AUTHZ_HTTP_ADDR":   ":9090",
		"AUTHZ_PUBLIC_ADDR": ":9091",
	})
	if cfg.Addr != ":9090" || cfg.PublicAddr != ":9091" {
		t.Fatalf("addresses from env: %+v", cfg)
	}
}

// TestLoadConfig_LoopsOnTheServicesOwn: on its own the service takes its
// files from their default paths and leaves the address of every service
// it calls empty, which keeps the policy pull and the realm lookup off;
// each key of the loops is read from its variable.
func TestLoadConfig_LoopsOnTheServicesOwn(t *testing.T) {
	cfg := mustLoad(t, map[string]string{})
	wantAuthn := authn.Config{File: "/etc/authz/trusted-providers.json", Required: true, HTTPTimeout: 5 * time.Second, HTTPRetries: 3,
		TenantManagerURL: "", ReloadInterval: 30 * time.Second}
	if cfg.Authn != wantAuthn {
		t.Errorf("default trusted providers = %+v, want %+v", cfg.Authn, wantAuthn)
	}
	wantPull := pull.Config{Interval: 30 * time.Second, HTTPTimeout: 30 * time.Second}
	if cfg.Pull != wantPull {
		t.Errorf("default pull = %+v, want %+v", cfg.Pull, wantPull)
	}
	wantM2M := m2m.Config{Origin: m2m.FromFile, ClientIDFile: "/etc/secret/username", ClientSecretFile: "/etc/secret/password",
		RenewBefore: 60 * time.Second, TokenFile: cfg.M2M.TokenFile, WatchInterval: 15 * time.Second, StartToken: "token-from-file"}
	if cfg.M2M != wantM2M {
		t.Errorf("default m2m with M2M_AUTH_MODE=k8s = %+v, want %+v", cfg.M2M, wantM2M)
	}
	cfg = mustLoad(t, map[string]string{
		"AUTHZ_TRUSTED_PROVIDERS_FILE":                  "/p.json",
		"AUTHZ_JWKS_BOOTSTRAP_REQUIRED":                 "false",
		"AUTHZ_JWKS_HTTP_TIMEOUT":                       "2",
		"AUTHZ_JWKS_HTTP_RETRIES":                       "20",
		"AUTHZ_TRUSTED_PROVIDERS_RELOAD_INTERVAL":       "0",
		"AUTHZ_TENANT_MANAGER_URL":                      "http://tm:8080",
		"AUTHZ_PAP_CLIENT_SOURCE_URL":                   "http://policy-admin:18090/",
		"AUTHZ_PAP_CLIENT_PULL_INTERVAL":                "2",
		"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL":            "http://idp/token",
		"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE":       "/id",
		"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE":   "/secret",
		"AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS": "30",
	})
	if cfg.Authn.File != "/p.json" || cfg.Authn.Required || cfg.Authn.HTTPTimeout != 2*time.Second || cfg.Authn.HTTPRetries != 20 ||
		cfg.Authn.ReloadInterval != 0 || cfg.Authn.TenantManagerURL != "http://tm:8080" {
		t.Errorf("trusted providers from env = %+v", cfg.Authn)
	}
	if cfg.Pull.SourceURL != "http://policy-admin:18090" || cfg.Pull.Interval != 2*time.Second {
		t.Errorf("pull from env = %+v", cfg.Pull)
	}
	if cfg.M2M.TokenURL != "http://idp/token" || cfg.M2M.ClientIDFile != "/id" || cfg.M2M.ClientSecretFile != "/secret" ||
		cfg.M2M.RenewBefore != 30*time.Second {
		t.Errorf("m2m from env = %+v", cfg.M2M)
	}
}

// TestLoadConfig_EmptyProvidersFileStaysEmpty: an empty
// AUTHZ_TRUSTED_PROVIDERS_FILE runs the service without trusted providers,
// so loadConfig keeps it empty rather than taking the default path.
func TestLoadConfig_EmptyProvidersFileStaysEmpty(t *testing.T) {
	cfg := mustLoad(t, map[string]string{"AUTHZ_TRUSTED_PROVIDERS_FILE": ""})
	if cfg.Authn.File != "" {
		t.Errorf("loadConfig() with AUTHZ_TRUSTED_PROVIDERS_FILE empty: Authn.File = %q, want empty", cfg.Authn.File)
	}
}

// eachURL ends an error that refuses a URL: the URL form, stated once after
// every refusal.
const eachURL = "; each URL setting expects an http or https URL with a host, a port from 1 to 65535 if it has one, " +
	"and no user, query, or fragment, in the characters RFC 3986 allows"

func TestLoadConfig_RefusesAnInvalidValue(t *testing.T) {
	for _, tt := range []struct {
		name, key, value, want string
	}{
		{"a unit after the seconds", "AUTHZ_PAP_CLIENT_PULL_INTERVAL", "2s",
			`AUTHZ_PAP_CLIENT_PULL_INTERVAL="2s": expected an integer number of seconds from 0 to 9223372036`},
		{"a fraction of a second", "AUTHZ_TRUSTED_PROVIDERS_RELOAD_INTERVAL", "1.5",
			`AUTHZ_TRUSTED_PROVIDERS_RELOAD_INTERVAL="1.5": expected an integer number of seconds from 0 to 9223372036`},
		{"a space before the seconds", "AUTHZ_JWKS_HTTP_TIMEOUT", " 5",
			`AUTHZ_JWKS_HTTP_TIMEOUT=" 5": expected an integer number of seconds from 1 to 9223372036`},
		{"seconds below the minimum", "AUTHZ_JWKS_HTTP_TIMEOUT", "0",
			`AUTHZ_JWKS_HTTP_TIMEOUT="0": expected an integer number of seconds from 1 to 9223372036`},
		{"negative seconds", "AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS", "-1",
			`AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS="-1": expected an integer number of seconds from 0 to 9223372036`},
		{"more seconds than a duration holds", "AUTHZ_PAP_CLIENT_PULL_INTERVAL", "9223372037",
			`AUTHZ_PAP_CLIENT_PULL_INTERVAL="9223372037": expected an integer number of seconds from 0 to 9223372036`},
		{"an entitlements timeout without an entitlements URL", "AUTHZ_ENTITLEMENTS_HTTP_TIMEOUT", "0",
			`AUTHZ_ENTITLEMENTS_HTTP_TIMEOUT="0": expected an integer number of seconds from 1 to 9223372036`},
		{"a count below the minimum", "AUTHZ_JWKS_HTTP_RETRIES", "0",
			`AUTHZ_JWKS_HTTP_RETRIES="0": expected an integer from 1 to 100`},
		{"a count above the maximum", "AUTHZ_JWKS_HTTP_RETRIES", "101",
			`AUTHZ_JWKS_HTTP_RETRIES="101": expected an integer from 1 to 100`},
		{"an entitlements count above the maximum", "AUTHZ_ENTITLEMENTS_HTTP_RETRIES", "101",
			`AUTHZ_ENTITLEMENTS_HTTP_RETRIES="101": expected an integer from 1 to 100`},
		{"a count in words", "AUTHZ_ENTITLEMENTS_HTTP_RETRIES", "three",
			`AUTHZ_ENTITLEMENTS_HTTP_RETRIES="three": expected an integer from 1 to 100`},
		{"a count above the range of int", "AUTHZ_JWKS_HTTP_RETRIES", "9223372036854775808",
			`AUTHZ_JWKS_HTTP_RETRIES="9223372036854775808": expected an integer from 1 to 100`},
		{"an unknown mode", "M2M_AUTH_MODE", "k9s",
			`M2M_AUTH_MODE="k9s": expected one of legacy, hybrid, k8s`},
		{"a space before the mode", "M2M_AUTH_MODE", " k8s",
			`M2M_AUTH_MODE=" k8s": expected one of legacy, hybrid, k8s`},
		{"yes for a boolean", "AUTHZ_JWKS_BOOTSTRAP_REQUIRED", "yes",
			`AUTHZ_JWKS_BOOTSTRAP_REQUIRED="yes": expected true or false`},
		{"1 for a boolean", "AUTHZ_JWKS_BOOTSTRAP_REQUIRED", "1",
			`AUTHZ_JWKS_BOOTSTRAP_REQUIRED="1": expected true or false`},
		{"on for a boolean", "AUTHZ_JWKS_BOOTSTRAP_REQUIRED", "on",
			`AUTHZ_JWKS_BOOTSTRAP_REQUIRED="on": expected true or false`},
		{"0 for a boolean", "AUTHZ_JWKS_BOOTSTRAP_REQUIRED", "0",
			`AUTHZ_JWKS_BOOTSTRAP_REQUIRED="0": expected true or false`},
		{"no for a boolean", "AUTHZ_JWKS_BOOTSTRAP_REQUIRED", "no",
			`AUTHZ_JWKS_BOOTSTRAP_REQUIRED="no": expected true or false`},
		{"off for a boolean", "AUTHZ_JWKS_BOOTSTRAP_REQUIRED", "off",
			`AUTHZ_JWKS_BOOTSTRAP_REQUIRED="off": expected true or false`},
		{"a misspelled boolean", "AUTHZ_JWKS_BOOTSTRAP_REQUIRED", "ture",
			`AUTHZ_JWKS_BOOTSTRAP_REQUIRED="ture": expected true or false`},
		{"an unknown log level", "LOG_LEVEL", "verbose",
			`LOG_LEVEL="verbose": expected one of debug, info, warn, error, fatal`},
		{"a space before the log level", "LOG_LEVEL", " info",
			`LOG_LEVEL=" info": expected one of debug, info, warn, error, fatal`},
		{"a listen address without a port", "AUTHZ_PUBLIC_ADDR", "bogus",
			`AUTHZ_PUBLIC_ADDR="bogus": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8080`},
		{"a negative port", "AUTHZ_HTTP_ADDR", "0.0.0.0:-1",
			`AUTHZ_HTTP_ADDR="0.0.0.0:-1": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8181`},
		{"a port above 65535", "AUTHZ_HTTP_ADDR", ":65536",
			`AUTHZ_HTTP_ADDR=":65536": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8181`},
		{"a port by its service name", "AUTHZ_PUBLIC_ADDR", ":http",
			`AUTHZ_PUBLIC_ADDR=":http": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8080`},
		{"a port with a plus sign", "AUTHZ_PUBLIC_ADDR", ":+80",
			`AUTHZ_PUBLIC_ADDR=":+80": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8080`},
		{"a space before the listen address", "AUTHZ_PUBLIC_ADDR", " 0.0.0.0:8080",
			`AUTHZ_PUBLIC_ADDR=" 0.0.0.0:8080": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8080`},
		{"an empty port", "AUTHZ_PUBLIC_ADDR", "0.0.0.0:",
			`AUTHZ_PUBLIC_ADDR="0.0.0.0:": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8080`},
		{"four numbers that are no IP address", "AUTHZ_PUBLIC_ADDR", "999.1.1.1:8080",
			`AUTHZ_PUBLIC_ADDR="999.1.1.1:8080": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8080`},
		{"a host name label that ends in a hyphen", "AUTHZ_HTTP_ADDR", "agent-.local:8181",
			`AUTHZ_HTTP_ADDR="agent-.local:8181": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8181`},
		{"a host name label that starts with a hyphen", "AUTHZ_HTTP_ADDR", "-agent.local:8181",
			`AUTHZ_HTTP_ADDR="-agent.local:8181": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8181`},
		{"a host name with an empty label", "AUTHZ_HTTP_ADDR", "agent..local:8181",
			`AUTHZ_HTTP_ADDR="agent..local:8181": expected <host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as 0.0.0.0:8181`},
		{"a URL without a scheme", "AUTHZ_TENANT_MANAGER_URL", "tenant-manager:8080",
			`AUTHZ_TENANT_MANAGER_URL has no http or https scheme` + eachURL},
		{"a path with no scheme", "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL", "/auth/realms/cloud-common/protocol/openid-connect/token",
			`AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL has no http or https scheme` + eachURL},
		{"a URL with an empty host", "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL", "http://:8080/token",
			`AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL has no host` + eachURL},
		{"a URL of another scheme", "AUTHZ_PAP_CLIENT_SOURCE_URL", "ftp://authz-policy-admin",
			`AUTHZ_PAP_CLIENT_SOURCE_URL has no http or https scheme` + eachURL},
		{"a URL with a query", "AUTHZ_ENTITLEMENTS_URL", "http://entitlements:8080?x=1",
			`AUTHZ_ENTITLEMENTS_URL has a query` + eachURL},
		{"a URL that ends in a fragment mark", "AUTHZ_TENANT_MANAGER_URL", "http://tenant-manager:8080#",
			`AUTHZ_TENANT_MANAGER_URL has a fragment` + eachURL},
		{"a URL with a user and a password", "AUTHZ_TENANT_MANAGER_URL", "http://user:s3cret@tenant-manager:8080",
			`AUTHZ_TENANT_MANAGER_URL has a user` + eachURL},
		{"a password before the host with no scheme", "AUTHZ_TENANT_MANAGER_URL", "svc:s3cret@tenant-manager:8080",
			`AUTHZ_TENANT_MANAGER_URL has no http or https scheme` + eachURL},
		{"a URL port that is not a number", "AUTHZ_TENANT_MANAGER_URL", "http://tenant-manager:abc",
			`AUTHZ_TENANT_MANAGER_URL does not parse as a URL (invalid port ":abc" after host)` + eachURL},
		{"a URL port above 65535", "AUTHZ_TENANT_MANAGER_URL", "http://tenant-manager:65536",
			`AUTHZ_TENANT_MANAGER_URL has a port outside 1 to 65535` + eachURL},
		{"URL port 0", "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL", "https://idp:0/token",
			`AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL has a port outside 1 to 65535` + eachURL},
		{"a space before a URL", "AUTHZ_ENTITLEMENTS_URL", " http://entitlements:8080",
			`AUTHZ_ENTITLEMENTS_URL has " " at position 1, which RFC 3986 does not allow` + eachURL},
		{"a space after a URL path", "AUTHZ_ENTITLEMENTS_URL", "http://entitlements:8080/ ",
			`AUTHZ_ENTITLEMENTS_URL has " " at position 26, which RFC 3986 does not allow` + eachURL},
		{"a space inside a URL path", "AUTHZ_PAP_CLIENT_SOURCE_URL", "http://authz-policy-admin:18090/a b",
			`AUTHZ_PAP_CLIENT_SOURCE_URL has " " at position 34, which RFC 3986 does not allow` + eachURL},
		{"a letter outside ASCII in a URL path", "AUTHZ_ENTITLEMENTS_URL", "http://entitlements:8080/caf\u00e9",
			"AUTHZ_ENTITLEMENTS_URL has \"\u00e9\" at position 29, which RFC 3986 does not allow" + eachURL},
		{"a placeholder left in a URL", "AUTHZ_PAP_CLIENT_SOURCE_URL", "http://${PAP_HOST}:8080",
			`AUTHZ_PAP_CLIENT_SOURCE_URL has "{" at position 9, which RFC 3986 does not allow` + eachURL},
		{"a URL of spaces", "AUTHZ_ENTITLEMENTS_URL", "   ",
			`AUTHZ_ENTITLEMENTS_URL has " " at position 1, which RFC 3986 does not allow` + eachURL},
		{"a space in the password of a URL", "AUTHZ_TENANT_MANAGER_URL", "http://svc:pa ss@tenant-manager:8080",
			`AUTHZ_TENANT_MANAGER_URL has a character that RFC 3986 does not allow at position 14` + eachURL},
		{"a scheme that starts with a digit", "AUTHZ_TENANT_MANAGER_URL", "1http://tm",
			`AUTHZ_TENANT_MANAGER_URL does not parse as a URL (first path segment in URL cannot contain colon)` + eachURL},
		{"a URL with a user that does not parse", "AUTHZ_TENANT_MANAGER_URL", "http://svc:s3cret@[::1",
			`AUTHZ_TENANT_MANAGER_URL does not parse as a URL` + eachURL},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := refusal(t, map[string]string{tt.key: tt.value}); got != tt.want {
				t.Errorf("loadConfig() with %s=%q refused with %q, want %q", tt.key, tt.value, got, tt.want)
			}
		})
	}
}

func TestLoadConfig_ReadsAnAcceptedValue(t *testing.T) {
	for _, tt := range []struct {
		name, key, value string
		read             func(config) any
		want             any
	}{
		{"the minimum of a timeout", "AUTHZ_JWKS_HTTP_TIMEOUT", "1",
			func(c config) any { return c.Authn.HTTPTimeout }, time.Second},
		{"zero seconds where zero is allowed", "AUTHZ_PAP_CLIENT_PULL_INTERVAL", "0",
			func(c config) any { return c.Pull.Interval }, time.Duration(0)},
		{"the most seconds a duration holds", "AUTHZ_TRUSTED_PROVIDERS_RELOAD_INTERVAL", "9223372036",
			func(c config) any { return c.Authn.ReloadInterval }, 9223372036 * time.Second},
		{"seconds with a plus sign", "AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS", "+30",
			func(c config) any { return c.M2M.RenewBefore }, 30 * time.Second},
		{"the minimum of a count", "AUTHZ_JWKS_HTTP_RETRIES", "1",
			func(c config) any { return c.Authn.HTTPRetries }, 1},
		{"false in capitals", "AUTHZ_JWKS_BOOTSTRAP_REQUIRED", "FALSE",
			func(c config) any { return c.Authn.Required }, false},
		{"true in mixed case", "AUTHZ_JWKS_BOOTSTRAP_REQUIRED", "True",
			func(c config) any { return c.Authn.Required }, true},
		{"port 0, which picks a free port", "AUTHZ_HTTP_ADDR", "127.0.0.1:0",
			func(c config) any { return c.Addr }, "127.0.0.1:0"},
		{"the highest port with no host", "AUTHZ_PUBLIC_ADDR", ":65535",
			func(c config) any { return c.PublicAddr }, ":65535"},
		{"an IPv6 listen address", "AUTHZ_PUBLIC_ADDR", "[::1]:8080",
			func(c config) any { return c.PublicAddr }, "[::1]:8080"},
		{"a host name", "AUTHZ_HTTP_ADDR", "localhost:8181",
			func(c config) any { return c.Addr }, "localhost:8181"},
		{"a host name of several labels", "AUTHZ_HTTP_ADDR", "authz-agent.default.svc:8181",
			func(c config) any { return c.Addr }, "authz-agent.default.svc:8181"},
		{"an https URL with its scheme in capitals", "AUTHZ_TENANT_MANAGER_URL", "HTTPS://tenant-manager.example.com",
			func(c config) any { return c.Authn.TenantManagerURL }, "HTTPS://tenant-manager.example.com"},
		{"a URL with the highest port", "AUTHZ_TENANT_MANAGER_URL", "http://tenant-manager:65535",
			func(c config) any { return c.Authn.TenantManagerURL }, "http://tenant-manager:65535"},
		{"a URL with port 1", "AUTHZ_TENANT_MANAGER_URL", "http://tenant-manager:1",
			func(c config) any { return c.Authn.TenantManagerURL }, "http://tenant-manager:1"},
		{"a URL with an IPv6 host", "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL", "http://[::1]:8080/token",
			func(c config) any { return c.M2M.TokenURL }, "http://[::1]:8080/token"},
		{"a URL with a percent-encoded space in its path", "AUTHZ_PAP_CLIENT_SOURCE_URL", "http://authz-policy-admin:18090/a%20b",
			func(c config) any { return c.Pull.SourceURL }, "http://authz-policy-admin:18090/a%20b"},
		{"the largest count", "AUTHZ_JWKS_HTTP_RETRIES", "100",
			func(c config) any { return c.Authn.HTTPRetries }, 100},
		{"a host name that ends in a dot", "AUTHZ_PUBLIC_ADDR", "localhost.:0",
			func(c config) any { return c.PublicAddr }, "localhost.:0"},
		{"a URL path with every character RFC 3986 allows there", "AUTHZ_PAP_CLIENT_SOURCE_URL",
			"http://authz-policy-admin:18090/AZaz09-._~!$&'()*+,;=:@%2F",
			func(c config) any { return c.Pull.SourceURL }, "http://authz-policy-admin:18090/AZaz09-._~!$&'()*+,;=:@%2F"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.read(mustLoad(t, map[string]string{tt.key: tt.value})); got != tt.want {
				t.Errorf("loadConfig() with %s=%q read %v, want %v", tt.key, tt.value, got, tt.want)
			}
		})
	}
}

func TestLoadConfig_TakesALogLevelInCapitals(t *testing.T) {
	mustLoad(t, map[string]string{"LOG_LEVEL": "INFO"})
}

// LOG_LEVEL_PACKAGE_AUTHZ-AGENT is among the other names because configloader,
// through which the platform logger reads the level, nests it under the key of
// LOG_LEVEL and then returns no value for LOG_LEVEL.
func TestLoadConfig_ChecksTheLogLevelUnderLOG_LEVELAlone(t *testing.T) {
	got := refusal(t, map[string]string{
		"LOG_LEVEL":                     "verbose",
		"LOGGING_LEVEL_ROOT":            "verbose",
		"log_level":                     "verbose",
		"LOG_LEVEL_X":                   "verbose",
		"LOG_LEVEL_PACKAGE_AUTHZ-AGENT": "verbose",
		"LOGGING_LEVEL_AUTHZ-AGENT":     "verbose",
	})
	if want := `LOG_LEVEL="verbose": expected one of debug, info, warn, error, fatal`; got != want {
		t.Errorf("loadConfig() with LOG_LEVEL and five other log level names set to verbose refused with %q, want %q", got, want)
	}
}

func TestLoadConfig_RefusesAnAUTHZ_VariableThatIsNoSetting(t *testing.T) {
	_, err := loadConfig([]string{
		"M2M_AUTH_MODE=k8s",
		"AUTHZ_HTTP_ADDR=127.0.0.1:0",
		"authz_jwks_http_timeout=0",
		"Authz_Pap_Client_Pull_Interval=30",
		"AUTHZ_PAP_CLIENT_PULL_INTERVALS=30",
		"AUTHZ_PAP_CLIENT_TOKEN_FILE=/var/run/secrets/tokens/netcracker/token",
		"AUTHZ_UNKNOWN=1",
		"AUTHZ_UNKNOWN=2",
		"AUTHZ_EMPTY=",
		"AUTHZ_AGENT_SERVICE_HOST=10.0.0.1",
		"authz_agent_service_port=8080",
		"AUTHZ_AGENT_SERVICE=10.0.0.1",
		"AUTHZ_AGENT_PORT=tcp://10.0.0.1:8080",
		"AUTHZ_AGENT_PORT_8080_TCP_ADDR=10.0.0.1",
		"AUTHZ_AGENT_PORTS=8080",
		"AUTHZ_POLICY_ADMIN_LOG_LEVEL=debug",
		"authz_policy_admin_port_name=web",
		"authz_policy_admin_data_dir=/data",
		"AUTHZ_POLICY_ADMINISTRATOR=1",
		"XAUTHZ_UNKNOWN=1",
		"AUTHZ=1",
		"AUTHZ_M2M_TOKEN_URL=http://idp/token",
		"AUTHZ_OUTGOING_TOKEN_URL=http://idp/token",
	}, tokenFile(t))
	if err == nil {
		t.Fatal("loadConfig() error = nil, want a refusal of the AUTHZ_ variables that are no setting")
	}
	got := strings.Split(err.Error(), "; ")
	other := "a setting's name, or a name that contains _SERVICE_ or _PORT_, ends in _PORT, or begins with AUTHZ_POLICY_ADMIN_"
	want := []string{
		"AUTHZ_AGENT_PORTS is set, but the agent has no setting of this name: expected " + other,
		"AUTHZ_AGENT_SERVICE is set, but the agent has no setting of this name: expected " + other,
		"AUTHZ_EMPTY is set, but the agent has no setting of this name: expected " + other,
		"AUTHZ_M2M_TOKEN_URL is set, but the agent has no setting of this name: expected " + other,
		"AUTHZ_OUTGOING_TOKEN_URL is set, but the agent has no setting of this name: expected " + other,
		"AUTHZ_PAP_CLIENT_PULL_INTERVALS is set, but the agent has no setting of this name: expected " + other,
		"AUTHZ_PAP_CLIENT_TOKEN_FILE is set, but the agent has no setting of this name: expected " + other,
		"AUTHZ_POLICY_ADMINISTRATOR is set, but the agent has no setting of this name: expected " + other,
		"AUTHZ_UNKNOWN is set, but the agent has no setting of this name: expected " + other,
		"Authz_Pap_Client_Pull_Interval is set, but the agent has no setting of this name: expected AUTHZ_PAP_CLIENT_PULL_INTERVAL",
		"authz_jwks_http_timeout is set, but the agent has no setting of this name: expected AUTHZ_JWKS_HTTP_TIMEOUT",
	}
	if !slices.Equal(got, want) {
		t.Errorf("loadConfig() refusals =\n%q\nwant\n%q", got, want)
	}
}

// The second entry of a name stays unread, as it does for os.Getenv; an
// environment from os.Environ holds no such entry.
func TestLoadConfig_ReadsTheFirstEntryOfAName(t *testing.T) {
	cfg, err := loadConfig([]string{"M2M_AUTH_MODE=k8s", "AUTHZ_HTTP_ADDR=127.0.0.1:1", "AUTHZ_HTTP_ADDR=127.0.0.1:2"}, tokenFile(t))
	if err != nil {
		t.Fatalf("loadConfig() with AUTHZ_HTTP_ADDR set twice: %v", err)
	}
	if want := "127.0.0.1:1"; cfg.Addr != want {
		t.Errorf("loadConfig() with AUTHZ_HTTP_ADDR=127.0.0.1:1 and then 127.0.0.1:2: Addr = %q, want %q", cfg.Addr, want)
	}
}

func TestLoadConfig_EmptyValuesTakeTheDefaults(t *testing.T) {
	empty := map[string]string{
		"M2M_AUTH_MODE":                                 "k8s",
		"AUTHZ_JWKS_BOOTSTRAP_REQUIRED":                 "",
		"AUTHZ_JWKS_HTTP_TIMEOUT":                       "",
		"AUTHZ_JWKS_HTTP_RETRIES":                       "",
		"AUTHZ_TRUSTED_PROVIDERS_RELOAD_INTERVAL":       "",
		"AUTHZ_PAP_CLIENT_PULL_INTERVAL":                "",
		"AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS": "",
		"AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE":       "",
		"AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE":   "",
		"AUTHZ_ENTITLEMENTS_HTTP_TIMEOUT":               "",
		"AUTHZ_ENTITLEMENTS_HTTP_RETRIES":               "",
		"LOG_LEVEL":                                     "",
		"AUTHZ_HTTP_ADDR":                               "",
		"AUTHZ_PUBLIC_ADDR":                             "",
		"AUTHZ_TENANT_MANAGER_URL":                      "",
		"AUTHZ_PAP_CLIENT_SOURCE_URL":                   "",
		"AUTHZ_ENTITLEMENTS_URL":                        "",
		"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL":            "",
	}
	file := tokenFile(t)
	got, err := loadConfig(environ(empty), file)
	if err != nil {
		t.Fatalf("loadConfig() with the variables empty: %v", err)
	}
	want, err := loadConfig([]string{"M2M_AUTH_MODE=k8s"}, file)
	if err != nil {
		t.Fatalf("loadConfig() with M2M_AUTH_MODE=k8s alone: %v", err)
	}
	if got != want {
		t.Errorf("loadConfig() with the variables empty = %+v, want the defaults %+v", got, want)
	}
}

func TestLoadConfig_RefusesEveryInvalidValueInOneError(t *testing.T) {
	got := refusal(t, map[string]string{
		"AUTHZ_JWKS_HTTP_TIMEOUT":     "0",
		"AUTHZ_TENANT_MANAGER_URL":    "1http://tm",
		"AUTHZ_PAP_CLIENT_SOURCE_URL": "pap:8080",
		"LOG_LEVEL":                   "verbose",
		"AUTHZ_UNKNOWN":               "1",
	})
	want := `AUTHZ_JWKS_HTTP_TIMEOUT="0": expected an integer number of seconds from 1 to 9223372036; ` +
		`AUTHZ_TENANT_MANAGER_URL does not parse as a URL (first path segment in URL cannot contain colon); ` +
		`AUTHZ_PAP_CLIENT_SOURCE_URL has no http or https scheme; ` +
		`LOG_LEVEL="verbose": expected one of debug, info, warn, error, fatal; ` +
		`AUTHZ_UNKNOWN is set, but the agent has no setting of this name: expected a setting's name, ` +
		`or a name that contains _SERVICE_ or _PORT_, ends in _PORT, or begins with AUTHZ_POLICY_ADMIN_` + eachURL
	if got != want {
		t.Errorf("loadConfig() with five invalid variables refused with\n%q\nwant\n%q", got, want)
	}
}

// Where the agent sends the token file, the content read at the start is
// its start token: what tokenFile writes, without the line break.
func TestLoadConfig_ChoosesTheTokenByMode(t *testing.T) {
	for _, tt := range []struct {
		name           string
		mode           string
		credentials    bool
		filePresent    bool
		wantOrigin     m2m.Origin
		wantMode       string
		wantStartToken string
	}{
		{"legacy by default, with a token file present", "", true, true, m2m.FromClientCredentials, "legacy", ""},
		{"legacy in capitals", "LEGACY", true, false, m2m.FromClientCredentials, "legacy", ""},
		{"k8s without client credentials", "k8s", false, true, m2m.FromFile, "k8s", "token-from-file"},
		{"k8s with client credentials", "k8s", true, true, m2m.FromFile, "k8s", "token-from-file"},
		{"k8s in capitals", "K8S", false, true, m2m.FromFile, "k8s", "token-from-file"},
		{"hybrid with the token file present and no client credentials", "hybrid", false, true, m2m.FromFile, "hybrid", "token-from-file"},
		{"hybrid with the token file present and client credentials", "hybrid", true, true, m2m.FromFile, "hybrid", "token-from-file"},
		{"hybrid with the token file absent", "Hybrid", true, false, m2m.FromClientCredentials, "hybrid", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := map[string]string{}
			if tt.credentials {
				maps.Copy(values, clientCredentials(t))
			}
			if tt.mode != "" {
				values["M2M_AUTH_MODE"] = tt.mode
			}
			file := filepath.Join(t.TempDir(), "token")
			if tt.filePresent {
				file = tokenFile(t)
			}
			cfg, err := loadConfig(environ(values), file)
			if err != nil {
				t.Fatalf("loadConfig(%v) error = %v, want none", values, err)
			}
			if cfg.M2M.Origin != tt.wantOrigin || cfg.Mode != tt.wantMode || cfg.M2M.StartToken != tt.wantStartToken {
				t.Errorf("loadConfig(%v) with the token file present %v: Origin = %d, Mode = %q, StartToken = %q; want %d, %q, %q",
					values, tt.filePresent, cfg.M2M.Origin, cfg.Mode, cfg.M2M.StartToken, tt.wantOrigin, tt.wantMode, tt.wantStartToken)
			}
		})
	}
}

// Each row gives the environment, the path of the agent's token file, and the
// refusal. The token endpoint has to be set whole, since the agent does not
// read IDENTITY_PROVIDER_URL (ADR-0096 R19, ADR-0107 R7).
func TestLoadConfig_RefusesAnInputOfTheChosenTokenThatCannotBeUsed(t *testing.T) {
	endpoint := "expected the http or https URL of the token endpoint, which the chart builds from IDENTITY_PROVIDER_URL, " +
		"and which a run without the chart sets whole"
	for _, tt := range []struct {
		name  string
		build func(t *testing.T) (values map[string]string, file, want string)
	}{
		{"legacy by default without a token endpoint", func(t *testing.T) (map[string]string, string, string) {
			values := clientCredentials(t)
			delete(values, "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL")
			file := tokenFile(t)
			return values, file, "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL is unset or empty, and the agent obtains its token there while " +
				"M2M_AUTH_MODE is legacy, its default: " + endpoint + ", or set M2M_AUTH_MODE=k8s to send the token in " + file
		}},
		{"an empty M2M_AUTH_MODE, which takes legacy, without a token endpoint", func(t *testing.T) (map[string]string, string, string) {
			values := clientCredentials(t)
			values["M2M_AUTH_MODE"] = ""
			delete(values, "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL")
			file := tokenFile(t)
			return values, file, "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL is unset or empty, and the agent obtains its token there while " +
				"M2M_AUTH_MODE is legacy, its default: " + endpoint + ", or set M2M_AUTH_MODE=k8s to send the token in " + file
		}},
		{"legacy with an empty token endpoint", func(t *testing.T) (map[string]string, string, string) {
			values := clientCredentials(t)
			values["M2M_AUTH_MODE"] = "legacy"
			values["AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL"] = ""
			file := tokenFile(t)
			return values, file, "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL is unset or empty, and the agent obtains its token there while " +
				"M2M_AUTH_MODE is legacy: " + endpoint + ", or set M2M_AUTH_MODE=k8s to send the token in " + file
		}},
		{"hybrid with the token file absent and no token endpoint", func(t *testing.T) (map[string]string, string, string) {
			values := clientCredentials(t)
			values["M2M_AUTH_MODE"] = "hybrid"
			delete(values, "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL")
			file := filepath.Join(t.TempDir(), "token")
			return values, file, "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL is unset or empty, and the agent obtains its token there while " +
				"M2M_AUTH_MODE is hybrid and no file is present at " + file + ": " + endpoint
		}},
		{"legacy with a token endpoint of the wrong form", func(t *testing.T) (map[string]string, string, string) {
			values := clientCredentials(t)
			values["AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL"] = "idp:8080/token"
			return values, tokenFile(t), "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL has no http or https scheme" + eachURL
		}},
		{"legacy with a missing client id file", func(t *testing.T) (map[string]string, string, string) {
			values := clientCredentials(t)
			values["AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE"] = "/nonexistent/username"
			return values, tokenFile(t), "AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE: while M2M_AUTH_MODE is legacy, its default, " +
				"the agent reads its client id from /nonexistent/username, and that file cannot be used: no such file or directory"
		}},
		{"hybrid with the token file absent and a client secret file of white space", func(t *testing.T) (map[string]string, string, string) {
			values := clientCredentials(t)
			values["M2M_AUTH_MODE"] = "hybrid"
			secret := writeFile(t, "password", " \n")
			values["AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE"] = secret
			file := filepath.Join(t.TempDir(), "token")
			return values, file, "AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE: while M2M_AUTH_MODE is hybrid and no file is present at " +
				file + ", the agent reads its client secret from " + secret + ", and that file cannot be used: empty or only white space"
		}},
		{"k8s with the token file missing", func(t *testing.T) (map[string]string, string, string) {
			file := filepath.Join(t.TempDir(), "token")
			return map[string]string{"M2M_AUTH_MODE": "k8s"}, file,
				"M2M_AUTH_MODE=k8s: the agent sends the token in " + file + ", and that file cannot be used: no such file or directory"
		}},
		{"k8s with an empty token file", func(t *testing.T) (map[string]string, string, string) {
			file := writeFile(t, "token", "")
			return map[string]string{"M2M_AUTH_MODE": "k8s"}, file,
				"M2M_AUTH_MODE=k8s: the agent sends the token in " + file + ", and that file cannot be used: empty or only white space"
		}},
		{"k8s with a directory at the token file", func(t *testing.T) (map[string]string, string, string) {
			file := t.TempDir()
			return map[string]string{"M2M_AUTH_MODE": "k8s"}, file,
				"M2M_AUTH_MODE=k8s: the agent sends the token in " + file + ", and that file cannot be used: not a regular file"
		}},
		{"hybrid with an empty token file present", func(t *testing.T) (map[string]string, string, string) {
			file := writeFile(t, "token", "\n")
			return map[string]string{"M2M_AUTH_MODE": "hybrid"}, file, "M2M_AUTH_MODE=hybrid with its token file present: " +
				"the agent sends the token in " + file + ", and that file cannot be used: empty or only white space"
		}},
		{"hybrid with a token file path that cannot be resolved", func(t *testing.T) (map[string]string, string, string) {
			values := clientCredentials(t)
			values["M2M_AUTH_MODE"] = "hybrid"
			file := filepath.Join(tokenFile(t), "token")
			return values, file, "M2M_AUTH_MODE=hybrid: whether a file is present at " + file +
				" decides which token the agent sends, and the path cannot be resolved: not a directory"
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values, file, want := tt.build(t)
			_, err := loadConfig(environ(values), file)
			if got := fmt.Sprint(err); got != want {
				t.Errorf("loadConfig(%v) with the token file %s refused with\n%q\nwant\n%q", values, file, got, want)
			}
		})
	}
}

func TestTokenChoice_NamesTheTokenThatHybridSends(t *testing.T) {
	for _, tt := range []struct {
		name string
		cfg  config
		want string
	}{
		{"hybrid with the token file present", config{Mode: "hybrid", M2M: m2m.Config{Origin: m2m.FromFile,
			TokenURL: "http://idp:8080/token", TokenFile: "/run/token"}},
			"M2M_AUTH_MODE is hybrid and a file is present at /run/token, so the agent sends the token in that file"},
		{"hybrid with the token file absent", config{Mode: "hybrid", M2M: m2m.Config{Origin: m2m.FromClientCredentials,
			TokenURL: "http://idp:8080/token", TokenFile: "/run/token"}},
			"M2M_AUTH_MODE is hybrid and no file is present at /run/token, so the agent sends its client credentials token " +
				"from http://idp:8080/token"},
		{"legacy", config{Mode: "legacy", M2M: m2m.Config{Origin: m2m.FromClientCredentials,
			TokenURL: "http://idp:8080/token", TokenFile: "/run/token"}}, ""},
		{"k8s", config{Mode: "k8s", M2M: m2m.Config{Origin: m2m.FromFile,
			TokenURL: "http://idp:8080/token", TokenFile: "/run/token"}}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.tokenChoice(); got != tt.want {
				t.Errorf("tokenChoice() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLoadConfig_PinsTheEntitlementsPIPOnlyWithAURL(t *testing.T) {
	for _, tt := range []struct {
		name   string
		values map[string]string
		want   *pips.EntitlementsConfig
	}{
		{"no URL", map[string]string{"AUTHZ_ENTITLEMENTS_HTTP_TIMEOUT": "2"}, nil},
		{"an empty URL", map[string]string{"AUTHZ_ENTITLEMENTS_URL": ""}, nil},
		{"a URL with a trailing slash", map[string]string{"AUTHZ_ENTITLEMENTS_URL": "http://entitlements-mock:8080/"},
			&pips.EntitlementsConfig{URL: "http://entitlements-mock:8080", HTTPTimeoutSeconds: 5, HTTPRetries: 3}},
		{"a URL with its timeout and retries", map[string]string{
			"AUTHZ_ENTITLEMENTS_URL":          "http://entitlements-mock:8080",
			"AUTHZ_ENTITLEMENTS_HTTP_TIMEOUT": "2",
			"AUTHZ_ENTITLEMENTS_HTTP_RETRIES": "10",
		}, &pips.EntitlementsConfig{URL: "http://entitlements-mock:8080", HTTPTimeoutSeconds: 2, HTTPRetries: 10}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := mustLoad(t, tt.values).Pull.Entitlements; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("loadConfig(%v) entitlements = %+v, want %+v", tt.values, got, tt.want)
			}
		})
	}
}

// The chart passes each value under its own name. The test compares each value
// whose name loadConfig reads, and fails on a keyword or a type of its schema
// that it does not compare with the agent.
func TestLoadConfig_AgreesWithTheChartSchemaAtEachBound(t *testing.T) {
	checks := chartChecks(t)
	if len(checks) == 0 {
		t.Fatal("the chart schema checks no value that it passes to an agent variable")
	}
	// Each mode can send its token: the client credentials and the token file
	// are both in place.
	credentials, file := clientCredentials(t), tokenFile(t)
	load := func(variable, value string) error {
		values := maps.Clone(credentials)
		values[variable] = value
		_, err := loadConfig(environ(values), file)
		return err
	}
	for _, check := range checks {
		for _, value := range check.accepted {
			if err := load(check.variable, value); err != nil {
				t.Errorf("loadConfig() with %s=%q, which the chart schema accepts, refused it: %v", check.variable, value, err)
			}
		}
		for _, value := range check.refused {
			if err := load(check.variable, value); err == nil || !strings.Contains(err.Error(), check.variable+"=") {
				t.Errorf("loadConfig() with %s=%q, which the chart schema refuses, returned %v, want an error that names %s", check.variable, value, err, check.variable)
			}
		}
	}
}

// chartCheck is one variable whose value the chart's values schema checks,
// with values on both sides of each bound of the check.
type chartCheck struct {
	variable          string
	accepted, refused []string
}

// comparedKeywords are the keywords of a schema property that
// [TestLoadConfig_AgreesWithTheChartSchemaAtEachBound] compares with the
// agent, or that check nothing.
var comparedKeywords = map[string]bool{
	"$id": true, "title": true, "description": true, "default": true, "examples": true, "envSpecific": true, "internal": true,
	"type": true, "minimum": true, "maximum": true, "enum": true,
}

func chartChecks(t *testing.T) []chartCheck {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "helm-templates", "authz-agent", "values.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	read := agentVariables()
	var checks []chartCheck
	for name, property := range schema.Properties {
		variable, passed := chartVariable(name, read)
		if !passed {
			continue
		}
		if check, checked := boundValues(t, name, property); checked {
			check.variable = variable
			checks = append(checks, check)
		}
	}
	return checks
}

// agentVariables are the environment variables that loadConfig reads.
func agentVariables() map[string]bool {
	s := newSettings(nil)
	s.config(m2m.DefaultTokenFile)
	return s.read
}

// chartVariable is the agent variable to which the chart passes the value
// name: name itself where read holds it. passed is false for any other value.
func chartVariable(name string, read map[string]bool) (variable string, passed bool) {
	return name, read[name]
}

// boundValues are the values on both sides of each bound of property;
// checked is false for a property that a string type alone describes. A
// keyword or a type that the test does not compare fails it.
func boundValues(t *testing.T, name string, property map[string]json.RawMessage) (check chartCheck, checked bool) {
	t.Helper()
	for keyword := range property {
		if !comparedKeywords[keyword] {
			t.Errorf("%s: the chart schema checks it with %q, which this test does not compare with the agent", name, keyword)
		}
	}
	var kind string
	var minimum, maximum *int64
	var enum []string
	for keyword, into := range map[string]any{"type": &kind, "minimum": &minimum, "maximum": &maximum, "enum": &enum} {
		if value, ok := property[keyword]; ok {
			if err := json.Unmarshal(value, into); err != nil {
				t.Fatalf("%s: %s: %v", name, keyword, err)
			}
		}
	}
	switch {
	case kind == "integer":
		return integerBounds(minimum, maximum), true
	case kind == "boolean":
		return chartCheck{accepted: []string{"true", "false"}, refused: []string{"yes"}}, true
	case kind == "string" && len(enum) > 0:
		return chartCheck{accepted: enum, refused: []string{enum[0] + "x"}}, true
	case kind == "string":
		return chartCheck{}, false
	}
	t.Errorf("%s: the chart schema gives it the type %q, which this test does not compare with the agent", name, kind)
	return chartCheck{}, false
}

// integerBounds are the values on both sides of minimum and maximum, and a
// fraction, which no integer check accepts. Where the schema states no
// minimum, the agent has to accept -1, and where it states no maximum, the
// largest int64: the schema accepts both then.
func integerBounds(minimum, maximum *int64) chartCheck {
	check := chartCheck{refused: []string{"1.5"}}
	if minimum != nil {
		check.accepted = append(check.accepted, strconv.FormatInt(*minimum, 10))
		check.refused = append(check.refused, strconv.FormatInt(*minimum-1, 10))
	} else {
		check.accepted = append(check.accepted, "-1")
	}
	if maximum != nil {
		check.accepted = append(check.accepted, strconv.FormatInt(*maximum, 10))
		check.refused = append(check.refused, strconv.FormatInt(*maximum+1, 10))
	} else {
		check.accepted = append(check.accepted, "9223372036854775807")
	}
	return check
}

// The settings table is the first table under "## Configuration" in
// README.md; its first column holds the names of one row's variables.
func TestSettingsTable_NamesEverySettingTheAgentReads(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(readme), "\n## Configuration\n")
	if !found {
		t.Fatal("README.md has no section ## Configuration")
	}
	var table []string
	for _, line := range strings.Split(section, "\n") {
		if strings.HasPrefix(line, "|") {
			table = append(table, line)
		} else if len(table) > 0 {
			break
		}
	}
	var rows []string
	for _, line := range table[min(2, len(table)):] {
		quoted := strings.Split(strings.Split(line, "|")[1], "`")
		for i := 1; i < len(quoted); i += 2 {
			rows = append(rows, quoted[i])
		}
	}
	var read []string
	for name := range agentVariables() {
		read = append(read, name)
	}
	slices.Sort(rows)
	slices.Sort(read)
	if !slices.Equal(rows, read) {
		t.Errorf("settings table in README.md names\n%q\nwant the variables loadConfig reads\n%q", rows, read)
	}
}
