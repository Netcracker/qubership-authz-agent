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

//go:build charttest

package main

import (
	"cmp"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"authz-agent/internal/token/keys"
)

// providerFilesTemplate renders the provider files that the helpers of the
// chart build, since no template of the chart renders them.
const providerFilesTemplate = `apiVersion: v1
kind: ConfigMap
metadata:
  name: provider-files
data:
  identity-provider.json: {{ include "authz-agent.identityProviderFile" . | quote }}
  kubernetes.json: {{ include "authz-agent.kubernetesProviderFile" . | quote }}
`

// chartWithProviderFiles returns the directory of a copy of the chart that
// also holds providerFilesTemplate.
func chartWithProviderFiles(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "authz-agent")
	if err := os.CopyFS(dir, os.DirFS(chartDir)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "templates", "provider-files.yaml"), []byte(providerFilesTemplate), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// providerFiles returns the provider files that the chart in dir builds from
// values, by name. The error is Helm's, where it refuses the values.
func providerFiles(t *testing.T, dir string, values []map[string]any, args ...string) (map[string]string, error) {
	t.Helper()
	out, err := helmTemplate(t, dir, values, append(args, "--show-only", "templates/provider-files.yaml")...)
	if err != nil {
		return nil, err
	}
	var rendered struct {
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal(out, &rendered); err != nil {
		t.Fatal(err)
	}
	return rendered.Data, nil
}

// readProviderFiles has the agent read files as its provider directory.
func readProviderFiles(t *testing.T, files map[string]string) error {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := keys.ReadDir(dir)
	return err
}

// trusted returns values that set members of one provider of trustedProviders.
func trusted(provider string, members map[string]any) map[string]any {
	return map[string]any{"trustedProviders": map[string]any{provider: members}}
}

func TestChart_BuildsProviderFilesThatTheAgentReads(t *testing.T) {
	const (
		identityProvider = `{"providers": {"identity-provider": {
			"type": "realms",
			"issuerTemplate": "http://identity-provider:8080/auth/realms/{realm}",
			"jwksUri": "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			"readinessRealms": ["cloud-common"],
			"audience": {"mode": "ignore"}}}}`
		kubernetes = `{"providers": {"kubernetes": {
			"type": "single",
			"issuer": "https://kubernetes.default.svc.cluster.local",
			"jwksUri": "https://kubernetes.default.svc/openid/v1/jwks",
			"jwksBearerTokenFile": "/var/run/secrets/tokens/kubernetes/token"}}}`
	)
	dir := chartWithProviderFiles(t)
	for _, c := range []struct {
		name   string
		values []map[string]any
		// identityProvider and kubernetes are the files, and the file of
		// values.yaml alone where they are empty.
		identityProvider, kubernetes string
	}{
		{name: "from values.yaml alone"},
		{
			name:   "from another IDENTITY_PROVIDER_URL that ends in a slash",
			values: []map[string]any{{"IDENTITY_PROVIDER_URL": "https://identity-provider:8443/"}},
			identityProvider: `{"providers": {"identity-provider": {
				"type": "realms",
				"issuerTemplate": "https://identity-provider:8443/auth/realms/{realm}",
				"jwksUri": "https://identity-provider:8443/auth/realms/{realm}/protocol/openid-connect/certs",
				"readinessRealms": ["cloud-common"],
				"audience": {"mode": "ignore"}}}}`,
		},
		{
			name:   "with an issuerTemplate, and the derived jwksUri",
			values: []map[string]any{trusted("identity-provider", map[string]any{"issuerTemplate": "https://sso.example.com/realms/{realm}"})},
			identityProvider: `{"providers": {"identity-provider": {
				"type": "realms",
				"issuerTemplate": "https://sso.example.com/realms/{realm}",
				"jwksUri": "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
				"readinessRealms": ["cloud-common"],
				"audience": {"mode": "ignore"}}}}`,
		},
		{
			name:   "with a jwksUri, and the derived issuerTemplate",
			values: []map[string]any{trusted("identity-provider", map[string]any{"jwksUri": "http://keycloak:8080/realms/{realm}/certs"})},
			identityProvider: `{"providers": {"identity-provider": {
				"type": "realms",
				"issuerTemplate": "http://identity-provider:8080/auth/realms/{realm}",
				"jwksUri": "http://keycloak:8080/realms/{realm}/certs",
				"readinessRealms": ["cloud-common"],
				"audience": {"mode": "ignore"}}}}`,
		},
		{
			name: "with parts of each provider from two values files",
			values: []map[string]any{
				{"trustedProviders": map[string]any{
					"identity-provider": map[string]any{"issuerTemplate": "https://sso.example.com/realms/{realm}", "readinessRealms": []any{"a", "b"}},
					"kubernetes":        map[string]any{"issuer": "https://oidc.example.com/id/1"},
				}},
				{"trustedProviders": map[string]any{
					"identity-provider": map[string]any{"jwksUri": "http://keycloak:8080/realms/{realm}/certs", "readinessRealms": []any{"north west"}},
					"kubernetes":        map[string]any{"jwksUri": "https://kubernetes.default.svc.cluster.local/openid/v1/jwks"},
				}},
			},
			identityProvider: `{"providers": {"identity-provider": {
				"type": "realms",
				"issuerTemplate": "https://sso.example.com/realms/{realm}",
				"jwksUri": "http://keycloak:8080/realms/{realm}/certs",
				"readinessRealms": ["north west"],
				"audience": {"mode": "ignore"}}}}`,
			kubernetes: `{"providers": {"kubernetes": {
				"type": "single",
				"issuer": "https://oidc.example.com/id/1",
				"jwksUri": "https://kubernetes.default.svc.cluster.local/openid/v1/jwks",
				"jwksBearerTokenFile": "/var/run/secrets/tokens/kubernetes/token"}}}`,
		},
		{
			name:   "without a realm to wait for",
			values: []map[string]any{trusted("identity-provider", map[string]any{"readinessRealms": []any{}})},
			identityProvider: `{"providers": {"identity-provider": {
				"type": "realms",
				"issuerTemplate": "http://identity-provider:8080/auth/realms/{realm}",
				"jwksUri": "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
				"readinessRealms": [],
				"audience": {"mode": "ignore"}}}}`,
		},
		{
			name: "without a token for keys outside the cluster",
			values: []map[string]any{trusted("kubernetes", map[string]any{
				"issuer": "https://oidc.example.com/id/1", "jwksUri": "https://oidc.example.com/id/1/keys", "jwksAuthentication": "none",
			})},
			kubernetes: `{"providers": {"kubernetes": {
				"type": "single",
				"issuer": "https://oidc.example.com/id/1",
				"jwksUri": "https://oidc.example.com/id/1/keys"}}}`,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			files, err := providerFiles(t, dir, c.values)
			if err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]string{
				"identity-provider.json": cmp.Or(c.identityProvider, identityProvider),
				"kubernetes.json":        cmp.Or(c.kubernetes, kubernetes),
			} {
				if !reflect.DeepEqual(parsed(t, files[name]), parsed(t, want)) {
					t.Errorf("%s = %s\nwant %s", name, files[name], want)
				}
			}
			if err := readProviderFiles(t, files); err != nil {
				t.Errorf("the agent refuses the files: %v", err)
			}
		})
	}
}

// ADR-0105 R5 leaves this check to the agent.
func TestChart_WritesAnAddressOutsideTheClusterThatTheAgentRefusesWithAToken(t *testing.T) {
	files, err := providerFiles(t, chartWithProviderFiles(t), []map[string]any{
		trusted("kubernetes", map[string]any{"jwksUri": "https://oidc.example.com/id/1/keys"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	const want = `jwksUri "https://oidc.example.com/id/1/keys" is outside the cluster`
	if err := readProviderFiles(t, files); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("the agent reads the files with the error %v, want one that holds %s", err, want)
	}
}

func TestChart_RefusesTrustedProvidersThatNoProviderFileCanHold(t *testing.T) {
	dir := chartWithProviderFiles(t)
	const skip = "--skip-schema-validation"
	for _, c := range []struct {
		name, provider string
		members        map[string]any
		args           []string
		// want is text of Helm's error.
		want string
	}{
		{name: "another provider", provider: "keycloak", members: map[string]any{}, want: "'keycloak' not allowed"},
		{name: "an audience", provider: "identity-provider", members: map[string]any{"audience": map[string]any{"mode": "ignore"}}, want: "'audience' not allowed"},
		{name: "a type", provider: "identity-provider", members: map[string]any{"type": "single"}, want: "'type' not allowed"},
		{name: "a jwksBearerTokenFile", provider: "kubernetes", members: map[string]any{"jwksBearerTokenFile": "/t"}, want: "'jwksBearerTokenFile' not allowed"},
		{name: "an issuerTemplate without {realm}", provider: "identity-provider",
			members: map[string]any{"issuerTemplate": "https://sso.example.com/realms/a"}, want: "/issuerTemplate'"},
		{name: "a jwksUri without {realm}", provider: "identity-provider",
			members: map[string]any{"jwksUri": "https://sso.example.com/certs"}, want: "/jwksUri'"},
		{name: "a jwksUri of another scheme", provider: "identity-provider",
			members: map[string]any{"jwksUri": "ftp://sso.example.com/{realm}"}, want: "/jwksUri'"},
		{name: "an empty realm name", provider: "identity-provider", members: map[string]any{"readinessRealms": []any{""}}, want: "/readinessRealms/0'"},
		{name: "no readinessRealms", provider: "identity-provider", members: map[string]any{"readinessRealms": nil}, want: "missing property 'readinessRealms'"},
		{name: "an issuer that is no URL", provider: "kubernetes", members: map[string]any{"issuer": "kubernetes/serviceaccount"}, want: "/issuer'"},
		{name: "a jwksUri over http", provider: "kubernetes", members: map[string]any{"jwksUri": "http://kubernetes.default.svc/openid/v1/jwks"}, want: "/jwksUri'"},
		{name: "an unknown jwksAuthentication", provider: "kubernetes", members: map[string]any{"jwksAuthentication": "None"}, want: "/jwksAuthentication'"},
		{name: "no readinessRealms, without the schema", provider: "identity-provider", members: map[string]any{"readinessRealms": nil}, args: []string{skip},
			want: "trustedProviders.identity-provider.readinessRealms must be a list of realm names, or [] to wait for no realm; got null"},
		{name: "no issuer, without the schema", provider: "kubernetes", members: map[string]any{"issuer": nil}, args: []string{skip},
			want: "trustedProviders.kubernetes.issuer must be the iss"},
		{name: "no jwksUri, without the schema", provider: "kubernetes", members: map[string]any{"jwksUri": nil}, args: []string{skip},
			want: "trustedProviders.kubernetes.jwksUri must be the address"},
		{name: "an unknown jwksAuthentication, without the schema", provider: "kubernetes", members: map[string]any{"jwksAuthentication": "None"}, args: []string{skip},
			want: `trustedProviders.kubernetes.jwksAuthentication must be serviceAccountToken or none, got "None"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			files, err := providerFiles(t, dir, []map[string]any{trusted(c.provider, c.members)}, c.args...)
			if err == nil {
				t.Fatalf("helm renders %q, want an error that holds %s", files, c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("helm's error = %v, want one that holds %s", err, c.want)
			}
		})
	}
}

func TestChart_RefusesTrustedProvidersSetToNull(t *testing.T) {
	dir := chartWithProviderFiles(t)
	for _, c := range []struct {
		name  string
		value any
		want  string
	}{
		{"the block", nil, "missing property 'trustedProviders'"},
		{"identity-provider", map[string]any{"identity-provider": nil}, "missing property 'identity-provider'"},
		{"kubernetes", map[string]any{"kubernetes": nil}, "missing property 'kubernetes'"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			files, err := providerFiles(t, dir, []map[string]any{{"trustedProviders": c.value}})
			if err == nil {
				t.Fatalf("helm renders %q, want an error that holds %s", files, c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("helm's error = %v, want one that holds %s", err, c.want)
			}
		})
	}
}

// A name longer than 255 bytes is left to the agent, since a schema counts
// characters (ADR-0104 R20).
func TestChart_RefusesTheRealmNamesThatTheAgentRefuses(t *testing.T) {
	dir := chartWithProviderFiles(t)
	for _, c := range []struct {
		name, realm   string
		schema, agent bool
	}{
		{"a letter", "a", true, true},
		{"three dots", "...", true, true},
		{"a dot before a letter", ".a", true, true},
		{"spaces and other punctuation", " a %2F{b}\\ ", true, true},
		{"a no-break space, the first character after the controls", "\u00a0", true, true},
		{"a tilde, the last character before DEL", "~", true, true},
		{"255 bytes", strings.Repeat("a", 255), true, true},
		{"256 bytes", strings.Repeat("a", 256), true, false},
		{"256 bytes in 128 characters", strings.Repeat("é", 128), true, false},
		{"no character", "", false, false},
		{"one dot", ".", false, false},
		{"two dots", "..", false, false},
		{"a slash", "a/b", false, false},
		{"a question mark", "a?a", false, false},
		{"a number sign", "a#b", false, false},
		{"NUL", "a\x00", false, false},
		{"a line break inside", "a\nb", false, false},
		{"a line break at the end", "a\n", false, false},
		{"U+001F", "\u001f", false, false},
		{"DEL", "\u007f", false, false},
		{"U+009F", "\u009f", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			values := []map[string]any{trusted("identity-provider", map[string]any{"readinessRealms": []any{c.realm}})}
			if _, err := providerFiles(t, dir, values); (err == nil) != c.schema || err != nil && !strings.Contains(err.Error(), "/readinessRealms/0'") {
				t.Errorf("error of helm for the realm %q = %v, want the schema to accept it: %t", c.realm, err, c.schema)
			}
			files, err := providerFiles(t, dir, values, "--skip-schema-validation")
			if err != nil {
				t.Fatal(err)
			}
			if err := readProviderFiles(t, files); (err == nil) != c.agent || err != nil && !strings.Contains(err.Error(), "readinessRealms") {
				t.Errorf("error of the agent for the realm %q = %v, want it to accept the name: %t", c.realm, err, c.agent)
			}
		})
	}
}

// The chart's schema is a draft older than the one of provider files, and Helm
// loads no other file with it, so it holds copies of the address forms. A form
// that changed is copied from $defs of api/provider-file.v1.schema.json into
// definitions of values.schema.json.
func TestChart_AcceptsTheAddressFormsOfAProviderFile(t *testing.T) {
	read := func(path, member string) map[string]any {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		forms, _ := parsed(t, string(data)).(map[string]any)[member].(map[string]any)
		return forms
	}
	got := read(filepath.Join(chartDir, "values.schema.json"), "definitions")
	want := read(filepath.Join("..", "..", "api", "provider-file.v1.schema.json"), "$defs")
	for _, form := range []string{"httpUrl", "url", "realmTemplateUrl"} {
		if want[form] == nil || !reflect.DeepEqual(got[form], want[form]) {
			t.Errorf("%s of values.schema.json = %v, want %v, as in the schema of a provider file", form, got[form], want[form])
		}
	}
}

func parsed(t *testing.T, text string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("%v in %s", err, text)
	}
	return v
}
