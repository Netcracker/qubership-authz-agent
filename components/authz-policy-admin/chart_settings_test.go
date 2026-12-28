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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"authz-agent/internal/tenant"
	"authz-agent/internal/token/keys"
)

var policyAdminChartDir = filepath.Join("..", "..", "helm-templates", "authz-policy-admin")

type renderedDoc struct {
	Kind     string            `yaml:"kind"`
	Metadata map[string]any    `yaml:"metadata"`
	Data     map[string]string `yaml:"data"`
	Spec     struct {
		Ports []struct {
			Name       string `yaml:"name"`
			Port       int    `yaml:"port"`
			TargetPort any    `yaml:"targetPort"`
		} `yaml:"ports"`
		Template struct {
			Metadata struct {
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"metadata"`
			Spec struct {
				ServiceAccountName string `yaml:"serviceAccountName"`
				Volumes            []struct {
					Name     string         `yaml:"name"`
					EmptyDir map[string]any `yaml:"emptyDir"`
					Secret   *struct {
						SecretName  string `yaml:"secretName"`
						DefaultMode *int   `yaml:"defaultMode"`
						Optional    *bool  `yaml:"optional"`
					} `yaml:"secret"`
					ConfigMap *struct {
						Name     string `yaml:"name"`
						Optional *bool  `yaml:"optional"`
					} `yaml:"configMap"`
					Projected *struct {
						DefaultMode *int `yaml:"defaultMode"`
						Sources     []struct {
							ServiceAccountToken *struct {
								Path              string `yaml:"path"`
								Audience          string `yaml:"audience"`
								ExpirationSeconds int64  `yaml:"expirationSeconds"`
							} `yaml:"serviceAccountToken"`
							Secret *struct {
								Name     string `yaml:"name"`
								Optional *bool  `yaml:"optional"`
							} `yaml:"secret"`
							ConfigMap *struct {
								Name     string `yaml:"name"`
								Optional *bool  `yaml:"optional"`
								Items    []struct {
									Key  string `yaml:"key"`
									Path string `yaml:"path"`
								} `yaml:"items"`
							} `yaml:"configMap"`
						} `yaml:"sources"`
					} `yaml:"projected"`
				} `yaml:"volumes"`
				Containers []struct {
					VolumeMounts []struct {
						Name      string `yaml:"name"`
						MountPath string `yaml:"mountPath"`
						ReadOnly  bool   `yaml:"readOnly"`
					} `yaml:"volumeMounts"`
					Env []struct {
						Name      string `yaml:"name"`
						Value     string `yaml:"value"`
						ValueFrom *struct {
							FieldRef *struct {
								FieldPath string `yaml:"fieldPath"`
							} `yaml:"fieldRef"`
						} `yaml:"valueFrom"`
					} `yaml:"env"`
				} `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

func renderPolicyAdminChart(t *testing.T, values map[string]any) ([]renderedDoc, string, error) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatalf("helm is required for charttest: %v", err)
	}
	merged := map[string]any{
		"CPU_REQUEST":                        "350m",
		"CPU_LIMIT":                          "400m",
		"MEMORY_REQUEST":                     "256Mi",
		"MEMORY_LIMIT":                       "512Mi",
		"AUTHZ_POLICY_ADMIN_DATABASE_SECRET": "test-db-secret",
	}
	for k, v := range values {
		merged[k] = v
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		t.Fatalf("marshal values: %v", err)
	}
	valFile := filepath.Join(t.TempDir(), "values.json")
	if err := os.WriteFile(valFile, raw, 0o600); err != nil {
		t.Fatalf("write values file: %v", err)
	}
	cmd := exec.Command("helm", "template", "t", policyAdminChartDir, "-f", valFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, string(out), err
	}
	var docs []renderedDoc
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var d renderedDoc
		err := dec.Decode(&d)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode rendered YAML: %v\n%s", err, out)
		}
		if d.Kind != "" {
			docs = append(docs, d)
		}
	}
	return docs, string(out), nil
}

// Every environment rendered by deployment.yaml across M2M_AUTH_MODE values
// (with and without AUTHZ_TENANT_MANAGER_URL) must be accepted by readSettings.
func TestChart_RenderedEnvAcceptedByReadSettings(t *testing.T) {
	tmp := t.TempDir()
	idFile := filepath.Join(tmp, "username")
	secretFile := filepath.Join(tmp, "password")
	tokenFile := filepath.Join(tmp, "netcracker-token")
	for _, f := range []struct{ path, content string }{
		{idFile, "client-id"},
		{secretFile, "client-secret"},
		{tokenFile, "projected-k8s-token"},
	} {
		if err := os.WriteFile(f.path, []byte(f.content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name               string
		values             map[string]any
		tokenFile          string
		wantClientCreds    bool
		wantAPIServerProj  bool
		wantNetcrackerProj bool
		wantTMURL          string
		wantM2MMode        string
		wantTokenURL       string
		wantRenewBefore    string
		wantRenewDur       time.Duration
		wantServiceName    string
	}{
		{"tm_enabled_legacy", map[string]any{"M2M_AUTH_MODE": "legacy"}, filepath.Join(tmp, "absent"), true, true, false, "http://tenant-manager:8080", "legacy", "http://identity-provider:8080/auth/realms/cloud-common/protocol/openid-connect/token", "60", 60 * time.Second, "authz-policy-admin"},
		{"tm_enabled_legacy_custom_service_name", map[string]any{"SERVICE_NAME": "custom-pap", "M2M_AUTH_MODE": "legacy"}, filepath.Join(tmp, "absent"), true, true, false, "http://tenant-manager:8080", "legacy", "http://identity-provider:8080/auth/realms/cloud-common/protocol/openid-connect/token", "60", 60 * time.Second, "custom-pap"},
		{"tm_enabled_legacy_explicit_token_url_and_renew", map[string]any{"M2M_AUTH_MODE": "legacy", "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "https://auth.example.com/oauth2/token", "AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS": 120}, filepath.Join(tmp, "absent"), true, true, false, "http://tenant-manager:8080", "legacy", "https://auth.example.com/oauth2/token", "120", 120 * time.Second, "authz-policy-admin"},
		{"tm_enabled_legacy_renew_zero", map[string]any{"M2M_AUTH_MODE": "legacy", "AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS": 0}, filepath.Join(tmp, "absent"), true, true, false, "http://tenant-manager:8080", "legacy", "http://identity-provider:8080/auth/realms/cloud-common/protocol/openid-connect/token", "0", 0, "authz-policy-admin"},
		{"tm_null_preserves_default_legacy", map[string]any{"AUTHZ_TENANT_MANAGER_URL": nil}, filepath.Join(tmp, "absent"), true, true, false, "http://tenant-manager:8080", "legacy", "http://identity-provider:8080/auth/realms/cloud-common/protocol/openid-connect/token", "60", 60 * time.Second, "authz-policy-admin"},
		{"tm_enabled_legacy_single_slash_idp", map[string]any{"M2M_AUTH_MODE": "legacy", "IDENTITY_PROVIDER_URL": "https://idp.example/base/"}, filepath.Join(tmp, "absent"), true, true, false, "http://tenant-manager:8080", "legacy", "https://idp.example/base/auth/realms/cloud-common/protocol/openid-connect/token", "60", 60 * time.Second, "authz-policy-admin"},
		{"tm_enabled_legacy_double_slash_idp", map[string]any{"M2M_AUTH_MODE": "legacy", "IDENTITY_PROVIDER_URL": "https://idp.example/base//"}, filepath.Join(tmp, "absent"), true, true, false, "http://tenant-manager:8080", "legacy", "https://idp.example/base//auth/realms/cloud-common/protocol/openid-connect/token", "60", 60 * time.Second, "authz-policy-admin"},
		{"tm_enabled_legacy_escaped_ipv6_zone", map[string]any{"M2M_AUTH_MODE": "legacy", "AUTHZ_TENANT_MANAGER_URL": "http://[fe80::1%25eth%30]:8080"}, filepath.Join(tmp, "absent"), true, true, false, "http://[fe80::1%25eth%30]:8080", "legacy", "http://identity-provider:8080/auth/realms/cloud-common/protocol/openid-connect/token", "60", 60 * time.Second, "authz-policy-admin"},
		{"tm_enabled_hybrid_with_token", map[string]any{"M2M_AUTH_MODE": "hybrid"}, tokenFile, false, true, true, "http://tenant-manager:8080", "hybrid", "", "", 0, "authz-policy-admin"},
		{"tm_enabled_hybrid_no_apiserver_token", map[string]any{"M2M_AUTH_MODE": "hybrid", "AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED": false}, tokenFile, false, false, true, "http://tenant-manager:8080", "hybrid", "", "", 0, "authz-policy-admin"},
		{"tm_enabled_k8s", map[string]any{"M2M_AUTH_MODE": "k8s"}, tokenFile, false, true, true, "http://tenant-manager:8080", "k8s", "", "", 0, "authz-policy-admin"},
		{"tm_enabled_k8s_no_apiserver_token", map[string]any{"M2M_AUTH_MODE": "k8s", "AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED": false}, tokenFile, false, false, true, "http://tenant-manager:8080", "k8s", "", "", 0, "authz-policy-admin"},
		{"tm_disabled_legacy", map[string]any{"AUTHZ_TENANT_MANAGER_URL": "", "M2M_AUTH_MODE": "legacy"}, filepath.Join(tmp, "absent"), false, true, false, "", "", "", "", 0, "authz-policy-admin"},
		{"tm_disabled_legacy_no_apiserver_token", map[string]any{"AUTHZ_TENANT_MANAGER_URL": "", "M2M_AUTH_MODE": "legacy", "AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED": false}, filepath.Join(tmp, "absent"), false, false, false, "", "", "", "", 0, "authz-policy-admin"},
		{"tm_disabled_hybrid", map[string]any{"AUTHZ_TENANT_MANAGER_URL": "", "M2M_AUTH_MODE": "hybrid"}, filepath.Join(tmp, "absent"), false, true, false, "", "", "", "", 0, "authz-policy-admin"},
		{"tm_disabled_k8s", map[string]any{"AUTHZ_TENANT_MANAGER_URL": "", "M2M_AUTH_MODE": "k8s"}, filepath.Join(tmp, "absent"), false, true, false, "", "", "", "", 0, "authz-policy-admin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docs, rawOut, err := renderPolicyAdminChart(t, tc.values)
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, rawOut)
			}
			var env []string
			sawNamespaceFieldRef := false
			var (
				gotServiceAccountName  string
				hasClientCredsVol      bool
				clientCredsSecretName  string
				clientCredsDefaultMode *int
				clientCredsOptional    *bool
				hasClientCredsMount    bool
				clientCredsReadOnly    bool
				hasTokensVol           bool
				tokensDefaultMode      *int
				saTokenCount           int
				hasAPIServerProj       bool
				apiServerAudience      string
				apiServerExpiration    int64
				hasNetcrackerProj      bool
				netcrackerExpiration   int64
				hasTokensMount         bool
				tokensReadOnly         bool
				gotTMURL               string
				gotM2MMode             string
				hasM2MMode             bool
				gotClientIDFile        string
				hasClientIDFile        bool
				gotClientSecretFile    string
				hasClientSecretFile    bool
				gotTokenURL            string
				hasTokenURL            bool
				gotRenewBefore         string
				hasRenewBefore         bool
				emptyDirVols           = map[string]bool{}
				writableMounts         = map[string]struct {
					volName  string
					readOnly bool
				}{}
			)
			for _, doc := range docs {
				if doc.Kind != "Deployment" {
					continue
				}
				gotServiceAccountName = doc.Spec.Template.Spec.ServiceAccountName
				if len(doc.Spec.Template.Spec.Containers) != 1 {
					t.Fatalf("containers = %d, want 1", len(doc.Spec.Template.Spec.Containers))
				}
				for _, v := range doc.Spec.Template.Spec.Volumes {
					if v.EmptyDir != nil {
						emptyDirVols[v.Name] = true
					}
					if v.Name == "client-credentials" && v.Secret != nil {
						hasClientCredsVol = true
						clientCredsSecretName = v.Secret.SecretName
						clientCredsDefaultMode = v.Secret.DefaultMode
						clientCredsOptional = v.Secret.Optional
					}
					if v.Name == "projected-tokens" && v.Projected != nil {
						hasTokensVol = true
						tokensDefaultMode = v.Projected.DefaultMode
						for _, src := range v.Projected.Sources {
							if src.ServiceAccountToken == nil {
								continue
							}
							saTokenCount++
							if src.ServiceAccountToken.Path == "apiserver/token" {
								hasAPIServerProj = true
								apiServerAudience = src.ServiceAccountToken.Audience
								apiServerExpiration = src.ServiceAccountToken.ExpirationSeconds
							}
							if src.ServiceAccountToken.Path == "netcracker/token" &&
								src.ServiceAccountToken.Audience == "netcracker" {
								hasNetcrackerProj = true
								netcrackerExpiration = src.ServiceAccountToken.ExpirationSeconds
							}
						}
					}
				}
				for _, m := range doc.Spec.Template.Spec.Containers[0].VolumeMounts {
					if m.Name == "client-credentials" && m.MountPath == "/etc/secret" {
						hasClientCredsMount = true
						clientCredsReadOnly = m.ReadOnly
					}
					if m.Name == "projected-tokens" && m.MountPath == "/var/run/secrets/tokens" {
						hasTokensMount = true
						tokensReadOnly = m.ReadOnly
					}
					writableMounts[m.MountPath] = struct {
						volName  string
						readOnly bool
					}{volName: m.Name, readOnly: m.ReadOnly}
				}
				for _, e := range doc.Spec.Template.Spec.Containers[0].Env {
					if e.Name == "MICROSERVICE_NAMESPACE" {
						if e.ValueFrom == nil || e.ValueFrom.FieldRef == nil || e.ValueFrom.FieldRef.FieldPath != "metadata.namespace" {
							t.Fatalf("MICROSERVICE_NAMESPACE env entry does not use metadata.namespace fieldRef: %+v", e)
						}
						sawNamespaceFieldRef = true
						env = append(env, "MICROSERVICE_NAMESPACE=test-ns")
						continue
					}
					val := e.Value
					switch e.Name {
					case "AUTHZ_TENANT_MANAGER_URL":
						gotTMURL = e.Value
					case "M2M_AUTH_MODE":
						gotM2MMode = e.Value
						hasM2MMode = true
					case "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL":
						gotTokenURL = e.Value
						hasTokenURL = true
					case "AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS":
						gotRenewBefore = e.Value
						hasRenewBefore = true
					case "AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE":
						gotClientIDFile = e.Value
						hasClientIDFile = true
						val = idFile
					case "AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE":
						gotClientSecretFile = e.Value
						hasClientSecretFile = true
						val = secretFile
					}
					env = append(env, e.Name+"="+val)
				}
			}
			if !sawNamespaceFieldRef {
				t.Fatal("Deployment did not render MICROSERVICE_NAMESPACE with fieldRef metadata.namespace")
			}
			if gotServiceAccountName != tc.wantServiceName {
				t.Errorf("Deployment serviceAccountName = %q, want %q", gotServiceAccountName, tc.wantServiceName)
			}
			if gotTMURL != tc.wantTMURL {
				t.Errorf("AUTHZ_TENANT_MANAGER_URL = %q, want %q", gotTMURL, tc.wantTMURL)
			}
			if tc.wantM2MMode != "" {
				if !hasM2MMode || gotM2MMode != tc.wantM2MMode {
					t.Errorf("M2M_AUTH_MODE present=%v value=%q, want true/%q", hasM2MMode, gotM2MMode, tc.wantM2MMode)
				}
			} else if hasM2MMode {
				t.Errorf("M2M_AUTH_MODE rendered (%q) when tenant-manager disabled, want absent", gotM2MMode)
			}
			if hasClientCredsVol != tc.wantClientCreds || hasClientCredsMount != tc.wantClientCreds {
				t.Errorf("client-credentials vol=%v mount=%v, want %v", hasClientCredsVol, hasClientCredsMount, tc.wantClientCreds)
			}
			if tc.wantClientCreds {
				wantSecretName := tc.wantServiceName + "-client-credentials"
				if clientCredsSecretName != wantSecretName {
					t.Errorf("client-credentials secretName = %q, want %q", clientCredsSecretName, wantSecretName)
				}
				if clientCredsDefaultMode == nil || *clientCredsDefaultMode != 292 {
					t.Errorf("client-credentials defaultMode = %v, want 292", clientCredsDefaultMode)
				}
				if clientCredsOptional != nil && *clientCredsOptional {
					t.Errorf("client-credentials optional = true, want required (nil or false)")
				}
				if !clientCredsReadOnly {
					t.Errorf("client-credentials mount readOnly = false, want true")
				}
				if !hasClientIDFile || gotClientIDFile != "/etc/secret/username" {
					t.Errorf("AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE present=%v value=%q, want true/\"/etc/secret/username\"", hasClientIDFile, gotClientIDFile)
				}
				if !hasClientSecretFile || gotClientSecretFile != "/etc/secret/password" {
					t.Errorf("AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE present=%v value=%q, want true/\"/etc/secret/password\"", hasClientSecretFile, gotClientSecretFile)
				}
				if !hasTokenURL || gotTokenURL != tc.wantTokenURL {
					t.Errorf("AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL present=%v value=%q, want true/%q", hasTokenURL, gotTokenURL, tc.wantTokenURL)
				}
				if !hasRenewBefore || gotRenewBefore != tc.wantRenewBefore {
					t.Errorf("AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS present=%v value=%q, want true/%q", hasRenewBefore, gotRenewBefore, tc.wantRenewBefore)
				}
			} else if hasClientIDFile || hasClientSecretFile || hasTokenURL || hasRenewBefore {
				t.Errorf("legacy-only client-credentials env vars rendered when client-credentials disabled: id=%v(%q) secret=%v(%q) url=%v(%q) renew=%v(%q)",
					hasClientIDFile, gotClientIDFile, hasClientSecretFile, gotClientSecretFile, hasTokenURL, gotTokenURL, hasRenewBefore, gotRenewBefore)
			}
			if hasNetcrackerProj != tc.wantNetcrackerProj {
				t.Errorf("projected netcracker/token (audience=netcracker) = %v, want %v", hasNetcrackerProj, tc.wantNetcrackerProj)
			}
			if tc.wantNetcrackerProj && netcrackerExpiration != 1200 {
				t.Errorf("projected netcracker/token expirationSeconds = %d, want 1200", netcrackerExpiration)
			}
			if hasAPIServerProj != tc.wantAPIServerProj {
				t.Errorf("projected apiserver/token = %v, want %v", hasAPIServerProj, tc.wantAPIServerProj)
			}
			if tc.wantAPIServerProj {
				if apiServerAudience != "" {
					t.Errorf("projected apiserver/token audience = %q, want empty (default API-server audience)", apiServerAudience)
				}
				if apiServerExpiration != 1200 {
					t.Errorf("projected apiserver/token expirationSeconds = %d, want 1200", apiServerExpiration)
				}
			}
			wantSATokens := 0
			if tc.wantAPIServerProj {
				wantSATokens++
			}
			if tc.wantNetcrackerProj {
				wantSATokens++
			}
			if saTokenCount != wantSATokens {
				t.Errorf("projected-tokens serviceAccountToken count = %d, want %d", saTokenCount, wantSATokens)
			}
			wantProjectedTokens := tc.wantAPIServerProj || tc.wantNetcrackerProj
			if wantProjectedTokens {
				if !hasTokensVol || !hasTokensMount || !tokensReadOnly {
					t.Errorf("projected-tokens vol=%v mount=%v readOnly=%v, want true/true/true", hasTokensVol, hasTokensMount, tokensReadOnly)
				}
				if tokensDefaultMode == nil || *tokensDefaultMode != 292 {
					t.Errorf("projected-tokens defaultMode = %v, want 292", tokensDefaultMode)
				}
			} else if hasTokensVol || hasTokensMount {
				t.Errorf("projected-tokens vol=%v mount=%v when neither token is enabled, want false/false", hasTokensVol, hasTokensMount)
			}
			for _, wpath := range []string{"/tmp", "/etc/env", "/app/nss", "/app/ncdiag", "/etc/ssl/certs", "/usr/local/share/ca-certificates"} {
				wm, ok := writableMounts[wpath]
				if !ok {
					t.Errorf("missing exact volumeMount for %s", wpath)
					continue
				}
				if wm.readOnly {
					t.Errorf("volumeMount %s readOnly = true, want false", wpath)
				}
				if !emptyDirVols[wm.volName] {
					t.Errorf("volumeMount %s references volume %q which is not emptyDir", wpath, wm.volName)
				}
			}
			parsed, err := readSettingsWithTokenFile(env, tc.tokenFile)
			if err != nil {
				t.Errorf("readSettingsWithTokenFile() rejected chart-rendered env: %v\nenv: %v", err, env)
			} else if tc.wantClientCreds {
				if parsed.m2m.TokenURL != tc.wantTokenURL {
					t.Errorf("parsed m2m.TokenURL = %q, want %q", parsed.m2m.TokenURL, tc.wantTokenURL)
				}
				if parsed.m2m.RenewBefore != tc.wantRenewDur {
					t.Errorf("parsed m2m.RenewBefore = %v, want %v", parsed.m2m.RenewBefore, tc.wantRenewDur)
				}
			}
		})
	}
}

// Rendered providers.json from templates/providers-configmap.yaml must parse and
// validate cleanly through keys.ReadDir across defaults and overrides, while
// ADR-0105 R5 / ADR-0104 R28 external-host Kubernetes JWKS renders and fails
// startup validation, and invalid provider overrides fail helm template early.
func TestChart_ProvidersConfigMapMatchesKeysReadDir(t *testing.T) {
	extractProviders := func(t *testing.T, docs []renderedDoc, wantCMName string) (string, string) {
		t.Helper()
		var providersJSON string
		var providersCMName string
		var apiServerVolName, apiServerRelPath string
		var mountedAPIServerPath string
		var providersVolCMName, topologyVolCMName string
		var topologyOptional bool
		var providersMountOK, topologyMountOK bool
		for _, d := range docs {
			if d.Kind == "ConfigMap" {
				if v, ok := d.Data["providers.json"]; ok {
					providersJSON = v
					if name, ok := d.Metadata["name"].(string); ok {
						providersCMName = name
					}
				}
			}
			if d.Kind == "Deployment" {
				for _, vol := range d.Spec.Template.Spec.Volumes {
					if vol.Name == "providers" && vol.ConfigMap != nil {
						providersVolCMName = vol.ConfigMap.Name
					}
					if vol.Name == "topology" && vol.ConfigMap != nil {
						topologyVolCMName = vol.ConfigMap.Name
						topologyOptional = vol.ConfigMap.Optional != nil && *vol.ConfigMap.Optional
					}
					if vol.Projected == nil {
						continue
					}
					for _, src := range vol.Projected.Sources {
						if src.ServiceAccountToken != nil && src.ServiceAccountToken.Path == "apiserver/token" {
							apiServerVolName = vol.Name
							apiServerRelPath = src.ServiceAccountToken.Path
						}
					}
				}
				if len(d.Spec.Template.Spec.Containers) == 1 {
					for _, vm := range d.Spec.Template.Spec.Containers[0].VolumeMounts {
						if vm.Name == "providers" && vm.MountPath == "/etc/authz/providers" && vm.ReadOnly {
							providersMountOK = true
						}
						if vm.Name == "topology" && vm.MountPath == "/etc/topology" && vm.ReadOnly {
							topologyMountOK = true
						}
						if apiServerVolName != "" && vm.Name == apiServerVolName {
							if !vm.ReadOnly {
								t.Errorf("volumeMount %q at %q has readOnly=false, want true", vm.Name, vm.MountPath)
							}
							mountedAPIServerPath = path.Join(vm.MountPath, apiServerRelPath)
						}
					}
				}
			}
		}
		if providersJSON == "" || providersCMName == "" {
			t.Fatal("providers.json ConfigMap not found in render")
		}
		if providersCMName != wantCMName {
			t.Errorf("providers ConfigMap metadata.name = %q, want %q", providersCMName, wantCMName)
		}
		if providersVolCMName != wantCMName || !providersMountOK {
			t.Errorf("providers volume configMap=%q (want %q), readOnly mount at /etc/authz/providers=%v",
				providersVolCMName, wantCMName, providersMountOK)
		}
		if topologyVolCMName != "topology" || !topologyOptional || !topologyMountOK {
			t.Errorf("topology volume configMap=%q optional=%v readOnly mount at /etc/topology=%v, want topology/true/true",
				topologyVolCMName, topologyOptional, topologyMountOK)
		}
		return providersJSON, mountedAPIServerPath
	}

	writeAndReadProviders := func(t *testing.T, content string) (keys.Config, error) {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "providers.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return keys.ReadDir(dir)
	}

	for _, tc := range []struct {
		name               string
		values             map[string]any
		wantAPIServerMount bool
		wantTokenFile      bool
		wantReadiness      []string
		wantIdpIssuer      string
		wantIdpJWKS        string
		wantK8sIssuer      string
		wantK8sJWKS        string
	}{
		{
			name:               "defaults",
			values:             map[string]any{},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://kubernetes.default.svc.cluster.local",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "idp_issuer_override_only",
			values: map[string]any{
				"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE": "custom+idp://idp.example/realms/{realm}",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "custom+idp://idp.example/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://kubernetes.default.svc.cluster.local",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "idp_jwks_override_only",
			values: map[string]any{
				"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI": "https://idp.internal:8443/auth/realms/{realm}/certs",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "https://idp.internal:8443/auth/realms/{realm}/certs",
			wantK8sIssuer:      "https://kubernetes.default.svc.cluster.local",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "k8s_issuer_override_only",
			values: map[string]any{
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://oidc.eks.example/id/1234",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://oidc.eks.example/id/1234",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "k8s_jwks_override_only",
			values: map[string]any{
				"AUTHZ_PROVIDERS_KUBERNETES_JWKS_URI":      "https://oidc.eks.example/id/1234/keys",
				"AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED": false,
			},
			wantAPIServerMount: false,
			wantTokenFile:      false,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://kubernetes.default.svc.cluster.local",
			wantK8sJWKS:        "https://oidc.eks.example/id/1234/keys",
		},
		{
			name: "non_http_issuer_template_and_independent_jwks_override",
			values: map[string]any{
				"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE":  "custom+idp://idp.example/realms/{realm}",
				"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI":         "https://idp.internal:8443/auth/realms/{realm}/certs",
				"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_READINESS_REALMS": []string{},
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{},
			wantIdpIssuer:      "custom+idp://idp.example/realms/{realm}",
			wantIdpJWKS:        "https://idp.internal:8443/auth/realms/{realm}/certs",
			wantK8sIssuer:      "https://kubernetes.default.svc.cluster.local",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "kubernetes_overrides_and_token_disabled",
			values: map[string]any{
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER":        "https://oidc.eks.example/id/1234",
				"AUTHZ_PROVIDERS_KUBERNETES_JWKS_URI":      "https://oidc.eks.example/id/1234/keys",
				"AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED": false,
			},
			wantAPIServerMount: false,
			wantTokenFile:      false,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://oidc.eks.example/id/1234",
			wantK8sJWKS:        "https://oidc.eks.example/id/1234/keys",
		},
		{
			name: "valid_http_and_provider_edge_urls",
			values: map[string]any{
				"AUTHZ_TENANT_MANAGER_URL":          "http://[::1]:8080/api%20v1",
				"IDENTITY_PROVIDER_URL":             "https://idp.example:65535",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://u:p@[::1]:8443/realm?q=%ZZ",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "https://idp.example:65535/auth/realms/{realm}",
			wantIdpJWKS:        "https://idp.example:65535/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://u:p@[::1]:8443/realm?q=%ZZ",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "whitespace_only_tenant_manager_disables_translation",
			values: map[string]any{
				"AUTHZ_TENANT_MANAGER_URL": "   ",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://kubernetes.default.svc.cluster.local",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "non_overlapping_percent_encoded_slash_realm",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/a%2Fb",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "https://idp.example/auth/realms/{realm}",
			wantIdpJWKS:        "https://idp.example/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://idp.example/auth/realms/a%2Fb",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "non_overlapping_percent_encoded_dot_and_controls",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/%2e",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "https://idp.example/auth/realms/{realm}",
			wantIdpJWKS:        "https://idp.example/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://idp.example/auth/realms/%2e",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "non_overlapping_percent_encoded_c1_control",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/a%C2%80b",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "https://idp.example/auth/realms/{realm}",
			wantIdpJWKS:        "https://idp.example/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://idp.example/auth/realms/a%C2%80b",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "valid_provider_empty_port",
			values: map[string]any{
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp:/realm",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://idp:/realm",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "valid_ipv6_mapped_full_and_zoned",
			values: map[string]any{
				"AUTHZ_TENANT_MANAGER_URL":          "http://[::ffff:192.0.2.128]:8080",
				"IDENTITY_PROVIDER_URL":             "https://[2001:db8:0:0:0:0:2:1]:8443",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://[fe80::1%25eth0]:8443/realm",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "https://[2001:db8:0:0:0:0:2:1]:8443/auth/realms/{realm}",
			wantIdpJWKS:        "https://[2001:db8:0:0:0:0:2:1]:8443/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://[fe80::1%25eth0]:8443/realm",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "valid_host_percent25_and_utf8_escape",
			values: map[string]any{
				"AUTHZ_TENANT_MANAGER_URL":          "http://tm%C3%A9:8080",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp%25x/realm",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://idp%25x/realm",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "non_overlapping_percent_encoded_c0_control_and_invalid_utf8",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/a%00b",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "https://idp.example/auth/realms/{realm}",
			wantIdpJWKS:        "https://idp.example/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://idp.example/auth/realms/a%00b",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "non_overlapping_percent_encoded_invalid_utf8",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/a%FFb",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "https://idp.example/auth/realms/{realm}",
			wantIdpJWKS:        "https://idp.example/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://idp.example/auth/realms/a%FFb",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "custom_service_name_mounts_providers_configmap",
			values: map[string]any{
				"SERVICE_NAME": "custom-pap",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://kubernetes.default.svc.cluster.local",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "single_trailing_slash_idp_absorbed",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL": "https://idp.example/base/",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "https://idp.example/base/auth/realms/{realm}",
			wantIdpJWKS:        "https://idp.example/base/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://kubernetes.default.svc.cluster.local",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "double_trailing_slash_idp_strips_only_one",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL": "https://idp.example/base//",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "https://idp.example/base//auth/realms/{realm}",
			wantIdpJWKS:        "https://idp.example/base//auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://kubernetes.default.svc.cluster.local",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "k8s_issuer_escaped_ipv6_zone_digit",
			values: map[string]any{
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://[fe80::1%25eth%30]:8443/realm",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://[fe80::1%25eth%30]:8443/realm",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "k8s_issuer_escaped_ipv6_zone_percent",
			values: map[string]any{
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://[fe80::1%25a%25b]:8443/realm",
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://[fe80::1%25a%25b]:8443/realm",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "kubernetes_token_enabled_null_preserves_default_true",
			values: map[string]any{
				"AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED": nil,
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "http://identity-provider:8080/auth/realms/{realm}",
			wantIdpJWKS:        "http://identity-provider:8080/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://kubernetes.default.svc.cluster.local",
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
		{
			name: "non_overlapping_256_decoded_bytes",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/" + strings.Repeat("%61", 256),
			},
			wantAPIServerMount: true,
			wantTokenFile:      true,
			wantReadiness:      []string{"cloud-common"},
			wantIdpIssuer:      "https://idp.example/auth/realms/{realm}",
			wantIdpJWKS:        "https://idp.example/auth/realms/{realm}/protocol/openid-connect/certs",
			wantK8sIssuer:      "https://idp.example/auth/realms/" + strings.Repeat("%61", 256),
			wantK8sJWKS:        "https://kubernetes.default.svc/openid/v1/jwks",
		},
	} {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			docs, out, err := renderPolicyAdminChart(t, tc.values)
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, out)
			}
			wantCMName := "authz-policy-admin-providers"
			if svc, ok := tc.values["SERVICE_NAME"].(string); ok && svc != "" {
				wantCMName = svc + "-providers"
			}
			rawJSON, mountedTokenPath := extractProviders(t, docs, wantCMName)
			if (mountedTokenPath != "") != tc.wantAPIServerMount {
				t.Errorf("mounted apiserver/token path = %q (present=%v), want present=%v",
					mountedTokenPath, mountedTokenPath != "", tc.wantAPIServerMount)
			}
			cfg, err := writeAndReadProviders(t, rawJSON)
			if err != nil {
				t.Fatalf("keys.ReadDir() rejected chart providers.json: %v\n%s", err, rawJSON)
			}
			if len(cfg.Providers) != 2 {
				t.Fatalf("providers count = %d, want 2", len(cfg.Providers))
			}
			for _, p := range cfg.Providers {
				if p.ID == keys.KubernetesID {
					gotToken := p.JWKSBearerTokenFile != ""
					if gotToken != tc.wantTokenFile {
						t.Errorf("kubernetes jwksBearerTokenFile present = %v, want %v", gotToken, tc.wantTokenFile)
					}
					if tc.wantTokenFile && p.JWKSBearerTokenFile != mountedTokenPath {
						t.Errorf("kubernetes jwksBearerTokenFile = %q, want mounted path %q", p.JWKSBearerTokenFile, mountedTokenPath)
					}
					if p.Issuer != tc.wantK8sIssuer {
						t.Errorf("kubernetes issuer = %q, want %q", p.Issuer, tc.wantK8sIssuer)
					}
					if p.JWKSURI != tc.wantK8sJWKS {
						t.Errorf("kubernetes jwksUri = %q, want %q", p.JWKSURI, tc.wantK8sJWKS)
					}
				}
				if p.ID == keys.IdentityProviderID {
					if !slices.Equal(p.ReadinessRealms, tc.wantReadiness) {
						t.Errorf("identity-provider readinessRealms = %q, want %q", p.ReadinessRealms, tc.wantReadiness)
					}
					if p.IssuerTemplate != tc.wantIdpIssuer {
						t.Errorf("identity-provider issuerTemplate = %q, want %q", p.IssuerTemplate, tc.wantIdpIssuer)
					}
					if p.JWKSURI != tc.wantIdpJWKS {
						t.Errorf("identity-provider jwksUri = %q, want %q", p.JWKSURI, tc.wantIdpJWKS)
					}
				}
			}
		})
	}

	// checksum/providers hashes providers.json only, so deployment metadata
	// changes (DEPLOYMENT_SESSION_ID, MANAGED_BY) never trigger a rollout while
	// provider value changes do.
	t.Run("checksum_providers_invariant_under_metadata_changes", func(t *testing.T) {
		checksumOf := func(vals map[string]any) string {
			t.Helper()
			docs, out, err := renderPolicyAdminChart(t, vals)
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, out)
			}
			for _, d := range docs {
				if d.Kind == "Deployment" {
					sum := d.Spec.Template.Metadata.Annotations["checksum/providers"]
					if sum == "" {
						t.Fatalf("Deployment missing checksum/providers annotation")
					}
					return sum
				}
			}
			t.Fatal("Deployment not found in render")
			return ""
		}
		sumA := checksumOf(map[string]any{"DEPLOYMENT_SESSION_ID": "sess-1", "MANAGED_BY": "deployer-1"})
		sumB := checksumOf(map[string]any{"DEPLOYMENT_SESSION_ID": "sess-2", "MANAGED_BY": "deployer-2"})
		sumC := checksumOf(map[string]any{"DEPLOYMENT_SESSION_ID": "sess-1", "MANAGED_BY": "deployer-1", "AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://other.cluster.local"})
		if sumA != sumB {
			t.Errorf("checksum/providers changed on metadata-only edit: %q != %q", sumA, sumB)
		}
		if sumA == sumC {
			t.Errorf("checksum/providers unchanged after provider edit: both %q", sumA)
		}
	})

	// ADR-0105 R5 / ADR-0104 R28: external https kubernetes jwksUri renders
	// cleanly with token enabled, then keys.ReadDir rejects it at startup.
	t.Run("external_k8s_jwks_renders_and_rejected_by_keys_ReadDir", func(t *testing.T) {
		docs, out, err := renderPolicyAdminChart(t, map[string]any{
			"AUTHZ_PROVIDERS_KUBERNETES_JWKS_URI":      "https://external.example.com/openid/v1/jwks",
			"AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED": true,
		})
		if err != nil {
			t.Fatalf("helm template refused external https k8s jwksUri (violates ADR-0105 R5): %v\n%s", err, out)
		}
		rawJSON, _ := extractProviders(t, docs, "authz-policy-admin-providers")
		_, err = writeAndReadProviders(t, rawJSON)
		if err == nil || !strings.Contains(err.Error(), "outside the cluster") {
			t.Errorf("keys.ReadDir() = %v, want ADR-0104 R28 outside-the-cluster error", err)
		}
	})

	// Unused malformed AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL renders cleanly in
	// hybrid, k8s, and disabled-translation modes, and fails only in legacy
	// mode with AUTHZ_TENANT_MANAGER_URL non-empty (ADR-0096 R20).
	for _, tc := range []struct {
		name   string
		values map[string]any
	}{
		{"hybrid", map[string]any{"M2M_AUTH_MODE": "hybrid", "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "not-a-url"}},
		{"k8s", map[string]any{"M2M_AUTH_MODE": "k8s", "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "not-a-url"}},
		{"tm_disabled_legacy", map[string]any{"AUTHZ_TENANT_MANAGER_URL": "", "M2M_AUTH_MODE": "legacy", "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "not-a-url"}},
	} {
		t.Run("unused_token_url_accepted/"+tc.name, func(t *testing.T) {
			if _, out, err := renderPolicyAdminChart(t, tc.values); err != nil {
				t.Errorf("helm template refused unused AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL in %s: %v\n%s", tc.name, err, out)
			}
		})
	}

	// Negative render checks.
	for _, tc := range []struct {
		name   string
		values map[string]any
		want   string
	}{
		{
			name:   "legacy_malformed_token_url",
			values: map[string]any{"M2M_AUTH_MODE": "legacy", "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "ftp://idp/token"},
			want:   "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL",
		},
		{
			name:   "idp_template_missing_realm",
			values: map[string]any{"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE": "http://idp/auth/realms/static"},
			want:   "AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE",
		},
		{
			name:   "idp_template_non_segment_realm",
			values: map[string]any{"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE": "http://idp/auth/realms/pre-{realm}"},
			want:   "AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE",
		},
		{
			name:   "idp_template_duplicate_realm",
			values: map[string]any{"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE": "http://idp/{realm}/realms/{realm}"},
			want:   "AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE",
		},
		{
			name:   "idp_template_fragment",
			values: map[string]any{"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE": "http://idp/realms/{realm}#frag"},
			want:   "AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE",
		},
		{
			name:   "idp_jwks_non_http_scheme",
			values: map[string]any{"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI": "ftp://idp/realms/{realm}/certs"},
			want:   "AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI",
		},
		{
			name:   "k8s_jwks_non_https",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_JWKS_URI": "http://kubernetes.default.svc/openid/v1/jwks"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_JWKS_URI",
		},
		{
			name: "overlapping_effective_issuers",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/k8s",
			},
			want: "overlaps",
		},
		{
			name:   "cyrillic_default_tenant_with_tm_enabled",
			values: map[string]any{"AUTHZ_DEFAULT_TENANT": "\u0442\u0435\u043d\u0430\u043d\u0442"},
			want:   "AUTHZ_DEFAULT_TENANT",
		},
		{
			name:   "tm_url_surrounding_whitespace",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": " http://tenant-manager:8080 "},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_leading_zero_octal_port",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://tenant-manager:0777"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_non_rfc3986_ascii",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://tenant-manager:8080/<x>"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_invalid_percent_escape",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://tenant-manager:8080/a%ZZb"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_host_with_brackets",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://a[b]:8080"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_host_with_closing_bracket",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://a]b:8080"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_nested_ipv6_bracket",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://[[::1]:8080"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_invalid_ipv6_zone_escape",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://[::1%20]:8080"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_trailing_bracket_after_port",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://[::1]:8080]"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_bracketed_ipv4",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://[127.0.0.1]:8080"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_triple_colon_ipv6",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://[:::]:8080"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_double_compressed_ipv6",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://[1:2::3::4]:8080"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_out_of_range_ipv4_mapped",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://[::ffff:999.0.0.1]:8080"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_ascii_percent_escape_in_host_space",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://a%20b:8080"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "tm_url_ascii_percent_escape_in_host_letter",
			values: map[string]any{"AUTHZ_TENANT_MANAGER_URL": "http://a%41b:8080"},
			want:   "AUTHZ_TENANT_MANAGER_URL",
		},
		{
			name:   "k8s_issuer_empty_ipv6_zone",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://[fe80::1%25]:8443/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_forbidden_ipv6_zone_slash_escape",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://[fe80::1%25a%2Fb]:8443/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_forbidden_ipv6_zone_non_ascii_escape",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://[fe80::1%25a%C3%A9b]:8443/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_bracketed_ipv4",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://[127.0.0.1]/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_triple_colon_ipv6",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://[:::]/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_ascii_percent_escape_in_host",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp%41/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_non_numeric_port",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp:bad/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_duplicate_port",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp:80:90/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_unclosed_ipv6",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://[::1/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_empty_ipv6",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://[]/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_invalid_host_rune",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://a^b/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_invalid_userinfo_caret",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://u^v@idp/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_invalid_userinfo_angle",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://u<v@idp/realm"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name:   "k8s_issuer_invalid_percent_escape",
			values: map[string]any{"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp/a%ZZb"},
			want:   "AUTHZ_PROVIDERS_KUBERNETES_ISSUER",
		},
		{
			name: "overlapping_percent_encoded_86_bytes",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/" + strings.Repeat("%61", 86),
			},
			want: "overlaps",
		},
		{
			name: "overlapping_percent_encoded_255_bytes",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/" + strings.Repeat("%61", 255),
			},
			want: "overlaps",
		},
		{
			name: "overlapping_percent_encoded_utf8",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/a%C3%A9b",
			},
			want: "overlaps",
		},
		{
			name: "overlapping_percent_encoded_cyrillic_d0_range",
			values: map[string]any{
				"IDENTITY_PROVIDER_URL":             "https://idp.example",
				"AUTHZ_PROVIDERS_KUBERNETES_ISSUER": "https://idp.example/auth/realms/%D0%B0",
			},
			want: "overlaps",
		},
	} {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			_, out, err := renderPolicyAdminChart(t, tc.values)
			if err == nil {
				t.Fatalf("helm template unexpectedly succeeded for %s", tc.name)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("helm template error = %q, want substring %q", out, tc.want)
			}
		})
	}
}

// ServiceAccount and Deployment must always deploy into the Helm release
// namespace (omitting metadata.namespace) even when NAMESPACE is overridden,
// and derive ServiceAccount.metadata.name and Deployment.serviceAccountName
// from SERVICE_NAME so serviceAccountName never points across namespaces or to
// a hardcoded name.
func TestChart_ServiceAccountMatchesDeploymentNamespace(t *testing.T) {
	for _, tc := range []struct {
		name        string
		values      map[string]any
		wantSvcName string
	}{
		{"default_ns_default_svc", map[string]any{"NAMESPACE": ""}, "authz-policy-admin"},
		{"override_ns_default_svc", map[string]any{"NAMESPACE": "green"}, "authz-policy-admin"},
		{"override_ns_custom_svc", map[string]any{"NAMESPACE": "green", "SERVICE_NAME": "custom-pap"}, "custom-pap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docs, out, err := renderPolicyAdminChart(t, tc.values)
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, out)
			}
			var sawSA, sawDep bool
			var saName, depSAName string
			for _, d := range docs {
				if d.Kind != "ServiceAccount" && d.Kind != "Deployment" {
					continue
				}
				if d.Kind == "ServiceAccount" {
					sawSA = true
					saName, _ = d.Metadata["name"].(string)
				}
				if d.Kind == "Deployment" {
					sawDep = true
					depSAName = d.Spec.Template.Spec.ServiceAccountName
				}
				if rawNS, ok := d.Metadata["namespace"]; ok && rawNS != "" {
					t.Errorf("%s metadata.namespace = %v, want omitted so it inherits release namespace", d.Kind, rawNS)
				}
			}
			if !sawSA || !sawDep {
				t.Fatalf("rendered docs missing ServiceAccount (%v) or Deployment (%v)", sawSA, sawDep)
			}
			if saName != tc.wantSvcName {
				t.Errorf("ServiceAccount metadata.name = %q, want %q", saName, tc.wantSvcName)
			}
			if depSAName != tc.wantSvcName {
				t.Errorf("Deployment serviceAccountName = %q, want %q", depSAName, tc.wantSvcName)
			}
		})
	}
}

// Verifies that when AUTHZ_TENANT_MANAGER_URL is empty (verbatim mode),
// authz-policy-admin.validateValues enforces tenant.NewDefault's 128 UTF-8 byte
// limit and control-character ban rather than JSON Schema's rune-count limit.
func TestChart_DefaultTenantVerbatimUTF8ByteLimit(t *testing.T) {
	t.Run("64_two_byte_runes_128_bytes_accepted", func(t *testing.T) {
		val := strings.Repeat("\u00e9", 64)
		docs, out, err := renderPolicyAdminChart(t, map[string]any{
			"AUTHZ_TENANT_MANAGER_URL": "",
			"AUTHZ_DEFAULT_TENANT":     val,
		})
		if err != nil {
			t.Fatalf("helm template failed for 128-byte UTF-8 default tenant: %v\n%s", err, out)
		}
		var env []string
		for _, d := range docs {
			if d.Kind != "Deployment" {
				continue
			}
			for _, e := range d.Spec.Template.Spec.Containers[0].Env {
				if e.Name == "MICROSERVICE_NAMESPACE" {
					env = append(env, "MICROSERVICE_NAMESPACE=test-ns")
					continue
				}
				env = append(env, e.Name+"="+e.Value)
			}
		}
		parsed, err := readSettingsWithTokenFile(env, filepath.Join(t.TempDir(), "absent"))
		if err != nil {
			t.Fatalf("readSettingsWithTokenFile rejected 128-byte UTF-8 default tenant: %v", err)
		}
		dt, err := tenant.NewDefault(tenant.Config{
			Name:       parsed.defaultTenantName,
			ManagerURL: parsed.managerURL,
		})
		if err != nil {
			t.Fatalf("tenant.NewDefault rejected 128-byte UTF-8 default tenant: %v", err)
		}
		if dt.ID() != val {
			t.Errorf("default tenant ID = %q (len %d), want len 128", dt.ID(), len(dt.ID()))
		}
	})
	t.Run("65_two_byte_runes_130_bytes_rejected", func(t *testing.T) {
		val := strings.Repeat("\u00e9", 65)
		_, out, err := renderPolicyAdminChart(t, map[string]any{
			"AUTHZ_TENANT_MANAGER_URL": "",
			"AUTHZ_DEFAULT_TENANT":     val,
		})
		if err == nil {
			t.Fatal("helm template unexpectedly accepted 130-byte UTF-8 AUTHZ_DEFAULT_TENANT")
		}
		if !strings.Contains(out, "AUTHZ_DEFAULT_TENANT") {
			t.Errorf("helm template error = %q, want substring %q", out, "AUTHZ_DEFAULT_TENANT")
		}
	})
	t.Run("control_char_in_verbatim_mode_rejected", func(t *testing.T) {
		_, out, err := renderPolicyAdminChart(t, map[string]any{
			"AUTHZ_TENANT_MANAGER_URL": "",
			"AUTHZ_DEFAULT_TENANT":     "acme\x07",
		})
		if err == nil {
			t.Fatal("helm template unexpectedly accepted control character in AUTHZ_DEFAULT_TENANT")
		}
		if !strings.Contains(out, "AUTHZ_DEFAULT_TENANT") {
			t.Errorf("helm template error = %q, want substring %q", out, "AUTHZ_DEFAULT_TENANT")
		}
	})
}

// Verifies the structured ca-certificates projected volume, its read-only
// /tmp/cert mount, required (non-optional) SSL_SECRET ordering before
// kube-root-ca.crt, and ca.crt item mapping across both platforms.
func TestChart_CACertificatesProjectedVolumeOrder(t *testing.T) {
	for _, plat := range []string{"KUBERNETES", "OPENSHIFT"} {
		for _, sslSecret := range []string{"", "defaultsslcertificate"} {
			name := plat + "_ssl_" + sslSecret
			if sslSecret == "" {
				name = plat + "_no_ssl_secret"
			}
			t.Run(name, func(t *testing.T) {
				vals := map[string]any{"PAAS_PLATFORM": plat}
				if sslSecret != "" {
					vals["SSL_SECRET"] = sslSecret
				}
				docs, out, err := renderPolicyAdminChart(t, vals)
				if err != nil {
					t.Fatalf("helm template failed: %v\n%s", err, out)
				}
				var sawDep bool
				for _, d := range docs {
					if d.Kind != "Deployment" {
						continue
					}
					sawDep = true
					var mountOK bool
					for _, vm := range d.Spec.Template.Spec.Containers[0].VolumeMounts {
						if vm.MountPath == "/tmp/cert" {
							if vm.Name != "ca-certificates" || !vm.ReadOnly {
								t.Errorf("/tmp/cert mount = %+v, want name=ca-certificates readOnly=true", vm)
							}
							mountOK = true
						}
					}
					if !mountOK {
						t.Fatal("missing /tmp/cert volumeMount on container 0")
					}
					var foundVol bool
					for _, vol := range d.Spec.Template.Spec.Volumes {
						if vol.Name != "ca-certificates" {
							continue
						}
						foundVol = true
						if vol.Projected == nil {
							t.Fatal("ca-certificates volume is not projected")
						}
						if vol.Projected.DefaultMode == nil || *vol.Projected.DefaultMode != 292 {
							t.Errorf("ca-certificates defaultMode = %v, want 292", vol.Projected.DefaultMode)
						}
						sources := vol.Projected.Sources
						if sslSecret != "" {
							if len(sources) != 2 {
								t.Fatalf("ca-certificates sources len = %d, want 2", len(sources))
							}
							if sources[0].Secret == nil || sources[0].Secret.Name != sslSecret {
								t.Errorf("sources[0] = %+v, want secret %q", sources[0], sslSecret)
							} else if sources[0].Secret.Optional != nil && *sources[0].Secret.Optional {
								t.Errorf("SSL_SECRET source has optional=true, want required (nil or false)")
							}
							cm := sources[1].ConfigMap
							if cm == nil || cm.Name != "kube-root-ca.crt" || len(cm.Items) != 1 || cm.Items[0].Key != "ca.crt" || cm.Items[0].Path != "kube-root-ca.crt" {
								t.Errorf("sources[1] = %+v, want configMap kube-root-ca.crt with item ca.crt->kube-root-ca.crt", sources[1])
							} else if cm.Optional != nil && *cm.Optional {
								t.Errorf("kube-root-ca.crt source has optional=true, want required (nil or false)")
							}
						} else {
							if len(sources) != 1 {
								t.Fatalf("ca-certificates sources len = %d, want 1", len(sources))
							}
							cm := sources[0].ConfigMap
							if cm == nil || cm.Name != "kube-root-ca.crt" || len(cm.Items) != 1 || cm.Items[0].Key != "ca.crt" || cm.Items[0].Path != "kube-root-ca.crt" {
								t.Errorf("sources[0] = %+v, want configMap kube-root-ca.crt with item ca.crt->kube-root-ca.crt", sources[0])
							} else if cm.Optional != nil && *cm.Optional {
								t.Errorf("kube-root-ca.crt source has optional=true, want required (nil or false)")
							}
						}
					}
					if !foundVol {
						t.Fatal("missing ca-certificates volume")
					}
				}
				if !sawDep {
					t.Fatal("Deployment not found in render")
				}
			})
		}
	}
}

// Verifies literal '$' in role, tenant, and URL values is escaped as '$$' in
// Deployment env so Kubernetes does not expand $(VAR) against earlier container
// env entries, while values without '$' render unchanged.
func TestChart_RoleEnvEscapesDollarExpansion(t *testing.T) {
	for _, tc := range []struct {
		name     string
		values   map[string]any
		wantEnvs map[string]string
	}{
		{
			name: "dollar_expansion_escaped_in_roles_and_urls",
			values: map[string]any{
				"AUTHZ_TENANT_ADMIN_ROLE":            "ROLE_$(LOG_LEVEL)",
				"AUTHZ_POLICY_MANAGER_ROLES":         "ROLE_$(LOG_LEVEL),ROLE_OTHER",
				"AUTHZ_TENANT_MANAGER_URL":           "http://tenant-manager:8080/prefix/$(LOG_LEVEL)",
				"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "http://idp:8080/$(LOG_LEVEL)/token",
			},
			wantEnvs: map[string]string{
				"AUTHZ_TENANT_ADMIN_ROLE":            "ROLE_$$(LOG_LEVEL)",
				"AUTHZ_POLICY_MANAGER_ROLES":         "ROLE_$$(LOG_LEVEL),ROLE_OTHER",
				"AUTHZ_TENANT_MANAGER_URL":           "http://tenant-manager:8080/prefix/$$(LOG_LEVEL)",
				"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "http://idp:8080/$$(LOG_LEVEL)/token",
			},
		},
		{
			name: "dollar_expansion_escaped_in_literal_default_tenant",
			values: map[string]any{
				"AUTHZ_TENANT_MANAGER_URL": "",
				"AUTHZ_DEFAULT_TENANT":     "tenant-$(LOG_LEVEL)",
			},
			wantEnvs: map[string]string{
				"AUTHZ_DEFAULT_TENANT": "tenant-$$(LOG_LEVEL)",
			},
		},
		{
			name: "double_dollar_escaped_in_roles_and_urls",
			values: map[string]any{
				"AUTHZ_TENANT_ADMIN_ROLE":            "ROLE_$$ADMIN",
				"AUTHZ_POLICY_MANAGER_ROLES":         "ROLE_$$PM",
				"AUTHZ_TENANT_MANAGER_URL":           "http://tenant-manager:8080/a$$b",
				"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "http://idp:8080/a$$b/token",
			},
			wantEnvs: map[string]string{
				"AUTHZ_TENANT_ADMIN_ROLE":            "ROLE_$$$$ADMIN",
				"AUTHZ_POLICY_MANAGER_ROLES":         "ROLE_$$$$PM",
				"AUTHZ_TENANT_MANAGER_URL":           "http://tenant-manager:8080/a$$$$b",
				"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "http://idp:8080/a$$$$b/token",
			},
		},
		{
			name: "plain_values_unchanged",
			values: map[string]any{
				"AUTHZ_TENANT_ADMIN_ROLE":            "ROLE_CUSTOM_ADMIN",
				"AUTHZ_POLICY_MANAGER_ROLES":         "ROLE_PM1,ROLE_PM2",
				"AUTHZ_TENANT_MANAGER_URL":           "http://tenant-manager:8080/api",
				"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "http://idp:8080/oauth2/token",
			},
			wantEnvs: map[string]string{
				"AUTHZ_TENANT_ADMIN_ROLE":            "ROLE_CUSTOM_ADMIN",
				"AUTHZ_POLICY_MANAGER_ROLES":         "ROLE_PM1,ROLE_PM2",
				"AUTHZ_TENANT_MANAGER_URL":           "http://tenant-manager:8080/api",
				"AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL": "http://idp:8080/oauth2/token",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docs, out, err := renderPolicyAdminChart(t, tc.values)
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, out)
			}
			got := map[string]string{}
			for _, d := range docs {
				if d.Kind != "Deployment" {
					continue
				}
				for _, e := range d.Spec.Template.Spec.Containers[0].Env {
					got[e.Name] = e.Value
				}
			}
			for k, want := range tc.wantEnvs {
				if got[k] != want {
					t.Errorf("%s = %q, want %q", k, got[k], want)
				}
			}
		})
	}
}

// Verifies AUTHZ_PROVIDERS_IDENTITY_PROVIDER_READINESS_REALMS enforces the
// 1000-distinct-realm bound (ADR-0091 R34) at render time matching keys.ReadDir.
func TestChart_ReadinessRealmsDistinctLimit(t *testing.T) {
	makeRealms := func(n int) []string {
		out := make([]string, n)
		for i := range n {
			out[i] = fmt.Sprintf("realm-%04d", i)
		}
		return out
	}
	checkValid := func(t *testing.T, realms []string) {
		t.Helper()
		docs, out, err := renderPolicyAdminChart(t, map[string]any{
			"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_READINESS_REALMS": realms,
		})
		if err != nil {
			t.Fatalf("helm template failed: %v\n%s", err, out)
		}
		var providersJSON string
		for _, d := range docs {
			if d.Kind == "ConfigMap" {
				if v, ok := d.Data["providers.json"]; ok {
					providersJSON = v
				}
			}
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "providers.json"), []byte(providersJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := keys.ReadDir(dir); err != nil {
			t.Fatalf("keys.ReadDir rejected rendered providers.json: %v", err)
		}
	}
	t.Run("1000_distinct_accepted", func(t *testing.T) {
		checkValid(t, makeRealms(1000))
	})
	t.Run("1001_with_duplicate_accepted", func(t *testing.T) {
		checkValid(t, append(makeRealms(1000), "realm-0000"))
	})
	t.Run("1001_distinct_rejected", func(t *testing.T) {
		_, out, err := renderPolicyAdminChart(t, map[string]any{
			"AUTHZ_PROVIDERS_IDENTITY_PROVIDER_READINESS_REALMS": makeRealms(1001),
		})
		if err == nil {
			t.Fatal("helm template unexpectedly accepted 1001 distinct readiness realms")
		}
		if !strings.Contains(out, "1001 distinct realms") {
			t.Errorf("helm template error = %q, want substring %q", out, "1001 distinct realms")
		}
	})
}

// Verifies the production authz-policy-admin Service exposes strictly one port
// (web on AUTHZ_POLICY_ADMIN_PORT -> same targetPort) and never exposes the
// internal port 8181, parsed with yaml.v3 independent of field order or style.
func TestChart_ServiceExposesOnlyPublicPort(t *testing.T) {
	for _, tc := range []struct {
		name      string
		overrides map[string]any
		wantPort  int
	}{
		{"default_18090", nil, 18090},
		{"custom_19090", map[string]any{"AUTHZ_POLICY_ADMIN_PORT": 19090}, 19090},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docs, out, err := renderPolicyAdminChart(t, tc.overrides)
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, out)
			}
			var found bool
			for _, d := range docs {
				if d.Kind != "Service" {
					continue
				}
				found = true
				if len(d.Spec.Ports) != 1 {
					t.Fatalf("Service spec.ports = %+v (len %d), want strictly 1 port", d.Spec.Ports, len(d.Spec.Ports))
				}
				p := d.Spec.Ports[0]
				if p.Name != "web" || p.Port != tc.wantPort || p.TargetPort != tc.wantPort {
					t.Errorf("Service port = %+v, want {Name:web Port:%d TargetPort:%d}", p, tc.wantPort, tc.wantPort)
				}
			}
			if !found {
				t.Fatal("rendered chart contains no Service")
			}
		})
	}
}
