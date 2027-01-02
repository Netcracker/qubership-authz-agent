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
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"go.yaml.in/yaml/v3"

	"authz-agent/components/authz-agent/internal/m2m"
	"authz-agent/internal/token/keys"
	"authz-agent/internal/token/namespaces"
)

// apiServerTokenFile is where the provider kubernetes that the chart writes
// has the agent read its token for the API server.
const apiServerTokenFile = "/var/run/secrets/tokens/kubernetes/token"

// pod is the part of the Pod template that decides which files the container
// of the agent finds.
type pod struct {
	Metadata struct {
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Spec struct {
		Automount  *bool            `yaml:"automountServiceAccountToken"`
		Volumes    []map[string]any `yaml:"volumes"`
		Containers []struct {
			VolumeMounts []struct {
				Name      string `yaml:"name"`
				MountPath string `yaml:"mountPath"`
				SubPath   string `yaml:"subPath"`
				ReadOnly  bool   `yaml:"readOnly"`
			} `yaml:"volumeMounts"`
		} `yaml:"containers"`
	} `yaml:"spec"`
}

// renderPod returns the Pod template of the Deployment that the chart renders
// from values.
func renderPod(t *testing.T, values ...map[string]any) pod {
	t.Helper()
	out, err := helmTemplate(t, chartDir, values, "--show-only", "templates/deployment.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var deployment struct {
		Spec struct {
			Template pod `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.NewDecoder(bytes.NewReader(out)).Decode(&deployment); err != nil {
		t.Fatal(err)
	}
	if len(deployment.Spec.Template.Spec.Containers) != 1 {
		t.Fatalf("the Pod has %d containers, want 1", len(deployment.Spec.Template.Spec.Containers))
	}
	return deployment.Spec.Template
}

// volumeAt returns the volume that is mounted whole and read-only at path,
// without its name, and nil where nothing is mounted there.
func (p pod) volumeAt(t *testing.T, path string) map[string]any {
	t.Helper()
	for _, mount := range p.Spec.Containers[0].VolumeMounts {
		if mount.MountPath != path {
			continue
		}
		if mount.SubPath != "" || !mount.ReadOnly {
			t.Errorf("the mount at %s has subPath %q and readOnly %t, want the whole volume, read-only", path, mount.SubPath, mount.ReadOnly)
		}
		for _, volume := range p.Spec.Volumes {
			if volume["name"] == mount.Name {
				volume = maps.Clone(volume)
				delete(volume, "name")
				return volume
			}
		}
		t.Fatalf("no volume %s for the mount at %s", mount.Name, path)
	}
	return nil
}

// ADR-0094 R3, R26, and R31, and ADR-0105 R6.
func TestChart_MountsTheTokensThatTheModeAndTheKeysNeed(t *testing.T) {
	const forTheAPIServer, forNetcracker = "kubernetes/token for the API server", "netcracker/token for netcracker"
	for _, c := range []struct {
		mode, jwksAuthentication string
		want                     []string
	}{
		{"legacy", "serviceAccountToken", []string{forTheAPIServer}},
		{"legacy", "none", nil},
		{"hybrid", "serviceAccountToken", []string{forTheAPIServer, forNetcracker}},
		{"hybrid", "none", []string{forNetcracker}},
		{"k8s", "serviceAccountToken", []string{forTheAPIServer, forNetcracker}},
		{"k8s", "none", []string{forNetcracker}},
	} {
		t.Run(c.mode+" with jwksAuthentication "+c.jwksAuthentication, func(t *testing.T) {
			t.Parallel()
			p := renderPod(t, map[string]any{"M2M_AUTH_MODE": c.mode}, trusted("kubernetes", map[string]any{"jwksAuthentication": c.jwksAuthentication}))
			if p.Spec.Automount == nil || *p.Spec.Automount {
				t.Error("the Pod does not set automountServiceAccountToken to false")
			}
			var got []string
			for _, source := range projected(t, p.volumeAt(t, "/var/run/secrets/tokens")) {
				token := source["serviceAccountToken"]
				audience, set := token["audience"]
				if !set {
					audience = "the API server"
				}
				got = append(got, token["path"].(string)+" for "+audience.(string))
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("projected tokens = %q, want %q", got, c.want)
			}
		})
	}
	for file, want := range map[string]string{
		m2m.DefaultTokenFile: "/var/run/secrets/tokens/netcracker/token",
		apiServerTokenFile:   "/var/run/secrets/tokens/kubernetes/token",
	} {
		if file != want {
			t.Errorf("the agent reads a token from %s, and the chart mounts it at %s", file, want)
		}
	}
}

// projected returns the sources of a projected volume, and none of no volume.
func projected(t *testing.T, volume map[string]any) []map[string]map[string]any {
	t.Helper()
	if volume == nil {
		return nil
	}
	data, err := json.Marshal(volume)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Projected struct {
			Sources []map[string]map[string]any `json:"sources"`
		} `json:"projected"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v.Projected.Sources
}

// The kubelet changes a file only where the volume is mounted whole, and the
// agent reads the topology file again while it runs (ADR-0094 R19, R23).
func TestChart_MountsTheFilesWhereTheAgentReadsThem(t *testing.T) {
	p := renderPod(t)
	for path, want := range map[string]map[string]any{
		keys.Dir: {"configMap": map[string]any{"name": "authz-agent-provider-files"}},
		filepath.Dir(namespaces.DefaultTopologyFile): {"configMap": map[string]any{"name": "topology", "optional": true}},
	} {
		if got := p.volumeAt(t, path); !reflect.DeepEqual(got, want) {
			t.Errorf("volume at %s = %v, want %v", path, got, want)
		}
	}
	if got := filepath.Base(namespaces.DefaultTopologyFile); got != "data" {
		t.Errorf("the agent reads the key %s of the ConfigMap topology, want data", got)
	}
}

// ADR-0105 R13. An upgrade of the application alone, which passes another
// session id, leaves the annotation as it is.
func TestChart_ReplacesThePodsWhenAProviderFileChanges(t *testing.T) {
	checksum := func(values ...map[string]any) string {
		return renderPod(t, values...).Metadata.Annotations["checksum/provider-files"]
	}
	installed := checksum()
	if installed == "" {
		t.Fatal("the Pod template has no annotation checksum/provider-files")
	}
	if got := checksum(map[string]any{"DEPLOYMENT_SESSION_ID": "another"}); got != installed {
		t.Errorf("checksum with another DEPLOYMENT_SESSION_ID = %s, want %s as before", got, installed)
	}
	for name, values := range map[string]map[string]any{
		"identity-provider": trusted("identity-provider", map[string]any{"readinessRealms": []any{}}),
		"kubernetes":        trusted("kubernetes", map[string]any{"issuer": "https://oidc.example.com/id/1"}),
	} {
		if got := checksum(values); got == installed {
			t.Errorf("checksum with another provider file %s = %s, the one before the change", name, got)
		}
	}
}
