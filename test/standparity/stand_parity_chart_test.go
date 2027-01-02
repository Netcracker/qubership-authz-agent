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

package standparity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestDockerStandParity compares the authz-agent, authz-policy-admin, and
// runtime-suite configuration rendered for kind (helm-templates/authz-agent with
// test/k8s/values.yaml, helm-templates/authz-policy-admin with
// test/k8s/policy-admin-values.yaml, and helm-templates/authz-test-stand with
// test/k8s/test-stand-values.yaml plus test/runtime-suite.env) against the
// Docker Compose stand (deploy/docker/compose.yaml, test/docker/compose.yaml,
// and the provider files of test/docker/authz/providers).
// Only helm and docker compose read the charts and Compose files, so Go's test
// cache does not see changes to them: run with -count=1, as the CI chart job
// does on both Helm 3 and Helm 4.
func TestDockerStandParity(t *testing.T) {
	root := filepath.Join("..", "..")

	agentRender := cachedCommand(root, "helm", "template", "authz-agent", "helm-templates/authz-agent",
		"-f", "helm-templates/authz-agent/resource-profiles/dev.yaml",
		"-f", "test/k8s/values.yaml",
	)

	// Match DOCKER_E2E in Makefile (-p authz-docker-e2e) so COMPOSE_PROJECT_NAME
	// resolves identically to `make docker-e2e-suite`.
	composeRender := cachedCommand(root, "docker", "compose", "-p", "authz-docker-e2e", "--profile", "suite",
		"-f", "deploy/docker/compose.yaml",
		"-f", "test/docker/compose.yaml",
		"config", "--format", "json",
	)

	t.Run("provider files", func(t *testing.T) {
		chartFiles, err := extractK8sConfigMapData(agentRender(t), "authz-agent-provider-files")
		if err != nil {
			t.Fatalf("extract the provider files of the chart: %v", err)
		}
		// The Docker stand has no API server that signs tokens, so it has no
		// file for the provider kubernetes.
		delete(chartFiles, "kubernetes.json")
		if len(chartFiles) == 0 {
			t.Fatal("the chart renders no provider file besides kubernetes.json in ConfigMap authz-agent-provider-files")
		}
		dockerFiles := readProviderFiles(t, filepath.Join(root, "test/docker/authz/providers"))

		for name, chartRaw := range chartFiles {
			dockerRaw, ok := dockerFiles[name]
			if !ok {
				t.Errorf("test/docker/authz/providers has no %s, which the chart renders", name)
				continue
			}
			chartCanon, err := canonicalJSON([]byte(chartRaw))
			if err != nil {
				t.Errorf("parse %s of the chart: %v", name, err)
				continue
			}
			dockerCanon, err := canonicalJSON([]byte(dockerRaw))
			if err != nil {
				t.Errorf("parse test/docker/authz/providers/%s: %v", name, err)
				continue
			}
			if !bytes.Equal(chartCanon, dockerCanon) {
				t.Errorf("test/docker/authz/providers/%s differs from the file the chart renders\nchart:\n%s\ndocker:\n%s", name, chartCanon, dockerCanon)
			}
		}
		for name := range dockerFiles {
			if _, ok := chartFiles[name]; !ok {
				t.Errorf("test/docker/authz/providers/%s has no counterpart among the files the chart renders for the Docker stand", name)
			}
		}
	})

	t.Run("authz-agent env", func(t *testing.T) {
		agentYAML := agentRender(t)
		composeJSON := composeRender(t)
		chartEnv, err := extractK8sEnv(agentYAML, "Deployment")
		if err != nil {
			t.Fatalf("extract kind authz-agent env: %v", err)
		}
		dockerEnv, err := extractComposeEnv(composeJSON, "authz-agent")
		if err != nil {
			t.Fatalf("extract Docker authz-agent env: %v", err)
		}
		// SIGTERM_EXIT_DELAY: deploy/docker/agent.env sets 0 (ADR-0101 R33/R34);
		// the Helm chart leaves it unset so Kubernetes Pods wait the base
		// entrypoint's default 10 seconds during rollouts.
		// POD_NAMESPACE: the chart takes it from the Pod; deploy/docker/agent.env
		// leaves it empty, which fits a stand without the provider kubernetes.
		allowed := map[string]envExpectation{
			"POD_NAMESPACE":      {Chart: new(fieldRefValue("metadata.namespace")), Docker: new("")},
			"SIGTERM_EXIT_DELAY": {Chart: nil, Docker: new("0")},
		}
		assertEnvParity(t, "authz-agent",
			"test/k8s/values.yaml",
			"deploy/docker/agent.env, test/docker/compose.yaml",
			chartEnv, dockerEnv, allowed,
		)
	})

	t.Run("authz-policy-admin env", func(t *testing.T) {
		// The Docker stand sets only the variables that policy-admin-values.yaml
		// changes. The others may differ between the stands: the chart names a
		// data directory on its volume, and the Docker stand has no volume.
		chartEnv := policyAdminEnv(t, root, "-f", "test/k8s/policy-admin-values.yaml")
		defaultEnv := policyAdminEnv(t, root)
		maps.DeleteFunc(chartEnv, func(name, value string) bool {
			defaultValue, ok := defaultEnv[name]
			return ok && value == defaultValue
		})
		dockerEnv, err := extractComposeEnv(composeRender(t), "authz-policy-admin")
		if err != nil {
			t.Fatalf("extract Docker authz-policy-admin env: %v", err)
		}
		assertEnvParity(t, "authz-policy-admin",
			"what test/k8s/policy-admin-values.yaml changes",
			"test/docker/compose.yaml",
			chartEnv, dockerEnv, nil,
		)
	})

	t.Run("runtime-suite env", func(t *testing.T) {
		// idp.enabled=false avoids requiring the generated Keycloak realm files
		// from `make test-stand-files` when rendering templates/suite.yaml alone.
		suiteYAML := runCommand(t, root, "helm", "template", "authz-test-stand", "helm-templates/authz-test-stand",
			"-f", "test/k8s/test-stand-values.yaml",
			"--set-file", "suite.envFile=test/runtime-suite.env",
			"--set", "idp.enabled=false",
			"--show-only", "templates/suite.yaml",
		)
		composeJSON := composeRender(t)
		chartEnv, err := extractK8sEnv(suiteYAML, "Job")
		if err != nil {
			t.Fatalf("extract kind runtime-suite env: %v", err)
		}
		dockerEnv, err := extractComposeEnv(composeJSON, "runtime-suite")
		if err != nil {
			t.Fatalf("extract Docker runtime-suite env: %v", err)
		}
		// RUNTIME_SUITE_RUN: kind passes `-test.run $(RUNTIME_SUITE_RUN)` in
		// suite.args so operators can select a subset through Helm values;
		// test/docker/compose.yaml passes `-test.run ^TestRuntimeSuite$`
		// directly in runtime-suite's command.
		// KUBERNETES_TOKEN_FILE: kind leaves it unset, and the suite then reads
		// the token that the Job mounts; test/docker/compose.yaml sets it empty,
		// because no API server signs tokens for the Docker stand.
		allowed := map[string]envExpectation{
			"KUBERNETES_TOKEN_FILE": {Chart: nil, Docker: new("")},
			"RUNTIME_SUITE_RUN":     {Chart: new("^TestRuntimeSuite$"), Docker: nil},
		}
		assertEnvParity(t, "runtime-suite",
			"test/k8s/test-stand-values.yaml, test/runtime-suite.env",
			"test/docker/compose.yaml, test/runtime-suite.env",
			chartEnv, dockerEnv, allowed,
		)
	})
}

func assertEnvParity(t *testing.T, label, kindSources, dockerSources string, chartEnv, dockerEnv map[string]string, allowed map[string]envExpectation) {
	t.Helper()
	if len(chartEnv) == 0 {
		t.Fatalf("rendered kind %s environment is empty", label)
	}
	if len(dockerEnv) == 0 {
		t.Errorf("rendered Docker %s environment is empty", label)
	}
	if diffs := diffEnv(chartEnv, dockerEnv, allowed); len(diffs) > 0 {
		t.Errorf("%s environment differs between kind (%s) and Docker (%s):\n%s",
			label, kindSources, dockerSources, strings.Join(diffs, "\n"))
	}
}

// policyAdminEnv returns the environment of the authz-policy-admin chart
// rendered with its dev profile and the extra helm arguments.
func policyAdminEnv(t *testing.T, root string, extraArgs ...string) map[string]string {
	t.Helper()
	args := append([]string{
		"template", "authz-policy-admin", "helm-templates/authz-policy-admin",
		"-f", "helm-templates/authz-policy-admin/resource-profiles/dev.yaml",
	}, extraArgs...)
	env, err := extractK8sEnv(runCommand(t, root, "helm", args...), "Deployment")
	if err != nil {
		t.Fatalf("extract the env of helm %s: %v", strings.Join(args, " "), err)
	}
	return env
}

// readProviderFiles returns the content of every .json file in dir by file name.
func readProviderFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatalf("list the provider files of %s: %v", dir, err)
	}
	files := make(map[string]string, len(paths))
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read a provider file: %v", err)
		}
		files[filepath.Base(path)] = string(raw)
	}
	return files
}

// extractK8sConfigMapData returns the data of the single ConfigMap called name
// in yamlDoc.
func extractK8sConfigMapData(yamlDoc []byte, name string) (map[string]string, error) {
	dec := yaml.NewDecoder(bytes.NewReader(yamlDoc))
	var matches []map[string]string
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode ConfigMap YAML: %w", err)
		}
		if yamlDocKind(&doc) != "ConfigMap" {
			continue
		}
		var cm struct {
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Data map[string]string `yaml:"data"`
		}
		if err := doc.Decode(&cm); err != nil {
			return nil, fmt.Errorf("decode ConfigMap YAML: %w", err)
		}
		if cm.Metadata.Name == name {
			matches = append(matches, cm.Data)
		}
	}
	if len(matches) != 1 {
		return nil, fmt.Errorf("expected 1 ConfigMap %s in rendered chart, got %d", name, len(matches))
	}
	return matches[0], nil
}

func canonicalJSON(raw []byte) ([]byte, error) {
	var v any
	if err := decodeSingleJSON(raw, &v); err != nil {
		return nil, err
	}
	return json.MarshalIndent(v, "", "  ")
}

func cachedCommand(dir, name string, args ...string) func(t *testing.T) []byte {
	var (
		once   sync.Once
		out    []byte
		stderr string
		err    error
	)
	return func(t *testing.T) []byte {
		t.Helper()
		once.Do(func() {
			out, stderr, err = execCommand(dir, name, args...)
		})
		if err != nil {
			t.Fatalf("%s %s failed: %v\n%s", name, strings.Join(args, " "), err, stderr)
		}
		if stderr != "" {
			t.Log(stderr)
		}
		return out
	}
}

func runCommand(t *testing.T, dir, name string, args ...string) []byte {
	t.Helper()
	out, stderr, err := execCommand(dir, name, args...)
	if err != nil {
		t.Fatalf("%s %s failed: %v\n%s", name, strings.Join(args, " "), err, stderr)
	}
	if stderr != "" {
		t.Log(stderr)
	}
	return out
}

func execCommand(dir, name string, args ...string) ([]byte, string, error) {
	if _, err := exec.LookPath(name); err != nil {
		return nil, "", fmt.Errorf("this test runs %s: %w", name, err)
	}
	var stderr bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return out, strings.TrimSpace(stderr.String()), err
}
