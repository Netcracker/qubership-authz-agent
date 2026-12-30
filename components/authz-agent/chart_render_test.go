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
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// podNamespace is the namespace that [renderEnv] gives the Pod.
const podNamespace = "the-namespace-of-the-pod"

// TestChart_RendersWhatTheAgentReads renders the chart with helm template and
// checks ADR-0107 R1 against the agent. The chart is rendered once with each
// value of M2M_AUTH_MODE. Together these renders set exactly the variables the
// agent reads, each from the values key of the same name except those in
// chartSetVariables and chartRefusedVariables. A values key outside
// chartSetVariables and chartRefusedVariables is probed with each value that
// the chart schema accepts, and the agent builds from the rendered variable
// the configuration it builds from the probe set by hand, or refuses both.
// Rendered from values.yaml alone, each variable leaves the agent at its
// default, except the address of a service, which ADR-0107 R3 lets differ and
// which the agent only has to accept.
// Only helm reads the chart's templates, so Go's test cache does not see a
// change to them: run it with -count=1, as the CI job chart does.
func TestChart_RendersWhatTheAgentReads(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatalf("this test runs helm template: %v", err)
	}
	c := readChart(t)
	urls := newFeatureURLs(t)

	t.Run("sets the variables the agent reads from the values keys of their names", func(t *testing.T) {
		set := map[string]bool{}
		for _, mode := range authModes {
			env, err := renderEnv(t, map[string]any{"M2M_AUTH_MODE": mode})
			if err != nil {
				t.Fatal(err)
			}
			for name := range env {
				set[name] = true
			}
		}
		got := slices.Sorted(maps.Keys(set))
		want := slices.Sorted(maps.Keys(agentVariables()))
		if !slices.Equal(got, want) {
			t.Errorf("the chart sets\n%q\nwant the variables loadConfig reads\n%q", got, want)
		}
		for _, name := range got {
			if !slices.Contains(c.keys, name) && !chartSetVariables[name] && !chartRefusedVariables[name] {
				t.Errorf("the chart sets %s, but neither the chart schema nor values.yaml has a key %s, and chartSetVariables and chartRefusedVariables do not name it", name, name)
			}
		}
	})

	t.Run("renders each accepted value as the agent reads it", func(t *testing.T) {
		accepted := make([][]probe, len(c.keys))
		batches := 0
		for k, key := range c.keys {
			if chartSetVariables[key] {
				continue
			}
			for _, p := range c.probes(t, key) {
				if c.schema.Validate(c.with(key, p)) == nil {
					accepted[k] = append(accepted[k], p)
				}
			}
			batches = max(batches, len(accepted[k]))
		}
		// Batch i gives key number k its accepted probe number i+k, so two
		// keys with the same probes hold different values in one render, and
		// a template that renders one key from the other fails.
		pick := func(k, i int) probe { return accepted[k][(i+k)%len(accepted[k])] }
		for a := range c.keys {
			for b := a + 1; b < len(c.keys); b++ {
				if len(accepted[a]) == 0 || len(accepted[b]) == 0 {
					continue
				}
				apart := false
				for i := 0; i < batches && !apart; i++ {
					pa, pb := pick(a, i), pick(b, i)
					apart = pa.unset != pb.unset || pa.raw != pb.raw
				}
				if !apart {
					t.Errorf("%s and %s hold the same value in every batch, so a template that renders one from the other passes", c.keys[a], c.keys[b])
				}
			}
		}
		for i := range batches {
			values := map[string]any{}
			batch := map[string]probe{}
			for k, key := range c.keys {
				if len(accepted[k]) == 0 {
					continue
				}
				p := pick(k, i)
				batch[key] = p
				values[key] = p.value
				if p.unset {
					values[key] = nil
				}
			}
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				env, err := renderEnv(t, values)
				if err != nil {
					document, _ := json.Marshal(values)
					t.Fatalf("helm refused values that the validator of TestLoadConfig_AgreesWithTheChartSchema accepts: %v\nvalues, over values.yaml and sizing: %s", err, document)
				}
				for _, key := range slices.Sorted(maps.Keys(batch)) {
					compareRendered(t, urls, key, batch[key], env)
				}
			})
		}
	})

	t.Run("renders the agent's defaults", func(t *testing.T) {
		env, err := renderEnv(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range slices.Sorted(maps.Keys(env)) {
			if name == "POD_NAMESPACE" {
				if env[name] != podNamespace {
					t.Errorf("the chart renders POD_NAMESPACE=%q, want the namespace of the Pod, %q", env[name], podNamespace)
				}
				continue
			}
			unset, err := urls.load(name)
			if err != nil {
				t.Fatalf("loadConfig() without %s: %v", name, err)
			}
			got, err := urls.load(name, name+"="+env[name])
			if urlVariable(name) {
				// ADR-0107 R3 lets the chart's default address of a service
				// differ from the agent's empty one, so only a refusal fails.
				if err != nil {
					t.Errorf("the chart renders %s=%q by default, which the agent refuses: %v", name, env[name], err)
				}
				continue
			}
			if err != nil || !reflect.DeepEqual(got, unset) {
				t.Errorf("the chart renders %s=%q by default, which the agent reads otherwise than an unset %s: %+v (error %v), want %+v", name, env[name], name, got, err, unset)
			}
		}
		if !strings.EqualFold(env["LOG_LEVEL"], "info") {
			t.Errorf("the chart renders LOG_LEVEL=%q by default, want info", env["LOG_LEVEL"])
		}
	})
}

// newFeatureURLs is the environment of newAgentEnv with each URL setting of
// the agent set to a URL, so that a setting stored only while a URL turns its
// feature on takes part in a comparison of two configurations.
func newFeatureURLs(t *testing.T) agentEnv {
	t.Helper()
	e := newAgentEnv(t)
	for name := range agentVariables() {
		if urlVariable(name) {
			e.values[name] = "http://context:8080"
		}
	}
	return e
}

// compareRendered loads the configuration twice, over e without key: with key
// as the chart rendered it into env, and with p set by hand as key. It fails
// unless both loads build the same configuration or both refuse, and, for
// LOG_LEVEL, which the platform logger reads, unless the chart rendered the
// level of p.
func compareRendered(t *testing.T, e agentEnv, key string, p probe, env map[string]string) {
	t.Helper()
	rendered, set := env[key]
	var renderedEnv []string
	if set {
		renderedEnv = []string{key + "=" + rendered}
	}
	got, gotErr := e.load(key, renderedEnv...)
	want, wantErr := e.load(key, p.environ(key)...)
	if (gotErr == nil) != (wantErr == nil) || !reflect.DeepEqual(got, want) {
		rendering := "leaves it unset"
		if set {
			rendering = "renders " + strconv.Quote(rendered)
		}
		t.Errorf("%s %v: the chart %s, which the agent reads as %+v (error %v); set by hand, it reads %+v (error %v)", key, p, rendering, got, gotErr, want, wantErr)
	}
	if key == "LOG_LEVEL" && !strings.EqualFold(rendered, p.raw) {
		t.Errorf("LOG_LEVEL %v: the chart renders %q", p, rendered)
	}
}

// manifest is the part of a rendered manifest that holds a container's
// environment.
type manifest struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		Template struct {
			Spec struct {
				Containers []struct {
					Name string `yaml:"name"`
					Env  []struct {
						Name      string  `yaml:"name"`
						Value     *string `yaml:"value"`
						ValueFrom struct {
							FieldRef struct {
								FieldPath string `yaml:"fieldPath"`
							} `yaml:"fieldRef"`
						} `yaml:"valueFrom"`
					} `yaml:"env"`
				} `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

// renderEnv renders the chart with sizing and values and returns the
// environment of the container authz-agent of the Deployment authz-agent. An
// entry without a value is an empty variable, as Kubernetes sets it, and one
// that refers to the namespace of the Pod holds [podNamespace]. The error is
// Helm's, where it refuses the values.
func renderEnv(t *testing.T, values map[string]any) (map[string]string, error) {
	t.Helper()
	out, err := helmTemplate(t, chartDir, []map[string]any{values})
	if err != nil {
		return nil, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var m manifest
		if err := decoder.Decode(&m); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if m.Kind != "Deployment" || m.Metadata.Name != "authz-agent" {
			continue
		}
		for _, container := range m.Spec.Template.Spec.Containers {
			if container.Name != "authz-agent" {
				continue
			}
			env := map[string]string{}
			for _, entry := range container.Env {
				env[entry.Name] = ""
				if entry.Value != nil {
					env[entry.Name] = *entry.Value
				}
				if entry.ValueFrom.FieldRef.FieldPath == "metadata.namespace" {
					env[entry.Name] = podNamespace
				}
			}
			return env, nil
		}
	}
	t.Fatal("helm template rendered no container authz-agent in a Deployment authz-agent")
	return nil, nil
}

// helmTemplate renders the chart in dir with sizing and then each of values as
// a values file of its own, so that Helm merges them, and with args. The error
// is Helm's, where it refuses the values.
func helmTemplate(t *testing.T, dir string, values []map[string]any, args ...string) ([]byte, error) {
	t.Helper()
	dir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	args = append([]string{"template", "t", dir}, args...)
	files := t.TempDir()
	for i, v := range append([]map[string]any{sizing}, values...) {
		data, err := yaml.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		file := strconv.Itoa(i) + ".yaml"
		if err := os.WriteFile(filepath.Join(files, file), data, 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-f", file)
	}
	var stderr bytes.Buffer
	cmd := exec.Command("helm", args...)
	// Helm splits the value of -f at a comma, which the directory of a test
	// may hold, so the names of the files are relative.
	cmd.Dir = files
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New(strings.TrimSpace(stderr.String()))
	}
	return out, nil
}
