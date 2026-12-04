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
	"fmt"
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

// oneProvider is an explicit list of trusted providers. With it the chart
// passes AUTHZ_JWKS_BOOTSTRAP_REQUIRED through as set; with an empty list it
// builds that variable from AUTHZ_TRUSTED_PROVIDERS, which the agent does not
// read (ADR-0107 R7).
var oneProvider = []any{map[string]any{"id": "probe", "issuer": "https://idp.example/realms/probe"}}

// chartSetVariables are the variables the agent reads that the chart sets from
// no values key of the same name: the listen addresses, which it fixes, and the
// client-credentials settings, which it fixes or builds from
// IDENTITY_PROVIDER_URL. No probe reaches them.
var chartSetVariables = map[string]bool{
	"AUTHZ_PUBLIC_ADDR": true, "AUTHZ_HTTP_ADDR": true,
	"AUTHZ_M2M_TOKEN_URL": true, "AUTHZ_M2M_CLIENT_ID_FILE": true, "AUTHZ_M2M_CLIENT_SECRET_FILE": true, "AUTHZ_M2M_RENEW_BEFORE_SECONDS": true,
}

// TestChart_RendersWhatTheAgentReads renders the chart with helm template and
// checks ADR-0107 R1 against the agent. The chart sets exactly the variables
// the agent reads, each from the values key of the same name except those in
// chartSetVariables. For each probe of a values key that the chart schema
// accepts, the agent builds from the rendered variable the configuration it
// builds from the probe set by hand, or refuses both. Rendered from
// values.yaml alone, each variable leaves the agent at its default, except the
// address of a service, which ADR-0107 R3 lets differ and which the agent only
// has to accept.
// Only helm reads the chart's templates, so Go's test cache does not see a
// change to them: run it with -count=1, as the CI job chart does.
func TestChart_RendersWhatTheAgentReads(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatalf("this test runs helm template: %v", err)
	}
	c := readChart(t)
	urls := newFeatureURLs()

	t.Run("sets the variables the agent reads from the values keys of their names", func(t *testing.T) {
		set := map[string]bool{}
		for _, m2m := range []bool{false, true} {
			env, err := renderEnv(t, map[string]any{"KUBERNETES_M2M_ENABLED": m2m})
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
			if !slices.Contains(c.keys, name) && !chartSetVariables[name] {
				t.Errorf("the chart sets %s, but neither the chart schema nor values.yaml has a key %s, and chartSetVariables does not name it", name, name)
			}
		}
	})

	t.Run("renders each accepted value as the agent reads it", func(t *testing.T) {
		withProvider := c
		withProvider.values = maps.Clone(c.values)
		withProvider.values["AUTHZ_TRUSTED_PROVIDERS"] = oneProvider
		accepted := make([][]probe, len(c.keys))
		batches := 0
		for k, key := range c.keys {
			for _, p := range c.probes(t, key) {
				if withProvider.schema.Validate(withProvider.with(key, p)) == nil {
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
			values := map[string]any{"AUTHZ_TRUSTED_PROVIDERS": oneProvider}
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
		env, err := renderEnv(t, map[string]any{"AUTHZ_TRUSTED_PROVIDERS": oneProvider})
		if err != nil {
			t.Fatal(err)
		}
		defaults, err := loadConfig(urls.without(""))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range slices.Sorted(maps.Keys(env)) {
			got, err := loadConfig(append(urls.without(name), name+"="+env[name]))
			if urlVariable(name) {
				// ADR-0107 R3 lets the chart's default address of a service
				// differ from the agent's empty one, so only a refusal fails.
				if err != nil {
					t.Errorf("the chart renders %s=%q by default, which the agent refuses: %v", name, env[name], err)
				}
				continue
			}
			if err != nil || !reflect.DeepEqual(got, defaults) {
				t.Errorf("the chart renders %s=%q by default, which the agent reads otherwise than an unset %s: %s (error %v), want %s", name, env[name], name, shown(got), err, shown(defaults))
			}
		}
		if !strings.EqualFold(env["LOG_LEVEL"], "info") {
			t.Errorf("the chart renders LOG_LEVEL=%q by default, want info", env["LOG_LEVEL"])
		}
	})
}

// featureURLs set each URL setting of the agent to a URL. The agent stores some
// settings only while a URL turns their feature on, such as the timeout and
// the retries of the entitlements PIP, so a comparison of two configurations
// sets them.
type featureURLs map[string]string

func newFeatureURLs() featureURLs {
	c := featureURLs{}
	for name := range agentVariables() {
		if urlVariable(name) {
			c[name] = "http://context:8080"
		}
	}
	return c
}

// without is the environment of c without the variable name.
func (c featureURLs) without(name string) []string {
	var env []string
	for _, n := range slices.Sorted(maps.Keys(c)) {
		if n != name {
			env = append(env, n+"="+c[n])
		}
	}
	return env
}

// compareRendered loads the configuration twice, with the URL settings of c
// other than key: with key as the chart rendered it into env, and with p set
// by hand as key. It fails unless both loads build the same configuration or
// both refuse, and, for LOG_LEVEL, which the platform logger reads, unless the
// chart rendered the level of p.
func compareRendered(t *testing.T, c featureURLs, key string, p probe, env map[string]string) {
	t.Helper()
	rendered, set := env[key]
	renderedEnv := c.without(key)
	if set {
		renderedEnv = append(renderedEnv, key+"="+rendered)
	}
	got, gotErr := loadConfig(renderedEnv)
	want, wantErr := loadConfig(append(c.without(key), p.environ(key)...))
	if (gotErr == nil) != (wantErr == nil) || !reflect.DeepEqual(got, want) {
		rendering := "leaves it unset"
		if set {
			rendering = "renders " + strconv.Quote(rendered)
		}
		t.Errorf("%s %v: the chart %s, which the agent reads as %s (error %v); set by hand, it reads %s (error %v)", key, p, rendering, shown(got), gotErr, shown(want), wantErr)
	}
	if key == "LOG_LEVEL" && !strings.EqualFold(rendered, p.raw) {
		t.Errorf("LOG_LEVEL %v: the chart renders %q", p, rendered)
	}
}

// shown prints c as %+v does, and the entitlements configuration that c points
// to in place of its address, so that a message shows the value that differs.
func shown(c config) string {
	if c.Pull.Entitlements == nil {
		return fmt.Sprintf("%+v", c)
	}
	return fmt.Sprintf("%+v Entitlements:%+v", c, *c.Pull.Entitlements)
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
						Name  string  `yaml:"name"`
						Value *string `yaml:"value"`
					} `yaml:"env"`
				} `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

// renderEnv renders the chart with sizing and values and returns the
// environment of the container authz-agent of the Deployment authz-agent. An
// entry without a value is an empty variable, as Kubernetes sets it. The error
// is Helm's, where it refuses the values.
func renderEnv(t *testing.T, values map[string]any) (map[string]string, error) {
	t.Helper()
	merged := maps.Clone(sizing)
	maps.Copy(merged, values)
	data, err := json.Marshal(merged)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "values.json")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd := exec.Command("helm", "template", "t", chartDir, "-f", file)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New(strings.TrimSpace(stderr.String()))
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
			}
			return env, nil
		}
	}
	t.Fatal("helm template rendered no container authz-agent in a Deployment authz-agent")
	return nil, nil
}
