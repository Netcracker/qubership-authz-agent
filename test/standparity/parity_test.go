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

package standparity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var (
	errWorkloadCount             = errors.New("unexpected workload count")
	errContainerCount            = errors.New("unexpected container count")
	errUnsupportedEnvFrom        = errors.New("unsupported envFrom")
	errMissingEnvName            = errors.New("env entry without name")
	errDuplicateEnvName          = errors.New("duplicate env variable")
	errUnsupportedValueFrom      = errors.New("unsupported valueFrom")
	errInvalidEnvValue           = errors.New("missing or non-string env value")
	errUnescapedK8sRef           = errors.New("unescaped $(...) reference")
	errMissingService            = errors.New("missing compose service")
	errComposeNullEnv            = errors.New("unset compose env variable")
	errUnsupportedComposeEnvType = errors.New("unsupported compose env value type")
	errConfigMapKeyCount         = errors.New("unexpected ConfigMap key count")
)

// envExpectation records an allowlisted environment difference; a nil field
// means the variable is unset on that stand.
type envExpectation struct {
	Chart  *string
	Docker *string
}

type k8sEnvVar struct {
	Name      string    `yaml:"name"`
	Value     yaml.Node `yaml:"value"`
	ValueFrom yaml.Node `yaml:"valueFrom"`
}

type k8sWorkload struct {
	Kind string `yaml:"kind"`
	Spec struct {
		Template struct {
			Spec struct {
				Containers []struct {
					Name    string      `yaml:"name"`
					EnvFrom []yaml.Node `yaml:"envFrom"`
					Env     []k8sEnvVar `yaml:"env"`
				} `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type k8sConfigMap struct {
	Kind string            `yaml:"kind"`
	Data map[string]string `yaml:"data"`
}

func yamlDocKind(doc *yaml.Node) string {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return ""
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return ""
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "kind" && root.Content[i+1].Kind == yaml.ScalarNode {
			return root.Content[i+1].Value
		}
	}
	return ""
}

// isYAML11Bool reports whether s is an unquoted YAML 1.1 boolean spelling that
// yaml/v3 tags as !!str but YAML 1.1 parsers (such as Kubernetes/Helm) parse
// as a boolean.
func isYAML11Bool(s string) bool {
	switch s {
	case "y", "Y", "yes", "Yes", "YES",
		"n", "N", "no", "No", "NO",
		"on", "On", "ON",
		"off", "Off", "OFF":
		return true
	default:
		return false
	}
}

// extractK8sEnv decodes a multi-document Kubernetes YAML stream, finds the
// single workload of kind (initContainers are not compared), and returns the
// container environment normalized to the values kubelet passes.
func extractK8sEnv(yamlDoc []byte, kind string) (map[string]string, error) {
	dec := yaml.NewDecoder(bytes.NewReader(yamlDoc))
	var workloads []k8sWorkload
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode %s YAML: %w", kind, err)
		}
		if yamlDocKind(&doc) != kind {
			continue
		}
		var w k8sWorkload
		if err := doc.Decode(&w); err != nil {
			return nil, fmt.Errorf("decode %s YAML: %w", kind, err)
		}
		workloads = append(workloads, w)
	}
	if len(workloads) != 1 {
		return nil, fmt.Errorf("%w: expected 1 %s in rendered chart, got %d", errWorkloadCount, kind, len(workloads))
	}

	containers := workloads[0].Spec.Template.Spec.Containers
	if len(containers) != 1 {
		return nil, fmt.Errorf("%w: expected 1 container in %s, got %d", errContainerCount, kind, len(containers))
	}
	c := containers[0]
	if len(c.EnvFrom) > 0 {
		return nil, fmt.Errorf("%w: %s container %q uses envFrom", errUnsupportedEnvFrom, kind, c.Name)
	}

	env := make(map[string]string, len(c.Env))
	var dups []string
	seen := make(map[string]bool, len(c.Env))
	for _, entry := range c.Env {
		if entry.Name == "" {
			return nil, fmt.Errorf("%w: %s container %q", errMissingEnvName, kind, c.Name)
		}
		if seen[entry.Name] {
			dups = append(dups, entry.Name)
		}
		seen[entry.Name] = true
	}
	if len(dups) > 0 {
		slices.Sort(dups)
		dups = slices.Compact(dups)
		return nil, fmt.Errorf("%w: %s container %q defines %s more than once", errDuplicateEnvName, kind, c.Name, strings.Join(dups, ", "))
	}

	for _, entry := range c.Env {
		if entry.ValueFrom.Kind != 0 {
			return nil, fmt.Errorf("%w: %s env variable %q uses valueFrom", errUnsupportedValueFrom, kind, entry.Name)
		}
		if entry.Value.Kind != yaml.ScalarNode || entry.Value.Tag != "!!str" ||
			(entry.Value.Style == 0 && isYAML11Bool(entry.Value.Value)) {
			return nil, fmt.Errorf("%w: %s env variable %q must have a string value", errInvalidEnvValue, kind, entry.Name)
		}
		val, err := expandK8sEnvValue(entry.Name, entry.Value.Value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", kind, err)
		}
		env[entry.Name] = val
	}
	return env, nil
}

// expandK8sEnvValue normalizes raw to the value kubelet passes to a container
// (expansion.Expand): $$ reduces to $, and an unescaped $(...) reference is
// rejected because its result depends on earlier variables.
func expandK8sEnvValue(name, raw string) (string, error) {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] != '$' || i+1 >= len(raw) {
			b.WriteByte(raw[i])
			continue
		}
		switch raw[i+1] {
		case '$':
			b.WriteByte('$')
			i++
		case '(':
			return "", fmt.Errorf("%w: env variable %q", errUnescapedK8sRef, name)
		default:
			b.WriteByte('$')
		}
	}
	return b.String(), nil
}

// extractK8sConfigMapKey returns data[key] from the single ConfigMap in
// yamlDoc that defines it.
func extractK8sConfigMapKey(yamlDoc []byte, key string) ([]byte, error) {
	dec := yaml.NewDecoder(bytes.NewReader(yamlDoc))
	var matches []string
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
		var cm k8sConfigMap
		if err := doc.Decode(&cm); err != nil {
			return nil, fmt.Errorf("decode ConfigMap YAML: %w", err)
		}
		if val, ok := cm.Data[key]; ok && val != "" {
			matches = append(matches, val)
		}
	}
	if len(matches) != 1 {
		return nil, fmt.Errorf("%w: expected 1 ConfigMap with non-empty data[%q], got %d", errConfigMapKeyCount, key, len(matches))
	}
	return []byte(matches[0]), nil
}

func decodeSingleJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing JSON token")
	}
	return nil
}

// extractComposeEnv reads a service environment from `docker compose config
// --format json` and returns the literal container values. Null entries are
// rejected because Compose clears any image ENV for null while omitting a
// variable on kind keeps it; $$ is unescaped because Compose config doubles
// every literal $ so its output can be fed back to Compose.
func extractComposeEnv(composeJSON []byte, service string) (map[string]string, error) {
	var doc struct {
		Services map[string]struct {
			Environment map[string]any `json:"environment"`
		} `json:"services"`
	}
	if err := decodeSingleJSON(composeJSON, &doc); err != nil {
		return nil, fmt.Errorf("decode docker compose config JSON: %w", err)
	}
	svc, ok := doc.Services[service]
	if !ok {
		return nil, fmt.Errorf("%w: docker compose config has no service %q", errMissingService, service)
	}

	env := make(map[string]string, len(svc.Environment))
	for _, k := range slices.Sorted(maps.Keys(svc.Environment)) {
		v := svc.Environment[k]
		if v == nil {
			return nil, fmt.Errorf("%w: docker compose service %q env variable %q is null; set a value or remove the entry", errComposeNullEnv, service, k)
		}
		var raw string
		switch tv := v.(type) {
		case string:
			raw = tv
		case json.Number:
			raw = tv.String()
		case bool:
			raw = strconv.FormatBool(tv)
		default:
			return nil, fmt.Errorf("%w: docker compose service %q env variable %q has %T", errUnsupportedComposeEnvType, service, k, v)
		}
		env[k] = strings.ReplaceAll(raw, "$$", "$")
	}
	return env, nil
}

func diffEnv(chartEnv, dockerEnv map[string]string, allowed map[string]envExpectation) []string {
	keySet := make(map[string]struct{}, len(chartEnv)+len(dockerEnv))
	for k := range chartEnv {
		keySet[k] = struct{}{}
	}
	for k := range dockerEnv {
		keySet[k] = struct{}{}
	}

	var diffs []string
	for _, k := range slices.Sorted(maps.Keys(keySet)) {
		var cv, dv *string
		if v, ok := chartEnv[k]; ok {
			cv = &v
		}
		if v, ok := dockerEnv[k]; ok {
			dv = &v
		}
		if equalOptString(cv, dv) {
			continue
		}
		if exp, ok := allowed[k]; ok && equalOptString(exp.Chart, cv) && equalOptString(exp.Docker, dv) {
			continue
		}
		diffs = append(diffs, fmt.Sprintf("  %s: chart=%s docker=%s", k, formatOptString(cv), formatOptString(dv)))
	}
	return diffs
}

func equalOptString(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func formatOptString(v *string) string {
	if v == nil {
		return "null"
	}
	return strconv.Quote(*v)
}

func canonicalJSON(raw []byte) ([]byte, error) {
	var v any
	if err := decodeSingleJSON(raw, &v); err != nil {
		return nil, err
	}
	return json.MarshalIndent(v, "", "  ")
}

func TestExpandK8sEnvValue(t *testing.T) {
	t.Run("accepts literal and escaped dollar values", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
			want string
		}{
			{name: "plain", raw: "openid", want: "openid"},
			{name: "empty", raw: "", want: ""},
			{name: "trailing single dollar", raw: "^T$", want: "^T$"},
			{name: "mid-string single dollar", raw: "pa$word", want: "pa$word"},
			{name: "double dollar", raw: "pa$$word", want: "pa$word"},
			{name: "triple dollar", raw: "pa$$$word", want: "pa$$word"},
			{name: "quadruple dollar", raw: "pa$$$$word", want: "pa$$word"},
			{name: "escaped reference", raw: "$$(OTHER)", want: "$(OTHER)"},
			{name: "multiline escaped reference", raw: "line1\n$$(OTHER)", want: "line1\n$(OTHER)"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := expandK8sEnvValue("VAR", tc.raw)
				if err != nil {
					t.Fatalf("expandK8sEnvValue(%q) error = %v, want nil", tc.raw, err)
				}
				if got != tc.want {
					t.Errorf("expandK8sEnvValue(%q) = %q, want %q", tc.raw, got, tc.want)
				}
			})
		}
	})

	t.Run("rejects unescaped variable references", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{name: "reference at start", raw: "$(OTHER)"},
			{name: "reference after prefix", raw: "prefix$(OTHER)"},
			{name: "triple dollar before paren", raw: "$$$(OTHER)"},
			{name: "multiline reference", raw: "line1\n$(OTHER)"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := expandK8sEnvValue("REF", tc.raw)
				if !errors.Is(err, errUnescapedK8sRef) {
					t.Fatalf("expandK8sEnvValue(%q) error = %v, want %v", tc.raw, err, errUnescapedK8sRef)
				}
				if !strings.Contains(err.Error(), "REF") {
					t.Errorf("expandK8sEnvValue(%q) error = %q, want variable name REF", tc.raw, err)
				}
			})
		}
	})
}

func TestExtractK8sEnv(t *testing.T) {
	t.Run("extracts normalized env from matching workload", func(t *testing.T) {
		doc := `
---
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: suite
spec: unrelated-scalar
---
apiVersion: batch/v1
kind: Job
metadata:
  name: runtime-suite
spec:
  template:
    spec:
      initContainers:
        - name: init
          env:
            - name: INIT_ONLY
              value: "ignored"
      containers:
        - name: runtime-suite
          env:
            - name: EMPTY
              value: ""
            - name: PATH_LITERAL
              value: /etc/secret/username
            - name: QUOTED_YES
              value: "yes"
            - name: REGEX
              value: "^Test$"
            - name: ESCAPED
              value: "pa$$word"
            - name: ESCAPED_REF
              value: "$$(OTHER)"
`
		got, err := extractK8sEnv([]byte(doc), "Job")
		if err != nil {
			t.Fatalf("extractK8sEnv() error = %v, want nil", err)
		}
		want := map[string]string{
			"EMPTY":        "",
			"PATH_LITERAL": "/etc/secret/username",
			"QUOTED_YES":   "yes",
			"REGEX":        "^Test$",
			"ESCAPED":      "pa$word",
			"ESCAPED_REF":  "$(OTHER)",
		}
		if !maps.Equal(got, want) {
			t.Errorf("extractK8sEnv() = %v, want %v", got, want)
		}
	})

	t.Run("rejects unsupported or invalid manifests", func(t *testing.T) {
		cases := []struct {
			name     string
			doc      string
			wantErr  error
			wantText string
		}{
			{
				name:    "no matching workload",
				doc:     "apiVersion: v1\nkind: ConfigMap\n",
				wantErr: errWorkloadCount,
			},
			{
				name:    "two matching workloads",
				doc:     "kind: Job\n---\nkind: Job\n",
				wantErr: errWorkloadCount,
			},
			{
				name: "two containers",
				doc: `
kind: Job
spec:
  template:
    spec:
      containers:
        - name: one
        - name: two
`,
				wantErr: errContainerCount,
			},
			{
				name: "envFrom",
				doc: `
kind: Job
spec:
  template:
    spec:
      containers:
        - name: suite
          envFrom:
            - configMapRef:
                name: cm
`,
				wantErr:  errUnsupportedEnvFrom,
				wantText: "suite",
			},
			{
				name: "missing env name",
				doc: `
kind: Job
spec:
  template:
    spec:
      containers:
        - name: suite
          env:
            - value: "x"
`,
				wantErr: errMissingEnvName,
			},
			{
				name: "duplicate env name",
				doc: `
kind: Job
spec:
  template:
    spec:
      containers:
        - name: suite
          env:
            - name: DUP
              value: "a"
            - name: DUP
              value: "b"
`,
				wantErr:  errDuplicateEnvName,
				wantText: "DUP",
			},
			{
				name: "valueFrom secretKeyRef",
				doc: `
kind: Job
spec:
  template:
    spec:
      containers:
        - name: suite
          env:
            - name: SECRET_TOKEN
              valueFrom:
                secretKeyRef:
                  name: creds
                  key: password
`,
				wantErr:  errUnsupportedValueFrom,
				wantText: "SECRET_TOKEN",
			},
			{
				name: "missing value",
				doc: `
kind: Job
spec:
  template:
    spec:
      containers:
        - name: suite
          env:
            - name: BARE
`,
				wantErr:  errInvalidEnvValue,
				wantText: "BARE",
			},
			{
				name: "non-string integer value",
				doc: `
kind: Job
spec:
  template:
    spec:
      containers:
        - name: suite
          env:
            - name: PORT
              value: 8080
`,
				wantErr:  errInvalidEnvValue,
				wantText: "PORT",
			},
			{
				name: "unquoted YAML 1.1 bool value",
				doc: `
kind: Job
spec:
  template:
    spec:
      containers:
        - name: suite
          env:
            - name: FLAG
              value: yes
`,
				wantErr:  errInvalidEnvValue,
				wantText: "FLAG",
			},
			{
				name: "unescaped kubelet reference",
				doc: `
kind: Job
spec:
  template:
    spec:
      containers:
        - name: suite
          env:
            - name: REF
              value: "$(OTHER)"
`,
				wantErr:  errUnescapedK8sRef,
				wantText: "REF",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := extractK8sEnv([]byte(tc.doc), "Job")
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("extractK8sEnv() error = %v, want %v", err, tc.wantErr)
				}
				if tc.wantText != "" && !strings.Contains(err.Error(), tc.wantText) {
					t.Errorf("extractK8sEnv() error = %q, want substring %q", err, tc.wantText)
				}
			})
		}
	})
}

func TestExtractComposeEnv(t *testing.T) {
	t.Run("extracts and unescapes scalar values", func(t *testing.T) {
		raw := `{
			"services": {
				"runtime-suite": {
					"environment": {
						"EMPTY": "",
						"REGEX": "^Test$$",
						"ESCAPED": "pa$$word",
						"QUAD": "pa$$$$word",
						"NUM": 2,
						"FLAG": true
					}
				}
			}
		}`
		got, err := extractComposeEnv([]byte(raw), "runtime-suite")
		if err != nil {
			t.Fatalf("extractComposeEnv() error = %v, want nil", err)
		}
		want := map[string]string{
			"EMPTY":   "",
			"REGEX":   "^Test$",
			"ESCAPED": "pa$word",
			"QUAD":    "pa$$word",
			"NUM":     "2",
			"FLAG":    "true",
		}
		if !maps.Equal(got, want) {
			t.Errorf("extractComposeEnv() = %v, want %v", got, want)
		}
	})

	t.Run("rejects environments it cannot compare", func(t *testing.T) {
		cases := []struct {
			name     string
			raw      string
			service  string
			wantErr  error
			wantText string
		}{
			{
				name:     "missing service",
				raw:      `{"services": {"other": {"environment": {"A": "1"}}}}`,
				service:  "runtime-suite",
				wantErr:  errMissingService,
				wantText: "runtime-suite",
			},
			{
				name:     "null env entry",
				raw:      `{"services": {"runtime-suite": {"environment": {"UNSET_TEST": null}}}}`,
				service:  "runtime-suite",
				wantErr:  errComposeNullEnv,
				wantText: "UNSET_TEST",
			},
			{
				name:     "object env value",
				raw:      `{"services": {"runtime-suite": {"environment": {"BAD": {"nested": 1}}}}}`,
				service:  "runtime-suite",
				wantErr:  errUnsupportedComposeEnvType,
				wantText: "BAD",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := extractComposeEnv([]byte(tc.raw), tc.service)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("extractComposeEnv() error = %v, want %v", err, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantText) {
					t.Errorf("extractComposeEnv() error = %q, want substring %q", err, tc.wantText)
				}
			})
		}

		t.Run("trailing JSON token", func(t *testing.T) {
			raw := `{"services": {"runtime-suite": {"environment": {"A": "1"}}}} {}`
			if _, err := extractComposeEnv([]byte(raw), "runtime-suite"); err == nil {
				t.Fatalf("extractComposeEnv(trailing) error = nil, want non-nil")
			}
		})
	})
}

func TestExtractK8sConfigMapKey(t *testing.T) {
	doc := `
kind: Secret
data:
  trusted-providers.json: '{"from":"secret"}'
---
kind: ConfigMap
data:
  other.json: "{}"
---
kind: ConfigMap
data:
  trusted-providers.json: '{"providers":[]}'
`
	got, err := extractK8sConfigMapKey([]byte(doc), "trusted-providers.json")
	if err != nil {
		t.Fatalf("extractK8sConfigMapKey() error = %v, want nil", err)
	}
	if string(got) != `{"providers":[]}` {
		t.Errorf("extractK8sConfigMapKey() = %q, want %q", got, `{"providers":[]}`)
	}

	t.Run("rejects missing, non-ConfigMap, or duplicate matches", func(t *testing.T) {
		cases := []struct {
			name string
			doc  string
		}{
			{
				name: "missing key",
				doc:  "kind: ConfigMap\ndata: {}\n",
			},
			{
				name: "key only in non-ConfigMap",
				doc:  "kind: Secret\ndata:\n  trusted-providers.json: '{}'\n",
			},
			{
				name: "duplicate ConfigMaps with key",
				doc:  "kind: ConfigMap\ndata:\n  trusted-providers.json: '{}'\n---\nkind: ConfigMap\ndata:\n  trusted-providers.json: '{}'\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := extractK8sConfigMapKey([]byte(tc.doc), "trusted-providers.json"); !errors.Is(err, errConfigMapKeyCount) {
					t.Errorf("extractK8sConfigMapKey() error = %v, want %v", err, errConfigMapKeyCount)
				}
			})
		}
	})
}

func TestCanonicalJSON(t *testing.T) {
	a, err := canonicalJSON([]byte(`{"b":1,"a":[true,2]}`))
	if err != nil {
		t.Fatalf("canonicalJSON(a) error = %v", err)
	}
	b, err := canonicalJSON([]byte("{\n  \"a\": [true, 2],\n  \"b\": 1\n}\n"))
	if err != nil {
		t.Fatalf("canonicalJSON(b) error = %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Errorf("canonicalJSON mismatch:\na:\n%s\nb:\n%s", a, b)
	}

	different, err := canonicalJSON([]byte(`{"b":2,"a":[true,2]}`))
	if err != nil {
		t.Fatalf("canonicalJSON(different) error = %v", err)
	}
	if bytes.Equal(a, different) {
		t.Errorf("canonicalJSON returned identical output for distinct inputs:\n%s", a)
	}

	if _, err := canonicalJSON([]byte(`{}{} `)); err == nil {
		t.Errorf("canonicalJSON(trailing) error = nil, want non-nil")
	}
}

func TestDiffEnv(t *testing.T) {
	allowed := map[string]envExpectation{
		"RUNTIME_SUITE_RUN":  {Chart: new("^TestRuntimeSuite$"), Docker: nil},
		"SIGTERM_EXIT_DELAY": {Chart: nil, Docker: new("0")},
	}

	t.Run("equal maps and allowlisted diff produce no mismatches", func(t *testing.T) {
		chart := map[string]string{
			"EMPTY":             "",
			"KC_TOKEN_SCOPE":    "openid",
			"RUNTIME_SUITE_RUN": "^TestRuntimeSuite$",
		}
		docker := map[string]string{
			"EMPTY":              "",
			"KC_TOKEN_SCOPE":     "openid",
			"SIGTERM_EXIT_DELAY": "0",
		}
		if got := diffEnv(chart, docker, allowed); len(got) != 0 {
			t.Errorf("diffEnv() = %v, want empty", got)
		}
	})

	t.Run("reports value, missing-key, and unexpected allowlist mismatches", func(t *testing.T) {
		chart := map[string]string{
			"KC_DOLLAR":         "pa$word",
			"NEW_KIND_ONLY":     "x",
			"RUNTIME_SUITE_RUN": "^TestRuntimeSuite$",
		}
		docker := map[string]string{
			"KC_DOLLAR":          "pa",
			"NEW_DOCKER_ONLY":    "y",
			"RUNTIME_SUITE_RUN":  "^Other$",
			"SIGTERM_EXIT_DELAY": "10",
		}
		got := diffEnv(chart, docker, allowed)
		want := []string{
			`  KC_DOLLAR: chart="pa$word" docker="pa"`,
			`  NEW_DOCKER_ONLY: chart=null docker="y"`,
			`  NEW_KIND_ONLY: chart="x" docker=null`,
			`  RUNTIME_SUITE_RUN: chart="^TestRuntimeSuite$" docker="^Other$"`,
			`  SIGTERM_EXIT_DELAY: chart=null docker="10"`,
		}
		if !slices.Equal(got, want) {
			t.Errorf("diffEnv() =\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}
