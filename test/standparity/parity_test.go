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

func yamlDocKind(doc *yaml.Node) string {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return ""
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "kind" && root.Content[i+1].Kind == yaml.ScalarNode {
			return root.Content[i+1].Value
		}
	}
	return ""
}

// isYAML11Bool reports unquoted YAML 1.1 boolean spellings that yaml/v3 tags
// as !!str while Kubernetes/Helm YAML 1.1 parsers decode them as booleans.
func isYAML11Bool(s string) bool {
	switch s {
	case "y", "Y", "yes", "Yes", "YES", "n", "N", "no", "No", "NO",
		"on", "On", "ON", "off", "Off", "OFF":
		return true
	default:
		return false
	}
}

// extractK8sEnv finds the single workload of kind in yamlDoc (initContainers
// are not compared) and returns its container environment normalized to the
// values kubelet passes. A variable taken from a field of the Pod has no value
// before the Pod exists, so its entry is the text [fieldRefValue] returns.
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
		return nil, fmt.Errorf("expected 1 %s in rendered chart, got %d", kind, len(workloads))
	}

	containers := workloads[0].Spec.Template.Spec.Containers
	if len(containers) != 1 {
		return nil, fmt.Errorf("expected 1 container in %s, got %d", kind, len(containers))
	}
	c := containers[0]
	if len(c.EnvFrom) > 0 {
		return nil, fmt.Errorf("%s container %q uses unsupported envFrom", kind, c.Name)
	}

	env := make(map[string]string, len(c.Env))
	for _, entry := range c.Env {
		if entry.Name == "" {
			return nil, fmt.Errorf("%s container %q has an env entry without a name", kind, c.Name)
		}
		if _, dup := env[entry.Name]; dup {
			return nil, fmt.Errorf("%s container %q defines duplicate env variable %q", kind, c.Name, entry.Name)
		}
		if entry.ValueFrom.Kind != 0 {
			if path := fieldRefPath(&entry.ValueFrom); path != "" && entry.Value.Kind == 0 {
				env[entry.Name] = fieldRefValue(path)
				continue
			}
			return nil, fmt.Errorf("%s env variable %q uses unsupported valueFrom", kind, entry.Name)
		}
		if entry.Value.Kind != yaml.ScalarNode || entry.Value.Tag != "!!str" ||
			(entry.Value.Style == 0 && isYAML11Bool(entry.Value.Value)) {
			return nil, fmt.Errorf("%s env variable %q must have a string value", kind, entry.Name)
		}
		val, err := expandK8sEnvValue(entry.Name, entry.Value.Value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", kind, err)
		}
		env[entry.Name] = val
	}
	return env, nil
}

// fieldRefPath returns the fieldPath of a valueFrom that holds only a fieldRef,
// and an empty string for any other source.
func fieldRefPath(valueFrom *yaml.Node) string {
	var source map[string]struct {
		FieldPath string `yaml:"fieldPath"`
	}
	if err := valueFrom.Decode(&source); err != nil || len(source) != 1 {
		return ""
	}
	return source["fieldRef"].FieldPath
}

// fieldRefValue returns the text that stands for the value of the Pod field at
// path in a compared environment.
func fieldRefValue(path string) string {
	return "fieldRef:" + path
}

// expandK8sEnvValue normalizes raw to the value kubelet passes to a container
// (expansion.Expand): $$ reduces to $, and an unclosed $( stays literal. The
// parity check rejects a complete unescaped $(...) reference because it lacks
// the values kubelet uses to expand it.
func expandK8sEnvValue(name, raw string) (string, error) {
	lastClose := strings.LastIndexByte(raw, ')')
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
			if lastClose > i+1 {
				return "", fmt.Errorf("env variable %q contains an unescaped $(...) reference", name)
			}
			b.WriteByte('$')
		default:
			b.WriteByte('$')
		}
	}
	return b.String(), nil
}

func decodeSingleJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON token")
	}
	return nil
}

// extractComposeEnv reads a service environment from `docker compose config
// --format json` and returns the literal container values. Null entries fail
// because Compose clears image ENV for null while omitting a variable on kind
// keeps it; $$ is unescaped because Compose config doubles every literal $.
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
		return nil, fmt.Errorf("docker compose config has no service %q", service)
	}

	env := make(map[string]string, len(svc.Environment))
	for _, k := range slices.Sorted(maps.Keys(svc.Environment)) {
		v := svc.Environment[k]
		if v == nil {
			return nil, fmt.Errorf("docker compose service %q env variable %q is null; set a value or remove the entry", service, k)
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
			return nil, fmt.Errorf("docker compose service %q env variable %q has unsupported type %T", service, k, v)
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

func jobEnvYAML(envItems string) []byte {
	return []byte("kind: Job\nspec:\n  template:\n    spec:\n      containers:\n        - name: suite\n          env:\n" + envItems)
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
			{name: "multiline escaped reference", raw: "a\n$$(OTHER)", want: "a\n$(OTHER)"},
			{name: "unclosed opener", raw: "$(", want: "$("},
			{name: "unclosed opener with suffix", raw: "a$(abc", want: "a$(abc"},
			{name: "repeated unclosed openers with doubled dollar", raw: "$(a$(b$$", want: "$(a$(b$"},
			{name: "closing paren before opener", raw: ")a$(b", want: ")a$(b"},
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
			{name: "at start", raw: "$(OTHER)"},
			{name: "after prefix", raw: "a$(OTHER)"},
			{name: "triple dollar before paren", raw: "$$$(OTHER)"},
			{name: "after newline", raw: "a\n$(OTHER)"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := expandK8sEnvValue("REF", tc.raw)
				if err == nil {
					t.Fatalf("expandK8sEnvValue(%q) error = nil, want error naming REF", tc.raw)
				}
				if !strings.Contains(err.Error(), "REF") {
					t.Errorf("expandK8sEnvValue(%q) error = %q, want variable name REF", tc.raw, err)
				}
			})
		}
	})
}

func TestExtractK8sEnv(t *testing.T) {
	t.Run("extracts container env from matching workload", func(t *testing.T) {
		doc := `
---
---
kind: ServiceAccount
spec: unrelated
---
kind: Job
spec:
  template:
    spec:
      initContainers:
        - name: init
          env: [{name: INIT_ONLY, value: "ignored"}]
      containers:
        - name: suite
          env:
            - {name: EMPTY, value: ""}
            - {name: PATH, value: /etc/secret/username}
            - {name: QUOTED_YES, value: "yes"}
            - {name: ESCAPED, value: "pa$$word"}
            - {name: NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}
`
		got, err := extractK8sEnv([]byte(doc), "Job")
		if err != nil {
			t.Fatalf("extractK8sEnv() error = %v, want nil", err)
		}
		want := map[string]string{
			"EMPTY":      "",
			"PATH":       "/etc/secret/username",
			"QUOTED_YES": "yes",
			"ESCAPED":    "pa$word",
			"NAMESPACE":  "fieldRef:metadata.namespace",
		}
		if !maps.Equal(got, want) {
			t.Errorf("extractK8sEnv() = %v, want %v", got, want)
		}
	})

	t.Run("rejects unsupported env entries", func(t *testing.T) {
		cases := []struct {
			name     string
			envItems string
			wantVar  string
		}{
			{name: "duplicate name", envItems: "            - {name: DUP, value: \"a\"}\n            - {name: DUP, value: \"b\"}\n", wantVar: "DUP"},
			{name: "valueFrom a Secret", envItems: "            - name: FROM_SECRET\n              valueFrom: {secretKeyRef: {name: creds, key: pw}}\n", wantVar: "FROM_SECRET"},
			{name: "value beside fieldRef", envItems: "            - name: TWO_SOURCES\n              value: \"\"\n              valueFrom: {fieldRef: {fieldPath: metadata.namespace}}\n", wantVar: "TWO_SOURCES"},
			{name: "value beside valueFrom a Secret", envItems: "            - name: SECRET_TOKEN\n              value: \"\"\n              valueFrom: {secretKeyRef: {name: creds, key: pw}}\n", wantVar: "SECRET_TOKEN"},
			{name: "missing value", envItems: "            - {name: BARE}\n", wantVar: "BARE"},
			{name: "integer value", envItems: "            - {name: PORT, value: 8080}\n", wantVar: "PORT"},
			{name: "unquoted YAML 1.1 bool", envItems: "            - {name: FLAG, value: yes}\n", wantVar: "FLAG"},
			{name: "unescaped kubelet reference", envItems: "            - {name: REF, value: \"$(OTHER)\"}\n", wantVar: "REF"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := extractK8sEnv(jobEnvYAML(tc.envItems), "Job")
				if err == nil {
					t.Fatalf("extractK8sEnv() error = nil, want error naming %s", tc.wantVar)
				}
				if !strings.Contains(err.Error(), tc.wantVar) {
					t.Errorf("extractK8sEnv() error = %q, want substring %q", err, tc.wantVar)
				}
			})
		}
	})

	t.Run("rejects unsupported workload shapes", func(t *testing.T) {
		cases := []struct {
			name string
			doc  string
		}{
			{name: "no matching workload", doc: "kind: ConfigMap\n"},
			{name: "two matching workloads", doc: string(jobEnvYAML("            - {name: A, value: \"1\"}\n")) + "---\n" + string(jobEnvYAML("            - {name: B, value: \"2\"}\n"))},
			{name: "two containers", doc: "kind: Job\nspec:\n  template:\n    spec:\n      containers: [{name: a}, {name: b}]\n"},
			{name: "envFrom", doc: "kind: Job\nspec:\n  template:\n    spec:\n      containers: [{name: suite, envFrom: [{configMapRef: {name: cm}}]}]\n"},
			{name: "unnamed env entry", doc: string(jobEnvYAML("            - {value: \"x\"}\n"))},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := extractK8sEnv([]byte(tc.doc), "Job"); err == nil {
					t.Fatalf("extractK8sEnv() error = nil, want non-nil")
				}
			})
		}
	})
}

func TestExtractComposeEnv(t *testing.T) {
	t.Run("returns literal container values", func(t *testing.T) {
		raw := `{"services":{"suite":{"environment":{"EMPTY":"","REGEX":"^Test$$","ESCAPED":"pa$$word","QUAD":"pa$$$$word","NUM":2,"FLAG":true}}}}`
		got, err := extractComposeEnv([]byte(raw), "suite")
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
			name       string
			raw        string
			wantSubstr string
		}{
			{name: "missing service", raw: `{"services":{"other":{"environment":{"A":"1"}}}}`, wantSubstr: "suite"},
			{name: "null entry", raw: `{"services":{"suite":{"environment":{"UNSET_TEST":null}}}}`, wantSubstr: `"UNSET_TEST" is null`},
			{name: "object value", raw: `{"services":{"suite":{"environment":{"BAD":{"k":1}}}}}`, wantSubstr: "BAD"},
			{name: "trailing JSON", raw: `{"services":{"suite":{"environment":{"A":"1"}}}} {}`, wantSubstr: "trailing"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := extractComposeEnv([]byte(tc.raw), "suite")
				if err == nil {
					t.Fatalf("extractComposeEnv() error = nil, want error containing %q", tc.wantSubstr)
				}
				if !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Errorf("extractComposeEnv() error = %q, want substring %q", err, tc.wantSubstr)
				}
			})
		}
	})
}

func TestDiffEnv(t *testing.T) {
	allowed := map[string]envExpectation{
		"RUNTIME_SUITE_RUN":  {Chart: new("^TestRuntimeSuite$"), Docker: nil},
		"SIGTERM_EXIT_DELAY": {Chart: nil, Docker: new("0")},
	}

	t.Run("equal maps produce no diff", func(t *testing.T) {
		chart := map[string]string{"EMPTY": "", "KC_TOKEN_SCOPE": "openid"}
		docker := map[string]string{"EMPTY": "", "KC_TOKEN_SCOPE": "openid"}
		if got := diffEnv(chart, docker, nil); len(got) != 0 {
			t.Errorf("diffEnv() = %v, want empty", got)
		}
	})

	t.Run("allowlisted differences are ignored", func(t *testing.T) {
		chart := map[string]string{"RUNTIME_SUITE_RUN": "^TestRuntimeSuite$"}
		docker := map[string]string{"SIGTERM_EXIT_DELAY": "0"}
		if got := diffEnv(chart, docker, allowed); len(got) != 0 {
			t.Errorf("diffEnv() = %v, want empty", got)
		}
	})

	t.Run("differing values are reported", func(t *testing.T) {
		got := diffEnv(map[string]string{"KC_DOLLAR": "pa$word"}, map[string]string{"KC_DOLLAR": "pa"}, nil)
		want := []string{`  KC_DOLLAR: chart="pa$word" docker="pa"`}
		if !slices.Equal(got, want) {
			t.Errorf("diffEnv() = %v, want %v", got, want)
		}
	})

	t.Run("key present on one stand is reported", func(t *testing.T) {
		chart := map[string]string{"KIND_EMPTY": "", "KIND_ONLY": "x"}
		docker := map[string]string{"DOCKER_EMPTY": "", "DOCKER_ONLY": "y"}
		got := diffEnv(chart, docker, nil)
		want := []string{
			`  DOCKER_EMPTY: chart=null docker=""`,
			`  DOCKER_ONLY: chart=null docker="y"`,
			`  KIND_EMPTY: chart="" docker=null`,
			`  KIND_ONLY: chart="x" docker=null`,
		}
		if !slices.Equal(got, want) {
			t.Errorf("diffEnv() = %v, want %v", got, want)
		}
	})

	t.Run("unexpected chart values are reported when Docker matches the allowlist", func(t *testing.T) {
		chart := map[string]string{"RUNTIME_SUITE_RUN": "^Other$", "SIGTERM_EXIT_DELAY": "10"}
		docker := map[string]string{"SIGTERM_EXIT_DELAY": "0"}
		got := diffEnv(chart, docker, allowed)
		want := []string{
			`  RUNTIME_SUITE_RUN: chart="^Other$" docker=null`,
			`  SIGTERM_EXIT_DELAY: chart="10" docker="0"`,
		}
		if !slices.Equal(got, want) {
			t.Errorf("diffEnv() = %v, want %v", got, want)
		}
	})

	t.Run("allowlisted key with unexpected value on Docker is reported", func(t *testing.T) {
		chart := map[string]string{"RUNTIME_SUITE_RUN": "^TestRuntimeSuite$"}
		docker := map[string]string{"RUNTIME_SUITE_RUN": "^Other$", "SIGTERM_EXIT_DELAY": "10"}
		got := diffEnv(chart, docker, allowed)
		want := []string{
			`  RUNTIME_SUITE_RUN: chart="^TestRuntimeSuite$" docker="^Other$"`,
			`  SIGTERM_EXIT_DELAY: chart=null docker="10"`,
		}
		if !slices.Equal(got, want) {
			t.Errorf("diffEnv() = %v, want %v", got, want)
		}
	})
}
