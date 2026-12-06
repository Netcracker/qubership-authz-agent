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
	"bytes"
	"encoding/json"
	"maps"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

// chartDir is the directory of the agent's chart.
var chartDir = filepath.Join("..", "..", "helm-templates", "authz-agent")

// sizing holds the four keys that the chart schema requires and values.yaml
// leaves to a resource profile.
var sizing = map[string]any{"CPU_REQUEST": "350m", "CPU_LIMIT": "400m", "MEMORY_REQUEST": "364Mi", "MEMORY_LIMIT": "700Mi"}

// chart is the agent's chart as Helm reads it before it renders: the compiled
// values schema, and the values of values.yaml with sizing.
type chart struct {
	schema *jsonschema.Schema
	// top is the schema document, and properties its properties, with
	// numbers as json.Number.
	top        map[string]any
	properties map[string]map[string]any
	// values are the values Helm validates without a values file of the
	// operator's, with numbers as float64, as Helm reads them.
	values map[string]any
	// keys are the values keys that are agent variables, in order.
	keys []string
}

// readChart compiles the chart schema as Helm 3.19 and Helm 4 compile it, with
// the same library and its default regular expressions, and reads values.yaml.
func readChart(t *testing.T) chart {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(chartDir, "values.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("file:///values.schema.json", document); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("file:///values.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	c := chart{schema: schema, properties: map[string]map[string]any{}, values: readValues(t)}
	c.top, _ = document.(map[string]any)
	properties, _ := c.top["properties"].(map[string]any)
	for name, property := range properties {
		c.properties[name], _ = property.(map[string]any)
	}
	read := agentVariables()
	for name := range c.properties {
		if read[name] {
			c.keys = append(c.keys, name)
		}
	}
	for name := range c.values {
		if read[name] && !slices.Contains(c.keys, name) {
			c.keys = append(c.keys, name)
		}
	}
	slices.Sort(c.keys)
	return c
}

// readValues reads values.yaml and adds sizing. A number becomes a float64, as
// it does when Helm converts a values file to JSON.
func readValues(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(chartDir, "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	asJSON, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := json.Unmarshal(asJSON, &values); err != nil {
		t.Fatal(err)
	}
	maps.Copy(values, sizing)
	return values
}

// with returns the chart's values with key set to p, or without key where p is
// unset, as Helm coalesces a values file that sets the key to null.
func (c chart) with(key string, p probe) map[string]any {
	values := maps.Clone(c.values)
	if p.unset {
		delete(values, key)
	} else {
		values[key] = p.value
	}
	return values
}

// probe is one value of a values key: the value a values file holds, as Helm
// reads it, and the text an operator sets as the variable to mean the same
// value. An unset probe removes the key from the values and leaves the
// variable unset.
type probe struct {
	value any
	raw   string
	unset bool
	// shown is the value as the test names it: a number as written, a string
	// quoted.
	shown string
}

func (p probe) String() string {
	if p.unset {
		return "unset"
	}
	return p.shown
}

// environ is the environment in which loadConfig reads p as key.
func (p probe) environ(key string) []string {
	if p.unset {
		return nil
	}
	return []string{key + "=" + p.raw}
}

// numberProbe is the number written as literal. Helm reads it as a float64;
// the operator who means it writes its integer in decimal, or the literal
// where it is no integer.
func numberProbe(literal string) probe {
	value, err := strconv.ParseFloat(literal, 64)
	if err != nil {
		panic(literal + ": " + err.Error())
	}
	raw := literal
	if exact, ok := new(big.Rat).SetString(literal); ok && exact.IsInt() {
		raw = exact.Num().String()
	}
	return probe{value: value, raw: raw, shown: literal}
}

func stringProbe(s string) probe {
	return probe{value: s, raw: s, shown: strconv.Quote(s)}
}

// probes are the values that TestLoadConfig_AgreesWithTheChartSchema checks for
// key: the values of each JSON type that its schema allows, and unset. A
// values file holds typed values and an environment text, so a value of
// another type, which the schema refuses for its type, says nothing about the
// agent.
func (c chart) probes(t *testing.T, key string) []probe {
	t.Helper()
	var types []string
	switch kind := c.properties[key]["type"].(type) {
	case string:
		types = []string{kind}
	case []any:
		for _, k := range kind {
			s, _ := k.(string)
			types = append(types, s)
		}
	}
	var probes []probe
	for _, kind := range types {
		switch kind {
		case "integer", "number":
			for _, literal := range c.numberLiterals() {
				probes = append(probes, numberProbe(literal))
			}
		case "boolean":
			probes = append(probes, probe{value: true, raw: "true", shown: "true"}, probe{value: false, raw: "false", shown: "false"})
		case "string":
			for _, s := range c.stringValues() {
				probes = append(probes, stringProbe(s))
			}
		default:
			t.Errorf("%s: the chart schema gives it the type %q, for which this test has no probes", key, kind)
		}
	}
	if len(types) == 0 {
		t.Errorf("%s: the chart schema gives it no type, so this test has no probes for it", key)
	}
	return append(probes, probe{unset: true})
}

// numberLiterals are the numbers each integer key is probed with: each bound
// of the schema and of the agent, with its neighbors, the defaults and the
// examples of the schema, and numbers that Helm reads otherwise than they are
// written.
func (c chart) numberLiterals() []string {
	literals := []string{
		"-1", "0", "1",
		strconv.FormatInt(maxSeconds, 10), strconv.FormatInt(maxSeconds+1, 10),
		strconv.Itoa(maxRetries), strconv.Itoa(maxRetries + 1),
		strconv.FormatInt(math.MaxInt64, 10), "9223372036854775808",
		// Helm reads each of these as a float64 and renders it with int64.
		"1.0", "-0", "1e+06", "9007199254740993", "1.5",
	}
	for _, key := range c.keys {
		property := c.properties[key]
		for _, keyword := range []string{"minimum", "maximum"} {
			if bound, ok := property[keyword].(json.Number); ok {
				n, _ := new(big.Int).SetString(bound.String(), 10)
				for _, d := range []int64{-1, 0, 1} {
					literals = append(literals, new(big.Int).Add(n, big.NewInt(d)).String())
				}
			}
		}
		for _, v := range annotated(property) {
			if n, ok := v.(json.Number); ok {
				literals = append(literals, n.String())
			}
		}
	}
	slices.Sort(literals)
	return slices.Compact(literals)
}

// stringValues are the strings each string key is probed with: the enum members,
// defaults, and examples of the schema with their case variants, each level
// name, one URL for each rule the agent checks a URL by, and text that resembles
// another type.
func (c chart) stringValues() []string {
	values := []string{"", " ", "verbose", "trace", " info", "info ", "1e+06", " 5", "+5", "TRUE", "${PAP_HOST}"}
	values = append(values, urlProbes...)
	var named []string
	named = append(named, logLevels...)
	for _, key := range c.keys {
		property := c.properties[key]
		enum, _ := property["enum"].([]any)
		for _, v := range append(enum, annotated(property)...) {
			if s, ok := v.(string); ok {
				named = append(named, s)
			}
		}
	}
	for _, s := range named {
		values = append(values, s, strings.ToUpper(s))
		if s != "" {
			values = append(values, strings.ToUpper(s[:1])+s[1:])
		}
	}
	slices.Sort(values)
	return slices.Compact(values)
}

// annotated are the default and the examples of property.
func annotated(property map[string]any) []any {
	examples, _ := property["examples"].([]any)
	if v, ok := property["default"]; ok {
		return append([]any{v}, examples...)
	}
	return examples
}

// urlProbes are a URL for each rule of urlForm, on either side of it, and URLs
// that hold each kind of character the agent allows in the host and the path.
var urlProbes = []string{
	"http://h", "HTTPS://h:1/p", "https://a.b-c_d~e:8443", "http://h:65535", "http://h:", "http://h/", "http://h//",
	"http://[::1]:8080/", "http://[fe80::1%25en0]:8080/", "http://h!$&'()*+,;=", "http://h/[x]",
	"http://h/a@b", "http://h/%2F", "http://h/AZaz09-._~!$&'()*+,;=:@%2F",
	"http://h:0", "http://h:65536", "http://:80", "http://", "http:///p",
	"http://u@h", "http://u:p@h", "http://h?x=1", "http://h#f",
	"http://h/{", "http://h/ a", "http://h/é", " http://h", "http://h ",
	"ftp://h", "h", "//h", "1http://h", "http://[::1", "http://h/%zz",
}

// probedKeywords are the keywords of a schema property that the probes of
// [chart.probes] reach, or that check nothing.
var probedKeywords = map[string]bool{
	"$id": true, "title": true, "description": true, "default": true, "examples": true, "envSpecific": true, "internal": true,
	"type": true, "minimum": true, "maximum": true, "enum": true, "pattern": true,
}

// topKeywords are the top-level keywords of the chart schema that the probes
// reach, or that check nothing: required, because unset is a probe of every
// key. A condition that reads another key, such as if or allOf, needs probes
// that set the keys it reads.
var topKeywords = map[string]bool{
	"$schema": true, "$id": true, "type": true, "title": true, "description": true,
	"required": true, "additionalProperties": true, "properties": true, "definitions": true,
}

// urlChecksLeftToTheAgent are the refusals of a URL setting that the pattern
// of the chart schema leaves to the agent, which checks the host, the port,
// and the percent-escapes after it parses the URL.
var urlChecksLeftToTheAgent = []string{"has no host", "has a port outside 1 to 65535", "does not parse as a URL"}

// urlVariable reports whether loadConfig reads name as a URL setting: one whose
// refusal ends with urlForm.
func urlVariable(name string) bool {
	_, err := loadConfig([]string{name + "=x"})
	return err != nil && strings.HasSuffix(err.Error(), urlForm)
}

// TestLoadConfig_AgreesWithTheChartSchema checks each probe of a values key
// that is an agent variable twice: in a whole values document against the
// chart schema, with the library and the number type Helm uses, and as the
// variable against loadConfig. The schema refuses what the agent refuses, and
// accepts what the agent accepts, except a URL that the agent refuses for a
// reason in urlChecksLeftToTheAgent.
func TestLoadConfig_AgreesWithTheChartSchema(t *testing.T) {
	c := readChart(t)
	if len(c.keys) == 0 {
		t.Fatal("no values key of the chart is a variable that loadConfig reads")
	}
	for keyword := range c.top {
		if !topKeywords[keyword] {
			t.Errorf("the chart schema has the top-level keyword %q, which no probe of this test is chosen for: each probe changes one key over the defaults", keyword)
		}
	}
	left := map[string]bool{}
	for _, key := range c.keys {
		if c.properties[key] == nil {
			t.Errorf("%s: the chart passes it to the agent, but the chart schema has no property for it", key)
			continue
		}
		for keyword := range c.properties[key] {
			if !probedKeywords[keyword] {
				t.Errorf("%s: the chart schema checks it with %q, which no probe of this test is chosen for", key, keyword)
			}
		}
		for _, p := range c.probes(t, key) {
			schemaErr := c.schema.Validate(c.with(key, p))
			_, agentErr := loadConfig(p.environ(key))
			switch {
			case schemaErr != nil && agentErr == nil:
				t.Errorf("%s %v: the chart schema refuses it, but loadConfig accepts it\n%v", key, p, schemaErr)
			case schemaErr == nil && agentErr != nil:
				if reason := leftToTheAgent(key, agentErr); reason != "" {
					left[key+" "+reason] = true
					continue
				}
				t.Errorf("%s %v: the chart schema accepts it, but loadConfig refuses it: %v", key, p, agentErr)
			}
		}
	}
	for _, key := range c.keys {
		if !urlVariable(key) {
			continue
		}
		for _, reason := range urlChecksLeftToTheAgent {
			if !left[key+" "+reason] {
				t.Errorf("%s: no probe that the chart schema accepts is refused because it %s; drop the reason from urlChecksLeftToTheAgent if the schema checks it now", key, reason)
			}
		}
	}
}

// leftToTheAgent is the reason in urlChecksLeftToTheAgent for which loadConfig
// refused the URL setting key, or "".
func leftToTheAgent(key string, err error) string {
	if !urlVariable(key) {
		return ""
	}
	for _, reason := range urlChecksLeftToTheAgent {
		if strings.Contains(err.Error(), key+" "+reason) {
			return reason
		}
	}
	return ""
}
