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
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// knownSettingsDrift lists the settings drift the tests in this file find
// today, keyed by the case name they report. Each entry is a known defect:
// the test logs it instead of failing, and fails once the entry no longer
// matches anything, so that the change that fixes the defect also removes the
// entry.
var knownSettingsDrift = map[string]string{}

// reportSettingsDrift fails the test for every case in found that
// knownSettingsDrift does not list, and logs the listed ones. It also fails
// for every entry of knownSettingsDrift whose name starts with one of
// prefixes (the kinds of case the calling test reports) and that found does
// not contain.
func reportSettingsDrift(t *testing.T, found map[string]string, prefixes ...string) {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(found)) {
		if defect, ok := knownSettingsDrift[name]; ok {
			t.Logf("known drift %q (%s): %s", name, defect, found[name])
			continue
		}
		t.Errorf("%s: %s", name, found[name])
	}
	for _, name := range slices.Sorted(maps.Keys(knownSettingsDrift)) {
		_, ok := found[name]
		if !ok && slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
			t.Errorf("%q no longer drifts; remove it from knownSettingsDrift", name)
		}
	}
}

// readmeSetting is one variable of the configuration table in README.md:
// its default, "" where the row says empty, and the text of its Meaning
// column.
type readmeSetting struct {
	def, meaning string
}

// readmeRow matches a row of the configuration table whose first cell names
// one or more environment variables. It captures the names, the defaults, and
// the Meaning cell.
var readmeRow = regexp.MustCompile("(?m)^\\| (`[A-Z][A-Z0-9_]+`(?:, `[A-Z][A-Z0-9_]+`)*) \\| ([^|]*) \\| [^|]* \\| (.*) \\|$")

var backticked = regexp.MustCompile("`([^`]*)`")

// readmeSettings parses the configuration table of README.md. A row that
// names several variables gives their defaults in the same order.
func readmeSettings(t *testing.T) map[string]readmeSetting {
	t.Helper()
	raw := readFile(t, "README.md")
	settings := map[string]readmeSetting{}
	for _, row := range readmeRow.FindAllStringSubmatch(raw, -1) {
		names := backticked.FindAllStringSubmatch(row[1], -1)
		defs := backticked.FindAllStringSubmatch(row[2], -1)
		if strings.TrimSpace(row[2]) != "empty" && len(defs) != len(names) {
			t.Fatalf("README.md row %q gives %d defaults for %d variables", row[0], len(defs), len(names))
		}
		for i, name := range names {
			def := ""
			if strings.TrimSpace(row[2]) != "empty" {
				def = defs[i][1]
			}
			settings[name[1]] = readmeSetting{def: def, meaning: row[3]}
		}
	}
	if len(settings) == 0 {
		t.Fatalf("README.md has no row matching %s; the configuration table changed its format", readmeRow)
	}
	return settings
}

// chartEnvEntry matches the line of deployment.yaml that names an environment
// variable of the container, and captures the name.
var chartEnvEntry = regexp.MustCompile(`(?m)^\s*- name: ([A-Z][A-Z0-9_]+)\s*$`)

// The template is read as text, so an entry counts under any condition of the
// template. TestChart_RendersWhatTheAgentReads checks what the chart renders,
// and needs helm and the build tag charttest.
func TestSettingsDrift_TheChartHasAnEntryForExactlyTheVariablesTheAgentReads(t *testing.T) {
	entries := map[string]bool{}
	for _, m := range chartEnvEntry.FindAllStringSubmatch(readFile(t, chartDir+"/templates/deployment.yaml"), -1) {
		entries[m[1]] = true
	}
	read := agentVariables()
	found := map[string]string{}
	for name := range read {
		if !entries[name] {
			found["unrendered "+name] = "loadConfig reads it, and deployment.yaml has no env entry for it"
		}
	}
	for name := range entries {
		if !read[name] {
			found["unread "+name] = "deployment.yaml has an env entry for it, and loadConfig never reads it"
		}
	}
	reportSettingsDrift(t, found, "unrendered ", "unread ")
}

// Setting a variable to the default its README row gives leaves the
// configuration as it is with the variable unset.
func TestSettingsDrift_TheDocumentedDefaultIsTheDefault(t *testing.T) {
	env := newAgentEnv(t)
	for name, s := range readmeSettings(t) {
		want, err := env.load(name)
		if err != nil {
			t.Fatalf("loadConfig without %s: %v", name, err)
		}
		got, err := env.load(name, name+"="+s.def)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("loadConfig with %s=%q = %+v, %v; want the configuration without it, %+v", name, s.def, got, err, want)
		}
	}
}

// emptyMeaning matches a Meaning cell that states what the empty value
// does, in a clause that opens with "empty": "empty disables the pull".
// "It may not be empty" states no meaning.
var emptyMeaning = regexp.MustCompile(`(?i)(^|[;.] )empty\b`)

// A boundary value that loadConfig accepts, so that the configuration
// differs from the one with the variable unset, has a meaning only where the
// README row names it: a clause opening with "empty" for "", `0` for 0. A
// value loadConfig refuses has none to document.
func TestSettingsDrift_EveryAcceptedBoundaryValueIsDocumented(t *testing.T) {
	doc := readmeSettings(t)
	env := newAgentEnv(t)
	found := map[string]string{}
	for name := range agentVariables() {
		row, ok := doc[name]
		if !ok {
			continue // reported by TestSettingsTable_NamesEverySettingTheAgentReads
		}
		unset, err := env.load(name)
		if err != nil {
			t.Fatalf("loadConfig without %s: %v", name, err)
		}
		probes := map[string]bool{"": emptyMeaning.MatchString(row.meaning)}
		if _, err := strconv.Atoi(row.def); err == nil {
			probes["0"] = strings.Contains(row.meaning, "`0`")
		}
		for value, named := range probes {
			got, err := env.load(name, name+"="+value)
			if named || err != nil || reflect.DeepEqual(got, unset) {
				continue
			}
			found["undocumented "+name+"="+printable(value)] = "loadConfig accepts it, and the README row does not say what it means"
		}
	}
	reportSettingsDrift(t, found, "undocumented ")
}

// printable spells value the way the case names in knownSettingsDrift do.
func printable(value string) string {
	if value == "" {
		return `""`
	}
	return value
}

// An error that refuses one variable opens with its name, followed by the
// value and what the variable accepts, or for a URL by the rule the value
// breaks, and names no other variable. The probes are values one of the kinds
// of setting refuses.
func TestSettingsDrift_EveryRefusalNamesItsVariable(t *testing.T) {
	read, env := agentVariables(), newAgentEnv(t)
	for name := range read {
		for _, value := range []string{"", "0", "-1", "soon", "1.5"} {
			_, err := env.load(name, name+"="+value)
			if err == nil {
				continue
			}
			want := name + "=" + strconv.Quote(value) + ": expected "
			if urlVariable(name) {
				want = name + " has no http or https scheme; "
			}
			if !strings.HasPrefix(err.Error(), want) {
				t.Errorf("loadConfig with %s=%q: error %q, want one that starts with %q", name, value, err, want)
			}
			for other := range read {
				if other != name && strings.Contains(err.Error(), other) {
					t.Errorf("loadConfig with %s=%q: error %q also names %s", name, value, err, other)
				}
			}
		}
	}
}

var (
	valuesKey     = regexp.MustCompile(`(?m)^(AUTHZ_[A-Z0-9_]+):`)
	valuesUsedKey = regexp.MustCompile(`\.Values\.(AUTHZ_[A-Z0-9_]+)\b`)
)

// readFile returns the text of path, failing the test when it cannot.
func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Every AUTHZ_ key that values.yaml declares is declared in
// values.schema.json and read by a template, and every AUTHZ_ key a template
// reads is declared in values.yaml, so that no env entry renders empty.
// TestChart_RendersWhatTheAgentReads checks the entries themselves.
func TestSettingsDrift_EveryValueTheChartDeclaresIsSchematizedAndUsed(t *testing.T) {
	values := readFile(t, chartDir+"/values.yaml")
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal([]byte(readFile(t, chartDir+"/values.schema.json")), &schema); err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(chartDir + "/templates/*")
	if err != nil || len(paths) == 0 {
		t.Fatalf("templates of %s: %v, %d files", chartDir, err, len(paths))
	}
	used := map[string]bool{}
	for _, path := range paths {
		for _, m := range valuesUsedKey.FindAllStringSubmatch(readFile(t, path), -1) {
			used[m[1]] = true
		}
	}
	declared := map[string]bool{}
	for _, m := range valuesKey.FindAllStringSubmatch(values, -1) {
		declared[m[1]] = true
	}
	found := map[string]string{}
	for name := range declared {
		if _, ok := schema.Properties[name]; !ok {
			found["unschematized "+name] = "values.yaml declares it, and values.schema.json has no property for it"
		}
		if !used[name] {
			found["unused "+name] = "values.yaml declares it, and no template reads it"
		}
	}
	for name := range used {
		if !declared[name] {
			found["undeclared "+name] = "a template reads it, and values.yaml declares no default for it"
		}
	}
	reportSettingsDrift(t, found, "unschematized ", "unused ", "undeclared ")
}

// The lines README.md quotes under "configuration: " are the ones the agent
// logs for a value of the wrong form, a URL with a query, and a setting
// spelled in lower case, in this order.
func TestSettingsDrift_TheQuotedStartupErrorsAreTheOnesReturned(t *testing.T) {
	quoted := regexp.MustCompile("(?m)^configuration: .*$").FindAllString(readFile(t, "README.md"), -1)
	env := newAgentEnv(t)
	var want []string
	for _, entry := range []string{
		"AUTHZ_PAP_CLIENT_PULL_INTERVAL=2s",
		"AUTHZ_PAP_CLIENT_SOURCE_URL=http://policy-admin:8080?x=1",
		"authz_pap_client_pull_interval=30",
	} {
		_, err := env.load("", entry)
		if err == nil {
			t.Fatalf("loadConfig with %s: no error", entry)
		}
		want = append(want, "configuration: "+err.Error())
	}
	if !slices.Equal(quoted, want) {
		t.Errorf("README.md quotes\n%q\nwant\n%q", quoted, want)
	}
}
