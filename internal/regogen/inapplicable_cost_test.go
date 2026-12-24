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

//go:build unix && complexity

package regogen

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// inappCostEnv names the variable that holds, as JSON, the inappCost that
// TestTheSelectionOfPoliciesIsNotRepeatedForEachItem answers when it runs as
// a process of its own.
const inappCostEnv = "INAPPLICABLE_COST"

// inappCost is a bulk request over Items items of type doc, answered Times
// times, over Policies policies of the row Row.
type inappCost struct {
	Row                    string
	Policies, Items, Times int
}

// inappCostRow builds the set i, whose target or rule is false for the
// request.
type inappCostRow struct {
	name string
	// equality is set where the target compares the type with one value,
	// so an index by the type leaves the set out.
	equality bool
	// operations is set where each item names an operation of its own.
	operations bool
	build      func(id string, i int) string
}

var inappCostRows = []inappCostRow{
	{"a type", true, false, func(id string, i int) string {
		return inappAllow(id, fmt.Sprintf("resourceType == 't%d'", i), "resource.b == 'x'")
	}},
	{"a type and a role", true, false, func(id string, i int) string {
		return inappAllow(id, fmt.Sprintf("resourceType == 'other' AND subject.roles NOT CONTAINS 'q%d'", i), "resource.b == 'x'")
	}},
	{"a list of types", false, false, func(id string, i int) string {
		return inappAllow(id, fmt.Sprintf("resourceType IN 't%d', 'u%[1]d'", i), "resource.b == 'x'")
	}},
	{"any type but the request's", false, false, func(id string, i int) string {
		return inappAllow(id, fmt.Sprintf("resourceType != 'doc' AND resource.a != 'a%d'", i), "resource.b == 'x'")
	}},
	{"a list of types, an operation for each item", false, true, func(id string, i int) string {
		return inappAllow(id, fmt.Sprintf("resourceType IN 't%d', 'u%[1]d'", i), "resource.b == 'x'")
	}},
	{"any type but the request's, an operation for each item", false, true, func(id string, i int) string {
		return inappAllow(id, "resourceType != 'doc'", fmt.Sprintf("resource.b == 'x%d'", i))
	}},
	{"an access check of one operation", false, false, func(id string, i int) string {
		return inappAllow(id, "operation == 'read'", fmt.Sprintf("resource.b == 'x%d' OR subject allowed 'write' on resource", i))
	}},
}

func (c inappCost) answer(t *testing.T) {
	t.Helper()
	row := slices.IndexFunc(inappCostRows, func(r inappCostRow) bool { return r.name == c.Row })
	sets := []string{inappAllow("write", "operation == 'write'", "resource.a == 'x'")}
	for i := range c.Policies {
		sets = append(sets, inappCostRows[row].build(fmt.Sprintf("s%d", i), i))
	}
	m := inappLoad(t, sets)
	r := inappRequest{claims: inappClaims}
	for i := range c.Items {
		operation := "read"
		if inappCostRows[row].operations {
			operation = fmt.Sprintf("op%d", i)
		}
		r.items = append(r.items, inappItem(t, operation, fmt.Sprintf(`{"id": "i%d", "a": "x", "b": "y"}`, i)))
	}
	for range c.Times {
		m.answer(t, inappBulk, r)
	}
}

// inappStatements sums the statements a coverage profile in the mode count
// reports, each as often as it ran.
func inappStatements(t *testing.T, profile string) int {
	t.Helper()
	data, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	_, blocks, ok := strings.Cut(string(data), "mode: count\n")
	if !ok {
		t.Fatalf("%s is not a coverage profile in the mode count: %.100q", profile, data)
	}
	n := 0
	for line := range strings.Lines(blocks) {
		var statements, count int
		if _, err := fmt.Sscan(line[strings.Index(line, " "):], &statements, &count); err != nil {
			t.Fatalf("block %q of %s: %v", line, profile, err)
		}
		n += statements * count
	}
	return n
}

// inappCostKnown lists the rows of
// TestTheSelectionOfPoliciesIsNotRepeatedForEachItem that fail today.
var inappCostKnown = map[string]string{}

// The items share the type, and the operation too where a row does not give
// each its own, so what depends on the type alone is decided once. The cost is
// the number of statements of this package that the answer runs, which a binary
// built with -cover counts.
func TestTheSelectionOfPoliciesIsNotRepeatedForEachItem(t *testing.T) {
	if text := os.Getenv(inappCostEnv); text != "" {
		var c inappCost
		if err := json.Unmarshal([]byte(text), &c); err != nil {
			t.Fatal(err)
		}
		c.answer(t)
		return
	}
	bin := filepath.Join(t.TempDir(), "regogen.test")
	build := exec.Command("go", "test", "-c", "-tags", "complexity", "-cover", "-covermode=count", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go test -c: %v\n%s", err, out)
	}
	run := func(c inappCost) int {
		text, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		profile := filepath.Join(t.TempDir(), "profile")
		cmd := exec.Command(bin, "-test.run=^"+t.Name()+"$", "-test.coverprofile="+profile)
		cmd.Env = append(os.Environ(), inappCostEnv+"="+string(text))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%+v: %v\n%s", c, err, out)
		}
		return inappStatements(t, profile)
	}
	// perPolicy is what one more policy adds to an answer for the items.
	const n = 100
	perPolicy := func(row string, items int) int {
		answer := func(policies int) int {
			return run(inappCost{row, policies, items, 2}) - run(inappCost{row, policies, items, 1})
		}
		return (answer(2*n) - answer(n)) / n
	}
	seen := map[string][]string{}
	for _, row := range inappCostRows {
		one, fifty := perPolicy(row.name, 1), perPolicy(row.name, 50)
		t.Logf("%s: %d statements per policy for one item, %d for 50", row.name, one, fifty)
		if row.equality && one > 0 {
			seen[row.name+" | one item"] = []string{fmt.Sprintf("%d statements per policy, want 0", one)}
		}
		if fifty > 2*one {
			seen[row.name+" | 50 items"] = []string{fmt.Sprintf("%d statements per policy, want at most %d, twice those for one item", fifty, 2*one)}
		}
	}
	checkKnown(t, "inappCostKnown", inappCostKnown, seen)
}
