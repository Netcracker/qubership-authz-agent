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
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// writeTestModule creates a standalone Go module in a temporary directory,
// chdirs into it, and disables go.work so go test runs against the fixture.
func writeTestModule(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	t.Chdir(root)
	t.Setenv("GOWORK", "off")
	for rel, content := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestParseCoverProfile_MarksExecutedLinesWithRepoRelativeKeys(t *testing.T) {
	profile := strings.Join([]string{
		"mode: set",
		"",
		"malformed-line",
		"nocolon 1 1",
		":1.1,2.1 1 1",
		"authz-agent/bad.go:1.1 1 1",
		"authz-agent/bad.go:1,2.1 1 1",
		"authz-agent/bad.go:1.1,2 1 1",
		"authz-agent/bad.go:x.1,2.1 1 1",
		"authz-agent/bad.go:1.1,y.1 1 1",
		"authz-agent/bad.go:0.1,2.1 1 1",
		"authz-agent/bad.go:30.1,29.1 1 1",
		"authz-agent/internal/regogen/filtertext.go:10.2,12.15 2 1",
		"authz-agent/internal/regogen/filtertext.go:20.2,22.5 1 0",
		"authz-agent/sub/report.go:5.1,5.20 1 3",
		"a/b/f.go:8.1,8.10 1 1",
		`other/pkg\file.go:7.1,7.5 1 1`,
	}, "\n")
	modules := []moduleDir{
		{path: "authz-agent", relDir: "."},
		{path: "authz-agent/sub", relDir: "tools/submod"},
		{path: "a", relDir: "."},
		{path: "a/b", relDir: "a/c"},
	}
	got := parseCoverProfile([]byte(profile), modules)

	tests := []struct {
		name string
		file string
		line int
		want bool
	}{
		{"first line of covered block", "internal/regogen/filtertext.go", 10, true},
		{"middle line of covered block", "internal/regogen/filtertext.go", 11, true},
		{"last line of covered block", "internal/regogen/filtertext.go", 12, true},
		{"line before covered block", "internal/regogen/filtertext.go", 9, false},
		{"line after covered block", "internal/regogen/filtertext.go", 13, false},
		{"uncovered block with count zero", "internal/regogen/filtertext.go", 21, false},
		{"workspace submodule maps via longest prefix to repo-relative dir", "tools/submod/report.go", 5, true},
		{"workspace submodule does not match shorter root prefix", "sub/report.go", 5, false},
		{"rewritten submodule path is not rewritten again by shorter prefix", "a/c/f.go", 8, true},
		{"unmatched module keeps normalized path", "other/pkg/file.go", 7, true},
		{"leading dot-slash normalized", "./internal/regogen/filtertext.go", 10, true},
		{"zero start line ignored", "bad.go", 1, false},
		{"inverted line range ignored", "bad.go", 30, false},
		{"leading colon ignored", "", 1, false},
		{"malformed lines do not record line zero", ".", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if actual := got.has(tt.file, tt.line); actual != tt.want {
				t.Errorf("coverSet.has(%q, %d) = %v, want %v", tt.file, tt.line, actual, tt.want)
			}
		})
	}
	if _, exists := got["bad.go"]; exists {
		t.Errorf("parseCoverProfile() recorded malformed bad.go entry: %v", got["bad.go"])
	}
}

func TestParseCoverBlock_ValidatesBoundariesAndOverflows(t *testing.T) {
	maxInt := fmt.Sprintf("%d", math.MaxInt)
	tests := []struct {
		name      string
		spec      string
		wantFile  string
		wantStart int
		wantEnd   int
		wantOK    bool
	}{
		{"minimum valid start line", "authz-agent/ok.go:1.1,2.1", "authz-agent/ok.go", 1, 2, true},
		{"single-line block", "authz-agent/ok.go:5.1,5.20", "authz-agent/ok.go", 5, 5, true},
		{"zero start line rejected", "authz-agent/bad.go:0.1,2.1", "", 0, 0, false},
		{"inverted line range rejected", "authz-agent/bad.go:30.1,29.1", "", 0, 0, false},
		{"start overflow with maxInt end rejected", "authz-agent/bad.go:99999999999999999999.1," + maxInt + ".1", "", 0, 0, false},
		{"end overflow with valid start rejected", "authz-agent/bad.go:1.1,99999999999999999999.1", "", 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, start, end, ok := parseCoverBlock(tt.spec)
			if file != tt.wantFile || start != tt.wantStart || end != tt.wantEnd || ok != tt.wantOK {
				t.Errorf("parseCoverBlock(%q) = (%q, %d, %d, %v), want (%q, %d, %d, %v)",
					tt.spec, file, start, end, ok, tt.wantFile, tt.wantStart, tt.wantEnd, tt.wantOK)
			}
		})
	}
}

func TestParseWorkspaceModules_MapsSubmodulesAndIgnoresMalformedOrParentDirs(t *testing.T) {
	cwd := filepath.Join(string(filepath.Separator), "repo")
	out := strings.Join([]string{
		"malformed",
		"\t" + filepath.Join(cwd, "empty"),
		"authz-agent\t" + cwd,
		"authz-agent/tools/mutationreport\t" + filepath.Join(cwd, "tools", "mutationreport"),
		"example.com/outside\t" + filepath.Join(string(filepath.Separator), "outside"),
	}, "\n")
	got := parseWorkspaceModules(cwd, []byte(out))
	want := []moduleDir{
		{path: "authz-agent", relDir: "."},
		{path: "authz-agent/tools/mutationreport", relDir: filepath.Join("tools", "mutationreport")},
		{path: "example.com/outside", relDir: "."},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("parseWorkspaceModules() = %+v, want %+v", got, want)
	}
}

func TestIsTestFuncName_FollowsGoTestingRule(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"Test", true},
		{"TestScaling", true},
		{"Test_underscore", true},
		{"Test123", true},
		{"Testhelper", false},
		{"BenchmarkFoo", false},
		{"helper", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isTestFuncName(tt.name); got != tt.want {
				t.Errorf("isTestFuncName(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestComplexityTestsInDir_SelectsOnlyComplexityTaggedTestFunctions(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "00_dir_test.go"), 0o700); err != nil {
		t.Fatal(err)
	}
	otherOS := "windows"
	if runtime.GOOS == "windows" {
		otherOS = "linux"
	}
	files := map[string]string{
		"01_plain_test.go": `package p
import "testing"
func TestPlain(t *testing.T) {}
`,
		"02_integration_test.go": `//go:build integration

package p
import "testing"
func TestIntegration(t *testing.T) {}
`,
		"03_other_os_cost_test.go": "//go:build " + otherOS + " && complexity\n\npackage p\nimport \"testing\"\nfunc TestOtherOS(t *testing.T) {}\n",
		"04_prod_complexity.go": `//go:build complexity

package p
func TestNotATestFile() {}
`,
		"05_cost_test.go": `//go:build complexity

package p
import "testing"

type helper struct{}
func (helper) TestMethod(t *testing.T) {}
func Testhelper(t *testing.T) {}
func TestBeta(t *testing.T) {}
func TestAlpha(t *testing.T) {}
`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := complexityTestsInDir(dir)
	if err != nil {
		t.Fatalf("complexityTestsInDir() error = %v", err)
	}
	want := "[TestAlpha TestBeta]"
	if fmt.Sprint(got) != want {
		t.Errorf("complexityTestsInDir() = %v, want %s", got, want)
	}
}

func TestComplexityTestsInDir_ErrorsOnUnreadableInput(t *testing.T) {
	t.Run("missing directory", func(t *testing.T) {
		if _, err := complexityTestsInDir(filepath.Join(t.TempDir(), "missing")); err == nil {
			t.Errorf("complexityTestsInDir(missing) error = nil, want error")
		}
	})
	t.Run("malformed test file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bad_test.go"), []byte("//go:build complexity\n\npackage p\nfunc TestBroken( {\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := complexityTestsInDir(dir); err == nil {
			t.Errorf("complexityTestsInDir(malformed) error = nil, want parse error")
		}
	})
}

func TestCollectComplexityCoverage_CoversLinesExecutedByComplexityTests(t *testing.T) {
	writeTestModule(t, map[string]string{
		"go.mod":  "module example.com/demo\n\ngo 1.26.8\n",
		"root.go": "package demo\n\nfunc RootCovered() int { return 7 }\n",
		"root_cost_test.go": `//go:build complexity

package demo
import "testing"
func TestRootGrowth(t *testing.T) {
	if RootCovered() != 7 {
		t.Fatal("unexpected")
	}
}
`,
		"a_plain/plain.go": "package plain\n\nfunc P() int { return 1 }\n",
		"a_plain/plain_test.go": `package plain
import (
	"os"
	"testing"
)
func TestMain(m *testing.M) {
	os.Exit(1)
}
`,
		"b_pkg/work.go": `package pkg

func Covered(n int) int {
	if n > 0 {
		return n + 1
	}
	return 0
}

func Uncovered(n int) int {
	return n * 2
}
`,
		"b_pkg/work_test.go": `package pkg
import "testing"
func TestUncoveredInDefault(t *testing.T) {
	if Covered(0) != 0 {
		t.Fatal("unexpected")
	}
}
`,
		"b_pkg/cost_test.go": `//go:build complexity

package pkg
import "testing"
func TestCoveredGrowth(t *testing.T) {
	if Covered(3) != 4 {
		t.Fatal("unexpected")
	}
}
`,
		"c_bad/work.go":      "package cbad\n\nfunc B() int { return 1 }\n",
		"c_bad/cost_test.go": "//go:build complexity\n\npackage cbad\nfunc TestBroken( {\n",
	})

	t.Run("root and subpackage coverage", func(t *testing.T) {
		covered, warnings := collectComplexityCoverage([]mutant{
			{File: "a_plain/plain.go", Line: 3, Mutator: "statement/return"},
			{File: "root.go", Line: 3, Mutator: "statement/return"},
			{File: "b_pkg/work.go", Line: 5, Mutator: "arithmetic/base"},
			{File: "b_pkg/work.go", Line: 11, Mutator: "arithmetic/base"},
		})
		if len(warnings) != 0 {
			t.Fatalf("collectComplexityCoverage() warnings = %v, want none", warnings)
		}
		if !covered.has("root.go", 3) {
			t.Errorf("covered.has(root.go, 3) = false, want true")
		}
		if !covered.has("b_pkg/work.go", 5) {
			t.Errorf("covered.has(b_pkg/work.go, 5) = false, want true (executed by TestCoveredGrowth)")
		}
		if covered.has("b_pkg/work.go", 11) {
			t.Errorf("covered.has(b_pkg/work.go, 11) = true, want false (not executed by TestCoveredGrowth)")
		}
	})

	t.Run("errored, empty, missing, and malformed packages produce no run", func(t *testing.T) {
		covered, warnings := collectComplexityCoverage([]mutant{
			{File: "b_pkg/work.go", Line: 5, Mutator: "arithmetic/base", errored: true},
			{File: "", Line: 3, Mutator: "statement/return"},
			{File: "missing_pkg/work.go", Line: 1, Mutator: "statement/return"},
			{File: "c_bad/work.go", Line: 3, Mutator: "statement/return"},
		})
		if len(covered) != 0 || len(warnings) != 0 {
			t.Errorf("collectComplexityCoverage(skipped inputs) = (%v, %v), want empty", covered, warnings)
		}
	})
}

func TestCollectComplexityCoverage_ReportsWarningAndContinuesToNextPackage(t *testing.T) {
	writeTestModule(t, map[string]string{
		"go.mod":  "module example.com/demo\n\ngo 1.26.8\n",
		"root.go": "package demo\n\nfunc R() int { return 1 }\n",
		"root_cost_test.go": `//go:build complexity

package demo
import "testing"
func TestRootFails(t *testing.T) {
	t.Fatal("root cost exceeded")
}
`,
		"a_fail/work.go": "package afail\n\nfunc F() int { return 1 }\n",
		"a_fail/cost_test.go": `//go:build complexity

package afail
import "testing"
func TestFails(t *testing.T) {
	t.Fatal("cost exceeded")
}
`,
		"b_ok/work.go": "package bok\n\nfunc Ok() int { return 2 }\n",
		"b_ok/cost_test.go": `//go:build complexity

package bok
import "testing"
func TestOk(t *testing.T) {
	if Ok() != 2 {
		t.Fatal("unexpected")
	}
}
`,
	})

	covered, warnings := collectComplexityCoverage([]mutant{
		{File: "root.go", Line: 3, Mutator: "statement/return"},
		{File: "a_fail/work.go", Line: 3, Mutator: "statement/return"},
		{File: "b_ok/work.go", Line: 3, Mutator: "statement/return"},
	})
	if len(warnings) != 2 {
		t.Fatalf("len(warnings) = %d (%v), want 2", len(warnings), warnings)
	}
	if !strings.Contains(warnings[0], "Complexity test coverage for . failed") {
		t.Errorf("warnings[0] = %q, want warning naming root package .", warnings[0])
	}
	if !strings.Contains(warnings[1], "Complexity test coverage for ./a_fail failed") || !strings.Contains(warnings[1], "FAIL") {
		t.Errorf("warnings[1] = %q, want warning naming ./a_fail with go test output", warnings[1])
	}
	if covered.has("a_fail/work.go", 3) {
		t.Errorf("covered.has(a_fail/work.go, 3) = true, want false when complexity test fails")
	}
	if !covered.has("b_ok/work.go", 3) {
		t.Errorf("covered.has(b_ok/work.go, 3) = false, want true for ./b_ok after ./a_fail fails")
	}
}
