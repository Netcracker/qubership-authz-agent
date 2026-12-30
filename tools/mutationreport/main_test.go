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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun_WritesTheWholeReportAndPrintsTheShortOne(t *testing.T) {
	dir := writeRun(t,
		`{"totalMutantsCount":1,"escapedCount":1}`,
		`{"mutants":[{"file":"a.go","line":1,"mutator":"branch/if","diff":"--- Original\n+++ New\n@@ -1,1 +1,1 @@\n-if ok {\n+if true {\n"}]}`,
		"Git diff filter active against \"abc\" (1 changed files)\nMutate \"a.go\"\nESCAPED a.go:1 (branch/if)\n")
	var stdout, stderr bytes.Buffer
	status := run([]string{"-dir", dir, "-base", "origin/main", "-merge-base", "abc", "-status", "4", "-diff-files", "1", "a.go"}, &stdout, &stderr)
	if status != 0 {
		t.Errorf("run() = %d, want 0 for a completed run; stderr: %s", status, stderr.String())
	}
	report, err := os.ReadFile(filepath.Join(dir, "report.txt"))
	if err != nil {
		t.Fatalf("report.txt: %v", err)
	}
	if !strings.Contains(string(report), "\n          +if true {\n") || !strings.Contains(string(report), "mutago prints each diff") {
		t.Errorf("report.txt =\n%s\nwant the mutant's diff and the note on mutago's diffs", report)
	}
	if !strings.Contains(stdout.String(), "Full report, with each mutant's diff") || strings.Contains(stdout.String(), "+if true {") ||
		strings.Contains(stdout.String(), "mutago prints each diff") {
		t.Errorf("stdout =\n%s\nwant the short report, without diffs, which points to the file", stdout.String())
	}
}

func TestRun_ReturnsThreeWhenAChangedFileWasNotReadByMutago(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), ".mutago.yml")
	if err := os.WriteFile(cfg, []byte("exclude_dirs: [test/]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := writeRun(t,
		`{"totalMutantsCount":1,"killedCount":1}`,
		"",
		"Git diff filter active against \"abc\" (3 changed files)\nMutate \"a.go\"\n")
	var stdout, stderr bytes.Buffer
	status := run([]string{"-dir", dir, "-base", "origin/main", "-status", "0", "-config", cfg, "-diff-files", "3", "a.go", "b.go", "test/skip.go"}, &stdout, &stderr)
	if status != 3 {
		t.Errorf("run() = %d, want 3 when b.go was not read; stdout:\n%s", status, stdout.String())
	}
	if !strings.Contains(stdout.String(), "Not mutated: mutago did not read these changed files:\n  b.go\n") {
		t.Errorf("stdout =\n%s\nwant b.go listed as not read", stdout.String())
	}
	if strings.Contains(stdout.String(), "test/skip.go") {
		t.Errorf("stdout =\n%s\nwant excluded test/skip.go omitted from unread files", stdout.String())
	}
}

func TestRun_ReturnsThreeWhenGitDiffWasTruncated(t *testing.T) {
	dir := writeRun(t,
		`{"totalMutantsCount":1,"killedCount":1}`,
		"",
		"Git diff filter active against \"abc\" (2 changed files)\nMutate \"a.go\"\n")
	var stdout, stderr bytes.Buffer
	status := run([]string{"-dir", dir, "-base", "origin/main", "-status", "0", "-diff-files", "5", "a.go"}, &stdout, &stderr)
	if status != 3 {
		t.Errorf("run() = %d, want 3 when mutago saw 2 of 5 diff files; stdout:\n%s", status, stdout.String())
	}
	if !strings.Contains(stdout.String(), "saw 2 of 5 changed files") {
		t.Errorf("stdout =\n%s\nwant truncation count message", stdout.String())
	}
}

func TestRun_CheckComplexityRunsOnlyWhenRequestedAndMutated(t *testing.T) {
	writeTestModule(t, map[string]string{
		"go.mod":      "module example.com/demo\n\ngo 1.26.8\n",
		"pkg/work.go": "package pkg\n\nfunc F() int {\n\treturn 1\n}\n",
		"pkg/cost_test.go": `//go:build complexity

package pkg
import "testing"
func TestCost(t *testing.T) {
	if F() != 1 {
		t.Fatal("unexpected")
	}
}
`,
	})
	dir := writeRun(t,
		`{"totalMutantsCount":1,"escapedCount":1}`,
		`{"mutants":[{"file":"pkg/work.go","line":4,"mutator":"statement/return","diff":"--- Original\n+++ New\n@@ -4,1 +4,1 @@\n-\treturn 1\n+\treturn 0\n"}]}`,
		"Mutate \"pkg/work.go\"\nESCAPED pkg/work.go:4 (statement/return)\n")

	t.Run("flag off leaves survivor unmarked", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if status := run([]string{"-dir", dir, "-base", "origin/main", "-status", "4", "pkg/work.go"}, &stdout, &stderr); status != 0 {
			t.Fatalf("run(without -check-complexity) = %d, want 0, stderr: %s", status, stderr.String())
		}
		if strings.Contains(stdout.String(), "covered by complexity tests") {
			t.Errorf("without -check-complexity, stdout =\n%s\nwant no complexity annotation", stdout.String())
		}
	})

	t.Run("flag on marks covered survivor on mutated run", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if status := run([]string{"-dir", dir, "-base", "origin/main", "-status", "4", "-check-complexity", "pkg/work.go"}, &stdout, &stderr); status != 0 {
			t.Fatalf("run(-check-complexity) = %d, want 0, stderr: %s", status, stderr.String())
		}
		if !strings.Contains(stdout.String(), "survived (covered by complexity tests)") {
			t.Errorf("with -check-complexity, stdout =\n%s\nwant complexity annotation", stdout.String())
		}
	})

	t.Run("flag on skips complexity tests on incomplete run", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "ran")
		writeTestModule(t, map[string]string{
			"go.mod":      "module example.com/demo\n\ngo 1.26.8\n",
			"pkg/work.go": "package pkg\n\nfunc F() int { return 1 }\n",
			"pkg/cost_test.go": `//go:build complexity

package pkg
import (
	"os"
	"testing"
)
func TestFailsIfInvoked(t *testing.T) {
	_ = os.WriteFile(` + "`" + marker + "`" + `, []byte("ran"), 0o600)
	t.Fatal("must not run on incomplete run")
}
`,
		})
		incDir := writeRun(t,
			`{"totalMutantsCount":1,"escapedCount":1,"errorCount":1}`,
			`{"mutants":[{"file":"pkg/work.go","line":3,"mutator":"statement/return"}]}`,
			"mutago: 1 mutant(s) could not be tested\n")
		var stdout, stderr bytes.Buffer
		if status := run([]string{"-dir", incDir, "-base", "origin/main", "-status", "3", "-check-complexity", "pkg/work.go"}, &stdout, &stderr); status != 3 {
			t.Fatalf("run(incomplete) = %d, want 3; stderr: %s", status, stderr.String())
		}
		if _, err := os.Stat(marker); err == nil {
			t.Errorf("incomplete run invoked complexity tests (marker file created)")
		}
	})
}

func TestRun_ReturnsTwoWhenConfigCannotBeRead(t *testing.T) {
	dir := writeRun(t, `{"totalMutantsCount":1,"killedCount":1}`, "", "Mutate \"a.go\"\n")
	var stdout, stderr bytes.Buffer
	missingCfg := filepath.Join(t.TempDir(), "missing.yml")
	if status := run([]string{"-dir", dir, "-base", "origin/main", "-status", "0", "-config", missingCfg, "a.go"}, &stdout, &stderr); status != 2 {
		t.Errorf("run() = %d, want 2", status)
	}
	if !strings.Contains(stderr.String(), "missing.yml") {
		t.Errorf("stderr = %q, want missing config path", stderr.String())
	}
}

// failingWriter fails every write, as a closed pipe does.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("broken pipe")
}

func TestRun_ReturnsTwoWhenTheReportCannotBePrinted(t *testing.T) {
	dir := writeRun(t, `{"totalMutantsCount":1,"killedCount":1}`, "", "Mutate \"a.go\"\n")
	var stderr bytes.Buffer
	if status := run([]string{"-dir", dir, "-base", "origin/main", "-status", "0", "a.go"}, failingWriter{}, &stderr); status != 2 {
		t.Errorf("run() = %d, want 2", status)
	}
	if !strings.Contains(stderr.String(), "broken pipe") {
		t.Errorf("stderr = %q, want the write error", stderr.String())
	}
}

func TestRun_ReturnsMutagosStatusForARunThatDidNotComplete(t *testing.T) {
	dir := writeRun(t, "", "", "Cannot load git diff: exit status 128\n")
	var stdout, stderr bytes.Buffer
	if status := run([]string{"-dir", dir, "-base", "nosuchref", "-status", "3", "a.go"}, &stdout, &stderr); status != 3 {
		t.Errorf("run() = %d, want 3; stdout:\n%s", status, stdout.String())
	}
}

func TestRun_ReturnsTwoForAUsageOrFileError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no flags", nil, "-dir, -base, and -status are required"},
		{"no -dir", []string{"-base", "origin/main", "-status", "0"}, "-dir, -base, and -status are required"},
		{"no -base", []string{"-dir", missing, "-status", "0"}, "-dir, -base, and -status are required"},
		{"no -status", []string{"-dir", missing, "-base", "origin/main"}, "-dir, -base, and -status are required"},
		{"unknown flag", []string{"-dir", writeRun(t, "", "", "x\n"), "-base", "origin/main", "-status", "0", "-colour"}, "flag provided but not defined"},
		{"no mutago.log", []string{"-dir", missing, "-base", "origin/main", "-status", "0"}, "mutago.log"},
		{"report not writable", []string{"-dir", writeRunWithoutRoomForTheReport(t), "-base", "origin/main", "-status", "0"}, "report.txt"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if status := run(tt.args, &stdout, &stderr); status != 2 {
				t.Errorf("run(%q) = %d, want 2", tt.args, status)
			}
			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("run(%q) stderr = %q, want it to contain %q", tt.args, stderr.String(), tt.want)
			}
		})
	}
}

// writeRunWithoutRoomForTheReport returns a directory with mutago.log in which
// report.txt cannot be written, because a directory of that name is there.
func writeRunWithoutRoomForTheReport(t *testing.T) string {
	t.Helper()
	dir := writeRun(t, "", "", "x\n")
	if err := os.Mkdir(filepath.Join(dir, "report.txt"), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The test runs its own binary again, which then calls main with no flags:
// main exits with the status run returns.
func TestMain_ExitsWithTheStatusRunReturns(t *testing.T) {
	if os.Getenv("MUTATION_REPORT_MAIN") == "1" {
		os.Args = []string{"mutation-report"}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMain_ExitsWithTheStatusRunReturns$")
	cmd.Env = append(os.Environ(), "MUTATION_REPORT_MAIN=1")
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Errorf("main() with no flags ended with %v, want exit status 2", err)
	}
}
