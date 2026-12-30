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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newResult returns a completed run against origin/main of the changed
// files, which writes into the directory out.
func newResult(s summary, changed ...string) *result {
	return &result{dir: "out", base: "origin/main", mergeBase: "5de690df7f2718da", status: 4, changed: changed, summary: &s}
}

// sourceOf returns sources that hold path with lines, all inside function f.
func sourceOf(path string, lines ...string) sources {
	return sources{path: {lines: lines, funcs: []funcSpan{{name: "f", first: 1, last: len(lines)}}}}
}

// fileHeaders returns the lines of a report that open a file.
func fileHeaders(report string) []string {
	var heads []string
	for _, l := range strings.Split(report, "\n") {
		if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") && strings.Contains(l, ".go") {
			heads = append(heads, strings.TrimSpace(l))
		}
	}
	return heads
}

func TestRender_ListsEachChangedLineOnceWithItsMutantsAndWhatToDo(t *testing.T) {
	r := newResult(summary{Total: 4, Killed: 1, Escaped: 2, Errored: 1}, "a/a.go")
	r.mutants = []mutant{
		{File: "a/a.go", Line: 3, Mutator: "statement/return", Description: "Replaces a return value with its zero value", TestFiles: []string{"a/a_test.go"}},
		{File: "a/a.go", Line: 2, Mutator: "branch/if", Description: "Removes an if-block body", TestFiles: []string{"a/a_test.go", "a/b_test.go"}},
		{File: "a/a.go", Line: 3, Mutator: "expression/remove", errored: true},
	}
	want := `Mutation testing of changed lines against origin/main (5de690df), packages ./a
  4 mutants: 1 killed, 2 survived, 1 errored
  ordered by listed mutants per file, then by line

  a/a.go (tests of the package: a_test.go, b_test.go)
    2: if ok {
        survived: Removes an if-block body (branch/if), in f
    3: return x
        survived: Replaces a return value with its zero value (statement/return), in f
        errored: expression/remove, in f

Listed mutants on 2 lines in 1 file.

For each surviving mutant, decide which case it is:
  - the tests miss behavior the change defines: add or strengthen a test through the package's interface
  - no caller can observe the difference, so the mutant is equivalent: say why in the pull request
  - you cannot tell: report it as unresolved
Report each errored mutant as unresolved: no test was shown able to kill it.
Quote the counts above in the pull request.

Full report, with each mutant's diff: out/report.txt
mutago's output: out/mutago.log
`
	if got := r.render(consoleLimits, sourceOf("a/a.go", "package a", "\tif ok {", "\t\treturn x")); got != want {
		t.Errorf("render(consoleLimits) =\n%s\nwant\n%s", got, want)
	}
}

func TestRender_TheFileAddsEachMutantsDiff(t *testing.T) {
	r := newResult(summary{Total: 1, Escaped: 1}, "a.go")
	r.mutants = []mutant{{File: "a.go", Line: 1, Mutator: "expression/error-guard", Description: "Removes an error-guard block",
		KillHint: "Write a test that triggers the error condition", Diff: "--- Original\n+++ New\n@@ -1,1 +1,1 @@\n-if err != nil {\n+if false {\n"}}
	want := `Mutation testing of changed lines against origin/main (5de690df), packages .
  1 mutant: 0 killed, 1 survived, 0 errored
  ordered by listed mutants per file, then by line
  mutago prints each diff from the syntax node it mutated, so a diff can span more lines than the change

  a.go
    1: if err != nil {
        survived: ` + "`err != nil` → `false`" + ` (expression/error-guard), in f
          --- Original
          +++ New
          @@ -1,1 +1,1 @@
          -if err != nil {
          +if false {

Listed mutants on 1 line in 1 file.

` + whatToDo + `
Hints for a test that kills a mutant, by mutator:
  expression/error-guard: Write a test that triggers the error condition
Quote the counts above in the pull request.

mutago's output: out/mutago.log
`
	if got := r.render(noLimits, sourceOf("a.go", "if err != nil {")); got != want {
		t.Errorf("render(noLimits) =\n%s\nwant\n%s", got, want)
	}
}

func TestRender_OrdersFilesByTheirMutantsThenByPath(t *testing.T) {
	r := newResult(summary{Total: 5, Escaped: 5}, "a.go", "b.go", "c.go")
	r.mutants = []mutant{
		{File: "a.go", Line: 1, Mutator: "m"},
		{File: "c.go", Line: 1, Mutator: "m"}, {File: "c.go", Line: 2, Mutator: "m"},
		{File: "b.go", Line: 1, Mutator: "m"}, {File: "b.go", Line: 2, Mutator: "m"},
	}
	got := strings.Join(fileHeaders(r.render(noLimits, sources{})), " ")
	if want := "b.go c.go a.go"; got != want {
		t.Errorf("file order = %s, want %s", got, want)
	}
}

func TestRender_TheConsoleShowsAtMost10Files(t *testing.T) {
	var files []string
	r := newResult(summary{Total: 12, Escaped: 12})
	for i := range 12 {
		f := fmt.Sprintf("f%02d.go", i)
		files = append(files, f)
		r.mutants = append(r.mutants, mutant{File: f, Line: 1, Mutator: "m"})
	}
	r.changed = files
	out := r.render(consoleLimits, sources{})
	if got := len(fileHeaders(out)); got != 10 {
		t.Errorf("render(consoleLimits) shows %d files, want 10", got)
	}
	if !strings.Contains(out, "\n  2 more files\n") {
		t.Errorf("render(consoleLimits) =\n%s\nwant a line saying 2 more files", out)
	}
	if !strings.Contains(out, "Listed mutants on 12 lines in 12 files.") {
		t.Errorf("render(consoleLimits) =\n%s\nwant the counts of every file", out)
	}
}

// Files of 25, 20, and 20 changed lines exceed the console's 50 lines: c.go
// shows 20 of its 25, a.go all 20, b.go 10 of its 20, and d.go none.
func TestRender_TheConsoleShowsAtMost20LinesPerFileAnd50InAll(t *testing.T) {
	r := newResult(summary{Total: 65, Escaped: 65})
	for _, f := range []string{"a.go", "b.go"} {
		for line := 1; line <= 20; line++ {
			r.mutants = append(r.mutants, mutant{File: f, Line: line, Mutator: "m"})
		}
	}
	for line := 1; line <= 25; line++ {
		r.mutants = append(r.mutants, mutant{File: "c.go", Line: line, Mutator: "m"})
	}
	r.mutants = append(r.mutants, mutant{File: "d.go", Line: 1, Mutator: "m"})
	out := r.render(consoleLimits, sources{})
	rows := strings.Count(out, "        survived: m\n")
	if rows != 50 {
		t.Errorf("render(consoleLimits) shows %d lines, want 50", rows)
	}
	for _, more := range []string{"    5 more lines\n", "    10 more lines\n", "\n  1 more file\n"} {
		if !strings.Contains(out, more) {
			t.Errorf("render(consoleLimits) =\n%s\nwant %q", out, more)
		}
	}
}

func TestRender_AnUnlocatedErrorIsListedApart(t *testing.T) {
	r := newResult(summary{Total: 1, Errored: 1}, "a.go")
	r.internalErrors = []string{"cannot build the mutant"}
	out := r.render(consoleLimits, sources{})
	if !strings.Contains(out, "\n  errored without a line: cannot build the mutant\n") {
		t.Errorf("render(consoleLimits) =\n%s\nwant the error text", out)
	}
	if strings.Contains(out, "For each surviving mutant") {
		t.Errorf("render(consoleLimits) =\n%s\nwant no advice on survivors when none survived", out)
	}
}

func TestRender_SaysWhenNoMutantSurvived(t *testing.T) {
	want := `Mutation testing of changed lines against origin/main (5de690df), packages ./a
  3 mutants: 3 killed, 0 survived, 0 errored

No mutant on the changed lines survived.

mutago's output: out/mutago.log
`
	if got := newResult(summary{Total: 3, Killed: 3}, "a/a.go").render(consoleLimits, sources{}); got != want {
		t.Errorf("render(consoleLimits) =\n%s\nwant\n%s", got, want)
	}
}

func TestRender_ANoMutantRunListsTheChangedFiles(t *testing.T) {
	want := `Mutation testing of changed lines against origin/main (5de690df), packages ./a
  no mutant: mutago generated none on the changed lines

  These changed files got no mutant:
    a/a.go

That is expected when no enabled mutator changes the changed lines, as with comments, imports, declarations, and number literals. No test was shown able to fail on them: say so in the pull request.

mutago's output: out/mutago.log
`
	if got := newResult(summary{}, "a/a.go").render(consoleLimits, sources{}); got != want {
		t.Errorf("render(consoleLimits) =\n%s\nwant\n%s", got, want)
	}
}

func TestRender_NamesChangedFilesNotReadByMutagoAndGitDiffTruncation(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("pkg", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("test", 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"pkg/seen.go":   "package pkg\n",
		"pkg/missed.go": "package pkg\n",
		"pkg/tagged.go": "//go:build paritytest\n\npackage pkg\n",
		"test/skip.go":  "//go:build paritytest\n\npackage test\n",
		"test/plain.go": "package test\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := newResult(summary{Total: 1, Killed: 1}, "test/skip.go", "pkg/tagged.go", "pkg/seen.go", "pkg/missed.go")
	r.excludeDirs = []string{"test/"}
	r.readFiles = map[string]bool{"pkg/seen.go": true}
	r.expectedDiffFiles = 499
	r.gitDiffFiles = 53
	r.hasGitDiffFiles = true

	t.Run("unread built file and truncated diff", func(t *testing.T) {
		got := r.render(consoleLimits, sources{})
		for _, want := range []string{
			"Not mutated: the default build leaves out these changed files, so mutago never saw their lines:\n  pkg/tagged.go (//go:build paritytest)\n",
			"Not mutated: mutago did not read these changed files:\n  pkg/missed.go\n",
			"Not mutated: mutago's git diff filter saw 53 of 499 changed files in the diff; changed files past the cutoff may have been skipped.\n",
			"Report the run as not completed, not as one without survivors.",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("render() =\n%s\nwant it to contain:\n%s", got, want)
			}
		}
		if strings.Contains(got, "test/skip.go") {
			t.Errorf("render() =\n%s\nwant excluded test/skip.go omitted", got)
		}
		if r.exitStatus() != 3 {
			t.Errorf("exitStatus() = %d, want 3 when a file was unread or diff truncated", r.exitStatus())
		}
	})

	t.Run("missing git-diff filter line alone exits 3", func(t *testing.T) {
		rMissingLine := newResult(summary{Total: 1, Killed: 1}, "pkg/seen.go")
		rMissingLine.readFiles = map[string]bool{"pkg/seen.go": true}
		rMissingLine.expectedDiffFiles = 5
		outMissing := rMissingLine.render(consoleLimits, sources{})
		if !strings.Contains(outMissing, "did not report its git diff filter file count (git diff has 5 changed files)") {
			t.Errorf("render(missing filter line) =\n%s\nwant missing count notice", outMissing)
		}
		if strings.Contains(outMissing, "did not read these changed files") {
			t.Errorf("render(missing filter line) =\n%s\nwant no unread-files heading when all built files were read", outMissing)
		}
		if rMissingLine.exitStatus() != 3 {
			t.Errorf("exitStatus(missing filter line) = %d, want 3", rMissingLine.exitStatus())
		}
	})

	t.Run("incomplete and noSourceFiles runs suppress unread notices", func(t *testing.T) {
		rInc := newResult(summary{}, "pkg/seen.go")
		rInc.summary, rInc.status, rInc.readFiles, rInc.expectedDiffFiles = nil, 3, map[string]bool{}, 5
		rInc.log = []string{"Baseline test failed for pkg"}
		if outInc := rInc.render(consoleLimits, sources{}); strings.Contains(outInc, "did not read") || strings.Contains(outInc, "git diff filter") {
			t.Errorf("render(incomplete) =\n%s\nwant no unread or git-diff notices", outInc)
		}
		rNoSrc := newResult(summary{}, "pkg/tagged.go")
		rNoSrc.summary, rNoSrc.status, rNoSrc.noSourceFiles, rNoSrc.readFiles, rNoSrc.expectedDiffFiles = nil, 3, true, map[string]bool{}, 1
		if rNoSrc.exitStatus() != 0 {
			t.Errorf("exitStatus(noSourceFiles with only tagged file) = %d, want 0", rNoSrc.exitStatus())
		}
	})

	t.Run("noMutant excludes exclude_dirs without readFiles", func(t *testing.T) {
		rNoMutExcl := newResult(summary{}, "test/plain.go", "pkg/seen.go")
		rNoMutExcl.excludeDirs = []string{"test/"}
		outNoMutExcl := rNoMutExcl.render(consoleLimits, sources{})
		if strings.Contains(outNoMutExcl, "test/plain.go") || !strings.Contains(outNoMutExcl, "    pkg/seen.go\n") {
			t.Errorf("render(noMutant exclude_dirs) =\n%s\nwant pkg/seen.go listed and test/plain.go excluded", outNoMutExcl)
		}
	})

	t.Run("noMutant truncated lists only read files and omits reassurance", func(t *testing.T) {
		rNoMut := newResult(summary{}, "test/skip.go", "pkg/missed.go", "pkg/seen.go")
		rNoMut.excludeDirs = []string{"test/"}
		rNoMut.readFiles = map[string]bool{"pkg/seen.go": true}
		rNoMut.expectedDiffFiles = 10
		rNoMut.gitDiffFiles = 2
		rNoMut.hasGitDiffFiles = true
		outNoMut := rNoMut.render(consoleLimits, sources{})
		if !strings.Contains(outNoMut, "These changed files got no mutant:\n    pkg/seen.go\n") {
			t.Errorf("render(noMutant) =\n%s\nwant only read file pkg/seen.go under no-mutant list", outNoMut)
		}
		if strings.Contains(outNoMut, "That is expected when no enabled mutator") {
			t.Errorf("render(noMutant truncated) =\n%s\nwant no 'expected' reassurance when diff was truncated", outNoMut)
		}
	})
}

func TestRender_MarksSurvivorsCoveredByComplexityTests(t *testing.T) {
	t.Run("covered survivors grouped and explained", func(t *testing.T) {
		r := newResult(summary{Total: 4, Escaped: 3, Errored: 1}, "pkg/filter.go")
		r.mutants = []mutant{
			{File: "pkg/filter.go", Line: 10, Mutator: "expression/comparison", Description: "a", Diff: lineDiff("i < n", "i <= n")},
			{File: "pkg/filter.go", Line: 10, Mutator: "expression/comparison", Description: "b", Diff: lineDiff("j < n", "j <= n")},
			{File: "pkg/filter.go", Line: 20, Mutator: "branch/if", Description: "Removes an if-block body"},
			{File: "pkg/filter.go", Line: 10, Mutator: "statement/return", KillHint: "should not appear for errored", errored: true},
		}
		r.complexityCovered = coverSet{"pkg/filter.go": {10: true}}
		r.complexityWarnings = []string{"Complexity test coverage for ./other failed: exit status 1"}

		got := r.render(consoleLimits, sourceOf("pkg/filter.go",
			"1", "2", "3", "4", "5", "6", "7", "8", "9", "for i < n && j < n {",
			"11", "12", "13", "14", "15", "16", "17", "18", "19", "if ok {"))
		for _, want := range []string{
			"        2 survived (covered by complexity tests): `<` → `<=` (expression/comparison), in f\n",
			"        errored: statement/return, in f\n",
			"        survived: Removes an if-block body (branch/if), in f\n",
			"Survivors marked as covered by complexity tests were tested without -tags complexity; check them with go test -tags complexity <package>.\n",
			"Complexity test coverage for ./other failed: exit status 1\n",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("render() =\n%s\nwant it to contain:\n%s", got, want)
			}
		}
		if strings.Contains(got, "should not appear for errored") {
			t.Errorf("render() =\n%s\nwant errored mutant's KillHint omitted", got)
		}
	})

	t.Run("errored mutant on covered line stays plain errored", func(t *testing.T) {
		rErr := newResult(summary{Total: 2, Escaped: 1, Errored: 1}, "pkg/filter.go")
		rErr.mutants = []mutant{
			{File: "pkg/filter.go", Line: 10, Mutator: "statement/return", errored: true},
			{File: "pkg/filter.go", Line: 20, Mutator: "branch/if", Description: "Removes an if-block body"},
		}
		rErr.complexityCovered = coverSet{"pkg/filter.go": {10: true}}
		outErr := rErr.render(consoleLimits, sources{})
		if strings.Contains(outErr, "covered by complexity tests") {
			t.Errorf("render(errored on covered line) =\n%s\nwant no complexity coverage marker for errored mutant", outErr)
		}
	})
}

func TestRender_NamesAChangedFileTheDefaultBuildLeavesOut(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("srv", 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"srv/routes.go": "//go:build paritytest\n\npackage srv\n",
		"srv/plain.go":  "package srv\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name string
		r    *result
		want string
	}{
		{"beside a mutated file", newResult(summary{Total: 1, Killed: 1}, "srv/plain.go", "srv/routes.go"),
			`Mutation testing of changed lines against origin/main (5de690df), packages ./srv
  1 mutant: 1 killed, 0 survived, 0 errored

No mutant on the changed lines survived.

Not mutated: the default build leaves out these changed files, so mutago never saw their lines:
  srv/routes.go (//go:build paritytest)
Say so in the pull request.

mutago's output: out/mutago.log
`},
		{"alone", newResult(summary{}, "srv/routes.go"),
			`Mutation testing of changed lines against origin/main (5de690df), packages ./srv
  no mutant: mutago generated none on the changed lines

Not mutated: the default build leaves out these changed files, so mutago never saw their lines:
  srv/routes.go (//go:build paritytest)
Say so in the pull request.

mutago's output: out/mutago.log
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.r.render(consoleLimits, sources{}); got != tt.want {
				t.Errorf("render(consoleLimits) =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestRender_AnIncompleteRunShowsMutagosReasonAndWhatItMeans(t *testing.T) {
	r := newResult(summary{}, "a/a.go")
	r.summary, r.status = nil, 3
	r.log = []string{`Baseline test failed for "authz-agent/a" — fix the build/tests before running mutago:`, "--- FAIL: TestA", "FAIL"}
	want := `Mutation testing of changed lines against origin/main (5de690df), packages ./a
  the run did not complete: mutago exited with status 3

  Baseline test failed for "authz-agent/a" — fix the build/tests before running mutago:
  --- FAIL: TestA
  FAIL

The tests of a changed package failed, or ran longer than the limit, before any mutation. Fix them, or set MUTATION_TIMEOUT to a larger number of seconds when they only need more time.
Report the run as not completed, not as one without survivors.

mutago's output: out/mutago.log
`
	if got := r.render(consoleLimits, sources{}); got != want {
		t.Errorf("render(consoleLimits) =\n%s\nwant\n%s", got, want)
	}
}

func TestRender_AnIncompleteRunShowsTheFirstAndTheLast20LinesOfMutagosOutput(t *testing.T) {
	r := newResult(summary{}, "a.go")
	r.summary, r.status = nil, 3
	r.log = []string{"Cannot load git diff: exit status 128"}
	for i := 1; i <= 30; i++ {
		r.log = append(r.log, fmt.Sprintf("line %d", i))
	}
	out := r.render(consoleLimits, sources{})
	for _, part := range []string{"\n  Cannot load git diff: exit status 128\n  ...\n  line 11\n", "\n  line 30\n", "The first diagnostic line of mutago's output gives the reason."} {
		if !strings.Contains(out, part) {
			t.Errorf("render(consoleLimits) =\n%s\nwant %q", out, part)
		}
	}
	if strings.Contains(out, "line 10\n") {
		t.Errorf("render(consoleLimits) =\n%s\nwant line 10 left out", out)
	}
}

func TestRender_AnIncompleteRunSkipsVerbosePreambleToFindTheReason(t *testing.T) {
	preamble := []string{
		`Git diff filter active against "abc" (1 changed files)`,
		"Running with 10 parallel worker(s)",
		`Save mutations into "/tmp/mutago-1"`,
		`Enable mutator "branch/if"`,
	}

	t.Run("baseline failure past verbose preamble and warning keeps MUTATION_TIMEOUT advice", func(t *testing.T) {
		r := newResult(summary{}, "a/a.go")
		r.summary, r.status = nil, 3
		r.log = append(append([]string{}, preamble...),
			"Warning: unused flag",
			`Baseline test failed for "authz-agent/a" — fix the build/tests:`)
		for i := 1; i <= 25; i++ {
			r.log = append(r.log, fmt.Sprintf("test line %d", i))
		}
		out := r.render(consoleLimits, sources{})
		for _, want := range []string{
			"\n  Baseline test failed for \"authz-agent/a\" — fix the build/tests:\n  ...\n  test line 6\n",
			"set MUTATION_TIMEOUT to a larger number of seconds",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("render() =\n%s\nwant %q", out, want)
			}
		}
		if strings.Contains(out, "Warning: unused flag") || strings.Contains(out, "Running with") {
			t.Errorf("render() =\n%s\nwant lines before Baseline test failed omitted", out)
		}
	})

	t.Run("short baseline failure past verbose preamble omits preamble from tail", func(t *testing.T) {
		r := newResult(summary{}, "a/a.go")
		r.summary, r.status = nil, 3
		r.log = append(append([]string{}, preamble...),
			`Baseline test failed for "authz-agent/a" — fix the build/tests:`,
			"--- FAIL: TestA",
			"FAIL")
		out := r.render(consoleLimits, sources{})
		if !strings.Contains(out, "\n  Baseline test failed for \"authz-agent/a\" — fix the build/tests:\n  --- FAIL: TestA\n  FAIL\n") {
			t.Errorf("render() =\n%s\nwant baseline failure followed directly by short tail", out)
		}
		if strings.Contains(out, "Running with") || strings.Contains(out, "Enable mutator") {
			t.Errorf("render() =\n%s\nwant verbose preamble omitted after baseline failure line", out)
		}
	})

	t.Run("load error past verbose preamble shown as diagnostic line", func(t *testing.T) {
		r := newResult(summary{}, "a/a.go")
		r.summary, r.status = nil, 3
		r.log = append(append([]string{}, preamble...), "Cannot load target packages: broken import")
		out := r.render(consoleLimits, sources{})
		if !strings.Contains(out, "\n  Cannot load target packages: broken import\n") {
			t.Errorf("render() =\n%s\nwant diagnostic line past verbose preamble", out)
		}
		if strings.Contains(out, "Git diff filter active") {
			t.Errorf("render() =\n%s\nwant verbose preamble skipped", out)
		}
	})

	t.Run("skipped-mutant verbose line before error is skipped", func(t *testing.T) {
		r := newResult(summary{}, "a/a.go")
		r.summary, r.status = nil, 3
		r.log = append(append([]string{}, preamble...),
			"Mutation did not compile",
			"mutago: 1 mutant(s) could not be tested")
		out := r.render(consoleLimits, sources{})
		if !strings.Contains(out, "\n  mutago: 1 mutant(s) could not be tested\n") {
			t.Errorf("render() =\n%s\nwant error line past Mutation did not compile", out)
		}
		if strings.Contains(out, "Mutation did not compile") {
			t.Errorf("render() =\n%s\nwant Mutation did not compile skipped", out)
		}
	})

	t.Run("verbose-only log falls back to first line", func(t *testing.T) {
		r := newResult(summary{}, "a/a.go")
		r.summary, r.status = nil, 3
		r.log = preamble
		out := r.render(consoleLimits, sources{})
		if !strings.Contains(out, "\n  Git diff filter active against") {
			t.Errorf("render() =\n%s\nwant fallback to first line when only verbose lines exist", out)
		}
	})
}

func TestExitStatus_IsZeroForACompletedRunAndMutagosStatusOtherwise(t *testing.T) {
	tests := []struct {
		name          string
		summary       *summary
		status        int
		noSourceFiles bool
		want          int
	}{
		{"survivors", &summary{Total: 1, Escaped: 1}, 4, false, 0},
		{"every mutant killed", &summary{Total: 1, Killed: 1}, 0, false, 0},
		{"no mutant", &summary{}, 0, false, 0},
		{"no file built", nil, 3, true, 0},
		{"tool error", nil, 3, false, 3},
		{"crash", nil, 2, false, 2},
		{"status 4 without a summary", nil, 4, false, 4},
		{"status 0 without a summary", nil, 0, false, 3},
		{"status 3 with a summary", &summary{Total: 1}, 3, false, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &result{summary: tt.summary, status: tt.status, noSourceFiles: tt.noSourceFiles}
			if got := r.exitStatus(); got != tt.want {
				t.Errorf("exitStatus() = %d, want %d", got, tt.want)
			}
		})
	}
}

// writeRun writes the files mutago leaves after a run into a new directory
// and returns it; an empty content leaves that file out.
func writeRun(t *testing.T, summaryJSON, agenticJSON, log string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{"mutago-summary.json": summaryJSON, "mutago-agentic.json": agenticJSON, "mutago.log": log} {
		if content == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoad_ReadsTheSummaryTheSurvivorsTheErroredMutantsAndVerboseMetadata(t *testing.T) {
	dir := writeRun(t,
		`{"totalMutantsCount":3,"killedCount":1,"escapedCount":1,"errorCount":1}`,
		`{"mutants":[{"file":"a.go","line":4,"mutator":"branch/if","description":"d","kill_hint":"h","diff":"x","test_files":["a_test.go"]}]}`,
		"Git diff filter active against \"abc\" (2 changed files)\n"+
			"Mutate \"./a.go\"\n"+
			"Mutate \"b.go\"\n"+
			"\x1b[37;41mESCAPED\x1b[0m a.go:4 (branch/if) [checksum: 0123456789abcdef0123456789abcdef]\n"+
			"UNKNOWN exit code for b.go:7 (statement/return) [checksum: 0123456789abcdef0123456789abcdef]\n"+
			"INTERNAL ERROR cannot build\n")
	r, err := load(dir, "origin/main", "abc", 4, []string{"test/"}, 2, []string{"a.go", "b.go"})
	if err != nil {
		t.Fatalf("load() error = %v", err)
	}
	if r.summary == nil || *r.summary != (summary{Total: 3, Killed: 1, Escaped: 1, Errored: 1}) {
		t.Errorf("summary = %+v, want 3 mutants: 1 killed, 1 escaped, 1 errored", r.summary)
	}
	wantMutants := []mutant{
		{File: "a.go", Line: 4, Mutator: "branch/if", Description: "d", KillHint: "h", Diff: "x", TestFiles: []string{"a_test.go"}},
		{File: "b.go", Line: 7, Mutator: "statement/return", errored: true},
	}
	if fmt.Sprint(r.mutants) != fmt.Sprint(wantMutants) {
		t.Errorf("mutants = %+v, want %+v", r.mutants, wantMutants)
	}
	if fmt.Sprint(r.internalErrors) != "[cannot build]" {
		t.Errorf("internalErrors = %q, want [cannot build]", r.internalErrors)
	}
	if !r.readFiles["a.go"] || !r.readFiles["b.go"] {
		t.Errorf("readFiles = %v, want a.go and b.go", r.readFiles)
	}
	if !r.hasGitDiffFiles || r.gitDiffFiles != 2 {
		t.Errorf("gitDiffFiles = %d (has=%v), want 2 (has=true)", r.gitDiffFiles, r.hasGitDiffFiles)
	}
	if r.log[3] != "ESCAPED a.go:4 (branch/if) [checksum: 0123456789abcdef0123456789abcdef]" {
		t.Errorf("log[3] = %q, want it without color codes", r.log[3])
	}
	if r.noSourceFiles {
		t.Errorf("noSourceFiles = true, want false")
	}
	if r.dir != dir || r.base != "origin/main" || r.mergeBase != "abc" || r.status != 4 || fmt.Sprint(r.changed) != "[a.go b.go]" {
		t.Errorf("run = dir %q, base %q, merge base %q, status %d, changed %v; want the arguments of load", r.dir, r.base, r.mergeBase, r.status, r.changed)
	}
}

func TestLoad_ARunThatStoppedEarlyHasNoSummary(t *testing.T) {
	r, err := load(writeRun(t, "", "", noSourceFiles+"\n"), "origin/main", "", 3, nil, 0, nil)
	if err != nil {
		t.Fatalf("load() error = %v", err)
	}
	if r.summary != nil || len(r.mutants) != 0 || !r.noSourceFiles {
		t.Errorf("summary = %+v, mutants = %v, noSourceFiles = %v, want none, none, true", r.summary, r.mutants, r.noSourceFiles)
	}
}

func TestLoad_RefusesMissingOrMalformedFiles(t *testing.T) {
	tests := []struct {
		name, summaryJSON, agenticJSON, log, want string
	}{
		{"no mutago.log", "", "", "", "mutago.log"},
		{"malformed summary", "{", "", "x\n", "mutago-summary.json"},
		{"malformed agentic report", "", "[", "x\n", "mutago-agentic.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := load(writeRun(t, tt.summaryJSON, tt.agenticJSON, tt.log), "origin/main", "", 4, nil, 0, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("load() error = %v, want one that names %s", err, tt.want)
			}
		})
	}
}

func TestRender_ARunWithNoBuiltSourceFileIsANoMutantRun(t *testing.T) {
	r := newResult(summary{}, "a/a.go")
	r.summary, r.status, r.noSourceFiles = nil, 3, true
	want := `Mutation testing of changed lines against origin/main (5de690df), packages ./a
  no mutant: mutago generated none on the changed lines

  These changed files got no mutant:
    a/a.go

That is expected when no enabled mutator changes the changed lines, as with comments, imports, declarations, and number literals. No test was shown able to fail on them: say so in the pull request.

mutago's output: out/mutago.log
`
	if got := r.render(consoleLimits, sources{}); got != want {
		t.Errorf("render(consoleLimits) =\n%s\nwant\n%s", got, want)
	}
}

func TestRender_AnIncompleteRunDoesNotPointToTheFullReport(t *testing.T) {
	r := newResult(summary{}, "a.go")
	r.summary, r.status = nil, 3
	r.mutants = []mutant{{File: "a.go", Line: 1, Mutator: "m", errored: true}}
	r.log = []string{"panic: boom"}
	if out := r.render(consoleLimits, sources{}); strings.Contains(out, "Full report") {
		t.Errorf("render(consoleLimits) =\n%s\nwant no pointer to the full report of a run that did not complete", out)
	}
}

func TestHeader_NamesTheBaseAndTheCommitTheDiffStartsFrom(t *testing.T) {
	tests := []struct {
		name, mergeBase, want string
	}{
		{"long commit", "5de690df7f2718da", "against origin/main (5de690df), packages ."},
		{"short commit", "abc", "against origin/main (abc), packages ."},
		{"no merge base", "origin/main", "against origin/main, packages ."},
		{"no commit", "", "against origin/main, packages ."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newResult(summary{}, "a.go")
			r.mergeBase = tt.mergeBase
			if got := r.header(); got != "Mutation testing of changed lines "+tt.want+"\n" {
				t.Errorf("header() = %q, want it to read %q", got, tt.want)
			}
		})
	}
}

func TestHeader_ListsThePackagesInOrder(t *testing.T) {
	got := newResult(summary{}, "b/x.go", "a/y.go", "z.go", "a/w.go").header()
	if want := "packages . ./a ./b\n"; !strings.HasSuffix(got, want) {
		t.Errorf("header() = %q, want it to end with %q", got, want)
	}
}

// The first line and the last 20 cover 21 lines of output, so nothing is cut,
// and each line is shown once.
func TestRender_AnIncompleteRunWith21LinesOfOutputShowsThemAll(t *testing.T) {
	r := newResult(summary{}, "a.go")
	r.summary, r.status = nil, 3
	for i := 1; i <= 21; i++ {
		r.log = append(r.log, fmt.Sprintf("line %d", i))
	}
	out := r.render(consoleLimits, sources{})
	if strings.Contains(out, "\n  ...\n") {
		t.Errorf("render(consoleLimits) =\n%s\nwant no cut in 21 lines", out)
	}
	for i := 1; i <= 21; i++ {
		if got := strings.Count(out, fmt.Sprintf("  line %d\n", i)); got != 1 {
			t.Errorf("render(consoleLimits) shows line %d %d times, want once", i, got)
		}
	}
}

func TestRender_AnIncompleteRunWithNoOutputSaysSo(t *testing.T) {
	r := newResult(summary{}, "a.go")
	r.summary, r.status = nil, 137
	if out := r.render(consoleLimits, sources{}); !strings.Contains(out, "\n\nmutago printed nothing before it stopped.\n") {
		t.Errorf("render(consoleLimits) =\n%s\nwant it to say mutago printed nothing", out)
	}
}

func TestRender_OrdersTheMutantsOfALineSurvivorsFirstThenByMutator(t *testing.T) {
	r := newResult(summary{Total: 3, Escaped: 2, Errored: 1}, "a.go")
	r.mutants = []mutant{
		{File: "a.go", Line: 1, Mutator: "c/second"},
		{File: "a.go", Line: 1, Mutator: "a/errored", errored: true},
		{File: "a.go", Line: 1, Mutator: "b/first"},
	}
	want := `    1: 
        survived: b/first
        survived: c/second
        errored: a/errored
`
	if got := r.render(consoleLimits, sources{}); !strings.Contains(got, want) {
		t.Errorf("render(consoleLimits) =\n%s\nwant it to contain\n%s", got, want)
	}
}

// a/y.go comes first, with the most mutants, although a/x.go comes first by
// path, and carries the test files of every mutant of package a, in order.
func TestRender_NamesTheTestFilesOfAPackageAtItsFirstFile(t *testing.T) {
	r := newResult(summary{Total: 4, Escaped: 4}, "a/x.go", "a/y.go", "b/z.go")
	r.mutants = []mutant{
		{File: "a/x.go", Line: 1, Mutator: "m", TestFiles: []string{"a/x_test.go", "a/b_test.go"}},
		{File: "a/y.go", Line: 1, Mutator: "m", TestFiles: []string{"a/y_test.go"}},
		{File: "a/y.go", Line: 2, Mutator: "m", TestFiles: []string{"a/y_test.go"}},
		{File: "b/z.go", Line: 1, Mutator: "m", TestFiles: []string{"b/z_test.go"}},
	}
	got := strings.Join(fileHeaders(r.render(consoleLimits, sources{})), "\n")
	want := "a/y.go (tests of the package: b_test.go, x_test.go, y_test.go)\na/x.go\nb/z.go (tests of the package: z_test.go)"
	if got != want {
		t.Errorf("file headers =\n%s\nwant\n%s", got, want)
	}
}

func TestRender_OrdersFilesWithAsManyMutantsByPath(t *testing.T) {
	r := newResult(summary{Total: 4, Escaped: 4})
	for _, f := range []string{"b.go", "a.go", "d.go", "c.go"} {
		r.mutants = append(r.mutants, mutant{File: f, Line: 1, Mutator: "m"})
	}
	got := strings.Join(fileHeaders(r.render(noLimits, sources{})), " ")
	if want := "a.go b.go c.go d.go"; got != want {
		t.Errorf("file order = %s, want %s", got, want)
	}
}

// A mutant that did not compile is skipped, not a survivor; one that is not
// covered, or errored, still needs a reader, even when mutago's files do not
// place it on a line.
func TestRender_DecidesFromTheCountsWhetherAnyMutantNeedsAReader(t *testing.T) {
	tests := []struct {
		name string
		s    summary
		want string
	}{
		{"skipped only", summary{Total: 3, Killed: 1, Skipped: 2}, `  3 mutants: 1 killed, 0 survived, 0 errored, 2 skipped

No mutant on the changed lines survived.
`},
		{"not covered", summary{Total: 2, Killed: 1, NotCovered: 1}, `  2 mutants: 1 killed, 0 survived, 0 errored, 1 not covered

mutago's files place none of the mutants these counts include; mutago.log lists them.

Quote the counts above in the pull request.
`},
		{"errored without a line in the log", summary{Total: 2, Killed: 1, Errored: 1}, `  2 mutants: 1 killed, 0 survived, 1 errored

mutago's files place none of the mutants these counts include; mutago.log lists them.

Report each errored mutant as unresolved: no test was shown able to kill it.
Quote the counts above in the pull request.
`},
		{"errored and not covered", summary{Total: 3, Killed: 1, Errored: 1, NotCovered: 1}, `  3 mutants: 1 killed, 0 survived, 1 errored, 1 not covered

mutago's files place none of the mutants these counts include; mutago.log lists them.

Report each errored mutant as unresolved: no test was shown able to kill it.
Quote the counts above in the pull request.
`},
		{"survived and errored without a line", summary{Total: 3, Killed: 1, Escaped: 1, Errored: 1}, `  3 mutants: 1 killed, 1 survived, 1 errored

mutago's files place none of the mutants these counts include; mutago.log lists them.

` + whatToDo + `
Report each errored mutant as unresolved: no test was shown able to kill it.
Quote the counts above in the pull request.
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := "Mutation testing of changed lines against origin/main (5de690df), packages .\n" + tt.want + "\nmutago's output: out/mutago.log\n"
			if got := newResult(tt.s, "a.go").render(consoleLimits, sources{}); got != want {
				t.Errorf("render(consoleLimits) =\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestRender_TheConsoleCountsMutantsThatPrintTheSameWay(t *testing.T) {
	r := newResult(summary{Total: 6, Escaped: 4, Errored: 2}, "a.go")
	for _, m := range []mutant{
		{Mutator: "composite/field-clear", Description: "Drops a keyed field", Diff: "1"},
		{Mutator: "composite/field-clear", Description: "Drops a keyed field", Diff: "2"},
		{Mutator: "composite/field-clear", Description: "Drops a keyed field", Diff: "3"},
		{Mutator: "statement/return", Description: "Replaces a return value"},
		{Mutator: "branch/if", errored: true},
		{Mutator: "branch/if", errored: true},
	} {
		m.File, m.Line = "a.go", 1
		r.mutants = append(r.mutants, m)
	}
	want := `        3 survived: Drops a keyed field (composite/field-clear)
        survived: Replaces a return value (statement/return)
        2 errored: branch/if
`
	if got := r.render(consoleLimits, sources{}); !strings.Contains(got, want) {
		t.Errorf("render(consoleLimits) =\n%s\nwant it to contain\n%s", got, want)
	}
	if got := strings.Count(r.render(noLimits, sources{}), "        survived: Drops a keyed field"); got != 3 {
		t.Errorf("render(noLimits) lists the field mutant %d times, want 3, each with its diff", got)
	}
}

func TestRender_TheConsoleCutsALongDescription(t *testing.T) {
	long := "Changes: `" + strings.Repeat("x", 130) + "`"
	r := newResult(summary{Total: 1, Escaped: 1}, "a.go")
	r.mutants = []mutant{{File: "a.go", Line: 1, Mutator: "m", Description: long}}
	if got := r.render(consoleLimits, sources{}); !strings.Contains(got, "survived: Changes: `"+strings.Repeat("x", 110)+"... (m)\n") {
		t.Errorf("render(consoleLimits) =\n%s\nwant the description cut to 120 runes", got)
	}
	if got := r.render(noLimits, sources{}); !strings.Contains(got, long+" (m)") {
		t.Errorf("render(noLimits) =\n%s\nwant the whole description", got)
	}
}

func TestRender_TheConsoleKeepsApartMutantsThatPrintDifferently(t *testing.T) {
	r := newResult(summary{Total: 6, Escaped: 5, Errored: 1}, "a.go")
	for _, m := range []mutant{
		{Mutator: "a/one", Description: "first description"},
		{Mutator: "a/one", Description: "second description"},
		{Mutator: "b/two", Description: "shared description"},
		{Mutator: "c/three", Description: "shared description"},
		{Mutator: "d/four"},
		{Mutator: "d/four", errored: true},
	} {
		m.File, m.Line = "a.go", 1
		r.mutants = append(r.mutants, m)
	}
	want := `        survived: first description (a/one)
        survived: second description (a/one)
        survived: shared description (b/two)
        survived: shared description (c/three)
        survived: d/four
        errored: d/four
`
	if got := r.render(consoleLimits, sources{}); !strings.Contains(got, want) {
		t.Errorf("render(consoleLimits) =\n%s\nwant it to contain\n%s", got, want)
	}
}

// The diffs show no change, so the three mutants print mutago's description,
// which they share.
func TestRender_TheFileOrdersMutantsThatPrintTheSameWayByTheirDiff(t *testing.T) {
	r := newResult(summary{Total: 3, Escaped: 3}, "a.go")
	for _, d := range []string{"+c", "+a", "+b"} {
		r.mutants = append(r.mutants, mutant{File: "a.go", Line: 1, Mutator: "m", Description: "d", Diff: d})
	}
	out := r.render(noLimits, sources{})
	a, b, c := strings.Index(out, "          +a\n"), strings.Index(out, "          +b\n"), strings.Index(out, "          +c\n")
	if a < 0 || a > b || b > c {
		t.Errorf("render(noLimits) =\n%s\nwant the diffs +a, +b, +c in that order", out)
	}
}

func TestRender_AnIncompleteRunSkipsBlankLinesBeforeTheFirstOne(t *testing.T) {
	r := newResult(summary{}, "a.go")
	r.summary, r.status = nil, 3
	r.log = []string{"", "  ", "panic: boom", "goroutine 1"}
	out := r.render(consoleLimits, sources{})
	if !strings.Contains(out, "\n\n  panic: boom\n  goroutine 1\n\n") || strings.Count(out, "panic: boom") != 1 {
		t.Errorf("render(consoleLimits) =\n%s\nwant the first line that is not blank once, then the rest", out)
	}
}

// The diffs show no change, so the mutants print mutago's description, and
// they are ordered by it before their diff, so those that print the same way
// are counted together.
func TestRender_TheConsoleCountsMutantsOfOneDescriptionWhenTheirDiffsShowNoChange(t *testing.T) {
	r := newResult(summary{Total: 3, Escaped: 3}, "a.go")
	for _, m := range []mutant{
		{Mutator: "m", Description: "A", Diff: "1"},
		{Mutator: "m", Description: "B", Diff: "2"},
		{Mutator: "m", Description: "A", Diff: "3"},
	} {
		m.File, m.Line = "a.go", 1
		r.mutants = append(r.mutants, m)
	}
	want := "        2 survived: A (m)\n        survived: B (m)\n"
	if got := r.render(consoleLimits, sources{}); !strings.Contains(got, want) {
		t.Errorf("render(consoleLimits) =\n%s\nwant it to contain\n%s", got, want)
	}
}

func TestRender_ShowsTheCodeAMutantChangesInPlaceOfMutagosDescription(t *testing.T) {
	r := newResult(summary{Total: 1, Escaped: 1}, "a.go")
	r.mutants = []mutant{{File: "a.go", Line: 1, Mutator: "expression/errorf-wrap",
		Description: "Changes: `return fmt.Errorf(\"read: %w\", err)` → `return fmt.Errorf(\"read: %v\", err)`",
		Diff:        lineDiff(`return fmt.Errorf("read: %w", err)`, `return fmt.Errorf("read: %v", err)`)}}
	want := "\n        survived: `%w` → `%v` (expression/errorf-wrap)\n"
	if got := r.render(consoleLimits, sources{}); !strings.Contains(got, want) {
		t.Errorf("render(consoleLimits) =\n%s\nwant it to contain %q", got, want)
	}
}

// lineDiff returns a diff in mutago's shape that replaces the line before
// with the line after.
func lineDiff(before, after string) string {
	return "--- Original\n+++ New\n@@ -1,1 +1,1 @@\n-" + before + "\n+" + after + "\n"
}

// The two errorf-wrap mutants downgrade different verbs and carry different
// descriptions; the two field-clear mutants drop different fields and carry
// one description.
func TestRender_TheConsoleCountsMutantsThatChangeTheSameCode(t *testing.T) {
	r := newResult(summary{Total: 4, Escaped: 4}, "a.go")
	for _, m := range []mutant{
		{Mutator: "expression/errorf-wrap", Description: "first verb",
			Diff: lineDiff(`return fmt.Errorf("%w %w", a, b)`, `return fmt.Errorf("%v %w", a, b)`)},
		{Mutator: "expression/errorf-wrap", Description: "second verb",
			Diff: lineDiff(`return fmt.Errorf("%w %w", a, b)`, `return fmt.Errorf("%w %v", a, b)`)},
		{Mutator: "composite/field-clear", Description: "Drops a keyed field",
			Diff: lineDiff(`return T{A: 1, B: 2}`, `return T{B: 2}`)},
		{Mutator: "composite/field-clear", Description: "Drops a keyed field",
			Diff: lineDiff(`return T{A: 1, B: 2}`, `return T{A: 1}`)},
	} {
		m.File, m.Line = "a.go", 1
		r.mutants = append(r.mutants, m)
	}
	want := "        survived: removes `, B: 2` (composite/field-clear)\n" +
		"        survived: removes `A: 1,` (composite/field-clear)\n" +
		"        2 survived: `%w` → `%v` (expression/errorf-wrap)\n"
	if got := r.render(consoleLimits, sources{}); !strings.Contains(got, want) {
		t.Errorf("render(consoleLimits) =\n%s\nwant it to contain\n%s", got, want)
	}
}

// A mutant that errored carries no hint, and a survivor without a kill_hint
// adds no line.
func TestRender_EndsWithTheHintOfEachMutatorOfTheSurvivorsOnce(t *testing.T) {
	r := newResult(summary{Total: 5, Escaped: 4, Errored: 1}, "a.go")
	r.mutants = []mutant{
		{File: "a.go", Line: 2, Mutator: "loop/break", KillHint: "Assert the iteration the loop stops at"},
		{File: "a.go", Line: 1, Mutator: "branch/if", KillHint: "Enter the branch"},
		{File: "a.go", Line: 3, Mutator: "branch/if", KillHint: "Enter the branch"},
		{File: "a.go", Line: 4, Mutator: "numbers/incrementer"},
		{File: "a.go", Line: 5, Mutator: "expression/remove", errored: true},
	}
	want := `  - you cannot tell: report it as unresolved
Hints for a test that kills a mutant, by mutator:
  branch/if: Enter the branch
  loop/break: Assert the iteration the loop stops at
Report each errored mutant as unresolved`
	if got := r.render(consoleLimits, sources{}); !strings.Contains(got, want) {
		t.Errorf("render(consoleLimits) =\n%s\nwant it to contain\n%s", got, want)
	}
}

// mutago v2.10.46 fixed the kill hint for expression/remove upstream
// (quality-gates/mutago#369), so renderHints prints mutago's hint verbatim.
func TestRender_PrintsExpressionRemoveHintVerbatim(t *testing.T) {
	hint := "Write a test where the replaced operand alone decides the result — the other operand is true for && or false for || — and assert the exact outcome"
	r := newResult(summary{Total: 1, Escaped: 1}, "a.go")
	r.mutants = []mutant{{File: "a.go", Line: 1, Mutator: "expression/remove", KillHint: hint}}
	want := "\n  expression/remove: " + hint + "\n"
	if got := r.render(consoleLimits, sources{}); !strings.Contains(got, want) {
		t.Errorf("render(consoleLimits) =\n%s\nwant it to contain %q", got, want)
	}
}

// The three mutants replace names that share their first 50 characters; two
// of them replace it with x, and the console prints those two the same way.
func TestRender_TheConsoleCountsMutantsThatPrintTheSameWayOnceCut(t *testing.T) {
	prefix := strings.Repeat("p", 50)
	r := newResult(summary{Total: 3, Escaped: 3}, "a.go")
	for _, m := range []mutant{
		{Diff: lineDiff("v = "+prefix+"a", "v = x")},
		{Diff: lineDiff("v = "+prefix+"b", "v = y")},
		{Diff: lineDiff("v = "+prefix+"c", "v = x")},
	} {
		m.File, m.Line, m.Mutator = "a.go", 1, "m"
		r.mutants = append(r.mutants, m)
	}
	want := "        2 survived: `" + prefix + "...` → `x` (m)\n" +
		"        survived: `" + prefix + "...` → `y` (m)\n"
	if got := r.render(consoleLimits, sources{}); !strings.Contains(got, want) {
		t.Errorf("render(consoleLimits) =\n%s\nwant it to contain\n%s", got, want)
	}
}

// An errored mutant has no diff, so the file has nothing for the note about
// mutago's diffs to explain; TestRender_TheFileAddsEachMutantsDiff shows the
// note above a diff.
func TestRender_TheFileOmitsTheNoteOnDiffsWhenNoMutantHasOne(t *testing.T) {
	r := newResult(summary{Total: 1, Errored: 1}, "a.go")
	r.mutants = []mutant{{File: "a.go", Line: 1, Mutator: "branch/if", errored: true}}
	if got := r.render(noLimits, sources{}); strings.Contains(got, "mutago prints each diff") {
		t.Errorf("render(noLimits) =\n%s\nwant no note on diffs", got)
	}
}
