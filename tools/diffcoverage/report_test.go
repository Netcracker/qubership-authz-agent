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
	"slices"
	"strings"
	"testing"
)

func TestRender_CapsConsoleOutputAndWritesUncappedFullReport(t *testing.T) {
	t.Parallel()

	var files []fileReport
	for i := range 12 {
		var unc []uncoveredLine
		for l := 1; l <= 6; l++ {
			unc = append(unc, uncoveredLine{line: l, text: fmt.Sprintf("stmt(%d, %d)", i, l)})
		}
		files = append(files, fileReport{
			path:      fmt.Sprintf("pkg/file%02d.go", i),
			executed:  1,
			total:     7,
			uncovered: unc,
		})
	}
	rep := report{
		base:           baseResolution{ref: "origin/main", mergeBase: "1a2b3c4d5e"},
		reportPath:     "test/artifacts/coverage/diff-coverage.txt",
		files:          files,
		totalExecuted:  12,
		totalLines:     84,
		totalUncovered: 72,
	}

	console := rep.render(consoleLimits)
	if !strings.Contains(console, "... (22 more lines omitted from console output)") {
		t.Errorf("console report missing truncation count (72 - 50 = 22):\n%s", console)
	}
	if !strings.Contains(console, "Full report: test/artifacts/coverage/diff-coverage.txt") {
		t.Errorf("console report missing full report path:\n%s", console)
	}
	if strings.Contains(console, "pkg/file11.go") {
		t.Errorf("console report exceeded 10-file / 50-line cap:\n%s", console)
	}

	full := rep.render(noLimits)
	if !strings.Contains(full, "pkg/file11.go") || !strings.Contains(full, "stmt(11, 6)") {
		t.Errorf("full report missing tail file/line:\n%s", full)
	}
	if strings.Contains(full, "omitted from console output") || strings.Contains(full, "Full report:") {
		t.Errorf("full report must not include console truncation or footer:\n%s", full)
	}
}

func TestRender_CapBoundaries(t *testing.T) {
	t.Parallel()

	t.Run("10 files fit without omission; 11th file is omitted", func(t *testing.T) {
		t.Parallel()
		makeFiles := func(n int) report {
			var fs []fileReport
			for i := range n {
				fs = append(fs, fileReport{
					path:      fmt.Sprintf("pkg/f%02d.go", i),
					total:     2,
					uncovered: []uncoveredLine{{line: 1, text: "a()"}, {line: 2, text: "b()"}},
				})
			}
			return report{
				base:           baseResolution{ref: "origin/main", mergeBase: "1111111"},
				files:          fs,
				totalLines:     n * 2,
				totalUncovered: n * 2,
			}
		}
		at10 := makeFiles(10).render(consoleLimits)
		if strings.Contains(at10, "omitted") || !strings.Contains(at10, "pkg/f09.go") {
			t.Errorf("10 files should not truncate:\n%s", at10)
		}
		at11 := makeFiles(11).render(consoleLimits)
		if !strings.Contains(at11, "... (2 more lines omitted from console output)") || strings.Contains(at11, "pkg/f10.go") {
			t.Errorf("11th file should omit 2 lines:\n%s", at11)
		}
	})

	t.Run("20 lines per file fit; 21st line and overflow acknowledged lines are omitted", func(t *testing.T) {
		t.Parallel()
		var unc []uncoveredLine
		for l := 1; l <= 20; l++ {
			unc = append(unc, uncoveredLine{line: l, text: fmt.Sprintf("u(%d)", l)})
		}
		at20 := report{
			base:           baseResolution{ref: "origin/main", mergeBase: "1111111"},
			files:          []fileReport{{path: "pkg/one.go", total: 20, uncovered: unc}},
			totalLines:     20,
			totalUncovered: 20,
		}.render(consoleLimits)
		if strings.Contains(at20, "omitted") || !strings.Contains(at20, "u(20)") {
			t.Errorf("20 lines in one file should not truncate:\n%s", at20)
		}

		at23 := report{
			base: baseResolution{ref: "origin/main", mergeBase: "1111111"},
			files: []fileReport{{
				path:         "pkg/one.go",
				total:        23,
				uncovered:    append(unc, uncoveredLine{line: 21, text: "u(21)"}),
				acknowledged: []uncoveredLine{{line: 22, text: "a(22)", reason: "r1"}, {line: 23, text: "a(23)", reason: "r2"}},
			}},
			totalLines:     23,
			totalUncovered: 21,
			totalAck:       2,
		}.render(consoleLimits)
		if !strings.Contains(at23, "... (3 more lines omitted from console output)") || strings.Contains(at23, "u(21)") || strings.Contains(at23, "Acknowledged") {
			t.Errorf("21 uncovered + 2 ack lines in one file should omit 3 lines:\n%s", at23)
		}
	})

	t.Run("50 total lines fit; 51st line is omitted", func(t *testing.T) {
		t.Parallel()
		makeReport := func(extra int) report {
			var fs []fileReport
			for i := range 5 {
				var unc []uncoveredLine
				count := 10
				if i == 4 {
					count += extra
				}
				for l := 1; l <= count; l++ {
					unc = append(unc, uncoveredLine{line: l, text: fmt.Sprintf("s(%d,%d)", i, l)})
				}
				fs = append(fs, fileReport{path: fmt.Sprintf("pkg/p%d.go", i), total: count, uncovered: unc})
			}
			return report{
				base:           baseResolution{ref: "origin/main", mergeBase: "1111111"},
				files:          fs,
				totalLines:     50 + extra,
				totalUncovered: 50 + extra,
			}
		}
		if got := makeReport(0).render(consoleLimits); strings.Contains(got, "omitted") {
			t.Errorf("50 total lines should not truncate:\n%s", got)
		}
		if got := makeReport(1).render(consoleLimits); !strings.Contains(got, "... (1 more lines omitted from console output)") {
			t.Errorf("51 total lines should omit 1 line:\n%s", got)
		}
	})
}

func TestRender_FilteredAcknowledgedAndBuildTagged(t *testing.T) {
	t.Parallel()

	rep := report{
		base:       baseResolution{ref: "origin/main", mergeBase: "abcdef123456"},
		filtered:   true,
		filterNote: "./internal/pips -run TestFoo",
		reportPath: "test/artifacts/coverage/diff-coverage.txt",
		files: []fileReport{
			{
				path:     "internal/pips/a.go",
				executed: 2,
				total:    4,
				uncovered: []uncoveredLine{
					{line: 18, text: "return err"},
				},
				acknowledged: []uncoveredLine{
					{line: 22, text: "panic(err)", reason: "unreachable invariant"},
				},
			},
		},
		buildTaggedFiles: []string{"components/authz-agent/testroutes_paritytest.go"},
		totalExecuted:    2,
		totalLines:       4,
		totalUncovered:   1,
		totalAck:         1,
	}

	got := rep.render(consoleLimits)
	for _, want := range []string{
		"Diff coverage against origin/main (merge base abcdef1) (filtered run: ./internal/pips -run TestFoo; reflects only the tests that ran):",
		"internal/pips/a.go: 2 of 4 changed lines executed",
		"  18: return err",
		"  Acknowledged (not executed):",
		"    22: panic(err)  [unreachable invariant]",
		"Total: 2/4 changed lines executed (1 uncovered, 1 acknowledged).",
		"Not instrumented (build-tagged): components/authz-agent/testroutes_paritytest.go",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("render() missing %q in:\n%s", want, got)
		}
	}
}

func TestRender_ZeroChangedExecutableLines(t *testing.T) {
	t.Parallel()

	rep := report{
		base:             baseResolution{ref: "origin/main", mergeBase: "1234567890", warning: "shallow clone warning"},
		filtered:         true,
		buildTaggedFiles: []string{"tag.go"},
		reportPath:       "test/artifacts/coverage/diff-coverage.txt",
	}
	got := rep.render(consoleLimits)
	for _, want := range []string{
		"diff-coverage: shallow clone warning",
		"(filtered run; reflects only the tests that ran):",
		"No changed executable Go lines in the root module.",
		"Not instrumented (build-tagged): tag.go",
		"Full report: test/artifacts/coverage/diff-coverage.txt",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("render() missing %q in:\n%s", want, got)
		}
	}
}

func TestBuildReport_SortsFilesAndTracksBuildConstraints(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeFile("a.go", "package p\nfunc a() {\n\t_ = 1\n\t_ = 2\n}\n")
	writeFile("b.go", "package p\nfunc b() {\n\t_ = 1\n\t// diff-coverage: ignore -- r1\n\t_ = 2\n\t// diff-coverage: ignore -- r2\n\t_ = 3\n}\n")
	writeFile("c.go", "package p\nfunc c() {\n\t_ = 1\n\t// diff-coverage: ignore -- r1\n\t_ = 2\n}\n")
	writeFile("d.go", "package p\nfunc d() {\n\t_ = 1\n}\n")
	writeFile("gobuild.go", "//go:build integration\npackage p\nfunc x() {}\n")
	writeFile("plusbuild.go", "// +build jayway\n\npackage p\nfunc y() {}\n")

	blocks := map[string][]coverBlock{
		"a.go": {{startLine: 2, startCol: 10, endLine: 5, endCol: 2, numStmt: 2, count: 0}},
		"b.go": {{startLine: 2, startCol: 10, endLine: 8, endCol: 2, numStmt: 3, count: 0}},
		"c.go": {{startLine: 2, startCol: 10, endLine: 6, endCol: 2, numStmt: 2, count: 0}},
		"d.go": {{startLine: 2, startCol: 10, endLine: 4, endCol: 2, numStmt: 1, count: 1}},
	}
	changed := map[string][]int{
		"a.go":         {3, 4},
		"b.go":         {3, 5, 7},
		"c.go":         {3, 5},
		"d.go":         {3},
		"gobuild.go":   {3},
		"plusbuild.go": {4},
	}

	rep, err := buildReport(dir, baseResolution{ref: "origin/main", mergeBase: "1234567"}, false, "", "", changed, blocks)
	if err != nil {
		t.Fatalf("buildReport() error = %v", err)
	}
	var order []string
	for _, f := range rep.files {
		order = append(order, f.path)
	}
	if want := []string{"a.go", "b.go", "c.go"}; !slices.Equal(order, want) {
		t.Errorf("file order = %v, want %v", order, want)
	}
	if want := []string{"gobuild.go", "plusbuild.go"}; !slices.Equal(rep.buildTaggedFiles, want) {
		t.Errorf("buildTaggedFiles = %v, want %v", rep.buildTaggedFiles, want)
	}
	rendered := rep.render(noLimits)
	if count := strings.Count(rendered, "  Acknowledged (not executed):\n"); count != 2 {
		t.Errorf("Acknowledged header printed %d times, want 2 (once per file with acknowledged lines):\n%s", count, rendered)
	}
}
