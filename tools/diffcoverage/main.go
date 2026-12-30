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

// Diff-coverage prints the changed non-test Go lines in the root module that no
// test executed during a coverage run, writes the full uncapped report to a
// file, and exits 0 unless its arguments or an explicit -diff-base ref are
// invalid.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main with its arguments and output streams passed in; it returns the
// exit status.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("diff-coverage", flag.ContinueOnError)
	flags.SetOutput(stderr)
	repo := flags.String("repo", ".", "path to the repository root")
	profile := flags.String("profile", "", "path to the Go coverage profile written by go test -coverprofile")
	reportPath := flags.String("report", "", "path to write the full uncapped report")
	diffBase := flags.String("diff-base", "", "explicit base git ref (from DIFF_BASE); must resolve to a commit")
	filtered := flags.Bool("filtered", false, "whether the test run executed only a subset of tests")
	filterNote := flags.String("filter-note", "", "description of the filter when -filtered is set")
	testPackages := flags.String("test-packages", "", "TEST_PACKAGES value used for go test (defaults to env TEST_PACKAGES)")
	testArgs := flags.String("test-args", "", "TEST_ARGS value used for go test (defaults to env TEST_ARGS)")
	checkBaseOnly := flags.Bool("check-base-only", false, "validate -diff-base and exit without reading a profile")
	if err := flags.Parse(args); err != nil {
		return 2
	}

	repoRoot, err := filepath.Abs(*repo)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "diff-coverage: resolve repo path: %v\n", err)
		return 2
	}

	g := gitRunner{dir: repoRoot}
	base, err := resolveBase(g, *diffBase)
	if err != nil {
		if errors.Is(err, errBadDiffBase) {
			_, _ = fmt.Fprintf(stderr, "diff-coverage: %v\n", err)
			return 2
		}
		// Any non-explicit base problem prints a diagnostic instead of an empty
		// report so "nothing was checked" does not look like "nothing is uncovered".
		msg := fmt.Sprintf("Diff coverage: %v; nothing was checked.\n", err)
		writeDiagnostic(stdout, stderr, *reportPath, msg)
		return 0
	}
	if *checkBaseOnly {
		return 0
	}
	if *profile == "" {
		_, _ = fmt.Fprintln(stderr, "diff-coverage: -profile is required")
		return 2
	}

	isFiltered, note := resolveFilter(*filtered, *filterNote, *testPackages, *testArgs)
	req := reportRequest{
		repoRoot:    repoRoot,
		base:        base,
		profilePath: *profile,
		reportPath:  *reportPath,
		filtered:    isFiltered,
		filterNote:  note,
	}
	return produceReport(g, req, stdout, stderr)
}

type reportRequest struct {
	repoRoot    string
	base        baseResolution
	profilePath string
	reportPath  string
	filtered    bool
	filterNote  string
}

func resolveFilter(filtered bool, filterNote, testPackages, testArgs string) (bool, string) {
	if filtered {
		return true, strings.TrimSpace(filterNote)
	}
	if testPackages == "" {
		testPackages = os.Getenv("TEST_PACKAGES")
	}
	if testArgs == "" {
		testArgs = os.Getenv("TEST_ARGS")
	}
	return detectFilter(testPackages, testArgs)
}

func produceReport(g gitRunner, req reportRequest, stdout, stderr io.Writer) int {
	modulePath, err := readModulePath(filepath.Join(req.repoRoot, "go.mod"))
	if err != nil {
		msg := fmt.Sprintf("Diff coverage against %s: could not read go.mod (%v); nothing was checked.\n", req.base.label(), err)
		writeDiagnostic(stdout, stderr, req.reportPath, msg)
		return 0
	}

	blocksByFile, err := loadCoverProfile(req.profilePath, modulePath)
	if err != nil {
		msg := fmt.Sprintf("Diff coverage against %s: %v; nothing was checked.\n", req.base.label(), err)
		writeDiagnostic(stdout, stderr, req.reportPath, msg)
		return 0
	}

	changed, err := collectChangedLines(g, req.repoRoot, req.base.mergeBase)
	if err != nil {
		msg := fmt.Sprintf("Diff coverage against %s: could not collect changed lines (%v); nothing was checked.\n", req.base.label(), err)
		writeDiagnostic(stdout, stderr, req.reportPath, msg)
		return 0
	}

	rep, err := buildReport(req, changed, blocksByFile)
	if err != nil {
		msg := fmt.Sprintf("Diff coverage against %s: could not build report (%v); nothing was checked.\n", req.base.label(), err)
		writeDiagnostic(stdout, stderr, req.reportPath, msg)
		return 0
	}

	if req.reportPath != "" {
		if err := writeReportFile(req.reportPath, rep.render(noLimits)); err != nil {
			_, _ = fmt.Fprintf(stderr, "diff-coverage: write full report %s: %v\n", req.reportPath, err)
		}
	}
	_, _ = fmt.Fprint(stdout, rep.render(consoleLimits))
	return 0
}

func writeDiagnostic(stdout, stderr io.Writer, reportPath, msg string) {
	if reportPath != "" {
		if err := writeReportFile(reportPath, msg); err != nil {
			_, _ = fmt.Fprintf(stderr, "diff-coverage: write full report %s: %v\n", reportPath, err)
		}
	}
	_, _ = fmt.Fprint(stdout, msg)
}

func writeReportFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

// readModulePath extracts the module path from the "module" directive of go.mod.
func readModulePath(goModPath string) (string, error) {
	data, err := os.ReadFile(goModPath)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			return strings.Trim(fields[1], `"`), nil
		}
	}
	return "", fmt.Errorf("no module directive in %s", goModPath)
}
