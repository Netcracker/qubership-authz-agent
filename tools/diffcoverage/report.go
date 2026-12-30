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
	"cmp"
	"fmt"
	"go/build/constraint"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// limits bounds how much of a report the console prints. A zero field means no
// bound.
type limits struct {
	files, linesPerFile, lines int
}

var (
	// consoleLimits matches tools/mutationreport so console output stays
	// compact while the full report file holds every file and line.
	consoleLimits = limits{files: 10, linesPerFile: 20, lines: 50}
	noLimits      = limits{}
)

type uncoveredLine struct {
	line   int
	text   string
	reason string
}

type fileReport struct {
	path         string
	executed     int
	total        int
	uncovered    []uncoveredLine
	acknowledged []uncoveredLine
}

type report struct {
	base             baseResolution
	filtered         bool
	filterNote       string
	reportPath       string
	files            []fileReport
	buildTaggedFiles []string
	totalExecuted    int
	totalLines       int
	totalUncovered   int
	totalAck         int
}

// buildReport combines changed line sets with coverage blocks from the profile
// to produce a deterministic report.
func buildReport(
	repoRoot string,
	base baseResolution,
	filtered bool,
	filterNote string,
	reportPath string,
	changed map[string][]int,
	blocksByFile map[string][]coverBlock,
) (report, error) {
	rep := report{
		base:       base,
		filtered:   filtered,
		filterNote: strings.TrimSpace(filterNote),
		reportPath: reportPath,
	}

	paths := sortedKeys(changed)
	for _, rel := range paths {
		src, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if err != nil {
			return report{}, err
		}
		blocks := blocksByFile[rel]
		if len(blocks) == 0 {
			if hasBuildConstraint(src) {
				rep.buildTaggedFiles = append(rep.buildTaggedFiles, rel)
			}
			continue
		}
		fr := buildFileReport(rel, src, changed[rel], blocks)
		if fr.total == 0 {
			continue
		}
		rep.addFileReport(fr)
	}

	slices.SortFunc(rep.files, compareFileReports)
	return rep, nil
}

func sortedKeys(m map[string][]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func buildFileReport(rel string, src []byte, changedLines []int, blocks []coverBlock) fileReport {
	cov := lineCoverage(src, blocks)
	acks := extractAcknowledgements(src)
	srcLines := splitSourceLines(src)

	fr := fileReport{path: rel}
	for _, ln := range changedLines {
		executed, ok := cov[ln]
		if !ok {
			continue
		}
		fr.total++
		if executed {
			fr.executed++
			continue
		}
		text := lineText(srcLines, ln)
		if reason, acknowledged := acks[ln]; acknowledged {
			fr.acknowledged = append(fr.acknowledged, uncoveredLine{line: ln, text: text, reason: reason})
		} else {
			fr.uncovered = append(fr.uncovered, uncoveredLine{line: ln, text: text})
		}
	}
	return fr
}

func lineText(srcLines [][]byte, ln int) string {
	if ln < 1 || ln > len(srcLines) {
		return ""
	}
	return strings.TrimSpace(string(srcLines[ln-1]))
}

func (r *report) addFileReport(fr fileReport) {
	r.totalExecuted += fr.executed
	r.totalLines += fr.total
	r.totalUncovered += len(fr.uncovered)
	r.totalAck += len(fr.acknowledged)
	if len(fr.uncovered) > 0 || len(fr.acknowledged) > 0 {
		r.files = append(r.files, fr)
	}
}

func compareFileReports(a, b fileReport) int {
	if c := cmp.Compare(len(b.uncovered), len(a.uncovered)); c != 0 {
		return c
	}
	if c := cmp.Compare(len(b.acknowledged), len(a.acknowledged)); c != 0 {
		return c
	}
	return cmp.Compare(a.path, b.path)
}

// hasBuildConstraint reports whether src carries a //go:build or // +build tag
// before the package declaration.
func hasBuildConstraint(src []byte) bool {
	for _, line := range strings.Split(string(src), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") {
			return false
		}
		if constraint.IsGoBuild(trimmed) || constraint.IsPlusBuild(trimmed) {
			return true
		}
	}
	return false
}

type renderBudget struct {
	lim            limits
	shownFiles     int
	shownLines     int
	truncatedFiles int
	truncatedLines int
}

func (rb *renderBudget) canShowFile() bool {
	if rb.lim.files > 0 && rb.shownFiles >= rb.lim.files {
		return false
	}
	return rb.lim.lines == 0 || rb.shownLines < rb.lim.lines
}

func (rb *renderBudget) canShowLine(fileShown int) bool {
	if rb.lim.linesPerFile > 0 && fileShown >= rb.lim.linesPerFile {
		return false
	}
	return rb.lim.lines == 0 || rb.shownLines < rb.lim.lines
}

// render formats the report under lim. Zero limits render every file and line.
func (r report) render(lim limits) string {
	var b strings.Builder

	if r.base.warning != "" {
		fmt.Fprintf(&b, "diff-coverage: %s\n", r.base.warning)
	}
	r.writeHeader(&b)

	if r.totalLines == 0 {
		b.WriteString("No changed executable Go lines in the root module.\n")
		r.writeBuildTagged(&b)
		r.writeFullReportPath(&b, lim)
		return b.String()
	}

	budget := renderBudget{lim: lim}
	for _, f := range r.files {
		renderFile(&b, f, &budget)
	}
	if budget.truncatedFiles > 0 || budget.truncatedLines > 0 {
		fmt.Fprintf(&b, "... (%d more lines omitted from console output)\n", budget.truncatedLines)
	}

	r.writeTotal(&b)
	r.writeBuildTagged(&b)
	r.writeFullReportPath(&b, lim)
	return b.String()
}

func (r report) writeHeader(b *strings.Builder) {
	fmt.Fprintf(b, "Diff coverage against %s", r.base.label())
	if r.filtered {
		if r.filterNote != "" {
			fmt.Fprintf(b, " (filtered run: %s; reflects only the tests that ran)", r.filterNote)
		} else {
			b.WriteString(" (filtered run; reflects only the tests that ran)")
		}
	}
	b.WriteString(":\n")
}

func renderFile(b *strings.Builder, f fileReport, rb *renderBudget) {
	if !rb.canShowFile() {
		rb.truncatedFiles++
		rb.truncatedLines += len(f.uncovered) + len(f.acknowledged)
		return
	}
	rb.shownFiles++
	fmt.Fprintf(b, "%s: %d of %d changed lines executed\n", f.path, f.executed, f.total)

	fileShown := 0
	for _, u := range f.uncovered {
		if !rb.canShowLine(fileShown) {
			rb.truncatedLines++
			continue
		}
		fmt.Fprintf(b, "  %d: %s\n", u.line, u.text)
		fileShown++
		rb.shownLines++
	}
	renderAcknowledged(b, f.acknowledged, &fileShown, rb)
}

func renderAcknowledged(b *strings.Builder, acks []uncoveredLine, fileShown *int, rb *renderBudget) {
	headerWritten := false
	for _, u := range acks {
		if !rb.canShowLine(*fileShown) {
			rb.truncatedLines++
			continue
		}
		if !headerWritten {
			b.WriteString("  Acknowledged (not executed):\n")
			headerWritten = true
		}
		fmt.Fprintf(b, "    %d: %s  [%s]\n", u.line, u.text, u.reason)
		*fileShown++
		rb.shownLines++
	}
}

func (r report) writeTotal(b *strings.Builder) {
	if r.totalAck > 0 {
		fmt.Fprintf(b, "Total: %d/%d changed lines executed (%d uncovered, %d acknowledged).\n",
			r.totalExecuted, r.totalLines, r.totalUncovered, r.totalAck)
		return
	}
	fmt.Fprintf(b, "Total: %d/%d changed lines executed (%d uncovered).\n",
		r.totalExecuted, r.totalLines, r.totalUncovered)
}

func (r report) writeBuildTagged(b *strings.Builder) {
	if len(r.buildTaggedFiles) == 0 {
		return
	}
	fmt.Fprintf(b, "Not instrumented (build-tagged): %s\n", strings.Join(r.buildTaggedFiles, ", "))
}

func (r report) writeFullReportPath(b *strings.Builder, lim limits) {
	// Only the console rendering points to the file on disk.
	if r.reportPath != "" && (lim.files > 0 || lim.lines > 0 || lim.linesPerFile > 0) {
		fmt.Fprintf(b, "Full report: %s\n", r.reportPath)
	}
}
