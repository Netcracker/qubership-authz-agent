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
	"bufio"
	"fmt"
	"go/scanner"
	"go/token"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// generatedPattern matches the standard Go generated-file header comment
// documented at https://go.dev/s/generatedcode.
var generatedPattern = regexp.MustCompile(`^// Code generated .* DO NOT EDIT\.$`)

// ignorePrefix introduces a line-level acknowledgement comment.
const ignorePrefix = "diff-coverage: ignore --"

// coverBlock is one statement block from a Go coverage profile.
type coverBlock struct {
	startLine int
	startCol  int
	endLine   int
	endCol    int
	numStmt   int
	count     int
}

type blockKey struct {
	file      string
	startLine int
	startCol  int
	endLine   int
	endCol    int
}

// loadCoverProfile reads the Go coverage profile at path and indexes its blocks
// by repository-relative file path for files under modulePath.
func loadCoverProfile(path, modulePath string) (map[string][]coverBlock, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("coverage profile %s could not be read: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	return parseCoverProfile(f, modulePath)
}

type coverAggregator struct {
	prefix string
	order  []blockKey
	byKey  map[blockKey]*coverAggEntry
}

type coverAggEntry struct {
	file  string
	block coverBlock
}

func (a *coverAggregator) add(file string, blk coverBlock) {
	if !strings.HasPrefix(file, a.prefix) {
		return
	}
	rel := strings.TrimPrefix(file, a.prefix)
	k := blockKey{
		file:      rel,
		startLine: blk.startLine,
		startCol:  blk.startCol,
		endLine:   blk.endLine,
		endCol:    blk.endCol,
	}
	if existing, ok := a.byKey[k]; ok {
		existing.block.count += blk.count
		return
	}
	a.order = append(a.order, k)
	a.byKey[k] = &coverAggEntry{file: rel, block: blk}
}

func (a *coverAggregator) blocksByFile() map[string][]coverBlock {
	out := make(map[string][]coverBlock)
	for _, k := range a.order {
		e := a.byKey[k]
		out[e.file] = append(out[e.file], e.block)
	}
	return out
}

// parseCoverProfile parses a Go coverage profile, aggregating counts across
// repeated block entries produced by -coverpkg runs.
func parseCoverProfile(r io.Reader, modulePath string) (map[string][]coverBlock, error) {
	sc := bufio.NewScanner(r)
	// Coverage profile lines are short, but allow long paths safely.
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	if err := readModeHeader(sc); err != nil {
		return nil, err
	}

	agg := coverAggregator{
		prefix: modulePath + "/",
		byKey:  make(map[blockKey]*coverAggEntry),
	}
	lineNum := 1
	for sc.Scan() {
		lineNum++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		file, blk, err := parseCoverLine(text)
		if err != nil {
			return nil, fmt.Errorf("coverage profile line %d: %w", lineNum, err)
		}
		agg.add(file, blk)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read coverage profile: %w", err)
	}

	out := agg.blocksByFile()
	if len(out) == 0 {
		return nil, fmt.Errorf("coverage profile contains no blocks for module %s", modulePath)
	}
	return out, nil
}

func readModeHeader(sc *bufio.Scanner) error {
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return fmt.Errorf("read coverage profile: %w", err)
		}
		return fmt.Errorf("coverage profile is empty")
	}
	first := strings.TrimSpace(sc.Text())
	if !strings.HasPrefix(first, "mode:") {
		return fmt.Errorf("coverage profile missing mode header: %q", first)
	}
	return nil
}

// parseCoverLine parses "<file>:<startLine>.<startCol>,<endLine>.<endCol> <numStmt> <count>".
func parseCoverLine(line string) (string, coverBlock, error) {
	fields := strings.Fields(line)
	if len(fields) != 3 {
		return "", coverBlock{}, fmt.Errorf("expected 3 fields, got %d in %q", len(fields), line)
	}
	colon := strings.LastIndexByte(fields[0], ':')
	if colon <= 0 {
		return "", coverBlock{}, fmt.Errorf("missing file:range separator in %q", fields[0])
	}
	file := fields[0][:colon]
	rangePart := fields[0][colon+1:]
	startStr, endStr, ok := strings.Cut(rangePart, ",")
	if !ok {
		return "", coverBlock{}, fmt.Errorf("missing range comma in %q", rangePart)
	}
	startLine, startCol, err := parsePos(startStr)
	if err != nil {
		return "", coverBlock{}, err
	}
	endLine, endCol, err := parsePos(endStr)
	if err != nil {
		return "", coverBlock{}, err
	}
	numStmt, err := strconv.Atoi(fields[1])
	if err != nil {
		return "", coverBlock{}, fmt.Errorf("invalid statement count %q: %w", fields[1], err)
	}
	count, err := strconv.Atoi(fields[2])
	if err != nil {
		return "", coverBlock{}, fmt.Errorf("invalid execution count %q: %w", fields[2], err)
	}
	return file, coverBlock{
		startLine: startLine,
		startCol:  startCol,
		endLine:   endLine,
		endCol:    endCol,
		numStmt:   numStmt,
		count:     count,
	}, nil
}

func parsePos(s string) (line, col int, err error) {
	lineStr, colStr, ok := strings.Cut(s, ".")
	if !ok {
		return 0, 0, fmt.Errorf("invalid position %q", s)
	}
	line, err = strconv.Atoi(lineStr)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid line in %q: %w", s, err)
	}
	col, err = strconv.Atoi(colStr)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid column in %q: %w", s, err)
	}
	return line, col, nil
}

// isGenerated reports whether src carries a standard Go generated-file header
// comment before the package declaration.
func isGenerated(src []byte) bool {
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, scanner.ScanComments)
	for {
		_, tok, lit := s.Scan()
		switch tok {
		case token.EOF, token.PACKAGE:
			return false
		case token.COMMENT:
			if generatedPattern.MatchString(lit) {
				return true
			}
		}
	}
}

type tokenPos struct {
	line int
	col  int
}

// lineCoverage maps each executable 1-based line number in src to whether every
// coverage block containing executable tokens on that line was executed.
//
// Go's coverage blocks start at the opening brace of a compound statement and
// end at its closing brace, so a naive line-range check would mark an executed
// "if cond {" line or a closing "}" line as uncovered when the body is not
// taken. Scanning src once with go/scanner ignores line and multi-line block
// comments and matches only non-brace executable tokens against each block's
// [start, end) position range.
func lineCoverage(src []byte, blocks []coverBlock) map[int]bool {
	if len(blocks) == 0 || len(src) == 0 {
		return nil
	}
	tokens := executableTokenPositions(src)
	if len(tokens) == 0 {
		return nil
	}

	covered := make(map[int]bool)
	for _, b := range blocks {
		if b.numStmt == 0 {
			continue
		}
		recordBlockLines(tokens, b, covered)
	}
	return covered
}

func recordBlockLines(tokens []tokenPos, b coverBlock, covered map[int]bool) {
	executed := b.count > 0
	idx := sort.Search(len(tokens), func(i int) bool {
		return tokens[i].line >= b.startLine
	})
	for i := idx; i < len(tokens) && tokens[i].line <= b.endLine; i++ {
		p := tokens[i]
		if !posInBlock(p, b) {
			continue
		}
		if prev, seen := covered[p.line]; seen {
			covered[p.line] = prev && executed
		} else {
			covered[p.line] = executed
		}
	}
}

func posInBlock(p tokenPos, b coverBlock) bool {
	if p.line < b.startLine || p.line > b.endLine {
		return false
	}
	if p.line == b.startLine && p.col < b.startCol {
		return false
	}
	if p.line == b.endLine && p.col >= b.endCol {
		return false
	}
	return true
}

// executableTokenPositions scans src once with go/scanner (skipping line and
// multi-line block comments) and returns the (line, 1-based byte column) of
// every token other than braces and semicolons.
func executableTokenPositions(src []byte) []tokenPos {
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, 0)

	var out []tokenPos
	for {
		pos, tok, _ := s.Scan()
		if tok == token.EOF {
			return out
		}
		if tok == token.LBRACE || tok == token.RBRACE || tok == token.SEMICOLON {
			continue
		}
		p := file.Position(pos)
		out = append(out, tokenPos{line: p.Line, col: p.Column})
	}
}

// extractAcknowledgements scans src for "// diff-coverage: ignore -- <reason>"
// comments and returns a map from 1-based line number to the reason. A comment
// on an executable line acknowledges that line; a standalone comment line
// acknowledges the next line.
func extractAcknowledgements(src []byte) map[int]string {
	hasCode, comments := scanIgnoreComments(src)
	return mapAcknowledgements(hasCode, comments)
}

func scanIgnoreComments(src []byte) (map[int]bool, map[int]string) {
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, scanner.ScanComments)

	hasCode := make(map[int]bool)
	comments := make(map[int]string)
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			return hasCode, comments
		}
		ln := file.Line(pos)
		if tok == token.COMMENT {
			if reason, ok := parseIgnoreComment(lit); ok {
				comments[ln] = reason
			}
			continue
		}
		if tok != token.SEMICOLON {
			hasCode[ln] = true
		}
	}
}

func mapAcknowledgements(hasCode map[int]bool, comments map[int]string) map[int]string {
	ack := make(map[int]string, len(comments))
	for ln, reason := range comments {
		if !hasCode[ln] {
			ack[ln+1] = reason
		}
	}
	// An inline comment on the line itself takes precedence over a standalone
	// comment on the preceding line.
	for ln, reason := range comments {
		if hasCode[ln] {
			ack[ln] = reason
		}
	}
	return ack
}

func parseIgnoreComment(lit string) (string, bool) {
	if !strings.HasPrefix(lit, "//") {
		return "", false
	}
	body := strings.TrimSpace(strings.TrimPrefix(lit, "//"))
	after, ok := strings.CutPrefix(body, ignorePrefix)
	if !ok {
		return "", false
	}
	reason := strings.TrimSpace(after)
	if reason == "" {
		return "", false
	}
	return reason, true
}

func splitSourceLines(src []byte) [][]byte {
	if len(src) == 0 {
		return nil
	}
	raw := strings.Split(string(src), "\n")
	if len(raw) > 0 && raw[len(raw)-1] == "" {
		raw = raw[:len(raw)-1]
	}
	out := make([][]byte, len(raw))
	for i, l := range raw {
		out[i] = []byte(strings.TrimSuffix(l, "\r"))
	}
	return out
}
