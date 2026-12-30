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
	"strconv"
	"strings"
)

// detectFilter reports whether testPackages or testArgs restricts the test run
// to a subset of tests, and returns a human-readable summary of the filter.
func detectFilter(testPackages, testArgs string) (bool, string) {
	pkgs := strings.TrimSpace(testPackages)
	args := strings.TrimSpace(testArgs)

	pkgFiltered := pkgs != "" && pkgs != "./..."
	argFiltered := hasFilterArg(splitShellArgs(args))
	if !pkgFiltered && !argFiltered {
		return false, ""
	}
	var parts []string
	if pkgFiltered {
		parts = append(parts, pkgs)
	}
	if argFiltered {
		parts = append(parts, args)
	}
	return true, strings.Join(parts, " ")
}

func hasFilterArg(tokens []string) bool {
	for _, tok := range tokens {
		if isFilterFlag(tok) {
			return true
		}
	}
	return false
}

// isFilterFlag reports whether tok is a go test flag that runs a subset of
// tests (-run, -skip, -short, or their -- / -test. forms).
func isFilterFlag(tok string) bool {
	if !strings.HasPrefix(tok, "-") || tok == "-" || tok == "--" {
		return false
	}
	trimmed := strings.TrimPrefix(tok, "--")
	if trimmed == tok {
		trimmed = strings.TrimPrefix(tok, "-")
	}
	trimmed = strings.TrimPrefix(trimmed, "test.")
	name, val, hasEq := strings.Cut(trimmed, "=")
	switch name {
	case "run", "skip":
		return true
	case "short":
		if !hasEq {
			return true
		}
		b, err := strconv.ParseBool(val)
		return err == nil && b
	default:
		return false
	}
}

type shellArgSplitter struct {
	out     []string
	cur     strings.Builder
	inToken bool
	quote   byte
	escaped bool
}

func (s *shellArgSplitter) step(ch byte) {
	if s.escaped {
		s.write(ch)
		s.escaped = false
		return
	}
	if ch == '\\' && s.quote != '\'' {
		s.escaped = true
		s.inToken = true
		return
	}
	if s.quote != 0 {
		s.stepQuoted(ch)
		return
	}
	s.stepUnquoted(ch)
}

func (s *shellArgSplitter) stepQuoted(ch byte) {
	if ch == s.quote {
		s.quote = 0
		return
	}
	s.cur.WriteByte(ch)
}

func (s *shellArgSplitter) stepUnquoted(ch byte) {
	if ch == '\'' || ch == '"' {
		s.quote = ch
		s.inToken = true
		return
	}
	if isASCIIWhitespace(ch) {
		s.flush()
		return
	}
	s.write(ch)
}

func (s *shellArgSplitter) write(ch byte) {
	s.cur.WriteByte(ch)
	s.inToken = true
}

func (s *shellArgSplitter) flush() {
	if !s.inToken {
		return
	}
	s.out = append(s.out, s.cur.String())
	s.cur.Reset()
	s.inToken = false
}

func isASCIIWhitespace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'
}

// splitShellArgs splits s on ASCII whitespace while respecting single quotes,
// double quotes, and backslash escapes outside single quotes.
func splitShellArgs(s string) []string {
	var sp shellArgSplitter
	for i := 0; i < len(s); i++ {
		sp.step(s[i])
	}
	sp.flush()
	return sp.out
}
