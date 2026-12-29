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

package policyir

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// HasUnquotedNonSpaceWS reports whether text contains any non-space Unicode
// white space rune (r != ' ' && unicode.IsSpace(r)) outside single-quoted
// string literals under the ADR-0090 condition lexer.
//
// It inspects text verbatim without running dropLineBreaks, so apostrophes
// inside unquoted attribute or MATCH-pattern tokens (such as O'Brien,
// foo('bar, resource.a-'b, or /1/'b) do not invert quote parity on later
// literals, and runs in linear time and O(1) extra memory for any input length.
func HasUnquotedNonSpaceWS(text string) bool {
	const entitledPrefix = "subject.entitledResources.of("
	noSpaceBracketUntil := -1
	noPlainBracketUntil := -1
	noQuoteBracketUntil := -1
	afterMatch := false

	for i := 0; i < len(text); {
		b := text[i]
		if b == ' ' {
			i++
			continue
		}
		if b >= utf8.RuneSelf {
			afterMatch = false
			r, sz := utf8.DecodeRuneInString(text[i:])
			if unicode.IsSpace(r) {
				return true
			}
			i += sz
			continue
		}
		if unicode.IsSpace(rune(b)) {
			return true
		}
		if afterMatch {
			afterMatch = false
			if b != '\'' {
				i = scanMatchPatternWS(text, i, &noSpaceBracketUntil, &noPlainBracketUntil)
				continue
			}
		}
		if b == '\'' {
			if i == 0 || isTopLevelQuoteOpener(text[i-1]) {
				if closeIdx := strings.IndexByte(text[i+1:], '\''); closeIdx >= 0 {
					i += closeIdx + 2
					continue
				}
				return false
			}
			i++
			continue
		}
		if strings.HasPrefix(text[i:], entitledPrefix) {
			i += len(entitledPrefix)
			if i < len(text) && text[i] == '\'' {
				if closeIdx := strings.IndexByte(text[i+1:], '\''); closeIdx >= 0 {
					i += closeIdx + 2
				} else {
					return false
				}
			}
			if strings.HasPrefix(text[i:], ").as(") {
				i += len(").as(")
			}
			continue
		}
		if isNameStart(b) {
			end := scanAttrTokenWS(text, i, &noSpaceBracketUntil, &noQuoteBracketUntil)
			afterMatch = text[i:end] == "MATCH"
			i = end
			continue
		}
		i++
	}
	return false
}

// isTopLevelQuoteOpener reports whether prev can immediately precede a
// top-level single-quoted string literal in an ADR-0090 condition. '[' is
// excluded here because bracketed JSONPath steps are scanned inside
// [scanBracketRunWS] and must not leak an unclosed quote across ']' into the
// top-level loop.
func isTopLevelQuoteOpener(prev byte) bool {
	switch prev {
	case ' ', ',', '=', '!', '<', '>', '(':
		return true
	}
	return false
}

// isBracketQuoteOpener reports whether prev can immediately precede a
// single-quoted string literal inside a JSONPath bracket step (subscript or
// filter predicate).
func isBracketQuoteOpener(prev byte) bool {
	if isTopLevelQuoteOpener(prev) {
		return true
	}
	switch prev {
	case '[', '?', ':', '&', '|':
		return true
	}
	return false
}

// scanAttrTokenWS scans one ADR-0090 attribute token starting at i using
// [isAttrChar] and the bracket/space rules of [attrScanner], allowing
// single-quoted JSONPath literals inside [...].
func scanAttrTokenWS(s string, i int, noSpaceBracketUntil, noOpenBracketUntil *int) int {
	j, seg := i+1, i+1
	for {
		for j < len(s) && isAttrChar(s[j]) {
			j++
		}
		if j == len(s) {
			return j
		}
		switch s[j] {
		case ' ':
			end := scanBracketRunWS(s, j, false, false, noSpaceBracketUntil)
			if end > j {
				j, seg = end, end
				continue
			}
			return j
		case '[':
			end := scanBracketRunWS(s, j+1, true, true, noOpenBracketUntil)
			if end > j+1 {
				j, seg = end, end
				continue
			}
			return j
		case ']':
			if j > seg {
				j, seg = j+1, j+1
				continue
			}
			return j
		default:
			return j
		}
	}
}

// scanMatchPatternWS consumes an unquoted MATCH / NOT MATCH pattern token
// starting at i, covering both [isNameStart]-headed attribute patterns and
// non-letter wildcard patterns (such as /1/'b, /1/['b, or *'b) without opening
// quoted string literals on embedded apostrophes.
func scanMatchPatternWS(s string, i int, noSpaceBracketUntil, noOpenBracketUntil *int) int {
	j := i
	for j < len(s) {
		b := s[j]
		if b == ' ' {
			end := scanBracketRunWS(s, j, false, false, noSpaceBracketUntil)
			if end > j {
				j = end
				continue
			}
			return j
		}
		if b == '[' {
			end := scanBracketRunWS(s, j+1, true, false, noOpenBracketUntil)
			if end > j+1 {
				j = end
				continue
			}
			// Unclosed '[' stays part of the non-whitespace pattern prefix
			// (e.g. /1/['b) without crossing whitespace.
			j++
			continue
		}
		if b >= utf8.RuneSelf {
			r, sz := utf8.DecodeRuneInString(s[j:])
			if unicode.IsSpace(r) {
				return j
			}
			j += sz
			continue
		}
		if unicode.IsSpace(rune(b)) {
			return j
		}
		j++
	}
	return j
}

// scanBracketRunWS scans from start for the closing ']' of a bracketed run
// (allowOpenBracket=true, matching attrScanner.openEnd) or a space-opened run
// (allowOpenBracket=false, matching attrScanner.runEnd). When allowQuotes is
// true (inside a '[' JSONPath step of a non-MATCH attribute token), valid
// single-quoted literals '...' whose opening quote follows
// [isBracketQuoteOpener] and whose closing quote appears strictly before ']'
// may hold non-space whitespace. Any unquoted non-space whitespace inside the
// step causes scanBracketRunWS to stop and return -1 so the main loop catches
// it directly. Callers pass separate failure watermarks for allowQuotes=false
// and allowQuotes=true so a stricter scan cannot poison a looser one, keeping
// total work across s O(len(s)).
func scanBracketRunWS(s string, start int, allowOpenBracket, allowQuotes bool, noLimit *int) int {
	if start <= *noLimit {
		return -1
	}
	k := start
	for k < len(s) {
		b := s[k]
		if allowQuotes && b == '\'' && isBracketQuoteOpener(s[k-1]) {
			// Scan only up to the first '\'' or ']' so a bracket-internal
			// quote never crosses attrScanner.openEnd's closing ']'.
			p := k + 1
			for p < len(s) && s[p] != '\'' && s[p] != ']' {
				p++
			}
			if p < len(s) && s[p] == '\'' {
				k = p + 1
				continue
			}
			// No closing quote before ']': treat '\'' as a plain byte so a
			// later ']' or unquoted whitespace is still checked honestly.
			k++
			continue
		}
		if isAttrChar(b) || b == ' ' {
			k++
			continue
		}
		if allowOpenBracket && b == '[' {
			k++
			continue
		}
		if b == ']' && k > start {
			return k + 1
		}
		*noLimit = k
		return -1
	}
	*noLimit = len(s)
	return -1
}
