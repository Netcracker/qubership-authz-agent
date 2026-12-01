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
	"strconv"
	"unicode/utf8"
)

// maxQuoted is the most bytes of an ID, a key, or other text of the export
// that a label, a warning, or a note of a load copies.
const maxQuoted = 64

// clip returns s, or its first [maxQuoted] bytes, cut back to a rune
// boundary, followed by "…" where s is longer. Every text of the export that a
// label, a warning, or a note of a load names passes through clip or
// [quoted], so that what a load keeps for one noted node has a bound that no
// ID, key, or condition of the export moves.
func clip(s string) string {
	if c, cut := head(s); cut {
		return c + "…"
	}
	return s
}

// quoted returns s as [strconv.Quote] quotes it, or, where [clip] cuts s, the
// quoted cut followed by "…" outside the quotes, as in `"aaaa"…`.
func quoted(s string) string {
	c, cut := head(s)
	if cut {
		return strconv.Quote(c) + "…"
	}
	return strconv.Quote(s)
}

// head returns the first [maxQuoted] bytes of s, cut back to the start of the
// rune that straddles the cut, and whether that leaves anything of s out.
// Bytes that start no valid rune are cut where they stand.
func head(s string) (string, bool) {
	if len(s) <= maxQuoted {
		return s, false
	}
	n := maxQuoted
	for n > maxQuoted-utf8.UTFMax+1 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}
