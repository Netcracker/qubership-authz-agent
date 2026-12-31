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
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxQuoted is the most bytes of an ID, a name, or a key of the export that
// [Clip] and [Quote] copy.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxQuoted = 64

// maxExcerpt is the most bytes of a condition, a reason, or an error message
// that [Excerpt] copies.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxExcerpt = 512

// MaxText is the most bytes a [Text] holds. Package logline cuts to it each
// value that a line of the log quotes and the message of a platform library.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const MaxText = 4096

// Text is text that a load keeps about a part of an export: a path, a reason,
// or a name in a warning, a finding, a rejection, or a failure. A Text holds
// at most [MaxText] bytes, and the export reaches it only cut: [Clip] and
// [Quote] cut an ID or a name to 64 bytes, [Excerpt] cuts other text to 512
// bytes, [Textf] cuts each argument the same way, and [Textf] and [Join] cut
// what they build to [MaxText] bytes. What a load keeps per node therefore
// has a bound that no ID, jsonPath, url, or condition of the export moves.
//
// An error of a load is no Text: it may quote text of the export whole, such
// as the IDs on a path or a condition, and a load keeps at most one such error
// per tenant.
//
// Text holds its string in an unexported field, so outside package policyir
// only [Clip], [Quote], [Excerpt], [Textf], and [Join] build a non-empty
// Text, and only [Textf] and [Join] combine two. The zero Text is empty.
type Text struct{ s string }

// String returns t as a string.
func (t Text) String() string { return t.s }

// Clip returns s, or its first 64 bytes, cut back to a rune boundary and
// followed by "…" where s is longer.
func Clip(s string) Text { return Text{clip(s)} }

// Clips reports whether [Clip] leaves part of s out.
func Clips(s string) bool {
	_, cut := head(s, maxQuoted)
	return cut
}

// Quote returns s quoted as [strconv.Quote] quotes it, or, where [Clip] cuts
// s, the quoted cut followed by "…" outside the quotes, as in `"aaaa"…`.
func Quote(s string) Text { return Text{quoted(s)} }

// Excerpt returns s, or, where s is longer than 512 bytes, at most its first
// and last 253 bytes, cut back to rune boundaries, with " … " between them.
// The start of a message names what failed and the end often says why, so
// both stay.
func Excerpt(s string) Text { return Text{middle(s, maxExcerpt)} }

// Textf formats args by format as [fmt.Sprintf] does, after cutting each
// argument: a Text stays as it is, a string or a value of a string type is cut
// as [Clip] cuts it, a number or a bool stays as it is, and any other value,
// an error included, is cut as [Excerpt] cuts its text. The result is cut to
// [MaxText] bytes. A string that should be quoted is passed as [Quote] gives
// it and formatted with %s: %q of a cut string puts "…" inside the quotes.
func Textf(format string, args ...any) Text {
	cut := make([]any, len(args))
	for i, a := range args {
		cut[i] = cutArg(a)
	}
	return bound(fmt.Sprintf(format, cut...))
}

func cutArg(a any) any {
	switch v := a.(type) {
	case nil:
		return nil
	case Text:
		return v.s
	case error:
		return middle(v.Error(), maxExcerpt)
	}
	v := reflect.ValueOf(a)
	if v.Kind() == reflect.String {
		return clip(v.String())
	}
	if s, ok := a.(fmt.Stringer); ok {
		return middle(s.String(), maxExcerpt)
	}
	switch v.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64:
		return a
	}
	return middle(fmt.Sprint(a), maxExcerpt)
}

// Join returns parts joined by sep, cut to [MaxText] bytes as [Excerpt] cuts
// text. Parts past the first [MaxText] bytes are left out before the cut.
func Join(sep string, parts ...Text) Text {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(p.s)
		if b.Len() > MaxText {
			break
		}
	}
	return bound(b.String())
}

// bound returns s as a Text, cut as [Excerpt] cuts it but to [MaxText] bytes.
func bound(s string) Text { return Text{middle(s, MaxText)} }

// clip returns s, or its first [maxQuoted] bytes, cut back to a rune
// boundary, followed by "…" where s is longer.
func clip(s string) string {
	if c, cut := head(s, maxQuoted); cut {
		return c + "…"
	}
	return s
}

// quoted returns s as [strconv.Quote] quotes it, or, where [clip] cuts s, the
// quoted cut followed by "…" outside the quotes, as in `"aaaa"…`.
func quoted(s string) string {
	c, cut := head(s, maxQuoted)
	if cut {
		return strconv.Quote(c) + "…"
	}
	return strconv.Quote(s)
}

// middle returns s where it holds at most n bytes, or else its first and
// last bytes, each cut back to a rune boundary, with " … " between them,
// n bytes at most in all.
func middle(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const gap = " … "
	keep := (n - len(gap)) / 2
	h, _ := head(s, keep)
	return h + gap + tail(s, keep)
}

// head returns the first n bytes of s, cut back to the start of the rune
// that straddles the cut, and whether that leaves anything of s out. Bytes
// that start no valid rune are cut where they stand.
func head(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	for m := n; m > n-utf8.UTFMax && m > 0; m-- {
		if utf8.RuneStart(s[m]) {
			return s[:m], true
		}
	}
	return s[:n], true
}

// tail returns the last n bytes of s or fewer, starting at a rune start.
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := len(s) - n
	for j := i; j < i+utf8.UTFMax && j < len(s); j++ {
		if utf8.RuneStart(s[j]) {
			return s[j:]
		}
	}
	return s[i:]
}
