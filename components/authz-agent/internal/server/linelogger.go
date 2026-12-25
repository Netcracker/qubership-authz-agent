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

package server

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// lineLogger writes each argument of a line with its unprintable characters
// escaped, a line break among them, except a [stackTrace]. The tenant of a
// request comes from the client and may hold any byte, and the platform logger
// writes a message as it is, so a line break in it would start a line that the
// agent did not write.
type lineLogger struct{ to Logger }

func (l lineLogger) DebugC(ctx context.Context, format string, args ...any) {
	l.to.DebugC(ctx, format, escaped(args)...)
}

func (l lineLogger) WarnC(ctx context.Context, format string, args ...any) {
	l.to.WarnC(ctx, format, escaped(args)...)
}

func (l lineLogger) ErrorC(ctx context.Context, format string, args ...any) {
	l.to.ErrorC(ctx, format, escaped(args)...)
}

// stackTrace is the stack of a panic, which keeps its line breaks in the log.
type stackTrace string

func escaped(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		if _, ok := a.(stackTrace); !ok {
			a = escapedArg{a}
		}
		out[i] = a
	}
	return out
}

// escapedArg formats its value only when the logger writes the line.
type escapedArg struct{ value any }

func (a escapedArg) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, escapeUnprintable(fmt.Sprintf(fmt.FormatString(f, verb), a.value)))
}

// escapeUnprintable is s with each character that [strconv.IsPrint] refuses,
// and each byte that is not UTF-8, in the escaped form of a Go string.
func escapeUnprintable(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if c := s[i : i+n]; strconv.IsPrint(r) && (r != utf8.RuneError || n > 1) {
			b.WriteString(c)
		} else {
			q := strconv.Quote(c)
			b.WriteString(q[1 : len(q)-1])
		}
		i += n
	}
	return b.String()
}
