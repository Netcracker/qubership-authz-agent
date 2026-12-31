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

// Package logline writes the log of the agent. The platform logger writes a
// message as it is, so text of a client, of a server that the agent calls, or
// of the policy export could start a line that the agent did not write, or
// fill the log. A [Logger] escapes and cuts every argument of a line, whatever
// its source. The agent gets its logger from [Get] and hands it to the packages
// that log, so a log call needs no escaping of its own.
package logline

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/netcracker/qubership-core-lib-go/v3/logging"

	"authz-agent/internal/policyir"
)

// Lines writes a line that belongs to no request.
type Lines interface {
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
}

// RequestLines writes a line about the request whose context ctx is.
type RequestLines interface {
	DebugC(ctx context.Context, format string, args ...any)
	WarnC(ctx context.Context, format string, args ...any)
	ErrorC(ctx context.Context, format string, args ...any)
}

// Destination is what a [Logger] writes to, such as the platform logger.
type Destination interface {
	Lines
	RequestLines
}

// Logger writes each argument of a line with its unprintable characters
// escaped, a line break among them, and cut to [policyir.MaxText] bytes, except
// a [Stack]. A character that [strconv.IsPrint] refuses, and a byte that is not
// UTF-8, takes the escaped form of a Go string; a printable text within the
// limit stays as it is. The cut keeps the start and the end of the argument,
// with " … " between them. The format is written as it is, so it holds no text
// from outside the agent.
type Logger struct{ to Destination }

// Get returns the platform logger called name, behind a [Logger].
func Get(name string) Logger { return New(logging.GetLogger(name)) }

// New returns a [Logger] that writes to to.
func New(to Destination) Logger { return Logger{to} }

// Debugf writes a line at debug.
func (l Logger) Debugf(format string, args ...any) { l.to.Debugf(format, limited(args)...) }

// Infof writes a line at info.
func (l Logger) Infof(format string, args ...any) { l.to.Infof(format, limited(args)...) }

// Warnf writes a line at warn.
func (l Logger) Warnf(format string, args ...any) { l.to.Warnf(format, limited(args)...) }

// DebugC writes a line about the request of ctx at debug.
func (l Logger) DebugC(ctx context.Context, format string, args ...any) {
	l.to.DebugC(ctx, format, limited(args)...)
}

// WarnC writes a line about the request of ctx at warn.
func (l Logger) WarnC(ctx context.Context, format string, args ...any) {
	l.to.WarnC(ctx, format, limited(args)...)
}

// ErrorC writes a line about the request of ctx at error.
func (l Logger) ErrorC(ctx context.Context, format string, args ...any) {
	l.to.ErrorC(ctx, format, limited(args)...)
}

// Stack is the stack of a panic, which keeps its line breaks and its length in
// the log.
type Stack string

func limited(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		if _, ok := a.(Stack); !ok {
			a = limitedArg{a}
		}
		out[i] = a
	}
	return out
}

// limitedArg formats its value only when the logger writes the line.
type limitedArg struct{ value any }

func (a limitedArg) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, limitedText(fmt.Sprintf(fmt.FormatString(f, verb), a.value)))
}

// limitedText is s escaped, or, where that takes more than [policyir.MaxText]
// bytes, its start and its end with " … " between them, at most that many bytes
// in all. The cut splits no escape sequence.
func limitedText(s string) string {
	// escaping shortens no text, so a longer s needs the cut
	if len(s) <= policyir.MaxText {
		if escaped, all := escapedStart(s, policyir.MaxText); all {
			return escaped
		}
	}
	const gap = " … "
	keep := (policyir.MaxText - len(gap)) / 2
	start, _ := escapedStart(s, keep)
	return start + gap + escapedEnd(s, keep)
}

// escapedStart escapes the characters from the start of s that take at most n
// bytes escaped, and reports whether these are all of s.
func escapedStart(s string, n int) (string, bool) {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		c := escapedRune(r, s[:size])
		if b.Len()+len(c) > n {
			return b.String(), false
		}
		b.WriteString(c)
		s = s[size:]
	}
	return b.String(), true
}

// escapedEnd escapes the characters at the end of s that take at most n bytes
// escaped.
func escapedEnd(s string, n int) string {
	var end []string
	for len(s) > 0 {
		r, size := utf8.DecodeLastRuneInString(s)
		c := escapedRune(r, s[len(s)-size:])
		if n -= len(c); n < 0 {
			break
		}
		end = append(end, c)
		s = s[:len(s)-size]
	}
	slices.Reverse(end)
	return strings.Join(end, "")
}

// escapedRune is c, the bytes that r was decoded from, or their escaped form
// where r is not printable or c is not UTF-8.
func escapedRune(r rune, c string) string {
	if strconv.IsPrint(r) && r != utf8.RuneError {
		return c
	}
	// Quote escapes a byte that is not UTF-8, and keeps U+FFFD itself
	q := strconv.Quote(c)
	return q[1 : len(q)-1]
}
