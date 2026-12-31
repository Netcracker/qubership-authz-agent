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
// its source, and [Get] makes the platform logger do the same with the rest of
// the line. The agent gets its logger from [Get] and hands it to the packages
// that log, so a log call needs no escaping of its own.
package logline

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"math"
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

// Get returns the platform logger called name, behind a [Logger]. From then on
// every platform logger of the process, those of the libraries included, also
// escapes and cuts the request, tenant, and channel request IDs of a line, which
// are headers of the request, and its other fields. A logger that is not behind
// a [Logger] does so with its whole message. The layout of a line stays that of
// the platform.
//
// What the packages of the process write through the standard logger of package
// log, as net/http does, becomes a warning of the returned logger, one line per
// entry, with the entry as its argument.
//
// Call Get after the init functions of the platform libraries, which set a
// format of their own, and before another goroutine logs.
func Get(name string) Logger {
	to := logging.GetLogger(name)
	logging.DefaultFormat.SetMessageFormat(lineWith(limitedText))
	// the arguments are limited one by one, and a [Stack] keeps its lines
	to.SetMessageFormat(lineWith(func(message string) string { return message }))
	l := New(to)
	// the platform logger writes the time
	log.SetFlags(0)
	log.SetOutput(entries{l})
	return l
}

// entries is the output of a standard logger: it writes each entry as a warning.
type entries struct{ to Lines }

func (e entries) Write(entry []byte) (int, error) {
	e.to.Warnf("%s", strings.TrimSuffix(string(entry), "\n"))
	return len(entry), nil
}

// lineWith returns a message format in the layout of the platform that writes
// the message of a line as message returns it.
func lineWith(message func(string) string) func(*logging.Record, *bytes.Buffer, int, string) (int, error) {
	return func(r *logging.Record, b *bytes.Buffer, _ int, level string) (int, error) {
		field := func(key string) string { return limitedText(logging.GetValueOrPlaceholder(r.Ctx, key)) }
		return fmt.Fprintf(b, "[%s] [%s] [request_id=%s] [tenant_id=%s] [thread=-] [class=%s] [x_channel_request_id=%s] %s",
			r.Time.Format(logging.TimeFormat), level,
			field(logging.RequestIdContextName), field(logging.TenantContextName),
			limitedText(logging.ConstructCallerValueByRecord(r)), field(logging.ChannelRequestIdContextName),
			logging.JoinStringsWithSpace(limitedText(logging.AssembleDefaultCustomLogFields(r.Ctx)), message(r.Message)))
	}
}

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
			// by pointer, so that %p, which skips Format, prints no text
			a = &limitedArg{a}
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
// in all. The cut splits no escape sequence of a Go string, of s either.
func limitedText(s string) string {
	if len(s) <= policyir.MaxText && printable(s) {
		return s
	}
	const gap = " … "
	const keep = (policyir.MaxText - len(gap)) / 2
	start, all := escaped(s, policyir.MaxText)
	if all {
		return start
	}
	cut := 0
	for next := unit(start); next <= keep; next += unit(start[next:]) {
		cut = next
	}
	end, _ := escaped(s[lastBytes(s, keep):], math.MaxInt)
	from := 0
	for from < len(end)-keep {
		from += unit(end[from:])
	}
	return start[:cut] + gap + end[from:]
}

// lastBytes is where to escape s from so that the last n bytes of the result
// are those of s escaped whole, and so are the units in them.
func lastBytes(s string, n int) int {
	// Read from the middle of an escape sequence or of a character, the units
	// are those of the whole text again once it ends, 9 bytes later at most.
	i := max(0, len(s)-n-16)
	// A backslash after an odd number of others ends a sequence, not starts one.
	backslashes := i - len(strings.TrimRight(s[:i], `\`))
	return i - backslashes%2
}

func printable(s string) bool {
	for i, r := range s {
		if !strconv.IsPrint(r) || notUTF8(s[i:], r) {
			return false
		}
	}
	return true
}

// notUTF8 reports whether r, decoded from the start of s, stands for a byte
// that is not UTF-8, and not for the replacement character itself.
func notUTF8(s string, r rune) bool {
	return r == utf8.RuneError && !strings.HasPrefix(s, string(utf8.RuneError))
}

// unit is the length of the escape sequence that s starts with, or else of its
// first character.
func unit(s string) int {
	if s[0] == '\\' {
		// a sequence may escape a quote of either kind
		for _, quote := range []byte{'"', '\''} {
			if _, _, rest, err := strconv.UnquoteChar(s, quote); err == nil {
				return len(s) - len(rest)
			}
		}
	}
	_, size := utf8.DecodeRuneInString(s)
	return size
}

// escaped is s with each character that is not printable, and each byte that is
// not UTF-8, in the escaped form of a Go string. It stops after the character
// that takes the result over n bytes, and all reports whether none did.
func escaped(s string, n int) (_ string, all bool) {
	var b strings.Builder
	for i, r := range s {
		switch {
		case notUTF8(s[i:], r):
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case strconv.IsPrint(r):
			b.WriteRune(r)
		default:
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
		}
		if b.Len() > n {
			return b.String(), false
		}
	}
	return b.String(), true
}
