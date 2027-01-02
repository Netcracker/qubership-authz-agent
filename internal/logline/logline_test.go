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

package logline

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"authz-agent/internal/policyir"
)

// record keeps the level and the text of each line.
type record struct{ lines []string }

func (r *record) add(level, format string, args []any) {
	r.lines = append(r.lines, level+": "+fmt.Sprintf(format, args...))
}

func (r *record) Debugf(format string, args ...any) { r.add("debug", format, args) }
func (r *record) Infof(format string, args ...any)  { r.add("info", format, args) }
func (r *record) Warnf(format string, args ...any)  { r.add("warn", format, args) }
func (r *record) DebugC(ctx context.Context, format string, args ...any) {
	r.add("debugC of "+request(ctx), format, args)
}
func (r *record) WarnC(ctx context.Context, format string, args ...any) {
	r.add("warnC of "+request(ctx), format, args)
}
func (r *record) ErrorC(ctx context.Context, format string, args ...any) {
	r.add("errorC of "+request(ctx), format, args)
}

type requestKey struct{}

// request is the name of the request that ctx carries, "no request" where ctx
// carries none.
func request(ctx context.Context) string {
	if ctx != nil {
		if name, ok := ctx.Value(requestKey{}).(string); ok {
			return name
		}
	}
	return "no request"
}

func TestLogger_EscapesTheArgumentsOfEveryLevel(t *testing.T) {
	to := &record{}
	l := New(to)
	ctx := context.WithValue(t.Context(), requestKey{}, "r1")
	l.Debugf("a\n%s", "x\ny")
	l.Infof("a\n%s", "x\ny")
	l.Warnf("a\n%s", "x\ny")
	l.DebugC(ctx, "a\n%s", "x\ny")
	l.WarnC(ctx, "a\n%s", "x\ny")
	l.ErrorC(ctx, "a\n%s", "x\ny")
	want := []string{"debug: a\nx\\ny", "info: a\nx\\ny", "warn: a\nx\\ny",
		"debugC of r1: a\nx\\ny", "warnC of r1: a\nx\\ny", "errorC of r1: a\nx\\ny"}
	if !slices.Equal(to.lines, want) {
		t.Errorf("lines = %q, want %q", to.lines, want)
	}
}

func TestLogger_WritesAnArgumentEscapedAndCut(t *testing.T) {
	const (
		limit = policyir.MaxText
		// half is what the cut keeps of each end: the limit without the
		// five bytes of " … ", halved
		half = 2045
	)
	x := func(n int) string { return strings.Repeat("x", n) }
	for _, tc := range []struct {
		name, format string
		arg          any
		want         string
	}{
		{"accents, quotes, a backslash, and a replacement character", "%s", "é\"\\\uFFFD", "é\"\\\uFFFD"},
		{"control characters", "%s", "a\r\n\x1b[2K\u0085\u2028\x00", `a\r\n\x1b[2K\u0085\u2028\x00`},
		{"bytes that are not UTF-8", "%s", "a\xff\xc3b", `a\xff\xc3b`},
		{"an error", "%v", errors.New("a\nb"), `a\nb`},
		{"a quoted text", "%q", "a\n\"b", `"a\n\"b"`},
		{"a number with a width", "%04d", 7, "0007"},
		{"a list with a line break in an item", "%v", []string{"a\n", "b"}, `[a\n b]`},
		{"a text of the limit", "%s", x(limit), x(limit)},
		{"a text one byte over the limit", "%s", x(limit + 1), x(half) + " … " + x(half)},
		{"a text over the limit with an end of its own", "%s", "start" + x(limit) + "end",
			"start" + x(half-5) + " … " + x(half-3) + "end"},
		{"a text that only its escapes take to the limit", "%s", strings.Repeat("\n", limit/2), strings.Repeat(`\n`, limit/2)},
		{"a text that only its escapes take over the limit", "%s", strings.Repeat("\n", limit/2+1),
			strings.Repeat(`\n`, half/2) + " … " + strings.Repeat(`\n`, half/2)},
		{"a quoted text whose start the cut would split", "%q", "a" + strings.Repeat("\n", 3000),
			`"a` + strings.Repeat(`\n`, 1021) + " … " + strings.Repeat(`\n`, 1022) + `"`},
		{"a quoted text whose end the cut would split", "%q", strings.Repeat("\n", 3000) + "b",
			`"` + strings.Repeat(`\n`, 1022) + " … " + strings.Repeat(`\n`, 1021) + `b"`},
		{"escaped apostrophes at both cuts", "%s", strings.Repeat(`\'`, 3000),
			strings.Repeat(`\'`, half/2) + " … " + strings.Repeat(`\'`, half/2)},
		{"backslashes that start no escape sequence at both cuts", "%s", strings.Repeat(`\-`, 3000),
			strings.Repeat(`\-`, half/2) + `\` + " … " + "-" + strings.Repeat(`\-`, half/2)},
		{"a run of backslashes that ends with a line break", "%q", strings.Repeat(`\`, 5000) + "\n",
			`"` + strings.Repeat(`\\`, 1022) + " … " + strings.Repeat(`\\`, 1021) + `\n"`},
		{"an even run of backslashes", "%s", strings.Repeat(`\`, 5000),
			strings.Repeat(`\\`, half/2) + " … " + strings.Repeat(`\\`, half/2)},
		{"an odd run of backslashes", "%s", strings.Repeat(`\`, 5001),
			strings.Repeat(`\\`, half/2) + " … " + strings.Repeat(`\\`, half/2) + `\`},
		{"characters of several bytes at both cuts", "%s", strings.Repeat("€", limit),
			strings.Repeat("€", half/3) + " … " + strings.Repeat("€", half/3)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			to := &record{}
			New(to).Warnf(tc.format, tc.arg)
			if want := []string{"warn: " + tc.want}; !slices.Equal(to.lines, want) {
				t.Errorf("Warnf(%q, %.80q) wrote %q, want %q", tc.format, tc.arg, to.lines, want)
			}
		})
	}
}

// fmt formats the argument of %p, and one beyond the verbs, on paths of its own.
func TestLogger_LimitsAnArgumentWhereAVerbDoesNotFit(t *testing.T) {
	hostile := strings.Repeat("a\n\u0085\xff", 3000)
	// two arguments, and the text that fmt puts around them
	const limit = 2*policyir.MaxText + 200
	for _, format := range []string{"%p", "%T", "%d", "%x", "%[3]s", "%*s", "%.*s", "no verb"} {
		to := &record{}
		New(to).Warnf(format, hostile, hostile)
		got := strings.Join(to.lines, "")
		if len(got) > limit {
			t.Errorf("Warnf(%q) wrote %d bytes, want at most %d", format, len(got), limit)
		}
		if i := strings.IndexFunc(got, func(r rune) bool { return r == utf8.RuneError || !strconv.IsPrint(r) }); i >= 0 {
			t.Errorf("Warnf(%q) wrote the unprintable character %.8q at byte %d of %.200q", format, got[i:], i, got)
		}
		if got == "" {
			t.Errorf("Warnf(%q) wrote no line", format)
		}
	}
}

func TestLogger_KeepsTheLinesAndTheLengthOfAStack(t *testing.T) {
	to := &record{}
	stack := strings.Repeat("main.f()\n\tmain.go:1\n", 1000)
	New(to).Warnf("tenant %s panicked\n%s", "a\nb", Stack(stack))
	if want := []string{"warn: tenant a\\nb panicked\n" + stack}; !slices.Equal(to.lines, want) {
		t.Errorf("Warnf wrote %q, want %q", to.lines, want)
	}
}

type countsFormatting struct{ n *int }

func (c countsFormatting) String() string { *c.n++; return "x" }

// noDebug drops the debug lines, as the platform logger does by default.
type noDebug struct{ record }

func (*noDebug) Debugf(string, ...any) {}

func TestLogger_FormatsNoArgumentOfALineThatIsNotWritten(t *testing.T) {
	n := 0
	l := New(&noDebug{})
	l.Debugf("%s", countsFormatting{&n})
	if n != 0 {
		t.Errorf("Debugf formatted its argument %d times, want 0", n)
	}
	l.Warnf("%s", countsFormatting{&n})
	if n != 1 {
		t.Errorf("Warnf formatted its argument %d times, want 1", n)
	}
}
