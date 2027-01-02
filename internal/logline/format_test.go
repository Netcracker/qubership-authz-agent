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
	"io"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/netcracker/qubership-core-lib-go/v3/logging"

	"authz-agent/internal/policyir"
)

// written is what write prints to the standard output, without the time that
// starts its first line.
func written(t *testing.T, write func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = stdout }()
	out := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		out <- string(b)
	}()
	write()
	_ = w.Close()
	_, line, _ := strings.Cut(<-out, "] ")
	return line
}

// with is a context that holds pairs, each a key and its value.
func with(t testing.TB, pairs ...string) context.Context {
	ctx := t.Context()
	for i := 0; i < len(pairs); i += 2 {
		ctx = context.WithValue(ctx, pairs[i], pairs[i+1]) //nolint:revive,staticcheck // the platform reads string keys
	}
	return ctx
}

func TestGet_KeepsTheLayoutOfThePlatform(t *testing.T) {
	library := logging.GetLogger("library")
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{"no request", nil},
		{"a request without IDs", t.Context()},
		{"a request with IDs", with(t, logging.RequestIdContextName, "r1", logging.TenantContextName, "t1",
			logging.ChannelRequestIdContextName, "c1", logging.CallerPropertyName, "f")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// nil selects the format of package logging itself
			logging.DefaultFormat.SetMessageFormat(nil)
			want := written(t, func() { library.WarnC(tc.ctx, "é \"text\" %d", 1) })
			Get("agent")
			if got := written(t, func() { library.WarnC(tc.ctx, "é \"text\" %d", 1) }); got != want {
				t.Errorf("after Get the logger writes %q, want %q", got, want)
			}
		})
	}
}

func TestGet_LimitsEveryPartOfALine(t *testing.T) {
	agent, library := Get("agent"), logging.GetLogger("library")
	logging.DefaultFormat.SetCustomLogFields("custom=%{custom}")
	defer logging.DefaultFormat.SetCustomLogFields("")
	const raw, escaped = "a\n\u0085\xffb", `a\n\u0085\xffb`
	long := strings.Repeat("x", policyir.MaxText+1)
	cut := strings.Repeat("x", 2045) + " … " + strings.Repeat("x", 2045)
	for _, tc := range []struct {
		name  string
		write func()
		want  string
	}{
		{"the request ID", func() { agent.WarnC(with(t, logging.RequestIdContextName, raw), "m") },
			"[WARN] [request_id=" + escaped + "] [tenant_id=-] [thread=-] [class=agent] [x_channel_request_id=-] custom=- m\n"},
		{"the tenant", func() { agent.WarnC(with(t, logging.TenantContextName, raw), "m") },
			"[WARN] [request_id=-] [tenant_id=" + escaped + "] [thread=-] [class=agent] [x_channel_request_id=-] custom=- m\n"},
		{"the channel request ID", func() { agent.ErrorC(with(t, logging.ChannelRequestIdContextName, long), "m") },
			"[ERROR] [request_id=-] [tenant_id=-] [thread=-] [class=agent] [x_channel_request_id=" + cut + "] custom=- m\n"},
		{"the caller", func() { agent.WarnC(with(t, logging.CallerPropertyName, raw), "m") },
			"[WARN] [request_id=-] [tenant_id=-] [thread=-] [class=agent." + escaped + "] [x_channel_request_id=-] custom=- m\n"},
		{"a custom field", func() { agent.WarnC(with(t, "custom", raw), "m") },
			"[WARN] [request_id=-] [tenant_id=-] [thread=-] [class=agent] [x_channel_request_id=-] custom=" + escaped + " m\n"},
		{"the message of a library", func() { library.Warnf("%s", raw) },
			"[WARN] [request_id=-] [tenant_id=-] [thread=-] [class=library] [x_channel_request_id=-] custom=- " + escaped + "\n"},
		{"the message of a library over the limit", func() { library.Warnf("%s", long) },
			"[WARN] [request_id=-] [tenant_id=-] [thread=-] [class=library] [x_channel_request_id=-] custom=- " + cut + "\n"},
		{"a stack of the agent, which keeps its lines", func() { agent.Warnf("%s\n%s", raw, Stack("f()\n\tf.go:1")) },
			"[WARN] [request_id=-] [tenant_id=-] [thread=-] [class=agent] [x_channel_request_id=-] custom=- " + escaped + "\nf()\n\tf.go:1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := written(t, tc.write); got != tc.want {
				t.Errorf("the line = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGet_TakesTheStandardLogger(t *testing.T) {
	Get("agent")
	const start = "[WARN] [request_id=-] [tenant_id=-] [thread=-] [class=agent] [x_channel_request_id=-] "
	x := strings.Repeat("x", 2045)
	for _, tc := range []struct{ name, entry, want string }{
		{"an ordinary text", "unsolicited response", "unsolicited response"},
		{"a text that ends with a line feed", "a\n", "a"},
		{"unprintable characters", "a\n\u0085\xffb", `a\n\u0085\xffb`},
		{"a text over the limit", strings.Repeat("x", 20000), x + " … " + x},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := written(t, func() { log.Printf("%s", tc.entry) }); got != start+tc.want+"\n" {
				t.Errorf("log.Printf wrote %q, want %q", got, start+tc.want+"\n")
			}
		})
	}
}

// BenchmarkLine writes one line about a request with ordinary IDs, except where
// the name says otherwise.
func BenchmarkLine(b *testing.B) {
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		b.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = null
	defer func() {
		os.Stdout = stdout
		_ = null.Close()
	}()
	agent, library := Get("agent"), logging.GetLogger("library")
	library.SetLevel(logging.LvlDebug)
	defer library.SetLevel(logging.LvlInfo)
	ctx := with(b, logging.RequestIdContextName, "0f8fad5b-d9cb-469f-a165-70867728950e", logging.TenantContextName, "default")
	long := strings.Repeat("x\n", 1<<19)
	for _, bc := range []struct {
		name  string
		write func()
	}{
		{"WarnC of the agent", func() { agent.WarnC(ctx, "request refused path=%s tenant=%s status=%d", "/access/v1", "default", 403) }},
		{"InfoC of a library", func() { library.InfoC(ctx, "tenant = %s", "default") }},
		{"DebugC of a library", func() { library.DebugC(ctx, "tenant = %s", "default") }},
		{"an argument of 1 MiB", func() { agent.WarnC(ctx, "%s", long) }},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				bc.write()
			}
		})
	}
}
