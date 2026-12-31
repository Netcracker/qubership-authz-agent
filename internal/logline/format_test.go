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
func with(t *testing.T, pairs ...string) context.Context {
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
