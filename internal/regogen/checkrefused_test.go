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

package regogen

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/prometheus/client_golang/prometheus"

	"authz-agent/internal/regobuiltins"
)

// A check decision over a GENERAL PIP whose url the agent refuses for the
// value of ${subject.id} makes no call, names the PIP as failed, warns why,
// and counts the call with the outcome url; a value the url takes calls the
// PIP and warns nothing.
func TestACheckOverARefusedURLLogsAndCountsTheRefusal(t *testing.T) {
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'acc-7'",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.id}"}`)
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	for _, tc := range []struct {
		id      string
		allow   bool
		failed  []string
		warned  []string
		refused float64
	}{
		{`"bad?"`, false, []string{"subject.g"}, []string{`PIP "subject.g": call not made (the value of ` +
			`${subject.id} holds "?", which a value in a url may not hold), so the PIP fails`}, 1},
		{`"u1"`, true, nil, nil, 0},
	} {
		t.Run(tc.id, func(t *testing.T) {
			var log warnings
			pipLog := regobuiltins.NewPIPLog(&log)
			h := &regobuiltins.HTTP{Client: &http.Client{Transport: fixedAnswer{http.StatusOK, `["acc-7"]`}},
				Token: func() (string, error) { return "own", nil }, Log: pipLog}
			ctx := regobuiltins.WithCalls(h.Context(context.Background()))
			in, err := Project(m, Request{Body: Body{Operation: "read", ResourceType: "doc"},
				Values: subjectValues(t, tc.id)})
			if err != nil {
				t.Fatalf("Project: %v", err)
			}
			query := fmt.Sprintf("data.%s.allow", DefaultOptions().Package)
			rs, err := rego.New(append(Builtins(), rego.Query(query), rego.Module("gen.rego", m.Text),
				rego.ParsedInput(in.Value()))...).Eval(in.Context(ctx))
			if err != nil || len(rs) != 1 {
				t.Fatalf("Eval(%s) = %v, %v", query, rs, err)
			}
			if got := rs[0].Expressions[0].Value; got != tc.allow {
				t.Errorf("allow with ${subject.id} = %s: %v, want %v", tc.id, got, tc.allow)
			}
			if got := regobuiltins.FailedPIPs(ctx); !slices.Equal(got, tc.failed) {
				t.Errorf("FailedPIPs with ${subject.id} = %s: %q, want %q", tc.id, got, tc.failed)
			}
			if !slices.Equal([]string(log), tc.warned) {
				t.Errorf("warnings with ${subject.id} = %s: %q, want %q", tc.id, log, tc.warned)
			}
			if got := pipCallCount(t, pipLog, "subject.g", "url"); got != tc.refused {
				t.Errorf("authz_agent_pip_calls_total{pip=\"subject.g\", outcome=\"url\"} with ${subject.id} = %s: %v, "+
					"want %v", tc.id, got, tc.refused)
			}
		})
	}
}

// pipCallCount returns the count of authz_agent_pip_calls_total that c
// collects for pip and outcome, 0 where it has none.
func pipCallCount(t *testing.T, c prometheus.Collector, pip, outcome string) float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "authz_agent_pip_calls_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["pip"] == pip && labels["outcome"] == outcome {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}
