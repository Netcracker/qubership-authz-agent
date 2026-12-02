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

package runtimetest

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func pullRouteAnswering(t *testing.T, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/internal/v1/pull"
}

func TestRequestAgentPull_ReportsALoadOn204(t *testing.T) {
	loaded, err := RequestAgentPull(pullRouteAnswering(t, http.StatusNoContent, ""))

	if !loaded || err != nil {
		t.Errorf("RequestAgentPull() = %v, %v; want true, nil", loaded, err)
	}
}

// waitForACPull sleeps for the pull interval when RequestAgentPull reports
// neither a load nor an error.
func TestRequestAgentPull_ReportsNothingWithoutAPullRoute(t *testing.T) {
	for _, tc := range []struct {
		name string
		url  string
	}{
		{"404 from a build without the paritytest tag", pullRouteAnswering(t, http.StatusNotFound, "")},
		{"AGENT_PULL_URL empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loaded, err := RequestAgentPull(tc.url)

			if loaded || err != nil {
				t.Errorf("RequestAgentPull(%q) = %v, %v; want false, nil", tc.url, loaded, err)
			}
		})
	}
}

func TestRequestAgentPull_ReportsAFailedLoadWithTheAgentsAnswer(t *testing.T) {
	loaded, err := RequestAgentPull(pullRouteAnswering(t, http.StatusBadGateway, `{"error":"fetch policySets: HTTP 500"}`))

	if loaded || err == nil || !strings.Contains(err.Error(), "HTTP 502") || !strings.Contains(err.Error(), "fetch policySets: HTTP 500") {
		t.Errorf("RequestAgentPull() = %v, %v; want false and an error with the agent's status and body", loaded, err)
	}
}

func TestRequestAgentPull_ReportsAnUnreachableAgent(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()

	if loaded, err := RequestAgentPull(url); loaded || err == nil {
		t.Errorf("RequestAgentPull(%q) = %v, %v with the server closed; want false and an error", url, loaded, err)
	}
}

func TestMetricSeriesListsTheSamplesOfOneFamily(t *testing.T) {
	exposition := []byte(`# HELP authz_agent_policy_tenants Tenants by the snapshot they answer from.
# TYPE authz_agent_policy_tenants gauge
authz_agent_policy_tenants{snapshot="none"} 0
authz_agent_policy_tenants{snapshot="current"} 2
authz_agent_policy_tenants_total 7
go_goroutines 12
`)

	got := MetricSeries(exposition, "authz_agent_policy_tenants")

	want := []string{`authz_agent_policy_tenants{snapshot="current"}`, `authz_agent_policy_tenants{snapshot="none"}`}
	if !slices.Equal(got, want) {
		t.Errorf("MetricSeries(authz_agent_policy_tenants) = %q, want %q", got, want)
	}
}

func TestMetricSeriesListsASampleWithNoLabels(t *testing.T) {
	exposition := []byte("requests_total 3\nrequests_total_created 1.7e+09\n")

	if got, want := MetricSeries(exposition, "requests_total"), []string{"requests_total"}; !slices.Equal(got, want) {
		t.Errorf("MetricSeries(%q, requests_total) = %q, want %q", exposition, got, want)
	}
}

func TestMetricSeriesOfAFamilyWithNoSampleIsEmpty(t *testing.T) {
	exposition := []byte("# HELP go_goroutines Number of goroutines.\n# TYPE go_goroutines gauge\ngo_goroutines 12\n")

	if got := MetricSeries(exposition, "authz_agent_policy_tenants"); got != nil {
		t.Errorf("MetricSeries(authz_agent_policy_tenants) = %q, want nil", got)
	}
}

func TestMetricSeriesKeepsABlankInsideALabelValue(t *testing.T) {
	for _, tc := range []struct {
		name, exposition, want string
	}{
		{"a space in a label value", `requests_total{route="order search"} 1`, `requests_total{route="order search"}`},
		{"an escaped quote before a space", `requests_total{route="a\" b"} 1`, `requests_total{route="a\" b"}`},
		{"an escaped backslash ending a value before a label with a space",
			`requests_total{a="x\\",b="y z"} 1`, `requests_total{a="x\\",b="y z"}`},
		{"a tab before the value", "requests_total{route=\"a\"}\t1", `requests_total{route="a"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := MetricSeries([]byte(tc.exposition), "requests_total")

			if want := []string{tc.want}; !slices.Equal(got, want) {
				t.Errorf("MetricSeries(%q) = %q, want %q", tc.exposition, got, want)
			}
		})
	}
}
