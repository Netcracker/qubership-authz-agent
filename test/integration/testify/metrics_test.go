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

//go:build integration

package runtimetest

// TestMetrics checks on the deployed agent that /prometheus on the internal
// port serves the agent's own metrics, not only the Go runtime's. The tenant
// gauge is the family the agent exports from its start: the counters of PIP
// calls, redirects, and handler panics appear only once something counts.
func (s *RuntimeSuite) TestMetrics() {
	s.Step("metrics.policy_tenants_exported", func() {
		url := s.cfg.OPADirectURL + "/prometheus"
		code, body, err := DoHTTP("GET", url, nil, nil)
		s.Require().NoError(err, "GET %s", url)
		s.Require().Equal(200, code, "GET %s; body=%s", url, truncate(body, 512))

		s.Assert().Equal([]string{
			`authz_agent_policy_tenants{snapshot="current"}`,
			`authz_agent_policy_tenants{snapshot="none"}`,
			`authz_agent_policy_tenants{snapshot="stale"}`,
		}, MetricSeries(body, "authz_agent_policy_tenants"), "series of authz_agent_policy_tenants on GET %s", url)
	})
}
