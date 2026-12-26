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

package snapshot

import "github.com/prometheus/client_golang/prometheus"

// tenantsDesc answers whether a rejected policy change leaves a tenant on an
// earlier snapshot, or on none: the tenant then allows what its latest
// policies revoke, and a replica that restarts meanwhile has no snapshot of
// it and denies what its siblings allow. Its warning names the tenant; the
// gauge counts them for an alert.
var tenantsDesc = prometheus.NewDesc("authz_agent_policy_tenants",
	"Tenants of the last policy load by the snapshot they answer from: current (the latest candidate), "+
		"stale (an earlier snapshot, because the latest candidate was rejected), or none (every candidate was "+
		"rejected, so the tenant denies every request).",
	[]string{"snapshot"}, nil)

// failingDesc counts the tenants whose published snapshot has a part the
// agent cannot evaluate, a [authz-agent/internal/regogen.Failure], which
// the load warns of when the previous load did not list it. It counts the
// tenants the public /health counts as failing; such a tenant is also
// counted as current or stale by tenantsDesc.
var failingDesc = prometheus.NewDesc("authz_agent_policy_tenants_failing",
	"Tenants of the last policy load whose published snapshot has a part the agent cannot evaluate, listed "+
		"under failures on the internal /health.",
	nil, nil)

// refusedFiltersDesc answers whether a tenant's users lose rows of a list to
// the size limit of a filter, and not to a policy: check/filter answers DENY to
// both. Its warning says what to change.
var refusedFiltersDesc = prometheus.NewDesc("authz_agent_filters_refused_total",
	"Answers of check/filter that are DENY because the filter exceeds its size limit, by tenant. "+
		"A DENY that the policies give does not count.",
	[]string{"tenant"}, nil)

// Collector exports the gauges authz_agent_policy_tenants and
// authz_agent_policy_tenants_failing and the counter
// authz_agent_filters_refused_total of a [Registry]. The counter has a series
// for each tenant with a published snapshot, from 0.
type Collector struct {
	r *Registry
}

// NewCollector returns the collector of r, for a Prometheus registry.
func NewCollector(r *Registry) *Collector { return &Collector{r: r} }

// Describe implements [prometheus.Collector].
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- tenantsDesc
	ch <- failingDesc
	ch <- refusedFiltersDesc
}

// Collect implements [prometheus.Collector].
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	counts := map[string]float64{"current": 0, "stale": 0, "none": 0}
	failing := 0.0
	for t, th := range c.r.cur.Load().tenants {
		if th.Ready {
			ch <- prometheus.MustNewConstMetric(refusedFiltersDesc, prometheus.CounterValue, c.r.refusedFilters.count(t), t)
		}
		if len(th.Failures) > 0 {
			failing++
		}
		switch {
		case !th.Ready:
			counts["none"]++
		case th.Rejected != nil:
			counts["stale"]++
		default:
			counts["current"]++
		}
	}
	for state, n := range counts {
		ch <- prometheus.MustNewConstMetric(tenantsDesc, prometheus.GaugeValue, n, state)
	}
	ch <- prometheus.MustNewConstMetric(failingDesc, prometheus.GaugeValue, failing)
}
