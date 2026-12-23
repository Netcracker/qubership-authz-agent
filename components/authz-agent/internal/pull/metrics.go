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

package pull

import "github.com/prometheus/client_golang/prometheus"

// lastPulledDesc answers how long a replica has gone without reading the
// policy source, during which it allows what newer policies revoke. The
// threshold belongs to the alert. It is not the age of the policies that a
// tenant is answered from: this time advances while a tenant whose candidate is
// rejected keeps an older snapshot, or has none.
var lastPulledDesc = prometheus.NewDesc("authz_agent_policy_last_successful_pull_timestamp_seconds",
	"Unix time of the last pull that fetched both documents from the policy source and parsed them, whether the "+
		"agent accepted the policies of every tenant, of some, or of none (authz_agent_policy_tenants). Absent "+
		"until the first such pull, and while the pull is disabled.",
	nil, nil)

// Describe implements [prometheus.Collector].
func (p *Puller) Describe(ch chan<- *prometheus.Desc) { ch <- lastPulledDesc }

// Collect implements [prometheus.Collector].
func (p *Puller) Collect(ch chan<- prometheus.Metric) {
	p.mu.Lock()
	at := p.lastPulled
	p.mu.Unlock()
	if !at.IsZero() {
		ch <- prometheus.MustNewConstMetric(lastPulledDesc, prometheus.GaugeValue, float64(at.UnixNano())/1e9)
	}
}
