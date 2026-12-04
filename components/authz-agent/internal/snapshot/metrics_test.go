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

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// The collector counts the tenants of the last load by the snapshot they
// answer from: a tenant whose latest candidate is published is current, one
// whose rejected candidate leaves an earlier snapshot in place is stale, and
// one rejected on its first load has none. The three counts differ, so that
// a tenant counted under another value changes the output.
func TestTheCollectorCountsTenantsBySnapshot(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	load(t, r, ``, set("a", "true"), set("b", "true"), set("d", "true"), set("f", "true"))
	loadUnchecked(t, r, ``, set("a", broken), set("b", "true"), set("c", broken), set("d", "true"),
		set("e", "true"), set("f", broken))

	const want = `
# HELP authz_agent_policy_tenants Tenants of the last policy load by the snapshot they answer from: current (the latest candidate), stale (an earlier snapshot, because the latest candidate was rejected), or none (every candidate was rejected, so the tenant denies every request).
# TYPE authz_agent_policy_tenants gauge
authz_agent_policy_tenants{snapshot="current"} 3
authz_agent_policy_tenants{snapshot="none"} 1
authz_agent_policy_tenants{snapshot="stale"} 2
`
	if err := testutil.CollectAndCompare(NewCollector(r), strings.NewReader(want), "authz_agent_policy_tenants"); err != nil {
		t.Error(err)
	}
}

// The collector counts as failing each tenant whose published snapshot has a
// part listed under failures, current or stale, and no other tenant: a, whose
// pattern does not compile, and b, whose rejected candidate leaves such a
// snapshot in place, but not c, nor d, whose candidate was rejected on its
// first load.
func TestTheCollectorCountsTheTenantsWithAFailure(t *testing.T) {
	r := New(Config{}, tab(t), quiet{})
	loadUnchecked(t, r, ``, set("a", "true"), set("b", "resource.a MATCH a)|(b"), set("c", "true"))
	loadUnchecked(t, r, ``, set("a", "resource.a MATCH a)|(b"), set("b", broken), set("c", "true"), set("d", broken))

	const want = `
# HELP authz_agent_policy_tenants_failing Tenants of the last policy load whose published snapshot has a part the agent cannot evaluate, listed under failures on the internal /health: a decision that depends on such a part is denied with the decision unknown.
# TYPE authz_agent_policy_tenants_failing gauge
authz_agent_policy_tenants_failing 2
`
	if err := testutil.CollectAndCompare(NewCollector(r), strings.NewReader(want), "authz_agent_policy_tenants_failing"); err != nil {
		t.Error(err)
	}
}
