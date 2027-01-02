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
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"authz-agent/internal/jsonvalue"
)

// limitSet is a set of tenant whose filter holds the claim k 20 times, for the
// operation read alone.
func limitSet(tenant string) string {
	return strings.ReplaceAll(allowSet(`"sqlPredicate": "`+strings.Repeat("a = ${subject.k} OR ", 20)+`b = 1"`),
		`"tenantId": "t"`, `"tenantId": "`+tenant+`"`)
}

const limitPIPs = `{"tenantId": "t", "name": "subject.k", "pipType": "TOKEN", "claim": "k"},
	{"tenantId": "u", "name": "subject.k", "pipType": "TOKEN", "claim": "k"}`

// claimK is the claims of a subject whose claim k is a string of n bytes.
func claimK(t *testing.T, n int) *jsonvalue.Object {
	t.Helper()
	return mustObject(t, `{"sub": "u1", "k": "`+strings.Repeat("x", n)+`"}`).(*jsonvalue.Object)
}

func TestAFilterOverItsLimitWarnsOncePerMinuteForEachTenant(t *testing.T) {
	const refused = `: check/filter answers DENY in place of the rows the policies allow: the filter text exceeds 1 MiB ` +
		`(1048576 bytes); the limit bounds the memory of the answer, so shorten the predicates of the tenant's policies, ` +
		`or make the claims and PIPs they read hold fewer or shorter values; authz_agent_filters_refused_total counts ` +
		`such answers`
	synctest.Test(t, func(t *testing.T) {
		w := &warnings{}
		r := New(Config{}, tab(t), w)
		load(t, r, limitPIPs, limitSet("t"), strings.NewReplacer(`"s"`, `"s2"`, `"p"`, `"p2"`).Replace(limitSet("u")))
		large := claimK(t, 60000)
		var want []string
		for _, step := range []struct {
			wait   time.Duration
			tenant string
			warns  bool
		}{
			{0, "t", true}, {0, "t", false}, {0, "u", true},
			{time.Minute - 1, "t", false}, {1, "t", true}, {time.Minute - 1, "t", false},
		} {
			time.Sleep(step.wait)
			if got := filterOfClaims(t, r, large, step.tenant, "read"); got != deny {
				t.Errorf("filter of %s = %.200s, want the DENY of a policy", step.tenant, got)
			}
			if step.warns {
				want = append(want, "policies: tenant "+step.tenant+refused)
			}
			if !slices.Equal(w.lines, want) {
				t.Fatalf("warnings after %s more, tenant %s = %q, want %q", step.wait, step.tenant, w.lines, want)
			}
		}
	})
}

func TestTheCollectorCountsTheFiltersOverTheirLimitAndNoOtherDeny(t *testing.T) {
	w := &warnings{}
	r := New(Config{}, tab(t), w)
	failing := `, {"tenantId": "u", "name": "subject.g", "pipType": "GENERAL", "url": "ftp://g"}`
	sets := []string{limitSet("t"), strings.ReplaceAll(allowSet(`"sqlPredicate": "a = ${subject.g}"`), `"tenantId": "t"`, `"tenantId": "u"`)}
	loadUnchecked(t, r, limitPIPs+failing, sets...)
	w.lines = nil
	for _, f := range []struct {
		name, tenant, op string
		k                int
		denied           bool
	}{
		{"within the limit", "t", "read", 10, false},
		{"over the limit", "t", "read", 60000, true},
		{"over the limit again", "t", "read", 60000, true},
		{"an operation no policy allows", "t", "write", 60000, true},
		{"a failed source", "u", "read", 10, true},
		{"no snapshot", "none", "read", 60000, true},
	} {
		if got := filterOfClaims(t, r, claimK(t, f.k), f.tenant, f.op); (got == deny) != f.denied {
			t.Errorf("%s: filter = %.200s, want DENY %t", f.name, got, f.denied)
		}
	}
	if len(w.lines) != 1 {
		t.Errorf("warnings = %q, want one", w.lines)
	}
	loadUnchecked(t, r, limitPIPs+failing, append(sets, set("v", "true"), set("w", broken))...)

	const want = `
# HELP authz_agent_filters_refused_total Answers of check/filter that are DENY because the filter exceeds its size limit, by tenant. A DENY that the policies give does not count.
# TYPE authz_agent_filters_refused_total counter
authz_agent_filters_refused_total{tenant="t"} 2
authz_agent_filters_refused_total{tenant="u"} 0
authz_agent_filters_refused_total{tenant="v"} 0
`
	if err := testutil.CollectAndCompare(NewCollector(r), strings.NewReader(want), "authz_agent_filters_refused_total"); err != nil {
		t.Error(err)
	}
}
