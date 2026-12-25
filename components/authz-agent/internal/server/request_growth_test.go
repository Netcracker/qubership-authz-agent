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

//go:build unix && complexity

package server

import (
	"math"
	"net/http"
	"runtime"
	"testing"
)

// allocatedByBulk returns the bytes that a bulk request of items items, with
// two tokens the agent has not seen, allocates for a subject with roles roles,
// the least of three runs.
func allocatedByBulk(t *testing.T, items, roles int) uint64 {
	t.Helper()
	r := newBenchRequests(t, roles)
	body, want := benchBulk(items)
	least := uint64(math.MaxUint64)
	for range 3 {
		ctx := benchPost("/access/v1/check/resource/bulk", body,
			map[string]string{"Authorization": r.service(), "Incoming-Token": r.user()})
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		r.handler(ctx)
		runtime.ReadMemStats(&after)
		if got := string(ctx.Response.Body()); ctx.Response.StatusCode() != http.StatusOK || got != want {
			t.Fatalf("bulk of %d items for %d roles = %d %.200s, want 200 %.200s", items, roles, ctx.Response.StatusCode(), got, want)
		}
		least = min(least, after.TotalAlloc-before.TotalAlloc)
	}
	return least
}

func TestBulk_TheItemsShareTheCostOfTheTokens(t *testing.T) {
	const roles = 5 * benchRoles
	one, fifty := allocatedByBulk(t, 1, roles), allocatedByBulk(t, 50, roles)
	if fifty > 2*one {
		t.Errorf("a bulk request of 50 items for %d roles allocated %d KiB, %.1f times the %d KiB of one item; want at most 2 times",
			roles, fifty>>10, float64(fifty)/float64(one), one>>10)
	}
}

func TestBulk_TheCostIsLinearInTheRolesOfTheToken(t *testing.T) {
	few, many := allocatedByBulk(t, 20, benchRoles), allocatedByBulk(t, 20, 8*benchRoles)
	if many > 10*few {
		t.Errorf("a bulk request for %d roles allocated %d KiB, %.1f times the %d KiB of %d roles; want at most 10 times",
			8*benchRoles, many>>10, float64(many)/float64(few), few>>10, benchRoles)
	}
	t.Logf("%d KiB for %d roles, %d KiB for %d", few>>10, benchRoles, many>>10, 8*benchRoles)
}
