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

package validate

import (
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/model"
)

func TestDefaultLimits_MatchAgreedO1Values(t *testing.T) {
	want := Limits{
		MaxSetDepth:        8,
		MaxExprChars:       65536,
		MaxTenantElements:  50_000,
		MaxTenantBytes:     16 << 20,
		MaxTotalElements:   150_000,
		MaxTotalBytes:      64 << 20,
		MaxCollectionBytes: 24 << 20,
	}
	if DefaultLimits != want {
		t.Errorf("DefaultLimits = %+v, want %+v", DefaultLimits, want)
	}
}

func TestCheckLimits_AcceptsWithinOrNotGrowing(t *testing.T) {
	lim := Limits{
		MaxTenantElements: 10,
		MaxTenantBytes:    100,
		MaxTotalElements:  20,
		MaxTotalBytes:     200,
	}
	cases := []struct {
		name         string
		beforeTenant Usage
		afterTenant  Usage
		beforeTotal  Usage
		afterTotal   Usage
		removalOnly  bool
	}{
		{"at exact boundaries", Usage{50, 5}, Usage{100, 10}, Usage{150, 15}, Usage{200, 20}, false},
		{"over all limits without growth", Usage{150, 15}, Usage{150, 15}, Usage{300, 30}, Usage{300, 30}, false},
		{"over all limits while shrinking", Usage{150, 15}, Usage{120, 12}, Usage{300, 30}, Usage{270, 27}, false},
		{"removalOnly skips tenant bytes and installation limits even if byte measure grew",
			Usage{150, 15}, Usage{160, 14}, Usage{300, 30}, Usage{310, 29}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := CheckLimits(c.beforeTenant, c.afterTenant, c.beforeTotal, c.afterTotal, lim, c.removalOnly); len(got) != 0 {
				t.Errorf("CheckLimits(%+v -> %+v, total %+v -> %+v, removalOnly=%t) = %+v, want none",
					c.beforeTenant, c.afterTenant, c.beforeTotal, c.afterTotal, c.removalOnly, got)
			}
		})
	}
}

func TestCheckLimits_RefusesEachLimitIndependentlyAndReportsAll(t *testing.T) {
	lim := Limits{
		MaxTenantElements: 10,
		MaxTenantBytes:    100,
		MaxTotalElements:  20,
		MaxTotalBytes:     200,
	}
	cases := []struct {
		name         string
		beforeTenant Usage
		afterTenant  Usage
		beforeTotal  Usage
		afterTotal   Usage
		removalOnly  bool
		wantCount    int
		wantSubstrs  []string
	}{
		{"tenant elements one over limit",
			Usage{50, 10}, Usage{50, 11}, Usage{50, 10}, Usage{50, 11}, false,
			1, []string{"tenant would hold 11 elements, exceeding the limit of 10"}},
		{"tenant bytes one over limit",
			Usage{100, 5}, Usage{101, 5}, Usage{100, 5}, Usage{101, 5}, false,
			1, []string{"tenant stored size would be 101 bytes, exceeding the limit of 100 bytes"}},
		{"installation bytes one over limit while tenant is under limit",
			Usage{50, 5}, Usage{60, 5}, Usage{195, 10}, Usage{205, 10}, false,
			1, []string{"installation stored size would be 205 bytes, exceeding the limit of 200 bytes"}},
		{"installation elements one over limit while tenant is under limit",
			Usage{50, 5}, Usage{50, 6}, Usage{100, 20}, Usage{100, 21}, false,
			1, []string{"installation would hold 21 elements, exceeding the limit of 20"}},
		{"all four limits violated at once",
			Usage{100, 10}, Usage{105, 11}, Usage{200, 20}, Usage{205, 21}, false,
			4, []string{
				"tenant would hold 11 elements",
				"tenant stored size would be 105 bytes",
				"installation stored size would be 205 bytes",
				"installation would hold 21 elements",
			}},
		{"removalOnly still enforces tenant element count when elements grow",
			Usage{100, 10}, Usage{120, 11}, Usage{200, 20}, Usage{220, 21}, true,
			1, []string{"tenant would hold 11 elements"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := CheckLimits(c.beforeTenant, c.afterTenant, c.beforeTotal, c.afterTotal, lim, c.removalOnly)
			if len(got) != c.wantCount {
				t.Fatalf("CheckLimits(%s) returned %d errors (%+v), want %d", c.name, len(got), got, c.wantCount)
			}
			for i, e := range got {
				if e.Code != model.LimitExceeded || e.Element != "" || e.Record != -1 {
					t.Errorf("error[%d] = %+v, want Code=%s Element=\"\" Record=-1", i, e, model.LimitExceeded)
				}
				if !strings.Contains(e.Text, c.wantSubstrs[i]) {
					t.Errorf("error[%d].Text = %q, want substring %q", i, e.Text, c.wantSubstrs[i])
				}
			}
		})
	}
}

func TestCheckCollectionLimit(t *testing.T) {
	lim := Limits{MaxCollectionBytes: 500}
	accept := []struct {
		name        string
		before      int64
		after       int64
		removalOnly bool
	}{
		{"below limit", 200, 499, false},
		{"at exact limit", 200, 500, false},
		{"over limit without growth", 600, 600, false},
		{"over limit while shrinking", 600, 550, false},
		{"removalOnly over limit without growth", 600, 600, true},
		{"removalOnly over limit while shrinking", 600, 550, true},
	}
	for _, c := range accept {
		t.Run(c.name, func(t *testing.T) {
			if got := CheckCollectionLimit("policySets", c.before, c.after, lim, c.removalOnly); len(got) != 0 {
				t.Errorf("CheckCollectionLimit(%d -> %d, removalOnly=%t) = %+v, want none",
					c.before, c.after, c.removalOnly, got)
			}
		})
	}

	t.Run("removalOnly still refuses growth past collection limit (ADR-0112 R17, R13)", func(t *testing.T) {
		got := CheckCollectionLimit("obligations", 600, 650, lim, true)
		if len(got) != 1 || got[0].Code != model.LimitExceeded {
			t.Errorf("CheckCollectionLimit(600 -> 650, removalOnly=true) = %+v, want 1 LIMIT_EXCEEDED", got)
		}
	})

	t.Run("one byte over limit while growing is refused", func(t *testing.T) {
		got := CheckCollectionLimit("pips", 500, 501, lim, false)
		if len(got) != 1 {
			t.Fatalf("CheckCollectionLimit(500 -> 501) returned %d errors (%+v), want 1", len(got), got)
		}
		wantText := "v3 pips response would be 501 bytes, exceeding the limit of 500 bytes"
		if got[0].Code != model.LimitExceeded || got[0].Element != "" || got[0].Record != -1 || got[0].Text != wantText {
			t.Errorf("CheckCollectionLimit(500 -> 501) = %+v, want Code=%s Element=\"\" Record=-1 Text=%q",
				got[0], model.LimitExceeded, wantText)
		}
	})
}

func TestCheckVersionedCollectionLimit(t *testing.T) {
	lim := Limits{MaxCollectionBytes: 500}
	if got := CheckVersionedCollectionLimit("v4", "policySets", 200, 500, lim, false); len(got) != 0 {
		t.Errorf("CheckVersionedCollectionLimit(v4, 200 -> 500) = %+v, want none", got)
	}
	if got := CheckVersionedCollectionLimit("v4", "policySets", 600, 600, lim, true); len(got) != 0 {
		t.Errorf("CheckVersionedCollectionLimit(v4, 600 -> 600, removalOnly=true) = %+v, want none", got)
	}
	if got := CheckVersionedCollectionLimit("v4", "policySets", 600, 650, lim, true); len(got) != 1 || got[0].Code != model.LimitExceeded {
		t.Errorf("CheckVersionedCollectionLimit(v4, 600 -> 650, removalOnly=true) = %+v, want LIMIT_EXCEEDED", got)
	}
	got := CheckVersionedCollectionLimit("v4", "policySets", 500, 501, lim, false)
	if len(got) != 1 {
		t.Fatalf("CheckVersionedCollectionLimit(v4, 500 -> 501) returned %d errors (%+v), want 1", len(got), got)
	}
	wantText := "v4 policySets response would be 501 bytes, exceeding the limit of 500 bytes"
	if got[0].Code != model.LimitExceeded || got[0].Element != "" || got[0].Record != -1 || got[0].Text != wantText {
		t.Errorf("CheckVersionedCollectionLimit(v4, 500 -> 501) = %+v, want Code=%s Element=\"\" Record=-1 Text=%q",
			got[0], model.LimitExceeded, wantText)
	}
}
