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

package paritysuite

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestExportReplayer_MarksAMatchStaleOnlyForAnAcceptedClass(t *testing.T) {
	cases := []struct {
		class string
		stale bool
	}{
		{"set-type", true},
		{"agree", false},
		{"tenant", false},
	}
	for _, tc := range cases {
		t.Run(tc.class, func(t *testing.T) {
			fn := exportFunction{Test: "TestX", Events: []exportEvent{
				{Ev: "export", ID: "allows"}, check("parity/m2m:parity-m2m"),
				golden(outcomePath+"q.json", tc.class, `{"status":200,"decision":false}`)}}
			results, _ := replayBundle(t, fn, map[string]string{outcomePath + "q.json": `{"status":200,"decision":true}`})
			if len(results) != 1 || results[0].Verdict != verdictMatch || results[0].StaleAcceptance != tc.stale {
				t.Errorf("results = %+v, want one match with StaleAcceptance %v", results, tc.stale)
			}
		})
	}
}

func TestAcceptedClassMatches_IsStaleOnlyWhenTheAgentMatchedEveryPinnedGoldenOfTheClass(t *testing.T) {
	matched := exportResult{Path: "m.json", Class: "set-type", Status: "pinned", Verdict: verdictMatch, StaleAcceptance: true}
	accepted := exportResult{Path: "a.json", Class: "set-type", Status: "pinned", Verdict: verdictAccepted}
	inferred := exportResult{Path: "i.json", Class: "set-type", Status: "inferred", Verdict: verdictMatch, StaleAcceptance: true}
	agree := exportResult{Path: "g.json", Class: "agree", Status: "pinned", Verdict: verdictMatch}
	cases := []struct {
		name    string
		results []exportResult
		pinned  int
		want    []acceptedClassMatch
		stale   bool
	}{
		{"every pinned golden of the bundle matched", []exportResult{matched, matched, inferred, agree}, 2,
			[]acceptedClassMatch{{Class: "set-type", Matched: 2, Compared: 2, Pinned: 2, First: "m.json"}}, true},
		{"every compared golden matched, more in the bundle", []exportResult{matched, matched}, 3,
			[]acceptedClassMatch{{Class: "set-type", Matched: 2, Compared: 2, Pinned: 3, First: "m.json"}}, false},
		{"one of two pinned goldens matched", []exportResult{accepted, matched}, 2,
			[]acceptedClassMatch{{Class: "set-type", Matched: 1, Compared: 2, Pinned: 2, First: "m.json"}}, false},
		{"only an inferred golden matched", []exportResult{accepted, inferred}, 1, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := acceptedClassMatches(tc.results, map[string]int{"set-type": tc.pinned})
			for _, m := range got {
				if m.Stale() != tc.stale {
					t.Errorf("%+v Stale() = %v, want %v", m, m.Stale(), tc.stale)
				}
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("acceptedClassMatches (-want +got):\n%s", diff)
			}
		})
	}
}

// pinnedAcceptedGoldens counts the pinned goldens of an accepted class over
// every function of the bundle, whichever ones a run selects, and the variants
// of one golden once, as replay judges them.
func TestPinnedAcceptedGoldens_CountsPinnedGoldensOfAcceptedClasses(t *testing.T) {
	inferred := golden(outcomePath+"i.json", "set-type", `{}`)
	inferred.Status = "inferred"
	functions := []exportFunction{
		{Test: "TestA", Events: []exportEvent{golden(outcomePath+"a.json", "set-type", `{}`), inferred,
			golden(outcomePath+"g.json", "agree", `{}`)}},
		{Test: "TestB", Events: []exportEvent{{Ev: "export", ID: "x", Class: "set-type"},
			golden(outcomePath+"b.json", "set-type", `{}`)}},
		{Test: "TestC", Events: []exportEvent{
			golden(outcomePath+"v-when-the-pip-was-read.json", "set-type", `{}`),
			golden(outcomePath+"v-when-the-pip-was-skipped.json", "set-type", `{}`)}},
	}
	if diff := cmp.Diff(map[string]int{"set-type": 3}, pinnedAcceptedGoldens(functions)); diff != "" {
		t.Errorf("pinnedAcceptedGoldens (-want +got):\n%s", diff)
	}
}

func TestAcceptedClassMatch_NamesTheEntryToDeleteOnlyWhenStale(t *testing.T) {
	stale := acceptedClassMatch{Class: "set-type", Matched: 2, Compared: 2, Pinned: 2, First: "m.json"}.String()
	if !strings.HasPrefix(stale, staleAcceptancePrefix+" class set-type: the agent matched all 2 pinned goldens") ||
		!strings.Contains(stale, `Delete the entry "set-type"`) {
		t.Errorf("String() of a stale class = %q, want the prefix, the count, and the entry to delete", stale)
	}
	partly := acceptedClassMatch{Class: "set-type", Matched: 2, Compared: 2, Pinned: 3, First: "m.json"}.String()
	if !strings.Contains(partly, "matched 2 of the 2 pinned goldens of the class it was compared on, of 3 in the bundle") ||
		strings.Contains(partly, "Delete") {
		t.Errorf("String() of a partly matched class = %q, want both counts and no deletion", partly)
	}
}
