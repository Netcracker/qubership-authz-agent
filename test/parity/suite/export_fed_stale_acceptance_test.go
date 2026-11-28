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
		want    []acceptedClassMatch
	}{
		{"every pinned golden matched", []exportResult{matched, matched, inferred, agree},
			[]acceptedClassMatch{{Class: "set-type", Matched: 2, Compared: 2, First: "m.json"}}},
		{"one of two pinned goldens matched", []exportResult{accepted, matched},
			[]acceptedClassMatch{{Class: "set-type", Matched: 1, Compared: 2, First: "m.json"}}},
		{"only an inferred golden matched", []exportResult{accepted, inferred}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if diff := cmp.Diff(tc.want, acceptedClassMatches(tc.results)); diff != "" {
				t.Errorf("acceptedClassMatches (-want +got):\n%s", diff)
			}
		})
	}
}

func TestAcceptedClassMatch_NamesTheEntryToDeleteOnlyWhenStale(t *testing.T) {
	stale := acceptedClassMatch{Class: "set-type", Matched: 2, Compared: 2, First: "m.json"}.String()
	if !strings.HasPrefix(stale, staleAcceptancePrefix+" class set-type: the agent matched all 2 pinned goldens") ||
		!strings.Contains(stale, `Delete the entry "set-type"`) {
		t.Errorf("String() of a stale class = %q, want the prefix, the count, and the entry to delete", stale)
	}
	partly := acceptedClassMatch{Class: "set-type", Matched: 1, Compared: 2, First: "m.json"}.String()
	if !strings.Contains(partly, "matched 1 of 2 pinned goldens") || strings.Contains(partly, "Delete") {
		t.Errorf("String() of a partly matched class = %q, want both counts and no deletion", partly)
	}
}
