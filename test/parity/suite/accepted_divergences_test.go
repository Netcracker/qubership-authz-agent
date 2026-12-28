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
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"authz-agent/test/parity/suite/model"
)

// comparatorOnCopies returns a comparator whose goldens are copies, so that the
// observed answers it writes beside them stay out of testdata.
func comparatorOnCopies(t *testing.T) *GoldenComparator {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("testdata/golden")); err != nil {
		t.Fatal(err)
	}
	return &GoldenComparator{goldenRoot: root}
}

func TestACaseWithAnEntryPassesOnlyOnTheRecordedAnswer(t *testing.T) {
	const row, subCase = PSUITE_ROW_3_CHECK_RESOURCE_BULK_V1, "general-pip-dict"
	gc := comparatorOnCopies(t)

	if err := gc.Compare(row, subCase, &[]string{"row3-dict-other", "row3-dict-allow"}); err != nil {
		t.Errorf("the recorded answer: got error %v, want none", err)
	}
	var drift *AcceptedDivergenceDriftError
	if err := gc.Compare(row, subCase, &[]string{"row3-dict-allow"}); !errors.As(err, &drift) {
		t.Errorf("an answer that is neither: got error %v, want an AcceptedDivergenceDriftError", err)
	}
	var stale *StaleAcceptedDivergenceError
	if err := gc.Compare(row, subCase, &[]string{}); !errors.As(err, &stale) {
		t.Errorf("the answer of the golden: got error %v, want a StaleAcceptedDivergenceError", err)
	}
}

func TestEveryAcceptedDivergenceIsValid(t *testing.T) {
	gc := NewGoldenComparator(Config{})
	entryFiles := map[string]bool{}
	for id, d := range acceptedDivergences {
		goldenPath := gc.GoldenPath(id.row, id.subCase)
		recordedPath := acceptedDivergencePath(gc.goldenRoot, goldenPath)
		entryFiles[recordedPath] = true

		golden, err := readResponse(id.row, id.subCase, goldenPath)
		if err != nil {
			t.Errorf("row %d %s: read the golden: %v", id.row, id.subCase, err)
			continue
		}
		recorded, err := readResponse(id.row, id.subCase, recordedPath)
		if err != nil {
			t.Errorf("row %d %s: read the answer of the agent: %v", id.row, id.subCase, err)
			continue
		}
		if err := d.check(golden, recorded, compareOptionsFor(id.row)); err != nil {
			t.Errorf("row %d %s: %v", id.row, id.subCase, err)
		}
	}

	err := filepath.WalkDir(acceptedDivergenceRoot, func(path string, f fs.DirEntry, err error) error {
		if err == nil && !f.IsDir() && !entryFiles[path] {
			t.Errorf("%s belongs to no entry of acceptedDivergences: delete it, or add its entry", path)
		}
		return err
	})
	if err != nil {
		t.Error(err)
	}
}

func TestAnInvalidAcceptedDivergenceIsRefused(t *testing.T) {
	const issue = "https://github.com/Netcracker/qubership-authz-agent/issues/408"
	deny, allow := new(bool), new(bool)
	*allow = true
	predicateOn := func(column string) any {
		return &model.FilterResponse{CalculationResult: "USE_FILTER_CONDITION", RsqlFilterCondition: column + "==1"}
	}
	for _, tc := range []struct {
		name             string
		entry            AcceptedDivergence
		golden, recorded any
		// want is a part of the error, or empty for a valid entry
		want string
	}{
		{"a departure that allows more", AcceptedDivergence{Decision: "ADR-0083 R12", AllowsMore: yes}, deny, allow, ""},
		{"a departure that allows less", AcceptedDivergence{Decision: "ADR-0083 R12", AllowsMore: no}, allow, deny, ""},
		{"two predicates marked yes", AcceptedDivergence{Decision: "ADR-0083 R12", AllowsMore: yes}, predicateOn("a"), predicateOn("b"), ""},
		{"two predicates marked no", AcceptedDivergence{Decision: "ADR-0083 R12", AllowsMore: no}, predicateOn("a"), predicateOn("b"), ""},
		{"a stand gap", AcceptedDivergence{StandGap: issue}, predicateOn("a"), predicateOn("b"), ""},

		{"neither a rule nor an issue", AcceptedDivergence{AllowsMore: yes}, deny, allow, "set exactly one"},
		{"a rule and an issue", AcceptedDivergence{Decision: "ADR-0083 R12", AllowsMore: yes, StandGap: issue}, deny, allow, "set exactly one"},
		{"a free-text reason as the rule", AcceptedDivergence{Decision: "legacy bug", AllowsMore: yes}, deny, allow, "Decision is"},
		{"an ADR without a rule", AcceptedDivergence{Decision: "ADR-0083", AllowsMore: yes}, deny, allow, "Decision is"},
		{"a range of rules", AcceptedDivergence{Decision: "ADR-0083 R12 to R14", AllowsMore: yes}, deny, allow, "Decision is"},
		{"no mark", AcceptedDivergence{Decision: "ADR-0083 R12"}, deny, allow, "AllowsMore is unstated"},
		{"no mark on two predicates", AcceptedDivergence{Decision: "ADR-0083 R12"}, predicateOn("a"), predicateOn("b"), "AllowsMore is unstated"},
		{"no for an answer that allows more", AcceptedDivergence{Decision: "ADR-0083 R12", AllowsMore: no}, deny, allow, "AllowsMore is no"},
		{"yes for an answer that allows less", AcceptedDivergence{Decision: "ADR-0083 R12", AllowsMore: yes}, allow, deny, "AllowsMore is yes"},
		{"the golden recorded as the answer", AcceptedDivergence{Decision: "ADR-0083 R12", AllowsMore: no}, deny, deny, "equals the golden"},
		{"a stand gap without an issue URL", AcceptedDivergence{StandGap: "#408"}, predicateOn("a"), predicateOn("b"), "StandGap is"},
		{"a mark on a stand gap", AcceptedDivergence{StandGap: issue, AllowsMore: no}, predicateOn("a"), predicateOn("b"), "on a stand gap"},
		{"a stand gap that allows more", AcceptedDivergence{StandGap: issue}, deny, allow, "a stand gap may not do"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.entry.check(tc.golden, tc.recorded, nil)
			if tc.want == "" {
				if err != nil {
					t.Errorf("got error %v, want none", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got error %v, want one that contains %q", err, tc.want)
			}
		})
	}
}

func TestAllowsMoreThan(t *testing.T) {
	v1 := func(result string) any { return &model.OldFilterEvaluationResult{CalculationResult: result} }
	v2 := func(result string) any { return &model.FilterResponse{CalculationResult: result} }
	operations := func(m map[string][]string) any { return &model.CheckResourcesResponse{Decision: m} }
	for _, tc := range []struct {
		name           string
		golden, actual any
		want           allowsMore
	}{
		{"v2 check, denied and allowed", &model.CheckResourceResponse{}, &model.CheckResourceResponse{Decision: true}, yes},
		{"v2 check, allowed and denied", &model.CheckResourceResponse{Decision: true}, &model.CheckResourceResponse{}, no},
		{"bulk, another id of the same count", &[]string{"a", "b"}, &[]string{"a", "c"}, yes},
		{"bulk, fewer ids", &[]string{"a", "b"}, &[]string{"b"}, no},
		{"v1 operations, the id under another operation", &map[string][]string{"read": {"a"}}, &map[string][]string{"write": {"a"}}, yes},
		{"v2 operations, one more id", operations(map[string][]string{"read": {"a"}}), operations(map[string][]string{"read": {"a", "b"}}), yes},
		{"v2 operations, one id fewer", operations(map[string][]string{"read": {"a", "b"}}), operations(map[string][]string{"read": {"a"}}), no},
		{"filter, DENY and a predicate", v1("DENY"), v1("USE_FILTER_CONDITION"), yes},
		{"filter, DENY and ALLOW", v2("DENY"), v2("ALLOW"), yes},
		{"filter, a predicate and ALLOW", v2("USE_FILTER_CONDITION"), v2("ALLOW"), yes},
		{"filter, a predicate and DENY", v1("USE_FILTER_CONDITION"), v1("DENY"), no},
		{"filter, ALLOW and a predicate", v2("ALLOW"), v2("USE_FILTER_CONDITION"), no},
		{"filter, a result of another name", v2("DENY"), v2("NOT_APPLICABLE"), unstated},
		{"a response that allows nothing by itself", &model.ApiVersionResponse{}, &model.ApiVersionResponse{}, unstated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := allowsMoreThan(tc.golden, tc.actual); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
