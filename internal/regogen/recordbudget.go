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

package regogen

import (
	"context"
	"unicode/utf8"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// cannotFitRecord checks what a list of strings must cost before building
// its indexes. Leave other values and any possible index or value refusal
// to sourceRecord. The final charge still uses termCost.
func cannotFitRecord(ctx context.Context, r Read, v Resolved) bool {
	l, ok := v.Value.([]jsonvalue.Value)
	if !ok || len(l) == 0 || v.State != spectables.StateValue || r.reads(fieldSubsetLeft) {
		return false
	}
	left, ok := regobuiltins.RemainingAnswerBudget(ctx)
	if !ok {
		return false
	}
	// Skip the sets when even counting every element as distinct cannot
	// prove a refusal. A folded code point occupies at most UTFMax bytes.
	largest := stringListSize{len(l), maxValueText}
	largestFold := stringListSize{len(l), maxValueText * utf8.UTFMax}
	if stringListFloor(r, largest, largestFold, largestFold.bytes) <= left || overLimits(l, recordLimits) != withinLimits {
		return false
	}
	exact, folded := map[string]bool{}, map[string]bool{}
	var rawBytes, foldedBytes, textBytes int
	for _, x := range l {
		s, ok := x.(string)
		if !ok {
			return false
		}
		if !exact[s] {
			exact[s] = true
			rawBytes += len(s)
		}
		f := legacyvalue.Fold(s)
		if !folded[f] {
			folded[f] = true
			foldedBytes += len(f)
		}
		textBytes += len(f)
	}
	return stringListFloor(r, stringListSize{len(exact), rawBytes}, stringListSize{len(folded), foldedBytes}, textBytes) > left
}

type stringListSize struct{ count, bytes int }

// stringListFloor counts for the list field each distinct string and three of
// the slots [elementCost] charges it for, and for a set of keys the slots
// alone, since keys can share their texts with other fields.
func stringListFloor(r Read, exact, folded stringListSize, textBytes int) int {
	cost := 0
	if r.reads(fieldList) {
		cost += exact.count*3*recordElement + exact.bytes
	}
	for _, field := range []string{fieldElementKeys, fieldElementStringKeys} {
		if r.reads(field) {
			cost += folded.count * recordElement
		}
	}
	if r.reads(fieldTextKey) {
		cost += textBytes
	}
	return cost
}
