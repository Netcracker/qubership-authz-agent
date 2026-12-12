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
func cannotFitRecord(ctx context.Context, r *Ref, v Resolved) bool {
	l, ok := v.Value.([]jsonvalue.Value)
	if !ok || len(l) == 0 || v.State != spectables.StateValue || r.reads(fieldSubsetIDs) {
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

// stringListFloor counts only distinct terms and the slots holding them.
// The exact shape starts with s:, a string alias with x:, and a scalar
// deep has either a t: shape or a numeric spelling. These strings cannot
// coincide. Membership sets can reuse them, so only count their slots.
func stringListFloor(r *Ref, exact, folded stringListSize, textBytes int) int {
	cost := 0
	const pair = recordScalar + 2*recordElement
	if r.reads(fieldEqAlts, fieldEqIndex) {
		// eqElements builds both the array and the index.
		cost += exact.count*(2*recordElement+pair+recordScalar) + exact.bytes
	}
	if r.reads(fieldElementAlts) {
		// One single-key array and one deep per distinct folded string.
		cost += folded.count*(recordElement+recordScalar+recordElement+pair+recordScalar) + folded.bytes
	}
	if r.reads(fieldElementIndex, fieldSubsetIndex) {
		// Both indexes use the same x: alias, one entry in each.
		cost += folded.count*recordScalar + folded.bytes
	}
	for _, field := range []string{fieldElementIndex, fieldSubsetIndex, fieldElementKeys, fieldElementOwnKeys, fieldElementStringKeys} {
		if r.reads(field) {
			cost += folded.count * recordElement
		}
	}
	if r.reads(fieldTextKey) {
		cost += textBytes
	}
	return cost
}
