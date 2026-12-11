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

package model

import (
	"bytes"
	"fmt"
)

// RemovalOnly reports whether replacing removed with next only removes
// elements (ADR-0112 R17): each policy set of next, and each policy set,
// policy, and rule in it at any depth, matches an element of removed of its
// kind with the same ID, the same parent, and the same known members without
// the objects nested in them, and each list of policy sets, policies, and
// rules in it keeps the order of the matching list in removed with some of
// its elements left out. A policy set of next matches a top-level policy set
// of removed. Reordering two elements is a change, not a removal.
func RemovalOnly(removed, next []PolicySet) bool {
	byID := make(map[string][]*PolicySet, len(removed))
	for i := range removed {
		byID[removed[i].PolicySetID] = append(byID[removed[i].PolicySetID], &removed[i])
	}
	for i := range next {
		if !matchesOne(byID[next[i].PolicySetID], &next[i]) {
			return false
		}
	}
	return true
}

// matchesOne reports whether a policy set of candidates matches s as
// [RemovalOnly] defines the match.
func matchesOne(candidates []*PolicySet, s *PolicySet) bool {
	for _, candidate := range candidates {
		if setMatches(candidate, s) {
			return true
		}
	}
	return false
}

func setMatches(stored, s *PolicySet) bool {
	if stored.PolicySetID != s.PolicySetID ||
		!bytes.Equal(occurrence{kind: kindSet, set: stored}.own(), occurrence{kind: kindSet, set: s}.own()) {
		return false
	}
	return subsequence(stored.Policies, s.Policies, policyMatches) &&
		subsequence(stored.PolicySets, s.PolicySets, setMatches)
}

func policyMatches(stored, p *Policy) bool {
	if stored.PolicyID != p.PolicyID ||
		!bytes.Equal(occurrence{kind: kindPolicy, policy: stored}.own(), occurrence{kind: kindPolicy, policy: p}.own()) {
		return false
	}
	return subsequence(stored.Rules, p.Rules, func(stored, r *Rule) bool {
		return stored.RuleID == r.RuleID &&
			bytes.Equal(occurrence{kind: kindRule, rule: stored}.own(), occurrence{kind: kindRule, rule: r}.own())
	})
}

// subsequence reports whether kept is stored with some elements left out,
// each element of kept matching the element of stored it stands for. The
// earliest match of each element is taken, which finds a subsequence whenever
// one exists.
func subsequence[T any](stored, kept []T, matches func(stored, kept *T) bool) bool {
	j := 0
	for i := range kept {
		for j < len(stored) && !matches(&stored[j], &kept[i]) {
			j++
		}
		if j == len(stored) {
			return false
		}
		j++
	}
	return true
}

// StoredDuplicates returns a [DuplicateElement] error for each ID of a policy
// set, a policy, or a rule of written, at any depth, that an element of the
// same kind of kept holds at any depth (ADR-0112 R4). The error names the ID
// as its element, and its text the kind and the top-level policy set of kept
// that holds the ID. A policy set, a policy, and a rule may share an ID.
func StoredDuplicates(written, kept []PolicySet) []Error {
	holders := map[occurrenceKey]string{}
	walk(kept, func(o occurrence) {
		k := occurrenceKey{o.kind, o.id}
		if _, seen := holders[k]; !seen {
			holders[k] = o.root
		}
	})
	var errs []Error
	reported := map[occurrenceKey]bool{}
	walk(written, func(o occurrence) {
		k := occurrenceKey{o.kind, o.id}
		root, held := holders[k]
		if !held || reported[k] {
			return
		}
		reported[k] = true
		errs = append(errs, Error{Code: DuplicateElement, Element: o.id, Record: -1,
			Text: fmt.Sprintf("a %s with this id is stored in the policy set %s", o.kind, root)})
	})
	return errs
}

// RemovalOnlyPIPs reports whether replacing a domain's stored PIP declarations
// with next only removes declarations (ADR-0112 R17): every element of next
// has a stored counterpart in removedCanonical with the same name and equal
// canonical JSON bytes. An empty next returns true.
func RemovalOnlyPIPs(removedCanonical map[string]string, next []PIP, nextCanonical [][]byte) bool {
	for i := range next {
		stored, ok := removedCanonical[next[i].Name]
		if !ok || stored != string(nextCanonical[i]) {
			return false
		}
	}
	return true
}

// CountPolicySetElements returns the total number of policy sets, policies, and
// rules in s at every depth, counting s itself as 1 (ADR-0112 R11, R16).
func CountPolicySetElements(s *PolicySet) int {
	n := 1
	for i := range s.Policies {
		n += 1 + len(s.Policies[i].Rules)
	}
	for i := range s.PolicySets {
		n += CountPolicySetElements(&s.PolicySets[i])
	}
	return n
}
