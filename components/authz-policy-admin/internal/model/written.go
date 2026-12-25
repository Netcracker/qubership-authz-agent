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
	"strings"
)

// RemovalOnly reports whether replacing removed with next only removes
// elements or sets the status of a top-level policy set to a value other than
// ACTIVE (ADR-0112 R17): each policy set of next matches a distinct top-level
// policy set of removed, and each policy set, policy, and rule in it at any
// depth matches an element of removed of its kind with the same ID (compared
// case-insensitively), the same parent, and the same known members without the
// objects nested in them (except that a top-level policy set may change its
// status to any value other than ACTIVE; a nested policy set's status must
// match), and each list of policy sets, policies, and rules in it keeps the
// order of the matching list in removed with some of its elements left out.
// Reordering two elements, changing a nested policy set's status, or
// transitioning a policy set to
// ACTIVE is a change, not a removal or deactivation.
func RemovalOnly(removed, next []PolicySet) bool {
	m := newRemovalMatcher(false)
	return m.matchAll(removed, next)
}

// CarryUnknownForRemoval checks whether replacing removed with next satisfies
// [RemovalOnly] and, when it does, copies unknown keys (including
// Iterate.Unknown and CustomPredicate.Unknown) from each matched stored
// policy set, policy, and rule occurrence onto its matched counterpart in
// next. When replacing removed with next is not removal-only, it returns false
// without mutating next.
func CarryUnknownForRemoval(removed, next []PolicySet) bool {
	m := newRemovalMatcher(true)
	if !m.matchAll(removed, next) {
		return false
	}
	for _, pair := range m.pairs {
		copyOccurrenceUnknown(pair.dst, pair.src)
	}
	return true
}

type matchedPair struct {
	dst occurrence
	src occurrence
}

type removalMatcher struct {
	setOwnCache    map[*PolicySet][]byte
	policyOwnCache map[*Policy][]byte
	ruleOwnCache   map[*Rule][]byte
	recordPairs    bool
	pairs          []matchedPair
}

func newRemovalMatcher(recordPairs bool) *removalMatcher {
	return &removalMatcher{
		setOwnCache:    map[*PolicySet][]byte{},
		policyOwnCache: map[*Policy][]byte{},
		ruleOwnCache:   map[*Rule][]byte{},
		recordPairs:    recordPairs,
	}
}

func (m *removalMatcher) setOwn(s *PolicySet) []byte {
	if b, ok := m.setOwnCache[s]; ok {
		return b
	}
	b := occurrence{kind: kindSet, set: s}.ownWithoutStatus()
	m.setOwnCache[s] = b
	return b
}

func (m *removalMatcher) policyOwn(p *Policy) []byte {
	if b, ok := m.policyOwnCache[p]; ok {
		return b
	}
	b := occurrence{kind: kindPolicy, policy: p}.own()
	m.policyOwnCache[p] = b
	return b
}

func (m *removalMatcher) ruleOwn(r *Rule) []byte {
	if b, ok := m.ruleOwnCache[r]; ok {
		return b
	}
	b := occurrence{kind: kindRule, rule: r}.own()
	m.ruleOwnCache[r] = b
	return b
}

func (m *removalMatcher) matchAll(removed, next []PolicySet) bool {
	type indexedSet struct {
		idx int
		set *PolicySet
	}
	byID := make(map[string][]indexedSet, len(removed))
	for i := range removed {
		k := strings.ToLower(removed[i].PolicySetID)
		byID[k] = append(byID[k], indexedSet{idx: i, set: &removed[i]})
	}
	used := make([]bool, len(removed))
	for i := range next {
		matched := false
		for _, candidate := range byID[strings.ToLower(next[i].PolicySetID)] {
			if !used[candidate.idx] && m.matchSet(candidate.set, &next[i], true) {
				used[candidate.idx] = true
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func (m *removalMatcher) matchSet(stored, s *PolicySet, allowStatusDeactivation bool) bool {
	if !strings.EqualFold(stored.PolicySetID, s.PolicySetID) {
		return false
	}
	if s.Status != stored.Status && (!allowStatusDeactivation || s.Status == statusActive) {
		return false
	}
	if !bytes.Equal(m.setOwn(stored), m.setOwn(s)) {
		return false
	}
	mark := len(m.pairs)
	if m.recordPairs {
		m.pairs = append(m.pairs, matchedPair{
			dst: occurrence{kind: kindSet, set: s},
			src: occurrence{kind: kindSet, set: stored},
		})
	}
	if !subsequence(stored.Policies, s.Policies, m.matchPolicy) ||
		!subsequence(stored.PolicySets, s.PolicySets, m.matchNestedSet) {
		m.pairs = m.pairs[:mark]
		return false
	}
	return true
}

func (m *removalMatcher) matchNestedSet(stored, s *PolicySet) bool {
	return m.matchSet(stored, s, false)
}

func (m *removalMatcher) matchPolicy(stored, p *Policy) bool {
	if !strings.EqualFold(stored.PolicyID, p.PolicyID) || !bytes.Equal(m.policyOwn(stored), m.policyOwn(p)) {
		return false
	}
	mark := len(m.pairs)
	if m.recordPairs {
		m.pairs = append(m.pairs, matchedPair{
			dst: occurrence{kind: kindPolicy, policy: p},
			src: occurrence{kind: kindPolicy, policy: stored},
		})
	}
	if !subsequence(stored.Rules, p.Rules, m.matchRule) {
		m.pairs = m.pairs[:mark]
		return false
	}
	return true
}

func (m *removalMatcher) matchRule(stored, r *Rule) bool {
	if !strings.EqualFold(stored.RuleID, r.RuleID) || !bytes.Equal(m.ruleOwn(stored), m.ruleOwn(r)) {
		return false
	}
	if m.recordPairs {
		m.pairs = append(m.pairs, matchedPair{
			dst: occurrence{kind: kindRule, rule: r},
			src: occurrence{kind: kindRule, rule: stored},
		})
	}
	return true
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
// same kind of kept holds at any depth (ADR-0112 R4). IDs are compared
// case-insensitively. The error names the ID as its element, and its text the
// kind and the top-level policy set of kept that holds the ID. A policy set,
// a policy, and a rule may share an ID.
func StoredDuplicates(written, kept []PolicySet) []Error {
	holders := map[occurrenceKey]string{}
	walk(kept, func(o occurrence) {
		k := occurrenceKey{o.kind, strings.ToLower(o.id)}
		if _, seen := holders[k]; !seen {
			holders[k] = o.root
		}
	})
	var errs []Error
	reported := map[occurrenceKey]bool{}
	walk(written, func(o occurrence) {
		k := occurrenceKey{o.kind, strings.ToLower(o.id)}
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

// CheckBodyDuplicates returns a [DuplicateElement] error for any policy set,
// policy, or rule ID repeated within incoming at any depth (ADR-0112 R4
// Clause 1, R17). Each (kind, id) pair is reported at most once.
func CheckBodyDuplicates(incoming []PolicySet) []Error {
	var errs []Error
	reported := map[occurrenceKey]bool{}
	collectBodyDuplicates(incoming, reported, &errs)
	return errs
}

func collectBodyDuplicates(incoming []PolicySet, reported map[occurrenceKey]bool, errs *[]Error) {
	bodySeen := map[occurrenceKey]string{}
	walk(incoming, func(o occurrence) {
		k := occurrenceKey{o.kind, strings.ToLower(o.id)}
		firstRoot, seen := bodySeen[k]
		if !seen {
			bodySeen[k] = o.root
			return
		}
		if reported[k] {
			return
		}
		reported[k] = true
		*errs = append(*errs, Error{
			Code:    DuplicateElement,
			Element: o.id,
			Record:  -1,
			Text:    fmt.Sprintf("a %s with this id appears more than once in the request body (first in policy set %s)", o.kind, firstRoot),
		})
	})
}

// CheckImportDuplicates returns a [DuplicateElement] error for every ID
// collision that ADR-0112 R4 refuses on a non-R17 policy-set import:
//
//   - any policy set, policy, or rule ID repeated within the request body
//     incoming at any depth (Clause 1), unchanged roots included;
//   - any policy set, policy, or rule ID of writtenSets that appears in
//     unchangedSets or appears more than once across writtenSets (Clause 3).
//
// IDs are compared case-insensitively. Each (kind, id) pair is reported at
// most once. An unchanged root in incoming is not compared against untouched
// roots outside incoming. A policy set, a policy, and a rule may share an ID.
func CheckImportDuplicates(incoming, writtenSets, unchangedSets []PolicySet) []Error {
	var errs []Error
	reported := map[occurrenceKey]bool{}
	collectBodyDuplicates(incoming, reported, &errs)

	unchangedHolder := map[occurrenceKey]string{}
	walk(unchangedSets, func(o occurrence) {
		k := occurrenceKey{o.kind, strings.ToLower(o.id)}
		if _, seen := unchangedHolder[k]; !seen {
			unchangedHolder[k] = o.root
		}
	})

	writtenSeen := map[occurrenceKey]string{}
	walk(writtenSets, func(o occurrence) {
		k := occurrenceKey{o.kind, strings.ToLower(o.id)}
		if reported[k] {
			return
		}
		if root, held := unchangedHolder[k]; held {
			reported[k] = true
			errs = append(errs, Error{
				Code:    DuplicateElement,
				Element: o.id,
				Record:  -1,
				Text:    fmt.Sprintf("a %s with this id is stored in the policy set %s", o.kind, root),
			})
			return
		}
		if firstRoot, seen := writtenSeen[k]; seen {
			reported[k] = true
			errs = append(errs, Error{
				Code:    DuplicateElement,
				Element: o.id,
				Record:  -1,
				Text:    fmt.Sprintf("a %s with this id appears more than once in the written policy sets (first in policy set %s)", o.kind, firstRoot),
			})
			return
		}
		writtenSeen[k] = o.root
	})

	return errs
}

// RemovalOnlyPIPs reports whether replacing stored PIP declarations with next
// only removes declarations (ADR-0112 R17): every element of next has a stored
// counterpart in removedCanonical with the same name and equal canonical JSON
// bytes. An empty next returns true.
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
