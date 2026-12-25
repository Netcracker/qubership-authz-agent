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

package server

import (
	"errors"
	"strings"

	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/policyir"
)

// maxResourceTypesFilter is the maximum number of non-empty resource type
// entries accepted in the resource_types query parameter (ADR-0110 R16).
const maxResourceTypesFilter = 1000

var errResourceTypesLimit = errors.New("resource_types exceeds limit")

// requestedResourceType is one deduplicated resource_types query token keeping
// its first requested spelling alongside its case-folded key (ADR-0110 R3).
type requestedResourceType struct {
	spelling string
	folded   string
}

// parseResourceTypesOrdered parses the resource_types query parameter values
// into an ordered slice deduplicated case-insensitively under
// [legacyvalue.Fold], keeping the first requested spelling (ADR-0110 R2, R3,
// R16). It returns (nil, nil) when filtering is disabled because no non-empty
// value was supplied or any token is "*", and returns [errResourceTypesLimit]
// when more than [maxResourceTypesFilter] non-empty entries are supplied.
func parseResourceTypesOrdered(values [][]byte) ([]requestedResourceType, error) {
	var out []requestedResourceType
	var seen map[string]struct{}
	count := 0
	hasWildcard := false
	for _, raw := range values {
		for token := range strings.SplitSeq(string(raw), ",") {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			count++
			if count > maxResourceTypesFilter {
				return nil, errResourceTypesLimit
			}
			if token == "*" {
				hasWildcard = true
				continue
			}
			if !hasWildcard {
				folded := legacyvalue.Fold(token)
				if seen == nil {
					seen = make(map[string]struct{})
				}
				if _, dup := seen[folded]; dup {
					continue
				}
				seen[folded] = struct{}{}
				out = append(out, requestedResourceType{spelling: token, folded: folded})
			}
		}
	}
	if hasWildcard {
		return nil, nil
	}
	return out, nil
}

// parseResourceTypesQuery parses the resource_types query parameter values into
// a set of case-folded resource type keys ([legacyvalue.Fold], matching
// ADR-0083). It returns (nil, nil) when filtering is disabled because no
// non-empty value was supplied or any token is "*", and returns
// [errResourceTypesLimit] when more than [maxResourceTypesFilter] non-empty
// entries are supplied (ADR-0110 R16).
func parseResourceTypesQuery(values [][]byte) (map[string]struct{}, error) {
	var requested map[string]struct{}
	count := 0
	hasWildcard := false
	for _, raw := range values {
		for token := range strings.SplitSeq(string(raw), ",") {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			count++
			if count > maxResourceTypesFilter {
				return nil, errResourceTypesLimit
			}
			if token == "*" {
				hasWildcard = true
				continue
			}
			if !hasWildcard {
				if requested == nil {
					requested = make(map[string]struct{})
				}
				requested[legacyvalue.Fold(token)] = struct{}{}
			}
		}
	}
	if hasWildcard {
		return nil, nil
	}
	return requested, nil
}

// rtConstraint represents the set of resourceType values admitted by a single
// conjunction (AND-clause). When only is true, values is the finite set of
// admitted names (empty means no resource type matches). When only is false,
// values is the finite set of excluded names (empty means every resource type
// matches).
type rtConstraint struct {
	only   bool
	values map[string]struct{}
}

func rtAll() rtConstraint {
	return rtConstraint{}
}

func (c rtConstraint) admitsAll() bool {
	return !c.only && len(c.values) == 0
}

func (c rtConstraint) admitsNone() bool {
	return c.only && len(c.values) == 0
}

// intersectAtom intersects c in place with the conservative resourceType
// constraint implied by atom (ADR-0110 R2). Updating exclusions in place keeps
// long conjunctions such as "false AND resourceType != 'R0' AND ..." O(N)
// rather than copying the growing exclusion map per atom.
func (c *rtConstraint) intersectAtom(atom policyir.Atom) {
	if c.admitsNone() {
		return
	}
	a, ok := atom.(policyir.Compare)
	if !ok {
		return
	}
	_, leftRT := a.Left.(policyir.ResourceType)
	_, rightRT := a.Right.(policyir.ResourceType)
	if !leftRT && !rightRT || (leftRT && rightRT) {
		return
	}
	switch a.Op {
	case policyir.OpEQ:
		other := a.Right
		if rightRT {
			other = a.Left
		}
		s, ok := other.(policyir.String)
		if !ok {
			return
		}
		folded := legacyvalue.Fold(s.Value)
		if c.only {
			if _, present := c.values[folded]; !present {
				c.values = nil
			} else if len(c.values) > 1 {
				c.values = map[string]struct{}{folded: {}}
			}
			return
		}
		if _, excluded := c.values[folded]; excluded {
			*c = rtConstraint{only: true}
			return
		}
		*c = rtConstraint{only: true, values: map[string]struct{}{folded: {}}}
	case policyir.OpNE:
		other := a.Right
		if rightRT {
			other = a.Left
		}
		s, ok := other.(policyir.String)
		if !ok {
			return
		}
		folded := legacyvalue.Fold(s.Value)
		if c.only {
			delete(c.values, folded)
			return
		}
		if c.values == nil {
			c.values = make(map[string]struct{})
		}
		c.values[folded] = struct{}{}
	case policyir.OpIn, policyir.OpNotIn:
		if !leftRT {
			return
		}
		list, ok := a.Right.(policyir.List)
		if !ok {
			return
		}
		for _, item := range list.Items {
			if _, ok := item.(policyir.String); !ok {
				return
			}
		}
		if a.Op == policyir.OpNotIn {
			if c.only {
				for _, item := range list.Items {
					delete(c.values, legacyvalue.Fold(item.(policyir.String).Value))
				}
				return
			}
			if len(list.Items) == 0 {
				return
			}
			if c.values == nil {
				c.values = make(map[string]struct{}, len(list.Items))
			}
			for _, item := range list.Items {
				c.values[legacyvalue.Fold(item.(policyir.String).Value)] = struct{}{}
			}
			return
		}
		if c.only {
			out := make(map[string]struct{}, min(len(c.values), len(list.Items)))
			for _, item := range list.Items {
				f := legacyvalue.Fold(item.(policyir.String).Value)
				if _, present := c.values[f]; present {
					out[f] = struct{}{}
				}
			}
			c.values = out
			return
		}
		out := make(map[string]struct{}, len(list.Items))
		for _, item := range list.Items {
			f := legacyvalue.Fold(item.(policyir.String).Value)
			if _, excluded := c.values[f]; !excluded {
				out[f] = struct{}{}
			}
		}
		*c = rtConstraint{only: true, values: out}
	}
}

// resourceTypeMatcher conservatively tests whether a top-level policy set can
// apply to at least one requested resource type (ADR-0110 R2). It never drops a
// policy set whose target can evaluate to true for a requested resource type
// under ADR-0083 case-insensitive string equality: individual atoms outside
// case-insensitive string membership (==, !=, IN, NOT IN), such as MATCH, are
// treated as unconstrained while exact constraints in the same conjunction
// still apply, and targets that do not parse are conservatively included.
type resourceTypeMatcher struct {
	admitsAll bool
	disjuncts []rtConstraint
}

// buildResourceTypeMatcher compiles a stored top-level policy set target into a
// conservative [resourceTypeMatcher].
func buildResourceTypeMatcher(target *string) resourceTypeMatcher {
	if target == nil || strings.TrimSpace(*target) == "" {
		return resourceTypeMatcher{admitsAll: true}
	}
	cond, err := policyir.ParseCondition(*target, policyir.PlaceSetTarget, "")
	if err != nil {
		return resourceTypeMatcher{admitsAll: true}
	}
	return compileResourceTypeCondition(cond)
}

func compileResourceTypeCondition(cond *policyir.Condition) resourceTypeMatcher {
	disjuncts := make([]rtConstraint, 0, len(cond.Disjuncts))
	for _, conj := range cond.Disjuncts {
		cur := rtAll()
		for _, atom := range conj {
			cur.intersectAtom(atom)
			if cur.admitsNone() {
				break
			}
		}
		if cur.admitsAll() {
			return resourceTypeMatcher{admitsAll: true}
		}
		if !cur.admitsNone() {
			disjuncts = append(disjuncts, cur)
		}
	}
	return resourceTypeMatcher{disjuncts: disjuncts}
}

// matchesAny reports whether m admits at least one resource type in requested,
// whose keys must be folded with [legacyvalue.Fold].
func (m resourceTypeMatcher) matchesAny(requested map[string]struct{}) bool {
	if len(requested) == 0 {
		return false
	}
	if m.admitsAll {
		return true
	}
	for _, d := range m.disjuncts {
		if d.only {
			small, large := d.values, requested
			if len(large) < len(small) {
				small, large = large, small
			}
			for rt := range small {
				if _, ok := large[rt]; ok {
					return true
				}
			}
			continue
		}
		if len(requested) > len(d.values) {
			return true
		}
		for rt := range requested {
			if _, excluded := d.values[rt]; !excluded {
				return true
			}
		}
	}
	return false
}

func atomResourceTypeConstraint(atom policyir.Atom) rtConstraint {
	c := rtAll()
	c.intersectAtom(atom)
	return c
}
