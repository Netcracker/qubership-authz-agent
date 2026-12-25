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
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

const (
	typeDefault    = "DEFAULT"
	statusDraft    = "DRAFT"
	statusInactive = "INACTIVE"
	statusArchived = "ARCHIVED"
)

var (
	validSetTypes = []string{typeDefault, typeSimplified}
	validStatuses = []string{statusActive, statusInactive, statusDraft, statusArchived}
	validAlgs     = []string{"DENY_UNLESS_PERMIT", "PERMIT_UNLESS_DENY", "DENY_OVERRIDES", "PERMIT_OVERRIDES"}
	validRuleType = []string{ruleTypeDefault, ruleTypeFrontend}
	validEffects  = []string{"ALLOW", "DENY", "NOT_APPLICABLE", "USE_FILTER_CONDITION"}
	statusRank    = map[string]int{
		statusDraft:    0,
		statusInactive: 1,
		statusActive:   2,
		statusArchived: 3,
	}
)

// ReadPolicySets reads the body of POST /access/v1/config/import: a JSON array
// of policy sets. It returns the policy sets in body order, or every format
// error it finds in the body, never both.
//
// A member matches only by exact case-sensitive JSON name; unknown members,
// tenantId, and case-only mismatches such as Target or Status are dropped
// (ADR-0112 R6). Member types are checked strictly without scalar conversion.
// Every Unicode white-space character other than ASCII space is replaced by
// ASCII space in string values (including string values inside
// customPredicate.params), except in policySetId, policyId, and ruleId.
//
// Defaults when a member is absent or null:
//   - policySetId, policyId, and ruleId receive a random lowercase UUID v4;
//     the characters up to U+0020 are trimmed from both ends of an explicit
//     value, a value that is then empty also receives a random UUID v4, and
//     any other value must be a UUID, of any version and in any case, and is
//     lowercased;
//   - status is left empty so the store resolves it from any stored set with
//     the same policySetId or defaults it to ACTIVE;
//   - type becomes DEFAULT, combiningAlgorithm (policy set and policy) becomes
//     DENY_UNLESS_PERMIT, target (policy set, policy, and rule) and condition
//     become "true", and ruleType becomes DEFAULT;
//   - effect on a rule is required (ALLOW, DENY, NOT_APPLICABLE, or USE_FILTER_CONDITION).
//
// ReadPolicySets checks format only (ADR-0112 R7) and does not refuse
// duplicate IDs; duplicate ID checks run in the store transaction after the
// ADR-0112 R17 exemption is decided.
func ReadPolicySets(body []byte) ([]PolicySet, []Error) {
	elements, errs := readArray(body)
	if len(errs) > 0 {
		return nil, errs
	}
	usedIDs := map[string]bool{}
	for _, raw := range elements {
		collectRawUUIDs(raw, usedIDs)
	}
	sets := make([]PolicySet, len(elements))
	for i, raw := range elements {
		var allErrs []Error
		readPolicySet(raw, &sets[i], i, "", "", usedIDs, &allErrs)
		errs = append(errs, allErrs...)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return sets, nil
}

// collectRawUUIDs records every UUID string carried by policySetId, policyId,
// or ruleId inside raw, in lower case after trimming the characters up to
// U+0020 from both ends, so generated UUID v4s do not collide with
// caller-supplied IDs.
func collectRawUUIDs(raw json.RawMessage, used map[string]bool) {
	members, ok := object(raw)
	if !ok {
		return
	}
	for _, key := range []string{"policySetId", "policyId", "ruleId"} {
		var id string
		if json.Unmarshal(members[key], &id) == nil {
			if lower := strings.ToLower(trimBlanks(id)); uuidForm.MatchString(lower) {
				used[lower] = true
			}
		}
	}
	for _, listKey := range []string{"policies", "policySets", "rules"} {
		listRaw, ok := members[listKey]
		if !ok || isNull(listRaw) {
			continue
		}
		var items []json.RawMessage
		if json.Unmarshal(listRaw, &items) == nil {
			for _, item := range items {
				collectRawUUIDs(item, used)
			}
		}
	}
}

// newUUID returns a random lowercase RFC 4122 UUID v4 not already in used, and
// adds it to used.
func newUUID(used map[string]bool) string {
	var b [16]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			panic("crypto/rand failed: " + err.Error())
		}
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		id := uuid(b[:])
		if !used[id] {
			used[id] = true
			return id
		}
	}
}

func emitNodeErrors(e *recordErrors, pathPrefix string, out *[]Error) {
	for _, text := range e.texts {
		if pathPrefix != "" {
			text = pathPrefix + "." + text
		}
		if e.element == "" && e.record >= 0 {
			if e.prefix != "" {
				text = fmt.Sprintf("%s[%d]: %s", e.prefix, e.record, text)
			} else {
				text = fmt.Sprintf("record %d: %s", e.record, text)
			}
		}
		*out = append(*out, Error{Code: FormatInvalid, Element: e.element, Record: e.record, Text: text})
	}
}

func childPath(prefix, segment string) string {
	if prefix == "" {
		return segment
	}
	return prefix + "." + segment
}

func readPolicySet(raw json.RawMessage, s *PolicySet, record int, parentElement, pathPrefix string,
	usedIDs map[string]bool, out *[]Error) {
	members, ok := object(raw)
	if !ok {
		e := recordErrors{record: record, element: parentElement}
		e.add("the policy set is not a JSON object")
		emitNodeErrors(&e, pathPrefix, out)
		return
	}
	elem := importIDElement(members, "policySetId")
	ownPath := pathPrefix
	if elem != "" {
		ownPath = ""
	} else {
		elem = parentElement
	}
	e := recordErrors{record: record, element: elem}

	s.PolicySetID = readOptionalUUID(members, "policySetId", &e, usedIDs)
	if name, ok := member(members, "name", &e, asString); ok {
		s.Name = normalizeWhitespace(name)
	}
	s.Type = readEnumOrDefault(members, "type", typeDefault, validSetTypes, &e)
	if domain, ok := member(members, "domain", &e, asString); ok {
		s.Domain = normalizeWhitespace(domain)
	}
	s.Component = normalizeStringPtr(pointer(members, "component", &e, asString))
	s.Status = readEnumOrDefault(members, "status", "", validStatuses, &e)
	s.Target = readExprOrDefaultTrue(members, "target", &e)
	s.CombiningAlgorithm = readEnumOrDefault(members, "combiningAlgorithm", denyUnlessPermit, validAlgs, &e)
	s.ExternalID = normalizeStringPtr(pointer(members, "externalId", &e, asString))
	s.Description = normalizeStringPtr(pointer(members, "description", &e, asString))
	s.Deprecated = pointer(members, "deprecated", &e, asBool)

	if iterRaw, ok := members["iterate"]; ok && !isNull(iterRaw) {
		s.Iterate = readIterate(iterRaw, &e)
	}

	policiesRaw, hasPolicies := readObjectArray(members, "policies", &e)
	policySetsRaw, hasPolicySets := readObjectArray(members, "policySets", &e)
	emitNodeErrors(&e, ownPath, out)

	if hasPolicies {
		s.Policies = make([]Policy, len(policiesRaw))
		for j, item := range policiesRaw {
			readPolicy(item, &s.Policies[j], record, elem, childPath(ownPath, fmt.Sprintf("policies[%d]", j)), usedIDs, out)
		}
	}
	if hasPolicySets {
		s.PolicySets = make([]PolicySet, len(policySetsRaw))
		for j, item := range policySetsRaw {
			readPolicySet(item, &s.PolicySets[j], record, elem, childPath(ownPath, fmt.Sprintf("policySets[%d]", j)), usedIDs, out)
		}
	}
}

func readIterate(raw json.RawMessage, e *recordErrors) *Iterate {
	members, ok := object(raw)
	if !ok {
		e.add("iterate must be a JSON object")
		return nil
	}
	var it Iterate
	var nested recordErrors
	if f, ok := member(members, "foreach", &nested, asString); ok {
		it.Foreach = normalizeWhitespace(f)
	}
	if alg, ok := member(members, "combiningAlgorithm", &nested, asString); ok {
		it.CombiningAlgorithm = normalizeWhitespace(alg)
	}
	for _, msg := range nested.texts {
		e.add("iterate.%s", msg)
	}
	return &it
}

func readPolicy(raw json.RawMessage, p *Policy, record int, parentElement, pathPrefix string,
	usedIDs map[string]bool, out *[]Error) {
	members, ok := object(raw)
	if !ok {
		e := recordErrors{record: record, element: parentElement}
		e.add("the policy is not a JSON object")
		emitNodeErrors(&e, pathPrefix, out)
		return
	}
	elem := importIDElement(members, "policyId")
	ownPath := pathPrefix
	if elem != "" {
		ownPath = ""
	} else {
		elem = parentElement
	}
	e := recordErrors{record: record, element: elem}

	p.PolicyID = readOptionalUUID(members, "policyId", &e, usedIDs)
	if name, ok := member(members, "name", &e, asString); ok {
		p.Name = normalizeWhitespace(name)
	}
	p.Target = readExprOrDefaultTrue(members, "target", &e)
	p.CombiningAlgorithm = readEnumOrDefault(members, "combiningAlgorithm", denyUnlessPermit, validAlgs, &e)
	p.Description = normalizeStringPtr(pointer(members, "description", &e, asString))
	p.Deprecated = pointer(members, "deprecated", &e, asBool)

	rulesRaw, hasRules := readObjectArray(members, "rules", &e)
	emitNodeErrors(&e, ownPath, out)

	if hasRules {
		p.Rules = make([]Rule, len(rulesRaw))
		for j, item := range rulesRaw {
			readRule(item, &p.Rules[j], record, elem, childPath(ownPath, fmt.Sprintf("rules[%d]", j)), usedIDs, out)
		}
	}
}

func readRule(raw json.RawMessage, r *Rule, record int, parentElement, pathPrefix string,
	usedIDs map[string]bool, out *[]Error) {
	members, ok := object(raw)
	if !ok {
		e := recordErrors{record: record, element: parentElement}
		e.add("the rule is not a JSON object")
		emitNodeErrors(&e, pathPrefix, out)
		return
	}
	elem := importIDElement(members, "ruleId")
	ownPath := pathPrefix
	if elem != "" {
		ownPath = ""
	} else {
		elem = parentElement
	}
	e := recordErrors{record: record, element: elem}

	r.RuleID = readOptionalUUID(members, "ruleId", &e, usedIDs)
	r.Name = normalizeStringPtr(pointer(members, "name", &e, asString))
	r.RuleType = readEnumOrDefault(members, "ruleType", ruleTypeDefault, validRuleType, &e)
	r.Target = readExprOrDefaultTrue(members, "target", &e)
	r.Condition = readExprOrDefaultTrue(members, "condition", &e)
	if eff, ok := member(members, "effect", &e, asString); ok {
		if !slices.Contains(validEffects, eff) {
			e.add("effect %q must be one of %s", eff, strings.Join(validEffects, ", "))
		} else {
			r.Effect = eff
		}
	} else if effRaw, present := members["effect"]; !present || isNull(effRaw) {
		e.add("effect is required")
	}
	r.RSQLPredicate = normalizeStringPtr(pointer(members, "rsqlPredicate", &e, asString))
	r.SQLPredicate = normalizeStringPtr(pointer(members, "sqlPredicate", &e, asString))
	r.MongoDBPredicate = normalizeStringPtr(pointer(members, "mongodbPredicate", &e, asString))
	r.Predicate = normalizeStringPtr(pointer(members, "predicate", &e, asString))
	r.Description = normalizeStringPtr(pointer(members, "description", &e, asString))
	r.Deprecated = pointer(members, "deprecated", &e, asBool)

	if cpRaw, ok := members["customPredicate"]; ok && !isNull(cpRaw) {
		r.CustomPredicate = readCustomPredicate(cpRaw, &e)
	}
	emitNodeErrors(&e, ownPath, out)
}

func readCustomPredicate(raw json.RawMessage, e *recordErrors) *CustomPredicate {
	members, ok := object(raw)
	if !ok {
		e.add("customPredicate must be a JSON object")
		return nil
	}
	var cp CustomPredicate
	var nested recordErrors
	if pred, ok := member(members, "predicate", &nested, asString); ok {
		cp.Predicate = normalizeWhitespace(pred)
	}
	for _, msg := range nested.texts {
		e.add("customPredicate.%s", msg)
	}
	if paramsRaw, ok := members["params"]; ok && !isNull(paramsRaw) {
		if !decodesObject(paramsRaw) {
			e.add("customPredicate.params must be a JSON object")
		} else {
			cp.Params = normalizeJSONStrings(paramsRaw)
		}
	}
	return &cp
}

// readOptionalUUID returns the ID that member key of members gives, in lower
// case. It trims the characters up to U+0020 from both ends of a string value,
// and returns a new UUID from newUUID when the member is absent, null, or
// empty after trimming. Any other value that is not a UUID adds an error to e
// and gives "". Other white space, such as U+00A0, is not trimmed, so a value
// padded with it is refused.
func readOptionalUUID(members map[string]json.RawMessage, key string, e *recordErrors, usedIDs map[string]bool) string {
	raw, present := members[key]
	if !present || isNull(raw) {
		return newUUID(usedIDs)
	}
	v, ok := member(members, key, e, asString)
	if !ok {
		return ""
	}
	v = trimBlanks(v)
	if v == "" {
		return newUUID(usedIDs)
	}
	lower := strings.ToLower(v)
	if !uuidForm.MatchString(lower) {
		e.add("%s is not a UUID", key)
		return ""
	}
	return lower
}

func readEnumOrDefault(members map[string]json.RawMessage, key, def string, allowed []string, e *recordErrors) string {
	raw, present := members[key]
	if !present || isNull(raw) {
		return def
	}
	v, ok := member(members, key, e, asString)
	if !ok {
		return def
	}
	if !slices.Contains(allowed, v) {
		e.add("%s %q must be one of %s", key, v, strings.Join(allowed, ", "))
		return def
	}
	return v
}

func readExprOrDefaultTrue(members map[string]json.RawMessage, key string, e *recordErrors) *string {
	raw, present := members[key]
	if !present || isNull(raw) {
		t := targetTrue
		return &t
	}
	v, ok := member(members, key, e, asString)
	if !ok {
		return nil
	}
	norm := normalizeWhitespace(v)
	return &norm
}

func readObjectArray(members map[string]json.RawMessage, key string, e *recordErrors) ([]json.RawMessage, bool) {
	raw, present := members[key]
	if !present || isNull(raw) {
		return nil, false
	}
	if !bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("[")) {
		e.add("%s must be a JSON array", key)
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		e.add("%s must be a JSON array", key)
		return nil, false
	}
	return items, true
}

// ClonePolicySet returns a deep copy of s that shares no slice, map, or
// pointer with s.
func ClonePolicySet(s *PolicySet) PolicySet {
	out := PolicySet{
		PolicySetID:        s.PolicySetID,
		Name:               s.Name,
		Type:               s.Type,
		Domain:             s.Domain,
		Component:          cloneStringPtr(s.Component),
		Status:             s.Status,
		Target:             cloneStringPtr(s.Target),
		CombiningAlgorithm: s.CombiningAlgorithm,
		ExternalID:         cloneStringPtr(s.ExternalID),
		Description:        cloneStringPtr(s.Description),
		Deprecated:         cloneBoolPtr(s.Deprecated),
		Unknown:            cloneUnknown(s.Unknown),
	}
	if s.Iterate != nil {
		out.Iterate = &Iterate{
			Foreach:            s.Iterate.Foreach,
			CombiningAlgorithm: s.Iterate.CombiningAlgorithm,
			Unknown:            cloneUnknown(s.Iterate.Unknown),
		}
	}
	if s.Policies != nil {
		out.Policies = make([]Policy, len(s.Policies))
		for i := range s.Policies {
			out.Policies[i] = clonePolicy(&s.Policies[i])
		}
	}
	if s.PolicySets != nil {
		out.PolicySets = make([]PolicySet, len(s.PolicySets))
		for i := range s.PolicySets {
			out.PolicySets[i] = ClonePolicySet(&s.PolicySets[i])
		}
	}
	return out
}

func clonePolicy(p *Policy) Policy {
	out := Policy{
		PolicyID:           p.PolicyID,
		Name:               p.Name,
		Target:             cloneStringPtr(p.Target),
		CombiningAlgorithm: p.CombiningAlgorithm,
		Description:        cloneStringPtr(p.Description),
		Deprecated:         cloneBoolPtr(p.Deprecated),
		Unknown:            cloneUnknown(p.Unknown),
	}
	if p.Rules != nil {
		out.Rules = make([]Rule, len(p.Rules))
		for i := range p.Rules {
			out.Rules[i] = cloneRule(&p.Rules[i])
		}
	}
	return out
}

func cloneRule(r *Rule) Rule {
	out := Rule{
		RuleID:           r.RuleID,
		Name:             cloneStringPtr(r.Name),
		RuleType:         r.RuleType,
		Target:           cloneStringPtr(r.Target),
		Condition:        cloneStringPtr(r.Condition),
		Effect:           r.Effect,
		RSQLPredicate:    cloneStringPtr(r.RSQLPredicate),
		SQLPredicate:     cloneStringPtr(r.SQLPredicate),
		MongoDBPredicate: cloneStringPtr(r.MongoDBPredicate),
		Predicate:        cloneStringPtr(r.Predicate),
		Description:      cloneStringPtr(r.Description),
		Deprecated:       cloneBoolPtr(r.Deprecated),
		Unknown:          cloneUnknown(r.Unknown),
	}
	if r.CustomPredicate != nil {
		out.CustomPredicate = &CustomPredicate{
			Predicate: r.CustomPredicate.Predicate,
			Params:    slices.Clone(r.CustomPredicate.Params),
			Unknown:   cloneUnknown(r.CustomPredicate.Unknown),
		}
	}
	return out
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneUnknown(m map[string]json.RawMessage) map[string]json.RawMessage {
	if m == nil {
		return nil
	}
	out := make(map[string]json.RawMessage, len(m))
	for k, v := range m {
		out[k] = slices.Clone(v)
	}
	return out
}

// ExcisePolicySets returns a deep copy of root with every nested policy set
// (depth >= 2) whose PolicySetID matches an ID in ids (case-insensitively)
// removed, together with the excised subtrees in document order. It never
// mutates root and never excises root itself. When no nested policy set
// matches ids, it returns the zero PolicySet{} and a nil slice.
func ExcisePolicySets(root *PolicySet, ids map[string]bool) (updated PolicySet, excised []PolicySet) {
	if len(root.PolicySets) == 0 || len(ids) == 0 {
		return PolicySet{}, nil
	}
	lowerIDs := make(map[string]bool, len(ids))
	for id, ok := range ids {
		if ok {
			lowerIDs[strings.ToLower(id)] = true
		}
	}
	return ExcisePolicySetsLower(root, lowerIDs)
}

// ExcisedPolicySet is a nested policy set removed from an enclosing root by
// [ExcisePolicySetsLowerWithAncestors], paired with the policySetIds of its
// enclosing ancestors, outermost first.
type ExcisedPolicySet struct {
	Ancestors []string
	Set       PolicySet
}

// ExcisePolicySetsLower behaves like [ExcisePolicySets] when every key in
// lowerIDs is already lowercased, avoiding per-root map normalization when
// scanning many stored roots against one set of incoming IDs.
func ExcisePolicySetsLower(root *PolicySet, lowerIDs map[string]bool) (updated PolicySet, excised []PolicySet) {
	upd, withAnc := ExcisePolicySetsLowerWithAncestors(root, lowerIDs)
	if len(withAnc) == 0 {
		return PolicySet{}, nil
	}
	excised = make([]PolicySet, len(withAnc))
	for i := range withAnc {
		excised[i] = withAnc[i].Set
	}
	return upd, excised
}

// ExcisePolicySetsLowerWithAncestors behaves like [ExcisePolicySetsLower] and
// records the original enclosing ancestor policySetIds (outermost first) for
// each excised subtree.
func ExcisePolicySetsLowerWithAncestors(root *PolicySet, lowerIDs map[string]bool) (updated PolicySet, excised []ExcisedPolicySet) {
	if len(root.PolicySets) == 0 || len(lowerIDs) == 0 {
		return PolicySet{}, nil
	}
	if !hasNestedID(root.PolicySets, lowerIDs) {
		return PolicySet{}, nil
	}
	updated = ClonePolicySet(root)
	updated.PolicySets, excised = exciseListWithAncestors(updated.PolicySets, []string{updated.PolicySetID}, lowerIDs)
	return updated, excised
}

func hasNestedID(list []PolicySet, lowerIDs map[string]bool) bool {
	for i := range list {
		if lowerIDs[strings.ToLower(list[i].PolicySetID)] || hasNestedID(list[i].PolicySets, lowerIDs) {
			return true
		}
	}
	return false
}

func exciseListWithAncestors(list []PolicySet, ancestors []string, lowerIDs map[string]bool) (kept []PolicySet, excised []ExcisedPolicySet) {
	if list == nil {
		return nil, nil
	}
	kept = make([]PolicySet, 0, len(list))
	for i := range list {
		if lowerIDs[strings.ToLower(list[i].PolicySetID)] {
			excised = append(excised, ExcisedPolicySet{
				Ancestors: slices.Clone(ancestors),
				Set:       list[i],
			})
			continue
		}
		childAnc := append(slices.Clip(ancestors), list[i].PolicySetID)
		var subExcised []ExcisedPolicySet
		list[i].PolicySets, subExcised = exciseListWithAncestors(list[i].PolicySets, childAnc, lowerIDs)
		excised = append(excised, subExcised...)
		kept = append(kept, list[i])
	}
	return kept, excised
}

// CollectSetStatuses returns a map from lowercased policySetId to status for
// every policy set in sets at any depth. Top-level roots take precedence over
// nested sets sharing the same ID; within each level, the first occurrence in
// document order wins.
func CollectSetStatuses(sets []PolicySet) map[string]string {
	out := make(map[string]string, len(sets))
	for i := range sets {
		k := strings.ToLower(sets[i].PolicySetID)
		if _, seen := out[k]; !seen {
			out[k] = sets[i].Status
		}
	}
	walk(sets, func(o occurrence) {
		if o.kind != kindSet {
			return
		}
		k := strings.ToLower(o.id)
		if _, seen := out[k]; !seen {
			out[k] = o.set.Status
		}
	})
	return out
}

// ResolveImportStatuses fills every empty Status in sets (at any depth) from
// storedStatuses (matched case-insensitively by policySetId) when present and
// non-empty, or ACTIVE otherwise.
func ResolveImportStatuses(sets []PolicySet, storedStatuses map[string]string) {
	lowerStatuses := make(map[string]string, len(storedStatuses))
	for id, st := range storedStatuses {
		k := strings.ToLower(id)
		if _, exists := lowerStatuses[k]; !exists {
			lowerStatuses[k] = st
		}
	}
	walk(sets, func(o occurrence) {
		if o.kind != kindSet || o.set.Status != "" {
			return
		}
		if st, ok := lowerStatuses[strings.ToLower(o.id)]; ok && st != "" {
			o.set.Status = st
		} else {
			o.set.Status = statusActive
		}
	})
}

// FindStoredSimplifiedSetIDs returns a [DuplicateElement] error for every
// stored SIMPLIFIED policy set in stored (at any depth) that importing incoming
// would mutate: either directly by matching its policySetId at any depth of
// incoming, indirectly by replacing or promoting one of its strict ancestors
// (whose policySetId appears at top level of incoming), or indirectly by
// promoting one of its strict descendants out of it (whose policySetId appears
// at top level of incoming). IDs are compared case-insensitively, and each
// colliding stored policySetId is reported once.
func FindStoredSimplifiedSetIDs(incoming, stored []PolicySet) []Error {
	simplifiedIDs := map[string]bool{}
	walk(stored, func(o occurrence) {
		if o.kind == kindSet && o.set.Type == typeSimplified {
			simplifiedIDs[strings.ToLower(o.id)] = true
		}
	})
	if len(simplifiedIDs) == 0 {
		return nil
	}
	var errs []Error
	reported := map[string]bool{}
	addErr := func(id string) {
		lower := strings.ToLower(id)
		if reported[lower] {
			return
		}
		reported[lower] = true
		errs = append(errs, Error{
			Code:    DuplicateElement,
			Element: id,
			Record:  -1,
			Text:    "a SIMPLIFIED policy set is changed only through domainPolicies",
		})
	}
	walk(incoming, func(o occurrence) {
		if o.kind == kindSet && simplifiedIDs[strings.ToLower(o.id)] {
			addErr(o.id)
		}
	})
	incomingRootIDs := make(map[string]bool, len(incoming))
	for i := range incoming {
		incomingRootIDs[strings.ToLower(incoming[i].PolicySetID)] = true
	}
	var walkStored func(n *PolicySet, ancestorReplaced bool) bool
	walkStored = func(n *PolicySet, ancestorReplaced bool) bool {
		isRootMatch := incomingRootIDs[strings.ToLower(n.PolicySetID)]
		childAncestorReplaced := ancestorReplaced || isRootMatch
		descendantPromoted := false
		for i := range n.PolicySets {
			if walkStored(&n.PolicySets[i], childAncestorReplaced) {
				descendantPromoted = true
			}
		}
		if n.Type == typeSimplified && (ancestorReplaced || descendantPromoted) {
			addErr(n.PolicySetID)
		}
		return isRootMatch || descendantPromoted
	}
	for i := range stored {
		walkStored(&stored[i], false)
	}
	return errs
}

// ReadPolicySetObject reads the body of POST /access/v1/policySets or POST
// /access/v1/policySets/{id}: a single policy-set JSON object without child
// policies or child policy sets. It returns the policy set or every format
// error it finds, never both.
//
// Member lookup, whitespace normalization, and defaults match [ReadPolicySets],
// except that:
//   - status defaults to ACTIVE when absent or null;
//   - type SIMPLIFIED is refused;
//   - non-empty domain must satisfy [ValidDomain] verbatim;
//   - non-empty policies or policySets arrays are refused without decoding
//     their elements; empty arrays [] are preserved while absent or null leaves
//     the slice nil.
func ReadPolicySetObject(body []byte) (PolicySet, []Error) {
	members, errs := readObject(body)
	if len(errs) > 0 {
		return PolicySet{}, errs
	}
	elem := importIDElement(members, "policySetId")
	e := recordErrors{record: -1, element: elem}
	usedIDs := map[string]bool{}

	var s PolicySet
	s.PolicySetID = readOptionalUUID(members, "policySetId", &e, usedIDs)
	if name, ok := member(members, "name", &e, asString); ok {
		s.Name = normalizeWhitespace(name)
	}
	s.Type = readEnumOrDefault(members, "type", typeDefault, validSetTypes, &e)
	if s.Type == typeSimplified {
		e.add("a SIMPLIFIED policy set is changed only through domainPolicies")
	}
	if domain, ok := member(members, "domain", &e, asString); ok && domain != "" {
		if !ValidDomain(domain) {
			e.add("domain must be 1 to %d bytes of UTF-8 with no control characters or slashes, and not \".\" or \"..\"", MaxDomainBytes)
		} else {
			s.Domain = domain
		}
	}
	s.Component = normalizeStringPtr(pointer(members, "component", &e, asString))
	s.Status = readEnumOrDefault(members, "status", statusActive, validStatuses, &e)
	s.Target = readExprOrDefaultTrue(members, "target", &e)
	s.CombiningAlgorithm = readEnumOrDefault(members, "combiningAlgorithm", denyUnlessPermit, validAlgs, &e)
	s.ExternalID = normalizeStringPtr(pointer(members, "externalId", &e, asString))
	s.Description = normalizeStringPtr(pointer(members, "description", &e, asString))
	s.Deprecated = pointer(members, "deprecated", &e, asBool)

	if iterRaw, ok := members["iterate"]; ok && !isNull(iterRaw) {
		s.Iterate = readIterate(iterRaw, &e)
	}

	childErrAdded := false
	checkEmptyChildArray := func(key string) bool {
		raw, ok := members[key]
		if !ok || isNull(raw) {
			return false
		}
		i := skipJSONSpace(raw, 0)
		if i >= len(raw) || raw[i] != '[' {
			e.add("%s must be a JSON array", key)
			return false
		}
		i = skipJSONSpace(raw, i+1)
		if i < len(raw) && raw[i] == ']' {
			return true
		}
		if !childErrAdded {
			childErrAdded = true
			e.add("policy set must not contain child entities")
		}
		return false
	}
	if checkEmptyChildArray("policies") {
		s.Policies = []Policy{}
	}
	if checkEmptyChildArray("policySets") {
		s.PolicySets = []PolicySet{}
	}

	if len(e.texts) > 0 {
		return PolicySet{}, e.errors()
	}
	return s, nil
}

// PolicySetPatch holds the mutable fields of a policy set updated by PATCH
// /access/v1/policySets/{id} or its lifecycle endpoints. An empty field leaves
// the existing value unchanged.
type PolicySetPatch struct {
	Name               string
	Status             string
	Target             string
	CombiningAlgorithm string
}

// ReadPolicySetPatch reads the body of PATCH /access/v1/policySets/{id}.
// Whole-body errors (invalid UTF-8, invalid JSON, excessive nesting, or a
// non-object body) are anonymous with Record -1. Field-level errors attribute
// targetID as their element.
func ReadPolicySetPatch(body []byte, targetID string) (PolicySetPatch, []Error) {
	members, errs := readObject(body)
	if len(errs) > 0 {
		return PolicySetPatch{}, errs
	}
	e := recordErrors{record: -1, element: targetID}
	var p PolicySetPatch
	if name, ok := member(members, "name", &e, asString); ok {
		if norm := normalizeWhitespace(name); norm != "" {
			p.Name = norm
		}
	}
	if tgt, ok := member(members, "target", &e, asString); ok {
		norm := normalizeWhitespace(tgt)
		if strings.TrimSpace(norm) == "" {
			e.add("target must not be blank")
		} else {
			p.Target = norm
		}
	}
	p.Status = readEnumOrDefault(members, "status", "", validStatuses, &e)
	p.CombiningAlgorithm = readEnumOrDefault(members, "combiningAlgorithm", "", validAlgs, &e)
	if len(e.texts) > 0 {
		return PolicySetPatch{}, e.errors()
	}
	return p, nil
}

// ValidateStatusTransition checks whether target may transition from
// target.Status to newStatus along the lifecycle DRAFT <-> INACTIVE <-> ACTIVE
// <-> ARCHIVED. A same-status transition is valid. Moving from DRAFT to
// INACTIVE additionally requires at least one direct policy in target.Policies
// holding at least one rule.
func ValidateStatusTransition(target *PolicySet, newStatus string) *Error {
	oldRank, okOld := statusRank[target.Status]
	newRank, okNew := statusRank[newStatus]
	if !okOld || !okNew {
		return &Error{
			Code:    FormatInvalid,
			Element: target.PolicySetID,
			Record:  -1,
			Text:    fmt.Sprintf("can't change policy set status from %q to %q", target.Status, newStatus),
		}
	}
	diff := oldRank - newRank
	if diff < 0 {
		diff = -diff
	}
	if diff > 1 {
		return &Error{
			Code:    FormatInvalid,
			Element: target.PolicySetID,
			Record:  -1,
			Text:    fmt.Sprintf("can't change policy set status from %q to %q", target.Status, newStatus),
		}
	}
	if target.Status == statusDraft && newStatus == statusInactive {
		if len(target.Policies) == 0 {
			return &Error{
				Code:    FormatInvalid,
				Element: target.PolicySetID,
				Record:  -1,
				Text:    "can't change policy set status: there are no policies",
			}
		}
		hasRule := false
		for i := range target.Policies {
			if len(target.Policies[i].Rules) > 0 {
				hasRule = true
				break
			}
		}
		if !hasRule {
			return &Error{
				Code:    FormatInvalid,
				Element: target.PolicySetID,
				Record:  -1,
				Text:    "can't change policy set status: policies contain no rules",
			}
		}
	}
	return nil
}

// FindPolicySet returns a deep copy of the policy set with id in sets
// (compared case-insensitively), searching top-level roots before nested
// policy sets.
func FindPolicySet(sets []PolicySet, id string) (PolicySet, bool) {
	for i := range sets {
		if strings.EqualFold(sets[i].PolicySetID, id) {
			return ClonePolicySet(&sets[i]), true
		}
	}
	for i := range sets {
		if nested := findNestedPolicySet(sets[i].PolicySets, id); nested != nil {
			return ClonePolicySet(nested), true
		}
	}
	return PolicySet{}, false
}

func findNestedPolicySet(sets []PolicySet, id string) *PolicySet {
	for i := range sets {
		if strings.EqualFold(sets[i].PolicySetID, id) {
			return &sets[i]
		}
		if nested := findNestedPolicySet(sets[i].PolicySets, id); nested != nil {
			return nested
		}
	}
	return nil
}

// locatePolicySetPath finds targetID inside root (case-insensitively),
// returning the matched node, the index path from root.PolicySets, and whether
// the node or any of its ancestors has type SIMPLIFIED.
func locatePolicySetPath(root *PolicySet, targetID string) (target *PolicySet, path []int, simplified bool, found bool) {
	var walkFind func(n *PolicySet, ancSimplified bool, curPath []int) (*PolicySet, []int, bool, bool)
	walkFind = func(n *PolicySet, ancSimplified bool, curPath []int) (*PolicySet, []int, bool, bool) {
		isSimp := ancSimplified || n.Type == typeSimplified
		if strings.EqualFold(n.PolicySetID, targetID) {
			return n, slices.Clone(curPath), isSimp, true
		}
		for i := range n.PolicySets {
			if t, p, s, ok := walkFind(&n.PolicySets[i], isSimp, append(curPath, i)); ok {
				return t, p, s, true
			}
		}
		return nil, nil, false, false
	}
	return walkFind(root, false, nil)
}

func policySetAtPath(root *PolicySet, path []int) *PolicySet {
	cur := root
	for _, idx := range path {
		cur = &cur.PolicySets[idx]
	}
	return cur
}

// AppendChildPolicySet appends a deep copy of child to the policy set with
// parentID inside root (compared case-insensitively) and returns a deep-cloned
// updated root without mutating root. When parentID or any of its ancestors
// has type SIMPLIFIED, it returns parentSimplified = true and leaves root
// untouched.
func AppendChildPolicySet(root *PolicySet, parentID string, child PolicySet) (updated PolicySet, parentSimplified bool, found bool) {
	_, path, isSimp, ok := locatePolicySetPath(root, parentID)
	if !ok {
		return PolicySet{}, false, false
	}
	if isSimp {
		return PolicySet{}, true, true
	}
	updated = ClonePolicySet(root)
	parent := policySetAtPath(&updated, path)
	parent.PolicySets = append(parent.PolicySets, ClonePolicySet(&child))
	return updated, false, true
}

// ApplyPolicySetPatch applies patch to the policy set with targetID inside
// root (compared case-insensitively) without mutating root. When targetID or
// any of its ancestors has type SIMPLIFIED, it returns isSimplified = true.
// When patch.Status violates [ValidateStatusTransition], it returns
// transitionErr. When patch changes no field on the target, it returns
// changed = false and a deep copy of the unchanged target without cloning root.
func ApplyPolicySetPatch(root *PolicySet, targetID string, patch PolicySetPatch) (
	updatedRoot PolicySet, updatedTarget PolicySet, changed bool, isSimplified bool, transitionErr *Error, found bool) {
	target, path, isSimp, ok := locatePolicySetPath(root, targetID)
	if !ok {
		return PolicySet{}, PolicySet{}, false, false, nil, false
	}
	if isSimp {
		return PolicySet{}, PolicySet{}, false, true, nil, true
	}
	if patch.Status != "" {
		if err := ValidateStatusTransition(target, patch.Status); err != nil {
			return PolicySet{}, PolicySet{}, false, false, err, true
		}
	}
	nameChanged := patch.Name != "" && patch.Name != target.Name
	statusChanged := patch.Status != "" && patch.Status != target.Status
	targetChanged := patch.Target != "" && (target.Target == nil || patch.Target != *target.Target)
	algChanged := patch.CombiningAlgorithm != "" && patch.CombiningAlgorithm != target.CombiningAlgorithm
	if !nameChanged && !statusChanged && !targetChanged && !algChanged {
		return PolicySet{}, ClonePolicySet(target), false, false, nil, true
	}
	updatedRoot = ClonePolicySet(root)
	dst := policySetAtPath(&updatedRoot, path)
	if patch.Name != "" {
		dst.Name = patch.Name
	}
	if patch.Status != "" {
		dst.Status = patch.Status
	}
	if patch.Target != "" {
		t := patch.Target
		dst.Target = &t
	}
	if patch.CombiningAlgorithm != "" {
		dst.CombiningAlgorithm = patch.CombiningAlgorithm
	}
	return updatedRoot, ClonePolicySet(dst), true, false, nil, true
}
