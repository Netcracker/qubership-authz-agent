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
	typeDefault = "DEFAULT"
)

var (
	validSetTypes = []string{typeDefault, typeSimplified}
	validStatuses = []string{"ACTIVE", "INACTIVE", "DRAFT", "ARCHIVED"}
	validAlgs     = []string{"DENY_UNLESS_PERMIT", "PERMIT_UNLESS_DENY", "DENY_OVERRIDES", "PERMIT_OVERRIDES"}
	validRuleType = []string{ruleTypeDefault, ruleTypeFrontend}
	validEffects  = []string{"ALLOW", "DENY", "NOT_APPLICABLE", "USE_FILTER_CONDITION"}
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
		if e.element == "" {
			text = fmt.Sprintf("record %d: %s", e.record, text)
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
// (depth >= 2) whose PolicySetID is in ids removed, together with the excised
// subtrees in document order. It never mutates root and never excises root
// itself. When no nested policy set matches ids, it returns the zero
// PolicySet{} and a nil slice.
func ExcisePolicySets(root *PolicySet, ids map[string]bool) (updated PolicySet, excised []PolicySet) {
	if !hasNestedID(root.PolicySets, ids) {
		return PolicySet{}, nil
	}
	updated = ClonePolicySet(root)
	updated.PolicySets, excised = exciseList(updated.PolicySets, ids)
	return updated, excised
}

func hasNestedID(list []PolicySet, ids map[string]bool) bool {
	for i := range list {
		if ids[list[i].PolicySetID] || hasNestedID(list[i].PolicySets, ids) {
			return true
		}
	}
	return false
}

func exciseList(list []PolicySet, ids map[string]bool) (kept []PolicySet, excised []PolicySet) {
	if list == nil {
		return nil, nil
	}
	kept = make([]PolicySet, 0, len(list))
	for i := range list {
		if ids[list[i].PolicySetID] {
			excised = append(excised, list[i])
			continue
		}
		var subExcised []PolicySet
		list[i].PolicySets, subExcised = exciseList(list[i].PolicySets, ids)
		excised = append(excised, subExcised...)
		kept = append(kept, list[i])
	}
	return kept, excised
}

// CollectSetStatuses returns a map from policySetId to status for every policy
// set in sets at any depth. Where an ID appears more than once, the first
// occurrence in document order wins.
func CollectSetStatuses(sets []PolicySet) map[string]string {
	out := map[string]string{}
	walk(sets, func(o occurrence) {
		if o.kind != kindSet {
			return
		}
		if _, seen := out[o.id]; !seen {
			out[o.id] = o.set.Status
		}
	})
	return out
}

// ResolveImportStatuses fills every empty Status in sets (at any depth) from
// storedStatuses[policySetId] when present and non-empty, or ACTIVE otherwise.
func ResolveImportStatuses(sets []PolicySet, storedStatuses map[string]string) {
	walk(sets, func(o occurrence) {
		if o.kind != kindSet || o.set.Status != "" {
			return
		}
		if st, ok := storedStatuses[o.id]; ok && st != "" {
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
// at top level of incoming). Each colliding stored policySetId is reported
// once.
func FindStoredSimplifiedSetIDs(incoming, stored []PolicySet) []Error {
	simplifiedIDs := map[string]bool{}
	walk(stored, func(o occurrence) {
		if o.kind == kindSet && o.set.Type == typeSimplified {
			simplifiedIDs[o.id] = true
		}
	})
	if len(simplifiedIDs) == 0 {
		return nil
	}
	var errs []Error
	reported := map[string]bool{}
	addErr := func(id string) {
		if reported[id] {
			return
		}
		reported[id] = true
		errs = append(errs, Error{
			Code:    DuplicateElement,
			Element: id,
			Record:  -1,
			Text:    "a SIMPLIFIED policy set is changed only through domainPolicies",
		})
	}
	walk(incoming, func(o occurrence) {
		if o.kind == kindSet && simplifiedIDs[o.id] {
			addErr(o.id)
		}
	})
	incomingRootIDs := make(map[string]bool, len(incoming))
	for i := range incoming {
		incomingRootIDs[incoming[i].PolicySetID] = true
	}
	var walkStored func(n *PolicySet, ancestorReplaced bool) bool
	walkStored = func(n *PolicySet, ancestorReplaced bool) bool {
		isRootMatch := incomingRootIDs[n.PolicySetID]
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
