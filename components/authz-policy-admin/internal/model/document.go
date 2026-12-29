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

// Package model holds the documents authz-policy-admin stores and the
// functions that turn write request bodies into them and back: [ReadPolicies],
// [ReadPIPs], [ReadImportedPIPs], and [ReadPolicySets] read a body, [Build]
// builds the policy sets of a domain from simplified policies, and [Restore]
// gives the simplified policies of a domain from its stored sets.
//
// A document has the keys of the v3 configuration export (ADR-0109 R4). A key
// this release does not know is kept in the Unknown field of the object that
// holds it and written back after the known keys (ADR-0109 R17). The key
// tenantId is known and dropped on reading: the tenant is not part of a
// document.
package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// PolicySet is a stored policy set.
type PolicySet struct {
	PolicySetID        string      `json:"policySetId"`
	Name               string      `json:"name"`
	Type               string      `json:"type"`
	Domain             *string     `json:"domain"`
	Component          *string     `json:"component"`
	Status             string      `json:"status"`
	Target             *string     `json:"target"`
	CombiningAlgorithm string      `json:"combiningAlgorithm"`
	Iterate            *Iterate    `json:"iterate"`
	Policies           []Policy    `json:"policies"`
	PolicySets         []PolicySet `json:"policySets"`
	ExternalID         *string     `json:"externalId"`
	Description        *string     `json:"description"`
	Deprecated         *bool       `json:"deprecated"`

	Unknown map[string]json.RawMessage `json:"-"`
}

// PolicySetDomain returns the domain string of s, or "" when s or s.Domain is
// nil.
func PolicySetDomain(s *PolicySet) string {
	if s == nil {
		return ""
	}
	return derefString(s.Domain)
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Iterate is the iterate object of a policy set.
type Iterate struct {
	Foreach            string `json:"foreach"`
	CombiningAlgorithm string `json:"combiningAlgorithm"`

	Unknown map[string]json.RawMessage `json:"-"`
}

// Policy is a stored policy.
type Policy struct {
	PolicyID           string  `json:"policyId"`
	Name               string  `json:"name"`
	Target             *string `json:"target"`
	CombiningAlgorithm string  `json:"combiningAlgorithm"`
	Rules              []Rule  `json:"rules"`
	Description        *string `json:"description"`
	Deprecated         *bool   `json:"deprecated"`

	Unknown map[string]json.RawMessage `json:"-"`
}

// Rule is a stored rule.
type Rule struct {
	RuleID           string           `json:"ruleId"`
	Name             *string          `json:"name"`
	RuleType         string           `json:"ruleType"`
	Target           *string          `json:"target"`
	Condition        *string          `json:"condition"`
	Effect           string           `json:"effect"`
	RSQLPredicate    *string          `json:"rsqlPredicate"`
	SQLPredicate     *string          `json:"sqlPredicate"`
	MongoDBPredicate *string          `json:"mongodbPredicate"`
	Predicate        *string          `json:"predicate"`
	CustomPredicate  *CustomPredicate `json:"customPredicate"`
	Description      *string          `json:"description"`
	Deprecated       *bool            `json:"deprecated"`

	Unknown map[string]json.RawMessage `json:"-"`
}

// CustomPredicate is the customPredicate object of a rule.
type CustomPredicate struct {
	Predicate string          `json:"predicate"`
	Params    json.RawMessage `json:"params"`

	Unknown map[string]json.RawMessage `json:"-"`
}

// PIP is a stored PIP declaration. A value of any JSON is kept as its bytes,
// so that a number keeps every digit it was written with.
type PIP struct {
	Name              string          `json:"name"`
	PipType           *string         `json:"pipType"`
	Type              *string         `json:"type"`
	Domain            *string         `json:"domain"`
	URL               *string         `json:"url"`
	HTTPMethod        *string         `json:"httpMethod"`
	Header            *string         `json:"header"`
	Claim             *string         `json:"claim"`
	BeanName          *string         `json:"beanName"`
	JSONPath          *string         `json:"jsonPath"`
	ResourceType      *string         `json:"resourceType"`
	Description       *string         `json:"description"`
	Deprecated        *bool           `json:"deprecated"`
	DefaultValue      json.RawMessage `json:"defaultValue"`
	Headers           json.RawMessage `json:"headers"`
	RequestAttributes json.RawMessage `json:"requestAttributes"`
	ProductMapping    json.RawMessage `json:"productMapping"`
	CustomMapping     json.RawMessage `json:"customMapping"`
	Cacheable         json.RawMessage `json:"cacheable"`
	CachePeriod       json.RawMessage `json:"cachePeriod"`
	Query             json.RawMessage `json:"query"`
	Body              json.RawMessage `json:"body"`
	TimeoutSeconds    json.RawMessage `json:"timeoutSeconds"`
	Response          json.RawMessage `json:"response"`

	Unknown map[string]json.RawMessage `json:"-"`
}

// tenantKey is the key that every type with a tenantId in the export knows and
// drops.
const tenantKey = "tenantId"

// MarshalJSON writes the known keys in field order, leaving out a nil pointer,
// slice, or raw value, and then the unknown keys in name order, as compact
// JSON that holds "<", ">", and "&" as they are. json.Marshal escapes these
// characters as \u003c, \u003e, and \u0026; a json.Encoder with
// SetEscapeHTML(false) writes the bytes of MarshalJSON and a newline.
func (s PolicySet) MarshalJSON() ([]byte, error) { return marshalObject(&s, s.Unknown) }

// UnmarshalJSON reads the JSON object data into s. A key fills a field only
// when it equals the field's JSON name, case included. The key tenantId, and a
// key that equals tenantId or a field's JSON name only when case is ignored,
// such as Status, is dropped, because json.Unmarshal into a struct, which the
// agent reads the export with, would read it as that field. Any other key goes
// into Unknown. Of a key written twice the last value counts, and a null value
// leaves its field unset. No field of the earlier value of s is kept.
func (s *PolicySet) UnmarshalJSON(data []byte) error {
	*s = PolicySet{}
	return unmarshalObject(data, s, &s.Unknown, true)
}

// MarshalJSON writes the object as [PolicySet.MarshalJSON] does.
func (it Iterate) MarshalJSON() ([]byte, error) { return marshalObject(&it, it.Unknown) }

// UnmarshalJSON reads data as [PolicySet.UnmarshalJSON] does, except that an
// iterate object has no tenantId, so a tenantId in it, in any case, is an
// unknown key.
func (it *Iterate) UnmarshalJSON(data []byte) error {
	*it = Iterate{}
	return unmarshalObject(data, it, &it.Unknown, false)
}

// MarshalJSON writes the object as [PolicySet.MarshalJSON] does.
func (p Policy) MarshalJSON() ([]byte, error) { return marshalObject(&p, p.Unknown) }

// UnmarshalJSON reads data as [PolicySet.UnmarshalJSON] does.
func (p *Policy) UnmarshalJSON(data []byte) error {
	*p = Policy{}
	return unmarshalObject(data, p, &p.Unknown, true)
}

// MarshalJSON writes the object as [PolicySet.MarshalJSON] does.
func (r Rule) MarshalJSON() ([]byte, error) { return marshalObject(&r, r.Unknown) }

// UnmarshalJSON reads data as [PolicySet.UnmarshalJSON] does.
func (r *Rule) UnmarshalJSON(data []byte) error {
	*r = Rule{}
	return unmarshalObject(data, r, &r.Unknown, true)
}

// MarshalJSON writes the object as [PolicySet.MarshalJSON] does.
func (c CustomPredicate) MarshalJSON() ([]byte, error) { return marshalObject(&c, c.Unknown) }

// UnmarshalJSON reads data as [Iterate.UnmarshalJSON] does.
func (c *CustomPredicate) UnmarshalJSON(data []byte) error {
	*c = CustomPredicate{}
	return unmarshalObject(data, c, &c.Unknown, false)
}

// MarshalJSON writes the object as [PolicySet.MarshalJSON] does.
func (p PIP) MarshalJSON() ([]byte, error) { return marshalObject(&p, p.Unknown) }

// UnmarshalJSON reads data as [PolicySet.UnmarshalJSON] does.
func (p *PIP) UnmarshalJSON(data []byte) error {
	*p = PIP{}
	return unmarshalObject(data, p, &p.Unknown, true)
}

// marshalObject writes the JSON object of the struct v points to: each field
// with a JSON name, in field order, unless it is a nil pointer, slice, or raw
// value, and then each key of unknown in name order, compacted. A key of
// unknown that is also a field name is left out, so that no key is written
// twice.
func marshalObject(v any, unknown map[string]json.RawMessage) ([]byte, error) {
	rv := reflect.ValueOf(v).Elem()
	rt := rv.Type()
	var buf bytes.Buffer
	buf.WriteByte('{')
	known := map[string]bool{}
	write := func(name string, value []byte) {
		if buf.Len() > 1 {
			buf.WriteByte(',')
		}
		key, _ := encode(name)
		buf.Write(key)
		buf.WriteByte(':')
		buf.Write(value)
	}
	for i := range rt.NumField() {
		name := jsonName(rt.Field(i))
		if name == "" {
			continue
		}
		known[name] = true
		f := rv.Field(i)
		if (f.Kind() == reflect.Pointer || f.Kind() == reflect.Slice) && f.IsNil() {
			continue
		}
		value, err := encode(f.Interface())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		write(name, value)
	}
	for _, name := range slices.Sorted(maps.Keys(unknown)) {
		if known[name] {
			continue
		}
		var value bytes.Buffer
		if err := json.Compact(&value, unknown[name]); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		write(name, value.Bytes())
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// unmarshalObject reads the JSON object data into the struct v points to. A
// key fills a field only when it equals the field's JSON name. A key that
// equals a field's JSON name only when case is ignored, as json.Unmarshal
// ignores it, is dropped, since json.Unmarshal into a struct would read it as
// that field; with dropTenant, so is tenantId in any case. Any other key goes
// into unknown. Of a key written twice the last value counts, and a null value
// leaves its field as it is.
func unmarshalObject(data []byte, v any, unknown *map[string]json.RawMessage, dropTenant bool) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	if members == nil {
		return fmt.Errorf("not a JSON object")
	}
	rv := reflect.ValueOf(v).Elem()
	rt := rv.Type()
	var known []string
	if dropTenant {
		known = append(known, tenantKey)
	}
	for i := range rt.NumField() {
		name := jsonName(rt.Field(i))
		if name == "" {
			continue
		}
		known = append(known, name)
		raw, ok := members[name]
		if !ok || isNull(raw) {
			continue
		}
		if err := json.Unmarshal(raw, rv.Field(i).Addr().Interface()); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	for key := range members {
		if slices.ContainsFunc(known, func(name string) bool { return strings.EqualFold(key, name) }) {
			delete(members, key)
		}
	}
	if len(members) > 0 {
		*unknown = members
	}
	return nil
}

// encode returns the JSON encoding of v as json.Marshal does, except that it
// writes "<", ">", and "&" as they are, so that a condition such as x < 5
// stays readable in the output of MarshalJSON.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// jsonName returns the JSON name of field, or "" for a field without one.
func jsonName(field reflect.StructField) string {
	name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	if name == "-" {
		return ""
	}
	return name
}

func isNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

// CarryUnknown copies the unknown keys of the stored objects to the objects of
// next that replace them (ADR-0109 R17): a policy set, a policy, or a rule of
// next gets the unknown keys of a stored object of its kind with the same ID
// (matched case-insensitively), at any depth, and the iterate or
// customPredicate object in it gets those of the same object in that stored
// one. A key next already holds keeps its value. An object of next without a
// stored match gets none.
//
// Each stored occurrence is consumed at most once, so repeated incoming IDs
// cannot amplify stored unknown bytes. When either side holds more than one
// occurrence of an ID, matches are assigned across all next occurrences in
// four priority passes using document order:
//  1. same ancestor IDs and same normalized known fields;
//  2. same ancestor IDs;
//  3. same normalized known fields;
//  4. first unused stored occurrence with the same kind and ID.
func CarryUnknown(stored, next []PolicySet) {
	CarryUnknownWithExcised(stored, nil, next)
}

// CarryUnknownWithExcised behaves like [CarryUnknown] and also considers each
// excised nested subtree in excised with its original enclosing ancestor
// policySetIds preserved during ancestor-path matching.
func CarryUnknownWithExcised(stored []PolicySet, excised []ExcisedPolicySet, next []PolicySet) {
	type storedCandidate struct {
		occ    occurrence
		key    occurrenceKey
		ancKey string
		ownKey string
		used   bool
	}
	type nextItem struct {
		occ     occurrence
		key     occurrenceKey
		ancKey  string
		ownKey  string
		matched bool
	}
	type queue struct {
		items []int
		head  int
	}
	popUnused := func(q *queue, cands []storedCandidate) int {
		if q == nil {
			return -1
		}
		for q.head < len(q.items) {
			idx := q.items[q.head]
			q.head++
			if !cands[idx].used {
				cands[idx].used = true
				return idx
			}
		}
		return -1
	}

	var cands []storedCandidate
	byID := map[occurrenceKey]*queue{}
	addStored := func(o occurrence) {
		k := occurrenceKey{o.kind, strings.ToLower(o.id)}
		idx := len(cands)
		cands = append(cands, storedCandidate{occ: o, key: k})
		q := byID[k]
		if q == nil {
			q = &queue{}
			byID[k] = q
		}
		q.items = append(q.items, idx)
	}
	walk(stored, addStored)
	for i := range excised {
		walkWithPrefix([]PolicySet{excised[i].Set}, excised[i].Ancestors, addStored)
	}
	if len(cands) == 0 {
		return
	}

	var nextItems []nextItem
	nextCount := map[occurrenceKey]int{}
	walk(next, func(o occurrence) {
		k := occurrenceKey{o.kind, strings.ToLower(o.id)}
		if byID[k] == nil {
			return
		}
		nextItems = append(nextItems, nextItem{occ: o, key: k})
		nextCount[k]++
	})
	if len(nextItems) == 0 {
		return
	}

	// Fast path for unique 1-to-1 IDs; collect ambiguous keys for 4-pass matching.
	var ambigNext []int
	ambigKeys := map[occurrenceKey]bool{}
	for i := range nextItems {
		k := nextItems[i].key
		q := byID[k]
		if len(q.items) == 1 && nextCount[k] == 1 {
			idx := q.items[0]
			cands[idx].used = true
			nextItems[i].matched = true
			copyOccurrenceUnknown(nextItems[i].occ, cands[idx].occ)
			continue
		}
		ambigNext = append(ambigNext, i)
		ambigKeys[k] = true
	}
	if len(ambigNext) == 0 {
		return
	}

	type ancOwnKey struct {
		kind elementKind
		id   string
		anc  string
		own  string
	}
	type ancOnlyKey struct {
		kind elementKind
		id   string
		anc  string
	}
	type ownOnlyKey struct {
		kind elementKind
		id   string
		own  string
	}
	byAncOwn := map[ancOwnKey]*queue{}
	byAnc := map[ancOnlyKey]*queue{}
	byOwn := map[ownOnlyKey]*queue{}
	push := func(q *queue, idx int) *queue {
		if q == nil {
			q = &queue{}
		}
		q.items = append(q.items, idx)
		return q
	}

	for k := range ambigKeys {
		for _, idx := range byID[k].items {
			c := &cands[idx]
			c.ancKey = ancestorsKey(c.occ.ancestors)
			c.ownKey = string(c.occ.own())
			k1 := ancOwnKey{k.kind, k.id, c.ancKey, c.ownKey}
			byAncOwn[k1] = push(byAncOwn[k1], idx)
			k2 := ancOnlyKey{k.kind, k.id, c.ancKey}
			byAnc[k2] = push(byAnc[k2], idx)
			k3 := ownOnlyKey{k.kind, k.id, c.ownKey}
			byOwn[k3] = push(byOwn[k3], idx)
		}
	}
	for _, ni := range ambigNext {
		it := &nextItems[ni]
		it.ancKey = ancestorsKey(it.occ.ancestors)
		it.ownKey = string(it.occ.own())
	}

	// Pass 1: exact ancestors + exact normalized own fields.
	for _, ni := range ambigNext {
		it := &nextItems[ni]
		if it.matched {
			continue
		}
		k := ancOwnKey{it.key.kind, it.key.id, it.ancKey, it.ownKey}
		if idx := popUnused(byAncOwn[k], cands); idx >= 0 {
			it.matched = true
			copyOccurrenceUnknown(it.occ, cands[idx].occ)
		}
	}
	// Pass 2: exact ancestors only.
	for _, ni := range ambigNext {
		it := &nextItems[ni]
		if it.matched {
			continue
		}
		k := ancOnlyKey{it.key.kind, it.key.id, it.ancKey}
		if idx := popUnused(byAnc[k], cands); idx >= 0 {
			it.matched = true
			copyOccurrenceUnknown(it.occ, cands[idx].occ)
		}
	}
	// Pass 3: exact normalized own fields only.
	for _, ni := range ambigNext {
		it := &nextItems[ni]
		if it.matched {
			continue
		}
		k := ownOnlyKey{it.key.kind, it.key.id, it.ownKey}
		if idx := popUnused(byOwn[k], cands); idx >= 0 {
			it.matched = true
			copyOccurrenceUnknown(it.occ, cands[idx].occ)
		}
	}
	// Pass 4: (kind, lowerID) fallback.
	for _, ni := range ambigNext {
		it := &nextItems[ni]
		if it.matched {
			continue
		}
		if idx := popUnused(byID[it.key], cands); idx >= 0 {
			it.matched = true
			copyOccurrenceUnknown(it.occ, cands[idx].occ)
		}
	}
}

func copyOccurrenceUnknown(dst, src occurrence) {
	switch dst.kind {
	case kindSet:
		s, from := dst.set, src.set
		s.Unknown = merged(s.Unknown, from.Unknown)
		if s.Iterate != nil && from.Iterate != nil {
			s.Iterate.Unknown = merged(s.Iterate.Unknown, from.Iterate.Unknown)
		}
	case kindPolicy:
		dst.policy.Unknown = merged(dst.policy.Unknown, src.policy.Unknown)
	case kindRule:
		r, from := dst.rule, src.rule
		r.Unknown = merged(r.Unknown, from.Unknown)
		if r.CustomPredicate != nil && from.CustomPredicate != nil {
			r.CustomPredicate.Unknown = merged(r.CustomPredicate.Unknown, from.CustomPredicate.Unknown)
		}
	}
}

func ancestorsKey(anc []string) string {
	if len(anc) == 0 {
		return ""
	}
	var b strings.Builder
	for _, a := range anc {
		low := strings.ToLower(a)
		b.WriteString(strconv.Itoa(len(low)))
		b.WriteByte(':')
		b.WriteString(low)
		b.WriteByte(';')
	}
	return b.String()
}

// elementKind is the kind of an element of a policy set: a policy set, a
// policy, or a rule.
type elementKind int

const (
	kindSet elementKind = iota
	kindPolicy
	kindRule
)

func (k elementKind) String() string {
	return [...]string{"policy set", "policy", "rule"}[k]
}

type occurrenceKey struct {
	kind elementKind
	id   string
}

// occurrence is one policy set, policy, or rule in a list of policy sets.
type occurrence struct {
	kind elementKind
	id   string
	// ancestors holds the IDs of the policy sets and the policy that contain
	// the element, outermost first.
	ancestors []string
	// root is the ID of the top-level policy set that contains the element.
	root   string
	set    *PolicySet
	policy *Policy
	rule   *Rule
}

// own returns the canonical JSON of the known members of the element, without
// its unknown keys and without the objects nested in it.
func (o occurrence) own() []byte {
	return o.ownWithStatus(true)
}

// ownWithoutStatus returns the canonical JSON of the known members of the
// element, without its unknown keys, nested objects, or PolicySet.Status.
func (o occurrence) ownWithoutStatus() []byte {
	return o.ownWithStatus(false)
}

func (o occurrence) ownWithStatus(includeStatus bool) []byte {
	var v any
	switch o.kind {
	case kindSet:
		s := *o.set
		s.PolicySetID = strings.ToLower(s.PolicySetID)
		s.Unknown, s.Policies, s.PolicySets = nil, nil, nil
		if !includeStatus {
			s.Status = ""
		}
		if s.Iterate != nil {
			it := *s.Iterate
			it.Unknown = nil
			s.Iterate = &it
		}
		v = s
	case kindPolicy:
		p := *o.policy
		p.PolicyID = strings.ToLower(p.PolicyID)
		p.Unknown, p.Rules = nil, nil
		v = p
	case kindRule:
		r := *o.rule
		r.RuleID = strings.ToLower(r.RuleID)
		r.Unknown = nil
		if r.CustomPredicate != nil {
			c := *r.CustomPredicate
			c.Unknown = nil
			r.CustomPredicate = &c
		}
		v = r
	}
	raw, err := encode(v)
	if err != nil {
		return nil
	}
	c, err := Canonical(raw)
	if err != nil {
		return nil
	}
	return c
}

// walk calls visit for each policy set, policy, and rule of sets, in document
// order, a container before what it contains. The pointers of the occurrence
// point into sets.
func walk(sets []PolicySet, visit func(occurrence)) {
	walkWithPrefix(sets, nil, visit)
}

func walkWithPrefix(sets []PolicySet, prefix []string, visit func(occurrence)) {
	type item struct {
		set       *PolicySet
		ancestors []string
		root      string
	}
	var stack []item
	for i := len(sets) - 1; i >= 0; i-- {
		rootID := sets[i].PolicySetID
		if len(prefix) > 0 {
			rootID = prefix[0]
		}
		stack = append(stack, item{&sets[i], prefix, rootID})
	}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		s := it.set
		visit(occurrence{kind: kindSet, id: s.PolicySetID, ancestors: it.ancestors, root: it.root, set: s})
		inside := append(slices.Clip(it.ancestors), s.PolicySetID)
		for j := range s.Policies {
			p := &s.Policies[j]
			visit(occurrence{kind: kindPolicy, id: p.PolicyID, ancestors: inside, root: it.root, policy: p})
			inPolicy := append(slices.Clip(inside), p.PolicyID)
			for k := range p.Rules {
				visit(occurrence{kind: kindRule, id: p.Rules[k].RuleID, ancestors: inPolicy, root: it.root,
					rule: &p.Rules[k]})
			}
		}
		for j := len(s.PolicySets) - 1; j >= 0; j-- {
			stack = append(stack, item{&s.PolicySets[j], inside, it.root})
		}
	}
}

// Canonical returns raw, a JSON text, in one form for every text of the same
// value: object members sorted by name, no white space outside strings,
// strings as encoding/json writes them without HTML escapes, and numbers as
// [NumericText] writes them. Two values that the database stores as the same
// jsonb value have the same canonical form.
func Canonical(raw []byte) ([]byte, error) {
	out, _, _, err := CanonicalBounded(raw, 0)
	return out, err
}

// CanonicalBounded canonicalizes raw like [Canonical] without materializing
// intermediate []any slices. When maxBytes is positive and the canonical
// output exceeds maxBytes, it stops buffering output bytes, sets exceeded to
// true, and continues counting the exact canonical byte length into
// totalBytes. When maxBytes is negative, it buffers no output bytes, sets
// exceeded to true, and counts the exact canonical byte length without
// buffering output or expanding numbers. When maxBytes is zero, buffering is
// unbounded.
func CanonicalBounded(raw []byte, maxBytes int64) (out []byte, totalBytes int64, exceeded bool, err error) {
	out, totalBytes, _, exceeded, err = CanonicalBoundedDual(raw, maxBytes, 0)
	return out, totalBytes, exceeded, err
}

// CanonicalBoundedMeasured canonicalizes raw like [Canonical] while bounding
// buffered output by maxMeasBytes, the exact [MeasurementBytes] length of the
// canonicalized JSON document. When maxMeasBytes is positive and measBytes
// exceeds maxMeasBytes, it stops buffering output bytes, sets exceeded to true,
// and continues counting exact canonical totalBytes and measBytes without
// buffering canonical output or expanding numbers. When maxMeasBytes is
// negative, it buffers nothing and counts only; when zero, buffering is
// unbounded.
func CanonicalBoundedMeasured(raw []byte, maxMeasBytes int64) (out []byte, totalBytes, measBytes int64, exceeded bool, err error) {
	return CanonicalBoundedDual(raw, 0, maxMeasBytes)
}

// CanonicalBoundedDual canonicalizes raw like [Canonical] while independently
// bounding buffered output by maxEncBytes (Go-encoded canonical length) and
// maxMeasBytes (exact [MeasurementBytes] length). A positive limit bounds that
// dimension, zero leaves it unbounded, and a negative value buffers nothing
// and counts both dimensions without buffering canonical output or expanding
// numbers.
func CanonicalBoundedDual(raw []byte, maxEncBytes, maxMeasBytes int64) (out []byte, totalBytes, measBytes int64, exceeded bool, err error) {
	if !json.Valid(raw) {
		return nil, 0, 0, false, fmt.Errorf("invalid JSON")
	}
	w := boundedWriter{
		maxBytes:     maxEncBytes,
		maxMeasBytes: maxMeasBytes,
		exceeded:     maxEncBytes < 0 || maxMeasBytes < 0,
	}
	if err := canonicalizeValue(raw, &w); err != nil {
		return nil, 0, 0, false, err
	}
	if w.exceeded {
		return nil, w.total, w.measTotal, true, nil
	}
	return w.buf.Bytes(), w.total, w.measTotal, false, nil
}

// CanonicalEquals reports whether the canonical JSON form of raw equals target
// byte-for-byte without buffering the canonical output.
func CanonicalEquals(raw, target []byte) (bool, error) {
	if !json.Valid(raw) {
		return false, fmt.Errorf("invalid JSON")
	}
	w := matchWriter{target: target, matched: true}
	if err := canonicalizeValue(raw, &w); err != nil {
		return false, err
	}
	return w.matched && w.pos == len(target), nil
}

type canonicalWriter interface {
	writeByte(b byte)
	writeEncodedString(enc []byte, measLen int64)
	writeString(s string)
	writeNumber(numText string, measLen int64)
	canSkipNumber(encodedLen, measLen int) bool
	addSkippedNumber(encodedLen, measLen int)
}

type boundedWriter struct {
	buf          bytes.Buffer
	maxBytes     int64
	maxMeasBytes int64
	total        int64
	measTotal    int64
	exceeded     bool
}

func (w *boundedWriter) limitExceeded() bool {
	return (w.maxBytes > 0 && w.total > w.maxBytes) ||
		(w.maxMeasBytes > 0 && w.measTotal > w.maxMeasBytes)
}

func (w *boundedWriter) markExceeded() {
	if !w.exceeded {
		w.exceeded = true
		w.buf.Reset()
	}
}

func (w *boundedWriter) writeByte(b byte) {
	w.total++
	w.measTotal++
	if w.limitExceeded() {
		w.markExceeded()
		return
	}
	if !w.exceeded {
		w.buf.WriteByte(b)
	}
}

func (w *boundedWriter) writeEncodedString(enc []byte, measLen int64) {
	w.total += int64(len(enc))
	w.measTotal += measLen
	if w.limitExceeded() {
		w.markExceeded()
		return
	}
	if !w.exceeded {
		w.buf.Write(enc)
	}
}

func (w *boundedWriter) writeString(s string) {
	w.total += int64(len(s))
	w.measTotal += int64(len(s))
	if w.limitExceeded() {
		w.markExceeded()
		return
	}
	if !w.exceeded {
		w.buf.WriteString(s)
	}
}

func (w *boundedWriter) writeNumber(numText string, measLen int64) {
	w.total += int64(len(numText))
	w.measTotal += measLen
	if w.limitExceeded() {
		w.markExceeded()
		return
	}
	if !w.exceeded {
		w.buf.WriteString(numText)
	}
}

func (w *boundedWriter) canSkipNumber(encodedLen, measLen int) bool {
	return w.exceeded ||
		(w.maxBytes > 0 && w.total+int64(encodedLen) > w.maxBytes) ||
		(w.maxMeasBytes > 0 && w.measTotal+int64(measLen) > w.maxMeasBytes)
}

func (w *boundedWriter) addSkippedNumber(encodedLen, measLen int) {
	w.total += int64(encodedLen)
	w.measTotal += int64(measLen)
	w.markExceeded()
}

type matchWriter struct {
	target  []byte
	pos     int
	matched bool
}

func (w *matchWriter) writeByte(b byte) {
	if !w.matched {
		return
	}
	if w.pos >= len(w.target) || w.target[w.pos] != b {
		w.matched = false
		return
	}
	w.pos++
}

func (w *matchWriter) writeEncodedString(p []byte, _ int64) {
	if !w.matched {
		return
	}
	if w.pos+len(p) > len(w.target) || !bytes.Equal(w.target[w.pos:w.pos+len(p)], p) {
		w.matched = false
		return
	}
	w.pos += len(p)
}

func (w *matchWriter) writeString(s string) {
	if !w.matched {
		return
	}
	if w.pos+len(s) > len(w.target) || string(w.target[w.pos:w.pos+len(s)]) != s {
		w.matched = false
		return
	}
	w.pos += len(s)
}

func (w *matchWriter) writeNumber(s string, _ int64) {
	w.writeString(s)
}

func (w *matchWriter) canSkipNumber(int, int) bool {
	return !w.matched
}

func (w *matchWriter) addSkippedNumber(int, int) {}

type jsonMemberSpan struct {
	key      string
	valStart int
	valEnd   int
}

// scanJSONObjectMembers scans the top-level members of a valid JSON object raw
// as zero-copy value byte spans. Duplicate keys keep their last value, matching
// encoding/json.
func scanJSONObjectMembers(raw []byte) ([]jsonMemberSpan, bool) {
	i := skipJSONSpace(raw, 0)
	if i >= len(raw) || raw[i] != '{' {
		return nil, false
	}
	i = skipJSONSpace(raw, i+1)
	if i < len(raw) && raw[i] == '}' {
		return nil, true
	}
	var spans []jsonMemberSpan
	var dupIdx map[string]int
	for i < len(raw) {
		keyStart := i
		keyEnd := skipJSONString(raw, keyStart)
		var key string
		if json.Unmarshal(raw[keyStart:keyEnd], &key) != nil {
			return nil, false
		}
		i = skipJSONSpace(raw, keyEnd)
		if i >= len(raw) || raw[i] != ':' {
			return nil, false
		}
		valStart := skipJSONSpace(raw, i+1)
		valEnd := skipJSONValue(raw, valStart)
		if dupIdx == nil {
			if len(spans) >= 8 {
				dupIdx = make(map[string]int, len(spans)+1)
				for idx, sp := range spans {
					dupIdx[sp.key] = idx
				}
			} else {
				found := false
				for idx := range spans {
					if spans[idx].key == key {
						spans[idx].valStart = valStart
						spans[idx].valEnd = valEnd
						found = true
						break
					}
				}
				if !found {
					spans = append(spans, jsonMemberSpan{key: key, valStart: valStart, valEnd: valEnd})
				}
			}
		}
		if dupIdx != nil {
			if idx, ok := dupIdx[key]; ok {
				spans[idx].valStart = valStart
				spans[idx].valEnd = valEnd
			} else {
				dupIdx[key] = len(spans)
				spans = append(spans, jsonMemberSpan{key: key, valStart: valStart, valEnd: valEnd})
			}
		}
		i = skipJSONSpace(raw, valEnd)
		if i < len(raw) && raw[i] == ',' {
			i = skipJSONSpace(raw, i+1)
			continue
		}
		if i < len(raw) && raw[i] == '}' {
			return spans, true
		}
		return nil, false
	}
	return nil, false
}

func canonicalizeValue(raw []byte, w canonicalWriter) error {
	start := skipJSONSpace(raw, 0)
	if start >= len(raw) {
		return fmt.Errorf("unexpected end of JSON input")
	}
	end := skipJSONValue(raw, start)
	val := raw[start:end]
	switch val[0] {
	case '{':
		spans, ok := scanJSONObjectMembers(val)
		if !ok {
			return fmt.Errorf("invalid JSON object")
		}
		slices.SortFunc(spans, func(a, b jsonMemberSpan) int { return strings.Compare(a.key, b.key) })
		w.writeByte('{')
		for idx, sp := range spans {
			if idx > 0 {
				w.writeByte(',')
			}
			keyBytes, err := encode(sp.key)
			if err != nil {
				return err
			}
			w.writeEncodedString(keyBytes, measurementStringLen(sp.key))
			w.writeByte(':')
			if err := canonicalizeValue(val[sp.valStart:sp.valEnd], w); err != nil {
				return err
			}
		}
		w.writeByte('}')
		return nil
	case '[':
		w.writeByte('[')
		first := true
		var walkErr error
		isArray, _ := scanJSONArrayElements(val, func(elem []byte) bool {
			if !first {
				w.writeByte(',')
			}
			first = false
			if err := canonicalizeValue(elem, w); err != nil {
				walkErr = err
				return false
			}
			return true
		})
		if walkErr != nil {
			return walkErr
		}
		if !isArray {
			return fmt.Errorf("invalid JSON array")
		}
		w.writeByte(']')
		return nil
	case '"':
		var s string
		if err := json.Unmarshal(val, &s); err != nil {
			return err
		}
		enc, err := encode(s)
		if err != nil {
			return err
		}
		w.writeEncodedString(enc, measurementStringLen(s))
		return nil
	case 't':
		w.writeString("true")
		return nil
	case 'f':
		w.writeString("false")
		return nil
	case 'n':
		w.writeString("null")
		return nil
	default:
		numStr := string(val)
		if n, mLen, ok := numericAndMeasurementLengths(numStr); ok {
			if w.canSkipNumber(n, mLen) {
				w.addSkippedNumber(n, mLen)
				return nil
			}
			w.writeNumber(NumericText(numStr), int64(mLen))
			return nil
		}
		w.writeString(numStr)
		return nil
	}
}

// MeasurementForm encodes raw, a JSON text, in the RFC 8259 measurement form
// defined by ADR-0112: compact UTF-8 JSON with object keys sorted in UTF-8
// byte order, minimal string escaping (two-character escapes for ", \, \b, \f,
// \n, \r, \t; lowercase \u00xx for other U+0000..U+001F; raw UTF-8 for all
// other scalar values, including U+2028 and U+2029), and plain decimal numbers
// without exponents, trailing fractional zeros, or a trailing decimal point,
// with 0 for zero.
func MeasurementForm(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.Grow(len(raw))
	writeMeasurementValue(&buf, v)
	return buf.Bytes(), nil
}

// MeasurementBytes returns the UTF-8 byte length of [MeasurementForm](raw).
func MeasurementBytes(raw []byte) (int64, error) {
	b, err := MeasurementForm(raw)
	if err != nil {
		return 0, err
	}
	return int64(len(b)), nil
}

func writeMeasurementValue(buf *bytes.Buffer, v any) {
	switch val := v.(type) {
	case map[string]any:
		buf.WriteByte('{')
		for i, k := range slices.Sorted(maps.Keys(val)) {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeMeasurementString(buf, k)
			buf.WriteByte(':')
			writeMeasurementValue(buf, val[k])
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeMeasurementValue(buf, elem)
		}
		buf.WriteByte(']')
	case string:
		writeMeasurementString(buf, val)
	case json.Number:
		buf.WriteString(MeasurementNumber(string(val)))
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case nil:
		buf.WriteString("null")
	}
}

func writeMeasurementString(buf *bytes.Buffer, s string) {
	const hex = "0123456789abcdef"
	buf.WriteByte('"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			continue
		}
		if start < i {
			buf.WriteString(s[start:i])
		}
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			buf.WriteString(`\u00`)
			buf.WriteByte(hex[c>>4])
			buf.WriteByte(hex[c&0x0f])
		}
		start = i + 1
	}
	if start < len(s) {
		buf.WriteString(s[start:])
	}
	buf.WriteByte('"')
}

// CarryUnknownPIPs copies the unknown keys of each stored PIP declaration to
// the declaration of next with the same name, as [CarryUnknown] does.
func CarryUnknownPIPs(stored, next []PIP) {
	byName := map[string]*PIP{}
	for i := range stored {
		byName[stored[i].Name] = &stored[i]
	}
	for i := range next {
		if old := byName[next[i].Name]; old != nil {
			next[i].Unknown = merged(next[i].Unknown, old.Unknown)
		}
	}
}

// merged returns own with every key of carried that own does not hold. It
// returns a new map, so that the result shares no map with the stored object.
func merged(own, carried map[string]json.RawMessage) map[string]json.RawMessage {
	if len(carried) == 0 {
		return own
	}
	out := maps.Clone(carried)
	maps.Copy(out, own)
	return out
}
