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
	"strings"
)

// PolicySet is a stored policy set.
type PolicySet struct {
	PolicySetID        string      `json:"policySetId"`
	Name               string      `json:"name"`
	Type               string      `json:"type"`
	Domain             string      `json:"domain"`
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
// next gets the unknown keys of a stored object of its kind with the same ID,
// at any depth, and the iterate or customPredicate object in it gets those of
// the same object in that stored one. A key next already holds keeps its
// value. An object of next without a stored match gets none.
//
// stored may hold one ID more than once. Of the stored objects with the ID,
// the object of next takes the first, in the order of stored and then of each
// document, that has the same IDs of the policy sets and the policy above it;
// failing that, the first whose known members, without the objects nested in
// it, have the same values; failing that, the first.
func CarryUnknown(stored, next []PolicySet) {
	occurrences := map[occurrenceKey][]occurrence{}
	walk(stored, func(o occurrence) {
		k := occurrenceKey{o.kind, o.id}
		occurrences[k] = append(occurrences[k], o)
	})
	walk(next, func(o occurrence) {
		old := pick(occurrences[occurrenceKey{o.kind, o.id}], o)
		if old == nil {
			return
		}
		switch o.kind {
		case kindSet:
			s, from := o.set, old.set
			s.Unknown = merged(s.Unknown, from.Unknown)
			if s.Iterate != nil && from.Iterate != nil {
				s.Iterate.Unknown = merged(s.Iterate.Unknown, from.Iterate.Unknown)
			}
		case kindPolicy:
			o.policy.Unknown = merged(o.policy.Unknown, old.policy.Unknown)
		case kindRule:
			r, from := o.rule, old.rule
			r.Unknown = merged(r.Unknown, from.Unknown)
			if r.CustomPredicate != nil && from.CustomPredicate != nil {
				r.CustomPredicate.Unknown = merged(r.CustomPredicate.Unknown, from.CustomPredicate.Unknown)
			}
		}
	})
}

// pick returns the stored occurrence that o takes its unknown keys from, as
// [CarryUnknown] chooses it, or nil when candidates is empty.
func pick(candidates []occurrence, o occurrence) *occurrence {
	switch len(candidates) {
	case 0:
		return nil
	case 1:
		return &candidates[0]
	}
	for i := range candidates {
		if slices.Equal(candidates[i].ancestors, o.ancestors) {
			return &candidates[i]
		}
	}
	own := o.own()
	for i := range candidates {
		if bytes.Equal(candidates[i].own(), own) {
			return &candidates[i]
		}
	}
	return &candidates[0]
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
		p.Unknown, p.Rules = nil, nil
		v = p
	case kindRule:
		r := *o.rule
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
	type item struct {
		set       *PolicySet
		ancestors []string
		root      string
	}
	var stack []item
	for i := len(sets) - 1; i >= 0; i-- {
		stack = append(stack, item{&sets[i], nil, sets[i].PolicySetID})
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
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	out, err := encode(v)
	if err != nil {
		return nil, err
	}
	return NumericNumbers(out), nil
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
