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
// functions that turn the bodies of the simplified write routes into them and
// back: [ReadPolicies] and [ReadPIPs] read a body, [Build] builds the policy
// sets of a domain from simplified policies, and [Restore] gives the
// simplified policies of a domain from its stored sets.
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
// next gets the unknown keys of the stored object with the same ID, at any
// depth, and the iterate or customPredicate object in it gets those of the
// same object in that stored one. A key next already holds keeps its value. An
// object of next without a stored match gets none.
func CarryUnknown(stored, next []PolicySet) {
	sets := map[string]*PolicySet{}
	policies := map[string]*Policy{}
	rules := map[string]*Rule{}
	var index func(list []PolicySet)
	index = func(list []PolicySet) {
		for i := range list {
			s := &list[i]
			sets[s.PolicySetID] = s
			for j := range s.Policies {
				p := &s.Policies[j]
				policies[p.PolicyID] = p
				for k := range p.Rules {
					rules[p.Rules[k].RuleID] = &p.Rules[k]
				}
			}
			index(s.PolicySets)
		}
	}
	index(stored)
	var carry func(list []PolicySet)
	carry = func(list []PolicySet) {
		for i := range list {
			s := &list[i]
			if old := sets[s.PolicySetID]; old != nil {
				s.Unknown = merged(s.Unknown, old.Unknown)
				if s.Iterate != nil && old.Iterate != nil {
					s.Iterate.Unknown = merged(s.Iterate.Unknown, old.Iterate.Unknown)
				}
			}
			for j := range s.Policies {
				p := &s.Policies[j]
				if old := policies[p.PolicyID]; old != nil {
					p.Unknown = merged(p.Unknown, old.Unknown)
				}
				for k := range p.Rules {
					r := &p.Rules[k]
					old := rules[r.RuleID]
					if old == nil {
						continue
					}
					r.Unknown = merged(r.Unknown, old.Unknown)
					if r.CustomPredicate != nil && old.CustomPredicate != nil {
						r.CustomPredicate.Unknown = merged(r.CustomPredicate.Unknown, old.CustomPredicate.Unknown)
					}
				}
			}
			carry(s.PolicySets)
		}
	}
	carry(next)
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
