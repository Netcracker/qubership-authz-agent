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

package policyir

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"

	"authz-agent/internal/jsonvalue"
)

// PredicateTemplate is the text of a filter predicate in one dialect.
// [NewPredicateTemplate] builds it; the zero value is an empty text.
type PredicateTemplate struct {
	text  string
	parts []PredicatePart
}

// PredicatePart is a literal of a predicate template, with each $${ of the
// text as ${, or a placeholder ${name} where Placeholder, its name, is not
// empty.
type PredicatePart struct{ Literal, Placeholder string }

// NewPredicateTemplate reads text.
func NewPredicateTemplate(text string) PredicateTemplate {
	return PredicateTemplate{text: text, parts: PredicateParts(text)}
}

// Text returns the template as written.
func (t PredicateTemplate) Text() string { return t.text }

// Parts returns the parts of the template in order. The caller must not modify
// them.
func (t PredicateTemplate) Parts() []PredicatePart { return t.parts }

// HoldsName reports whether the text holds ${ and a name before the next },
// the ${x} of an escaped $${x} included.
func (t PredicateTemplate) HoldsName() bool { return writtenName.MatchString(t.text) }

var (
	writtenName = regexp.MustCompile(`\$\{[^}]+\}`)
	// placeholderOrEscape matches the escape $${ first, so the ${x} of $${x}
	// is not a placeholder.
	placeholderOrEscape = regexp.MustCompile(`\$\$\{|\$\{([^}]+)\}`)
)

// PredicateParts splits text, a predicate template or the negation of one, as
// [PredicateTemplate.Parts] does.
func PredicateParts(text string) []PredicatePart {
	var out []PredicatePart
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			out = append(out, PredicatePart{Literal: lit.String()})
			lit.Reset()
		}
	}
	for {
		m := placeholderOrEscape.FindStringSubmatchIndex(text)
		if m == nil {
			lit.WriteString(text)
			flush()
			return out
		}
		lit.WriteString(text[:m[0]])
		if m[2] < 0 {
			lit.WriteString("${")
		} else {
			flush()
			out = append(out, PredicatePart{Placeholder: text[m[2]:m[3]]})
		}
		text = text[m[1]:]
	}
}

// Param is a parameter of a customPredicate. [NewParam] builds it.
type Param struct {
	text, placeholder, fault string
	value                    jsonvalue.Value
}

// NewParam reads the JSON value written as text.
func NewParam(text string) (Param, error) {
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(text)); err != nil {
		return Param{}, fmt.Errorf("%s is not JSON: %w", Quote(text), err)
	}
	p := Param{text: b.String()}
	v, err := jsonvalue.Decode(b.Bytes())
	if err != nil {
		p.fault = "is not JSON"
		return p, nil
	}
	switch x := v.(type) {
	case bool:
		p.value = x
	case string:
		word, _, _ := strings.Cut(x, " ")
		switch {
		case word == "":
			p.fault = "has an empty first word, which names no source"
		case word == "resource":
			p.value = word
		case strings.HasPrefix(word, "subject.") || word == "resourceType":
			p.placeholder = word
		}
	case []jsonvalue.Value:
		p.fault = "is a list"
	case *jsonvalue.Object:
		p.fault = "is an object"
	}
	return p, nil
}

// Text returns the JSON value as written, compacted.
func (p Param) Text() string { return p.text }

// Placeholder returns the source that the first word of a string names, or ""
// where the parameter reads none.
func (p Param) Placeholder() string { return p.placeholder }

// Value returns the value the filter answers for a parameter that has neither
// a placeholder nor a fault: a boolean, the text resource, or null.
func (p Param) Value() jsonvalue.Value { return p.value }

// Fault returns why no filter can answer the parameter, as the end of a
// sentence that names it, or "".
func (p Param) Fault() string { return p.fault }

// Key identifies how p is written: two Predicates have equal keys exactly when
// they have the same dialects, texts, and parameters, up to a SHA-256
// collision.
func (p Predicates) Key() Key {
	return Key{sum: sha256.Sum256(appendKey(nil, reflect.ValueOf(p)))}
}
