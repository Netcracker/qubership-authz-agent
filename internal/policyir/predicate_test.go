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
	"slices"
	"testing"

	"authz-agent/internal/jsonvalue"
)

func TestAPredicateTemplateIsReadIntoLiteralsAndPlaceholders(t *testing.T) {
	lit := func(s string) PredicatePart { return PredicatePart{Literal: s} }
	name := func(s string) PredicatePart { return PredicatePart{Placeholder: s} }
	for _, tc := range []struct {
		text      string
		parts     []PredicatePart
		holdsName bool
	}{
		{"", nil, false},
		{"a==1", []PredicatePart{lit("a==1")}, false},
		{"${subject.id}", []PredicatePart{name("subject.id")}, true},
		{"a==${x};b==${y}.", []PredicatePart{lit("a=="), name("x"), lit(";b=="), name("y"), lit(".")}, true},
		{"${x}${y}", []PredicatePart{name("x"), name("y")}, true},
		{"a==$${x};b==${y}", []PredicatePart{lit("a==${x};b=="), name("y")}, true},
		{"${}", []PredicatePart{lit("${}")}, false},
		{"a==${x", []PredicatePart{lit("a==${x")}, false},
	} {
		p := NewPredicateTemplate(tc.text)
		if !slices.Equal(p.Parts(), tc.parts) {
			t.Errorf("parts of %q = %q, want %q", tc.text, p.Parts(), tc.parts)
		}
		if p.Text() != tc.text || p.HoldsName() != tc.holdsName {
			t.Errorf("template %q has the text %q and HoldsName %t, want its own text and %t",
				tc.text, p.Text(), p.HoldsName(), tc.holdsName)
		}
	}
}

func TestAParameterNamesASourceOrHoldsAValue(t *testing.T) {
	type read struct {
		text, placeholder string
		value             jsonvalue.Value
		fault             string
	}
	for _, tc := range []struct {
		json string
		want read
	}{
		{`"subject.id"`, read{`"subject.id"`, "subject.id", nil, ""}},
		{`"subject.id and more"`, read{`"subject.id and more"`, "subject.id", nil, ""}},
		{`"resourceType"`, read{`"resourceType"`, "resourceType", nil, ""}},
		{`"resource"`, read{`"resource"`, "", "resource", ""}},
		{`"subjects"`, read{`"subjects"`, "", nil, ""}},
		{` true `, read{`true`, "", true, ""}},
		{`false`, read{`false`, "", false, ""}},
		{`5`, read{`5`, "", nil, ""}},
		{`null`, read{`null`, "", nil, ""}},
		{`""`, read{`""`, "", nil, "has an empty first word, which names no source"}},
		{`" subject.id"`, read{`" subject.id"`, "", nil, "has an empty first word, which names no source"}},
		{`["subject.id"]`, read{`["subject.id"]`, "", nil, "is a list"}},
		{`{"a": 1}`, read{`{"a":1}`, "", nil, "is an object"}},
	} {
		p, err := NewParam(tc.json)
		if got := (read{p.Text(), p.Placeholder(), p.Value(), p.Fault()}); err != nil || got != tc.want {
			t.Errorf("NewParam(%s) = %+v, %v, want %+v", tc.json, got, err, tc.want)
		}
	}
}

func TestAParameterThatIsNotJSONIsRefused(t *testing.T) {
	if p, err := NewParam(`{"a"`); err == nil {
		t.Errorf("NewParam of a cut object = %+v, want an error", p)
	}
}
