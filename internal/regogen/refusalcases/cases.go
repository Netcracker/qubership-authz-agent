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

// Package refusalcases holds the values that a limit refuses and the places
// of requestAttributes that read them. The tests of the agent check what a
// request does with each pair, and the tests of regogen check that each case
// hits the limit and the kind of read it names, and that every one of them has
// a case.
package refusalcases

import (
	"fmt"
	"strings"
)

// Limit is a limit that refuses a value a call reads.
type Limit struct {
	Name string
	// Code is the name of the constant of regogen or jsonpath for the limit.
	Code string
	// Default is a defaultValue over the limit, or "" where the limit is one
	// of a jsonPath selection, which [Claims] and [Resource] go over.
	Default string
}

// Limits has a case for each limit that refuses a value of requestAttributes.
var Limits = []Limit{
	{Name: "elements of a default", Code: "overElements", Default: list(Numbered(10001))},
	{Name: "length of a default", Code: "overText", Default: strings.Repeat("x", 70000)},
	{Name: "total length of a default", Code: "overTotal", Default: longItems(20, 60000)},
	{Name: "work of a jsonPath", Code: "KindTooLarge"},
}

// ClaimPath is the claim of a TOKEN PIP whose selection over [Claims] stops
// at the work limit.
const ClaimPath = "$..secret"

// Claims and Resource are documents over which a selection of every member
// named secret stops at the work limit.
var (
	Claims   = `{"sub": "u1", "secret": ` + Nested(200) + `}`
	Resource = `{"a": "x", "secret": ` + Nested(200) + `}`
)

// Place is a place where the requestAttributes of a call read a value.
type Place struct {
	Name string
	// Kind is the name of the constant of regogen for what the placeholder
	// reads.
	Kind string
	// Attribute is the value of requestAttributes.p of the GENERAL PIP
	// subject.g.
	Attribute string
	// Source is the type of the PIP that gives the value, TOKEN as subject.k
	// or HEADER as subject.h, and "" for a path of the resource.
	Source string
	// Mapping is set where the value is read as a key of a mapping table, so
	// that the PIP subject.permissions is what Attribute reads.
	Mapping bool
}

// Places has a case for each way requestAttributes read a value.
var Places = []Place{
	{Name: "a TOKEN PIP", Kind: "bodyPIP", Attribute: `"${subject.k}"`, Source: "TOKEN"},
	{Name: "a TOKEN PIP in a nested object", Kind: "bodyPIP", Attribute: `{"q": {"r": "${subject.k}"}}`,
		Source: "TOKEN"},
	// a body over 1024 bytes goes into the call as one JSON string
	{Name: "a TOKEN PIP in a body over 1024 bytes", Kind: "bodyPIP",
		Attribute: `{"q": "${subject.k}", "r": "` + strings.Repeat("x", 2000) + `"}`, Source: "TOKEN"},
	{Name: "a HEADER PIP", Kind: "bodyPIP", Attribute: `"${subject.h}"`, Source: "HEADER"},
	{Name: "a HEADER PIP in a nested object", Kind: "bodyPIP", Attribute: `{"q": {"r": "${subject.h}"}}`,
		Source: "HEADER"},
	{Name: "a mapping key over a TOKEN PIP", Kind: "bodySubject", Attribute: `"${subject.permissions}"`,
		Source: "TOKEN", Mapping: true},
	{Name: "a mapping key over a HEADER PIP", Kind: "bodySubject", Attribute: `"${subject.permissions}"`,
		Source: "HEADER", Mapping: true},
	{Name: "a path of the resource", Kind: "bodyResource", Attribute: `"${resource..secret}"`},
}

// Reads reports whether place can read a value that limit refuses: a path of
// the resource has no default, and a header is read whole, with no selection.
func Reads(limit Limit, place Place) bool {
	if limit.Default != "" {
		return place.Source != ""
	}
	return place.Source != "HEADER"
}

// Numbered returns n distinct strings.
func Numbered(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("e%d", i)
	}
	return out
}

func list(texts []string) string { return `["` + strings.Join(texts, `","`) + `"]` }

// longItems is a list of n distinct strings of size bytes each.
func longItems(n, size int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = fmt.Sprintf("%d-", i) + strings.Repeat("x", size)
	}
	return list(items)
}

// Nested returns depth objects, each the member secret of the one around it.
func Nested(depth int) string {
	return strings.Repeat(`{"secret": `, depth) + `"x"` + strings.Repeat(`}`, depth)
}
