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

package regogen

import (
	"slices"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// predTemplate is the predicate of a rule or of a simplified policy, prepared
// once when the module is generated and never changed after.
type predTemplate struct {
	// key identifies how the predicate is written.
	key  policyir.Key
	text map[policyir.Dialect]*dialectTemplate
	// custom is the customPredicate, nil for none.
	custom *customTemplate
	// sources are the placeholders the predicate reads, each once, in the order
	// they are resolved. fault is the error of a parameter of the custom
	// predicate that no source can fill; sources then holds those before it.
	sources []string
	fault   error
	// scopeKeys are the sources that read the pass of an iterate.
	scopeKeys []string
}

// dialectTemplate is the text of a predicate in one dialect.
type dialectTemplate struct {
	pieces []policyir.PredicatePart
	// neg is the text of the negation in RSQL and MongoDB, braces included;
	// the negation of the other dialects wraps the text. hasNeg is false where
	// the dialect cannot write the negation.
	neg    []policyir.PredicatePart
	hasNeg bool
	// open and closing are the braces around a MongoDB text.
	open, closing string
}

type customTemplate struct {
	predicate string
	params    []customParam
	// scopeKeys are the placeholders of params that read the pass of an iterate.
	scopeKeys []string
}

// customParam is a parameter of a customPredicate: the placeholder word, or the
// value v where word is empty.
type customParam struct {
	name, word string
	v          jsonvalue.Value
}

// hasDialect reports whether the predicate, or its negation where neg is set,
// has a text in d, one of [outputs].
func (t *predTemplate) hasDialect(d policyir.Dialect, neg bool) bool {
	if d == policyir.DialectCustom {
		return t.custom != nil
	}
	dt, ok := t.text[d]
	return ok && (!neg || dt.hasNeg)
}

// templates holds the templates of a module by how their predicates are written.
type templates map[policyir.Key]*predTemplate

// of returns the template of p, nil where p has no predicate.
func (ts templates) of(p policyir.Predicates) *predTemplate {
	if !p.Present() {
		return nil
	}
	key := p.Key()
	t, ok := ts[key]
	if !ok {
		t = parseTemplate(p)
		t.key = key
		ts[key] = t
	}
	return t
}

func parseTemplate(p policyir.Predicates) *predTemplate {
	t := &predTemplate{text: map[policyir.Dialect]*dialectTemplate{}}
	seen := map[string]bool{}
	read := func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		t.sources = append(t.sources, name)
		if readsScopeKey(name) {
			t.scopeKeys = append(t.scopeKeys, name)
		}
	}
	for _, d := range sortedKeys(p.Text) {
		t.text[d] = parseDialect(d, p.Text[d])
		for _, x := range t.text[d].pieces {
			if x.Placeholder != "" {
				read(x.Placeholder)
			}
		}
	}
	if c := p.Custom; c != nil {
		t.custom = &customTemplate{predicate: c.Predicate}
		for _, name := range sortedKeys(c.Params) {
			x := c.Params[name]
			if x.Fault() != "" {
				t.fault = errDenyAll
				break
			}
			if name := x.Placeholder(); name != "" {
				read(name)
				if readsScopeKey(name) && !slices.Contains(t.custom.scopeKeys, name) {
					t.custom.scopeKeys = append(t.custom.scopeKeys, name)
				}
			}
			t.custom.params = append(t.custom.params, customParam{name, x.Placeholder(), x.Value()})
		}
	}
	return t
}

func parseDialect(d policyir.Dialect, p policyir.PredicateTemplate) *dialectTemplate {
	text := p.Text()
	dt := &dialectTemplate{pieces: p.Parts(), hasNeg: true}
	switch d {
	case policyir.DialectRSQL:
		var neg string
		neg, dt.hasNeg = negateRSQL(text)
		dt.neg = policyir.PredicateParts(neg)
	case policyir.DialectMongoDB:
		dt.open, dt.closing = mongoBraces(p)
		dt.neg = policyir.PredicateParts(negateMongoText(dt.open + text + dt.closing))
	default:
		return dt
	}
	// a negation that reads a placeholder the predicate does not is not one the
	// agent can fill
	read := map[string]bool{"": true}
	for _, x := range dt.pieces {
		read[x.Placeholder] = true
	}
	for _, x := range dt.neg {
		dt.hasNeg = dt.hasNeg && read[x.Placeholder]
	}
	return dt
}

// mongoBraces are the braces legacy puts around the MongoDB predicate written
// as p: "{ " and " }" where it holds ${ and a name before the next }, the
// ${x} of an escaped $${x} included, and "{" and "}" otherwise. The
// specification reads the template so, and no golden shows another rule.
func mongoBraces(p policyir.PredicateTemplate) (string, string) {
	if p.HoldsName() {
		return "{ ", " }"
	}
	return "{", "}"
}
