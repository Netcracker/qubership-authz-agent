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
	"context"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// A placeholder ${…} of a predicate is replaced by the value of its source,
// as legacy renders it: without escaping, a scalar as its text, a list as its
// items in the dialect's quotes. Only the placeholders written in the
// template are replaced, in one pass: the text of a value is final and is
// never read for placeholders, where legacy substitutes it again.
// $${x} is the text ${x}. A source in ERROR or in another state it cannot
// render, a placeholder of an undeclared PIP, and one of the resource fail
// the whole filter with DENY.
//
// The knobs of the agent profile this follows, the template idiom aside:
// idiom_render_number_text=java, idiom_render_quote=none,
// list_order=sorted, dedupe_lists=true, permissions_order=hashset, permissions_capacity=GROWTH,
// mongo_uuid_for_mapping=true, mongo_uuid_for_untyped=true,
// mongo_uuid_for_regular=false, object_placeholder=EMPTY,
// scalar_body_placeholder=KEEP, null_body_keeps_placeholder=true,
// empty_header_is_empty_value=true, token_error_placeholder=deny_all,
// unresolved_placeholder=DENY_ALL, resource_type_text=request,
// custom_param_source=FIRST_WORD, custom_param_resource=TEXT_BARE,
// custom_param_non_string=VALUE.
//
// The values of a permission scope key depart from list_order=sorted: they
// go in in the order a java.util.HashSet of them iterates, as the recorded
// answers show.

// valueKind is how a source's value renders.
type valueKind int

const (
	valScalar valueKind = iota // its text
	valList                    // items in quotes
	valUUID                    // items in quotes, in MongoDB as {"$uuid": …}
	valKeep                    // the placeholder as written
	valEmpty                   // no value
)

type sourceValue struct {
	kind  valueKind
	text  string // valScalar, valKeep
	items []jsonvalue.Value
}

// substituter renders the predicates of one filter request.
type substituter struct {
	m   *Module
	ctx context.Context
	req *Request
	// general caches the value of each GENERAL or FILTERED PIP: one call per
	// filter. permissions caches subject.permissions, which the mapping
	// tables give: one lookup per filter, whatever the number of
	// placeholders that read it.
	general     map[string]sourceValue
	permissions *Resolved
	// values caches the value of each placeholder that reads no permission
	// scope key, which every pass gives alike: [substituter.source] reads
	// the pass only for such a key.
	values map[string]sourceValue
}

// term returns the predicates preds of the rule key with their
// placeholders substituted, in pass (-1 outside an iterate).
func (s *substituter) term(preds policyir.Predicates, key string, pass int) (*fexpr, error) {
	t := &fterm{key: key, text: map[policyir.Dialect]string{}, template: map[policyir.Dialect]string{},
		subst: map[policyir.Dialect]map[string]string{}}
	for _, d := range slices.Sorted(maps.Keys(preds.Text)) {
		text := preds.Text[d]
		t.template[d] = text
		t.subst[d] = map[string]string{}
		out, err := s.substitute(text, d, pass, t.subst[d])
		if err != nil {
			return nil, err
		}
		t.text[d] = out
	}
	if c := preds.Custom; c != nil {
		ct := &customTerm{Predicate: c.Predicate, Params: map[string]jsonvalue.Value{}}
		for name, raw := range c.Params {
			v, err := s.param(raw, pass)
			if err != nil {
				return nil, err
			}
			ct.Params[name] = v
		}
		t.custom = ct
	}
	return &fexpr{kind: "leaf", term: t}, nil
}

// check resolves the sources that the predicates preds read in pass, as
// [substituter.term] does, and renders none of them: a rule whose condition
// is false gives no rows, and a source of its predicate that fails still
// denies the filter.
func (s *substituter) check(preds policyir.Predicates, pass int) error {
	for _, text := range preds.Text {
		if _, err := fillTemplate(text, func(name string) (string, error) {
			_, err := s.source(name, pass)
			return "", err
		}); err != nil {
			return err
		}
	}
	if c := preds.Custom; c != nil {
		for _, raw := range c.Params {
			word, _, err := paramWord(raw)
			if err != nil {
				return err
			}
			if word != "" {
				if _, err := s.source(word, pass); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// substitute renders each placeholder of text for dialect d and records in
// seen the text each became.
func (s *substituter) substitute(text string, d policyir.Dialect, pass int, seen map[string]string) (string, error) {
	return fillTemplate(text, func(name string) (string, error) {
		v, err := s.source(name, pass)
		if err != nil {
			return "", err
		}
		out := renderValue(v, d)
		seen[name] = out
		return out, nil
	})
}

// templateRE matches, in a predicate template, the escape $${ or a
// placeholder ${name}; the escape comes first, so the ${x} of $${x} is not a
// placeholder.
var templateRE = regexp.MustCompile(`\$\$\{|\$\{([^}]+)\}`)

// fillTemplate returns tmpl with each placeholder ${name} replaced by
// value(name) and each $${ by the text ${. It reads tmpl once, left to right,
// and never scans what value returns for placeholders, so the result is at
// most the length of tmpl plus the lengths of the values. If value fails,
// fillTemplate stops and returns its error.
//
// Every text written from a predicate template goes through it: the
// predicate, the negation of its template, and the placeholders
// [gen.predicateSources] checks.
func fillTemplate(tmpl string, value func(name string) (string, error)) (string, error) {
	var b strings.Builder
	at := 0
	for _, m := range templateRE.FindAllStringSubmatchIndex(tmpl, -1) {
		b.WriteString(tmpl[at:m[0]])
		at = m[1]
		if m[2] < 0 {
			b.WriteString("${")
			continue
		}
		v, err := value(tmpl[m[2]:m[3]])
		if err != nil {
			return "", err
		}
		b.WriteString(v)
	}
	b.WriteString(tmpl[at:])
	return b.String(), nil
}

// source returns the value of the placeholder expr.
func (s *substituter) source(expr string, pass int) (sourceValue, error) {
	if v, ok := s.values[expr]; ok {
		return v, nil
	}
	v, err := s.resolve(expr, pass)
	if err == nil && !strings.HasPrefix(expr, "subject.permissionScope.") {
		if s.values == nil {
			s.values = map[string]sourceValue{}
		}
		s.values[expr] = v
	}
	return v, err
}

// resolve is [substituter.source] without the cache.
func (s *substituter) resolve(expr string, pass int) (sourceValue, error) {
	if expr == "resourceType" {
		return sourceValue{kind: valScalar, text: legacyvalue.FilterText(s.req.Body.ResourceType)}, nil
	}
	name, ok := strings.CutPrefix(expr, "subject.")
	if !ok {
		return sourceValue{}, errDenyAll
	}
	switch name {
	case "id", "name", "type":
		return fromResolved(s.req.Values[specKey("subj", name)], valScalar)
	case "roles", "scopes":
		return fromResolved(s.req.Values[specKey("subj", name)], valList)
	case "permissions":
		if s.permissions == nil {
			v := s.m.permissions(s.req)
			s.permissions = &v
		}
		v := *s.permissions
		if v.State == spectables.StateAbsent {
			// no MAPPING PIP: the placeholder names a source the tenant lacks
			return sourceValue{}, errDenyAll
		}
		sv, err := fromResolved(v, valUUID)
		sv.items = hashSetOrder(sv.items)
		return sv, err
	}
	if key, ok := strings.CutPrefix(name, "permissionScope."); ok {
		sc := s.req.Scope
		if pass < 0 || sc == nil || pass >= len(sc.grants) {
			return sourceValue{}, errDenyAll
		}
		vals, ok := sc.grants[pass][key]
		if !ok {
			return sourceValue{}, errDenyAll
		}
		return sourceValue{kind: valList, items: hashSetOrder(vals)}, nil
	}
	decl, ok := s.m.pips(expr)
	if !ok || decl.Isolated != "" {
		return sourceValue{}, errDenyAll
	}
	switch decl.Type {
	case policyir.PIPHeader:
		return fromResolved(headerPIP(decl, s.req.Headers), valUUID)
	case policyir.PIPToken:
		return fromResolved(tokenPIP(decl, s.req.Claims), valUUID)
	case policyir.PIPGeneral, policyir.PIPFiltered:
		return s.generalValue(decl, expr)
	}
	// a MAPPING PIP by its own name reads as ABSENT, as in a condition
	return sourceValue{}, errDenyAll
}

// fromResolved is the value of a source the request resolved to v, rendered
// as kind (valScalar, valList, or valUUID). VALUE renders its value: as its
// text for valScalar, and otherwise a list as its items and any other value
// as one item. A state that holds no value (NULL, ABSENT, EMPTY_COLL,
// PIP_EMPTY, PIP_NULL) renders as None for valScalar and as no items
// otherwise. Any other state, ERROR among them, fails the filter with
// errDenyAll.
func fromResolved(v Resolved, kind valueKind) (sourceValue, error) {
	switch v.State {
	case spectables.StateValue:
		if kind == valScalar {
			return sourceValue{kind: valScalar, text: legacyvalue.FilterText(v.Value)}, nil
		}
		l, ok := v.Value.([]jsonvalue.Value)
		if !ok {
			l = []jsonvalue.Value{v.Value}
		}
		return sourceValue{kind: kind, items: l}, nil
	case spectables.StateNull, spectables.StateAbsent, spectables.StateEmptyColl, spectables.StatePIPEmpty,
		spectables.StatePIPNull:
		if kind == valScalar {
			return sourceValue{kind: valScalar, text: legacyvalue.FilterText(nil)}, nil
		}
		return sourceValue{kind: valEmpty}, nil
	}
	return sourceValue{}, errDenyAll
}

// generalValue calls the GENERAL or FILTERED PIP decl, once per filter.
func (s *substituter) generalValue(decl *policyir.PIP, expr string) (sourceValue, error) {
	if v, ok := s.general[decl.Name]; ok {
		if v.kind < 0 {
			return sourceValue{}, errDenyAll
		}
		return v, nil
	}
	v, err := s.callGeneral(decl, expr)
	if err != nil {
		s.general[decl.Name] = sourceValue{kind: -1}
		return sourceValue{}, err
	}
	s.general[decl.Name] = v
	return v, nil
}

func (s *substituter) callGeneral(decl *policyir.PIP, expr string) (sourceValue, error) {
	keep := sourceValue{kind: valKeep, text: expr}
	q := pipCall(&Ref{pip: decl}, s.req, s.m.pips)
	if o, ok := q.Value.(ast.Object); ok {
		if st := o.Get(ast.StringTerm(queryState)); st != nil {
			if st.Value.Compare(ast.String(spectables.StateError)) == 0 {
				return sourceValue{}, errDenyAll
			}
			return keep, nil
		}
	}
	resp, err := regobuiltins.Send(s.ctx, q)
	if err != nil {
		return sourceValue{}, errDenyAll
	}
	jp, err := pipPath(decl)
	if err != nil {
		return sourceValue{}, errDenyAll
	}
	r, err := pipResolve(rego.BuiltinContext{Context: s.ctx}, resp, jp)
	if err != nil {
		return sourceValue{}, errDenyAll
	}
	kind := valUUID
	if decl.ReturnType == "JSON" || decl.ReturnType == "REGULAR" {
		kind = valList
	}
	switch r.State {
	case spectables.StateError:
		return sourceValue{}, errDenyAll
	case spectables.StatePIPNull:
		return keep, nil
	case spectables.StatePIPEmpty:
		return sourceValue{kind: valEmpty}, nil
	case spectables.StateScalarOdd:
		if jp == "" {
			// a number or a boolean as the whole body: the placeholder stays
			return keep, nil
		}
		return sourceValue{kind: kind, items: []jsonvalue.Value{r.Value}}, nil
	}
	switch x := r.Value.(type) {
	case *jsonvalue.Object:
		return sourceValue{kind: valEmpty}, nil
	case []jsonvalue.Value:
		items := sortedItems(x)
		if len(items) == 0 {
			return sourceValue{kind: valEmpty}, nil
		}
		return sourceValue{kind: kind, items: items}, nil
	}
	return sourceValue{kind: kind, items: []jsonvalue.Value{r.Value}}, nil
}

// param returns the value of a customPredicate parameter written as raw: the
// placeholder its first word names when that word starts with subject. or
// is resourceType, the text resource for the bare word resource, and null
// for any other word. A boolean or null goes in as it is, and a leading
// space fails the filter.
func (s *substituter) param(raw string, pass int) (jsonvalue.Value, error) {
	word, v, err := paramWord(raw)
	if err != nil || word == "" {
		return v, err
	}
	sv, err := s.source(word, pass)
	if err != nil {
		return nil, err
	}
	switch sv.kind {
	case valScalar, valKeep:
		return sv.text, nil
	case valEmpty:
		return []jsonvalue.Value{}, nil
	}
	items := slices.Clone(sv.items)
	for i, x := range items {
		// a number beyond the range of a double goes in as the text Java's
		// Double gives it (custom_param_infinite=TEXT); an integer is read
		// as a BigInteger, which has no such limit
		if n, ok := x.(jsonvalue.Number); ok && strings.ContainsAny(string(n), ".eE") {
			if f, err := strconv.ParseFloat(string(n), 64); err != nil && math.IsInf(f, 0) {
				items[i] = jsonvalue.DoubleText(f)
			}
		}
	}
	return items, nil
}

// paramWord returns the placeholder that the customPredicate parameter
// written as raw reads, as [substituter.param] reads it, or, where it reads
// none, an empty word and the value it goes in as.
func paramWord(raw string) (word string, v jsonvalue.Value, err error) {
	v, err = jsonvalue.Decode([]byte(raw))
	if err != nil {
		return "", nil, errDenyAll
	}
	var src string
	switch x := v.(type) {
	case nil, bool:
		return "", x, nil
	case jsonvalue.Number:
		src = string(x)
	case string:
		src = x
	default:
		return "", nil, errDenyAll
	}
	word, _, _ = strings.Cut(src, " ")
	switch {
	case word == "":
		return "", nil, errDenyAll
	case word == "resource":
		return "", word, nil
	case !strings.HasPrefix(word, "subject.") && word != "resourceType":
		return "", nil, nil
	}
	return word, nil, nil
}

// renderValue is the text of v in dialect d.
func renderValue(v sourceValue, d policyir.Dialect) string {
	if (v.kind == valList || v.kind == valUUID) && len(v.items) == 0 {
		v.kind = valEmpty
	}
	switch v.kind {
	case valScalar:
		return v.text
	case valKeep:
		return "${" + v.text + "}"
	case valEmpty:
		switch d {
		case policyir.DialectSQL:
			return "NULL"
		case policyir.DialectQueryDSL:
			return `""`
		case policyir.DialectMongoDB:
			return "[  ]"
		}
		return ""
	}
	items := make([]string, len(v.items))
	for i, x := range v.items {
		items[i] = legacyvalue.FilterText(x)
	}
	switch d {
	case policyir.DialectSQL:
		return "'" + strings.Join(items, "', '") + "'"
	case policyir.DialectMongoDB:
		if v.kind == valUUID {
			return `[ { "$uuid": "` + strings.Join(items, `" }, { "$uuid": "`) + `" } ]`
		}
		return `[ "` + strings.Join(items, `", "`) + `" ]`
	}
	return `"` + strings.Join(items, `", "`) + `"`
}

// sortedItems returns vals without repeats, ordered by their text.
func sortedItems(vals []jsonvalue.Value) []jsonvalue.Value {
	out := dedupe(vals)
	slices.SortStableFunc(out, func(a, b jsonvalue.Value) int {
		return strings.Compare(legacyvalue.FilterText(a), legacyvalue.FilterText(b))
	})
	return out
}

// hashSetOrder returns vals without repeats, as [dedupe] finds them, ordered
// as a java.util.HashSet iterates values added one by one whose hashCode is
// the String.hashCode of their text: by bucket, then by insertion. Two values
// of one text, such as 1 and "1", both stay.
// The table starts with 16 buckets and doubles where its size passes three
// quarters of them, and where a bucket that already holds eight values takes
// another while the table has fewer than 64 buckets. A bucket of nine values
// or more in a larger table is a tree in Java, whose order this does not
// follow.
func hashSetOrder(vals []jsonvalue.Value) []jsonvalue.Value {
	out := dedupe(vals)
	hashes := make([]uint32, len(out))
	for i, v := range out {
		var h uint32
		for _, c := range utf16.Encode([]rune(legacyvalue.FilterText(v))) {
			h = 31*h + uint32(c)
		}
		hashes[i] = h ^ h>>16
	}
	n := uint32(16)
	bins := map[uint32]int{}
	for i, h := range hashes {
		if bins[h&(n-1)] >= 8 && n < 64 {
			n *= 2
			clear(bins)
			for _, x := range hashes[:i] {
				bins[x&(n-1)]++
			}
		}
		bins[h&(n-1)]++
		for float64(i+1) > 0.75*float64(n) {
			n *= 2
			clear(bins)
			for _, x := range hashes[:i+1] {
				bins[x&(n-1)]++
			}
		}
	}
	order := make([]int, len(out))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return int(hashes[a]&(n-1)) - int(hashes[b]&(n-1)) })
	sorted := make([]jsonvalue.Value, len(out))
	for i, j := range order {
		sorted[i] = out[j]
	}
	return sorted
}

func sortedKeys[K ~string, V any](m map[K]V) []K { return slices.Sorted(maps.Keys(m)) }
