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
	"crypto/sha256"
	"errors"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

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
// $${x} is the text ${x}. A source without a value takes the form that
// [noValue] gives for a filter: the empty form, the placeholder as written,
// or DENY of the whole filter. A placeholder of an undeclared PIP and one of
// the resource deny the filter too, except at or below a target whose
// status is unknown. There the rule gets the rows of ADR-0099 R9, and the
// algorithms combine them with the rows of its siblings
// ([filterEval.policy]).
//
// The knobs of the agent profile this follows, the template idiom aside:
// idiom_render_number_text=java, idiom_render_quote=none,
// list_order=sorted, dedupe_lists=true,
// mongo_uuid_for_mapping=true, mongo_uuid_for_untyped=true,
// mongo_uuid_for_regular=false, object_placeholder=EMPTY,
// scalar_body_placeholder=KEEP, null_body_keeps_placeholder=true,
// empty_header_is_empty_value=true, token_error_placeholder=deny_all,
// unresolved_placeholder=DENY_ALL, resource_type_text=request,
// custom_param_source=FIRST_WORD, custom_param_resource=TEXT_BARE,
// custom_param_non_string=VALUE.
//
// The values of a permission scope key and the permissions follow neither
// list_order=sorted nor permissions_order=hashset: they go in in the order
// the grant or the MAPPING PIP gives them. The legacy service writes them in
// the order a java.util.HashSet of them iterates, which depends on how Java
// hashes each value; the agent does not reproduce it.

// maxFilterBytes allows 1 MiB (1048576 bytes) for each dialect of the answer
// and for the compact JSON of customFilterCondition, measured separately in
// UTF-8 (ADR-0099 R12). A predicate that the answer leaves out is not measured.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxFilterBytes = 1 << 20

// errFilterTooLong denies the whole filter.
var errFilterTooLong = errors.New("filter text exceeds 1 MiB")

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
	// Substitutions that read no pass are shared even in a predicate that
	// also reads a permission scope key.
	texts  map[placeholderKey]string
	params map[string]jsonvalue.Value
	terms  map[fterm]*fexpr
	// checked holds the result of [substituter.check] for each template that
	// reads no pass.
	checked map[*predTemplate]error
	// passes holds, for each template that reads the pass and the values its
	// scope keys have there, the first pass that gives them.
	passes map[passValues]int
}

// passValues are the values of the scope keys of a template in a pass, as a
// digest.
type passValues struct {
	tmpl   *predTemplate
	digest [sha256.Size]byte
}

type placeholderKey struct {
	d    policyir.Dialect
	name string
}

// term is the predicate t of the rule key in pass (-1 outside an iterate),
// once [substituter.check] has read its sources: one expression for one
// template, key, and values.
func (s *substituter) term(t *predTemplate, key string, pass int) *fexpr {
	k := fterm{key: key, tmpl: t, pass: s.passOf(t, pass), sub: s}
	x, ok := s.terms[k]
	if !ok {
		if s.terms == nil {
			s.terms = map[fterm]*fexpr{}
		}
		x = &fexpr{kind: "leaf", term: &k}
		s.terms[k] = x
	}
	return x
}

// passOf is the first pass that gives the scope keys of t the values pass
// does, or -1 where t reads none. It reads the values of those keys alone, so
// its cost follows the grants and not the values every pass shares.
func (s *substituter) passOf(t *predTemplate, pass int) int {
	if len(t.scopeKeys) == 0 {
		return -1
	}
	h := sha256.New()
	for _, name := range t.scopeKeys {
		v, err := s.source(name, pass)
		if err != nil {
			return pass
		}
		text := jsonvalue.Encode([]jsonvalue.Value{strconv.Itoa(int(v.kind)), v.text, v.items})
		h.Write([]byte(text))
	}
	k := passValues{tmpl: t}
	h.Sum(k.digest[:0])
	first, ok := s.passes[k]
	if !ok {
		if s.passes == nil {
			s.passes = map[passValues]int{}
		}
		first, s.passes[k] = pass, pass
	}
	return first
}

// check resolves the sources that the predicate t reads in pass and writes
// none of them: a source that fails denies the filter, whether the rule gives
// rows or not, except at or below a target whose status is unknown, where the
// rule gets the rows of ADR-0099 R9 ([filterEval.policy]).
func (s *substituter) check(t *predTemplate, pass int) error {
	if len(t.scopeKeys) > 0 {
		return s.checkSources(t, pass)
	}
	err, ok := s.checked[t]
	if !ok {
		err = s.checkSources(t, pass)
		if s.checked == nil {
			s.checked = map[*predTemplate]error{}
		}
		s.checked[t] = err
	}
	return err
}

func (s *substituter) checkSources(t *predTemplate, pass int) error {
	for _, name := range t.sources {
		if _, err := s.source(name, pass); err != nil {
			return err
		}
	}
	return t.fault
}

// text is the value of the placeholder name in dialect d, at most left bytes. A
// value no pass changes is rendered once, so every pass shares one string.
func (s *substituter) text(name string, d policyir.Dialect, pass, left int) (string, error) {
	k := placeholderKey{d, name}
	if out, ok := s.texts[k]; ok {
		return out, nil
	}
	v, err := s.source(name, pass)
	if err != nil {
		return "", err
	}
	out, err := renderValue(v, d, left)
	if err == nil && !readsScopeKey(name) {
		if s.texts == nil {
			s.texts = map[placeholderKey]string{}
		}
		s.texts[k] = out
	}
	return out, err
}

// source returns the value of the placeholder expr.
func (s *substituter) source(expr string, pass int) (sourceValue, error) {
	if v, ok := s.values[expr]; ok {
		return v, nil
	}
	v, err := s.resolve(expr, pass)
	if err == nil && !readsScopeKey(expr) {
		if s.values == nil {
			s.values = map[string]sourceValue{}
		}
		s.values[expr] = v
	}
	return v, err
}

// resolve is [substituter.source] without the cache. What the declarations
// decide about the source of expr is [placeholderSource]'s; a source they
// leave to the request is read from it.
func (s *substituter) resolve(expr string, pass int) (sourceValue, error) {
	fit, kind := placeholderSource(expr, pass >= 0, len(s.m.mappings) > 0, s.m.pips)
	if fit.state != "" {
		return filterValue(fit.src, Resolved{State: fit.state}, kind, expr)
	}
	switch fit.src {
	case nvResourceType:
		return sourceValue{kind: valScalar, text: legacyvalue.FilterText(s.req.Body.ResourceType)}, nil
	case nvPermissions:
		if s.permissions == nil {
			v := s.m.permissions(s.req)
			s.permissions = &v
		}
		sv, err := filterValue(nvPermissions, *s.permissions, kind, expr)
		sv.items = dedupe(sv.items)
		return sv, err
	case nvScopeKey:
		sv, err := filterValue(nvScopeKey, s.req.Scope.key(pass, strings.TrimPrefix(expr, "subject.permissionScope.")),
			kind, expr)
		sv.items = dedupe(sv.items)
		return sv, err
	case nvHeader, nvToken:
		return filterValue(fit.src, s.m.locals.read(fit.decl, s.req), kind, expr)
	case nvRemote:
		return s.generalValue(fit.decl, expr)
	}
	// an attribute of the subject itself
	return filterValue(fit.src, s.req.Values[specKey("subj", strings.TrimPrefix(expr, "subject."))], kind, expr)
}

// filterValue is the value of the placeholder expr, whose source src the
// request resolved to v, rendered as kind (valScalar, valList, or valUUID).
// A value renders as its text for valScalar, and otherwise a list as its
// items and any other value as one item. A state without a value takes the
// form that [noValue] gives for a filter, and fails the filter with
// errDenyAll where that form is formFail.
func filterValue(src nvSource, v Resolved, kind valueKind, expr string) (sourceValue, error) {
	f := noValue(src, v.State, inFilter)
	if f != formValue {
		return filterForm(f, expr)
	}
	if kind == valScalar {
		return sourceValue{kind: valScalar, text: legacyvalue.FilterText(v.Value)}, nil
	}
	l, ok := v.Value.([]jsonvalue.Value)
	if !ok {
		l = []jsonvalue.Value{v.Value}
	}
	return sourceValue{kind: kind, items: l}, nil
}

// filterForm is the value of the placeholder expr in the form f that
// [noValue] gives a source without a value; errDenyAll for formFail.
func filterForm(f nvForm, expr string) (sourceValue, error) {
	switch f {
	case formEmpty:
		return sourceValue{kind: valEmpty}, nil
	case formKeep:
		return sourceValue{kind: valKeep, text: expr}, nil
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

// callGeneral calls the GENERAL or FILTERED PIP decl and renders its value. A
// call the agent does not make, and an answer without a value, take the form
// that [noValue] gives the state of the record for a filter. A call the agent
// does not make that fails the filter is noted as a failed call, as the check
// path notes one ([noteFailedCall]): an anonymous request, a refused url, and a
// subject the agent does not send to a PIP, such as a service account.
func (s *substituter) callGeneral(decl *policyir.PIP, expr string) (sourceValue, error) {
	kind := valUUID
	if decl.ReturnType == "JSON" || decl.ReturnType == "REGULAR" {
		kind = valList
	}
	plan := s.m.plans[decl]
	// Keep any prepared body local to this filter call.
	req := *s.req
	q := pipCall(&Ref{pip: decl, plan: plan}, &req)
	if st, ok, err := callState(q); err != nil {
		return sourceValue{}, errDenyAll
	} else if ok {
		v, err := filterForm(noValue(nvRemote, st, inFilter), expr)
		if err != nil {
			noteFailedCall(s.ctx, q)
		}
		return v, err
	}
	resp, err := regobuiltins.Send(s.ctx, q)
	if err != nil {
		return sourceValue{}, errDenyAll
	}
	if plan.replyErr != nil {
		return sourceValue{}, errDenyAll
	}
	r, err := readPIPResponse(rego.BuiltinContext{Context: s.ctx}, resp, plan.reply, 0)
	if err != nil {
		return sourceValue{}, errDenyAll
	}
	if f := noValue(nvRemote, r.State, inFilter); f != formValue {
		return filterForm(f, expr)
	}
	if r.State == spectables.StateScalarOdd {
		if decl.JSONPath == "" && decl.ReturnType != "JSON" {
			// a number or a boolean as the whole body of a declaration
			// without jsonPath and of a type other than JSON: the
			// placeholder stays (scalar_body_placeholder=KEEP)
			return sourceValue{kind: valKeep, text: expr}, nil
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

// param is the value of a customPredicate parameter that reads the placeholder
// word.
func (s *substituter) param(word string, pass int) (jsonvalue.Value, error) {
	if got, ok := s.params[word]; ok {
		return got, nil
	}
	sv, err := s.source(word, pass)
	if err != nil {
		return nil, err
	}
	v := paramValue(sv)
	if !readsScopeKey(word) {
		if s.params == nil {
			s.params = map[string]jsonvalue.Value{}
		}
		s.params[word] = v
	}
	return v, nil
}

func paramValue(sv sourceValue) jsonvalue.Value {
	switch sv.kind {
	case valScalar, valKeep:
		return sv.text
	case valEmpty:
		return []jsonvalue.Value{}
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
	return items
}

// renderValue is the text of v in dialect d.
func renderValue(v sourceValue, d policyir.Dialect, left int) (string, error) {
	if (v.kind == valList || v.kind == valUUID) && len(v.items) == 0 {
		v.kind = valEmpty
	}
	switch v.kind {
	case valScalar:
		return v.text, nil
	case valKeep:
		if len(v.text)+3 > left {
			return "", errFilterTooLong
		}
		return "${" + v.text + "}", nil
	case valEmpty:
		switch d {
		case policyir.DialectSQL:
			return "NULL", nil
		case policyir.DialectQueryDSL:
			return `""`, nil
		case policyir.DialectMongoDB:
			return "[  ]", nil
		}
		return "", nil
	}
	start, sep, end := `"`, `", "`, `"`
	switch d {
	case policyir.DialectSQL:
		start, sep, end = "'", "', '", "'"
	case policyir.DialectMongoDB:
		if v.kind == valUUID {
			start, sep, end = `[ { "$uuid": "`, `" }, { "$uuid": "`, `" } ]`
		} else {
			start, end = `[ "`, `" ]`
		}
	}
	left -= len(start) + len(end)
	if left < 0 {
		return "", errFilterTooLong
	}
	var b strings.Builder
	b.WriteString(start)
	for i, x := range v.items {
		if i > 0 {
			if len(sep) > left {
				return "", errFilterTooLong
			}
			left -= len(sep)
			b.WriteString(sep)
		}
		text := legacyvalue.FilterText(x)
		if len(text) > left {
			return "", errFilterTooLong
		}
		left -= len(text)
		b.WriteString(text)
	}
	b.WriteString(end)
	return b.String(), nil
}

// sortedItems returns vals without repeats, ordered by their text.
func sortedItems(vals []jsonvalue.Value) []jsonvalue.Value {
	type item struct {
		v    jsonvalue.Value
		text string
	}
	items := make([]item, 0, len(vals))
	for _, v := range dedupe(vals) {
		items = append(items, item{v, legacyvalue.FilterText(v)})
	}
	slices.SortStableFunc(items, func(a, b item) int { return strings.Compare(a.text, b.text) })
	out := make([]jsonvalue.Value, len(items))
	for i, it := range items {
		out[i] = it.v
	}
	return out
}

func sortedKeys[K ~string, V any](m map[K]V) []K { return slices.Sorted(maps.Keys(m)) }
