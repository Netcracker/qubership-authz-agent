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
	"errors"
	"maps"
	"math"
	"regexp"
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

// maxFilterBytes allows 1 MiB (1048576 bytes) for each substituted
// predicate, each dialect of the answer and the compact JSON of
// customFilterCondition, measured separately in UTF-8 (ADR-0099 R12).
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxFilterBytes = 1 << 20

// An oversized predicate denies the whole filter even under an unknown
// target, where a missing source would deny only some rows.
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
	terms  map[string]*termVariants
	// rendered holds the term or the error of each rule whose predicate
	// reads no pass ([fnode.predReadsPass]), from the first pass that
	// rendered it. The other passes reuse it.
	rendered map[*fnode]renderedTerm
	// checked holds the result of [substituter.check] for each such rule,
	// from the first pass that checked it. The other passes reuse it.
	checked map[*fnode]error
}

type placeholderKey struct {
	d    policyir.Dialect
	name string
}

type renderedTerm struct {
	x   *fexpr
	err error
}

// ruleTerm is [substituter.term] of the predicate of rule r under key. A
// predicate that reads no pass renders alike in every pass, so in an iterate
// it is rendered once and each pass gets a copy under its own key.
func (s *substituter) ruleTerm(r *fnode, key string, pass int) (*fexpr, error) {
	if pass < 0 || r.predReadsPass {
		return s.term(r.preds, key, pass)
	}
	rt, ok := s.rendered[r]
	if !ok {
		rt.x, rt.err = s.term(r.preds, key, pass)
		if s.rendered == nil {
			s.rendered = map[*fnode]renderedTerm{}
		}
		s.rendered[r] = rt
	}
	if !ok || rt.err != nil {
		return rt.x, rt.err
	}
	t := *rt.x.term
	t.key = key
	return s.leaf(&t), nil
}

// ruleCheck is [substituter.check] of the predicate of rule r, done once in
// an iterate where the predicate reads no pass, as ruleTerm renders it.
func (s *substituter) ruleCheck(r *fnode, pass int) error {
	if pass < 0 || r.predReadsPass {
		return s.check(r.preds, pass)
	}
	err, ok := s.checked[r]
	if !ok {
		err = s.check(r.preds, pass)
		if s.checked == nil {
			s.checked = map[*fnode]error{}
		}
		s.checked[r] = err
	}
	return err
}

// term returns the predicates preds of the rule key with their
// placeholders substituted, in pass (-1 outside an iterate).
func (s *substituter) term(preds policyir.Predicates, key string, pass int) (*fexpr, error) {
	t := &fterm{key: key, text: map[policyir.Dialect][]string{}, template: preds.Text,
		subst: map[policyir.Dialect]map[string]string{}}
	for _, d := range slices.Sorted(maps.Keys(preds.Text)) {
		text := preds.Text[d]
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
	return s.leaf(t), nil
}

// check resolves the sources that the predicates preds read in pass, as
// [substituter.term] does, and renders none of them: a rule whose condition
// is false gives no rows, and a source of its predicate that fails still
// denies the filter, except at or below a target whose status is unknown,
// where the rule gets the rows of ADR-0099 R9 ([filterEval.policy]).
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

// substitute keeps the pieces of a predicate separate until the row
// algebra decides which ones the answer needs. A large value shared by
// every pass then costs one string for the whole filter.
func (s *substituter) substitute(text string, d policyir.Dialect, pass int, seen map[string]string) ([]string, error) {
	var parts []string
	left := maxFilterBytes
	err := walkTemplate(text, func(name string) (string, error) {
		if v, ok := seen[name]; ok {
			return v, nil
		}
		k := placeholderKey{d, name}
		out, ok := s.texts[k]
		if !ok {
			v, err := s.source(name, pass)
			if err != nil {
				return "", err
			}
			out, err = renderValue(v, d, left)
			if err != nil {
				return "", err
			}
			if !readsScopeKey(name) {
				if s.texts == nil {
					s.texts = map[placeholderKey]string{}
				}
				s.texts[k] = out
			}
		}
		seen[name] = out
		return out, nil
	}, func(part string) error {
		if len(part) > left {
			return errFilterTooLong
		}
		left -= len(part)
		if part != "" {
			parts = append(parts, part)
		}
		return nil
	})
	return parts, err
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
// The declaration checks and the substitution of a predicate both
// follow [walkTemplate], including its treatment of escapes.
func fillTemplate(tmpl string, value func(name string) (string, error)) (string, error) {
	var b strings.Builder
	err := walkTemplate(tmpl, value, func(s string) error {
		b.WriteString(s)
		return nil
	})
	if err != nil {
		return "", err
	}
	return b.String(), nil
}

// walkTemplate emits the literal pieces of tmpl and the substituted values
// in order. An error stops the walk before it reads the next placeholder.
func walkTemplate(tmpl string, value func(string) (string, error), emit func(string) error) error {
	for {
		m := templateRE.FindStringSubmatchIndex(tmpl)
		if m == nil {
			return emit(tmpl)
		}
		if err := emit(tmpl[:m[0]]); err != nil {
			return err
		}
		part := "${"
		if m[2] >= 0 {
			var err error
			part, err = value(tmpl[m[2]:m[3]])
			if err != nil {
				return err
			}
		}
		if err := emit(part); err != nil {
			return err
		}
		tmpl = tmpl[m[1]:]
	}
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

// param returns the value of a customPredicate parameter written as raw: the
// placeholder its first word names when that word starts with subject. or
// is resourceType, the text resource for the bare word resource, and null
// for any other word. A boolean or null goes in as it is. A parameter that
// is not JSON, is a list or an object, or has an empty first word, such as
// "" or a text with a leading space, fails the filter.
func (s *substituter) param(raw string, pass int) (jsonvalue.Value, error) {
	word, v, err := paramWord(raw)
	if err != nil || word == "" {
		return v, err
	}
	if got, ok := s.params[word]; ok {
		return got, nil
	}
	sv, err := s.source(word, pass)
	if err != nil {
		return nil, err
	}
	v = paramValue(sv)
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

// paramWord returns the placeholder that the customPredicate parameter
// written as raw reads, as [substituter.param] reads it, or, where it reads
// none, an empty word and the value it goes in as. A parameter that fails
// the filter wherever its rule is reached gives a [paramFault].
func paramWord(raw string) (word string, v jsonvalue.Value, err error) {
	v, err = jsonvalue.Decode([]byte(raw))
	if err != nil {
		return "", nil, paramFault("is not JSON")
	}
	var src string
	switch x := v.(type) {
	case nil, bool:
		return "", x, nil
	case jsonvalue.Number:
		src = string(x)
	case string:
		src = x
	case []jsonvalue.Value:
		return "", nil, paramFault("is a list")
	default:
		return "", nil, paramFault("is an object")
	}
	word, _, _ = strings.Cut(src, " ")
	switch {
	case word == "":
		return "", nil, paramFault("has an empty first word, which names no source")
	case word == "resource":
		return "", word, nil
	case !strings.HasPrefix(word, "subject.") && word != "resourceType":
		return "", nil, nil
	}
	return word, nil, nil
}

// paramFault says why a customPredicate parameter fails the filter wherever
// its rule is reached, as the end of a sentence that names the parameter. It
// matches [errDenyAll] under [errors.Is].
type paramFault string

func (f paramFault) Error() string { return string(f) }

// Is reports whether target is errDenyAll.
func (f paramFault) Is(target error) bool { return target == errDenyAll }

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
