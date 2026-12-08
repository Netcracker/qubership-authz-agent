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
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/badrequest"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// Resolved is the value of one operand on a request, as the specification's
// Ctx.resolve gives it: a state and, in state VALUE, the value.
type Resolved struct {
	State spectables.State
	Value jsonvalue.Value
	// PIPList marks a list that a HEADER, GENERAL, or FILTERED PIP builds
	// from an answer of several values; it has class pip_list whatever its
	// elements are. A HEADER list holds two or more strings. A GENERAL or
	// FILTERED list holds two or more values of any type, or, where the
	// answer repeats one list, that list's elements, however many.
	PIPList bool
}

// Request is what the projection reads of a check/resource request: the
// body, which gives the operation, the resource type, and the document a
// lazily read resource path reads, and the resolved values of the other
// operands. [Module.Resolve] resolves the operands of the resource.
type Request struct {
	Body  Body
	Roles []string
	M2M   bool
	// Values holds the resolved value of each operand but the operation, the
	// resource type, the pass values, and the lazily read resource paths, by
	// [Ref.Key].
	Values map[string]Resolved
	// Scope is the subject's permission scope that an iterate runs over,
	// read when the module iterates ([Module.Iterates]).
	Scope *Scope
	// Tenant, Anonymous, Claims, and Headers are what the call of a
	// GENERAL or FILTERED PIP reads besides Values and Body: the tenant of
	// the request, which goes into the header Tenant; whether the request
	// names an anonymous subject; the claims of the subject's token, nil
	// for none; and the request's headers by lower-case name, which a
	// declaration forwards and a HEADER placeholder reads.
	Tenant    string
	Anonymous bool
	Claims    *jsonvalue.Object
	Headers   map[string]string
	// IncomingToken is the Incoming-Token header of the request as sent,
	// which a declaration that names it forwards; "" for none. Headers
	// leaves it out, so no HEADER PIP reads it.
	IncomingToken string
	// Entitlements is the base URL of the entitlements service, which
	// subject.entitledResources calls; empty fails such an operand.
	Entitlements string
}

// Scope is the permission scope of a request's subject as the passes of an
// iterate read it.
type Scope struct {
	// Failed is set when the permission scope cannot be read.
	Failed bool
	// Passes holds, for each assignment of the scope in order, the resolved
	// value of each subject.permissionScope.<key> operand in that pass, by
	// [Ref.Key].
	Passes []map[string]Resolved
	// grants holds each pass's values by scope key, which a placeholder of
	// a filter predicate reads.
	grants []map[string][]jsonvalue.Value
	// charge counts n bytes of the records of the pass values against the
	// memory of the answers of the decision request ([regobuiltins.Charge])
	// and reports whether they fit; release gives n bytes back. A scope
	// without them, one not read from a call, admits every record.
	charge  func(n int) bool
	release func(n int)
}

// admit counts the n bytes of a record of a pass value against the memory of
// the decision request of s, and reports whether they fit.
func (s *Scope) admit(n int) bool { return s.charge == nil || s.charge(n) }

// giveBack returns the n bytes admit counted for the records of passes the
// input dropped.
func (s *Scope) giveBack(n int) {
	if s.release != nil {
		s.release(n)
	}
}

// Record is the value record of a reference, as the module reads it.
// ElementKeys, ElementOwnKeys, ElementStringKeys, TextKey, EqAlts, EqIndex,
// ElementAlts, ElementIndex, SubsetIndex, EqIDs, and SubsetIDs are set only
// where the module reads them ([Ref.read]).
type Record struct {
	State string
	Class string
	// Key, ValueKey, and MatchKey are the tokens two scalars are equal by
	// (scalarTokens): Key is the folded text of a string or a boolean and N
	// followed by the value of a number, ValueKey is set for a string, and
	// MatchKey for a number and a string that BigDecimal reads. The ValueKey
	// of a string that BigDecimal does not read is the bare prefix S, which
	// no token equals.
	Key, ValueKey, MatchKey *string
	// ElementKeys holds the match tokens of the elements of a list that are
	// not null, a list or an object among them by its folded
	// [legacyvalue.StructureText], or
	// those of a value read as a list of one; ElementOwnKeys holds their own
	// tokens.
	ElementKeys, ElementOwnKeys []string
	// ElementStringKeys holds the folded text of each string element of a
	// list or of a value read as a list of one: the keys a list or an object
	// on the left of IN is matched against by its TextKey. An element that is
	// a list or an object is not among them, though ElementKeys holds its
	// text, since legacy matches a structure only by a string's text.
	ElementStringKeys []string
	Text              *string
	Segments          []string
	// HasNull is set for a list that holds a null element; its keys leave the
	// null out.
	HasNull bool
	// TextKey is the key of the text a string equals a list or an object by
	// ([legacyvalue.StructureText]).
	TextKey *string
	// Length is the number of elements of a list, null elements included.
	Length *int
	// EqAlts and EqIndex are what == compares two lists or two objects by
	// (eqElements): the deeps of the elements of a list, null included, or
	// of an object as the one element, and their index.
	EqAlts  []deep
	EqIndex deepIndex
	// ElementAlts and ElementIndex are what IN, CONTAINS, CONTAINS ANY, and IS
	// SUBSET compare the elements of a list, or of a value read as a list of
	// one, by when a list or an object takes part: two elements are equal
	// exactly when a deep of one in ElementAlts is in the ElementIndex of the
	// other (elementAlts, elementIndex).
	ElementAlts  [][]deep
	ElementIndex deepIndex
	// Number is the number <, <=, >, and >= compare a string or a scalar by,
	// nil for a value they read as no number.
	Number *jsonvalue.Decimal
	// BeyondDouble is the text of a number beyond the range of a double,
	// Infinity or -Infinity, which MATCH reads (matchBeyondDouble); nil for
	// any other value.
	BeyondDouble *string
	// SubsetIndex is the index IS SUBSET compares the ElementAlts of its
	// left operand with: the ElementIndex of the value without objects.
	SubsetIndex deepIndex
	// EqIDs and SubsetIDs are what == and IS SUBSET look the elements of
	// the item's list up in where the list on the left is shared by the items
	// of a bulk and the one on the right differs per item ([sharedLeft],
	// eqIDs, subsetIDs).
	EqIDs, SubsetIDs *idIndex
	// TooBig is set where the value is over a limit of recordLimits
	// ([overLimits]), or where an index of it the module reads is too big to
	// look up in linear time ([deepIndex.overShape]). The record then holds
	// only its state and what [Record.err] names. Where the request carries the value, the request
	// fails with [Record.err]; any other value comes from a source, which then
	// reads as failed ([sourceRecord], and [Input.ScopeFailed] for a pass of
	// the permission scope).
	TooBig bool
	// tooBig tells [Record.err] what made a value TooBig: the limit of
	// [overLimits] it is over, otherwise the value and the shape of its index
	// that is too big.
	tooBig struct {
		over  overLimit
		value jsonvalue.Value
		shape string
	}
	// outsideKind is the kind of an operand whose state lies outside the
	// domain of the kind, or, for an operand of the request body, whose
	// class lies outside it; it is empty otherwise. For a state the record
	// holds the state alone, and for a class it holds the state and the
	// class ([record]).
	outsideKind spectables.Kind
}

// Input is the projection of a request into the input of a module.
type Input struct {
	// Records holds the record of each reference by its ID, network PIPs
	// included, pass values and lazy paths not. The input of an item of a
	// bulk request holds the item's own records only ([Bulk.Item]).
	Records       map[string]Record
	FoldedRoles   []string
	M2M           bool
	SubjectGroups []string
	// Passes holds the records of the pass values of each pass, by
	// reference ID; ScopeFailed is [Scope.Failed].
	Passes      []map[string]Record
	ScopeFailed bool
	resource    jsonvalue.Value
	docs        *regobuiltins.Documents
	refs        []*Ref
	// paths holds the record terms of the lazily read paths of resource
	// whose index the module reads, which [Input.checkPaths] built and
	// nc.resource_path returns. selections holds the value at each other
	// lazily read path, which checkPaths selected to count its elements and
	// from which nc.resource_path builds the record where evaluation reaches
	// it.
	paths      map[pathKey]*ast.Term
	selections map[string]Resolved
	// view is what the input of a bulk item shares with the other items that
	// carry its resource ([Bulk.Item]); nil elsewhere.
	view *resourceView
	// records holds the records of the answers of sources the input of a
	// single request reads ([Project]); an item of a bulk request uses those
	// of its [Bulk] instead.
	records *records
	// calls holds the q of each GENERAL or FILTERED PIP by reference ID,
	// the member pip_requests of the input; nil for a module without one.
	// pipValues holds the values [Request.Values] gave those PIPs, by
	// reference ID, for a replay of their calls.
	calls     ast.Object
	pipValues map[string]Resolved
	// bulk is set on the input of an item of a bulk request, whose Records
	// then hold the item's own records only ([Bulk.Item]).
	bulk *Bulk
	// failed names the sources whose value failed in the projection
	// ([Input.FailedSources]).
	failed []string
	// refused holds the values of sources the projection refused, which
	// [Input.Context] counts once per decision request; the items of a bulk
	// request share it with the input of their subject.
	refused *refusals
}

// refusals are the sources whose values a projection refused before the ctx
// of their decision request is known, one entry per value, and how many of
// them [refusals.note] counted. A nil *refusals holds none. Only
// [Input.Context] counts them, so where [Project] fails after a refusal,
// such as on a value of the request over a limit, the refusal is never
// counted: no decision reads the source.
type refusals struct {
	mu    sync.Mutex
	list  []refusedSource
	noted int
}

// refusedSource is a source and what the agent refused of a value of it.
type refusedSource struct {
	pip string
	refusal
}

// add adds the refusal r of a value of the source pip; a nil rs, of an input
// that [Project] did not build, drops it.
func (rs *refusals) add(pip string, r refusal) {
	if rs == nil {
		return
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.list = append(rs.list, refusedSource{pip, r})
}

// note counts under ctx each refusal of rs it has not counted yet
// ([refusal.note]).
func (rs *refusals) note(ctx context.Context) {
	if rs == nil {
		return
	}
	rs.mu.Lock()
	todo := rs.list[rs.noted:]
	rs.noted = len(rs.list)
	rs.mu.Unlock()
	for _, r := range todo {
		r.note(ctx, r.pip)
	}
}

// refusal is what the agent refused of an answer of a source after its call
// counted under the outcome ok: the reason of
// authz_agent_pip_answers_refused_total, one of the Refused constants of
// [regobuiltins], and the warning after the name of the source, empty for
// [regobuiltins.RefusedTooBigRecord], whose warning is its own.
type refusal struct {
	reason, why string
}

// note counts r under ctx as a refusal of a value of pip
// ([regobuiltins.NoteRefusedAnswer], [regobuiltins.NoteTooBigRecord]).
func (r refusal) note(ctx context.Context, pip string) {
	if r.reason == regobuiltins.RefusedTooBigRecord {
		regobuiltins.NoteTooBigRecord(ctx, pip)
		return
	}
	regobuiltins.NoteRefusedAnswer(ctx, pip, r.reason, r.why)
}

// refusal is what makes a [Record.TooBig] rec of a value of a source
// refused: a limit of recordLimits, or an index too big to look up.
func (rec Record) refusal() refusal {
	if why, ok := refusedValue[rec.tooBig.over]; ok {
		return refusal{regobuiltins.RefusedTooBigValue, why}
	}
	return refusal{regobuiltins.RefusedIndex, refusedIndex}
}

// class is the class of a value in state VALUE that is not null: the class
// of legacyvalue, with its one class for an object, a nested list, and a list
// with a null element split three ways.
func class(v jsonvalue.Value, lv legacyvalue.Record) spectables.Class {
	switch {
	case lv.State == legacyvalue.StateNullElement:
		return spectables.ClassNullElement
	case lv.State == legacyvalue.StateEmptyColl:
		// the whole resource can be an empty list in state VALUE
		return spectables.ClassList
	case lv.Class == legacyvalue.ClassString:
		return spectables.ClassString
	case lv.Class == legacyvalue.ClassScalar:
		return spectables.ClassScalar
	case lv.Class == legacyvalue.ClassList:
		return spectables.ClassList
	}
	if _, ok := v.(*jsonvalue.Object); ok {
		return spectables.ClassObject
	}
	return spectables.ClassNested
}

// errIndexTooBig fails a request with a value whose index is too big to look
// up in linear time: a request is untrusted input, and its cost has to stay
// linear in its size. [Record.err] wraps it.
var errIndexTooBig = fmt.Errorf("a list holds too many elements that are equal and written differently, such as "+
	"the numbers \"1\", \"1.0\", and \"01\" written as strings, or a list and the string that spells it, such as "+
	"[\"a\"] and \"[a]\", so looking a value up among its elements would take more than %d steps; the limit "+
	"keeps the cost of a request linear in its size, and writing equal elements the same way, such as \"1\" "+
	"everywhere, stays below it", maxLookup)

// maxValueElements bounds the elements of one value that a record is built
// of: the elements of its lists and the members of its objects, counted at
// every level of nesting. A record keeps several terms for each element, about
// 1.5 KB in all where the module reads every index, so without the bound a
// request body or a PIP answer of a few MiB would build a record of
// gigabytes. maxTextBytes and maxValueText bound the memory that grows with
// the bytes of its texts. A subject's 1200 permissions stay far below
// maxValueElements.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxValueElements = 10000

// maxTextBytes bounds the bytes of each string, member key, and number of a
// value that a record is built of. A record keeps the text of an element
// several times over, in its terms and in the keys of its indexes, so a
// record took about 7 times the bytes of one long string at its peak.
// Conditions compare names, identifiers, and codes, which stay far below it.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxTextBytes = 64 << 10

// maxValueText bounds the bytes of all the strings, member keys, and numbers
// of a value that a record is built of, counted at every level of nesting.
// Without it, a value within maxValueElements and maxTextBytes, such as
// 10000 strings of 3 KiB, built a record that kept about 151 MB and
// allocated 401 MB; at the bound the worst shape measured, 10000
// strings of 100 bytes, keeps about 18 MB and allocates 34 MB. 10000 UUIDs
// take about 360 KB of it.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxValueText = 1 << 20

// errTooManyElements fails a request that carries a value of more than
// maxValueElements elements. [Record.err] wraps it.
var errTooManyElements = fmt.Errorf("a value a condition reads holds more than %d elements, counting the "+
	"elements of nested lists and the members of objects; the limit bounds the memory that comparing a value "+
	"takes", maxValueElements)

// errTextTooLong fails a request that carries a value with a string, a member
// key, or a number of more than maxTextBytes bytes. [Record.err] wraps it.
var errTextTooLong = fmt.Errorf("a value a condition reads holds a string, a member key, or a number of more "+
	"than %d bytes; the limit bounds the memory that comparing a value takes", maxTextBytes)

// errTooMuchText fails a request that carries a value whose strings, member
// keys, and numbers take more than maxValueText bytes in all. [Record.err]
// wraps it.
var errTooMuchText = fmt.Errorf("a value a condition reads holds more than %d bytes of strings, member keys, "+
	"and numbers in all, counting those of nested lists and objects; the limit bounds the memory that "+
	"comparing a value takes", maxValueText)

// overLimit names the limit of a value that a record is not built of.
type overLimit int

const (
	// withinLimits is a value a record can be built of.
	withinLimits overLimit = iota
	// overElements is a value of more elements than the limit allows.
	overElements
	// overText is a value with a string, a member key, or a number longer
	// than the limit allows.
	overText
	// overTotal is a value whose strings, member keys, and numbers are longer
	// in all than the limit allows.
	overTotal
)

// valueLimits are the limits of a value that a record is built of.
type valueLimits struct {
	// elements bounds the elements of its lists and the members of its
	// objects, text the bytes of each string, member key, and number, and
	// total the bytes of all of them, each counted at every level of nesting.
	elements, text, total int
}

// recordLimits are the limits of every value that a record is built of.
var recordLimits = valueLimits{elements: maxValueElements, text: maxTextBytes, total: maxValueText}

// overLimits reports which of the limits in l the value v is over, checking
// the length of each text before it adds the text to the total. It stops at the first limit it
// finds v over, so its cost is bounded by l.elements and not by the size of
// v.
func overLimits(v jsonvalue.Value, l valueLimits) overLimit {
	n, total := 0, 0
	addText := func(size int) overLimit {
		if size > l.text {
			return overText
		}
		if total += size; total > l.total {
			return overTotal
		}
		return withinLimits
	}
	pending := []jsonvalue.Value{v}
	for len(pending) > 0 {
		x := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch x := x.(type) {
		case string:
			if over := addText(len(x)); over != withinLimits {
				return over
			}
		case jsonvalue.Number:
			if over := addText(len(x)); over != withinLimits {
				return over
			}
		case []jsonvalue.Value:
			if n += len(x); n > l.elements {
				return overElements
			}
			pending = append(pending, x...)
		case *jsonvalue.Object:
			if n += x.Len(); n > l.elements {
				return overElements
			}
			for _, k := range x.Keys() {
				if over := addText(len(k)); over != withinLimits {
					return over
				}
				e, _ := x.Get(k)
				pending = append(pending, e)
			}
		}
	}
	return withinLimits
}

// maxNamedElements is how many of the elements that make a value too big
// [Record.err] names.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxNamedElements = 4

// maxElementText is how many bytes of the JSON text of each element that
// [Record.err] names it quotes.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxElementText = 40

// namedElements lists the first maxNamedElements spellings among es as JSON,
// each once, and then "and N more", where N counts the other spellings. An
// index files elements written alike under one entry, so only distinct
// spellings make a value too big. A text over maxElementText bytes keeps its
// first and last halves of that, since spellings of one number differ at
// either end.
func namedElements(es []jsonvalue.Value) string {
	var spellings []string
	seen := map[string]bool{}
	for _, e := range es {
		if text := jsonvalue.Encode(e); !seen[text] {
			seen[text] = true
			spellings = append(spellings, text)
		}
	}
	var names []string
	for _, text := range spellings[:min(len(spellings), maxNamedElements)] {
		if half := maxElementText / 2; len(text) > maxElementText {
			text = strings.ToValidUTF8(text[:half], "") + "…" + strings.ToValidUTF8(text[len(text)-half:], "")
		}
		names = append(names, text)
	}
	if rest := len(spellings) - len(names); rest > 0 {
		names = append(names, fmt.Sprintf("and %d more", rest))
	}
	return strings.Join(names, ", ")
}

// fromSource reports whether a source gives the value of r: the tenant's
// mapping tables give subject.permissions, and the module calls a GENERAL or
// FILTERED PIP and the entitlements service. Such a value over a limit reads
// as the source's failure ([sourceRecord]). The request carries the value of
// any other reference with a record, in its body, its token, or its headers,
// and that value over a limit is the caller's error, a [badrequest.Error].
func fromSource(r *Ref) bool {
	return r.pip != nil || r.ent != nil || r.Kind == spectables.KindSubjPermissions
}

// errOutsideDomain fails a request in which an operand has a state the domain
// of its kind does not hold, or an operand of the request body a class it
// does not hold. The module has a leaf for each point of the domain alone, so
// such an operand would make its leaves neither true, false, nor failed. A
// resolver of the agent gives the state, and the class of every value of the
// request body lies in the domain of its kind.
var errOutsideDomain = errors.New("a resolver of the agent gave an operand a state or a class its kind does not hold; report it as a defect of the agent")

// kindState is a state of an operand of a kind.
type kindState struct {
	kind  spectables.Kind
	state spectables.State
}

// knownOutsideDomain lists the states outside the domain of a kind that a
// resolver gives on purpose until the defect named beside each is fixed;
// record keeps such a state rather than failing the request, and the module
// reads where such a record lies ([gen.outside]).
// TestResolvedStatesStayInTheDomainOfTheirKind fails on an entry no resolver
// gives any more.
var knownOutsideDomain = map[kindState]string{}

// keepsOutsideState reports whether knownOutsideDomain lists a state of kind.
func keepsOutsideState(kind spectables.Kind) bool {
	for ks := range knownOutsideDomain {
		if ks.kind == kind {
			return true
		}
	}
	return false
}

// inDomain reports whether r may hold state s: s is a state of the domain
// of r's kind, or knownOutsideDomain lists it. A reference that a built-in
// function rebuilds from its options carries no domain and holds any state.
func inDomain(r *Ref, s spectables.State) bool {
	if len(r.domain.States) == 0 || slices.Contains(r.domain.States, s) {
		return true
	}
	_, known := knownOutsideDomain[kindState{r.Kind, s}]
	return known
}

// record returns the record of v as r reads it, or a [Record.TooBig] one. A
// state that r may not hold ([inDomain]), or a class outside the domain of an
// operand the request body holds ([resourceOperand]), gives a record that
// holds the state and the class alone and fails the request ([Record.err]).
// A value over a limit of recordLimits ([overLimits]) is TooBig before any
// of its record is built, so the limits hold the memory of the build too.
func record(r *Ref, v Resolved) Record {
	if !inDomain(r, v.State) {
		return Record{State: string(v.State), outsideKind: r.Kind}
	}
	if over := overLimits(v.Value, recordLimits); over != withinLimits {
		big := Record{State: string(v.State), TooBig: true}
		big.tooBig.over = over
		return big
	}
	rec := buildRecord(r, v)
	if rec.State == string(spectables.StateValue) && resourceOperand(r) && len(r.domain.Classes) > 0 &&
		!slices.Contains(r.domain.Classes, spectables.Class(rec.Class)) {
		return Record{State: rec.State, Class: rec.Class, outsideKind: r.Kind}
	}
	for _, ix := range []struct {
		field     string
		overShape func() (string, bool)
	}{
		{fieldEqIndex, rec.EqIndex.overShape}, {fieldElementIndex, rec.ElementIndex.overShape},
		{fieldSubsetIndex, rec.SubsetIndex.overShape}, {fieldEqIDs, rec.EqIDs.overShape},
		{fieldSubsetIDs, rec.SubsetIDs.overShape},
	} {
		if !r.reads(ix.field) {
			continue
		}
		if shape, over := ix.overShape(); over {
			big := Record{State: rec.State, TooBig: true}
			big.tooBig.value, big.tooBig.shape = v.Value, shape
			return big
		}
	}
	return rec
}

// err is the error of a request that holds rec, read as name. It is nil for
// a valid rec. For a TooBig rec, a value the request carries, it is a
// [badrequest.Error] that wraps errTooManyElements, errTextTooLong, or
// errTooMuchText, or one that wraps errIndexTooBig and names the elements
// that made the index too big. For a state outside the domain of its kind, or
// the class of an operand of the request body outside it, it wraps
// errOutsideDomain.
func (rec Record) err(name string) error {
	if rec.outsideKind != "" && rec.Class != "" {
		return fmt.Errorf("the value of %s is of class %s, outside the domain of kind %s: %w",
			name, rec.Class, rec.outsideKind, errOutsideDomain)
	}
	if rec.outsideKind != "" {
		return fmt.Errorf("the value of %s is in state %s, outside the domain of kind %s: %w",
			name, rec.State, rec.outsideKind, errOutsideDomain)
	}
	if rec.tooBig.over != withinLimits {
		limit := errTooManyElements
		switch rec.tooBig.over {
		case overText:
			limit = errTextTooLong
		case overTotal:
			limit = errTooMuchText
		}
		err := fmt.Errorf("the value of %s: %w", name, limit)
		return &badrequest.Error{Message: err.Error(), Err: err}
	}
	if rec.TooBig {
		err := fmt.Errorf("the value of %s, whose elements %s compare equal to one value: %w",
			name, namedElements(sharingShape(rec.tooBig.value, rec.tooBig.shape)), errIndexTooBig)
		return &badrequest.Error{Message: err.Error(), Err: err}
	}
	return nil
}

// checkRoles fails where the roles of the request, which a simplified policy
// reads without a record, are over a limit of recordLimits, as the record of
// subject.roles would be in a condition.
func checkRoles(roles []string) error {
	var rec Record
	rec.tooBig.over = overRoleLimits(roles)
	return rec.err("subject.roles")
}

// overRoleLimits is [overLimits] of the roles of a request as a list of
// strings, counted without building the list.
func overRoleLimits(roles []string) overLimit {
	if len(roles) > recordLimits.elements {
		return overElements
	}
	total := 0
	for _, r := range roles {
		total += len(r)
		switch {
		case len(r) > recordLimits.text:
			return overText
		case total > recordLimits.total:
			return overTotal
		}
	}
	return withinLimits
}

// pathKey is a lazily read path and the fields the module reads of it.
type pathKey struct {
	path string
	read fieldSet
}

// checkPaths fails where the value at a lazily read path of the resource is
// over a limit of recordLimits ([overLimits]), or has an index the
// module reads that is too big to look up. It keeps the record of each path
// whose index the module reads, and the selected value of every other path,
// so that nc.resource_path does not select a path again and builds no record
// that evaluation does not reach. The module reads the record of a path only
// where evaluation reaches it, so without the check an alternative of an OR
// ahead of it would decide whether the request fails.
func (in *Input) checkPaths() error {
	for _, r := range in.refs {
		if r.Path == "" {
			continue
		}
		p, err := regobuiltins.CompilePath(r.Path)
		if err != nil {
			// nc.resource_path fails on it the same way
			continue
		}
		v := selection(in.resource, p)
		if !r.reads(fieldEqIndex, fieldElementIndex, fieldSubsetIndex, fieldEqIDs, fieldSubsetIDs) &&
			overLimits(v.Value, recordLimits) == withinLimits {
			if in.selections == nil {
				in.selections = map[string]Resolved{}
			}
			in.selections[r.Path] = v
			continue
		}
		rec := record(&Ref{Kind: spectables.KindResJSONPath, read: r.read}, v)
		if err := rec.err(r.ID); err != nil {
			return err
		}
		if in.paths == nil {
			in.paths = map[pathKey]*ast.Term{}
		}
		in.paths[pathKey{r.Path, r.read}] = rec.term()
	}
	return nil
}

// sourceRecord is the record of a value a source gave: the tenant's mapping
// tables, a GENERAL or FILTERED PIP, the entitlements service, or the
// permission scope. Such a value too big to compare reads as the source's
// failure, the ERROR state of a call that failed, so the answer of a source
// the module calls does not depend on whether evaluation reaches the call,
// and the items of a bulk request that do not read the value are decided as
// usual. Where the record ends in state ERROR, whatever made it so, it calls
// failed, which names the source in the reason of a denial; where the value
// was too big, it calls refused first with what made it so ([Record.refusal]).
func sourceRecord(r *Ref, v Resolved, failed func(), refused func(refusal)) Record {
	rec := record(r, v)
	if rec.TooBig {
		refused(rec.refusal())
		rec = record(r, Resolved{State: spectables.StateError})
	}
	if rec.State == string(spectables.StateError) {
		failed()
	}
	return rec
}

// refusedIndex is the warning of a value of a source refused for
// [regobuiltins.RefusedIndex], after the name of the source. It names no
// element: the elements come from the source, and the log is not the place
// for its data.
var refusedIndex = fmt.Sprintf("a value of the source holds a list whose elements are equal and written "+
	"differently, such as the numbers \"1\" and \"1.0\" written as strings, so looking a value up among them "+
	"would take more than %d steps, and the source fails for this decision request; make the source write "+
	"equal elements the same way", maxLookup)

// refusedValue is the warning of a value of a source refused for
// [regobuiltins.RefusedTooBigValue] by each limit of recordLimits, after the
// name of the source.
var refusedValue = map[overLimit]string{
	overElements: fmt.Sprintf("a value of the source holds more than %d elements, counting the elements of "+
		"nested lists and the members of objects", maxValueElements) + refusedValueEnd,
	overText: fmt.Sprintf("a value of the source holds a string, a member key, or a number of more than %d "+
		"bytes", maxTextBytes) + refusedValueEnd,
	overTotal: fmt.Sprintf("a value of the source holds more than %d bytes of strings, member keys, and "+
		"numbers in all", maxValueText) + refusedValueEnd,
}

// refusedValueEnd ends each warning of refusedValue.
const refusedValueEnd = ", so the source fails for this decision request; the limit bounds the memory that " +
	"comparing a value takes, so make the source answer only the values the policies read"

// projectRecord is the record of r the projection builds before evaluation,
// or the error of a request with a value too big to compare or a state
// outside the domain of r's kind. A source whose record ends in state ERROR
// is added to in's failed sources.
func (in *Input) projectRecord(r *Ref, v Resolved) (Record, error) {
	var rec Record
	if fromSource(r) {
		rec = sourceRecord(r, v, func() { in.failSource(sourceName(r)) }, func(rf refusal) { in.refused.add(sourceName(r), rf) })
	} else {
		rec = record(r, v)
	}
	return rec, rec.err(r.ID)
}

// sourceName is the name the reason of a denial gives the source of r, a
// reference that reads one ([fromSource]): the name of its PIP, that of the
// entitlements service, or subject.permissions.
func sourceName(r *Ref) string {
	switch {
	case r.pip != nil:
		return r.pip.Name
	case r.ent != nil:
		return entitlementsPIP
	}
	return r.ID
}

// failSource adds name to the sources that failed in the projection of in.
func (in *Input) failSource(name string) {
	if !slices.Contains(in.failed, name) {
		in.failed = append(in.failed, name)
	}
}

// FailedSources returns the names of the sources whose value the projection
// of in read in state ERROR, before evaluation: a value too big to compare
// reads as ERROR, and subject.permissions is also ERROR where the mapping
// tables could not read a key. The permission scope is named where a pass is
// too big to compare or its records do not fit the memory of the answers of
// the decision request ([regobuiltins.Charge]). A source the module calls
// during evaluation is named
// through [regobuiltins.NoteFailed] instead.
func (in *Input) FailedSources() []string {
	return in.failed
}

// pathRecord is the term of the record nc.resource_path returns where the
// projection has not built it, as for a caller of [JSONPathRecord]. A
// builtin's plain error leaves its call undefined, which a negation would
// read as false, so a record that fails the request halts the evaluation.
func pathRecord(r *Ref, name string, v Resolved) (*ast.Term, error) {
	rec := record(r, v)
	if err := rec.err(name); err != nil {
		return nil, rego.NewHaltError(err)
	}
	return rec.term(), nil
}

func buildRecord(r *Ref, v Resolved) Record {
	rec := Record{State: string(v.State)}
	if v.State == spectables.StateSingleOdd {
		// a one-element GENERAL list of null, a boolean, or an object: the
		// collection operators read it as a list
		lv := legacyvalue.OfParts(v.Value, r.parts())
		rec.elementKeys(r, v.Value, lv)
		rec.HasNull = lv.State == legacyvalue.StateNullElement
		rec.elements(r, v.Value)
		rec.subset(r, v.Value)
		return rec
	}
	if v.State == spectables.StateScalarOdd {
		// a number or a boolean GENERAL body: IS SUBSET reads it on the
		// right as a list of one element
		rec.subset(r, v.Value)
		return rec
	}
	if v.State != spectables.StateValue {
		return rec
	}
	if v.Value == nil {
		rec.Class = string(spectables.ClassNull)
		// IS SUBSET reads null on the left as a list of one element that
		// equals nothing
		rec.elements(r, nil)
		rec.subset(r, nil)
		return rec
	}
	lv := legacyvalue.OfParts(v.Value, r.parts())
	cl := class(v.Value, lv)
	if v.PIPList {
		cl = spectables.ClassPIPList
	}
	rec.Class = string(cl)
	rec.elements(r, v.Value)
	rec.subset(r, v.Value)
	switch cl {
	case spectables.ClassString, spectables.ClassScalar:
		t := scalarTokensOfRecord(v.Value, lv)
		rec.Key = &t.key
		if t.valueKey != "" {
			rec.ValueKey = &t.valueKey
		} else if cl == spectables.ClassString {
			// a negation reads a value_key that is not there as undefined
			// rather than unequal, so every string has one
			noValue := valueTokenPrefix
			rec.ValueKey = &noValue
		}
		if t.matchKey != "" {
			rec.MatchKey = &t.matchKey
		}
		if _, ok := v.Value.(jsonvalue.Number); ok && lv.Number == nil {
			// a number beyond the range of a double: its Double text,
			// Infinity, is the only number text BigDecimal does not read
			rec.BeyondDouble = lv.CaseKey
		}
		if r.reads(fieldElementKeys) {
			rec.ElementKeys = t.match()
		}
		if r.reads(fieldElementOwnKeys) {
			rec.ElementOwnKeys = t.own()
		}
		if r.reads(fieldElementStringKeys) {
			rec.ElementStringKeys = []string{}
			if cl == spectables.ClassString {
				rec.ElementStringKeys = []string{t.key}
			}
		}
		rec.Number = lv.Number
	default:
		rec.elementKeys(r, v.Value, lv)
		rec.HasNull = lv.State == legacyvalue.StateNullElement
		if r.reads(fieldTextKey) {
			rec.TextKey = lv.Key
			if rec.TextKey == nil {
				// the record of an empty list carries its state alone
				tk := legacyvalue.Fold(legacyvalue.StructureText(v.Value))
				rec.TextKey = &tk
			}
		}
		if r.reads(fieldEqAlts, fieldEqIndex) {
			rec.EqAlts, rec.EqIndex = eqElements(v.Value, inputNumberValue)
		}
		if r.reads(fieldEqIDs) {
			rec.EqIDs = eqIDs(v.Value, inputNumberValue)
		}
		if l, ok := v.Value.([]jsonvalue.Value); ok {
			n := len(l)
			rec.Length = &n
		}
	}
	if s, ok := v.Value.(string); ok {
		rec.Text = &s
		if r.Segments {
			rec.Segments = strings.Split(s, "/")
		}
	}
	return rec
}

// literalRecord is the record of literal l as a reference would read it, in
// state VALUE, which the domain of every literal kind holds. It holds every
// field a test of a group reads, and reads a number by its own text, as
// [literalSplit] does, where an input reads it as a double.
func literalRecord(l *litVal) Record {
	rec := Record{State: string(spectables.StateValue), Class: string(l.class), ElementKeys: l.keys,
		ElementOwnKeys: l.own, Number: l.num, ElementAlts: l.alts, SubsetIndex: l.subsetIndex,
		ElementIndex: elementIndex(l.value, literalNumberValue, true)}
	if isScalar(l.class) {
		t := scalarTokensOf(l.value, literalNumberValue)
		rec.Key = &t.key
		if t.valueKey != "" {
			rec.ValueKey = &t.valueKey
		} else if l.class == spectables.ClassString {
			noValue := valueTokenPrefix
			rec.ValueKey = &noValue
		}
		if t.matchKey != "" {
			rec.MatchKey = &t.matchKey
		}
	}
	if items, ok := l.value.([]jsonvalue.Value); ok {
		n := len(items)
		rec.Length = &n
	}
	if s, ok := l.value.(string); ok {
		rec.Text = &s
		rec.Segments = strings.Split(s, "/")
	}
	return rec
}

// elementKeys sets ElementKeys, ElementOwnKeys, and ElementStringKeys,
// where the module reads them, for a list, an object, or a SINGLE_ODD value
// v; lv is its record.
func (rec *Record) elementKeys(r *Ref, v jsonvalue.Value, lv legacyvalue.Record) {
	if !r.reads(fieldElementKeys, fieldElementOwnKeys, fieldElementStringKeys) {
		return
	}
	l, ok := v.([]jsonvalue.Value)
	if !ok {
		l = []jsonvalue.Value{v}
	}
	if r.reads(fieldElementStringKeys) {
		rec.ElementStringKeys = stringElementKeys(l, lv.Keys)
	}
	match, own := listTokens(l, lv.Keys)
	if r.reads(fieldElementKeys) {
		rec.ElementKeys = match
	}
	if r.reads(fieldElementOwnKeys) {
		rec.ElementOwnKeys = own
	}
}

// stringElementKeys returns the keys of the string elements of l; keys are
// the [legacyvalue.Record.Keys] of l, one for each element that is not null,
// in the order of l.
func stringElementKeys(l []jsonvalue.Value, keys []string) []string {
	out := []string{}
	j := 0
	for _, e := range l {
		if e == nil {
			continue
		}
		if _, ok := e.(string); ok {
			out = append(out, keys[j])
		}
		j++
	}
	return out
}

// subset sets SubsetIndex, where the module reads it.
func (rec *Record) subset(r *Ref, v jsonvalue.Value) {
	if r.reads(fieldSubsetIndex) {
		rec.SubsetIndex = elementIndex(v, inputNumberValue, false)
	}
	if r.reads(fieldSubsetIDs) {
		rec.SubsetIDs = subsetIDs(v, inputNumberValue)
	}
}

// elements sets ElementAlts and ElementIndex, where the module reads them.
func (rec *Record) elements(r *Ref, v jsonvalue.Value) {
	if !r.reads(fieldElementAlts, fieldElementIndex) {
		return
	}
	rec.ElementAlts = elementAlts(v, inputNumberValue)
	rec.ElementIndex = elementIndex(v, inputNumberValue, true)
}

// Project builds the input of the module for a request. It fails when the
// request lacks the resolved value of an operand the module reads, or the
// permission scope of a module that iterates. A GENERAL or FILTERED PIP
// needs no value, since the module calls it. A value the request carries
// over a limit of recordLimits ([overLimits]), or whose index is
// too big to look up, fails it with a [badrequest.Error], the caller's error
// ([Record.err]).
func Project(m *Module, req Request) (*Input, error) {
	in := &Input{Records: map[string]Record{}, M2M: req.M2M, refs: m.Refs, docs: regobuiltins.NewDocuments(),
		refused: &refusals{},
		records: &records{}}
	if req.Body.HasResource {
		in.resource = req.Body.Resource
	}
	if m.readsRoles {
		if err := checkRoles(req.Roles); err != nil {
			return nil, err
		}
	}
	for _, r := range req.Roles {
		in.FoldedRoles = append(in.FoldedRoles, legacyvalue.Fold(r))
	}
	for _, r := range m.Refs {
		if r.Pass || r.Path != "" {
			continue
		}
		var v Resolved
		switch r.Kind {
		case spectables.KindOperation:
			v = Resolved{State: spectables.StateValue, Value: req.Body.Operation}
		case spectables.KindResourceType:
			v = Resolved{State: spectables.StateValue, Value: req.Body.ResourceType}
		default:
			var ok bool
			if v, ok = req.Values[r.Key]; !ok {
				if r.pip != nil || r.ent != nil {
					// the module calls the PIP itself
					continue
				}
				return nil, fmt.Errorf("no resolved value of %s (%s)", r.Key, r.ID)
			}
		}
		rec, err := in.projectRecord(r, v)
		if err != nil {
			return nil, err
		}
		in.Records[r.ID] = rec
	}
	if req.Body.HasResource {
		if err := in.checkPaths(); err != nil {
			return nil, err
		}
	}
	if m.Iterates {
		if req.Scope == nil {
			return nil, fmt.Errorf("no permission scope for the iterate of the module")
		}
		in.ScopeFailed = req.Scope.Failed
		// the records of the passes count against the memory of the
		// answers of the request once, here, and the items of a bulk
		// request share them ([NewBulk])
		charged := 0
	passes:
		for i, values := range req.Scope.Passes {
			pass := map[string]Record{}
			for _, r := range m.Refs {
				if !r.Pass {
					continue
				}
				v, ok := values[r.Key]
				if !ok {
					return nil, fmt.Errorf("no resolved value of %s (%s) in pass %d", r.Key, r.ID, i)
				}
				rec := record(r, v)
				var refused *refusal
				if rec.TooBig {
					rf := rec.refusal()
					refused = &rf
				} else if err := rec.err(r.ID); err != nil {
					return nil, err
				} else if cost := termCost(rec.term()); !req.Scope.admit(cost) {
					refused = &refusal{reason: regobuiltins.RefusedTooBigRecord}
				} else {
					charged += cost
				}
				if refused != nil {
					// the permission scope is a source too, and an answer
					// too big to compare or to keep reads as one that failed
					req.Scope.giveBack(charged)
					in.ScopeFailed, in.Passes = true, nil
					in.failSource(ScopePIP)
					in.refused.add(ScopePIP, *refused)
					break passes
				}
				pass[r.ID] = rec
			}
			in.Passes = append(in.Passes, pass)
		}
	}
	if err := in.setCalls(m, &req); err != nil {
		return nil, err
	}
	in.SubjectGroups = EvalGroups(m, in)
	return in, nil
}

// setCalls sets in the q of each GENERAL or FILTERED PIP of m on req
// ([pipCall]) and of each operand of the entitlements service ([entCall]).
// It fails where req lacks the value of a subject's operand a request of
// such a PIP reads.
func (in *Input) setCalls(m *Module, req *Request) error {
	for _, k := range m.placeholders {
		if _, ok := req.Values[k]; !ok {
			return fmt.Errorf("no resolved value of %s, which the request of a PIP reads", k)
		}
	}
	for _, r := range m.Refs {
		if r.pip == nil && r.ent == nil {
			continue
		}
		if in.calls == nil {
			in.calls = ast.NewObject()
			in.pipValues = map[string]Resolved{}
		}
		if r.ent != nil {
			in.calls.Insert(strTerm(r.ID), entCall(req))
			continue
		}
		in.calls.Insert(strTerm(r.ID), pipCall(r, req, m.pips))
		if v, ok := req.Values[r.Key]; ok {
			in.pipValues[r.ID] = v
		}
	}
	return nil
}

func strTerm(s string) *ast.Term { return ast.StringTerm(s) }

func strsTerm(ss []string) *ast.Term {
	ts := make([]*ast.Term, len(ss))
	for i, s := range ss {
		ts[i] = ast.StringTerm(s)
	}
	return ast.ArrayTerm(ts...)
}

func (r Record) term() *ast.Term {
	p := newTermPool()
	o := ast.NewObject([2]*ast.Term{strTerm(fieldState), strTerm(r.State)})
	if r.Class != "" {
		o.Insert(strTerm(fieldClass), strTerm(r.Class))
	}
	if r.Key != nil {
		o.Insert(strTerm(fieldKey), strTerm(*r.Key))
	}
	if r.ValueKey != nil {
		o.Insert(strTerm(fieldValueKey), strTerm(*r.ValueKey))
	}
	if r.MatchKey != nil {
		o.Insert(strTerm(fieldMatchKey), strTerm(*r.MatchKey))
	}
	if r.ElementKeys != nil {
		o.Insert(strTerm(fieldElementKeys), p.keysTerm(r.ElementKeys))
	}
	if r.ElementOwnKeys != nil {
		o.Insert(strTerm(fieldElementOwnKeys), p.keysTerm(r.ElementOwnKeys))
	}
	if r.ElementStringKeys != nil {
		o.Insert(strTerm(fieldElementStringKeys), p.keysTerm(r.ElementStringKeys))
	}
	if r.Text != nil {
		o.Insert(strTerm(fieldText), strTerm(*r.Text))
	}
	if r.HasNull {
		o.Insert(strTerm(fieldHasNull), ast.BooleanTerm(true))
	}
	if r.TextKey != nil {
		o.Insert(strTerm(fieldTextKey), strTerm(*r.TextKey))
	}
	if r.EqAlts != nil {
		o.Insert(strTerm(fieldEqAlts), p.deepsTerm(r.EqAlts))
		o.Insert(strTerm(fieldEqIndex), r.EqIndex.termIn(p))
	}
	if r.Length != nil {
		o.Insert(strTerm(fieldLength), p.int(*r.Length))
	}
	if r.ElementAlts != nil {
		o.Insert(strTerm(fieldElementAlts), p.altsTerm(r.ElementAlts))
		o.Insert(strTerm(fieldElementIndex), r.ElementIndex.termIn(p))
	}
	if r.Number != nil {
		o.Insert(strTerm(fieldNumber), orderKey(*r.Number))
	}
	if r.BeyondDouble != nil {
		o.Insert(strTerm(fieldBeyondDouble), strTerm(*r.BeyondDouble))
	}
	if r.SubsetIndex != nil {
		o.Insert(strTerm(fieldSubsetIndex), r.SubsetIndex.termIn(p))
	}
	if r.EqIDs != nil {
		o.Insert(strTerm(fieldEqIDs), r.EqIDs.termIn(p))
	}
	if r.SubsetIDs != nil {
		o.Insert(strTerm(fieldSubsetIDs), r.SubsetIDs.termIn(p))
	}
	return ast.NewTerm(o)
}

// Value returns the input as a Rego value: the maps [recordFields] from a
// reference ID to a field of its record, then folded_roles, m2m,
// subject_groups, scope_passes (the passes, each with the same maps of its
// pass values), scope_failed, for a module with a lazily read resource path
// resource, the document, and for a module with a GENERAL or FILTERED PIP
// pip_requests, the requests of its calls. A network PIP's record is not in
// it: its function pip_<Var> returns it. The input of an item of a bulk
// request also holds shared_passes, true, where the module has rules the
// items share ([Bulk.SharePasses]). Without the member the module walks the
// passes itself.
func (in *Input) Value() ast.Value {
	if in.bulk != nil {
		return in.bulk.value(in)
	}
	o := fieldMaps(in.refs, recordFields, func(r *Ref) (Record, bool) {
		rec, ok := in.Records[r.ID]
		return rec, ok && !r.Network && !r.Pass
	})
	for _, kv := range in.subjectMembers() {
		o.Insert(kv[0], kv[1])
	}
	if in.resourceMember() {
		res := ast.NullTerm()
		if in.resource != nil {
			// a jsonvalue.Value always has a term
			res, _ = in.docs.Term(in.resource)
		}
		o.Insert(strTerm(memberResource), res)
	}
	if in.calls != nil {
		o.Insert(strTerm(memberPIPRequests), ast.NewTerm(in.calls))
	}
	return o
}

// resourceMember reports whether the input carries the member resource: the
// module reads a resource path lazily.
func (in *Input) resourceMember() bool {
	return slices.ContainsFunc(in.refs, func(r *Ref) bool { return r.Path != "" })
}

// subjectMembers returns the members folded_roles, m2m, subject_groups,
// scope_passes, and scope_failed of the input's Value.
func (in *Input) subjectMembers() [][2]*ast.Term {
	passes := make([]*ast.Term, len(in.Passes))
	if len(in.Passes) > 0 {
		// a pass holds the records of pass values alone, so it gets the
		// maps of the fields the module reads of them and no other
		var refs []*Ref
		for _, r := range in.refs {
			if r.Pass {
				refs = append(refs, r)
			}
		}
		fields := emittedFields(refs)
		for i, pass := range in.Passes {
			passes[i] = ast.NewTerm(fieldMaps(refs, fields, func(r *Ref) (Record, bool) {
				rec, ok := pass[r.ID]
				return rec, ok
			}))
		}
	}
	return [][2]*ast.Term{
		{strTerm(memberFoldedRoles), strsTerm(in.FoldedRoles)},
		{strTerm(memberM2M), ast.BooleanTerm(in.M2M)},
		{strTerm(memberSubjectGroups), strsTerm(in.SubjectGroups)},
		{strTerm(memberScopePasses), ast.ArrayTerm(passes...)},
		{strTerm(memberScopeFailed), ast.BooleanTerm(in.ScopeFailed)},
	}
}

// fieldMaps returns the object of the maps named fields from a reference ID
// to a field of its record, for each reference whose record rec gives.
func fieldMaps(refs []*Ref, fields []string, rec func(*Ref) (Record, bool)) ast.Object {
	o := ast.NewObject()
	for f, v := range fieldObjects(refs, fields, rec) {
		o.Insert(strTerm(f), ast.NewTerm(v))
	}
	return o
}

// The names of the fields of a value record, each also the name of the map of
// [fieldMaps] from a reference ID to that field of its record. A module reads
// them as input.<field>, p.<field> in a pass, or p_<Var>.<field>.
const (
	fieldState             = "state"
	fieldClass             = "class"
	fieldKey               = "key"
	fieldValueKey          = "value_key"
	fieldMatchKey          = "match_key"
	fieldElementKeys       = "element_keys"
	fieldElementOwnKeys    = "element_own_keys"
	fieldElementStringKeys = "element_string_keys"
	fieldText              = "text"
	fieldSegments          = "segments"
	fieldSegmentsFromEnd   = "segments_from_end"
	fieldSegmentCount      = "segment_count"
	fieldHasNull           = "has_null"
	fieldTextKey           = "text_key"
	fieldEqAlts            = "eq_alts"
	fieldEqIndex           = "eq_index"
	fieldLength            = "length"
	fieldElementAlts       = "element_alts"
	fieldElementIndex      = "element_index"
	fieldNumber            = "number"
	fieldSubsetIndex       = "subset_index"
	fieldBeyondDouble      = "beyond_double"
	fieldEqIDs             = "eq_ids"
	fieldSubsetIDs         = "subset_ids"
)

// The names of the members of the input besides the maps of [fieldMaps].
const (
	memberFoldedRoles   = "folded_roles"
	memberM2M           = "m2m"
	memberSubjectGroups = "subject_groups"
	memberScopePasses   = "scope_passes"
	memberScopeFailed   = "scope_failed"
	// memberSharedPasses is true in the input of an item of a bulk request
	// whose module has rules the items share ([sharedPasses]): the item reads
	// each such rule through nc.bulk.pass rather than walking the passes.
	memberSharedPasses = "shared_passes"
	// memberSharedPass names, in the input of the query of the passes the
	// items of a bulk request share, the one rule it decides.
	memberSharedPass  = "shared_pass"
	memberResource    = "resource"
	memberPIPRequests = "pip_requests"
)

// recordFields names the maps of [fieldMaps].
var recordFields = []string{fieldState, fieldClass, fieldKey, fieldElementKeys, fieldText, fieldSegments,
	fieldSegmentsFromEnd, fieldSegmentCount, fieldHasNull, fieldTextKey, fieldEqAlts, fieldLength,
	fieldElementAlts, fieldElementIndex, fieldNumber, fieldSubsetIndex,
	fieldBeyondDouble, fieldValueKey, fieldMatchKey, fieldElementOwnKeys, fieldEqIndex, fieldEqIDs, fieldSubsetIDs,
	fieldElementStringKeys}

// fieldSet holds names of recordFields, one bit each, and fieldsKnown.
type fieldSet uint32

// fieldsKnown marks the fieldSet of a reference the generator created.
const fieldsKnown fieldSet = 1 << 31

func fieldBit(f string) fieldSet {
	i := slices.Index(recordFields, f)
	if i < 0 {
		panic("regogen: no record field " + f)
	}
	return 1 << i
}

// has reports whether fs holds one of the fields f, and is true for the
// fieldSet of a reference the generator did not create.
func (fs fieldSet) has(f ...string) bool {
	if fs&fieldsKnown == 0 {
		return true
	}
	for _, x := range f {
		if fs&fieldBit(x) != 0 {
			return true
		}
	}
	return false
}

// reads reports whether the module reads one of the fields fs of r's record,
// and is true for a reference the generator did not create.
func (r *Ref) reads(fs ...string) bool { return r.read.has(fs...) }

// fieldReadRE matches a read of a record field in the text of a module:
// input.<field> or p.<field>, the record of a pass value, then the index of
// the reference where the text names one.
var fieldReadRE = regexp.MustCompile(`\b(?:input|p)\.([a-z][a-z0-9_]*)(\.[A-Za-z_][A-Za-z0-9_]*|\["(?:[^"\\]|\\.)*"\])?`)

// markEmitted sets the emit of each reference to the fields that texts read
// of its record. A field read with no index, of whichever reference, is set
// for every reference.
func markEmitted(refs []*Ref, texts ...string) {
	byIndex := make(map[string]*Ref, len(refs))
	for _, r := range refs {
		r.emit = fieldsKnown
		byIndex[refIndex(r.ID)] = r
	}
	for _, text := range texts {
		for _, m := range fieldReadRE.FindAllStringSubmatch(text, -1) {
			i := slices.Index(recordFields, m[1])
			if i < 0 {
				continue
			}
			if m[2] == "" {
				for _, r := range refs {
					r.emit |= 1 << i
				}
			} else if r, ok := byIndex[m[2]]; ok {
				r.emit |= 1 << i
			}
		}
	}
}

// parts are the parts of the legacyvalue record of a list that the fields
// the module reads of r come from.
func (r *Ref) parts() legacyvalue.Parts {
	if r.read&fieldsKnown == 0 {
		return legacyvalue.AllParts
	}
	var p legacyvalue.Parts
	if r.reads(fieldTextKey) {
		p |= legacyvalue.PartKey
	}
	if r.reads(fieldElementKeys, fieldElementOwnKeys, fieldElementStringKeys) {
		p |= legacyvalue.PartKeys
	}
	return p
}

// fieldObjects returns the maps of [fieldMaps] by their names.
func fieldObjects(refs []*Ref, fields []string, rec func(*Ref) (Record, bool)) map[string]ast.Object {
	out := make(map[string]ast.Object, len(fields))
	for _, f := range fields {
		out[f] = ast.NewObject()
	}
	for _, r := range refs {
		if rec, ok := rec(r); ok {
			id := strTerm(r.ID)
			rec.fields(r.emit, func(f string, v *ast.Term) {
				if o, ok := out[f]; ok {
					o.Insert(id, v)
				}
			})
		}
	}
	return out
}

// emittedFields returns the names of recordFields that the module reads of
// at least one of refs ([markEmitted]). A field the module reads with no
// index is emitted for every reference, so the module finds every entry of
// refs it reads in the map of such a field.
func emittedFields(refs []*Ref) []string {
	var out []string
	for _, f := range recordFields {
		if slices.ContainsFunc(refs, func(r *Ref) bool { return r.emit.has(f) }) {
			out = append(out, f)
		}
	}
	return out
}

// fields calls put with each entry of the record that goes in a map of
// [fieldMaps] that emit holds: the name of the map and the value to store
// under the reference's ID.
func (rec Record) fields(emit fieldSet, put func(field string, v *ast.Term)) {
	p := newTermPool()
	if emit.has(fieldState) {
		put(fieldState, strTerm(rec.State))
	}
	if rec.Class != "" && emit.has(fieldClass) {
		put(fieldClass, strTerm(rec.Class))
	}
	if rec.Key != nil && emit.has(fieldKey) {
		put(fieldKey, strTerm(*rec.Key))
	}
	if rec.ValueKey != nil && emit.has(fieldValueKey) {
		put(fieldValueKey, strTerm(*rec.ValueKey))
	}
	if rec.MatchKey != nil && emit.has(fieldMatchKey) {
		put(fieldMatchKey, strTerm(*rec.MatchKey))
	}
	if rec.ElementKeys != nil && emit.has(fieldElementKeys) {
		put(fieldElementKeys, p.keysTerm(rec.ElementKeys))
	}
	if rec.ElementOwnKeys != nil && emit.has(fieldElementOwnKeys) {
		put(fieldElementOwnKeys, p.keysTerm(rec.ElementOwnKeys))
	}
	if rec.ElementStringKeys != nil && emit.has(fieldElementStringKeys) {
		put(fieldElementStringKeys, p.keysTerm(rec.ElementStringKeys))
	}
	if rec.Text != nil && emit.has(fieldText) {
		put(fieldText, strTerm(*rec.Text))
	}
	if rec.HasNull && emit.has(fieldHasNull) {
		put(fieldHasNull, ast.BooleanTerm(true))
	}
	if rec.TextKey != nil && emit.has(fieldTextKey) {
		put(fieldTextKey, strTerm(*rec.TextKey))
	}
	if rec.EqAlts != nil {
		if emit.has(fieldEqAlts) {
			put(fieldEqAlts, p.deepsTerm(rec.EqAlts))
		}
		if emit.has(fieldEqIndex) {
			put(fieldEqIndex, rec.EqIndex.termIn(p))
		}
	}
	if rec.Length != nil && emit.has(fieldLength) {
		put(fieldLength, p.int(*rec.Length))
	}
	if rec.ElementAlts != nil {
		if emit.has(fieldElementAlts) {
			put(fieldElementAlts, p.altsTerm(rec.ElementAlts))
		}
		if emit.has(fieldElementIndex) {
			put(fieldElementIndex, rec.ElementIndex.termIn(p))
		}
	}
	if rec.Number != nil && emit.has(fieldNumber) {
		put(fieldNumber, orderKey(*rec.Number))
	}
	if rec.BeyondDouble != nil && emit.has(fieldBeyondDouble) {
		put(fieldBeyondDouble, strTerm(*rec.BeyondDouble))
	}
	if rec.SubsetIndex != nil && emit.has(fieldSubsetIndex) {
		put(fieldSubsetIndex, rec.SubsetIndex.termIn(p))
	}
	if rec.EqIDs != nil && emit.has(fieldEqIDs) {
		put(fieldEqIDs, rec.EqIDs.termIn(p))
	}
	if rec.SubsetIDs != nil && emit.has(fieldSubsetIDs) {
		put(fieldSubsetIDs, rec.SubsetIDs.termIn(p))
	}
	if rec.Segments != nil {
		if emit.has(fieldSegments) {
			put(fieldSegments, p.strsTerm(rec.Segments))
		}
		if emit.has(fieldSegmentsFromEnd) {
			rev := slices.Clone(rec.Segments)
			slices.Reverse(rev)
			put(fieldSegmentsFromEnd, p.strsTerm(rev))
		}
		if emit.has(fieldSegmentCount) {
			put(fieldSegmentCount, ast.IntNumberTerm(len(rec.Segments)))
		}
	}
}
