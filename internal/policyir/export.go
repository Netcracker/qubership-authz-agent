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
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"authz-agent/internal/jsonvalue"
)

// Export is the configuration of every tenant that a v3 configuration export
// carries.
type Export struct {
	// Trees maps a tenant ID, exactly as the export writes it, to the tree of
	// that tenant.
	Trees map[string]*Tree
	// Failed maps a tenant ID to the reason no tree of that tenant could be
	// built. Such a tenant has no entry in Trees. A failure at one element
	// of the export is an *ElementError that names the element.
	Failed map[string]error
	// Orphans lists the elements that name no tenant, which belong to no
	// tree, except a top-level set that does not apply, which is listed
	// nowhere.
	Orphans []Element
	// Dropped maps a tenant ID to what its tree leaves out by the rules of
	// [FromRegular], one element per dropped set, unknown key, isolated set,
	// set read once, isolated PIP name, or PIP name read once, with the rule
	// as its reason.
	Dropped map[string][]Element
}

// Element is a top-level policy set or a PIP declaration of the export, with
// what [FromRegular] did to it.
type Element struct {
	// Kind is "policy set" or "pip".
	Kind string
	// Index is the position of the element in its array of the export, or -1
	// for a PIP name, which covers every declaration of the name.
	Index int
	// ID is the policySetId of a set or the name of a PIP declaration, empty
	// when the element has none.
	ID     string
	Reason string
}

// String names the element by its kind, its position, and its ID as
// [quoted] cuts it, followed by the reason, such as
// `policy set 3 "s": status INACTIVE`.
func (e Element) String() string {
	s := e.Kind
	if e.Index >= 0 {
		s += " " + strconv.Itoa(e.Index)
	}
	if e.ID != "" {
		s += " " + quoted(e.ID)
	}
	return s + ": " + e.Reason
}

// Identity returns e with the Index -1. A top-level element inserted ahead
// of e in the export changes the position of e and nothing else, so two loads
// of the export compare their elements by identity. The Reason keeps the
// position of a node it names whose label a sibling shares, as in
// `rule "r" #1`, so a sibling of that label inserted ahead of the node changes
// the identity too.
func (e Element) Identity() Element {
	e.Index = -1
	return e
}

// ElementError is the failure of a tenant at one element of the export. The
// Reason of its Element is the text of Err.
type ElementError struct {
	Element Element
	Err     error
}

func elementError(kind string, i int, id string, err error) *ElementError {
	return &ElementError{Element: Element{Kind: kind, Index: i, ID: id, Reason: err.Error()}, Err: err}
}

func (e *ElementError) Error() string { return e.Element.String() }
func (e *ElementError) Unwrap() error { return e.Err }

// FromRegular reads the documents of GET /access/v3/config/policySets and GET
// /access/v3/config/pips into one tree per tenant. It returns an error only
// when a document is not a JSON object with the array policySets or pips; an
// element that cannot be read fails its own tenant and no other. A key
// matches a field only when spelled exactly as the export spells it, so
// "STATUS" is an unknown key. An unknown key of a set or of a PIP declaration
// that the tree reads is ignored and listed in [Export.Dropped]. A top-level
// set or a PIP declaration whose tenantId is absent, empty, or not a string is
// an orphan; inside a set, an absent or empty tenantId names no tenant.
//
// The export can show a tenant the sets and the PIP declarations of another
// tenant under its own tenantId, and nothing in the export tells them apart
// from the tenant's own. The tree keeps such an element apart instead of
// failing the tenant. A top-level set that applies becomes
// [PolicySet.Isolated] when the tenant has another top-level set that applies
// and has the same policySetId, or when a policy, a rule, or a nested set in it
// names another tenant. Such a set is read only to its policySetId, name,
// domain, externalId, and target; no other key of it fails the tenant or is
// listed as dropped.
// Top-level sets of one tenant and policySetId that are all identical are read
// as the first of them, since whichever is the tenant's own decides alike. A
// PIP name the tenant declares more than once becomes one declaration with
// [PIP.Isolated], unless every declaration of it is identical, which is then
// read once. A MATCH or NOT MATCH pattern whose [Pattern.Regexp] package regexp
// does not compile, and a [RefusedSubject] operand, isolate the node they stand
// in: a policy, by its target or a rule, becomes [Policy.Isolated]; a set, by
// its target, and a set of simplified policies, by a condition, become
// [PolicySet.Isolated]. A text field of a set, a policy, or a rule (its type,
// status, ruleType, target, condition, combiningAlgorithm, or effect) that is
// empty, or that holds only characters up to U+0020, isolates its node the same
// way: such a field of a rule or a policy isolates the policy, and one of a set
// isolates the set. In a set of simplified policies, a field of a rule or a
// policy isolates the set too, whether the target of the set names a resource
// type or is true. Legacy fails to parse a blank target or condition and
// answers 400 to every check of the tenant, where the agent isolates the node
// and the tenant's other nodes decide. The same field left out of the export is
// not blank: an absent algorithm or effect is read as [AlgorithmAbsent] or
// [EffectAbsent], an absent type or ruleType as neither SIMPLIFIED nor
// APPLICABLE_FOR_FRONTEND, and an absent status applies. A node isolated by its
// own target gets the target true. So does a set or a policy the agent does not
// evaluate for another reason, isolated or with [PolicySet.AlwaysFails], whose
// target holds a form [Tree.Unsupported] would list or a condition form the
// reader refuses. The tree keeps any other target of such a node, and the
// generator makes the target true where it does not translate it. Each
// isolation is listed in [Export.Dropped].
//
// Every top-level set applies except one whose status is INACTIVE, DRAFT, or
// ARCHIVED, whatever its type; a nested set applies in any status. A
// top-level set that does not apply is dropped before anything else of it is
// read: it fails no tenant, refuses none, isolates no set that shares its
// policySetId, and is no orphan where it names no tenant. A set of
// type SIMPLIFIED in the shape the PAP writes for simplified policies becomes
// a [SimplifiedGroup] again. That shape is a set with the target
// resourceType == 'T', never true, the algorithm DENY_UNLESS_PERMIT, and neither iterate
// nor nested sets; a policy per operation with the same algorithm and the
// target operation == 'O', or true for ALL; and, for each simplified policy of
// that operation, an ALLOW rule with the target
// subject.roles CONTAINS ANY 'r1','r2', its condition, and its predicates,
// with no customPredicate and no predicate field. Each target is
// the exact text the PAP writes, so a policy target operation == 'ALL' or
// operation EQUALS 'O' is another shape; blank text in a policy or a rule keeps
// the shape and isolates the set. A SIMPLIFIED set of any other shape is
// read as a regular set, except that a set with the target true, which holds
// simplified policies of resourceType ALL, fails its tenant when one of them
// is not a global policy, and is isolated whole for blank text in a policy or a
// rule where the rest of it has the shape above. A set that is isolated fails
// no tenant this way, whatever its policies hold. A rule keeps its querydsl
// template in the field predicate; the export has no field querydslPredicate. A
// PIP with an absent, empty, or null pipType reads as GENERAL. Absent or null
// optional string fields, headers, defaultValue, productMapping, customMapping,
// cacheable, and cachePeriod become empty strings. A headers string array is
// joined with commas into [PIP.Headers]. An absent or null requestAttributes
// becomes a nil map and {} an empty one, while null JSON values inside
// requestAttributes stay as "null". A dropped set is listed in [Export.Dropped].
func FromRegular(policySets, pips []byte) (*Export, error) {
	var setsDoc struct {
		PolicySets *[]json.RawMessage `json:"policySets"`
	}
	if err := decodeExact(policySets, &setsDoc); err != nil {
		return nil, fmt.Errorf("policy sets export: %w", err)
	}
	if setsDoc.PolicySets == nil {
		return nil, errors.New("policy sets export: no policySets array")
	}
	var pipsDoc struct {
		PIPs *[]json.RawMessage `json:"pips"`
	}
	if err := decodeExact(pips, &pipsDoc); err != nil {
		return nil, fmt.Errorf("PIP export: %w", err)
	}
	if pipsDoc.PIPs == nil {
		return nil, errors.New("PIP export: no pips array")
	}

	type tenant struct {
		simplified []*SimplifiedGroup
		sets       []*PolicySet
		pips       []*PIP
		// pipCount counts the declarations of each PIP name.
		pipCount map[string]int
		// setCount counts the top-level sets of each policySetId that
		// apply, except that it is 1 for sets that are read once as
		// identical.
		setCount map[string]int
		vars     int
		err      error
	}
	tenants := map[string]*tenant{}
	var order []string
	out := &Export{Trees: map[string]*Tree{}, Failed: map[string]error{}, Dropped: map[string][]Element{}}
	get := func(kind string, i int, id string, head *exportHead) *tenant {
		if head.TenantID == nil || *head.TenantID == "" {
			out.Orphans = append(out.Orphans, Element{Kind: kind, Index: i, ID: id,
				Reason: "tenantId absent, empty, or not a string"})
			return nil
		}
		t, ok := tenants[*head.TenantID]
		if !ok {
			t = &tenant{pipCount: map[string]int{}, setCount: map[string]int{}}
			tenants[*head.TenantID] = t
			order = append(order, *head.TenantID)
		}
		return t
	}

	heads := make([]*exportHead, len(*setsDoc.PolicySets))
	// applies holds for a top-level set whose status lets it apply. A set
	// that does not apply is dropped before any check of the export reads
	// it, so it counts toward no policySetId either.
	applies := make([]bool, len(*setsDoc.PolicySets))
	type setKey struct{ tenant, id string }
	sameID := map[setKey][]int{}
	for i, raw := range *setsDoc.PolicySets {
		heads[i] = readHead(raw)
		applies[i] = topLevelApplies(heads[i].Status)
		if !applies[i] && (heads[i].TenantID == nil || *heads[i].TenantID == "") {
			continue
		}
		if t := get("policy set", i, heads[i].ID, heads[i]); t != nil && applies[i] {
			t.setCount[heads[i].ID]++
			k := setKey{*heads[i].TenantID, heads[i].ID}
			sameID[k] = append(sameID[k], i)
		}
	}
	// copyOf maps a top-level set to the first set of its tenant and
	// policySetId when every set of that tenant and policySetId is identical
	// to the first: the tenant's own set is then one of them, whichever it is.
	copyOf := map[int]int{}
	for k, idx := range sameID {
		if len(idx) > 1 && identicalSets(*setsDoc.PolicySets, idx) {
			for _, i := range idx[1:] {
				copyOf[i] = idx[0]
			}
			tenants[k.tenant].setCount[k.id] = 1
		}
	}
	for i, raw := range *setsDoc.PolicySets {
		head := heads[i]
		if head.TenantID == nil || *head.TenantID == "" {
			continue
		}
		t := tenants[*head.TenantID]
		if t.err != nil {
			continue
		}
		if !applies[i] {
			id := *head.TenantID
			out.Dropped[id] = append(out.Dropped[id], setElement(i, head, "status "+clip(head.Status)))
			continue
		}
		if _, ok := copyOf[i]; ok {
			id := *head.TenantID
			out.Dropped[id] = append(out.Dropped[id],
				setElement(i, head, "identical to the first top-level set of this policySetId, read once"))
			continue
		}
		// Isolation for the policySetId or the tenant is decided before the
		// typed decode, and such a set is read only to the fields
		// isolatedSet keeps, so a set of another tenant can fail none of the
		// sets of this one.
		reason := ""
		if n := t.setCount[head.ID]; n > 1 {
			reason = fmt.Sprintf("the tenant has %d top-level sets with this policySetId", n)
		} else {
			reason = foreignElement(raw, *head.TenantID)
		}
		if reason != "" {
			id := *head.TenantID
			ps, err := isolatedSet(raw, reason)
			if err != nil {
				t.err = elementError("policy set", i, head.ID, err)
				continue
			}
			out.Dropped[id] = append(out.Dropped[id], setElement(i, head, "isolated: "+reason))
			t.sets = append(t.sets, ps)
			continue
		}
		var s exportSet
		unknown, err := decodeReporting(raw, &s)
		if err != nil {
			t.err = elementError("policy set", i, head.ID, err)
			continue
		}
		s.cutTexts()
		for _, key := range unknown {
			id := *head.TenantID
			out.Dropped[id] = append(out.Dropped[id], setElement(i, head, "unknown key "+key))
		}
		g, ok := simplifiedGroup(&s)
		// global holds for the set of the simplified policies of resourceType
		// ALL, which is read as the regular set it is written as.
		global := ok && *s.Target == SimplifiedSetTarget("ALL")
		if ok {
			why := groupBlank(&s)
			if why == "" && !global {
				why = groupRefused(g)
			}
			if why != "" {
				id := *head.TenantID
				out.Dropped[id] = append(out.Dropped[id], setElement(i, head, "isolated: "+why))
				t.sets = append(t.sets, &PolicySet{
					ID: s.PolicySetID, Name: s.Name, Domain: s.Domain, ExternalID: s.ExternalID,
					Target: isolatedTarget(condition(s.Target, PlaceSetTarget, ""), PlaceSetTarget), Isolated: why,
				})
				continue
			}
			if !global {
				t.simplified = append(t.simplified, g)
				continue
			}
		}
		var notes []string
		b := setBuilder{vars: &t.vars, notes: &notes}
		ps, err := b.set(&s, "")
		if err != nil {
			t.err = elementError("policy set", i, head.ID, err)
			continue
		}
		if why := notGlobal(&s, ps, global); why != "" {
			t.err = elementError("policy set", i, head.ID, errors.New(why))
			continue
		}
		for _, n := range notes {
			id := *head.TenantID
			out.Dropped[id] = append(out.Dropped[id], setElement(i, head, n))
		}
		t.sets = append(t.sets, ps)
	}
	for i, raw := range *pipsDoc.PIPs {
		head := readHead(raw)
		t := get("pip", i, head.Name, head)
		if t == nil || t.err != nil {
			continue
		}
		p, unknown, err := readPIP(raw)
		if err != nil {
			t.err = elementError("pip", i, head.Name, err)
			continue
		}
		for _, key := range unknown {
			id := *head.TenantID
			out.Dropped[id] = append(out.Dropped[id], Element{Kind: "pip", Index: i, ID: p.Name, Reason: "unknown key " + key})
		}
		t.pips = append(t.pips, p)
		t.pipCount[p.Name]++
	}
	for _, id := range order {
		t := tenants[id]
		if t.err != nil {
			out.Failed[id] = t.err
			delete(out.Dropped, id)
			continue
		}
		// identical maps a name the tenant declares more than once to whether
		// every declaration of it equals the first, as [samePIP] compares them:
		// the tenant's own declaration is then one of them, whichever it is.
		identical := map[string]bool{}
		firstPIP := map[string]*PIP{}
		types := map[string][]PIPType{}
		for _, p := range t.pips {
			if !slices.Contains(types[p.Name], p.Type) {
				types[p.Name] = append(types[p.Name], p.Type)
			}
			if f, ok := firstPIP[p.Name]; !ok {
				firstPIP[p.Name], identical[p.Name] = p, true
			} else if !samePIP(f, p) {
				identical[p.Name] = false
			}
		}
		pips := t.pips[:0:0]
		for _, p := range t.pips {
			switch n := t.pipCount[p.Name]; {
			case n == 1:
				pips = append(pips, p)
			case n > 1 && identical[p.Name]:
				out.Dropped[id] = append(out.Dropped[id],
					Element{Kind: "pip", Index: -1, ID: p.Name, Reason: fmt.Sprintf("declared %d times identically, read once", n)})
				pips = append(pips, p)
				t.pipCount[p.Name] = 0
			case n > 1:
				reason := fmt.Sprintf("declared %d times", n)
				out.Dropped[id] = append(out.Dropped[id], Element{Kind: "pip", Index: -1, ID: p.Name, Reason: "isolated: " + reason})
				pips = append(pips, &PIP{Name: p.Name, Isolated: reason, IsolatedTypes: types[p.Name]})
				t.pipCount[p.Name] = 0
			}
		}
		tree, err := NewTree(t.simplified, t.sets, pips)
		if err != nil {
			out.Failed[id] = err
			delete(out.Dropped, id)
			continue
		}
		out.Trees[id] = tree
	}
	return out, nil
}

// identicalSets reports whether the sets of raws at idx read as the same set:
// the decoded sets, with the texts cut as [enumText] cuts them, are equal
// field by field, and the sets have the same unknown keys in any order. The
// parameters of a custom predicate compare as [sameJSON] compares them. A set
// that cannot be read is identical to none.
func identicalSets(raws []json.RawMessage, idx []int) bool {
	var first []byte
	var firstUnknown []string
	var firstParams []map[string]json.RawMessage
	for n, i := range idx {
		var s exportSet
		unknown, err := decodeReporting(raws[i], &s)
		if err != nil {
			return false
		}
		s.cutTexts()
		params := s.takeParams(nil)
		text, err := json.Marshal(s)
		if err != nil {
			return false
		}
		unknown = slices.Sorted(slices.Values(unknown))
		if n == 0 {
			first, firstUnknown, firstParams = text, unknown, params
			continue
		}
		if !bytes.Equal(text, first) || !slices.Equal(firstUnknown, unknown) ||
			!slices.EqualFunc(firstParams, params, sameJSONMap) {
			return false
		}
	}
	return true
}

// takeParams appends to params the parameters of every custom predicate in s
// and in the sets it holds, in document order, and clears them in s. Empty
// parameters are appended as nil: the tree holds no parameters for them, as
// for absent ones.
func (s *exportSet) takeParams(params []map[string]json.RawMessage) []map[string]json.RawMessage {
	for i := range s.Policies {
		for j := range s.Policies[i].Rules {
			if c := s.Policies[i].Rules[j].CustomPredicate; c != nil {
				if len(c.Params) == 0 {
					c.Params = nil
				}
				params = append(params, c.Params)
				c.Params = nil
			}
		}
	}
	for i := range s.PolicySets {
		params = s.PolicySets[i].takeParams(params)
	}
	return params
}

// samePIP reports whether a and b are the same declaration: every field holds
// the same value, and a field that holds JSON text holds the same value as
// [sameJSON] compares them.
func samePIP(a, b *PIP) bool {
	x, y := *a, *b
	for _, f := range [][2]*string{
		{&x.DefaultValue, &y.DefaultValue}, {&x.ProductMapping, &y.ProductMapping},
		{&x.CustomMapping, &y.CustomMapping}, {&x.Cacheable, &y.Cacheable}, {&x.CachePeriod, &y.CachePeriod},
	} {
		if !sameJSON(*f[0], *f[1]) {
			return false
		}
		*f[0], *f[1] = "", ""
	}
	if !sameJSONMap(x.RequestAttributes, y.RequestAttributes) {
		return false
	}
	x.RequestAttributes, y.RequestAttributes = nil, nil
	return reflect.DeepEqual(x, y)
}

// sameJSONMap reports whether a and b are both nil, or both non-nil with the
// same keys, each holding the same value as [sameJSON] compares them.
func sameJSONMap[V ~string | ~[]byte](a, b map[string]V) bool {
	if (a == nil) != (b == nil) || len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok || !sameJSON(string(v), string(w)) {
			return false
		}
	}
	return true
}

// sameJSON reports whether the JSON texts a and b hold the same value as
// [jsonvalue.Decode] reads it: the members of an object compare in document
// order, a number compares by its text, so 1 and 1.0 differ, a string
// compares after its escapes are read, and of repeated members the last
// counts. The generator decodes every JSON field of a declaration that way;
// a reader that keeps less of the value, such as a custom predicate's
// parameter in a filter, still tells apart no two values this compares equal.
// Where a or b is not one JSON value, they compare as text.
func sameJSON(a, b string) bool {
	x, errX := jsonvalue.Decode([]byte(a))
	y, errY := jsonvalue.Decode([]byte(b))
	if errX != nil || errY != nil {
		return a == b
	}
	return reflect.DeepEqual(x, y)
}

// exportHead is what [FromRegular] reads of an element before the element
// itself: the tenant, and the ID and status of a set.
type exportHead struct {
	TenantID *string
	// ID is the policySetId of a set, and Name the name of a PIP declaration.
	ID     string
	Name   string
	Status string
}

// readHead reads the head of raw, with the status cut as [enumText] cuts it.
// A field of the wrong type reads as absent, so a set whose status is not a
// string fails its tenant when the set itself is read; a top-level set
// isolated for its policySetId or its tenant is read only to the fields
// [FromRegular] names, which leave out status, and fails nothing for it.
func readHead(raw json.RawMessage) *exportHead {
	var fields struct {
		TenantID    json.RawMessage `json:"tenantId"`
		PolicySetID json.RawMessage `json:"policySetId"`
		Name        json.RawMessage `json:"name"`
		Status      json.RawMessage `json:"status"`
	}
	h := &exportHead{}
	if decodeExact(raw, &fields) != nil {
		return h
	}
	var tenant string
	if json.Unmarshal(fields.TenantID, &tenant) == nil && !isNull(fields.TenantID) {
		h.TenantID = &tenant
	}
	_ = json.Unmarshal(fields.PolicySetID, &h.ID)
	_ = json.Unmarshal(fields.Name, &h.Name)
	_ = json.Unmarshal(fields.Status, &h.Status)
	h.Status = enumText(h.Status)
	return h
}

// topLevelApplies reports whether a top-level set of status applies: every
// status except INACTIVE, DRAFT, and ARCHIVED, including an absent one.
func topLevelApplies(status string) bool {
	switch status {
	case "INACTIVE", "DRAFT", "ARCHIVED":
		return false
	default:
		return true
	}
}

// exportSet, exportPolicy, and exportRule are the nodes of the export. A
// field tagged text is a keyword or an expression that the policy service cuts
// as [enumText] does: [cutTexts] cuts it, and on a node, the field written
// blank isolates the node, as [blankField] finds it.
type exportSet struct {
	TenantID           *string        `json:"tenantId"`
	PolicySetID        string         `json:"policySetId"`
	Name               string         `json:"name"`
	Type               *string        `json:"type" text:""`
	Domain             string         `json:"domain"`
	Component          *string        `json:"component"`
	Status             *string        `json:"status" text:""`
	Target             *string        `json:"target" text:""`
	CombiningAlgorithm *string        `json:"combiningAlgorithm" text:""`
	Iterate            *exportIterate `json:"iterate"`
	Policies           []exportPolicy `json:"policies"`
	PolicySets         []exportSet    `json:"policySets"`
	ExternalID         string         `json:"externalId"`
}

// ignoredKeys lists the legacy keys of a set that the export carries and no
// decision reads; the reader skips them without listing them as unknown. The
// ignoredKeys methods of exportPolicy, exportRule, and exportPIP do the same
// for their types.
func (exportSet) ignoredKeys() []string {
	return []string{"description", "deprecated", "uiTarget", "previousStatus"}
}

// exportIterate is not a node: a blank combiningAlgorithm of an iterate reads
// as none, and the set always fails, as for an algorithm the legacy service
// does not know.
type exportIterate struct {
	Foreach            string `json:"foreach"`
	CombiningAlgorithm string `json:"combiningAlgorithm" text:""`
}

type exportPolicy struct {
	TenantID           *string      `json:"tenantId"`
	PolicyID           string       `json:"policyId"`
	Name               string       `json:"name"`
	Target             *string      `json:"target" text:""`
	CombiningAlgorithm *string      `json:"combiningAlgorithm" text:""`
	Rules              []exportRule `json:"rules"`
}

func (exportPolicy) ignoredKeys() []string { return []string{"description", "deprecated", "uiTarget"} }

type exportRule struct {
	TenantID         *string       `json:"tenantId"`
	RuleID           string        `json:"ruleId"`
	Name             string        `json:"name"`
	RuleType         *string       `json:"ruleType" text:""`
	Target           *string       `json:"target" text:""`
	Condition        *string       `json:"condition" text:""`
	Effect           *string       `json:"effect" text:""`
	RSQLPredicate    string        `json:"rsqlPredicate"`
	SQLPredicate     string        `json:"sqlPredicate"`
	MongoDBPredicate string        `json:"mongodbPredicate"`
	Predicate        string        `json:"predicate"`
	CustomPredicate  *exportCustom `json:"customPredicate"`
}

func (exportRule) ignoredKeys() []string {
	return []string{"description", "deprecated", "uiTarget", "uiCondition"}
}

type exportCustom struct {
	Predicate string                     `json:"predicate"`
	Params    map[string]json.RawMessage `json:"params"`
}

const ruleTypeFrontend = "APPLICABLE_FOR_FRONTEND"

// condition parses text at place, and turns text the parser refuses into a
// condition of one [Unsupported] atom of [FormSyntax]. [blankText] gives a
// condition with no disjuncts, which [conditionRefused] refuses and [NewTree]
// rejects: the legacy service fails to parse such text, so it is never the
// condition true.
func condition(text *string, place Place, iterVar string) *Condition {
	if text == nil {
		return nil
	}
	if blankText(text) {
		return &Condition{Place: place}
	}
	c, err := ParseCondition(*text, place, iterVar)
	if err != nil {
		return &Condition{Place: place, Disjuncts: [][]Atom{{Unsupported{Form: FormSyntax, Text: *text}}}}
	}
	return c
}

// enumText is the text of an enum field or an expression of an upload with
// the characters up to U+0020 at either end cut, as the policy service cuts
// it.
func enumText(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
}

// cutTexts cuts every field tagged text of s and of the iterate, policies,
// rules, and sets it holds, as [enumText] does: the policy service cuts an
// expression before it parses it.
func (s *exportSet) cutTexts() {
	cutTexts(reflect.ValueOf(s).Elem())
}

func cutTexts(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			cutTexts(v.Elem())
		}
	case reflect.Slice:
		for i := range v.Len() {
			cutTexts(v.Index(i))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Field(i)
			if _, ok := v.Type().Field(i).Tag.Lookup("text"); !ok {
				cutTexts(f)
				continue
			}
			if f.Kind() == reflect.Pointer {
				if f.IsNil() {
					continue
				}
				f = f.Elem()
			}
			f.SetString(enumText(f.String()))
		}
	}
}

// textOf returns the text of the field f, or "" when the export omits it.
func textOf(f *string) string {
	if f == nil {
		return ""
	}
	return *f
}

// blankText reports whether the export writes the text field f and the cut
// left nothing of it: f was empty or held only characters up to U+0020. Such
// a field of a node isolates the policy or the set that holds it, with the
// reason [blankReason] gives, rather than reading as the field left out.
func blankText(f *string) bool {
	return f != nil && *f == ""
}

// blankField returns the key of the first field tagged text of the node n, a
// *exportSet, *exportPolicy, or *exportRule, that [blankText] finds blank, or
// "" when there is none. The fields of the nodes n holds are not its own.
func blankField(n any) string {
	v := reflect.ValueOf(n).Elem()
	for i := range v.NumField() {
		sf := v.Type().Field(i)
		if _, ok := sf.Tag.Lookup("text"); !ok {
			continue
		}
		if f, ok := v.Field(i).Interface().(*string); ok && blankText(f) {
			key, _, _ := strings.Cut(sf.Tag.Get("json"), ",")
			return key
		}
	}
	return ""
}

// blankOf is the reason [blankReason] gives for the field [blankField] finds
// in n, or "".
func blankOf(n any) string {
	if k := blankField(n); k != "" {
		return blankReason(k)
	}
	return ""
}

// blankReason is the reason a node is isolated for blank text in field,
// spelled as the export spells the key, such as combiningAlgorithm.
func blankReason(field string) string {
	return "the " + field + " is blank"
}

// expected lists the values a field of the export accepts, as an error that
// refuses another value ends: "expected A, B, or C". The empty value, which
// stands for a field left out, is not listed.
func expected[T ~string](values []T) string {
	var names []string
	for _, v := range values {
		if v != "" {
			names = append(names, string(v))
		}
	}
	if len(names) > 1 {
		names[len(names)-1] = "or " + names[len(names)-1]
	}
	return "expected " + strings.Join(names, ", ")
}

// algorithmOf reads the name of a combining algorithm.
func algorithmOf(a string) (Algorithm, error) {
	if !slices.Contains(algorithms, Algorithm(a)) {
		return "", fmt.Errorf("combiningAlgorithm %s unknown; %s", quoted(a), expected(algorithms))
	}
	return Algorithm(a), nil
}

type setBuilder struct {
	vars *int
	// notes collects a line per policy or set the builder isolates, starting
	// with the path from the top-level set.
	notes *[]string
	// at is the path of nested sets from the top-level set to the set being
	// built, nil at the top-level set, which the note's element names.
	at *node
	// nested counts the sets above the set being built, 0 for a top-level
	// set.
	nested int
	// quiet marks a set under an isolated or always-failing one, which the
	// builder reads for its errors and its depth and notes nothing of.
	quiet bool
}

// isolate records that the builder isolates the node at n, nil for the
// top-level set, for the reason why. Nothing is recorded under an isolated or
// always-failing set, or inside a set deeper than [MaxSetDepth], which
// refuses its tenant whole; a note so names at most MaxSetDepth sets.
func (b setBuilder) isolate(n *node, why string) {
	if b.quiet || b.nested >= MaxSetDepth {
		return
	}
	where := n.join(true, ": ")
	if where != "" {
		where += ": "
	}
	*b.notes = append(*b.notes, where+"isolated: "+why)
}

// groupBlank returns the reason the set s of simplified policies is isolated
// for a blank field, or "" when it has none: a field of s, or else of its first
// policy that has one, or else of its first rule that has one, after the policy
// or the rule that holds it.
func groupBlank(s *exportSet) string {
	if why := blankOf(s); why != "" {
		return why
	}
	var rules []*exportRule
	policies := labels(s.Policies, func(p exportPolicy) string { return "policy " + quoted(p.PolicyID) })
	for i := range s.Policies {
		if why := blankOf(&s.Policies[i]); why != "" {
			return policies[i].String() + ": " + why
		}
		for j := range s.Policies[i].Rules {
			rules = append(rules, &s.Policies[i].Rules[j])
		}
	}
	names := labels(rules, func(r *exportRule) string { return "rule " + quoted(r.RuleID) })
	for i, r := range rules {
		if why := blankOf(r); why != "" {
			return names[i].String() + ": " + why
		}
	}
	return ""
}

// groupRefused returns the reason the set of g is isolated for the first
// condition of its policies that [conditionRefused] refuses, after the rule
// that holds it, or "" when it refuses none.
func groupRefused(g *SimplifiedGroup) string {
	rules := labels(g.Policies, func(p *SimplifiedPolicy) string { return "rule " + quoted(p.ID) })
	for i, p := range g.Policies {
		if why := conditionRefused(p.Condition); why != "" {
			return rules[i].String() + ": " + why
		}
	}
	return ""
}

// foreignElement names the first policy, rule, or nested set of the top-level
// set raw whose tenantId names a tenant other than tenant, or returns empty
// when there is none: the policies and their rules first, then each nested
// set and what it holds, in document order. A tenantId that is empty or not a
// string names no tenant. It reads raw as plain JSON values, so a field of the
// wrong type anywhere in the set leaves the answer unchanged. Where raw is not
// one JSON value it returns empty, and reading the set fails its tenant.
func foreignElement(raw json.RawMessage, tenant string) string {
	// A number is kept as its text: decoded to float64, one past its range
	// would fail the decode and hide the elements beside it.
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return ""
	}
	return foreignIn(v, tenant)
}

// foreignIn is [foreignElement] for the set v, decoded as plain JSON values.
func foreignIn(v any, tenant string) string {
	field := func(m map[string]any, key string) string {
		s, _ := m[key].(string)
		return s
	}
	list := func(m map[string]any, key string) []map[string]any {
		var out []map[string]any
		a, _ := m[key].([]any)
		for _, e := range a {
			if o, ok := e.(map[string]any); ok {
				out = append(out, o)
			}
		}
		return out
	}
	foreign := func(m map[string]any) bool { id := field(m, "tenantId"); return id != "" && id != tenant }
	set, _ := v.(map[string]any)
	for _, p := range list(set, "policies") {
		if foreign(p) {
			return fmt.Sprintf("policy %s has tenantId %s", quoted(field(p, "policyId")), quoted(field(p, "tenantId")))
		}
		for _, r := range list(p, "rules") {
			if foreign(r) {
				return fmt.Sprintf("rule %s has tenantId %s", quoted(field(r, "ruleId")), quoted(field(r, "tenantId")))
			}
		}
	}
	for _, k := range list(set, "policySets") {
		if foreign(k) {
			return fmt.Sprintf("policy set %s has tenantId %s", quoted(field(k, "policySetId")), quoted(field(k, "tenantId")))
		}
		if reason := foreignIn(k, tenant); reason != "" {
			return reason
		}
	}
	return ""
}

// isolatedSet reads the top-level set raw, isolated for reason, only to the
// fields an isolated set keeps: its policySetId, name, domain, externalId, and
// target. It reads them as it reads the fields of any set, so a value of the
// wrong type among them is an error, and it ignores every other key of the
// set, so none of them can fail the tenant.
func isolatedSet(raw json.RawMessage, reason string) (*PolicySet, error) {
	var f struct {
		PolicySetID string  `json:"policySetId"`
		Name        string  `json:"name"`
		Domain      string  `json:"domain"`
		ExternalID  string  `json:"externalId"`
		Target      *string `json:"target"`
	}
	if err := decodeExact(raw, &f); err != nil {
		return nil, err
	}
	if f.Target != nil {
		*f.Target = enumText(*f.Target)
	}
	return &PolicySet{
		ID: f.PolicySetID, Name: f.Name, Domain: f.Domain, ExternalID: f.ExternalID,
		Target: isolatedTarget(condition(f.Target, PlaceSetTarget, ""), PlaceSetTarget), Isolated: reason,
	}, nil
}

// set builds s. iterVar is the var of the innermost iterate around s, which
// its own target reads; its children read the var of its own iterate. A set
// that is isolated or always fails has its policies and nested sets read all
// the same, so an error in them fails the load as it does under any other
// set, and keeps its nested sets in [PolicySet.Nested].
func (b setBuilder) set(s *exportSet, iterVar string) (*PolicySet, error) {
	alg, err := algorithmOf(textOf(s.CombiningAlgorithm))
	if err != nil {
		return nil, err
	}
	ps := &PolicySet{
		ID: s.PolicySetID, Name: s.Name, Domain: s.Domain, ExternalID: s.ExternalID, Algorithm: alg,
		Target: condition(s.Target, PlaceSetTarget, iterVar),
	}
	why := conditionRefused(ps.Target)
	if why != "" {
		ps.Target = trueCondition(PlaceSetTarget)
	} else {
		why = blankOf(s)
	}
	// cb builds the children of s. Under a set the agent does not evaluate,
	// it counts the iterates apart, so the vars of the evaluated iterates
	// after s are numbered as if s held none.
	cb := b
	if why != "" {
		cb.quiet, cb.vars = true, new(int)
	}
	inner := iterVar
	if it := s.Iterate; it != nil {
		ia, err := algorithmOf(it.CombiningAlgorithm)
		switch {
		case it.Foreach != "subject.permissionScope":
			ps.AlwaysFails = fmt.Sprintf("iterate foreach %s", quoted(it.Foreach))
		case it.CombiningAlgorithm == "":
			ps.AlwaysFails = "iterate without a combiningAlgorithm"
		case err != nil:
			ps.AlwaysFails = "iterate " + middle(err.Error(), maxExcerpt)
		default:
			*cb.vars++
			inner = fmt.Sprintf("iterate%d", *cb.vars)
			ps.Iterate = &Iterate{Var: inner, Algorithm: ia}
		}
		if ps.AlwaysFails != "" {
			cb.quiet, cb.vars = true, new(int)
		}
	}
	policies := labels(s.Policies, func(p exportPolicy) string { return "policy " + quoted(p.PolicyID) })
	for i := range s.Policies {
		p, err := cb.policy(cb.at.at(policies[i]), &s.Policies[i], inner)
		if err != nil {
			return nil, within("policy "+quoted(s.Policies[i].PolicyID), err)
		}
		ps.Policies = append(ps.Policies, p)
	}
	sets := labels(s.PolicySets, func(k exportSet) string { return "policy set " + quoted(k.PolicySetID) })
	for i := range s.PolicySets {
		kb := cb
		kb.at, kb.nested = cb.at.at(sets[i]), cb.nested+1
		k, err := kb.set(&s.PolicySets[i], inner)
		if err != nil {
			return nil, within("policy set "+quoted(s.PolicySets[i].PolicySetID), err)
		}
		ps.Sets = append(ps.Sets, k)
	}
	if b.quiet {
		ps.Policies = nil
	}
	if why == "" && ps.AlwaysFails == "" {
		return ps, nil
	}
	ps.Nested = ps.Sets
	ps.Target = isolatedTarget(ps.Target, PlaceSetTarget)
	if why != "" && ps.Iterate != nil {
		ps.IsolatedIterate = ps.Iterate.Var
	}
	ps.Iterate, ps.Policies, ps.Sets = nil, nil, nil
	if why != "" {
		b.isolate(b.at, why)
		ps.Isolated, ps.AlwaysFails = why, ""
	}
	return ps, nil
}

// nodeError is an error inside a policy or a nested set. labels name the nodes
// that hold it, innermost first, and Error prints them outermost first, each
// followed by ": ", as wrapping err once per node would. The labels are
// collected rather than wrapped so that an error from a deep chain of sets is
// formatted once instead of once per level.
type nodeError struct {
	labels []string
	err    error
}

func (e *nodeError) Error() string {
	var b strings.Builder
	for _, l := range slices.Backward(e.labels) {
		b.WriteString(l)
		b.WriteString(": ")
	}
	b.WriteString(e.err.Error())
	return b.String()
}

func (e *nodeError) Unwrap() error { return e.err }

// within returns err as an error inside the node label: err itself, with label
// added, when err already is a *nodeError.
func within(label string, err error) error {
	if e, ok := err.(*nodeError); ok {
		e.labels = append(e.labels, label)
		return e
	}
	return &nodeError{labels: []string{label}, err: err}
}

// policy builds p, which stands at the node at.
func (b setBuilder) policy(at *node, p *exportPolicy, iterVar string) (*Policy, error) {
	alg, err := algorithmOf(textOf(p.CombiningAlgorithm))
	if err != nil {
		return nil, err
	}
	out := &Policy{
		ID: p.PolicyID, Name: p.Name, Algorithm: alg,
		Target: condition(p.Target, PlacePolicyTarget, iterVar),
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		effect := Effect(textOf(r.Effect))
		if !slices.Contains(effects, effect) {
			return nil, fmt.Errorf("rule %s: effect %s unknown; %s", quoted(r.RuleID), quoted(string(effect)),
				expected(effects))
		}
		preds := predicates(r)
		out.Rules = append(out.Rules, &Rule{
			ID: r.RuleID, Name: r.Name, Effect: effect,
			Frontend:   textOf(r.RuleType) == ruleTypeFrontend,
			Target:     condition(r.Target, PlaceRuleTarget, iterVar),
			Condition:  condition(r.Condition, PlaceRuleCondition, iterVar),
			Predicates: preds,
		})
	}
	why := conditionRefused(out.Target)
	target := out.Target
	if why != "" {
		target = trueCondition(PlacePolicyTarget)
	} else {
		why = blankOf(p)
	}
	rules := labels(out.Rules, ruleLabel)
	for i := 0; why == "" && i < len(out.Rules); i++ {
		w := conditionRefused(out.Rules[i].Target)
		if w == "" {
			w = conditionRefused(out.Rules[i].Condition)
		}
		if w == "" {
			w = blankOf(&p.Rules[i])
		}
		if w != "" {
			why = rules[i].String() + ": " + w
		}
	}
	if why != "" {
		b.isolate(at, why)
		return &Policy{ID: out.ID, Name: out.Name, Algorithm: out.Algorithm,
			Target: isolatedTarget(target, PlacePolicyTarget), Isolated: why}, nil
	}
	return out, nil
}

// predicates reads the predicates of r. The field predicate is the template of
// the querydsl dialect, which only a rule of a regular set has.
func predicates(r *exportRule) Predicates {
	var p Predicates
	for d, text := range map[Dialect]string{
		DialectRSQL: r.RSQLPredicate, DialectSQL: r.SQLPredicate, DialectMongoDB: r.MongoDBPredicate,
		DialectQueryDSL: r.Predicate,
	} {
		if text != "" {
			if p.Text == nil {
				p.Text = map[Dialect]PredicateTemplate{}
			}
			p.Text[d] = NewPredicateTemplate(text)
		}
	}
	if c := r.CustomPredicate; c != nil {
		cp := &CustomPredicate{Predicate: c.Predicate}
		for k, v := range c.Params {
			if cp.Params == nil {
				cp.Params = map[string]Param{}
			}
			// the decoder of the export has read v as JSON
			cp.Params[k], _ = NewParam(string(v))
		}
		p.Custom = cp
	}
	return p
}

func isNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func compact(raw json.RawMessage) string {
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		return string(raw)
	}
	return b.String()
}

// notGlobal names the first simplified policy of resourceType ALL in s that
// is not a global policy, and why, and returns empty when there is none. A
// set of type SIMPLIFIED with the target true holds the simplified policies
// of resourceType ALL, one per rule. Such a policy is global when the set's
// component is ALL, the targets of its policy and its rule read nothing but
// the roles, so its operation is ALL, and the rule has no predicate in any
// dialect and no condition but true. ps is s as [setBuilder.set] builds it.
// Where ps, or a policy of it, is not evaluated, notGlobal names nothing in
// it, unless group reports that s has the shape the PAP writes: the text that
// isolates a policy there keeps its simplified policy from being global.
func notGlobal(s *exportSet, ps *PolicySet, group bool) string {
	if textOf(s.Type) != "SIMPLIFIED" || s.Target == nil || *s.Target != "true" ||
		ps.Isolated != "" || ps.AlwaysFails != "" {
		return ""
	}
	for i := range s.Policies {
		if !group && ps.Policies[i].Isolated != "" {
			continue
		}
		p := &s.Policies[i]
		policyRoles := onlyRoles(p.Target)
		for j := range p.Rules {
			r := &p.Rules[j]
			pr := predicates(r)
			var why string
			switch {
			case s.Component == nil || *s.Component != "ALL":
				why = "its component is not ALL"
			case !policyRoles || !onlyRoles(r.Target):
				why = "a target of its policy or its rule reads more than the roles"
			case !isTrue(condition(r.Condition, PlaceRuleCondition, "")):
				why = "it has a condition"
			case len(pr.Text) > 0 || pr.Custom != nil:
				why = "it has a predicate"
			default:
				continue
			}
			name := fmt.Sprintf("rule %d of policy %d", j, i)
			if r.RuleID != "" {
				name = quoted(r.RuleID)
			}
			return fmt.Sprintf("simplified policy %s has resourceType ALL and is not a global policy: %s", name, why)
		}
	}
	return ""
}

// isTrue reports whether c, the parsed condition of a rule, is absent or the
// constant true alone.
func isTrue(c *Condition) bool {
	return c == nil || len(c.Disjuncts) == 1 && len(c.Disjuncts[0]) == 1 && c.Disjuncts[0][0] == Atom(Const{Value: true})
}

// onlyRoles reports whether the target text is absent, true, or compares
// subject.roles with literals alone.
func onlyRoles(text *string) bool {
	if text == nil || *text == "true" {
		return true
	}
	c, err := ParseCondition(*text, PlaceRuleTarget, "")
	if err != nil {
		return false
	}
	for _, d := range c.Disjuncts {
		for _, a := range d {
			cmp, ok := a.(Compare)
			if !ok || cmp.Left != Operand(Subject{Attr: SubjectRoles}) {
				return false
			}
			switch cmp.Right.(type) {
			case String, List:
			default:
				return false
			}
		}
	}
	return true
}

// simplifiedGroup returns the simplified policies s holds, and false when s is
// not a set of type SIMPLIFIED in the shape the PAP writes for them. A blank
// field of a policy or a rule passes for the text the PAP writes there, so
// that [groupRefused] isolates the whole set for it. The target true gives the
// ResourceType ALL, as the target resourceType == 'ALL' does.
func simplifiedGroup(s *exportSet) (*SimplifiedGroup, bool) {
	if textOf(s.Type) != "SIMPLIFIED" || s.Iterate != nil || len(s.PolicySets) > 0 || s.Target == nil ||
		textOf(s.CombiningAlgorithm) != string(AlgorithmDenyUnlessPermit) {
		return nil, false
	}
	rt := "ALL"
	if *s.Target != SimplifiedSetTarget(rt) {
		var ok bool
		if rt, ok = onlyEquality(*s.Target, ResourceType{}); !ok || *s.Target != resourceTypeTarget(rt) {
			return nil, false
		}
	}
	g := &SimplifiedGroup{
		ID: s.PolicySetID, Name: s.Name, ExternalID: s.ExternalID, Domain: s.Domain, ResourceType: rt,
	}
	if s.Component != nil {
		g.Component = *s.Component
	}
	for _, p := range s.Policies {
		if p.Target == nil || !blankText(p.CombiningAlgorithm) && textOf(p.CombiningAlgorithm) != string(AlgorithmDenyUnlessPermit) {
			return nil, false
		}
		op := "ALL"
		if !blankText(p.Target) && *p.Target != "true" {
			var ok bool
			if op, ok = onlyEquality(*p.Target, Operation{}); !ok || *p.Target != operationTarget(op) {
				return nil, false
			}
		}
		for i := range p.Rules {
			r := &p.Rules[i]
			if !blankText(r.Effect) && textOf(r.Effect) != string(EffectAllow) || r.Predicate != "" ||
				r.CustomPredicate != nil || r.Target == nil {
				return nil, false
			}
			var roles []string
			if !blankText(r.Target) {
				var ok bool
				if roles, ok = rolesOf(*r.Target); !ok || *r.Target != SimplifiedRuleTarget(roles) {
					return nil, false
				}
			}
			preds := predicates(r)
			g.Policies = append(g.Policies, &SimplifiedPolicy{
				ID: r.RuleID, Frontend: textOf(r.RuleType) == ruleTypeFrontend, Operation: op, Roles: roles,
				Condition: condition(r.Condition, PlaceSimplified, ""), Predicates: preds,
			})
		}
	}
	return g, true
}

// GlobalResourceType reports whether the PAP reads a simplified policy
// uploaded with resource type rt as a global policy, one of every resource
// type: rt is exactly ALL.
func GlobalResourceType(rt string) bool {
	return rt == "ALL"
}

// SimplifiedSetTarget is the set target the PAP writes for a simplified
// policy uploaded with resource type rt: true for exactly ALL, the global
// policy, and resourceType == '<rt>' for any other value, with the characters
// up to U+0020 around rt cut as Java's String.trim does. The PAP compares rt
// with ALL case-sensitively, before the cut, so all, All, *, and " ALL " each
// name one resource type.
func SimplifiedSetTarget(rt string) string {
	if GlobalResourceType(rt) {
		return "true"
	}
	return resourceTypeTarget(strings.TrimFunc(rt, func(r rune) bool { return r <= ' ' }))
}

// SimplifiedPolicyTarget is the policy target the PAP writes for a simplified
// policy uploaded with operation op: true for exactly ALL, and
// operation == '<op>' for any other value.
func SimplifiedPolicyTarget(op string) string {
	return operationTarget(op)
}

// resourceTypeTarget is the set target the PAP writes for the simplified
// policies of resource type rt. For a global simplified policy the PAP writes
// true instead.
func resourceTypeTarget(rt string) string {
	return "resourceType == '" + rt + "'"
}

// operationTarget is the policy target the PAP writes for the simplified
// policies of operation op. For ALL it is true, never operation == 'ALL'.
func operationTarget(op string) string {
	if op == "ALL" {
		return "true"
	}
	return "operation == '" + op + "'"
}

// SimplifiedRuleTarget returns the rule target the PAP writes for a
// simplified policy of roles, which must not be empty. [FromRegular] reads a
// set of type SIMPLIFIED as simplified policies only when each rule target is
// exactly this text: subject.roles CONTAINS ANY 'r1','r2', with no space
// between the roles. A single role is written in the same form, never as
// CONTAINS 'r1'.
func SimplifiedRuleTarget(roles []string) string {
	return "subject.roles CONTAINS ANY '" + strings.Join(roles, "','") + "'"
}

// onlyEquality returns the string s in text when text is exactly left == 's'.
func onlyEquality(text string, left Operand) (string, bool) {
	c, err := ParseCondition(text, PlaceSetTarget, "")
	if err != nil || len(c.Disjuncts) != 1 || len(c.Disjuncts[0]) != 1 {
		return "", false
	}
	cmp, ok := c.Disjuncts[0][0].(Compare)
	if !ok || cmp.Op != OpEQ || cmp.Left != left {
		return "", false
	}
	s, ok := cmp.Right.(String)
	return s.Value, ok
}

// rolesOf returns the roles of text when text is exactly
// subject.roles CONTAINS ANY 'r1','r2'.
func rolesOf(text string) ([]string, bool) {
	c, err := ParseCondition(text, PlaceRuleTarget, "")
	if err != nil || len(c.Disjuncts) != 1 || len(c.Disjuncts[0]) != 1 {
		return nil, false
	}
	cmp, ok := c.Disjuncts[0][0].(Compare)
	if !ok || cmp.Op != OpContainsAny || cmp.Left != (Subject{Attr: SubjectRoles}) {
		return nil, false
	}
	list, ok := cmp.Right.(List)
	if !ok {
		return nil, false
	}
	roles := make([]string, 0, len(list.Items))
	for _, it := range list.Items {
		s, ok := it.(String)
		if !ok {
			return nil, false
		}
		roles = append(roles, s.Value)
	}
	return roles, true
}

type exportPIP struct {
	TenantID          *string                    `json:"tenantId"`
	Name              *string                    `json:"name"`
	PipType           string                     `json:"pipType"`
	Type              string                     `json:"type"`
	Domain            string                     `json:"domain"`
	URL               string                     `json:"url"`
	HTTPMethod        string                     `json:"httpMethod"`
	Header            string                     `json:"header"`
	Claim             string                     `json:"claim"`
	BeanName          string                     `json:"beanName"`
	JSONPath          string                     `json:"jsonPath"`
	ResourceType      string                     `json:"resourceType"`
	DefaultValue      json.RawMessage            `json:"defaultValue"`
	Headers           json.RawMessage            `json:"headers"`
	RequestAttributes map[string]json.RawMessage `json:"requestAttributes"`
	ProductMapping    json.RawMessage            `json:"productMapping"`
	CustomMapping     json.RawMessage            `json:"customMapping"`
	Cacheable         json.RawMessage            `json:"cacheable"`
	CachePeriod       json.RawMessage            `json:"cachePeriod"`

	// Fields the legacy service does not have. A declaration that holds one is
	// an unsupported form.
	Query          json.RawMessage `json:"query"`
	Body           json.RawMessage `json:"body"`
	TimeoutSeconds json.RawMessage `json:"timeoutSeconds"`
	Response       json.RawMessage `json:"response"`
}

func (exportPIP) ignoredKeys() []string { return []string{"description", "deprecated"} }

// readPIP reads one PIP declaration of the export, and returns the paths of
// the unknown keys it ignores.
func readPIP(raw json.RawMessage) (p *PIP, unknown []string, err error) {
	var e exportPIP
	if unknown, err = decodeReporting(raw, &e); err != nil {
		return nil, nil, err
	}
	if e.Name == nil {
		return nil, nil, errors.New("no name")
	}
	// A text the cut would leave empty stays as sent, as the policy service
	// keeps it.
	for _, f := range []*string{&e.PipType, &e.Type} {
		if c := enumText(*f); c != "" {
			*f = c
		}
	}
	p = &PIP{
		Name: *e.Name, Type: PIPType(e.PipType), ReturnType: e.Type, Domain: e.Domain, URL: e.URL,
		HTTPMethod: e.HTTPMethod, Header: e.Header, Claim: e.Claim, BeanName: e.BeanName, JSONPath: e.JSONPath,
		ResourceType: e.ResourceType, DefaultValue: present(e.DefaultValue),
		ProductMapping: present(e.ProductMapping), CustomMapping: present(e.CustomMapping),
		Cacheable: present(e.Cacheable), CachePeriod: present(e.CachePeriod),
	}
	if p.Type == "" {
		p.Type = PIPGeneral
	}
	if !slices.Contains(pipTypes, p.Type) {
		return nil, nil, fmt.Errorf("%s: pipType %s unknown; %s", quoted(p.Name), quoted(string(p.Type)),
			expected(pipTypes))
	}
	var unsupported []string
	switch h := present(e.Headers); {
	case h == "":
	case strings.HasPrefix(h, `"`):
		if err := json.Unmarshal(e.Headers, &p.Headers); err != nil {
			return nil, nil, fmt.Errorf("%s: headers: %w", quoted(p.Name), err)
		}
	case strings.HasPrefix(h, "["):
		var names []string
		if err := json.Unmarshal(e.Headers, &names); err != nil {
			return nil, nil, fmt.Errorf("%s: headers: %w", quoted(p.Name), err)
		}
		p.Headers = strings.Join(names, ",")
	case strings.HasPrefix(h, "{"):
		unsupported = append(unsupported, "headers object")
	default:
		return nil, nil, fmt.Errorf("%s: headers %s is neither a string, a list, nor an object", quoted(p.Name), clip(h))
	}
	if e.RequestAttributes != nil {
		p.RequestAttributes = make(map[string]string, len(e.RequestAttributes))
	}
	for k, v := range e.RequestAttributes {
		p.RequestAttributes[k] = compact(v)
	}
	for _, f := range []struct {
		name string
		raw  json.RawMessage
	}{{"query", e.Query}, {"body", e.Body}, {"timeoutSeconds", e.TimeoutSeconds}, {"response", e.Response}} {
		if present(f.raw) != "" {
			unsupported = append(unsupported, f.name)
		}
	}
	p.Unsupported = strings.Join(unsupported, ", ")
	return p, unknown, nil
}

// present returns raw as compact JSON, or empty when raw is absent or null:
// the export writes an absent field as null.
func present(raw json.RawMessage) string {
	if len(raw) == 0 || isNull(raw) {
		return ""
	}
	return compact(raw)
}

// decodeExact decodes data into v as [json.Unmarshal] does, except that an
// object key fills a struct field only when it equals the field's JSON name:
// json.Unmarshal also matches a key that differs in letter case. Any other key
// is ignored, as an unknown key is, and of a key written twice in one object
// the last value counts. The time is linear in the length of data, however
// deep the objects nest.
func decodeExact(data []byte, v any) error {
	_, err := decodeReporting(data, v)
	return err
}

// decodeReporting decodes data into v as [decodeExact] does, and returns the
// path of each key it ignores, such as policies[0].rules[1].querydslPredicate,
// in the order the keys appear.
func decodeReporting(data []byte, v any) (unknown []string, err error) {
	if !json.Valid(data) {
		return nil, json.Unmarshal(data, v)
	}
	f := exactFilter{data: data, ends: containerEnds(data), fields: map[reflect.Type][]exactField{}}
	f.value(skipSpace(data, 0), reflect.TypeOf(v), nil)
	if err := json.Unmarshal(f.out.Bytes(), v); err != nil {
		return nil, err
	}
	slices.SortFunc(f.unknown, func(a, b unknownKey) int { return a.at - b.at })
	for _, k := range f.unknown {
		unknown = append(unknown, k.path)
	}
	return unknown, nil
}

// keyPath is the position of a value in a JSON document, held as its last step
// and a link to the position of the value that holds it. A nil keyPath is the
// document itself.
type keyPath struct {
	parent *keyPath
	key    string // the member key, for a member
	index  int    // the element index, for an array element
	elem   bool   // whether the step is an array element
	// sets counts the steps of the path that are elements of an array under
	// the key policySets.
	sets int
}

// nested returns the sets of p, 0 for the document itself.
func (p *keyPath) nested() int {
	if p == nil {
		return 0
	}
	return p.sets
}

// setsArray returns 1 where p is the array under the key policySets, 0
// otherwise.
func (p *keyPath) setsArray() int {
	if p != nil && !p.elem && p.key == "policySets" {
		return 1
	}
	return 0
}

// String returns the path as keys, each as [clip] cuts it, joined by dots,
// with each array index in brackets: policies[0].rules[1].name.
func (p *keyPath) String() string {
	var steps []*keyPath
	for ; p != nil; p = p.parent {
		steps = append(steps, p)
	}
	var b strings.Builder
	for _, s := range slices.Backward(steps) {
		switch {
		case s.elem:
			fmt.Fprintf(&b, "[%d]", s.index)
		case b.Len() > 0:
			b.WriteString("." + clip(s.key))
		default:
			b.WriteString(clip(s.key))
		}
	}
	return b.String()
}

var rawMessageType = reflect.TypeFor[json.RawMessage]()

// exactFilter writes data, valid JSON, to out with every object key dropped
// that no struct field of the target type, or of the types it holds, names
// exactly. Values it keeps are written as they are, with whitespace outside
// strings removed.
type exactFilter struct {
	data []byte
	// ends maps the offset of each { and [ in data to the offset just past
	// the bracket that closes it, so a value is skipped without reading it.
	ends   map[int]int
	fields map[reflect.Type][]exactField
	out    bytes.Buffer
	// unknown holds the path of each key the filter dropped.
	unknown []unknownKey
}

// unknownKey is a key the filter dropped: its offset in data and its path.
// The filter records a key only where fewer than [MaxSetDepth] elements of
// policySets arrays hold it: a set deeper than that refuses its tenant whole,
// and the path of a recorded key so has a bound that the depth of the export
// does not move.
type unknownKey struct {
	at   int
	path string
}

// exactField is a struct field that a JSON key fills.
type exactField struct {
	name string
	typ  reflect.Type
}

// value writes the value at offset i, which stands at path at, filtered for
// type t.
func (f *exactFilter) value(i int, t reflect.Type, at *keyPath) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t.Kind() == reflect.Struct && f.data[i] == '{':
		f.object(i, t, at)
	case t.Kind() == reflect.Slice && t != rawMessageType && f.data[i] == '[':
		f.array(i, t.Elem(), at)
	default:
		// The value is valid JSON, so Compact cannot fail.
		_ = json.Compact(&f.out, f.data[i:f.valueEnd(i)])
	}
}

// object writes the object at offset i with the members whose key names a
// field of t, the last member of each such key only, and records the path of
// every other key.
func (f *exactFilter) object(i int, t reflect.Type, at *keyPath) {
	fields := f.fieldsOf(t)
	last := make([]int, len(fields))
	for k := range last {
		last[k] = -1
	}
	for j := skipSpace(f.data, i+1); f.data[j] != '}'; {
		keyEnd := stringEnd(f.data, j)
		name := f.key(j, keyEnd)
		j = skipSpace(f.data, skipSpace(f.data, keyEnd)+1)
		if k := slices.IndexFunc(fields, func(e exactField) bool { return e.name == name }); k >= 0 {
			last[k] = j
		} else if !slices.Contains(ignoredKeysOf(t), name) && at.nested() < MaxSetDepth {
			f.unknown = append(f.unknown, unknownKey{at: j, path: (&keyPath{parent: at, key: name, sets: at.nested()}).String()})
		}
		j = f.next(j)
	}
	f.out.WriteByte('{')
	first := true
	for k, j := range last {
		if j < 0 {
			continue
		}
		if !first {
			f.out.WriteByte(',')
		}
		first = false
		f.out.WriteString(`"` + fields[k].name + `":`)
		f.value(j, fields[k].typ, &keyPath{parent: at, key: fields[k].name, sets: at.nested()})
	}
	f.out.WriteByte('}')
}

// array writes the array at offset i with each element filtered for elem.
func (f *exactFilter) array(i int, elem reflect.Type, at *keyPath) {
	f.out.WriteByte('[')
	start := skipSpace(f.data, i+1)
	for j, n := start, 0; f.data[j] != ']'; j, n = f.next(j), n+1 {
		if j != start {
			f.out.WriteByte(',')
		}
		f.value(j, elem, &keyPath{parent: at, index: n, elem: true, sets: at.nested() + at.setsArray()})
	}
	f.out.WriteByte(']')
}

// next returns the offset of the member or element after the value at offset
// i, or of the bracket that closes the container.
func (f *exactFilter) next(i int) int {
	j := skipSpace(f.data, f.valueEnd(i))
	if f.data[j] == ',' {
		j = skipSpace(f.data, j+1)
	}
	return j
}

// key returns the object key whose quoted text spans data[start:end], with
// its escapes decoded.
func (f *exactFilter) key(start, end int) string {
	raw := f.data[start:end]
	if !bytes.ContainsRune(raw, '\\') {
		return string(raw[1 : len(raw)-1])
	}
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

// valueEnd returns the offset just past the value at offset i.
func (f *exactFilter) valueEnd(i int) int {
	switch f.data[i] {
	case '{', '[':
		return f.ends[i]
	case '"':
		return stringEnd(f.data, i)
	}
	j := i
	for j < len(f.data) && !bytes.ContainsRune([]byte(",]} \t\n\r"), rune(f.data[j])) {
		j++
	}
	return j
}

// ignoredKeysOf returns the keys that t, an export type, skips without listing
// them as unknown.
func ignoredKeysOf(t reflect.Type) []string {
	if k, ok := reflect.Zero(t).Interface().(interface{ ignoredKeys() []string }); ok {
		return k.ignoredKeys()
	}
	return nil
}

// fieldsOf returns the fields of the struct type t that a JSON key fills,
// sorted by name. The kept members are written in that order, so of two
// members json.Unmarshal cannot decode it reports the one whose key sorts
// first.
func (f *exactFilter) fieldsOf(t reflect.Type) []exactField {
	if fields, ok := f.fields[t]; ok {
		return fields
	}
	var fields []exactField
	for i := range t.NumField() {
		sf := t.Field(i)
		name, _, _ := strings.Cut(sf.Tag.Get("json"), ",")
		if sf.IsExported() && name != "" && name != "-" {
			fields = append(fields, exactField{name: name, typ: sf.Type})
		}
	}
	slices.SortFunc(fields, func(a, b exactField) int { return strings.Compare(a.name, b.name) })
	f.fields[t] = fields
	return fields
}

// containerEnds maps the offset of each { and [ in data, valid JSON, to the
// offset just past the bracket that closes it.
func containerEnds(data []byte) map[int]int {
	ends := map[int]int{}
	var open []int
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '"':
			i = stringEnd(data, i) - 1
		case '{', '[':
			open = append(open, i)
		case '}', ']':
			ends[open[len(open)-1]] = i + 1
			open = open[:len(open)-1]
		}
	}
	return ends
}

// stringEnd returns the offset just past the string that starts at
// data[start], valid JSON.
func stringEnd(data []byte, start int) int {
	i := start + 1
	for data[i] != '"' {
		if data[i] == '\\' {
			i++
		}
		i++
	}
	return i + 1
}

// skipSpace returns the offset of the first byte at or after i that is not
// JSON whitespace.
func skipSpace(data []byte, i int) int {
	for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\n' || data[i] == '\r') {
		i++
	}
	return i
}

// setElement is the top-level set at position i of the export, whose head is
// head, with reason.
func setElement(i int, head *exportHead, reason string) Element {
	return Element{Kind: "policy set", Index: i, ID: head.ID, Reason: reason}
}
