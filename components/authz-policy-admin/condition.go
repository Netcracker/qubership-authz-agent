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

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"authz-agent/internal/policyir"
)

// conditionRefusal returns why the admin refuses the condition of a
// simplified policy, or "": access-control refuses it, or the agent would
// leave the policy out at load ([conditionTextRefusal]). declared holds the
// names of the PIPs the tenant declared; a nil declared skips the checks that
// read it. An absent or null condition and a boolean are accepted; a boolean
// binds as its text. The text is cut of the characters up to U+0020 around
// it, as access-control trims it; a text with nothing left is refused, since
// access-control does not store it, and the rest has to pass every check of
// [conditionTextRefusal].
func conditionRefusal(condition any, declared map[string]bool) string {
	var text string
	switch c := condition.(type) {
	case nil:
		return ""
	case bool:
		text = jsonText(c)
	case string:
		if c == "" {
			return "condition is empty"
		}
		text = javaTrim(c)
		if text == "" {
			return "condition is blank"
		}
	default:
		return "condition is a JSON number, array, or object, want a text"
	}
	if why := conditionTextRefusal(text, declared); why != "" {
		return fmt.Sprintf("condition %q: %s", text, why)
	}
	return ""
}

// conditionTextRefusal returns why the admin refuses the condition text, or
// "". The agent's parser accepts more than access-control stores, so the
// checks after the parse refuse the operands an operator may not take, true
// or false beside a connective, a boolean in a list, and the subject
// attributes a simplified policy may not read. It also refuses what
// [policyir.ConditionRefused] refuses, such as the operand subject.roles[0] or
// the MATCH pattern a), which access-control stores and the agent leaves out at
// load. The one exception is subject.permissionScope without a key
// ([bindScopeName]).
func conditionTextRefusal(text string, declared map[string]bool) string {
	switch strings.ToLower(text) {
	case "true", "false":
		if !slices.Contains([]string{"true", "TRUE", "false", "FALSE"}, text) {
			return "a whole-condition boolean is written true, TRUE, false, or FALSE"
		}
	}
	c, err := policyir.ParseCondition(text, policyir.PlaceSimplified, "")
	if err != nil {
		return "does not parse: " + agentReason(err)
	}
	if why := splitTokenRefusal(text); why != "" {
		return why
	}
	bindScopeName(c)
	if why := policyir.ConditionRefused(c); why != "" {
		return why
	}
	var atoms []policyir.Atom
	for _, d := range c.Disjuncts {
		atoms = append(atoms, d...)
	}
	for _, a := range atoms {
		if _, ok := a.(policyir.Const); ok && len(atoms) > 1 {
			return "true or false stands only as the whole condition, not beside AND or OR"
		}
	}
	for _, a := range atoms {
		cmp, ok := a.(policyir.Compare)
		if !ok {
			continue
		}
		if why := operandKindRefusal(cmp); why != "" {
			return why
		}
		if why := booleanListRefusal(cmp); why != "" {
			return why
		}
	}
	for _, a := range atoms {
		cmp, ok := a.(policyir.Compare)
		if !ok {
			continue
		}
		for _, o := range []policyir.Operand{cmp.Left, cmp.Right} {
			if why := operandRefusal(o, declared); why != "" {
				return why
			}
		}
	}
	return ""
}

// bindScopeName turns each operand subject.permissionScope of c without a key
// into the reference to the PIP of that name that access-control stores
// (golden t69-scope-bare-outside). The agent refuses the operand and leaves
// the policy out at load.
func bindScopeName(c *policyir.Condition) {
	bind := func(o policyir.Operand) policyir.Operand {
		r, ok := o.(policyir.RefusedSubject)
		if !ok {
			return o
		}
		switch name, _, filtered := strings.Cut(r.Text, " "); {
		case name != "subject.permissionScope":
			return o
		case filtered:
			return policyir.PIPRef{Name: name + ".filtered"}
		default:
			return policyir.PIPRef{Name: name}
		}
	}
	for _, d := range c.Disjuncts {
		for i, a := range d {
			if cmp, ok := a.(policyir.Compare); ok {
				cmp.Left, cmp.Right = bind(cmp.Left), bind(cmp.Right)
				d[i] = cmp
			}
		}
	}
}

// probeTenant is the tenant of the exports [targetRefusal] and
// [exportRefusal] read back.
const probeTenant = "t"

// probePolicy returns a simplified policy of fixed fields the agent loads,
// changed by set. A check puts one field of an upload into it, so that a
// refusal names that field alone.
func probePolicy(set func(p *simplifiedPolicy)) simplifiedPolicy {
	p := simplifiedPolicy{Tenant: probeTenant, Component: "c", ResourceType: "r", Operation: "READ", Roles: []string{"r"}}
	set(&p)
	return p
}

// targetRefusal returns why the agent cannot read back the resourceType, the
// operation, or the roles of p from the targets [toV3PolicySets] writes them
// into, or "". Each field is exported alone, beside the fields of
// [probePolicy], and read back by [policyir.FromRegular]; a field is read back
// when the export holds one simplified policy with the same value, the roles
// in the same order and the resourceType cut as [policyir.SimplifiedSetTarget]
// cuts it. A resourceType of exactly ALL is not probed: its set target is true.
func targetRefusal(p simplifiedPolicy) string {
	type field struct {
		// noun names one value of the field in a sentence
		name, noun, value string
		// quoted is set where the value holds a ', which ends the quoted
		// text of a target
		quoted bool
		set    func(q *simplifiedPolicy)
		same   func(g *policyir.SimplifiedGroup) bool
	}
	fields := []field{{
		name: "resourceType", noun: "the resourceType", value: strconv.Quote(p.ResourceType),
		quoted: strings.Contains(p.ResourceType, "'"),
		set:    func(q *simplifiedPolicy) { q.ResourceType = p.ResourceType },
		same:   func(g *policyir.SimplifiedGroup) bool { return g.ResourceType == javaTrim(p.ResourceType) },
	}, {
		name: "operation", noun: "the operation", value: strconv.Quote(p.Operation),
		quoted: strings.Contains(p.Operation, "'"),
		set:    func(q *simplifiedPolicy) { q.Operation = p.Operation },
		same:   func(g *policyir.SimplifiedGroup) bool { return g.Policies[0].Operation == p.Operation },
	}, {
		name: "roles", noun: "a role", value: fmt.Sprintf("%q", p.Roles),
		quoted: slices.ContainsFunc(p.Roles, func(r string) bool { return strings.Contains(r, "'") }),
		set:    func(q *simplifiedPolicy) { q.Roles = p.Roles },
		same:   func(g *policyir.SimplifiedGroup) bool { return slices.Equal(g.Policies[0].Roles, p.Roles) },
	}}
	for _, f := range fields {
		if f.name == "resourceType" && policyir.GlobalResourceType(p.ResourceType) {
			continue
		}
		probe := probePolicy(f.set)
		sets := toV3PolicySets([]simplifiedPolicy{probe})
		target := sets[0].Target
		switch f.name {
		case "operation":
			target = sets[0].Policies[0].Target
		case "roles":
			target = sets[0].Policies[0].Rules[0].Target
		}
		exp, err := readExport(sets)
		if err != nil {
			return err.Error()
		}
		tree := exp.Trees[probeTenant]
		if tree == nil || len(exp.Dropped[probeTenant]) > 0 || len(tree.Simplified) != 1 ||
			len(tree.Simplified[0].Policies) != 1 || !f.same(tree.Simplified[0]) {
			if f.quoted {
				return fmt.Sprintf("%s %s: a ' in %s ends the quoted text of the target %s, so the agent cannot "+
					"read the value back from it; write %s without '", f.name, f.value, f.noun, target, f.noun)
			}
			return fmt.Sprintf("%s %s: the agent does not read it back from the target %s", f.name, f.value, target)
		}
	}
	return ""
}

// exportRefusal returns why the agent leaves out the simplified policy p,
// without its condition, as [toV3PolicySets] exports it, or "":
// [conditionTextRefusal] checks the condition. It is the reason [policyir.FromRegular] gives
// for failing the tenant of p or for leaving a part of it out, as
// [agentReason] words it for the uploader.
func exportRefusal(p simplifiedPolicy) string {
	p.Condition = nil
	exp, err := readExport(toV3PolicySets([]simplifiedPolicy{p}))
	if err != nil {
		return err.Error()
	}
	if err := exp.Failed[p.Tenant]; err != nil {
		return agentReason(err)
	}
	if dropped := exp.Dropped[p.Tenant]; len(dropped) > 0 {
		return agentReason(errors.New(dropped[0].Reason))
	}
	return ""
}

// readExport reads the policy sets as the agent reads an export without PIPs.
func readExport(sets []v3PolicySet) (*policyir.Export, error) {
	raw, err := json.Marshal(v3PolicySetsResponse{PolicySets: sets})
	if err != nil {
		return nil, err
	}
	return policyir.FromRegular(raw, []byte(`{"pips": []}`))
}

// agentReason returns the reason the agent gives in err for refusing one
// uploaded policy, worded for the uploader, who names the policy and its
// condition already and wrote no set, policy, or rule of the export. For a
// condition that does not parse, it returns the parser's reason without the
// condition. For a probe export the agent leaves out, it drops the element,
// the isolation, and the rule id [toV3PolicySets] made up, and calls the
// policy "the policy".
func agentReason(err error) string {
	if e, ok := errors.AsType[*policyir.SyntaxError](err); ok {
		return e.Reason
	}
	reason := err.Error()
	if e, ok := errors.AsType[*policyir.ElementError](err); ok {
		reason = e.Element.Reason
	}
	reason = strings.TrimPrefix(reason, "isolated: ")
	if rest, ok := strings.CutPrefix(reason, "simplified policy "+policyir.Quote(ruleID(0, 0)).String()+" "); ok {
		return "the policy " + rest
	}
	return strings.TrimPrefix(reason, "rule "+policyir.Quote(ruleID(0, 0)).String()+": ")
}

// splitTokenRefusal returns why access-control refuses text for a tab, a line
// feed, or a carriage return inside an operator of several words or inside a
// list, or "". The agent's parser takes them as spaces there; access-control
// takes only spaces, and a tab or a line break only between two tokens.
func splitTokenRefusal(text string) string {
	masked := quotedPattern.ReplaceAllString(text, "''")
	for _, re := range splitOperatorPatterns {
		if m := re.FindString(masked); m != "" {
			return fmt.Sprintf("operator %q holds a tab or a line break between its words", m)
		}
	}
	if splitListPattern.MatchString(masked) {
		return "a list holds a tab or a line break around a comma"
	}
	return ""
}

var (
	quotedPattern         = regexp.MustCompile(`'[^']*'`)
	splitOperatorPatterns = func() []*regexp.Regexp {
		var out []*regexp.Regexp
		for _, pair := range [][2]string{
			{"GREATER", "THAN"}, {"LESS", "THAN"}, {"THAN", "OR"}, {"OR", "EQUAL"}, {"EQUAL", "TO"},
			{"IS", "NOT"}, {"IS", "NULL"}, {"NOT", "NULL"}, {"IS", "EMPTY"}, {"NOT", "EMPTY"},
			{"IS", "SUBSET"}, {"NOT", "SUBSET"}, {"NOT", "CONTAINS"}, {"CONTAINS", "ANY"},
			{"NOT", "IN"}, {"NOT", "MATCH"}, {"NOT", "EQUALS"},
		} {
			out = append(out, regexp.MustCompile(`\b`+pair[0]+`[ \t\n\r]*[\t\n\r][ \t\n\r]*`+pair[1]+`\b`))
		}
		return out
	}()
	splitListPattern = regexp.MustCompile(`,[ \t\n\r]*[\t\n\r]|[\t\n\r][ \t\n\r]*,`)
)

// The operand kinds of [operandKind], grouped by where an operator takes
// them.
var (
	singleSubjectKinds = []string{"subject.id", "subject.name", "subject.type", "subject.serviceAccount"}
	multiSubjectKinds  = []string{"subject.roles", "subject.scopes", "subject.permissions", "entitledResources"}
	eqLeftKinds        = concat(singleSubjectKinds, []string{"attribute", "resourceType", "resource", "operation", "pip"})
	singleKinds        = concat(singleSubjectKinds, []string{
		"pip", "attribute", "string", "number", "boolean", "operation", "resourceType", "resource",
	})
	multiKinds = concat(multiSubjectKinds, []string{"subject.permissionScope", "pip", "attribute"})
	arithKinds = []string{"attribute", "resource", "number"}
	listKinds  = []string{"string list", "number list"}
)

func concat(a, b []string) []string { return append(slices.Clone(a), b...) }

// operandKindRefusal returns why access-control refuses the operands of cmp
// for its operator, or "".
func operandKindRefusal(cmp policyir.Compare) string {
	l, r := operandKind(cmp.Left), operandKind(cmp.Right)
	// A list of one literal also stands where a single literal does.
	r1 := r
	if list, ok := cmp.Right.(policyir.List); ok && len(list.Items) == 1 {
		r1 = map[string]string{"string list": "string", "number list": "number"}[r]
	}
	in := slices.Contains[[]string]
	var ok bool
	switch cmp.Op {
	case policyir.OpEQ, policyir.OpNE:
		ok = in(eqLeftKinds, l) && in(singleKinds, r) || in(singleKinds, l) && in(eqLeftKinds, r)
	case policyir.OpLT, policyir.OpLE, policyir.OpGT, policyir.OpGE:
		ok = in(arithKinds, l) && in(arithKinds, r) || in(singleKinds, l) && in(singleKinds, r)
	case policyir.OpIsNull, policyir.OpIsNotNull:
		ok = in(singleKinds, l) || l == "subject.permissionScope"
	case policyir.OpIsEmpty, policyir.OpIsNotEmpty:
		ok = in(multiKinds, l)
	case policyir.OpContains, policyir.OpNotContains:
		ok = in(multiKinds, l) && (in(singleKinds, r) || in(singleKinds, r1))
	case policyir.OpContainsAny, policyir.OpNotContainsAny, policyir.OpIsSubset, policyir.OpIsNotSubset:
		ok = in(multiKinds, l) && (in(listKinds, r) || in(multiKinds, r))
	case policyir.OpMatch, policyir.OpNotMatch:
		ok = in(eqLeftKinds, l) && r == "pattern"
	case policyir.OpIn, policyir.OpNotIn:
		ok = in(singleKinds, l) && (in(listKinds, r) || in(multiKinds, r))
	default:
		ok = true
	}
	if ok {
		return ""
	}
	if cmp.Op.Unary() {
		return fmt.Sprintf("%s does not take %s", spelled(cmp.Op), describeKind(l))
	}
	return fmt.Sprintf("%s does not take %s on the left and %s on the right",
		spelled(cmp.Op), describeKind(l), describeKind(r))
}

// operandKind returns the kind of operand o that decides which operators take
// it.
func operandKind(o policyir.Operand) string {
	switch o := o.(type) {
	case policyir.String:
		return "string"
	case policyir.Number:
		return "number"
	case policyir.Bool:
		return "boolean"
	case policyir.List:
		for _, item := range o.Items {
			if _, ok := item.(policyir.Number); !ok {
				return "string list"
			}
		}
		return "number list"
	case policyir.Resource:
		if o.Path == "" {
			return "resource"
		}
		return "attribute"
	case policyir.Unsupported:
		return "attribute"
	case policyir.Subject:
		return "subject." + string(o.Attr)
	case policyir.PIPRef:
		return "pip"
	case policyir.Entitled:
		return "entitledResources"
	case policyir.Operation:
		return "operation"
	case policyir.ResourceType:
		return "resourceType"
	case policyir.Pattern:
		return "pattern"
	}
	return fmt.Sprintf("%T", o)
}

// spelled returns op as a condition writes it: ==, !=, <, <=, >, or >= for
// the comparisons that have a symbol, and the words of op with spaces
// otherwise, such as IS NOT EMPTY.
func spelled(op policyir.Operator) string {
	symbols := map[policyir.Operator]string{
		policyir.OpEQ: "==", policyir.OpNE: "!=", policyir.OpLT: "<", policyir.OpLE: "<=",
		policyir.OpGT: ">", policyir.OpGE: ">=",
	}
	if s, ok := symbols[op]; ok {
		return s
	}
	return strings.ReplaceAll(string(op), "_", " ")
}

func describeKind(kind string) string {
	switch kind {
	case "attribute":
		return "a resource attribute"
	case "resource":
		return "the whole resource"
	case "pip":
		return "a PIP"
	case "string", "number", "boolean", "string list", "number list", "pattern":
		return "a " + kind
	}
	return kind
}

// booleanListRefusal returns why access-control refuses a boolean on the
// right of cmp, or "": a list operator other than IN takes none.
func booleanListRefusal(cmp policyir.Compare) string {
	list, ok := cmp.Right.(policyir.List)
	if !ok || cmp.Op == policyir.OpIn {
		return ""
	}
	for _, item := range list.Items {
		if _, ok := item.(policyir.Bool); ok {
			return fmt.Sprintf("%s does not take a boolean in its list", spelled(cmp.Op))
		}
	}
	return ""
}

// operandRefusal returns why a simplified policy may not read operand o, or
// "". It refuses the operation and a PIP named subject.permissions.<name>.
// Unless declared is nil, it also refuses the permission scope where the
// tenant declares no subject.permissionScope, and a PIP name that no PIP of
// the tenant declares.
func operandRefusal(o policyir.Operand, declared map[string]bool) string {
	switch o := o.(type) {
	case policyir.Operation:
		return "a simplified policy does not read the operation"
	case policyir.Subject:
		if o.Attr == policyir.SubjectPermissionScope && declared != nil && !declared["subject.permissionScope"] {
			return "subject.permissionScope needs a PIP of that name declared in the tenant"
		}
	case policyir.PIPRef:
		switch {
		case strings.HasPrefix(o.Name, "subject.permissions."):
			return fmt.Sprintf("%s: a condition reads subject.permissions only as a whole", o.Name)
		case declared == nil:
		case o.Name == "subject.permissionScope":
			if !declared[o.Name] {
				return "subject.permissionScope needs a PIP of that name declared in the tenant"
			}
		case !declared[o.Name] && pipNamePattern.MatchString(o.Name) && !strings.Contains(o.Name, "-"):
			return fmt.Sprintf("%s is not a PIP of the tenant", o.Name)
		}
	}
	return ""
}
