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
	"authz-agent/internal/policyir"
)

// Rejection is one form of a tenant's tree that the legacy service executes
// and the agent cannot: a form [policyir.Tree.Unsupported] lists, a filter
// predicate that reads a PIP whose jsonPath or claim the agent does not
// compile, or a comparison the generator has no translation for.
type Rejection struct {
	// Where places the form: for a form the tree lists, the path of
	// [policyir.Finding.Where], such as
	// `set "s1" > policy "p1" > rule "r1" > condition`; for a comparison,
	// the innermost set, the policy, the rule, and the place of its condition,
	// such as `set "s1" > policy "p1" > rule "r1" > rule_condition`, and the
	// operation of the copy of the tree that subject allowed reads.
	Where policyir.Text
	// Form names the kind of form: a [policyir.Form], FormGenerator, or
	// FormSpecification.
	Form policyir.Form
	// Text quotes the form, or says what the generator lacks.
	Text policyir.Text
}

// The forms of a [Rejection] for a comparison: FormGenerator for a cell whose
// outcome the values decide and no template of the generator answers,
// FormSpecification for a cell the specification answers unsupported or bad
// request.
const (
	FormGenerator     policyir.Form = "generator"
	FormSpecification policyir.Form = "specification"
)

// gapError is a comparison the generator cannot translate, of form.
type gapError struct {
	form policyir.Form
	err  error
}

func gap(form policyir.Form, err error) error { return &gapError{form: form, err: err} }

func (e *gapError) Error() string { return e.err.Error() }
func (e *gapError) Unwrap() error { return e.err }

// RejectedError is the error [Generate] returns for a tree with a form the
// agent cannot execute: the candidate snapshot of the tenant is rejected as a
// whole, and none of its forms is executed in part. It lists every form
// [policyir.Tree.Unsupported] finds and every filter predicate that reads a
// PIP whose jsonPath or claim the agent does not compile, or else the first
// comparison the generator cannot translate. A defect of the export, such as
// a missing cell or knob, is another error: it is no form of the tenant's.
type RejectedError struct {
	Rejections []Rejection
}

// Error names the one rejection, or the count of rejections and the first
// of them; Rejections lists them all. The text holds at most
// [policyir.MaxText] bytes, however many forms the tenant has.
func (e *RejectedError) Error() string {
	if len(e.Rejections) == 0 {
		return "the tenant has a form the agent cannot execute"
	}
	r := e.Rejections[0]
	if len(e.Rejections) == 1 {
		return policyir.Textf("the tenant has a form the agent cannot execute: %s: %s: %s", r.Where, r.Form, r.Text).String()
	}
	return policyir.Textf("the tenant has %d forms the agent cannot execute, listed under rejected.forms in "+
		"/health; the first is %s: %s: %s", len(e.Rejections), r.Where, r.Form, r.Text).String()
}

// Failure is a part of the tenant that the agent cannot evaluate: the module
// evaluates it on no request. The tenant stays in service, and the list is
// what a health check reports. A part marked [Failure.Filter] is read by
// check/filter alone.
//
// A set the legacy service never evaluates ([policyir.PolicySet.AlwaysFails]),
// a set that a damaged export leaves unusable ([policyir.PolicySet.Isolated]),
// and a set or a policy with a MATCH pattern or an operand the agent refuses
// ([policyir.Policy.Isolated]) have a decision that is an unknown value of
// ADR-0098 wherever their target lets them apply, and not a failed one: a
// resource whose answer depends on that decision is denied with the decision
// unknown, and one whose answer does not is decided by the other parts.
//
// A PIP a condition reads that the tenant does not declare, an isolated PIP
// declaration ([policyir.PIP.Isolated]), subject.permissions where the tenant
// declares no MAPPING PIP or an isolated one, or a PERMISSION_SCOPE PIP that a
// predicate reads by its name rather than by a key is a failed value, as a PIP
// whose call failed is: a rule whose condition depends on it denies the resource,
// whatever the other parts give.
//
// Set, Policy, and PIP are cut as [policyir.Clip] cuts them, so the text a
// Failure keeps has a bound that no ID, name, or url of the export moves.
type Failure struct {
	// Set is the ID of the failing set, of the set that holds the failing
	// policy, or of the innermost set whose condition reads the failing PIP;
	// for a fault of a key of a mapping table, of the first set that reads
	// subject.permissions ([gen.readMappings]).
	Set policyir.Text
	// Policy is the ID of the failing policy, empty for a failing set or PIP.
	Policy policyir.Text
	// PIP is the name of the failing PIP, empty for a failing set or policy.
	PIP policyir.Text
	// Reason says why the part fails.
	Reason policyir.Text
	// Filter is set where only check/filter reads the part: a filter
	// predicate, a parameter of a customPredicate, or the PIP one of them
	// names. check/resource reads no such part. Where its rule is reached
	// under targets that hold, the filter is DENY (ADR-0099 R6); where a
	// target on the rule's path is unknown, the rule gets the rows ADR-0099
	// R9 gives a condition unknown on every row, and the algorithms combine
	// them with its siblings'.
	Filter bool
	// Default is set where the part fails only a request that needs the
	// defaultValue of a PIP, which a limit refuses. A denial names such a
	// part only where the request read it and it failed, so that a policy
	// that cannot apply leaves the reason alone.
	Default bool
}

// Static reports whether every check request that may reach the part finds it
// failing: it is not one only check/filter reads ([Failure.Filter]), nor one
// that only a request needing a defaultValue fails at ([Failure.Default]).
// The reason of a denial names such a part where a policy that reads it may
// apply ([Module.ApplicableParts]).
func (f Failure) Static() bool { return !f.Filter && !f.Default }

// Part is the name the reason of a denial gives the failing part: a PIP by its
// name, a policy as "policy <id>", and a set as "set <id>".
func (f Failure) Part() string {
	switch {
	case f.PIP != (policyir.Text{}):
		return f.PIP.String()
	case f.Policy != (policyir.Text{}):
		return "policy " + f.Policy.String()
	}
	return "set " + f.Set.String()
}

// operationPart is the name the reason of a denial gives the decision for
// operation that lies deeper than [maxAccessLevel].
func operationPart(operation string) string { return "operation " + policyir.Clip(operation).String() }

// note appends the part of a static f to g.failing, from which [gen.cond]
// takes the parts of the condition whose leaves recorded them.
func (g *gen) note(f Failure) {
	if f.Static() {
		g.failing = append(g.failing, f.Part())
	}
}

// fail notes the part of f and records f.
func (g *gen) fail(f Failure) int {
	g.note(f)
	return g.record(f)
}

// record records a failure once and returns its index in g.failures. A part
// that check/resource reads as well as check/filter is one failure, not
// marked Filter.
func (g *gen) record(f Failure) int {
	key := f
	key.Filter = false
	if i, ok := g.failureAt[key]; ok {
		g.failures[i].Filter = g.failures[i].Filter && f.Filter
		return i
	}
	if g.failureAt == nil {
		g.failureAt = map[Failure]int{}
	}
	g.failureAt[key] = len(g.failures)
	g.failures = append(g.failures, f)
	return len(g.failures) - 1
}

// whereText places the condition the generator translates, as
// [Rejection.Where] describes.
func (g *gen) whereText() policyir.Text { return g.here().text() }

// nodePlace is the place of a node or a condition in the tree of a tenant, or
// in the copy of the tree for the operation op, where op is not nil. The zero
// nodePlace is the tree itself.
type nodePlace struct {
	whereNow
	op *string
}

// here is the place that g translates.
func (g *gen) here() nodePlace { return nodePlace{g.where, g.fixedOp} }

// text names p, as [Rejection.Where] describes.
func (p nodePlace) text() policyir.Text {
	var parts []policyir.Text
	for i, id := range []string{p.set, p.policy, p.rule}[:p.level] {
		parts = append(parts, policyir.Textf([]string{"set %s", "policy %s", "rule %s"}[i], policyir.Quote(id)))
	}
	if p.place != "" {
		parts = append(parts, policyir.Clip(string(p.place)))
	}
	if p.op != nil {
		parts = append(parts, policyir.Textf("(subject allowed %s)", policyir.Quote(*p.op)))
	}
	if len(parts) == 0 {
		return policyir.Clip("the tree of the tenant")
	}
	return policyir.Join(" > ", parts...)
}
