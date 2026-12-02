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
	"cmp"
	"fmt"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// An iterate whose permission scope failed has a failed value of ADR-0098,
// as a failed PIP in a condition does: wherever it stands under targets that
// do not exclude it, the resource is denied with the decision unknown,
// whatever a neighbour permits (R11). A set the agent never executes (an
// iterate over anything but the permission scope, or without a combining
// algorithm it can read), a set or a policy isolated by a pattern that does
// not compile, and subject allowed or denied over a decision for another
// operation that fails or that holds such a set have an unknown decision
// that is not a failed value (items 4, 5, and 7): the resource is denied
// with the decision unknown only where the answer depends on that decision,
// and a neighbour that permits whatever it is decides the resource (R2).

// railAllowSet is a top-level set that permits read on doc.
const railAllowSet = `{"policySetId": "allow", "status": "ACTIVE", "target": "resourceType == 'doc'",
	"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [` + railAllowPolicy + `]}`

// railAllowPolicy is a policy that permits every request.
const railAllowPolicy = `{"policyId": "allowp", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
	"tenantId": "t1", "rules": [{"ruleId": "allowr", "target": "true", "effect": "ALLOW", "tenantId": "t1"}]}`

// railDenyPolicy is a policy that denies every request.
const railDenyPolicy = `{"policyId": "denyp", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
	"tenantId": "t1", "rules": [{"ruleId": "denyr", "target": "true", "effect": "DENY", "tenantId": "t1"}]}`

// railBadPattern is a MATCH pattern package regexp does not compile.
const railBadPattern = "resource.p MATCH a)|(b"

// railSet is a set of the id, target, and algorithm given, with the iterate
// and the policies given and the nested sets given; iterate is "" or the JSON
// object of an iterate.
func railSet(id, target, alg, iterate string, policies []string, nested ...string) string {
	it := ""
	if iterate != "" {
		it = `"iterate": ` + iterate + `, `
	}
	ns := ""
	if len(nested) > 0 {
		ns = `"policySets": [` + strings.Join(nested, ", ") + `], `
	}
	return fmt.Sprintf(`{"policySetId": %q, "status": "ACTIVE", "target": %s, "combiningAlgorithm": %q, `+
		`"tenantId": "t1", %s%s"policies": [%s]}`, id, genJSON(target), alg, it, ns, strings.Join(policies, ", "))
}

// railPolicy is a policy of the target given under PERMIT_UNLESS_DENY with
// one ALLOW rule of the condition given ("" for none). It permits whatever
// the condition gives, unless the condition has a failed value.
func railPolicy(id, target, condition string) string {
	return railPolicyOf(id, target, "PERMIT_UNLESS_DENY", condition)
}

// railStrictPolicy is [railPolicy] under DENY_UNLESS_PERMIT: it permits only
// where the condition holds.
func railStrictPolicy(id, target, condition string) string {
	return railPolicyOf(id, target, "DENY_UNLESS_PERMIT", condition)
}

func railPolicyOf(id, target, alg, condition string) string {
	cond := ""
	if condition != "" {
		cond = `"condition": ` + genJSON(condition) + `, `
	}
	return fmt.Sprintf(`{"policyId": %q, "target": %s, "combiningAlgorithm": %q, "tenantId": "t1", `+
		`"rules": [{"ruleId": %q, "target": "true", %s"effect": "ALLOW", "tenantId": "t1"}]}`,
		id, genJSON(target), alg, id+"r", cond)
}

// railSource is how the request answers the sources the tree reads.
type railSource struct {
	name   string
	g      string // the state of subject.g, VALUE "x" or ERROR
	failed bool   // the permission scope failed
}

var (
	railAnswered   = railSource{"sources answered", "VALUE", false}
	railPIPFailed  = railSource{"subject.g failed", "ERROR", false}
	railScopeFails = railSource{"permission scope failed", "VALUE", true}
)

// railCase is a tree and the answer the agent profile gives read on it.
// decision is the decision where allow is false: unknown where it is empty.
type railCase struct {
	name     string
	sets     []string
	source   railSource
	allow    bool
	decision string
}

// railFailingSets are the sets whose decision the agent reads as unknown,
// each with an ALLOW rule that would permit read if the set were executed,
// by the target the set gets, and the source that makes it unknown. failed is
// set for the one whose unknown decision is a failed value. everywhere is set
// for a set whose own target the agent refuses: the target then matches
// every request, so the set is unknown under a target written for write only
// too.
var railFailingSets = []struct {
	name       string
	set        func(id, target string) string
	source     railSource
	failed     bool
	everywhere bool
}{
	{"an iterate over subject.roles", func(id, target string) string {
		return railSet(id, target, "DENY_UNLESS_PERMIT",
			`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	}, railAnswered, false, false},
	{"an iterate without a combiningAlgorithm", func(id, target string) string {
		return railSet(id, target, "DENY_UNLESS_PERMIT", `{"foreach": "subject.permissionScope"}`,
			[]string{railAllowPolicy})
	}, railAnswered, false, false},
	{"an iterate with an unknown combiningAlgorithm", func(id, target string) string {
		return railSet(id, target, "DENY_UNLESS_PERMIT",
			`{"foreach": "subject.permissionScope", "combiningAlgorithm": "FIRST_APPLICABLE"}`, []string{railAllowPolicy})
	}, railAnswered, false, false},
	{"an iterate over a permission scope that failed", func(id, target string) string {
		return railSet(id, target, "DENY_UNLESS_PERMIT",
			`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	}, railScopeFails, true, false},
	{"a set whose target holds a pattern that does not compile", func(id, target string) string {
		return railSet(id, target+" AND "+railBadPattern, "PERMIT_UNLESS_DENY", "", []string{railAllowPolicy})
	}, railAnswered, false, true},
}

// railFailingPolicies are the policies the agent isolates, whose decision is
// unknown and not a failed value, each of which would permit read if it
// compiled.
var railFailingPolicies = []struct {
	name, policy string
}{
	{"a policy whose rule condition holds a pattern that does not compile",
		railPolicy("bad", "true", railBadPattern)},
	{"a policy whose target holds a pattern that does not compile", railPolicy("bad", railBadPattern, "")},
}

// railWriteDecisions are the parts of a tree that make the decision for
// write unknown, each beside nothing else that applies to write; with the
// source answered, each permits write, except a set the agent never executes,
// which is unknown whatever the sources answer (always).
var railWriteDecisions = []struct {
	name   string
	set    string
	source railSource
	always bool
}{
	{"a failed GENERAL PIP", railSet("w", "resourceType == 'doc' AND operation == 'write'", "DENY_UNLESS_PERMIT", "",
		[]string{railPolicy("wp", "true", "subject.g == 'x'")}), railPIPFailed, false},
	{"a failed permission scope", railSet("w", "resourceType == 'doc' AND operation == 'write'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`,
		[]string{railAllowPolicy}), railScopeFails, false},
	{"a set the agent never executes", railSet("w", "resourceType == 'doc' AND operation == 'write'",
		"DENY_UNLESS_PERMIT", `{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`,
		[]string{railAllowPolicy}), railAnswered, true},
	{"a set the agent never executes under a target over a failed PIP", railSet("w",
		"resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy}),
		railPIPFailed, true},
}

// railReadOnly is the target under which a node applies to read alone.
const railReadOnly = "resourceType == 'doc' AND operation == 'read'"

// railCases builds the table: each part in each position beside a part that
// permits, alone, and beside a permit that a deny overrides, the failed
// source answered where the case reads one, and the part kept out of read by
// its target. A failed part denies beside a permit; an unknown one denies
// only where nothing permits whatever its decision is.
func railCases() []railCase {
	var cs []railCase
	add := func(name string, src railSource, want bool, sets ...string) {
		cs = append(cs, railCase{name: name, sets: sets, source: src, allow: want})
	}
	// denied adds a tree that a sibling denies whatever the unknown part
	// gives: the decision is deny, not unknown
	denied := func(name string, src railSource, sets ...string) {
		cs = append(cs, railCase{name: name, sets: sets, source: src, decision: "deny"})
	}
	for _, f := range railFailingSets {
		add(f.name+", top-level, beside a set that permits", f.source, !f.failed, f.set("f", railReadOnly), railAllowSet)
		add(f.name+", nested under PERMIT_OVERRIDES beside a policy that permits", f.source, !f.failed,
			railSet("top", "resourceType == 'doc'", "PERMIT_OVERRIDES", "", []string{railAllowPolicy},
				f.set("f", "operation == 'read'")))
		add(f.name+", two levels down beside a set that permits", f.source, !f.failed,
			railSet("top", "resourceType == 'doc'", "PERMIT_OVERRIDES", "", []string{railAllowPolicy},
				railSet("mid", "true", "PERMIT_OVERRIDES", "", []string{railAllowPolicy}, f.set("f", "true"))),
			railAllowSet)
		add(f.name+", nested under a target over a failed PIP", railSource{f.source.name + ", subject.g failed",
			"ERROR", f.source.failed}, !f.failed,
			railSet("top", "resourceType == 'doc'", "PERMIT_OVERRIDES", "", []string{railAllowPolicy},
				f.set("f", "subject.g == 'x'")), railAllowSet)
		add(f.name+", under a target that holds for write only", f.source, true,
			f.set("f", "resourceType == 'doc' AND operation == 'write'"), railAllowSet)
		add(f.name+", top-level, alone", f.source, false, f.set("f", railReadOnly))
		add(f.name+", nested under DENY_OVERRIDES beside a policy that permits", f.source, false,
			railSet("top", "resourceType == 'doc'", "DENY_OVERRIDES", "", []string{railAllowPolicy},
				f.set("f", "operation == 'read'")))
		if !f.failed {
			denied(f.name+", nested under DENY_OVERRIDES beside a policy that denies", f.source,
				railSet("top", "resourceType == 'doc'", "DENY_OVERRIDES", "", []string{railDenyPolicy},
					f.set("f", "operation == 'read'")))
		}
	}
	scoped := railFailingSets[3]
	add(scoped.name+", top-level, beside a set that permits", railSource{"permission scope answered", "VALUE", false},
		true, scoped.set("f", railReadOnly), railAllowSet)
	for _, p := range railFailingPolicies {
		add(p.name+", under PERMIT_OVERRIDES beside a policy that permits", railAnswered, true,
			railSet("s", "resourceType == 'doc'", "PERMIT_OVERRIDES", "", []string{p.policy, railAllowPolicy}))
		add(p.name+", in a set beside a set that permits", railAnswered, true,
			railSet("s", railReadOnly, "DENY_UNLESS_PERMIT", "", []string{p.policy}), railAllowSet)
		add(p.name+", in a nested set beside a set that permits", railAnswered, true,
			railSet("s", "resourceType == 'doc'", "PERMIT_OVERRIDES", "", []string{railAllowPolicy},
				railSet("n", "true", "DENY_UNLESS_PERMIT", "", []string{p.policy})), railAllowSet)
		add(p.name+", in a set whose target holds for write only", railAnswered, true,
			railSet("s", "resourceType == 'doc' AND operation == 'write'", "DENY_UNLESS_PERMIT", "",
				[]string{p.policy}), railAllowSet)
		add(p.name+", alone in a set", railAnswered, false,
			railSet("s", railReadOnly, "DENY_UNLESS_PERMIT", "", []string{p.policy}))
		add(p.name+", under DENY_OVERRIDES beside a policy that permits", railAnswered, false,
			railSet("s", "resourceType == 'doc'", "DENY_OVERRIDES", "", []string{p.policy, railAllowPolicy}))
		denied(p.name+", under DENY_OVERRIDES beside a policy that denies", railAnswered,
			railSet("s", "resourceType == 'doc'", "DENY_OVERRIDES", "", []string{p.policy, railDenyPolicy}))
	}
	for _, w := range railWriteDecisions {
		for _, leaf := range []string{"subject allowed 'write' on resource", "subject denied 'write' on resource"} {
			add(leaf+" over "+w.name+", in a rule beside a set that permits", w.source, true, w.set,
				railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "", []string{railStrictPolicy("rp", "true", leaf)}),
				railAllowSet)
			add(leaf+" over "+w.name+", in a rule under PERMIT_OVERRIDES beside a policy that permits", w.source,
				true, w.set, railSet("r", railReadOnly, "PERMIT_OVERRIDES", "",
					[]string{railStrictPolicy("rp", "true", leaf), railAllowPolicy}))
			add(leaf+" over "+w.name+", in a rule alone", w.source, false, w.set,
				railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "", []string{railStrictPolicy("rp", "true", leaf)}))
		}
		add("subject allowed 'write' on resource over "+w.name+", in a rule", railAnswered, !w.always, w.set,
			railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject allowed 'write' on resource")}))
		add("subject allowed 'write' on resource OR true over "+w.name+", in a rule", w.source, true, w.set,
			railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject allowed 'write' on resource OR true")}))
		add("subject allowed 'write' on resource over "+w.name+", in the target of a policy that only permits",
			w.source, true, w.set, railSet("r", railReadOnly, "PERMIT_OVERRIDES", "",
				[]string{railPolicy("rp", "subject allowed 'write' on resource", ""), railAllowPolicy}))
	}
	return cs
}

// railAnswer generates the module of the sets with subject groups and the
// decision module, as the agent serves them, and returns allow and decision
// for a read of doc whose resource.p is "a".
func railAnswer(t *testing.T, sets []string, src railSource) (allow bool, decision any, err error) {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",\n")+`]}`),
		[]byte(`{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"}]}`))
	if err != nil {
		return false, nil, fmt.Errorf("FromRegular: %w", err)
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		return false, nil, fmt.Errorf("no tree of t1: failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	opt := DefaultOptions()
	opt.Groups, opt.Decision = true, true
	m, err := Generate(tree, table(t), opt)
	if err != nil {
		return false, nil, fmt.Errorf("Generate: %w", err)
	}
	body := Body{Operation: "read", ResourceType: "doc", Resource: mustDecode(t, `{"p": "a"}`), HasResource: true}
	values := map[string]Resolved{}
	m.Resolve(body, values)
	if src.g == "ERROR" {
		values[`["subj","g"]`] = resolved(t, "ERROR", "")
	} else {
		values[`["subj","g"]`] = resolved(t, "VALUE", `"x"`)
	}
	scope := &Scope{Passes: []map[string]Resolved{{}}}
	if src.failed {
		scope = &Scope{Failed: true}
	}
	req := Request{Body: body, Values: values, Scope: scope}
	return evalModule(t, m, req), evalRule(t, m, req, "decision"), nil
}

// TestAFailedPartDeniesBesideAPermitAndAnUnknownOneOnlyWhereTheAnswerDependsOnIt
// runs each part of the tree in each position, and the controls beside them,
// against the answer of the agent profile: allow false with the decision
// unknown where the answer depends on the part, and the neighbour's permit
// otherwise.
func TestAFailedPartDeniesBesideAPermitAndAnUnknownOneOnlyWhereTheAnswerDependsOnIt(t *testing.T) {
	known := loadKnownFailures(t, "c20")
	const test = "TestAFailedPartDeniesBesideAPermitAndAnUnknownOneOnlyWhereTheAnswerDependsOnIt"
	for _, c := range railCases() {
		key := test + "/" + c.name + ", " + c.source.name
		t.Run(c.name+", "+c.source.name, func(t *testing.T) {
			allow, decision, err := railAnswer(t, c.sets, c.source)
			if err != nil {
				t.Fatalf("%v\n%s", err, strings.Join(c.sets, ",\n"))
			}
			wantDecision := "permit"
			if !c.allow {
				wantDecision = cmp.Or(c.decision, "unknown")
			}
			failure := ""
			if allow != c.allow || decision != wantDecision {
				failure = fmt.Sprintf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, c.allow,
					wantDecision)
			}
			known.report(t, key, failure)
		})
	}
	known.checkListed(t, test+"/")
}

// An unevaluated set whose target is unknown through a failed source keeps
// the decision unknown where nothing else permits, so that the denial gets
// the reason of the failed source, and a neighbour that permits still
// decides the resource, also where the target over the source is that of a
// set above it. A set it does not hold, or holds where it never
// applies, is denied under that target as before, and a decision that reads
// it stays deny.
func TestAnUnevaluatedSetUnderATargetOverAFailedSourceDeniesWithTheDecisionUnknown(t *testing.T) {
	never := railSet("n", "resourceType == 'other'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	nestedIso := railSet("it", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	iso := railSet("it", "subject.g == 'x'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	for _, c := range []struct {
		name     string
		sets     []string
		allow    bool
		decision string
	}{
		{"alone", []string{iso}, false, "unknown"},
		{"beside a set that permits", []string{railAllowSet, iso}, true, "permit"},
		{"nested under a set whose target reads the source", []string{
			railSet("w", "subject.g == 'x'", "DENY_UNLESS_PERMIT", "", nil, nestedIso)}, false, "unknown"},
		{"subject denied over a write decision that nests it under a target over the source", []string{
			railSet("w", "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'", "DENY_UNLESS_PERMIT",
				"", nil, nestedIso),
			railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})}, false, "unknown"},
		{"control: nested under DENY_OVERRIDES beside a policy that denies, under a target over the source",
			[]string{railSet("w", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy}, nestedIso)},
			false, "deny"},
		{"control: PERMIT_UNLESS_DENY over an unevaluated set that never applies", []string{
			railSet("s", "subject.g == 'x'", "PERMIT_UNLESS_DENY", "", []string{railAllowPolicy}, never)}, false, "deny"},
		{"control: subject allowed over a PERMIT_UNLESS_DENY write decision beside an unevaluated set that never applies",
			[]string{
				railSet("w", "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'", "PERMIT_UNLESS_DENY",
					"", []string{railAllowPolicy}, never),
				railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "", []string{railDenyOver("subject allowed 'write' on resource")})},
			true, "permit"},
		{"control: a set that permits only where its target over the source holds", []string{
			railSet("s", "subject.g == 'x'", "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy})}, false, "deny"},
		{"control: the same set over an unevaluated set that never applies", []string{
			railSet("s", "subject.g == 'x'", "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}, never)}, false, "deny"},
		{"control: the same set as an iterate over a permission scope that answered", []string{
			railSet("s", "subject.g == 'x'", "DENY_UNLESS_PERMIT",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`,
				[]string{railAllowPolicy})}, false, "deny"},
		{"control: subject denied over a write decision under the target, beside an unevaluated set that never applies",
			[]string{
				railSet("w", "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'", "DENY_UNLESS_PERMIT",
					"", []string{railAllowPolicy}, never),
				railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
					[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})}, true, "permit"},
	} {
		t.Run(c.name, func(t *testing.T) {
			allow, decision, err := railAnswer(t, c.sets, railPIPFailed)
			if err != nil {
				t.Fatal(err)
			}
			if allow != c.allow || decision != c.decision {
				t.Errorf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, c.allow, c.decision)
			}
		})
	}
}

// railDenyOver is a policy under PERMIT_UNLESS_DENY with one DENY rule of the
// condition given.
func railDenyOver(condition string) string {
	return `{"policyId": "dp", "target": "true", "combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1",
		"rules": [{"ruleId": "dr", "target": "true", "condition": ` + genJSON(condition) +
		`, "effect": "DENY", "tenantId": "t1"}]}`
}

// In check/filter an iterate whose permission scope failed vetoes the rows
// a neighbour allows, as its failed value denies the resource in
// check/resource, while an iterate the agent never executes leaves them to
// the neighbour.
func TestTheFilterVetoesOnlyForAnIterateWhoseScopeFailed(t *testing.T) {
	for _, c := range []struct {
		name, foreach string
		want          string
	}{
		{"an iterate over a permission scope that failed", "subject.permissionScope", FilterDeny},
		{"an iterate over subject.roles", "subject.roles", FilterAllow},
	} {
		t.Run(c.name, func(t *testing.T) {
			it := railSet("f", railReadOnly, "DENY_UNLESS_PERMIT",
				`{"foreach": "`+c.foreach+`", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
			fa, _ := filterCallsIn(t, railAllowSet+",\n"+it, `{"pips": []}`, "doc", "read", nil, &Scope{Failed: true})
			if fa.Result != c.want {
				t.Errorf("filter = %s %v, want %s", fa.Result, fa.Text, c.want)
			}
		})
	}
}
