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
	"fmt"
	"maps"
	"math/rand/v2"
	"strings"
	"testing"
)

// twoReadingsNode is a node of a random tree whose targets are true, false,
// unknown through the failed GENERAL PIP subject.g, or, in a pass of an
// iterate, unknown in the pass of domain a and false in the others.
type twoReadingsNode struct {
	kind    string // set, policy, or rule
	id      string
	tgt     string // T, F, U, or P (the pass-reading target)
	form    int    // which text of an unknown target, an index of unknownTargets
	alg     string
	effect  string
	iterate string // the algorithm of the iterate of a set, or ""
	kids    []*twoReadingsNode
}

// unknownTargets are the texts of a target that is unknown where subject.g
// failed, on the resource {"p": "a"} that railAnswer sends.
var unknownTargets = []string{
	"subject.g == 'x'",
	"subject.g == 'x' OR resource.p == 'b'",
	"resource.p == 'a' AND subject.g == 'x'",
}

var twoReadingsAlgs = []string{"DENY_OVERRIDES", "PERMIT_OVERRIDES", "DENY_UNLESS_PERMIT", "PERMIT_UNLESS_DENY"}

// combine gives the decision of algorithm alg over the decisions outs of its
// children: permit, deny, or na.
func combine(alg string, outs []string) string {
	p, d := false, false
	for _, o := range outs {
		p = p || o == "permit"
		d = d || o == "deny"
	}
	r := map[string][4]string{ // permit, deny, both, none
		"DENY_OVERRIDES":     {"permit", "deny", "deny", "na"},
		"DENY_UNLESS_PERMIT": {"permit", "deny", "permit", "deny"},
		"PERMIT_OVERRIDES":   {"permit", "deny", "permit", "na"},
		"PERMIT_UNLESS_DENY": {"permit", "deny", "deny", "permit"},
	}[alg]
	switch {
	case p && d:
		return r[2]
	case p:
		return r[0]
	case d:
		return r[1]
	}
	return r[3]
}

// twoReadings evaluates a tree under a reading of its unknown targets: a
// target in read is read as ADR-0099 R10 reads an unknown target, which
// denies where some reading of the unknown targets below it denies and is
// not applicable otherwise; any other unknown target is read as false.
// passes are the domains of the passes of an iterate.
type twoReadings struct {
	read   map[*twoReadingsNode]bool
	passes []string
	pass   string // the domain of the pass being evaluated, "" outside one
}

func (e *twoReadings) eval(n *twoReadingsNode) string {
	tgt := n.tgt
	if tgt == "P" {
		tgt = map[bool]string{true: "U", false: "F"}[e.pass == "a"]
	}
	switch tgt {
	case "F":
		return "na"
	case "U":
		if !e.read[n] {
			return "na"
		}
		var below []*twoReadingsNode
		n.unknownBelow(&below, true)
		for m := range 1 << len(below) {
			inner := &twoReadings{read: maps.Clone(e.read), passes: e.passes, pass: e.pass}
			for i, u := range below {
				inner.read[u] = m>>i&1 == 1
			}
			if inner.inner(n) == "deny" {
				return "deny"
			}
		}
		return "na"
	}
	return e.inner(n)
}

// inner is the decision of n under a target that applies.
func (e *twoReadings) inner(n *twoReadingsNode) string {
	if n.kind == "rule" {
		return map[string]string{"ALLOW": "permit", "DENY": "deny"}[n.effect]
	}
	kids := func() string {
		var outs []string
		for _, k := range n.kids {
			outs = append(outs, e.eval(k))
		}
		return combine(n.alg, outs)
	}
	if n.iterate == "" {
		return kids()
	}
	if e.passes == nil {
		return combine(n.iterate, []string{kids()})
	}
	var outs []string
	for _, p := range e.passes {
		e.pass = p
		outs = append(outs, kids())
	}
	e.pass = ""
	return combine(n.iterate, outs)
}

// unknownBelow appends the nodes of unknown targets at n and below it, or
// only below it with skipSelf.
func (n *twoReadingsNode) unknownBelow(out *[]*twoReadingsNode, skipSelf bool) {
	if (n.tgt == "U" || n.tgt == "P") && !skipSelf {
		*out = append(*out, n)
	}
	for _, k := range n.kids {
		k.unknownBelow(out, false)
	}
}

func (n *twoReadingsNode) target() string {
	switch n.tgt {
	case "T":
		return "true"
	case "F":
		return "false"
	case "U":
		return unknownTargets[n.form]
	}
	return "subject.permissionScope.domain == 'a' AND subject.g == 'x'"
}

func (n *twoReadingsNode) json() string {
	switch n.kind {
	case "rule":
		return fmt.Sprintf(`{"ruleId": %q, "target": %s, "effect": %q, "tenantId": "t1"}`, n.id,
			genJSON(n.target()), n.effect)
	case "policy":
		var rs []string
		for _, k := range n.kids {
			rs = append(rs, k.json())
		}
		return fmt.Sprintf(`{"policyId": %q, "target": %s, "combiningAlgorithm": %q, "tenantId": "t1", `+
			`"rules": [%s]}`, n.id, genJSON(n.target()), n.alg, strings.Join(rs, ", "))
	}
	var ps, ss []string
	for _, k := range n.kids {
		if k.kind == "policy" {
			ps = append(ps, k.json())
		} else {
			ss = append(ss, k.json())
		}
	}
	it := ""
	if n.iterate != "" {
		it = fmt.Sprintf(`{"foreach": "subject.permissionScope", "combiningAlgorithm": %q}`, n.iterate)
	}
	return railSet(n.id, n.target(), n.alg, it, ps, ss...)
}

// twoReadingsTrees draws random trees of sets, policies, and rules.
type twoReadingsTrees struct {
	r     *rand.Rand
	count int
	nodes []*twoReadingsNode
}

func (g *twoReadingsTrees) node(kind string, depth int) *twoReadingsNode {
	g.count++
	n := &twoReadingsNode{kind: kind, id: fmt.Sprintf("%s%d", kind[:1], g.count),
		tgt: []string{"T", "T", "T", "F"}[g.r.IntN(4)], form: g.r.IntN(len(unknownTargets))}
	g.nodes = append(g.nodes, n)
	switch kind {
	case "rule":
		n.effect = []string{"ALLOW", "DENY"}[g.r.IntN(2)]
	case "policy":
		n.alg = twoReadingsAlgs[g.r.IntN(4)]
		for range 1 + g.r.IntN(2) {
			n.kids = append(n.kids, g.node("rule", depth+1))
		}
	default:
		n.alg = twoReadingsAlgs[g.r.IntN(4)]
		for range 1 + g.r.IntN(3) {
			if depth < 2 && g.r.IntN(3) == 0 {
				n.kids = append(n.kids, g.node("set", depth+1))
			} else {
				n.kids = append(n.kids, g.node("policy", depth+1))
			}
		}
	}
	return n
}

// tops draws one or two top-level sets.
func (g *twoReadingsTrees) tops() []*twoReadingsNode {
	var tops []*twoReadingsNode
	for range 1 + g.r.IntN(2) {
		tops = append(tops, g.node("set", 1))
	}
	return tops
}

// below returns the nodes below n.
func below(n *twoReadingsNode) []*twoReadingsNode {
	var out []*twoReadingsNode
	for _, k := range n.kids {
		out = append(append(out, k), below(k)...)
	}
	return out
}

// twoReadingsWant gives the answer of the root over tops under every reading
// of its unknown targets: allow where reading each as ADR-0099 R10 does
// permits, and the decision permit there, deny where every reading gives the
// same other decision, and unknown where two readings differ. passes are the
// domains of the passes of an iterate.
func twoReadingsWant(tops []*twoReadingsNode, passes []string) (allow bool, want string, unknowns int) {
	root := &twoReadingsNode{kind: "set", tgt: "T", alg: "PERMIT_OVERRIDES", kids: tops}
	var us []*twoReadingsNode
	root.unknownBelow(&us, false)
	outs := map[string]bool{}
	for m := range 1 << len(us) {
		e := &twoReadings{read: map[*twoReadingsNode]bool{}, passes: passes}
		for i, u := range us {
			e.read[u] = m>>i&1 == 1
		}
		outs[e.eval(root)] = true
	}
	all := &twoReadings{read: map[*twoReadingsNode]bool{}, passes: passes}
	for _, u := range us {
		all.read[u] = true
	}
	switch {
	case all.eval(root) == "permit":
		return true, "permit", len(us)
	case len(outs) > 1:
		return false, "unknown", len(us)
	}
	return false, "deny", len(us)
}

// twoReadingsCheck generates the module of sets and compares its answer with
// allow and want. Every other tree reads where a condition is not false as
// the negation of a rule (Options.negateNotF), so the rails of the leaves
// and the negation are compared through the same answer. With several
// unknown targets the decision may be unknown where one reading of them
// all would settle it: the generator reads the cases where some of them hold
// and others do not as unknown, so the decision may be unknown where want is
// deny, and, with exactPermit unset, also where want is permit.
func twoReadingsCheck(t *testing.T, i int, sets []string, src railSource, allow bool, want string, unknowns int,
	exactPermit bool) {
	t.Helper()
	opt := railOptions()
	opt.negateNotF = i%2 == 1
	gotAllow, dec, err := railAnswerOf(t, sets, src, railPIPg, "", opt)
	if err != nil {
		t.Fatalf("tree %d: %v\n%s", i, err, strings.Join(sets, ",\n"))
	}
	got := fmt.Sprint(dec)
	if dec == nil {
		got = "unknown"
	}
	if gotAllow {
		got = "permit"
	}
	if unknowns > 1 && got == "unknown" && (want == "deny" || want == "permit" && !exactPermit) {
		return
	}
	if gotAllow != allow || got != want {
		t.Errorf("tree %d (negateNotF %t): allow(read) = %v, decision %s; want %v, %s\n%s", i, opt.negateNotF,
			gotAllow, got, allow, want, strings.Join(sets, ",\n"))
	}
}

// One or two targets over the failed subject.g, at any level of a random
// tree under any algorithm, leave allow and the decision of the main module
// as the two readings of each target give them: the resource is allowed
// where reading every such target as ADR-0099 R10 does permits, and the
// decision is unknown where reading some of them as false gives another
// decision. A third of the trees put an iterate of one pass on a top-level
// set.
func TestAFailedTargetDecidesAsItsTwoReadingsDo(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 1000 {
		g := &twoReadingsTrees{r: r}
		tops := g.tops()
		src := railSource{"g failed", "ERROR", false, ""}
		if r.IntN(3) == 0 {
			tops[0].iterate, src.domain = twoReadingsAlgs[r.IntN(4)], "a"
		}
		for range 1 + r.IntN(2) {
			g.nodes[r.IntN(len(g.nodes))].tgt = "U"
		}
		allow, want, unknowns := twoReadingsWant(tops, nil)
		var sets []string
		for _, s := range tops {
			sets = append(sets, s.json())
		}
		twoReadingsCheck(t, i, sets, src, allow, want, unknowns, true)
		if t.Failed() {
			return
		}
	}
}

// As TestAFailedTargetDecidesAsItsTwoReadingsDo, under an iterate of two
// passes whose subtree holds a target over subject.g that reads the pass,
// unknown in the pass of domain a and false in the other.
func TestAFailedTargetThatReadsThePassDecidesAsItsTwoReadingsDo(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	passes := []string{"a", "b"}
	for i := range 1000 {
		g := &twoReadingsTrees{r: r}
		tops := g.tops()
		tops[0].iterate = twoReadingsAlgs[r.IntN(4)]
		inner := below(tops[0])
		inner[r.IntN(len(inner))].tgt = "P"
		if r.IntN(2) == 0 {
			inner[r.IntN(len(inner))].tgt = "U"
		}
		allow, want, unknowns := twoReadingsWant(tops, passes)
		var sets []string
		for _, s := range tops {
			sets = append(sets, s.json())
		}
		twoReadingsCheck(t, i, sets, railSource{"g failed", "ERROR", false, "a,b"}, allow, want, unknowns, true)
		if t.Failed() {
			return
		}
	}
}

// subject allowed or denied over the write decision of a random tree with a
// target over the failed subject.g, read through a rule of the read
// decision, is permit or deny where every reading of the write decision's
// unknown targets gives write the same permit or not, and unknown where two
// readings differ. Half the trees put an iterate of two passes on the first
// top-level set, with a target in it that reads the pass.
func TestSubjectAllowedOverAFailedTargetDecidesAsItsTwoReadingsDo(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	passes := []string{"a", "b"}
	for i := range 1000 {
		g := &twoReadingsTrees{r: r}
		tops := g.tops()
		g.nodes[r.IntN(len(g.nodes))].tgt = "U"
		if r.IntN(2) == 0 {
			tops[0].iterate = twoReadingsAlgs[r.IntN(4)]
			if tops[0].tgt == "U" {
				tops[0].tgt = "T"
			}
			inner := below(tops[0])
			inner[r.IntN(len(inner))].tgt = "P"
		}
		root := &twoReadingsNode{kind: "set", tgt: "T", alg: "PERMIT_OVERRIDES", kids: tops}
		var us []*twoReadingsNode
		root.unknownBelow(&us, false)
		permits, readings := 0, 1<<len(us)
		for m := range readings {
			e := &twoReadings{read: map[*twoReadingsNode]bool{}, passes: passes}
			for i, u := range us {
				e.read[u] = m>>i&1 == 1
			}
			if e.eval(root) == "permit" {
				permits++
			}
		}
		denied := r.IntN(2) == 0
		leaf := "subject allowed 'write' on resource"
		if denied {
			leaf = "subject denied 'write' on resource"
		}
		want := "unknown"
		switch permits {
		case readings:
			want = map[bool]string{false: "permit", true: "deny"}[denied]
		case 0:
			want = map[bool]string{false: "deny", true: "permit"}[denied]
		}
		var ws []string
		for _, s := range tops {
			ws = append(ws, s.json())
		}
		sets := []string{railSet("w", "operation == 'write'", "PERMIT_OVERRIDES", "", nil, ws...),
			railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "", []string{railStrictPolicy("rp", "true", leaf)})}
		twoReadingsCheck(t, i, sets, railSource{"g failed", "ERROR", false, "a,b"}, want == "permit", want,
			len(us), false)
		if t.Failed() {
			return
		}
	}
}
