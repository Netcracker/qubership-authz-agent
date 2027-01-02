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
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// clashUUID is a set ID whose SHA-256 starts with 36cf, so its short label is
// set_d5f62ec4_36cf.
const clashUUID = "d5f62ec4-1111-4111-8111-000000000001"

// oneRuleSet is a set of type doc with one policy of the target given and one
// ALLOW rule, whose other members are given as rule.
func oneRuleSet(id, target, rule string) string {
	return fmt.Sprintf(`{"policySetId": %s, "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p1",
			"target": %s, "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "r1", "effect": "ALLOW", "tenantId": "t1", %s}]}]}`, genJSON(id), genJSON(target), rule)
}

// simplifiedSet is a simplified set of type doc whose one policy grants every
// operation to role.
func simplifiedSet(id, role string) string {
	return fmt.Sprintf(`{"policySetId": %s, "status": "ACTIVE", "type": "SIMPLIFIED", "target": %q,
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p",
		"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [
		{"ruleId": "r", "target": %s, "effect": "ALLOW", "tenantId": "t1"}]}]}`, genJSON(id),
		policyir.SimplifiedSetTarget("doc"), genJSON("subject.roles CONTAINS ANY '"+role+"'"))
}

// treeOfSets loads the tree of a tenant with the sets given and no PIP but
// the GENERAL PIPs g and h.
func treeOfSets(t *testing.T, sets ...string) *policyir.Tree {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ", ")+`]}`),
		[]byte(`{"pips": [`+strings.ReplaceAll(generalPIPs, `{"name"`, `{"tenantId": "t1", "name"`)+`]}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	return tree
}

// The first ID once got the label of policy 1 of the set clashUUID, and the
// requests below were decided by the clauses of the other node.
func TestASetIDThatImitatesALabelIsDecidedByItsOwnRules(t *testing.T) {
	const keyB, keyC = `["res",".b"]`, `["res",".c"]`
	for _, id := range []string{"d5f62ec4\u36cfp1", "d5f62ec4\u36cfq1"} {
		tree := treeOfSets(t, oneRuleSet(clashUUID, "resource.c == 'open'", `"condition": "resource.a == 'x'"`),
			oneRuleSet(id, "true", `"condition": "resource.b == 'y'"`))
		for _, tc := range []struct {
			a, b string
			want bool
		}{{"x", "n", false}, {"n", "y", true}} {
			got := decideValues(t, tree, agentOptions(), map[string]Resolved{keyC: resolved(t, "VALUE", `"closed"`),
				keyA: resolved(t, "VALUE", genJSON(tc.a)), keyB: resolved(t, "VALUE", genJSON(tc.b))})
			if got != tc.want {
				t.Errorf("set %q: allow of a = %s, b = %s, c = closed is %t, want %t", id, tc.a, tc.b, got, tc.want)
			}
		}
	}
}

func TestAnIterateSetIDThatImitatesALabelIsDecidedByItsOwnPasses(t *testing.T) {
	// the short label of the first ID is set_d5f62ec4_ebc4, so its nested set
	// has the label set_d5f62ec4_ebc4_s1
	const uuid = "d5f62ec4-1111-4111-8111-111111111111"
	iterate := func(id, domain string) string {
		return strings.Replace(oneRuleSet(id, "true", fmt.Sprintf(
			`"condition": "subject.permissionScope.domain CONTAINS '%s'"`, domain)), `"status"`,
			`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "PERMIT_OVERRIDES"}, "status"`, 1)
	}
	outer := fmt.Sprintf(`{"policySetId": %q, "status": "ACTIVE", "target": "true", "tenantId": "t1",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "policySets": [%s]}`, uuid, iterate("nested", "d"))
	for _, id := range []string{"d5f62ec4\uebc4s1", "d5f62ec4\uebc5s1"} {
		m, err := Generate(treeOfSets(t, outer, iterate(id, "e")), table(t), agentOptions())
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		for domain, want := range map[string]bool{"d": true, "e": true, "f": false} {
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Scope: &Scope{Passes: []map[string]Resolved{
				{`["subj","permissionScope.domain"]`: resolved(t, "VALUE", fmt.Sprintf(`["%s"]`, domain))}}}}
			if got := evalModule(t, m, req); got != want {
				t.Errorf("set %q: allow in the pass of domain %s is %t, want %t", id, domain, got, want)
			}
		}
	}
}

// The copy of the tree for the operation "A\x01set" and the set of ID 1 in the
// copy for A once had one ID, dec_A_1_set_1.
func TestAnOperationThatImitatesACopyOfTheTreeIsDecidedByItsOwnRules(t *testing.T) {
	for _, op := range []string{"A\x01set", "A\x02set"} {
		set := fmt.Sprintf(`{"policySetId": "1", "status": "ACTIVE", "target": "resourceType == 'doc'",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [{"policyId": "p1",
			"target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [
			{"ruleId": "r1", "target": "operation == 'read'", "effect": "ALLOW", "tenantId": "t1",
				"condition": "subject allowed 'A' on resource AND resource.b == 'y'"},
			{"ruleId": "r2", "target": "operation == 'read'", "effect": "ALLOW", "tenantId": "t1", "condition": %s},
			{"ruleId": "r3", "target": "operation == 'A'", "effect": "ALLOW", "tenantId": "t1",
				"condition": "resource.a == 'x'"}]}]}`, genJSON("subject allowed '"+op+"' on resource"))
		for b, want := range map[string]bool{"n": false, "y": true} {
			got := decideValues(t, treeOfSets(t, set), agentOptions(), map[string]Resolved{
				keyA: resolved(t, "VALUE", `"x"`), `["res",".b"]`: resolved(t, "VALUE", genJSON(b))})
			if got != want {
				t.Errorf("operation %q: allow of a = x, b = %s is %t, want %t", op, b, got, want)
			}
		}
	}
}

func TestTheFilterListsTheRowsOfTheSetWhoseIDImitatesALabel(t *testing.T) {
	write := oneRuleSet(clashUUID, "operation == 'write'", `"rsqlPredicate": "a==\"1\""`)
	for _, id := range []string{"d5f62ec4\u36cfp1", "d5f62ec4\u36cfq1"} {
		read := oneRuleSet(id, "true", `"rsqlPredicate": "b==\"2\""`)
		for order, sets := range map[string]string{"last": write + "," + read, "first": read + "," + write} {
			got := filterOfRead(t, sets, nil)
			if text := got.Text[policyir.DialectRSQL]; text != `b=="2"` {
				t.Errorf("set %q %s: the filter for read is %s %q, want the rows of b==\"2\"", id, order, got.Result, text)
			}
		}
	}
}

// The parts are the kinds of text that the generator joins to an ID or an
// operation. The alphabet holds the characters that start them, and characters
// whose hex codes read as the digits of a depth or of a short label.
func TestTheNamesOfDifferentNodesDiffer(t *testing.T) {
	alphabet := []string{"_", "1", "a", "d", "e", "h", "p", "r", "s", "x", "\x01", "\x0e", "\x1a", "\u36cf", "\ufeff"}
	texts := []string{""}
	for from, length := 0, 1; length <= 3; length++ {
		to := len(texts)
		for _, s := range texts[from:to] {
			for _, c := range alphabet {
				texts = append(texts, s+c)
			}
		}
		from = to
	}
	ids := append(slices.Clone(texts), clashUUID, strings.Repeat("a", 65), strings.Repeat("a", 66))
	for _, s := range texts {
		ids = append(ids, "d5f62ec4"+s)
	}
	below := []string{"", "_s1", "_p1", "_p1_r1", "_dup2", "_each", "_any_surePermit", "_failed_1", "_failed_1_deny"}
	names := map[string]string{}
	add := func(name, what string) {
		if other, ok := names[name]; ok && other != what {
			t.Fatalf("%s is the name of %s and of %s, want one", name, other, what)
		}
		names[name] = what
	}
	for _, id := range ids {
		for _, part := range below {
			add(setLabel(id)+part, fmt.Sprintf("%q%s", id, part))
		}
	}
	for _, op := range texts {
		for _, part := range []string{"_1_mayPermitAnyValue", "_1_surePermit", "_2_surePermit", "_1_set_1", "_1_set_1_p1", "_2_set_1"} {
			add("dec_"+escapeID(op)+part, fmt.Sprintf("the copy for %q, %s", op, part))
		}
	}
}

// Set IDs decide nothing, so a tree answers alike under IDs that imitate the
// labels of its first set and of the nodes below it.
func TestATreeAnswersAlikeUnderSetIDsThatImitateItsLabels(t *testing.T) {
	trees := 24
	if testing.Short() {
		trees = 6
	}
	subjects := metamorphicSubjects(t)
	g := newTreeGen(929)
	generated := 0
	for i := range trees {
		tr := g.tree()
		tr.sets = append(tr.sets, g.set(0), g.set(0))
		imitating := tr.clone()
		imitating.sets[0].id = clashUUID
		for j, suffix := range []string{"p1", "s1", "p2", "each"} {
			if j+1 < len(imitating.sets) {
				imitating.sets[j+1].id = "d5f62ec4\u36cf" + suffix
			}
		}
		want, err := metamorphicAnswers(t, tr, subjects)
		if err != nil {
			continue // a form the agent refuses
		}
		generated++
		got, err := metamorphicAnswers(t, imitating, subjects)
		if err != nil {
			t.Errorf("tree %d: the tree generates, and not under the imitating IDs: %v", i, err)
			continue
		}
		if d := metamorphicDiff(subjects, want, got); d != "" {
			t.Errorf("tree %d: %s\nimitating:\n%s", i, d, imitating.policySets())
		}
	}
	if generated < trees/2 {
		t.Errorf("only %d of %d trees generate", generated, trees)
	}
}

// lateNames returns the tree of three rules that read one condition of five
// disjuncts over a PIP, for which both generators hash some names only while
// they write the text.
func lateNames(t *testing.T) *policyir.Tree {
	t.Helper()
	var or, sets []string
	for i := range 5 {
		or = append(or, fmt.Sprintf("subject.h == 'y%d' AND subject.id == 'k%d'", i, i))
	}
	for _, op := range []string{"read", "write", "delete"} {
		sets = append(sets, oneRuleSet("s-"+op, "true", fmt.Sprintf(`"target": "operation == '%s' AND subject.g == 'x'",
			"condition": "%s"`, op, strings.Join(or, " OR "))))
	}
	return treeOfSets(t, sets...)
}

// moduleKinds are the two generators, each from the generator of a tree.
var moduleKinds = map[string]func(*gen) (*Module, error){
	"check":  (*gen).check,
	"filter": func(g *gen) (*Module, error) { return newFilterGen(g).filter() },
}

// hashedNames returns the names that write hashes for tree, each with the key
// it is the hash of.
func hashedNames(t *testing.T, tree *policyir.Tree, opt Options, write func(*gen) (*Module, error)) map[string]string {
	t.Helper()
	g, err := newGen(tree, table(t), opt)
	if err != nil {
		t.Fatalf("newGen: %v", err)
	}
	if _, err := write(g); err != nil {
		t.Fatalf("generation: %v", err)
	}
	return g.names.hashes
}

// Each hashed name of the tree, one that only the writing of the text gives
// included, is held by another body here before the generation starts.
func TestABodyWhoseHashedNameIsTakenGetsANameOfItsOwn(t *testing.T) {
	for kind, write := range moduleKinds {
		t.Run(kind, func(t *testing.T) {
			tree := lateNames(t)
			names := hashedNames(t, tree, DefaultOptions(), write)
			if len(names) == 0 {
				t.Fatal("the module hashes no name")
			}
			renamed := 0
			for name := range names {
				g, err := newGen(tree, table(t), DefaultOptions())
				if err != nil {
					t.Fatalf("newGen: %v", err)
				}
				g.names.hashes[name] = "the key of another body"
				g.rule(name, dnf{{{cls: clsCheck, text: `input.key.operation == "another body"`}}})
				m, err := write(g)
				if err != nil {
					t.Errorf("%s: %v", name, err)
					continue
				}
				if strings.Contains(m.Text, "another body") {
					t.Errorf("%s: the module holds the other body", name)
				}
				if strings.Contains(m.Text, name) {
					renamed++ // the module writes a factor of few readers in place, without a name
				}
			}
			if renamed == 0 {
				t.Errorf("no module holds the 64 digits of one of the names %v", slices.Sorted(maps.Keys(names)))
			}
		})
	}
}

// The body here takes the name without a record of its key, as a rule named by
// other means than its hash would.
func TestARuleWhoseNameHasOtherClausesFailsTheGeneration(t *testing.T) {
	for kind, write := range moduleKinds {
		t.Run(kind, func(t *testing.T) {
			tree := lateNames(t)
			for name := range hashedNames(t, tree, DefaultOptions(), write) {
				g, err := newGen(tree, table(t), DefaultOptions())
				if err != nil {
					t.Fatalf("newGen: %v", err)
				}
				g.rule(name, dnf{{{cls: clsCheck, text: `input.key.operation == "another body"`}}})
				m, err := write(g)
				if want := "the generated module has one name, " + name + ", for two rules with different clauses"; err == nil || err.Error() != want {
					t.Errorf("error = %v, want %s", err, want)
				}
				if m != nil && m.Text != "" {
					t.Errorf("%s: the failed generation returns a module text", name)
				}
			}
		})
	}
}

func TestTwoNodesWithOneIDFailTheGenerationAndAreNamed(t *testing.T) {
	const want = `the generated module has one name, set_s1, for set "a" > policy "p" and set "s1"`
	for kind, write := range moduleKinds {
		g, err := newGen(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a == 'x'"), table(t), DefaultOptions())
		if err != nil {
			t.Fatalf("newGen: %v", err)
		}
		g.names.node("set_s1", nodePlace{whereNow: inSet("a", "").inPolicy("p", "")})
		if _, err := write(g); err == nil || err.Error() != want {
			t.Errorf("%s: error = %v, want %s", kind, err, want)
		}
	}
}

func TestASimplifiedSetIsNamedInAClashOfItsID(t *testing.T) {
	tree := treeOfSets(t, simplifiedSet("docs", "ADMIN"))
	const want = `the generated module has one name, set_docs, for set "a" and set "docs"`
	for kind, write := range moduleKinds {
		g, err := newGen(tree, table(t), DefaultOptions())
		if err != nil {
			t.Fatalf("newGen: %v", err)
		}
		g.names.node("set_docs", nodePlace{whereNow: inSet("a", "")})
		if _, err := write(g); err == nil || err.Error() != want {
			t.Errorf("%s: error = %v, want %s", kind, err, want)
		}
	}
}

func TestTheFirstOfTwoClashesIsReported(t *testing.T) {
	n := newNames()
	for _, id := range []string{"set_a", "set_a", "set_b", "set_b"} {
		n.node(id, nodePlace{whereNow: inSet(id, "")})
	}
	const want = `the generated module has one name, set_a, for set "set_a" and set "set_a"`
	if n.clash == nil || n.clash.Error() != want {
		t.Errorf("clash = %v, want %s", n.clash, want)
	}
}

func TestTwoStatusesWithOneKeyFailTheGenerationOfTheFilter(t *testing.T) {
	g, err := newGen(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a == 'x'"), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("newGen: %v", err)
	}
	fg := newFilterGen(g)
	const key = "set_s1_p1_r1.t"
	fg.record(key, dnfTrue)
	want := "the generated module has one name, " + key + ", for two statuses of the filter"
	if _, err := fg.filter(); err == nil || err.Error() != want {
		t.Errorf("error = %v, want %s", err, want)
	}
}

func TestARuleMayBeAddedAgainWithTheSameClausesOnly(t *testing.T) {
	x, y := expr{cls: clsCheck, text: "x"}, expr{cls: clsCheck, text: "y"}
	for name, tc := range map[string]struct {
		again dnf
		clash bool
	}{
		"the same clauses":        {dnf{{x, y}, {x}}, false},
		"another expression":      {dnf{{x, x}, {x}}, true},
		"a clause less":           {dnf{{x, y}}, true},
		"an expression less":      {dnf{{x}, {x}}, true},
		"a clause split into two": {dnf{{x}, {y}, {x}}, true},
	} {
		g := &gen{names: newNames(), rules: map[string]dnf{}}
		g.define("r", dnf{{x, y}, {x}})
		if added := g.define("r", tc.again); added {
			t.Errorf("%s: the rule is reported as new", name)
		}
		if clash := g.names.clash != nil; clash != tc.clash {
			t.Errorf("%s: clash = %v, want one: %t", name, g.names.clash, tc.clash)
		}
	}
}

// The names of the rules and of the subject groups of the tree are taken here,
// with their 12 digits and with all 64.
func TestABodyWhoseLongNameIsTakenFailsTheGeneration(t *testing.T) {
	for kind, write := range moduleKinds {
		t.Run(kind, func(t *testing.T) {
			tree := lateNames(t)
			tree.Sets = append(tree.Sets, treeOfSets(t, oneRuleSet("s-role", "true",
				`"condition": "resource.a == 'x' AND subject.roles CONTAINS ANY 'A', 'B'"`)).Sets...)
			prefixes := map[string]bool{}
			for name, key := range hashedNames(t, tree, agentOptions(), write) {
				prefix := name[:strings.LastIndex(name, "_")]
				prefixes[prefix] = true
				long := prefix + "_" + sha256Hex(key)
				g, err := newGen(tree, table(t), agentOptions())
				if err != nil {
					t.Fatalf("newGen: %v", err)
				}
				g.names.hashes[name], g.names.hashes[long] = "the key of another body", "the key of a third body"
				_, err = write(g)
				if want := "the generated module has one name, " + long + ", for two bodies with one SHA-256"; err == nil || err.Error() != want {
					t.Errorf("error = %v, want %s", err, want)
				}
			}
			if !prefixes["g"] || !prefixes[prefixAnd] {
				t.Errorf("the module hashes names of %v, want a subject group (g) and a rule (%s)", prefixes, prefixAnd)
			}
		})
	}
}

// Before the generation starts, each name is taken by a rule whose IDs are
// longer than a message shows. The set s asks for the decision on the operation A, so the module
// holds a copy of the tree for A, and the set i is evaluated once per pass.
func TestAClashNamesThePlacesOfBothNodes(t *testing.T) {
	long := strings.Repeat("\u0430", 40)
	tree := treeOfSets(t, oneRuleSet("s", "true", `"condition": "subject allowed 'A' on resource"`),
		oneRuleSet("", "operation == 'A'", `"condition": "resource.a == 'x'"`),
		strings.Replace(oneRuleSet("i", "true", `"condition": "subject.permissionScope.domain CONTAINS 'd'"`), `"status"`,
			`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "PERMIT_OVERRIDES"}, "status"`, 1))
	for name, tc := range map[string]struct{ taken, place string }{
		"a rule":                       {"set_s_p1_r1", `set "s" > policy "p1" > rule "r1"`},
		"a rule in a copy of the tree": {"dec_A_1_set_s_p1_r1", `set "s" > policy "p1" > rule "r1" > (subject allowed "A")`},
		"a set with an empty ID":       {"set_", `set ""`},
		"a policy of such a set":       {"set__p1", `set "" > policy "p1"`},
		"a set in a pass":              {"set_i_each", `set "i"`},
		"the copy of the tree":         {"dec_A_1", `(subject allowed "A")`},
		"the tree":                     {"tops", "the tree of the tenant"},
	} {
		g, err := newGen(tree, table(t), agentOptions())
		if err != nil {
			t.Fatalf("newGen: %v", err)
		}
		g.names.node(tc.taken, nodePlace{whereNow: inSet(long, "").inPolicy(long, "").inRule(long, "")})
		quoted := `"` + strings.Repeat("\u0430", 32) + `"…`
		want := fmt.Sprintf("the generated module has one name, %s, for set %s > policy %[2]s > rule %[2]s and %s", tc.taken, quoted, tc.place)
		if _, err := g.check(); err == nil || err.Error() != want {
			t.Errorf("%s: error = %v, want %s", name, err, want)
		}
	}
}

func TestAClashNamesTheSecondNodeWholeWhereAllIDsAreLong(t *testing.T) {
	place := func(letter string) nodePlace {
		id := strings.Repeat(letter, 100)
		return nodePlace{whereNow: inSet(id, "").inPolicy(id, "").inRule(id, ""), op: &id}
	}
	n := newNames()
	n.node("x", place("a"))
	n.node("x", place("b"))
	b := strings.Repeat("b", 64)
	want := fmt.Sprintf(` and set "%s"… > policy "%[1]s"… > rule "%[1]s"… > (subject allowed "%[1]s"…)`, b)
	if n.clash == nil || !strings.HasSuffix(n.clash.Error(), want) {
		t.Errorf("clash = %v, want it to end with %s", n.clash, want)
	}
}

func TestARuleAndAFunctionOfThePassMayNotShareAName(t *testing.T) {
	for _, first := range []bool{false, true} {
		g := &gen{names: newNames(), rules: map[string]dnf{}, params: map[string]bool{}}
		body := dnf{{{cls: clsCheck, text: "x"}}}
		g.pass = first
		g.rule("r", body)
		g.rule("r", body)
		if g.names.clash != nil {
			t.Errorf("pass %t: the same rule added again: %v", first, g.names.clash)
		}
		g.pass = !first
		g.rule("r", body)
		const want = "the generated module has one name, r, for a rule and a function of the pass"
		if g.names.clash == nil || g.names.clash.Error() != want {
			t.Errorf("pass %t, then %t: clash = %v, want %s", first, !first, g.names.clash, want)
		}
	}
}

// Reading the export replaces a byte outside UTF-8 with U+FFFD, so the two sets
// share one ID before a name is given to either of them.
func TestSetIDsThatDifferInAByteOutsideUTF8DoNotClash(t *testing.T) {
	// the byte goes into the finished JSON, since [genJSON] replaces it too
	set := func(id, value string) string {
		return strings.Replace(oneRuleSet("ID", "true", `"condition": "resource.a == '`+value+`'"`), "ID", id, 1)
	}
	tree := treeOfSets(t, set("\x80", "x"), set("\x81", "y"), set("a", "z"))
	for kind, write := range moduleKinds {
		g, err := newGen(tree, table(t), agentOptions())
		if err != nil {
			t.Fatalf("newGen: %v", err)
		}
		if _, err := write(g); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
}
