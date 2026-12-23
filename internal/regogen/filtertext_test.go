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
	"math/rand/v2"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

func TestRSQLMayBeOr(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"a==1", false},
		{"a==1;b==2", false},
		{"a==1,b==2", true},
		{"a==1 or b==2", true},
		{"(a==1,b==2)", false},
		{"(a==1,b==2);c==3", false},
		{"a=in=(1,2)", false},
		{"a=='x,y'", false},
		{`a=="x\",y"`, false},
		{"(a==1", true},
		{"a==1)", true},
		{"a=='x", true},
	} {
		if got := rsqlMayBeOr(tc.text); got != tc.want {
			t.Errorf("rsqlMayBeOr(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}
}

func TestSQLMayBeOr(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"a = 1", false},
		{"a = 1 AND b = 2", false},
		{"a = 1 OR b = 2", true},
		{"a = 1 or b = 2", true},
		{"a = 1\tOr\nb = 2", true},
		{"(a = 1 OR b = 2)", false},
		{"(a = 1 OR b = 2) AND c = 3", false},
		{"a IN (1, 2)", false},
		{"color = 'red' AND origin = 'x'", false},
		{"a = 'x OR y'", false},
		{"a = 'it''s' OR b = 1", true},
		{`"or" = 1`, false},
		{"a <> 1.5 AND b::text >= 'x'", false},
		{"a = 1OR b = 2", true},
		{"a = 1 XOR b = 2", true},
		{"a = 1 # note", true},
		{"a | b = 1", true},
		{"a = ?", true},
		{"[it's] = 1 OR b = [x']", true},
		{"a = 1 AND b = 2\u00a0OR c = 3", true},
		{"a || b = 'xy'", true},
		{"a = 'x\\' OR b = 1", true},
		{"a = $$x$$", true},
		{"a = 1 -- note", true},
		{"a = 1 /* note */", true},
		{"(a = 1", true},
		{"a = 1)", true},
		{"a = 'x", true},
		{"b = q'!it's!' OR c = q'!it's!'", true},
		{"b = 1'it's' OR c = 1'it's'", true},
		{`a = "x"'y OR z'`, true},
		{"b = '''it's''' OR c = '''it's'''", true},
		{`b = """it"s""" OR c = """it"s"""`, true},
		{"a = ''", false},
		{"a = 'it''s'", false},
		{`(a)='x' AND s."t" = 'y'`, false},
	} {
		if got := sqlMayBeOr(tc.text); got != tc.want {
			t.Errorf("sqlMayBeOr(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}
}

// Insertions at one offset of a MongoDB text land in the reverse of the
// order its negation lists them, as the specification gives them by applying
// the edits from the right. Two elements of $and or $or with no comma between
// them, which the parser accepts, share such an offset: the insertion that
// opens the second element lands before the one that closes the first. So do
// the two insertions that wrap an empty text, whose closing one lands first.
// With a comma between the elements, no two insertions share an offset.
func TestInsertionsAtOneOffsetOfAMongoDBTextLandInTheSpecificationsOrder(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		{"$and with no comma", `{"$and": [{"a": "x"}{"b": "y"}]}`,
			`{"$or": [{ "$nor": [ {"a": "x"}{ "$nor": [  ] }{"b": "y"} ] }]}`},
		{"$or with no comma", `{"$or": [{"a": "x"}{"b": "y"}]}`,
			`{"$and": [{ "$nor": [ {"a": "x"}{ "$nor": [  ] }{"b": "y"} ] }]}`},
		{"an empty text", ``, ` ] }{ "$nor": [ `},
		{"$and with a comma", `{"$and": [{"a": "x"}, {"b": "y"}]}`,
			`{"$or": [{ "$nor": [ {"a": "x"} ] }, { "$nor": [ {"b": "y"} ] }]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := negateMongoText(tc.text); got != tc.want {
				t.Errorf("negateMongoText(%q) = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}

// A MongoDB text nested deeper than a JSON document may be is negated whole,
// as text whose brackets do not pair, rather than by a walk as deep as the
// text. At the limit the walk reaches the innermost object, and a scalar in
// it does not count as a level.
func TestAMongoDBTextNestedTooDeeplyIsWrappedInNorWhole(t *testing.T) {
	for _, tc := range []struct {
		name, inner string
		depth       int
		want        func(s string) string
	}{
		{"at the limit", "", jsonvalue.MaxDepth, func(s string) string {
			d := jsonvalue.MaxDepth
			return strings.Repeat("{", d-1) + `{ "$nor": [ {} ] }` + strings.Repeat("}", d-1)
		}},
		{"a scalar at the limit", `"a": 1`, jsonvalue.MaxDepth, func(s string) string {
			d := jsonvalue.MaxDepth
			return strings.Repeat("{", d-1) + `{ "$nor": [ {"a": 1} ] }` + strings.Repeat("}", d-1)
		}},
		{"past the limit", "", jsonvalue.MaxDepth + 1, func(s string) string { return `{ "$nor": [ ` + s + " ] }" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := strings.Repeat("{", tc.depth) + tc.inner + strings.Repeat("}", tc.depth)
			if got, want := negateMongoText(s), tc.want(s); got != want {
				t.Errorf("negateMongoText(%d nested objects) has $nor at %d of %d bytes, want at %d of %d",
					tc.depth, strings.Index(got, "$nor"), len(got), strings.Index(want, "$nor"), len(want))
			}
		})
	}
}

func sqlLeaf(text string) *fexpr {
	return textLeaf(text, policyir.Predicates{Text: templatesOf(map[policyir.Dialect]string{policyir.DialectSQL: text})})
}

// An SQL line comment, -- or the # of MySQL, runs to the end of its line, so
// a text whose last line holds an opener is followed by a line feed before the
// syntax the filter writes after it, a quoted -- included.
func TestTheSQLSyntaxAfterALineCommentStaysOutOfIt(t *testing.T) {
	plain := sqlLeaf("b = 2")
	for _, tc := range []struct {
		name string
		x    *fexpr
		want string
	}{
		{"the negation of a text ending in --", negate(sqlLeaf("a = 1 -- note")), "NOT (a = 1 -- note\n)"},
		{"the negation of a text ending in #", negate(sqlLeaf("a = 1 # note")), "NOT (a = 1 # note\n)"},
		{"an AND after a text ending in --", &fexpr{kind: "and", parts: []*fexpr{sqlLeaf("a = 1 -- it's"), plain}},
			"(a = 1 -- it's\n) AND b = 2"},
		{"an OR after a text ending in --", &fexpr{kind: "or", parts: []*fexpr{sqlLeaf("a = 1 -- note"), plain}},
			"a = 1 -- note\n OR b = 2"},
		{"groups after a text ending in --", &fexpr{kind: "grp", parts: []*fexpr{sqlLeaf("a = 1 -- note"), plain}},
			"(a = 1 -- note\n) or (b = 2)"},
		{"a text that ends in -- last", &fexpr{kind: "or", parts: []*fexpr{plain, sqlLeaf("a = 1 -- note")}},
			"b = 2 OR a = 1 -- note"},
		{"the negation of a text ending in -- and a carriage return", negate(sqlLeaf("a = 1 -- note\r")),
			"NOT (a = 1 -- note\r\n)"},
		{"the negation of a dollar-quoted string with a quote, then --", negate(sqlLeaf("a = $$x'$$ -- note")),
			"NOT (a = $$x'$$ -- note\n)"},
		{"the negation of a dollar-quoted string with a quote, then -- with a quote",
			negate(sqlLeaf("a = $$'$$ -- it's")), "NOT (a = $$'$$ -- it's\n)"},
		{"a -- inside a quoted string", negate(sqlLeaf("a = '--'")), "NOT (a = '--'\n)"},
		{"a block comment", negate(sqlLeaf("a = 1 /* note */")), "NOT (a = 1 /* note */)"},
		{"a comment ended by a line break", negate(sqlLeaf("a = 1 -- note\nAND b = 2")),
			"NOT (a = 1 -- note\nAND b = 2)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok, err := render(tc.x, policyir.DialectSQL); err != nil || !ok || got != tc.want {
				t.Errorf("render(%s) = %q, %t, %v, want %q, true, nil", tc.x.key(), got, ok, err, tc.want)
			}
		})
	}
}

// The braces around a MongoDB predicate follow its template as the
// specification reads it (filters.py, PH): "{ " and " }" where the template
// holds ${ and a name before the next }, "{" and "}" otherwise.
func TestTheBracesOfAMongoDBPredicateFollowThePlaceholdersOfItsTemplate(t *testing.T) {
	for _, tc := range []struct {
		name, template, want string
	}{
		{"a placeholder", `"a": "${subject.id}"`, `{ "a": "q" }`},
		{"an escaped placeholder", `"a": "$${subject.id}"`, `{ "a": "q" }`},
		{"no placeholder", `"a": "y"`, `{"a": "q"}`},
		{"a placeholder with no name", `"a": "${}"`, `{"a": "q"}`},
		{"an unclosed placeholder", `"a": "${subject.id"`, `{"a": "q"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			open, closing := mongoBraces(policyir.NewPredicateTemplate(tc.template))
			if got := open + `"a": "q"` + closing; got != tc.want {
				t.Errorf("the braces of %s around %s = %s, want %s", tc.template, `"a": "q"`, got, tc.want)
			}
		})
	}
}

// orByTokens is what [rsqlMayBeOr] reports, read from the tokens of
// [rsqlTokens].
func orByTokens(s string) bool {
	tokens, err := rsqlTokens(s)
	if err != nil {
		return true
	}
	depth := 0
	for _, t := range tokens {
		switch t.kind {
		case "LP":
			depth++
		case "RP":
			if depth--; depth < 0 {
				return true
			}
		case "OR":
			if depth == 0 {
				return true
			}
		}
	}
	return depth != 0
}

func TestRSQLMayBeOrReadsATextAsTheTokenizerDoes(t *testing.T) {
	pieces := []string{"a", "or", "and", " ", " or ", " and ", "\t", "\n", ",", ";", "(", ")", "(a==1)", "'", `"`, `'x,y'`, `"(,"`,
		`\`, "=", "==", "!=", "!", "~", "<", ">", "<=", "=in=", "=_=", "=9=", "é", "\xff"}
	seed := rand.Uint64()
	rnd := rand.New(rand.NewPCG(seed, 0))
	either := map[bool]int{}
	for range 200000 {
		var b strings.Builder
		for range 1 + rnd.IntN(8) {
			b.WriteString(pieces[rnd.IntN(len(pieces))])
		}
		s := b.String()
		want := orByTokens(s)
		either[want]++
		if got := rsqlMayBeOr(s); got != want {
			t.Fatalf("rsqlMayBeOr(%q) = %v, the tokens give %v; seed %d", s, got, want, seed)
		}
	}
	if either[false] < 1000 || either[true] < 1000 {
		t.Errorf("the texts drawn give %d false and %d true, want at least 1000 of each; seed %d", either[false], either[true], seed)
	}
}

func TestRSQLMayBeOrAllocatesNothing(t *testing.T) {
	s := "o=out=(" + strings.Repeat(`"x",`, 1000) + `"y");` + strings.Repeat("(a==x;", 1000) + "a==1" + strings.Repeat(")", 1000)
	if allocs := testing.AllocsPerRun(10, func() { _ = rsqlMayBeOr(s) }); allocs != 0 {
		t.Errorf("rsqlMayBeOr over a list and a nest of groups made %v allocations, want none", allocs)
	}
}
