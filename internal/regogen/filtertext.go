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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// fexpr is a predicate expression of the answer: a rule's predicate (leaf),
// its negation (not), an OR or an AND of parts, a group of groups (grp),
// which renders as groups joined by OR in their own parentheses.
type fexpr struct {
	kind  string
	term  *fterm
	parts []*fexpr
	// k caches [fexpr.key]; the parts of a node never change once it is
	// built.
	k string
}

// fterm is the predicate of one rule with its placeholders substituted.
type fterm struct {
	// key names the rule in customFilterCondition.
	key string
	// text holds the pieces of each substituted predicate. Negation of an
	// RSQL or MongoDB predicate uses its original template and the text
	// each placeholder became.
	text     map[policyir.Dialect][]string
	template map[policyir.Dialect]string
	subst    map[policyir.Dialect]map[string]string
	custom   *customTerm
	variant  int
}

// customTerm is a customPredicate with its parameters resolved.
type customTerm struct {
	Predicate string
	// Params holds each parameter's JSON value by name.
	Params map[string]jsonvalue.Value
}

func hasPredicate(p policyir.Predicates) bool { return len(p.Text) > 0 || p.Custom != nil }

// orOf is the OR of terms, the term alone where there is one.
func orOf(terms []*fexpr) *fexpr {
	if len(terms) == 1 {
		return terms[0]
	}
	return &fexpr{kind: "or", parts: terms}
}

// key identifies x by its structure and its predicates: two expressions have
// the same key where they have the same kind and their parts, in order, the
// same keys. It is a digest of fixed length, computed once per node, so the
// cost of the keys follows the nodes of an expression rather than the tree
// its shared parts unfold to.
func (x *fexpr) key() string {
	if x.k != "" {
		return x.k
	}
	h := sha256.New()
	h.Write([]byte(x.kind))
	if x.kind == "leaf" {
		h.Write([]byte(strconv.Itoa(x.term.variant)))
		h.Write([]byte{0})
		h.Write([]byte(x.term.key))
	}
	for _, p := range x.parts {
		h.Write([]byte(p.key()))
	}
	x.k = string(h.Sum(nil))
	return x.k
}

// Rule IDs are unique only within a policy. Compare the substituted texts
// only when two rules use the same key. The keys of separate passes already
// distinguish them, even if they share a large substitution.
type termVariants struct {
	first *fterm
	ids   map[[sha256.Size]byte]int
}

func (s *substituter) leaf(t *fterm) *fexpr {
	if s.terms == nil {
		s.terms = map[string]*termVariants{}
	}
	v := s.terms[t.key]
	if v == nil {
		t.variant = 0
		s.terms[t.key] = &termVariants{first: t}
	} else {
		if v.ids == nil {
			v.ids = map[[sha256.Size]byte]int{v.first.digest(): 0}
		}
		key := t.digest()
		id, ok := v.ids[key]
		if !ok {
			id = len(v.ids)
			v.ids[key] = id
		}
		t.variant = id
	}
	return &fexpr{kind: "leaf", term: t}
}

func (t *fterm) digest() [sha256.Size]byte {
	h := sha256.New()
	for _, d := range sortedKeys(t.text) {
		sum := sha256.Sum256([]byte(strings.Join(t.text[d], "")))
		h.Write([]byte(d))
		h.Write([]byte{0})
		h.Write(sum[:])
	}
	if c := t.custom; c != nil {
		// Hash each parameter on its own. Several parameters can refer to
		// the same value, so the whole object can be much larger than it.
		writeField := func(s string) {
			h.Write([]byte(strconv.Itoa(len(s))))
			h.Write([]byte{':'})
			h.Write([]byte(s))
		}
		writeField(c.Predicate)
		for _, name := range sortedKeys(c.Params) {
			sum := sha256.Sum256([]byte(jsonvalue.Encode(c.Params[name])))
			writeField(name)
			h.Write(sum[:])
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

// distinct returns xs without the repeats of an expression.
func distinct(xs []*fexpr) []*fexpr {
	seen := map[string]bool{}
	var out []*fexpr
	for _, x := range xs {
		if k := x.key(); !seen[k] {
			seen[k] = true
			out = append(out, x)
		}
	}
	return out
}

// andOf is the AND of parts, an AND among them spliced into it, a part that
// repeats another dropped, and an OR dropped where one of its operands is
// another part: x AND (x OR y) is x.
func andOf(parts []*fexpr) *fexpr { return joined("and", parts) }

// anyOf is the OR of parts, an OR or a group of groups among them spliced into
// it, a part that repeats another dropped, and an AND dropped where one of its
// operands is another part: x OR (x AND y) is x.
func anyOf(parts []*fexpr) *fexpr { return joined("or", parts) }

func joined(kind string, parts []*fexpr) *fexpr {
	var flat []*fexpr
	for _, p := range parts {
		if (p.kind == "and") == (kind == "and") && p.kind != "leaf" && p.kind != "not" {
			flat = append(flat, p.parts...)
		} else {
			flat = append(flat, p)
		}
	}
	flat = distinct(flat)
	keys := map[string]bool{}
	for _, p := range flat {
		keys[bare(p).key()] = true
	}
	var kept []*fexpr
	for _, p := range flat {
		if !absorbed(kind, bare(p), keys) {
			kept = append(kept, p)
		}
	}
	if len(kept) == 1 {
		return kept[0]
	}
	return &fexpr{kind: kind, parts: kept}
}

// bare is x without the OR of one operand that keeps a predicate in its
// parentheses.
func bare(x *fexpr) *fexpr {
	for x.kind == "or" && len(x.parts) == 1 {
		x = x.parts[0]
	}
	return x
}

// absorbed reports whether x, an operand of a kind node, joins operands of its
// own the other way, one of whose keys is in keys.
func absorbed(kind string, x *fexpr, keys map[string]bool) bool {
	if x.kind == "leaf" || x.kind == "not" || (x.kind == "and") == (kind == "and") {
		return false
	}
	for _, p := range x.parts {
		if keys[bare(p).key()] {
			return true
		}
	}
	return false
}

// The fields of the answer per dialect.
var filterFields = []struct {
	d     policyir.Dialect
	field string
}{
	{policyir.DialectQueryDSL, "filterCondition"},
	{policyir.DialectMongoDB, "mongodbFilterCondition"},
	{policyir.DialectRSQL, "rsqlFilterCondition"},
	{policyir.DialectSQL, "sqlFilterCondition"},
}

// render returns the text of x in dialect d, and false where x has none: an
// OR keeps the parts that have the dialect, which only drops rows, and an AND
// needs every part, since an operand left out would add rows the others
// exclude.
func render(x *fexpr, d policyir.Dialect) (string, bool, error) {
	switch x.kind {
	case "grp":
		return renderGroups(x.parts, d)
	case "leaf":
		parts, ok := x.term.text[d]
		if !ok {
			return "", false, nil
		}
		t := strings.Join(parts, "")
		if d == policyir.DialectMongoDB {
			open, close := mongoBraces(x.term)
			return filterTextWriter(d).group(open, t, close).result()
		}
		return t, true, nil
	case "not":
		leaf := x.parts[0].term
		parts, ok := leaf.text[d]
		if !ok {
			return "", false, nil
		}
		switch d {
		case policyir.DialectRSQL:
			return negateRSQLTerm(leaf)
		case policyir.DialectSQL:
			return filterTextWriter(d).group("NOT (", strings.Join(parts, ""), ")").result()
		case policyir.DialectQueryDSL:
			return filterTextWriter(d).group("(", strings.Join(parts, ""), ").not()").result()
		}
		return negateMongoLeaf(leaf)
	}
	type part struct {
		x    *fexpr
		text string
	}
	var parts []part
	left := maxFilterBytes
	for i, p := range x.parts {
		t, ok, err := render(p, d)
		if err != nil || ok && len(t) > left {
			// A later operand may leave this AND without the dialect.
			// Check that without writing any more text.
			if x.kind == "and" {
				for _, rest := range x.parts[i+1:] {
					if !rest.canWrite(func(t *fterm, neg bool) bool { return t.hasDialect(d, neg) }) {
						return "", false, nil
					}
				}
			}
			return "", false, errFilterTooLong
		}
		if !ok {
			if x.kind == "and" {
				return "", false, nil
			}
			continue
		}
		left -= len(t)
		parts = append(parts, part{p, t})
	}
	switch len(parts) {
	case 0:
		return "", false, nil
	case 1:
		return parts[0].text, true, nil
	}
	w := filterTextWriter(d)
	switch d {
	case policyir.DialectRSQL, policyir.DialectSQL:
		sep := map[bool]string{true: ",", false: ";"}[x.kind == "or"]
		if d == policyir.DialectSQL {
			sep = map[bool]string{true: " OR ", false: " AND "}[x.kind == "or"]
		}
		for i, p := range parts {
			if i > 0 {
				w.syntax(sep)
			}
			if (p.x.kind == "or" || p.x.kind == "and" || p.x.kind == "grp") && p.x.kind != x.kind ||
				x.kind == "and" && mayBeOr(d, p.text) {
				w.group("(", p.text, ")")
			} else {
				w.text(p.text)
			}
		}
	case policyir.DialectQueryDSL:
		m := map[bool]string{true: ".or(", false: ".and("}[x.kind == "or"]
		w.group("(", parts[0].text, ")")
		for _, p := range parts[1:] {
			w.group(m, p.text, ")")
		}
	default:
		w.syntax(`{ "$` + x.kind + `": [ `)
		for i, p := range parts {
			if i > 0 {
				w.syntax(", ")
			}
			w.text(p.text)
		}
		w.syntax(" ] }")
	}
	return w.result()
}

// mayBeOr reports whether the text s of dialect d may be an OR at its top
// level, which an AND around it has to put in parentheses: in RSQL and SQL an
// AND binds tighter than an OR, and a part of an AND may be an author's
// template written as an OR, or its negation. A QueryDSL or MongoDB part
// stands inside the brackets of a call or an array, whatever it holds.
func mayBeOr(d policyir.Dialect, s string) bool {
	switch d {
	case policyir.DialectRSQL:
		return rsqlMayBeOr(s)
	case policyir.DialectSQL:
		return sqlMayBeOr(s)
	}
	return false
}

// rsqlMayBeOr reports whether the RSQL text s may be an OR at its top
// level, which an AND around it has to put in parentheses, as ; binds
// tighter than ,: the negation of an AND, or a predicate written as an OR.
// A text the tokenizer refuses, or whose parentheses do not balance, may be
// one. The text holds the values of placeholders, so it is scanned once, in
// time linear in its length, rather than parsed.
func rsqlMayBeOr(s string) bool {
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
			depth--
			if depth < 0 {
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

// sqlMayBeOr reports whether the SQL text s may be an OR at its top level.
// It answers false only for a text it reads through: words, numbers, quoted
// strings and names with doubled quotes inside, parentheses that balance,
// whitespace, and the operators in sqlOperatorBytes, with no word OR or XOR
// outside parentheses. Anything else may be one, since SQL servers lex it
// differently: a backslash inside a quote, a comment, a $, a |, a bracket,
// which quotes a name on some servers, a number followed by a letter (1OR is
// 1 OR on some servers), or any other byte, a non-ASCII one included. Like
// rsqlMayBeOr, it scans the text once rather than parsing it.
func sqlMayBeOr(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'' || c == '"' || c == '`':
			j := i + 1
			for ; j < len(s); j++ {
				if s[j] == '\\' {
					return true
				}
				if s[j] == c {
					if j+1 < len(s) && s[j+1] == c {
						j++
						continue
					}
					break
				}
			}
			if j == len(s) {
				return true
			}
			i = j
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth < 0 {
				return true
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		case c >= '0' && c <= '9':
			for i+1 < len(s) && (s[i+1] >= '0' && s[i+1] <= '9' || s[i+1] == '.') {
				i++
			}
			if i+1 < len(s) && sqlWordByte(s[i+1]) {
				return true
			}
		case sqlWordByte(c):
			start := i
			for i+1 < len(s) && (sqlWordByte(s[i+1]) || s[i+1] >= '0' && s[i+1] <= '9') {
				i++
			}
			if depth == 0 && (strings.EqualFold(s[start:i+1], "or") || strings.EqualFold(s[start:i+1], "xor")) {
				return true
			}
		case strings.HasPrefix(s[i:], "--"), strings.HasPrefix(s[i:], "/*"),
			!strings.ContainsRune(sqlOperatorBytes, rune(c)):
			return true
		}
	}
	return depth != 0
}

// sqlOperatorBytes are the bytes of the operators sqlMayBeOr reads through:
// none of them, alone or together, is an OR.
const sqlOperatorBytes = "=<>!+-*/%,.:&^~@"

// sqlWordByte reports whether b may start an SQL word: an ASCII letter or an
// underscore.
func sqlWordByte(b byte) bool {
	return b == '_' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// renderGroups joins the groups that have a text in d. Each group keeps
// its parentheses when more than one group contributes to the answer.
func renderGroups(groups []*fexpr, d policyir.Dialect) (string, bool, error) {
	var texts []string
	left := maxFilterBytes
	for _, g := range groups {
		t, ok, err := render(g, d)
		if err != nil || len(t) > left {
			return "", false, errFilterTooLong
		}
		if ok {
			left -= len(t)
			texts = append(texts, t)
		}
	}
	switch len(texts) {
	case 0:
		return "", false, nil
	case 1:
		return texts[0], true, nil
	}
	w := filterTextWriter(d)
	if d == policyir.DialectMongoDB {
		w.syntax(`{ "$or": [ `)
		for i, t := range texts {
			if i > 0 {
				w.syntax(",")
			}
			w.text(t)
		}
		return w.syntax(" ] }").result()
	}
	open := map[policyir.Dialect]string{policyir.DialectRSQL: ",(", policyir.DialectSQL: " or (",
		policyir.DialectQueryDSL: ".or("}[d]
	w.group("(", texts[0], ")")
	for _, t := range texts[1:] {
		w.group(open, t, ")")
	}
	return w.result()
}

// negateRSQLTerm is the RSQL text of the negation of t: its template
// negated, and then filled by [fterm.fillNegation] with the text each placeholder
// became in the predicate, so that a value and an escaped $${x} go into the
// negation as they went into the predicate. It returns false where the
// template has no negation, or where the negation holds a placeholder the
// predicate did not substitute.
func negateRSQLTerm(t *fterm) (string, bool, error) {
	neg, ok := negateRSQL(t.template[policyir.DialectRSQL])
	if !ok {
		return "", false, nil
	}
	return t.fillNegation(neg, policyir.DialectRSQL)
}

func (t *fterm) fillNegation(tmpl string, d policyir.Dialect) (string, bool, error) {
	w := filterTextWriter(d)
	err := walkTemplate(tmpl, t.substituted(d), func(s string) error {
		w.write(s)
		if w.overflow {
			return errFilterTooLong
		}
		return nil
	})
	if errors.Is(err, errNoSubstitution) {
		return "", false, nil
	}
	return w.result()
}

// substituted returns the text each placeholder of the template of dialect d
// became in the predicate of t, and errNoSubstitution for a placeholder the
// predicate did not substitute.
func (t *fterm) substituted(d policyir.Dialect) func(name string) (string, error) {
	return func(name string) (string, error) {
		if v, ok := t.subst[d][name]; ok {
			return v, nil
		}
		return "", errNoSubstitution
	}
}

// errNoSubstitution reports a placeholder in the negation of a template that
// the predicate of the template did not substitute.
var errNoSubstitution = errors.New("the negation of a template holds a placeholder its predicate does not")

// mongoNegate maps each MongoDB comparison operator to its opposite.
var mongoNegate = map[string]string{"$eq": "$ne", "$ne": "$eq", "$in": "$nin", "$nin": "$in", "$lt": "$gte",
	"$gte": "$lt", "$gt": "$lte", "$lte": "$gt"}

// mongoTokenRE splits a MongoDB text into strings, placeholders, brackets and
// separators, bare words, and whitespace: the characters isPySpace accepts,
// as in the specification the negation follows.
var mongoTokenRE = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|\$\{[^}]*\}|[{}\[\],:]|` +
	`[^\t\n\v\f\r\x{1c}-\x{1f}\x{85}\p{Z}{}\[\],:"]+|[\t\n\v\f\r\x{1c}-\x{1f}\x{85}\p{Z}]+`)

// braceMongo wraps the MongoDB text t of a predicate of term, or of its
// negation, in the braces legacy puts around a predicate: "{ " and " }" where
// the template of the predicate holds ${ and a name before the next }, the
// ${x} of an escaped $${x} included, and "{" and "}" otherwise. The
// specification reads the template so, and no golden shows another rule.
func braceMongo(term *fterm, t string) string {
	open, close := mongoBraces(term)
	return open + t + close
}

func mongoBraces(term *fterm) (string, string) {
	if placeholderRE.MatchString(term.template[policyir.DialectMongoDB]) {
		return "{ ", " }"
	}
	return "{", "}"
}

// negateMongoLeaf is the MongoDB text of the negation of the predicate of
// term, braces included: its template in the legacy braces, negated by
// negateMongoText, and then filled as negateRSQLTerm fills it. It returns
// false where the negation holds a placeholder the predicate did not
// substitute. A term without a MongoDB template negates its text.
func negateMongoLeaf(term *fterm) (string, bool, error) {
	tmpl, ok := term.template[policyir.DialectMongoDB]
	if !ok {
		text := strings.Join(term.text[policyir.DialectMongoDB], "")
		return filterTextWriter(policyir.DialectMongoDB).text(negateMongoText(braceMongo(term, text))).result()
	}
	return term.fillNegation(negateMongoText(braceMongo(term, tmpl)), policyir.DialectMongoDB)
}

// mongoNode is a node of the tolerant tree of a MongoDB text: an object, an
// array, or a scalar, with the byte span [start, end) of its text. Legacy's
// texts are not always JSON: an object may hold a bare object ({ { "a": 1 } })
// and a value may be a placeholder or an unquoted word.
type mongoNode struct {
	kind       byte // 'o' object, 'a' array, 's' scalar
	start, end int
	// members of an object, values of an array (with an empty key)
	items []mongoItem
}

// mongoItem is a member of an object, with the span of its quoted key and
// the key as written between the quotes, or a bare value when member is
// false.
type mongoItem struct {
	member           bool
	keyStart, keyEnd int
	key              string
	val              *mongoNode
}

type mongoToken struct {
	at   int
	text string
}

// mongoTree is the tolerant tree of s, nil where s is empty, its brackets do
// not pair, a separator or a member's value is missing or out of place, a
// token is left over, or the brackets nest deeper than [jsonvalue.MaxDepth],
// the limit of a JSON document: the text comes from a policy and is not
// bounded by the decoder of the policy around it.
func mongoTree(s string) *mongoNode {
	var toks []mongoToken
	for _, ix := range mongoTokenRE.FindAllStringIndex(s, -1) {
		t := s[ix[0]:ix[1]]
		if strings.TrimFunc(t, isPySpace) != "" {
			toks = append(toks, mongoToken{ix[0], t})
		}
	}
	pos := 0
	peek := func() string {
		if pos < len(toks) {
			return toks[pos].text
		}
		return ""
	}
	var value func(depth int) *mongoNode
	value = func(depth int) *mongoNode {
		if pos >= len(toks) {
			return nil
		}
		at, t := toks[pos].at, toks[pos].text
		switch t {
		case "{", "[":
			if depth > jsonvalue.MaxDepth {
				return nil
			}
			pos++
			n := &mongoNode{kind: 'o', start: at}
			closing := "}"
			if t == "[" {
				n.kind, closing = 'a', "]"
			}
			for peek() != closing {
				switch peek() {
				case "", ",", ":", "}", "]":
					return nil
				}
				kat, key := toks[pos].at, toks[pos].text
				if t == "{" && strings.HasPrefix(key, `"`) && pos+1 < len(toks) && toks[pos+1].text == ":" {
					pos += 2
					switch peek() {
					case "", ",", ":", "}", "]":
						return nil
					}
					v := value(depth + 1)
					if v == nil {
						return nil
					}
					n.items = append(n.items, mongoItem{member: true, keyStart: kat, keyEnd: kat + len(key),
						key: key[1 : len(key)-1], val: v})
				} else {
					v := value(depth + 1)
					if v == nil {
						return nil
					}
					n.items = append(n.items, mongoItem{val: v})
				}
				if peek() == "," {
					pos++
				}
			}
			n.end = toks[pos].at + 1
			pos++
			return n
		case "}", "]", ",", ":":
			return nil
		}
		pos++
		return &mongoNode{kind: 's', start: at, end: at + len(t)}
	}
	n := value(1)
	if n == nil || pos != len(toks) {
		return nil
	}
	return n
}

// mongoEdit replaces the bytes [start, end) of a text with text.
type mongoEdit struct {
	start, end int
	text       string
}

// negateMongoText is the negation of the MongoDB text s: an operator with an
// opposite replaced by it, $and and $or swapped with each element negated, a
// bare object inside braces negated in place, and anything else, or a text
// that has no tree ([mongoTree]), wrapped in { "$nor": [ ... ] }.
func negateMongoText(s string) string {
	var edits []mongoEdit
	if n := mongoTree(s); n != nil {
		edits = mongoNegations(n)
	} else {
		edits = []mongoEdit{{0, 0, `{ "$nor": [ `}, {len(s), len(s), " ] }"}}
	}
	// the specification applies the edits from the right; in one pass from
	// the left, two insertions at one point keep the order that gives
	sort.SliceStable(edits, func(i, j int) bool {
		if edits[i].start != edits[j].start {
			return edits[i].start > edits[j].start
		}
		return edits[i].end > edits[j].end
	})
	slices.Reverse(edits)
	var b strings.Builder
	at := 0
	for _, e := range edits {
		b.WriteString(s[at:e.start])
		b.WriteString(e.text)
		at = e.end
	}
	b.WriteString(s[at:])
	return b.String()
}

// mongoNegations is the edits that negate the node n.
func mongoNegations(n *mongoNode) []mongoEdit {
	wrap := []mongoEdit{{n.start, n.start, `{ "$nor": [ `}, {n.end, n.end, " ] }"}}
	if n.kind != 'o' || len(n.items) != 1 {
		return wrap
	}
	it := n.items[0]
	if !it.member {
		if it.val.kind == 'o' {
			return mongoNegations(it.val)
		}
		return wrap
	}
	v := it.val
	if (it.key == "$and" || it.key == "$or") && v.kind == 'a' && len(v.items) > 0 && allObjects(v.items) {
		swapped := "$or"
		if it.key == "$or" {
			swapped = "$and"
		}
		edits := []mongoEdit{{it.keyStart + 1, it.keyEnd - 1, swapped}}
		for _, e := range v.items {
			edits = append(edits, mongoNegations(e.val)...)
		}
		return edits
	}
	if !strings.HasPrefix(it.key, "$") && v.kind == 'o' && len(v.items) == 1 && v.items[0].member {
		if op, ok := mongoNegate[v.items[0].key]; ok {
			return []mongoEdit{{v.items[0].keyStart + 1, v.items[0].keyEnd - 1, op}}
		}
	}
	return wrap
}

func allObjects(items []mongoItem) bool {
	for _, e := range items {
		if e.val.kind != 'o' {
			return false
		}
	}
	return true
}

// FilterAnswer is the answer of check/filter. Text holds the text of each
// dialect a predicate of the answer has; Custom is customFilterCondition,
// nil for none.
type FilterAnswer struct {
	Result string
	Text   map[policyir.Dialect]string
	Custom *jsonvalue.Object
}

// The values of [FilterAnswer.Result].
const (
	FilterAllow     = "ALLOW"
	FilterDeny      = "DENY"
	FilterCondition = "USE_FILTER_CONDITION"
)

// MarshalJSON writes the answer as legacy does: each field of a dialect
// without a predicate is null.
func (a FilterAnswer) MarshalJSON() ([]byte, error) {
	o := jsonvalue.NewObject()
	o.Set("calculationResult", a.Result)
	for _, f := range filterFields {
		if t, ok := a.Text[f.d]; ok {
			o.Set(f.field, t)
		} else {
			o.Set(f.field, nil)
		}
	}
	if a.Custom != nil {
		o.Set("customFilterCondition", a.Custom)
	} else {
		o.Set("customFilterCondition", nil)
	}
	return []byte(jsonvalue.Encode(o)), nil
}

var _ json.Marshaler = FilterAnswer{}

// filterAnswer is the answer whose allowed rows are a.
func filterAnswer(a rows) FilterAnswer {
	switch a.kind {
	case rowsAll:
		return FilterAnswer{Result: FilterAllow}
	case rowsSome:
	default:
		return FilterAnswer{Result: FilterDeny}
	}
	out := FilterAnswer{Result: FilterCondition, Text: map[policyir.Dialect]string{}}
	for _, f := range filterFields {
		t, ok, err := renderGroups(a.groups, f.d)
		if err != nil {
			return FilterAnswer{Result: FilterDeny}
		}
		if ok {
			out.Text[f.d] = t
		}
	}
	custom, err := customCondition(a.groups)
	if err != nil {
		return FilterAnswer{Result: FilterDeny}
	}
	out.Custom = custom
	if len(out.Text) == 0 && out.Custom == nil {
		// every group needs a subtraction no dialect can write
		return FilterAnswer{Result: FilterDeny}
	}
	return out
}

func customObject(logic jsonvalue.Value, data *jsonvalue.Object) *jsonvalue.Object {
	o := jsonvalue.NewObject()
	o.Set("logic", logic)
	o.Set("data", data)
	return o
}

func opObject(op string, apply []jsonvalue.Value) *jsonvalue.Object {
	o := jsonvalue.NewObject()
	o.Set("op", op)
	o.Set("apply", apply)
	return o
}

// customCondition accounts for the compact JSON as each path enters data
// and each use of a path enters logic. The same path may occur many times
// in logic and only once in data.
func customCondition(groups []*fexpr) (*jsonvalue.Object, error) {
	root := &fexpr{kind: "grp", parts: groups}
	if !root.canWrite(hasCustom) {
		return nil, nil
	}
	c := &customBuilder{
		left:  maxFilterBytes - len(`{"logic":`) - len(`,"data":{}}`),
		names: pathNames{paths: map[string]string{}},
		data:  jsonvalue.NewObject(),
		paths: map[*fterm]string{},
	}
	if !c.collect(root) {
		return nil, errFilterTooLong
	}
	logic := c.logic(root)
	if c.left < 0 {
		return nil, errFilterTooLong
	}
	return customObject(logic, c.data), nil
}

// canWrite checks whether a dialect can express x without building its
// text. An AND needs all operands, an OR only one.
func (x *fexpr) canWrite(leaf func(*fterm, bool) bool) bool {
	switch x.kind {
	case "leaf":
		return leaf(x.term, false)
	case "not":
		return leaf(x.parts[0].term, true)
	case "and":
		for _, p := range x.parts {
			if !p.canWrite(leaf) {
				return false
			}
		}
		return len(x.parts) > 0
	}
	for _, p := range x.parts {
		if p.canWrite(leaf) {
			return true
		}
	}
	return false
}

func (t *fterm) hasDialect(d policyir.Dialect, neg bool) bool {
	_, ok := t.text[d]
	if !ok || !neg {
		return ok
	}
	var tmpl string
	switch d {
	case policyir.DialectRSQL:
		tmpl, ok = negateRSQL(t.template[d])
		if !ok {
			return false
		}
	case policyir.DialectMongoDB:
		if _, ok := t.template[d]; !ok {
			return true
		}
		tmpl = negateMongoText(braceMongo(t, t.template[d]))
	default:
		return true
	}
	return walkTemplate(tmpl, t.substituted(d), func(string) error { return nil }) == nil
}

func hasCustom(t *fterm, _ bool) bool { return t.custom != nil }

type customBuilder struct {
	left  int
	names pathNames
	data  *jsonvalue.Object
	paths map[*fterm]string
}

// collect gives each custom predicate a path. Rule IDs are unique within
// one policy, so different predicates with the same ID get #2, #3, etc.
func (c *customBuilder) collect(x *fexpr) bool {
	if x.kind != "leaf" {
		for _, p := range x.parts {
			if !c.collect(p) {
				return false
			}
		}
		return true
	}
	t := x.term
	if _, ok := c.paths[t]; ok || t.custom == nil {
		return true
	}
	entry := t.custom.object()
	limit := c.left
	if _, taken := c.names.paths[t.key]; taken {
		// An existing path may already hold this entry.
		limit = maxFilterBytes
	}
	body, ok := jsonvalue.EncodeLimit(entry, limit)
	if !ok {
		return false
	}
	path := c.names.name(t.key, body)
	c.paths[t] = path
	if _, ok := c.data.Get(path); ok {
		return true
	}
	if c.data.Len() > 0 {
		c.left-- // comma
	}
	c.left -= len(body) + len(":")
	key, ok := jsonvalue.EncodeLimit(path, c.left)
	if !ok {
		return false
	}
	c.left -= len(key)
	c.data.Set(path, entry)
	return true
}

func (c *customBuilder) logic(x *fexpr) jsonvalue.Value {
	if x.kind == "leaf" {
		o := jsonvalue.NewObject()
		o.Set("path", c.paths[x.term])
		text, ok := jsonvalue.EncodeLimit(o, c.left)
		if !ok {
			c.left = -1
			return nil
		}
		c.left -= len(text)
		return o
	}
	var parts []jsonvalue.Value
	for _, p := range x.parts {
		if !p.canWrite(hasCustom) {
			continue
		}
		if len(parts) > 0 {
			c.left-- // comma
		}
		l := c.logic(p)
		if c.left < 0 {
			return nil
		}
		parts = append(parts, l)
	}
	if len(parts) == 1 && x.kind != "not" {
		return parts[0]
	}
	op := "OR"
	switch x.kind {
	case "not":
		op = "NOT"
	case "and":
		op = "AND"
	}
	c.left -= len(`{"op":"","apply":[]}`) + len(op)
	return opObject(op, parts)
}

// object is c as an entry of the data of customFilterCondition.
func (c *customTerm) object() *jsonvalue.Object {
	o := jsonvalue.NewObject()
	o.Set("predicate", c.Predicate)
	params := jsonvalue.NewObject()
	for _, k := range sortedKeys(c.Params) {
		params.Set(k, c.Params[k])
	}
	o.Set("params", params)
	return o
}

// pathNames are the paths of the customPredicates of one answer in the data
// of customFilterCondition.
type pathNames struct {
	// paths maps each path to the predicate there, as JSON.
	paths map[string]string
	// filled holds, for each key of a rule, the length of the run of its
	// paths that are taken: the key itself, then key#2, key#3, and so on.
	filled map[string]int
	// first holds, for each key and each predicate in that run, the number
	// of the earliest path that holds the predicate.
	first map[string]map[string]int
	// paths only grows, so a run only extends and an entry of first never
	// changes once written.
}

// at is the n-th path of key: key itself for 1, key#n after it.
func (pn *pathNames) at(key string, n int) string {
	if n == 1 {
		return key
	}
	return fmt.Sprintf("%s#%d", key, n)
}

// name returns the path of the predicate body under key: the first of the
// paths of key that holds body or is free. It costs in proportion to the
// paths it takes, not to those taken before.
func (pn *pathNames) name(key, body string) string {
	if pn.filled == nil {
		pn.filled, pn.first = map[string]int{}, map[string]map[string]int{}
	}
	first := pn.first[key]
	if first == nil {
		first = map[string]int{}
		pn.first[key] = first
	}
	// the paths 1..filled are taken: extend them by those other keys took
	for pn.paths[pn.at(key, pn.filled[key]+1)] != "" {
		n := pn.filled[key] + 1
		if _, ok := first[pn.paths[pn.at(key, n)]]; !ok {
			first[pn.paths[pn.at(key, n)]] = n
		}
		pn.filled[key] = n
	}
	n, ok := first[body]
	if !ok {
		n = pn.filled[key] + 1
		first[body] = n
		pn.filled[key] = n
	}
	path := pn.at(key, n)
	pn.paths[path] = body
	return path
}
