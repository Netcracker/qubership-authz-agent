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
	// k caches [fexpr.key] and can [fexpr.canWrite], for each output 0 where
	// it is not known, 1 where it holds, and -1 where it does not; the parts of
	// a node never change once it is built.
	k   string
	can [len(outputs)]int8
}

// fterm is the predicate of one rule on one request: its template and the
// values the template reads, which sub gives. Its text is written only into the
// answer ([filterAnswer]).
type fterm struct {
	// key names the rule in customFilterCondition.
	key  string
	tmpl *predTemplate
	// pass is the first pass of an iterate that gives the scope keys of tmpl
	// the values this one does, -1 where tmpl reads none.
	pass int
	sub  *substituter
}

// orOf is the OR of terms, the term alone where there is one.
func orOf(terms []*fexpr) *fexpr {
	if len(terms) == 1 {
		return terms[0]
	}
	return &fexpr{kind: "or", parts: terms}
}

// key identifies x by its structure and its predicates: two expressions have
// the same key where they have the same kind and their parts, in order, the
// same keys. A leaf is its template, its pass, and its rule. The key of any other
// node is a digest of fixed length, computed once per node, so the
// cost of the keys follows the nodes of an expression rather than the tree
// its shared parts unfold to.
func (x *fexpr) key() string {
	if x.k != "" {
		return x.k
	}
	if x.kind == "leaf" {
		x.k = fmt.Sprintf("%x %d %s", x.term.tmpl.key, x.term.pass, x.term.key)
		return x.k
	}
	h := sha256.New()
	h.Write([]byte(x.kind))
	for _, p := range x.parts {
		k := p.key()
		h.Write([]byte(strconv.Itoa(len(k)) + ":" + k))
	}
	x.k = string(h.Sum(nil))
	return x.k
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

// outputs are what a predicate may be written in: the dialects of
// [filterFields], and [policyir.DialectCustom] for customFilterCondition.
var outputs = [...]policyir.Dialect{policyir.DialectQueryDSL, policyir.DialectMongoDB, policyir.DialectRSQL,
	policyir.DialectSQL, policyir.DialectCustom}

// canWrite reports whether x can be written in d, one of [outputs], without
// writing it: an OR keeps the parts that can, which only drops rows, and an
// AND needs every part, since an operand left out would add rows the others
// exclude.
func (x *fexpr) canWrite(d policyir.Dialect) bool {
	at := &x.can[slices.Index(outputs[:], d)]
	if *at == 0 {
		*at = -1
		if x.canWriteParts(d) {
			*at = 1
		}
	}
	return *at > 0
}

func (x *fexpr) canWriteParts(d policyir.Dialect) bool {
	switch x.kind {
	case "leaf":
		return x.term.canWrite(d, false)
	case "not":
		return x.parts[0].term.canWrite(d, true)
	case "and":
		return !slices.ContainsFunc(x.parts, func(p *fexpr) bool { return !p.canWrite(d) })
	}
	return slices.ContainsFunc(x.parts, func(p *fexpr) bool { return p.canWrite(d) })
}

func (t *fterm) canWrite(d policyir.Dialect, neg bool) bool {
	return t.tmpl.hasDialect(d, neg)
}

// render returns the text of x in dialect d, and false where x has none.
func render(x *fexpr, d policyir.Dialect) (string, bool, error) {
	if !x.canWrite(d) {
		return "", false, nil
	}
	w := filterTextWriter(d)
	w.expr(x)
	return w.result()
}

// expr writes x, which can be written in the dialect. It stops where the text
// passes its limit.
func (w *dialectText) expr(x *fexpr) {
	if w.overflow {
		return
	}
	var parts []*fexpr
	for _, p := range x.parts {
		if p.canWrite(w.d) {
			parts = append(parts, p)
		}
	}
	switch {
	case x.kind == "leaf" || x.kind == "not":
		w.leaf(x, "")
		return
	case len(parts) == 1:
		w.expr(parts[0])
		return
	case w.d == policyir.DialectMongoDB:
		op, sep := x.kind, ", "
		if op == "grp" {
			op, sep = "or", ","
		}
		w.syntax(`{ "$` + op + `": [ `)
		for i, p := range parts {
			if i > 0 {
				w.syntax(sep)
			}
			w.expr(p)
		}
		w.syntax(" ] }")
		return
	case w.d == policyir.DialectQueryDSL:
		for i, p := range parts {
			switch {
			case i == 0:
				w.syntax("(")
			case x.kind == "and":
				w.syntax(".and(")
			default:
				w.syntax(".or(")
			}
			w.expr(p)
			w.syntax(")")
		}
		return
	}
	sep := map[string]string{"or": ",", "and": ";", "grp": ","}[x.kind]
	if w.d == policyir.DialectSQL {
		sep = map[string]string{"or": " OR ", "and": " AND ", "grp": " or "}[x.kind]
	}
	for i, p := range parts {
		if i > 0 {
			w.syntax(sep)
		}
		switch {
		case p.kind == "leaf" || p.kind == "not":
			w.leaf(p, x.kind)
		case x.kind == "grp" || p.kind != x.kind:
			w.syntax("(")
			w.expr(p)
			w.syntax(")")
		default:
			w.expr(p)
		}
	}
}

// leaf writes the predicate x or, where x is a negation, the negation of its
// predicate. In RSQL and SQL a predicate that is a part of a node of kind in
// gets the parentheses that kind asks for. Every predicate is written here, and
// none is filled in once w has passed its limit.
func (w *dialectText) leaf(x *fexpr, in string) {
	if w.overflow {
		return
	}
	text := w.leafText(x)
	if in == "grp" || in == "and" && mayBeOr(w.d, text) {
		w.group("(", text, ")")
	} else {
		w.text(text)
	}
}

// leafText is the text [dialectText.leaf] writes, which marks w where it would
// pass the limit.
func (w *dialectText) leafText(x *fexpr) string {
	neg := x.kind == "not"
	t := x.term
	if neg {
		t = x.parts[0].term
	}
	dt := t.tmpl.text[w.d]
	if neg && dt.neg != nil {
		return w.fill(t, dt.neg)
	}
	text := w.fill(t, dt.pieces)
	switch {
	case neg && w.d == policyir.DialectSQL:
		return w.bracketed("NOT (", text, ")")
	case neg:
		return w.bracketed("(", text, ").not()")
	case w.d == policyir.DialectMongoDB:
		return w.bracketed(dt.open, text, dt.closing)
	}
	return text
}

func (w *dialectText) bracketed(open, text, closing string) string {
	return newDialectText(w.d).group(open, text, closing).String()
}

// fill is the text of pieces with the values t reads.
func (w *dialectText) fill(t *fterm, pieces []policyir.PredicatePart) string {
	var b strings.Builder
	left := maxFilterBytes - w.b.Len()
	for _, p := range pieces {
		v, err := p.Literal, error(nil)
		if p.Placeholder != "" {
			v, err = t.sub.text(p.Placeholder, w.d, t.pass, left)
		}
		if left -= len(v); err != nil || left < 0 {
			w.overflow = true
			return ""
		}
		b.WriteString(v)
	}
	return b.String()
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
// A text that [rsqlTokens] refuses, or whose parentheses do not balance, may
// be one. The text holds the values of placeholders, so rsqlMayBeOr reads it
// once and allocates nothing, where rsqlTokens keeps every token.
func rsqlMayBeOr(s string) bool {
	depth := 0
	for i := 0; i < len(s); {
		switch s[i] {
		case '\'', '"':
			if i = rsqlQuoted(s, i); i < 0 {
				return true
			}
			continue
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				return true
			}
		case ',':
			if depth == 0 {
				return true
			}
		case ' ':
			switch {
			case strings.HasPrefix(s[i:], " and "):
				i += len(" and ")
				continue
			case strings.HasPrefix(s[i:], " or "):
				if depth == 0 {
					return true
				}
				i += len(" or ")
				continue
			}
		case '<', '>':
			if strings.HasPrefix(s[i+1:], "=") {
				i++
			}
		case '=', '!':
			// the operator !=, or = and letters up to the next =
			end := i + 1
			for s[i] == '=' && end < len(s) && asciiLetter(s[end]) {
				end++
			}
			if !strings.HasPrefix(s[end:], "=") {
				return true
			}
			i = end
		case '~':
			return true
		}
		i++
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
// 1 OR on some servers), a quote right after a word, a number, or another
// quoted text (q'!it's!' is one string on some servers), three quotes that open
// a string, or any other byte, a non-ASCII one included. Like
// rsqlMayBeOr, it scans the text once rather than parsing it.
func sqlMayBeOr(s string) bool {
	depth := 0
	end := -1 // where the last word, number, or quoted text ends
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'' || c == '"' || c == '`':
			if i == end || i+2 < len(s) && s[i+1] == c && s[i+2] == c {
				return true
			}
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
			end = i + 1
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
			end = i + 1
		case sqlWordByte(c):
			start := i
			for i+1 < len(s) && (sqlWordByte(s[i+1]) || s[i+1] >= '0' && s[i+1] <= '9') {
				i++
			}
			if depth == 0 && (strings.EqualFold(s[start:i+1], "or") || strings.EqualFold(s[start:i+1], "xor")) {
				return true
			}
			end = i + 1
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
	return b == '_' || asciiLetter(b)
}

func asciiLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

// mongoNegate maps each MongoDB comparison operator to its opposite.
var mongoNegate = map[string]string{"$eq": "$ne", "$ne": "$eq", "$in": "$nin", "$nin": "$in", "$lt": "$gte",
	"$gte": "$lt", "$gt": "$lte", "$lte": "$gt"}

// mongoTokenRE splits a MongoDB text into strings, placeholders, brackets and
// separators, bare words, and whitespace: the characters isPySpace accepts,
// as in the specification the negation follows.
var mongoTokenRE = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|\$\{[^}]*\}|[{}\[\],:]|` +
	`[^\t\n\v\f\r\x{1c}-\x{1f}\x{85}\p{Z}{}\[\],:"]+|[\t\n\v\f\r\x{1c}-\x{1f}\x{85}\p{Z}]+`)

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
	// Reason says what made Result [FilterDeny] in place of the rows the
	// policies allow, "" where the agent names nothing. It is for the operator:
	// MarshalJSON leaves it out.
	Reason string
	// Unknown says whether a DENY without a Reason may rest on a value the
	// agent does not know. The caller names the sources of such a value, as
	// [Input.FailedSources] and [Input.UncalledPIPs] give them.
	Unknown Unknown
}

// Unknown says whether a filter met an unknown value other than an attribute of
// the resource, which no filter has: in a target, in a condition, or as the
// decision of a node that the agent cannot evaluate.
type Unknown int

const (
	// UnknownNone means that it met no such value.
	UnknownNone Unknown = iota
	// UnknownWithSource means that a target over both the resource and a
	// source was unknown. The source is the reason only where it failed or was
	// not called.
	UnknownWithSource
	// UnknownCertain means that it met one.
	UnknownCertain
)

// OverLimit reports whether the filter was denied for its size.
func (a FilterAnswer) OverLimit() bool { return a.Reason == tooLongFilter.Reason }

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

// filterAnswer is the answer whose allowed rows are a, which have a text in
// some dialect ([rows.unwritten]) where they are rowsSome.
func filterAnswer(a rows) FilterAnswer {
	switch a.kind {
	case rowsAll:
		return FilterAnswer{Result: FilterAllow}
	case rowsSome:
	default:
		return FilterAnswer{Result: FilterDeny}
	}
	root := &fexpr{kind: "grp", parts: a.groups}
	out := FilterAnswer{Result: FilterCondition, Text: map[policyir.Dialect]string{}}
	for _, f := range filterFields {
		t, ok, err := render(root, f.d)
		if err != nil {
			return tooLongFilter
		}
		if ok {
			out.Text[f.d] = t
		}
	}
	custom, err := customCondition(root)
	if err != nil {
		return tooLongFilter
	}
	out.Custom = custom
	return out
}

// unwritten returns the indexes in [outputs] of the dialects for whose want of
// a text the filter with the allowed rows a, some rows, is DENY (ADR-0099 R5):
// those that declared marks and a has no text in, or all of them where a has a
// text in none.
func (a rows) unwritten(declared [len(outputs)]bool) []int {
	var every, needed []int
	for i, d := range outputs {
		if a.canWrite(d) {
			continue
		}
		every = append(every, i)
		if declared[i] {
			needed = append(needed, i)
		}
	}
	if len(every) == len(outputs) && len(needed) == 0 {
		return every
	}
	return needed
}

// unwrittenReason is the reason of the DENY of a filter whose allowed rows a
// have no text in the dialects at the indexes of unwritten: the fields of the
// answer, and then, by rule, the predicates that the DENY rules of
// [rows.lacks] lack.
func (a rows) unwrittenReason(unwritten []int) string {
	field := func(i int) policyir.Text {
		for _, f := range filterFields {
			if f.d == outputs[i] {
				return policyir.Clip(f.field)
			}
		}
		return policyir.Clip("customFilterCondition")
	}
	var fields []policyir.Text
	var rules []*fnode
	lacks := map[*fnode][]policyir.Text{}
	for _, i := range unwritten {
		fields = append(fields, field(i))
		if r := a.lacks[i]; r != nil {
			if lacks[r] == nil {
				rules = append(rules, r)
			}
			lacks[r] = append(lacks[r], policyir.Clip(outputs[i].Field()))
		}
	}
	reason := policyir.Textf("the filter cannot be written in %s", policyir.Join(", ", fields...))
	var causes []policyir.Text
	for _, r := range rules {
		causes = append(causes, policyir.Textf("the DENY rule set %s > policy %s > rule %s has no %s",
			policyir.Quote(r.setID), policyir.Quote(r.policyID), policyir.Quote(r.ruleID), policyir.Join(", ", lacks[r]...)))
	}
	if len(causes) > 0 {
		reason = policyir.Textf("%s: %s", reason, policyir.Join("; ", causes...))
	}
	return reason.String()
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

// customCondition is the customFilterCondition of root, nil where root has no
// custom predicate, and [errFilterTooLong] where its compact JSON is longer
// than [maxFilterBytes]. The same path may occur many times in logic and only
// once in data.
func customCondition(root *fexpr) (*jsonvalue.Object, error) {
	if !root.canWrite(policyir.DialectCustom) {
		return nil, nil
	}
	c := &customBuilder{
		left:  maxFilterBytes - len(`{"logic":`) - len(`,"data":{}}`),
		names: pathNames{paths: map[string]string{}},
		data:  jsonvalue.NewObject(),
		paths: map[customEntry]string{},
	}
	logic := c.logic(root)
	if c.left < 0 {
		return nil, errFilterTooLong
	}
	return customObject(logic, c.data), nil
}

// customBuilder writes logic and, for each predicate as it first enters logic,
// the entry of data. left is how many bytes of compact JSON remain, negative
// once the limit is passed.
type customBuilder struct {
	left  int
	names pathNames
	data  *jsonvalue.Object
	paths map[customEntry]string
}

// customEntry identifies an entry of data by what its rule and its parameters
// read, before the entry is built. The scope keys that only the text of the
// predicate reads do not count, so the passes that differ in those alone share
// the entry.
type customEntry struct {
	key    string
	custom *customTemplate
	// firsts are the values of the scope keys of custom, as
	// [substituter.firstPasses] gives them.
	firsts string
}

// path is the path of t in data, which gets the entry of t where it does not
// hold it. Rule IDs are unique within one policy, so different predicates with
// the same ID get #2, #3, etc.
func (c *customBuilder) path(t *fterm) string {
	firsts, err := t.sub.firstPasses(t.tmpl.custom.scopeKeys, t.pass)
	if err != nil {
		c.left = -1
		return ""
	}
	id := customEntry{t.key, t.tmpl.custom, firsts}
	if path, ok := c.paths[id]; ok {
		return path
	}
	entry, err := t.customObject()
	if err != nil {
		c.left = -1
		return ""
	}
	limit := c.left
	if _, taken := c.names.paths[t.key]; taken {
		// An existing path may already hold this entry.
		limit = maxFilterBytes
	}
	body, ok := jsonvalue.EncodeLimit(entry, limit)
	if !ok {
		c.left = -1
		return ""
	}
	path := c.names.name(t.key, body)
	c.paths[id] = path
	if _, ok := c.data.Get(path); ok {
		return path
	}
	if c.data.Len() > 0 {
		c.left-- // comma
	}
	c.left -= len(body) + len(":")
	key, ok := jsonvalue.EncodeLimit(path, c.left)
	if !ok {
		c.left = -1
		return ""
	}
	c.left -= len(key)
	c.data.Set(path, entry)
	return path
}

func (c *customBuilder) logic(x *fexpr) jsonvalue.Value {
	if x.kind == "leaf" {
		path := c.path(x.term)
		if c.left < 0 {
			return nil
		}
		o := jsonvalue.NewObject()
		o.Set("path", path)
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
		if !p.canWrite(policyir.DialectCustom) {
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

// customObject is the customPredicate of t as an entry of the data of
// customFilterCondition.
func (t *fterm) customObject() (*jsonvalue.Object, error) {
	o, params := jsonvalue.NewObject(), jsonvalue.NewObject()
	o.Set("predicate", t.tmpl.custom.predicate)
	for _, p := range t.tmpl.custom.params {
		v := p.v
		if p.word != "" {
			var err error
			if v, err = t.sub.param(p.word, t.pass); err != nil {
				return nil, err
			}
		}
		params.Set(p.name, v)
	}
	o.Set("params", params)
	return o, nil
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
