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

// Package roleform rewrites M2M and service-account predicates in a target or
// condition of a policy set: [ToStored] produces the stored form and
// [ToRoleForm] produces the v3 role form (ADR-0110 R4, ADR-0110 R13).
//
// Both functions parse expressions with the ADR-0090 grammar via
// [policyir.ParseConditionSpans] so text inside quoted string literals,
// JSONPath brackets, and compound operators such as GREATER THAN OR EQUAL TO
// is never split at connectives. Unparseable expressions that reference neither
// subject.isM2M nor subject.serviceAccount are returned unchanged; expressions
// referencing either attribute without a valid role projection return
// [ErrNoRoleForm] from [ToRoleForm].
package roleform

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"

	"authz-agent/internal/policyir"
)

// ErrNoRoleForm reports that an expression references subject.isM2M or
// subject.serviceAccount in a form that has no role projection under
// ADR-0110 R13.
var ErrNoRoleForm = errors.New("expression has no role form under ADR-0110 R13")

const (
	orSep  = " OR "
	andSep = " AND "

	isM2M            = "subject.isM2M"
	serviceAccount   = "subject.serviceAccount"
	rolesContains    = "subject.roles CONTAINS "
	rolesNotContains = "subject.roles NOT CONTAINS "
	rolesAny         = "subject.roles CONTAINS ANY "
	rolesNotAny      = "subject.roles NOT CONTAINS ANY "
	roleM2M          = "ROLE_M2M"
	rolePrefix       = "ROLE_"
)

var accountRole = regexp.MustCompile(`^ROLE_[a-z0-9_-]+$`)

// emittedDisjunct pairs a rendered disjunct with the exact parsed atoms it
// must re-parse to under ADR-0090.
type emittedDisjunct struct {
	text  string
	atoms []policyir.Atom
}

// ToStored returns expr in the form authz-policy-admin stores, where top-level
// subject.roles CONTAINS and CONTAINS ANY disjuncts rewrite ROLE_M2M into
// subject.isM2M and expand each service-account role (ROLE_ followed by a-z,
// 0-9, "_", or "-") into a subject.serviceAccount predicate alongside the
// matching subject.roles term.
//
// Non-rewritten atoms keep their original source text (conjunctions are joined
// with " AND "), and duplicate disjuncts with equal text and parsed atoms are
// omitted when deduplicating them in a single pass re-parses to the expected
// atoms under ADR-0090 (otherwise some or all duplicates are kept to preserve
// the parsed atoms). An expression that fails to parse under ADR-0090, or
// whose rewritten form cannot re-parse to its expected atoms, is returned
// unchanged.
func ToStored(expr string) string {
	spans, err := policyir.ParseConditionSpans(expr, policyir.PlaceRuleCondition, "")
	if err != nil {
		return expr
	}
	var out []emittedDisjunct
	for _, conj := range spans {
		if len(conj) == 1 {
			out = append(out, storedAtom(conj[0])...)
			continue
		}
		out = append(out, emittedConjSpans(conj))
	}
	if candidate, ok := joinUniqueMatchingAST(out); ok {
		return candidate
	}
	return expr
}

func storedAtom(sp policyir.AtomSpan) []emittedDisjunct {
	cmp, ok := sp.Atom.(policyir.Compare)
	if !ok || !isSubjectAttr(cmp.Left, policyir.SubjectRoles) {
		return []emittedDisjunct{{text: sp.Text, atoms: []policyir.Atom{sp.Atom}}}
	}
	switch cmp.Op {
	case policyir.OpContains:
		if s, ok := cmp.Right.(policyir.String); ok {
			switch {
			case s.Value == roleM2M:
				return []emittedDisjunct{{text: isM2M, atoms: []policyir.Atom{policyir.IsM2M{}}}}
			case accountRole.MatchString(s.Value):
				return serviceAccountPair(s.Value[len(rolePrefix):])
			}
		}
	case policyir.OpContainsAny:
		if vals, ok := stringList(cmp.Right); ok {
			return storedRoles(sp, vals)
		}
	}
	return []emittedDisjunct{{text: sp.Text, atoms: []policyir.Atom{sp.Atom}}}
}

func storedRoles(sp policyir.AtomSpan, vals []string) []emittedDisjunct {
	var m2m bool
	var accounts, others []string
	for _, v := range vals {
		switch {
		case v == roleM2M:
			m2m = true
		case accountRole.MatchString(v):
			accounts = append(accounts, v[len(rolePrefix):])
		default:
			others = append(others, v)
		}
	}
	if !m2m && len(accounts) == 0 {
		return []emittedDisjunct{{text: sp.Text, atoms: []policyir.Atom{sp.Atom}}}
	}
	var out []emittedDisjunct
	if m2m {
		out = append(out, emittedDisjunct{text: isM2M, atoms: []policyir.Atom{policyir.IsM2M{}}})
	}
	switch len(accounts) {
	case 0:
	case 1:
		out = append(out, serviceAccountPair(accounts[0])...)
	default:
		out = append(out,
			emittedCompare(serviceAccount+" IN "+quoteList(accounts, ""),
				policyir.OpIn, policyir.SubjectServiceAccount, stringListOperand(accounts, "")),
			emittedCompare(rolesAny+quoteList(accounts, rolePrefix),
				policyir.OpContainsAny, policyir.SubjectRoles, stringListOperand(accounts, rolePrefix)),
		)
	}
	if len(others) > 0 {
		out = append(out, emittedCompare(rolesAny+quoteList(others, ""),
			policyir.OpContainsAny, policyir.SubjectRoles, stringListOperand(others, "")))
	}
	return out
}

func serviceAccountPair(name string) []emittedDisjunct {
	role := rolePrefix + name
	return []emittedDisjunct{
		emittedCompare(serviceAccount+" EQUALS '"+name+"'",
			policyir.OpEQ, policyir.SubjectServiceAccount, policyir.String{Value: name}),
		emittedCompare(rolesContains+"'"+role+"'",
			policyir.OpContains, policyir.SubjectRoles, policyir.String{Value: role}),
	}
}

// ToRoleForm returns the expression that GET /access/v3/config/policySets and
// GET /access/v1/config/export/all/active serve for the stored expression expr
// under ADR-0110 R4 and ADR-0110 R13.
//
// Projectable positive and negated M2M and service-account predicates are
// rewritten in place as single atomic predicates wherever they appear. Within a
// disjunction, any standalone subject.roles CONTAINS term, or any role inside a
// standalone subject.roles CONTAINS ANY list, is omitted when a standalone
// positive rewrite in the same disjunction already covers that role and the
// pruned form re-parses to the expected ADR-0090 atoms.
//
// If expr does not parse under ADR-0090 and references neither subject.isM2M
// nor subject.serviceAccount, ToRoleForm returns expr unchanged with a nil
// error. If expr references subject.isM2M or subject.serviceAccount in a form
// with no valid role projection (including an unparseable expression containing
// either attribute, an empty string literal alone or inside IN/NOT IN, or a
// rewrite that cannot preserve the ADR-0090 AST), ToRoleForm returns an error
// wrapping [ErrNoRoleForm].
func ToRoleForm(expr string) (string, error) {
	if expr == "" {
		return "", nil
	}
	spans, err := policyir.ParseConditionSpans(expr, policyir.PlaceRuleCondition, "")
	if err != nil {
		if containsDirectM2MAttr(expr) {
			return "", fmt.Errorf("%w: unparseable expression references direct M2M attribute", ErrNoRoleForm)
		}
		return expr, nil
	}

	type disjunctItem struct {
		emitted   emittedDisjunct
		pruneSpan *policyir.AtomSpan
	}

	hasDirectM2M := false
	covered := make(map[string]bool)
	items := make([]disjunctItem, 0, len(spans))
	for _, conj := range spans {
		if len(conj) == 1 {
			if text, atom, ok, roles := rewriteRoleAtom(conj[0]); ok {
				hasDirectM2M = true
				for _, r := range roles {
					covered[r] = true
				}
				items = append(items, disjunctItem{
					emitted: emittedDisjunct{text: text, atoms: []policyir.Atom{atom}},
				})
				continue
			}
			if atomReferencesDirectM2M(conj[0].Atom, conj[0].Text) {
				return "", fmt.Errorf("%w: %s", ErrNoRoleForm, conj[0].Text)
			}
			sp := conj[0]
			items = append(items, disjunctItem{pruneSpan: &sp})
			continue
		}
		parts := make([]string, len(conj))
		atoms := make([]policyir.Atom, len(conj))
		for i, sp := range conj {
			if text, atom, ok, _ := rewriteRoleAtom(sp); ok {
				hasDirectM2M = true
				parts[i] = text
				atoms[i] = atom
			} else if atomReferencesDirectM2M(sp.Atom, sp.Text) {
				return "", fmt.Errorf("%w: %s", ErrNoRoleForm, sp.Text)
			} else {
				parts[i] = sp.Text
				atoms[i] = sp.Atom
			}
		}
		items = append(items, disjunctItem{
			emitted: emittedDisjunct{text: strings.Join(parts, andSep), atoms: atoms},
		})
	}

	out := make([]emittedDisjunct, 0, len(items))
	unpruned := make([]emittedDisjunct, 0, len(items))
	for _, item := range items {
		if item.pruneSpan != nil {
			orig := emittedDisjunct{text: item.pruneSpan.Text, atoms: []policyir.Atom{item.pruneSpan.Atom}}
			unpruned = append(unpruned, orig)
			if pruned, keep := pruneCoveredRoles(*item.pruneSpan, covered); !keep {
				continue
			} else {
				out = append(out, pruned)
				continue
			}
		}
		unpruned = append(unpruned, item.emitted)
		out = append(out, item.emitted)
	}
	if candidate, ok := joinUniqueMatchingAST(out); ok {
		return candidate, nil
	}
	if candidate, ok := joinUniqueMatchingAST(unpruned); ok {
		return candidate, nil
	}
	if hasDirectM2M {
		return "", fmt.Errorf("%w: rewritten expression does not preserve ADR-0090 AST", ErrNoRoleForm)
	}
	return expr, nil
}

func atomReferencesDirectM2M(atom policyir.Atom, rawText string) bool {
	switch a := atom.(type) {
	case policyir.IsM2M:
		return true
	case policyir.Compare:
		if operandReferencesDirectM2M(a.Left) || operandReferencesDirectM2M(a.Right) {
			return true
		}
		_, leftUnsupported := a.Left.(policyir.Unsupported)
		_, rightUnsupported := a.Right.(policyir.Unsupported)
		if leftUnsupported || rightUnsupported {
			return containsDirectM2MAttr(rawText)
		}
		return false
	case policyir.Unsupported:
		return containsDirectM2MAttr(rawText)
	default:
		return false
	}
}

func operandReferencesDirectM2M(op policyir.Operand) bool {
	s, ok := op.(policyir.Subject)
	return ok && (s.Attr == policyir.SubjectIsM2M || s.Attr == policyir.SubjectServiceAccount)
}

// containsDirectM2MAttr reports whether expr contains subject.isM2M or
// subject.serviceAccount as an unquoted attribute token.
func containsDirectM2MAttr(expr string) bool {
	for i := 0; i < len(expr); {
		if expr[i] == '\'' && (i == 0 || !isIdentByte(expr[i-1])) {
			if closeIdx := strings.IndexByte(expr[i+1:], '\''); closeIdx >= 0 {
				i += closeIdx + 2
				continue
			}
			i++
			continue
		}
		if i == 0 || !isAttrPrefixByte(expr[i-1]) {
			for _, attr := range []string{isM2M, serviceAccount} {
				if strings.HasPrefix(expr[i:], attr) {
					end := i + len(attr)
					if end == len(expr) || !isIdentByte(expr[end]) {
						return true
					}
				}
			}
		}
		i++
	}
	return false
}

func isIdentByte(c byte) bool {
	return c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func isAttrPrefixByte(c byte) bool {
	return isIdentByte(c) || c == '.' || c == '$'
}

// rewriteRoleAtom rewrites sp under ADR-0110 R4 and R13 when it is a
// recognized subject.isM2M or subject.serviceAccount predicate whose rewritten
// text re-parses under ADR-0090 to the exact expected atom. When the rewrite
// is a positive role match, coveredRoles lists the roles it covers.
func rewriteRoleAtom(sp policyir.AtomSpan) (text string, atom policyir.Atom, ok bool, coveredRoles []string) {
	if _, isBareM2M := sp.Atom.(policyir.IsM2M); isBareM2M {
		return rolesContains + "'" + roleM2M + "'",
			roleAtom(policyir.OpContains, policyir.String{Value: roleM2M}),
			true, []string{roleM2M}
	}
	cmp, isCmp := sp.Atom.(policyir.Compare)
	if !isCmp {
		return "", nil, false, nil
	}
	if text, atom, ok, covered := rewriteIsM2MCompare(cmp); ok {
		return text, atom, true, covered
	}
	if text, atom, ok, covered := rewriteServiceAccountCompare(cmp); ok && matchesSingleAtom(text, atom) {
		return text, atom, true, covered
	}
	return "", nil, false, nil
}

// rewriteIsM2MCompare rewrites equality, inequality, and membership predicates
// comparing subject.isM2M exclusively against boolean literals by their truth
// value over subject.isM2M (ADR-0110 R4, R13).
func rewriteIsM2MCompare(cmp policyir.Compare) (text string, atom policyir.Atom, ok bool, coveredRoles []string) {
	var holdsTrue, holdsFalse bool
	switch cmp.Op {
	case policyir.OpEQ, policyir.OpNE:
		b, matched := subjectBoolComparison(cmp.Left, cmp.Right, policyir.SubjectIsM2M)
		if !matched {
			return "", nil, false, nil
		}
		if cmp.Op == policyir.OpEQ {
			holdsTrue = b
			holdsFalse = !b
		} else {
			holdsTrue = !b
			holdsFalse = b
		}
	case policyir.OpIn, policyir.OpNotIn:
		if !isSubjectAttr(cmp.Left, policyir.SubjectIsM2M) {
			return "", nil, false, nil
		}
		hasTrue, hasFalse, matched := boolList(cmp.Right)
		if !matched {
			return "", nil, false, nil
		}
		if cmp.Op == policyir.OpIn {
			holdsTrue, holdsFalse = hasTrue, hasFalse
		} else {
			holdsTrue, holdsFalse = !hasTrue, !hasFalse
		}
	default:
		return "", nil, false, nil
	}

	switch {
	case holdsTrue && holdsFalse:
		return "true", policyir.Const{Value: true}, true, nil
	case !holdsTrue && !holdsFalse:
		return "false", policyir.Const{Value: false}, true, nil
	case holdsTrue:
		return rolesContains + "'" + roleM2M + "'",
			roleAtom(policyir.OpContains, policyir.String{Value: roleM2M}),
			true, []string{roleM2M}
	default:
		return rolesNotContains + "'" + roleM2M + "'",
			roleAtom(policyir.OpNotContains, policyir.String{Value: roleM2M}),
			true, nil
	}
}

// rewriteServiceAccountCompare rewrites equality, inequality, and membership
// predicates comparing subject.serviceAccount against non-empty quoted string
// literals (ADR-0110 R4, R13).
func rewriteServiceAccountCompare(cmp policyir.Compare) (text string, atom policyir.Atom, ok bool, coveredRoles []string) {
	switch cmp.Op {
	case policyir.OpEQ:
		s, matched := subjectStringComparison(cmp.Left, cmp.Right, policyir.SubjectServiceAccount)
		if !matched || s == "" {
			return "", nil, false, nil
		}
		role := rolePrefix + s
		return rolesContains + "'" + role + "'",
			roleAtom(policyir.OpContains, policyir.String{Value: role}),
			true, []string{role}
	case policyir.OpNE:
		s, matched := subjectStringComparison(cmp.Left, cmp.Right, policyir.SubjectServiceAccount)
		if !matched || s == "" {
			return "", nil, false, nil
		}
		role := rolePrefix + s
		return rolesNotContains + "'" + role + "'",
			roleAtom(policyir.OpNotContains, policyir.String{Value: role}),
			true, nil
	case policyir.OpIn, policyir.OpNotIn:
		if !isSubjectAttr(cmp.Left, policyir.SubjectServiceAccount) {
			return "", nil, false, nil
		}
		vals, matched := stringList(cmp.Right)
		if !matched || len(vals) == 0 {
			return "", nil, false, nil
		}
		for _, v := range vals {
			if v == "" {
				return "", nil, false, nil
			}
		}
		if cmp.Op == policyir.OpIn {
			roles := make([]string, len(vals))
			for i, v := range vals {
				roles[i] = rolePrefix + v
			}
			if len(vals) == 1 {
				return rolesContains + "'" + roles[0] + "'",
					roleAtom(policyir.OpContains, policyir.String{Value: roles[0]}),
					true, roles
			}
			return rolesAny + quoteList(vals, rolePrefix),
				roleAtom(policyir.OpContainsAny, stringListOperand(vals, rolePrefix)),
				true, roles
		}
		if len(vals) == 1 {
			role := rolePrefix + vals[0]
			return rolesNotContains + "'" + role + "'",
				roleAtom(policyir.OpNotContains, policyir.String{Value: role}),
				true, nil
		}
		return rolesNotAny + quoteList(vals, rolePrefix),
			roleAtom(policyir.OpNotContainsAny, stringListOperand(vals, rolePrefix)),
			true, nil
	default:
		return "", nil, false, nil
	}
}

// pruneCoveredRoles removes roles already covered by a standalone rewritten
// M2M or service-account predicate in the same disjunction from a standalone
// subject.roles CONTAINS or CONTAINS ANY atom.
func pruneCoveredRoles(sp policyir.AtomSpan, covered map[string]bool) (emittedDisjunct, bool) {
	orig := emittedDisjunct{text: sp.Text, atoms: []policyir.Atom{sp.Atom}}
	cmp, ok := sp.Atom.(policyir.Compare)
	if !ok || !isSubjectAttr(cmp.Left, policyir.SubjectRoles) {
		return orig, true
	}
	switch cmp.Op {
	case policyir.OpContains:
		s, ok := cmp.Right.(policyir.String)
		if ok && covered[s.Value] {
			return emittedDisjunct{}, false
		}
	case policyir.OpContainsAny:
		vals, ok := stringList(cmp.Right)
		if !ok {
			return orig, true
		}
		kept := make([]string, 0, len(vals))
		for _, r := range vals {
			if !covered[r] {
				kept = append(kept, r)
			}
		}
		switch len(kept) {
		case len(vals):
			return orig, true
		case 0:
			return emittedDisjunct{}, false
		case 1:
			return emittedCompare(rolesContains+"'"+kept[0]+"'",
				policyir.OpContains, policyir.SubjectRoles, policyir.String{Value: kept[0]}), true
		default:
			return emittedCompare(rolesAny+quoteList(kept, ""),
				policyir.OpContainsAny, policyir.SubjectRoles, stringListOperand(kept, "")), true
		}
	}
	return orig, true
}

func roleAtom(op policyir.Operator, right policyir.Operand) policyir.Compare {
	return policyir.Compare{
		Op:    op,
		Left:  policyir.Subject{Attr: policyir.SubjectRoles},
		Right: right,
	}
}

func emittedCompare(text string, op policyir.Operator, attr policyir.SubjectAttr, right policyir.Operand) emittedDisjunct {
	return emittedDisjunct{
		text: text,
		atoms: []policyir.Atom{policyir.Compare{
			Op:    op,
			Left:  policyir.Subject{Attr: attr},
			Right: right,
		}},
	}
}

func stringListOperand(values []string, prefix string) policyir.List {
	items := make([]policyir.Literal, len(values))
	for i, v := range values {
		items[i] = policyir.String{Value: prefix + v}
	}
	raw := ""
	if len(values) > 1 {
		// policyir sets List.Raw only for lists of two or more items.
		raw = quoteList(values, prefix)
	}
	return policyir.List{Items: items, Raw: raw}
}

func isSubjectAttr(op policyir.Operand, attr policyir.SubjectAttr) bool {
	s, ok := op.(policyir.Subject)
	return ok && s.Attr == attr
}

func subjectBoolComparison(left, right policyir.Operand, attr policyir.SubjectAttr) (bool, bool) {
	if isSubjectAttr(left, attr) {
		if b, ok := right.(policyir.Bool); ok {
			return b.Value, true
		}
	}
	if isSubjectAttr(right, attr) {
		if b, ok := left.(policyir.Bool); ok {
			return b.Value, true
		}
	}
	return false, false
}

func subjectStringComparison(left, right policyir.Operand, attr policyir.SubjectAttr) (string, bool) {
	if isSubjectAttr(left, attr) {
		if s, ok := right.(policyir.String); ok {
			return s.Value, true
		}
	}
	if isSubjectAttr(right, attr) {
		if s, ok := left.(policyir.String); ok {
			return s.Value, true
		}
	}
	return "", false
}

func boolList(op policyir.Operand) (hasTrue, hasFalse, ok bool) {
	l, isList := op.(policyir.List)
	if !isList {
		return false, false, false
	}
	for _, it := range l.Items {
		b, isBool := it.(policyir.Bool)
		if !isBool {
			return false, false, false
		}
		if b.Value {
			hasTrue = true
		} else {
			hasFalse = true
		}
	}
	return hasTrue, hasFalse, true
}

func stringList(op policyir.Operand) ([]string, bool) {
	l, isList := op.(policyir.List)
	if !isList {
		return nil, false
	}
	out := make([]string, len(l.Items))
	for i, it := range l.Items {
		s, isStr := it.(policyir.String)
		if !isStr {
			return nil, false
		}
		out[i] = s.Value
	}
	return out, true
}

func emittedConjSpans(conj []policyir.AtomSpan) emittedDisjunct {
	parts := make([]string, len(conj))
	atoms := make([]policyir.Atom, len(conj))
	for i, sp := range conj {
		parts[i] = sp.Text
		atoms[i] = sp.Atom
	}
	return emittedDisjunct{text: strings.Join(parts, andSep), atoms: atoms}
}

func matchesSingleAtom(text string, want policyir.Atom) bool {
	c, err := policyir.ParseCondition(text, policyir.PlaceRuleCondition, "")
	return err == nil && len(c.Disjuncts) == 1 && len(c.Disjuncts[0]) == 1 && reflect.DeepEqual(c.Disjuncts[0][0], want)
}

func matchesDisjuncts(text string, items []emittedDisjunct) bool {
	c, err := policyir.ParseCondition(text, policyir.PlaceRuleCondition, "")
	if err != nil || len(c.Disjuncts) != len(items) {
		return false
	}
	for i, item := range items {
		if !reflect.DeepEqual(c.Disjuncts[i], item.atoms) {
			return false
		}
	}
	return true
}

func joinEmittedText(items []emittedDisjunct) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = item.text
	}
	return strings.Join(parts, orSep)
}

// isBarrierText reports whether s can affect ADR-0090 tokenization across
// disjunct boundaries: an odd count of single quotes, brackets or parentheses,
// or any byte that terminates policyir's attribute scanner.
func isBarrierText(s string) bool {
	quotes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			quotes++
			continue
		}
		if !isAttrOrSpace(c) {
			return true
		}
	}
	return quotes%2 != 0
}

func isAttrOrSpace(c byte) bool {
	if c == ' ' || c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
		return true
	}
	switch c {
	case '$', '@', ',', ':', '?', '*', '=', '-', '.', '~', '>', '<', '/', '&', '|', '!':
		return true
	}
	return false
}

// joinUniqueMatchingAST joins items with " OR ", omitting duplicate disjuncts
// (matching both text and parsed atoms) in O(L) time while requiring the joined
// result to re-parse under ADR-0090 to the exact expected atoms. Disjuncts for
// which [isBarrierText] returns true are barrier disjuncts because moving or
// removing them can change how neighboring disjuncts tokenize.
//
// It tries, in order:
//  1. first-occurrence deduplication;
//  2. last-occurrence deduplication after deduplicating non-barriers first
//     (preserves canonical first-occurrence order of non-barriers such as
//     serviceAccount/roles pairs while keeping trailing barrier terms);
//  3. lexical-context selection with first-occurrence barriers (picks each
//     non-barrier's first occurrence shielded from any following ']');
//  4. lexical-context selection with last-occurrence barriers;
//  5. deduplicating only non-barrier terms while keeping barrier terms in
//     place (deterministic and idempotent when barrier duplicates protect
//     multiple closing brackets);
//  6. the full un-deduplicated slice.
func joinUniqueMatchingAST(items []emittedDisjunct) (string, bool) {
	nb := dedupNonBarriersFirst(items)
	for _, candidate := range [][]emittedDisjunct{
		dedupFirst(items),
		dedupLast(nb),
		dedupLexicalSafe(items, false),
		dedupLexicalSafe(items, true),
		nb,
		items,
	} {
		text := joinEmittedText(candidate)
		if matchesDisjuncts(text, candidate) {
			return text, true
		}
	}
	return "", false
}

func dedupFirst(items []emittedDisjunct) []emittedDisjunct {
	seen := make(map[string][][]policyir.Atom, len(items))
	kept := make([]emittedDisjunct, 0, len(items))
	for _, item := range items {
		if containsAtoms(seen[item.text], item.atoms) {
			continue
		}
		seen[item.text] = append(seen[item.text], item.atoms)
		kept = append(kept, item)
	}
	return kept
}

func dedupLast(items []emittedDisjunct) []emittedDisjunct {
	seen := make(map[string][][]policyir.Atom, len(items))
	keep := make([]bool, len(items))
	count := 0
	for i := len(items) - 1; i >= 0; i-- {
		item := items[i]
		if containsAtoms(seen[item.text], item.atoms) {
			continue
		}
		seen[item.text] = append(seen[item.text], item.atoms)
		keep[i] = true
		count++
	}
	kept := make([]emittedDisjunct, 0, count)
	for i, item := range items {
		if keep[i] {
			kept = append(kept, item)
		}
	}
	return kept
}

// dedupLexicalSafe keeps one occurrence of each barrier disjunct (first when
// keepLastBarriers is false, last when true) and picks, for each non-barrier
// disjunct, its first occurrence shielded from any following ']' by an
// intervening byte that terminates policyir's attribute scanner in the
// retained barrier layout.
func dedupLexicalSafe(items []emittedDisjunct, keepLastBarriers bool) []emittedDisjunct {
	keep := make([]bool, len(items))
	seenBarriers := make(map[string][][]policyir.Atom)
	if !keepLastBarriers {
		for i, item := range items {
			if !isBarrierText(item.text) {
				continue
			}
			if containsAtoms(seenBarriers[item.text], item.atoms) {
				continue
			}
			seenBarriers[item.text] = append(seenBarriers[item.text], item.atoms)
			keep[i] = true
		}
	} else {
		for i := len(items) - 1; i >= 0; i-- {
			item := items[i]
			if !isBarrierText(item.text) {
				continue
			}
			if containsAtoms(seenBarriers[item.text], item.atoms) {
				continue
			}
			seenBarriers[item.text] = append(seenBarriers[item.text], item.atoms)
			keep[i] = true
		}
	}

	safeAt := make([]bool, len(items))
	exposedBracket := false
	for i := len(items) - 1; i >= 0; i-- {
		if !isBarrierText(items[i].text) {
			safeAt[i] = !exposedBracket
			continue
		}
		if !keep[i] {
			continue
		}
		s := items[i].text
		for j := len(s) - 1; j >= 0; j-- {
			c := s[j]
			if c == ']' {
				exposedBracket = true
			} else if !isAttrOrSpace(c) && c != '\'' && c != '(' && c != ')' && c != '[' {
				// Single quotes, parens, and '[' trigger quote/paren/bracket masking so
				// isBarrierText treats them as barriers, but none of them stops
				// policyir's attribute scanner from reaching a later ']'.
				exposedBracket = false
			}
		}
	}

	type group struct {
		atoms     []policyir.Atom
		firstIdx  int
		firstSafe int
	}
	groups := make(map[string][]*group)
	var allGroups []*group
	for i, item := range items {
		if isBarrierText(item.text) {
			continue
		}
		var g *group
		for _, cand := range groups[item.text] {
			if reflect.DeepEqual(cand.atoms, item.atoms) {
				g = cand
				break
			}
		}
		if g == nil {
			g = &group{atoms: item.atoms, firstIdx: i, firstSafe: -1}
			groups[item.text] = append(groups[item.text], g)
			allGroups = append(allGroups, g)
		}
		if safeAt[i] && g.firstSafe < 0 {
			g.firstSafe = i
		}
	}
	for _, g := range allGroups {
		if g.firstSafe >= 0 {
			keep[g.firstSafe] = true
		} else {
			keep[g.firstIdx] = true
		}
	}

	kept := make([]emittedDisjunct, 0, len(items))
	for i, item := range items {
		if keep[i] {
			kept = append(kept, item)
		}
	}
	return kept
}

func dedupNonBarriersFirst(items []emittedDisjunct) []emittedDisjunct {
	seen := make(map[string][][]policyir.Atom, len(items))
	kept := make([]emittedDisjunct, 0, len(items))
	for _, item := range items {
		if isBarrierText(item.text) {
			kept = append(kept, item)
			continue
		}
		if containsAtoms(seen[item.text], item.atoms) {
			continue
		}
		seen[item.text] = append(seen[item.text], item.atoms)
		kept = append(kept, item)
	}
	return kept
}

func containsAtoms(groups [][]policyir.Atom, target []policyir.Atom) bool {
	for _, g := range groups {
		if reflect.DeepEqual(g, target) {
			return true
		}
	}
	return false
}

func quoteList(values []string, prefix string) string {
	var b strings.Builder
	for i, v := range values {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("'" + prefix + v + "'")
	}
	return b.String()
}
