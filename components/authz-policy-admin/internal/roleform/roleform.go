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

// Package roleform rewrites the conditions on the subject in a target or a
// condition of a policy set: [ToStored] gives the form authz-policy-admin
// stores, and [ToRoleForm] gives the role form that v3 clients read.
//
// Both functions work on the text of an expression and do not parse its
// grammar. They split it into terms at each " OR " where the text before it
// holds as many "(" as ")", also where the " OR " stands inside a quoted
// value, and compare each term with fixed forms character for character. A
// term of no known form is kept as it is. ToRoleForm then splits its result
// at " OR " and " AND " once more, outside quoted values and square brackets
// this time, for the rewrite of ADR-0110 R13.
package roleform

import (
	"regexp"
	"strings"
)

const (
	orSep  = " OR "
	andSep = " AND "

	isM2M          = "subject.isM2M"
	serviceAccount = "subject.serviceAccount"
	rolesContains  = "subject.roles CONTAINS "
	rolesAny       = "subject.roles CONTAINS ANY "
	roleM2M        = "ROLE_M2M"
	rolePrefix     = "ROLE_"

	// whitespace matches one whitespace character of ADR-0110: space, tab,
	// line feed, vertical tab, form feed, or carriage return.
	whitespace = `[ \t\n\v\f\r]`
	// quoted matches one quoted value: "'", any characters other than "'",
	// and "'".
	quoted = `'[^']*'`
)

var (
	rolesAnyForm = regexp.MustCompile(`^subject\.roles CONTAINS ANY (` + list(whitespace) + `)$`)
	rolesOneForm = regexp.MustCompile(`^subject\.roles CONTAINS '([^']*)'$`)
	accountForm  = regexp.MustCompile(`^subject\.serviceAccount` + whitespace + `+(?:EQUALS` + whitespace +
		`+'([^']+)'|IN` + whitespace + `+(` + list(whitespace) + `))$`)
	negatedOneForm = regexp.MustCompile(`^(?:subject\.serviceAccount (?:NOT EQUALS|!=) '([^']*)'|` +
		`'([^']*)' (?:NOT EQUALS|!=) subject\.serviceAccount)$`)
	negatedListForm = regexp.MustCompile(`^subject\.serviceAccount NOT IN (` + list(" ") + `)$`)
	accountRole     = regexp.MustCompile(`^ROLE_[a-z0-9_-]+$`)
	quotedContent   = regexp.MustCompile(`'([^']*)'`)
)

// list returns a pattern for one or more quoted values separated by commas,
// with any number of the characters that sep matches around each comma.
func list(sep string) string {
	return quoted + `(?:` + sep + `*,` + sep + `*` + quoted + `)*`
}

// values returns the contents of the quoted values of a list that a pattern
// from [list] matched.
func values(list string) []string {
	var out []string
	for _, m := range quotedContent.FindAllStringSubmatch(list, -1) {
		out = append(out, m[1])
	}
	return out
}

// ToStored returns expr in the form authz-policy-admin stores, where the role
// ROLE_M2M becomes the condition subject.isM2M and the role of a service
// account becomes the condition on that service account, followed by the role.
//
// expr is split into terms (see the package comment), and blanks, the
// characters up to U+0020, are removed from both ends of each term; an empty
// term is left out. Each term then gives one or more terms:
//
//   - subject.roles CONTAINS 'ROLE_M2M' gives subject.isM2M;
//   - subject.roles CONTAINS 'ROLE_<x>', where ROLE_<x> is a service account
//     role, gives subject.serviceAccount EQUALS '<x>' and the term itself;
//   - subject.roles CONTAINS ANY with a list of quoted values gives, in this
//     order: subject.isM2M if a value is ROLE_M2M; for one service account
//     role, the EQUALS and CONTAINS pair of the previous item; for two or
//     more, counted with their repeats, subject.serviceAccount IN with their
//     names and subject.roles CONTAINS ANY with those roles, both in list
//     order; and, if other values remain, subject.roles CONTAINS ANY with
//     them. A list with neither ROLE_M2M nor a service account role is kept
//     as it is.
//
// A service account role is ROLE_ followed by one or more characters from
// a-z, 0-9, "_", and "-". The words of a form stand one space apart; around
// each comma of a list stand space, tab, line feed, vertical tab, form feed,
// and carriage return characters, or none. A list that ToStored writes joins
// the quoted values with "," and no spaces.
//
// The terms are joined with " OR ", and a term equal to an earlier one is
// left out. Because the split does not skip a quoted value or the operators
// GREATER THAN OR EQUAL TO and LESS THAN OR EQUAL TO, the result has the
// meaning of expr only where no " OR " stands inside one of them:
// "x == 'a OR b' OR y == 'c OR b'" gives "x == 'a OR b' OR y == 'c".
//
// ToStored(ToStored(expr)) equals ToStored(expr) unless a term ends in " OR"
// after its blanks are removed: joined to the next term, that " OR" makes a
// split the first call did not make, and a piece of that split can match a
// form: "subject.roles CONTAINS 'ROLE_M2M' OR\t OR b" gives
// "subject.roles CONTAINS 'ROLE_M2M' OR OR b", and that gives
// "subject.isM2M OR OR b".
func ToStored(expr string) string {
	var out []string
	for _, term := range splitTerms(expr) {
		out = append(out, storedTerms(term)...)
	}
	return joinTerms(out)
}

// storedTerms returns the terms that ToStored writes for one trimmed term.
func storedTerms(term string) []string {
	if m := rolesAnyForm.FindStringSubmatch(term); m != nil {
		return storedRoles(term, values(m[1]))
	}
	if m := rolesOneForm.FindStringSubmatch(term); m != nil {
		switch role := m[1]; {
		case role == roleM2M:
			return []string{isM2M}
		case accountRole.MatchString(role):
			return serviceAccountPair(role[len(rolePrefix):])
		}
	}
	return []string{term}
}

// storedRoles returns the terms that ToStored writes for term, a
// subject.roles CONTAINS ANY term with values.
func storedRoles(term string, values []string) []string {
	var m2m bool
	var accounts, others []string
	for _, v := range values {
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
		return []string{term}
	}
	var out []string
	if m2m {
		out = append(out, isM2M)
	}
	switch len(accounts) {
	case 0:
	case 1:
		out = append(out, serviceAccountPair(accounts[0])...)
	default:
		out = append(out,
			serviceAccount+" IN "+quoteList(accounts, ""),
			rolesAny+quoteList(accounts, rolePrefix))
	}
	if len(others) > 0 {
		out = append(out, rolesAny+quoteList(others, ""))
	}
	return out
}

func serviceAccountPair(name string) []string {
	return []string{
		serviceAccount + " EQUALS '" + name + "'",
		rolesContains + "'" + rolePrefix + name + "'",
	}
}

// ToRoleForm returns the text that GET /access/v3/config/policySets and
// GET /access/v1/config/export/all/active serve for the stored expression
// expr: the steps of ADR-0110 R4, then the rewrite of ADR-0110 R13.
//
// The result is empty when every term of expr is blank.
func ToRoleForm(expr string) string {
	terms := splitTerms(expr)
	var hasM2M bool
	named := make(map[string]bool)
	for _, term := range terms {
		if term == isM2M {
			hasM2M = true
		}
		if _, names, ok := accountTerm(term); ok {
			for _, n := range names {
				named[n] = true
			}
		}
	}
	removed := func(role string) bool {
		if hasM2M && role == roleM2M {
			return true
		}
		name, ok := strings.CutPrefix(role, rolePrefix)
		return ok && named[name]
	}

	out := make([]string, 0, len(terms))
	for _, term := range terms {
		if t, ok := roleTerm(term, removed); ok {
			out = append(out, t)
		}
	}
	return rewriteNegations(joinTerms(out))
}

// roleTerm applies steps 3 and 4 of ADR-0110 R4 to one trimmed term, and
// reports false where the term is left out.
func roleTerm(term string, removed func(role string) bool) (string, bool) {
	if term == isM2M {
		return rolesContains + "'" + roleM2M + "'", true
	}
	if equals, names, ok := accountTerm(term); ok {
		if equals {
			return rolesContains + "'" + rolePrefix + names[0] + "'", true
		}
		return rolesAny + quoteList(names, rolePrefix), true
	}
	if m := rolesAnyForm.FindStringSubmatch(term); m != nil {
		return remainingRoles(term, values(m[1]), removed)
	}
	if m := rolesOneForm.FindStringSubmatch(term); m != nil && removed(m[1]) {
		return "", false
	}
	return term, true
}

// remainingRoles applies step 3 of ADR-0110 R4 to term, a subject.roles
// CONTAINS ANY term with roles, and reports false where no role remains.
func remainingRoles(term string, roles []string, removed func(role string) bool) (string, bool) {
	kept := make([]string, 0, len(roles))
	for _, r := range roles {
		if !removed(r) {
			kept = append(kept, r)
		}
	}
	switch len(kept) {
	case len(roles):
		return term, true
	case 0:
		return "", false
	case 1:
		return rolesContains + "'" + kept[0] + "'", true
	default:
		return rolesAny + quoteList(kept, ""), true
	}
}

// accountTerm reports whether term names service accounts under step 2 of
// ADR-0110 R4, and returns the names and whether the operator is EQUALS
// rather than IN.
func accountTerm(term string) (equals bool, names []string, ok bool) {
	m := accountForm.FindStringSubmatch(term)
	switch {
	case m == nil:
		return false, nil, false
	case m[1] != "":
		return true, []string{m[1]}, true
	default:
		return false, values(m[2]), true
	}
}

// rewriteNegations applies ADR-0110 R13 to text.
func rewriteNegations(text string) string {
	var b strings.Builder
	start, depth, inQuote := 0, 0, false
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case inQuote:
			inQuote = c != '\''
		case c == '\'' && depth == 0 && (i == 0 || strings.IndexByte(" ,(", text[i-1]) >= 0):
			inQuote = true
		case c == '[':
			depth++
		case c == ']':
			depth = max(depth-1, 0)
		case depth == 0 && (strings.HasPrefix(text[i:], orSep) || strings.HasPrefix(text[i:], andSep)):
			sep := orSep
			if text[i+1] == 'A' {
				sep = andSep
			}
			b.WriteString(rewriteCondition(text[start:i]))
			b.WriteString(sep)
			i += len(sep)
			start = i
			continue
		}
		i++
	}
	b.WriteString(rewriteCondition(text[start:]))
	return b.String()
}

// rewriteCondition rewrites one condition of ADR-0110 R13 and keeps the blanks
// at its ends.
func rewriteCondition(cond string) string {
	core := trimBlanks(cond)
	repl, ok := negatedRoles(core)
	if !ok {
		return cond
	}
	lead := len(cond) - len(strings.TrimLeftFunc(cond, func(r rune) bool { return r <= ' ' }))
	return cond[:lead] + repl + cond[lead+len(core):]
}

// negatedRoles returns the role form of core, a condition without blanks at
// its ends, where core negates service accounts in one of the forms of
// ADR-0110 R13.
func negatedRoles(core string) (string, bool) {
	if m := negatedOneForm.FindStringSubmatch(core); m != nil {
		return "subject.roles NOT CONTAINS '" + rolePrefix + m[1] + m[2] + "'", true
	}
	if m := negatedListForm.FindStringSubmatch(core); m != nil {
		return "subject.roles NOT CONTAINS ANY " + quoteList(values(m[1]), rolePrefix), true
	}
	return "", false
}

// splitTerms splits expr at each " OR " where the text before it holds as many
// "(" as ")", and returns the terms without the blanks at their ends, leaving
// out empty ones. A match begins after the end of the previous one.
func splitTerms(expr string) []string {
	var terms []string
	add := func(t string) {
		if t = trimBlanks(t); t != "" {
			terms = append(terms, t)
		}
	}
	start, depth := 0, 0
	for i := 0; i < len(expr); {
		switch {
		case expr[i] == '(':
			depth++
		case expr[i] == ')':
			depth--
		case strings.HasPrefix(expr[i:], orSep):
			if depth == 0 {
				add(expr[start:i])
				start = i + len(orSep)
			}
			i += len(orSep)
			continue
		}
		i++
	}
	add(expr[start:])
	return terms
}

// joinTerms joins terms with " OR ", leaving out a term equal to an earlier
// one.
func joinTerms(terms []string) string {
	seen := make(map[string]bool, len(terms))
	kept := make([]string, 0, len(terms))
	for _, t := range terms {
		if !seen[t] {
			seen[t] = true
			kept = append(kept, t)
		}
	}
	return strings.Join(kept, orSep)
}

// quoteList returns values, each with prefix and in quotes, joined by ",".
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

// trimBlanks removes the characters up to U+0020 from both ends of s.
func trimBlanks(s string) string {
	start, end := 0, len(s)
	for start < end && s[start] <= ' ' {
		start++
	}
	for end > start && s[end-1] <= ' ' {
		end--
	}
	return s[start:end]
}
