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

package model

import (
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"authz-agent/components/authz-policy-admin/internal/roleform"
)

const (
	typeSimplified      = "SIMPLIFIED"
	statusActive        = "ACTIVE"
	denyUnlessPermit    = "DENY_UNLESS_PERMIT"
	effectAllow         = "ALLOW"
	ruleTypeFrontend    = "APPLICABLE_FOR_FRONTEND"
	ruleTypeDefault     = "DEFAULT"
	all                 = "ALL"
	roleM2M             = "ROLE_M2M"
	targetTrue          = "true"
	resourceTypeTarget  = "resourceType == '"
	operationTarget     = "operation == '"
	isM2MTerm           = "subject.isM2M"
	rolesAnyTerm        = "subject.roles CONTAINS ANY "
	serviceAccountsTerm = "subject.serviceAccount IN "
)

// Build builds the policy sets of domain from records, which [ReadPolicies]
// read without an error. It returns the sets in the order records create
// them, or the [DuplicateElement] errors of IDs that two built sets, two
// built policies, or two built rules share, never both.
//
// Records with the same component and resourceType, as sent, share one set,
// whose target is true for the resourceType ALL and resourceType == 'T'
// otherwise, with T trimmed. A record joins the last policy of its set whose
// target is operation == 'O' for its operation O as sent, and otherwise
// creates a policy whose target is true for the operation ALL and
// operation == 'O' with O trimmed otherwise. So ALL never joins a policy with
// the target true, and a record whose operation has blanks at its ends never
// joins an existing policy: its lookup target keeps the blanks, and a built
// target never has them.
// Each record gives the policy one ALLOW rule: its target names the subject
// in the form [roleform.ToStored] gives, its condition is the trimmed
// condition when non-nil (preserving an explicit empty string) and true when
// absent, its name is reason, and its type is APPLICABLE_FOR_FRONTEND when
// applicableForFrontend is true and DEFAULT otherwise. Trimming removes the
// characters up to U+0020 from both ends, and ROLE_M2M among the trimmed roles
// stands for allowM2MAccess.
//
// The ID of a set or a policy is derived from the record that creates it, and
// the ID of a rule is the record's id, or derived when the record has none.
// Deriving takes the SHA-256 of the UTF-8 text roles + operation +
// resourceType + condition + rsqlPredicate + serviceAccounts + allowM2MAccess
// + domain, where a list is written [a, b], an absent value null, and
// allowM2MAccess true or false, false when it is absent, each value as sent
// except condition, which is trimmed; the set ID is bytes 0 to 15 of the hash, the policy ID bytes 1 to
// 16, and the rule ID bytes 2 to 17, each written as a UUID with its version
// bits as they are. A record without an id is skipped when the set, policy, and
// rule IDs derived for it equal those of an earlier record that was not
// skipped; a record with an id is never skipped.
func Build(domain string, records []Record) ([]PolicySet, []Error) {
	origIdx := make([]int, len(records))
	for i := range origIdx {
		origIdx[i] = i
	}
	return buildDomain(domain, records, origIdx, "records", false, map[string]int{}, map[string]int{}, map[string]int{})
}

// BuildAllDomains builds the policy sets for each domain present in records,
// returning sets grouped by domain, the domains in first-seen order, and any
// intra-domain or cross-domain [DuplicateElement] errors citing original
// domainPolicies[<i>] indices. Unlike [Build], built sets are still returned
// alongside dupErrs so the store can evaluate ADR-0112 R17 removal-only
// eligibility before refusing duplicates.
func BuildAllDomains(records []DomainRecord) (byDomain map[string][]PolicySet, domains []string, dupErrs []Error) {
	if len(records) == 0 {
		return nil, nil, nil
	}
	groupedRecs := map[string][]Record{}
	groupedIdx := map[string][]int{}
	for i := range records {
		d := records[i].Domain
		if _, seen := groupedRecs[d]; !seen {
			domains = append(domains, d)
		}
		groupedRecs[d] = append(groupedRecs[d], records[i].Record)
		groupedIdx[d] = append(groupedIdx[d], i)
	}
	byDomain = make(map[string][]PolicySet, len(domains))
	firstSet, firstPolicy, firstRule := map[string]int{}, map[string]int{}, map[string]int{}
	for _, d := range domains {
		sets, errs := buildDomain(d, groupedRecs[d], groupedIdx[d], "domainPolicies", true, firstSet, firstPolicy, firstRule)
		byDomain[d] = sets
		dupErrs = append(dupErrs, errs...)
	}
	return byDomain, domains, dupErrs
}

func buildDomain(domain string, records []Record, origIdx []int, label string, keepOnDup bool,
	firstSet, firstPolicy, firstRule map[string]int) ([]PolicySet, []Error) {
	var sets []*PolicySet
	setOf := map[[2]string]*PolicySet{}
	// lastPolicy maps a set and a target to the index of the last policy of
	// the set with that target.
	lastPolicy := map[*PolicySet]map[string]int{}
	seen := map[[3]string]bool{}
	var errs []Error
	claim := func(first map[string]int, id string, recIdx int, what string) {
		if f, ok := first[id]; ok {
			var text string
			if label == "records" {
				text = fmt.Sprintf("records %d and %d build two %s with this id", f, recIdx, what)
			} else {
				text = fmt.Sprintf("%s[%d] and %s[%d] build two %s with this id", label, f, label, recIdx, what)
			}
			errs = append(errs, Error{Code: DuplicateElement, Element: id, Record: recIdx, Text: text})
			return
		}
		first[id] = recIdx
	}
	for i := range records {
		recIdx := origIdx[i]
		r := &records[i]
		setID, policyID, ruleID := derive(domain, r)
		if r.ID != nil {
			ruleID = *r.ID
		}
		triple := [3]string{setID, policyID, ruleID}
		if r.ID == nil && seen[triple] {
			continue
		}
		seen[triple] = true

		var comp string
		var compPtr *string
		if r.Component != nil {
			comp = *r.Component
			c := comp
			compPtr = &c
		}
		key := [2]string{comp, r.ResourceType}
		set := setOf[key]
		if set == nil {
			setName := domain + "_" + r.ResourceType + "_PolicySet"
			if r.Component != nil {
				setName = domain + "_" + comp + "_" + r.ResourceType + "_PolicySet"
			}
			var domPtr *string
			if domain != "" {
				d := domain
				domPtr = &d
			}
			set = &PolicySet{
				PolicySetID:        setID,
				Name:               setName,
				Type:               typeSimplified,
				Domain:             domPtr,
				Component:          compPtr,
				Status:             statusActive,
				Target:             target(resourceTypeTarget, r.ResourceType),
				CombiningAlgorithm: denyUnlessPermit,
			}
			setOf[key] = set
			sets = append(sets, set)
			lastPolicy[set] = map[string]int{}
			claim(firstSet, setID, recIdx, "policy sets")
		}
		p, found := lastPolicy[set][operationTarget+r.Operation+"'"]
		if !found {
			t := target(operationTarget, r.Operation)
			policyName := domain + "_" + r.ResourceType + "_" + r.Operation + "_Policy"
			if r.Component != nil {
				policyName = domain + "_" + comp + "_" + r.ResourceType + "_" + r.Operation + "_Policy"
			}
			set.Policies = append(set.Policies, Policy{
				PolicyID:           policyID,
				Name:               policyName,
				Target:             t,
				CombiningAlgorithm: denyUnlessPermit,
			})
			p = len(set.Policies) - 1
			lastPolicy[set][*t] = p
			claim(firstPolicy, policyID, recIdx, "policies")
		}
		rule := rule(r)
		rule.RuleID = ruleID
		set.Policies[p].Rules = append(set.Policies[p].Rules, rule)
		claim(firstRule, ruleID, recIdx, "rules")
	}
	if errs != nil && !keepOnDup {
		return nil, errs
	}
	out := make([]PolicySet, len(sets))
	for i, s := range sets {
		out[i] = *s
	}
	return out, errs
}

// derive returns the set, policy, and rule IDs derived for r, as the doc
// comment of [Build] describes.
func derive(domain string, r *Record) (set, policy, rule string) {
	var b strings.Builder
	b.WriteString(listText(r.Roles))
	b.WriteString(r.Operation)
	b.WriteString(r.ResourceType)
	if r.Condition != nil {
		b.WriteString(trimBlanks(*r.Condition))
	} else {
		b.WriteString("null")
	}
	b.WriteString(valueText(r.RSQLPredicate))
	b.WriteString(listText(r.ServiceAccounts))
	b.WriteString(strconv.FormatBool(r.AllowM2MAccess != nil && *r.AllowM2MAccess))
	b.WriteString(domain)
	sum := sha256.Sum256([]byte(b.String()))
	return uuid(sum[0:16]), uuid(sum[1:17]), uuid(sum[2:18])
}

// listText writes list as the derivation text does: [a, b], or null for an
// absent list.
func listText(list []string) string {
	if list == nil {
		return "null"
	}
	return "[" + strings.Join(list, ", ") + "]"
}

// valueText writes s as the derivation text does: the value, or null when it
// is absent.
func valueText(s *string) string {
	if s == nil {
		return "null"
	}
	return *s
}

func uuid(b []byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// target returns the target of a set or a policy for value: true for ALL as
// sent, and prefix followed by the trimmed value and "'" otherwise.
func target(prefix, value string) *string {
	t := targetTrue
	if value != all {
		t = prefix + trimBlanks(value) + "'"
	}
	return &t
}

// rule returns the rule that r gives, without its ID.
func rule(r *Record) Rule {
	m2m := r.AllowM2MAccess != nil && *r.AllowM2MAccess
	roleCount := 0
	for _, v := range r.Roles {
		if trimBlanks(v) == roleM2M {
			m2m = true
		} else {
			roleCount++
		}
	}
	var sb strings.Builder
	var headSpaces [3]int
	nHeadSpaces := 0
	hasTerm := false
	if m2m {
		sb.WriteString(isM2MTerm)
		hasTerm = true
	}
	if roleCount > 0 {
		if hasTerm {
			headSpaces[nHeadSpaces] = sb.Len()
			nHeadSpaces++
			sb.WriteString(" OR ")
		}
		sb.WriteString(rolesAnyTerm)
		headSpaces[nHeadSpaces] = sb.Len() - len(" CONTAINS ANY ")
		nHeadSpaces++
		sb.WriteByte('\'')
		wroteRole := false
		for _, v := range r.Roles {
			tv := trimBlanks(v)
			if tv == roleM2M {
				continue
			}
			if wroteRole {
				sb.WriteString("','")
			}
			sb.WriteString(tv)
			wroteRole = true
		}
		sb.WriteByte('\'')
		hasTerm = true
	}
	if len(r.ServiceAccounts) > 0 {
		if hasTerm {
			if nHeadSpaces == 0 {
				headSpaces[nHeadSpaces] = sb.Len()
				nHeadSpaces++
			}
			sb.WriteString(" OR ")
		}
		sb.WriteString(serviceAccountsTerm)
		headSpaces[nHeadSpaces] = sb.Len() - len(" IN ")
		nHeadSpaces++
		sb.WriteByte('\'')
		for i, v := range r.ServiceAccounts {
			if i > 0 {
				sb.WriteString("','")
			}
			sb.WriteString(trimBlanks(v))
		}
		sb.WriteByte('\'')
		hasTerm = true
	}
	t := targetTrue
	if hasTerm {
		rawTarget := sb.String()
		if utf8.RuneCountInString(rawTarget) <= MaxExprCharsForSizing {
			t = roleform.ToStored(rawTarget)
		} else {
			t = buildOversizedStoredTarget(rawTarget, headSpaces[:nHeadSpaces], m2m, r.Roles, r.ServiceAccounts)
		}
	}
	condition := targetTrue
	if r.Condition != nil {
		condition = trimBlanks(*r.Condition)
	}
	ruleType := ruleTypeDefault
	if r.ApplicableForFrontend != nil && *r.ApplicableForFrontend {
		ruleType = ruleTypeFrontend
	}
	var mongo *string
	if r.Predicates != nil {
		mongo = &r.Predicates.MongoDBPredicate
	}
	return Rule{
		Name:             r.Reason,
		RuleType:         ruleType,
		Target:           &t,
		Condition:        &condition,
		Effect:           effectAllow,
		RSQLPredicate:    r.RSQLPredicate,
		MongoDBPredicate: mongo,
	}
}

// trimBlanks removes the characters up to U+0020 from both ends of s.
func trimBlanks(s string) string {
	return strings.TrimFunc(s, func(c rune) bool { return c <= ' ' })
}

// buildOversizedStoredTarget produces the exact [roleform.ToStored] stored
// form for an oversized simplified rule target in O(L) time and linear memory
// without invoking the full ADR-0090 parser (whose scanner tables would expand
// an oversized upload by ~24x). HTTP [ReadPolicies] forbids single quotes in
// roles and service accounts; any single quote or exposed ']' that would make
// ADR-0090 parsing fail returns rawTarget unchanged.
func buildOversizedStoredTarget(rawTarget string, rawHeadSpaces []int, m2m bool, rawRoles, rawSAs []string) string {
	if hasSwallowedBracketAt(rawTarget, rawHeadSpaces) {
		return rawTarget
	}
	var accounts, others []string
	for _, v := range rawRoles {
		tv := trimBlanks(v)
		if tv == roleM2M {
			m2m = true
			continue
		}
		if strings.IndexByte(tv, '\'') >= 0 {
			return rawTarget
		}
		if acc, ok := serviceAccountRoleName(tv); ok {
			accounts = append(accounts, acc)
		} else {
			others = append(others, tv)
		}
	}
	if len(accounts) == 0 {
		return rawTarget
	}
	var trimmedSAs []string
	if len(rawSAs) > 0 {
		trimmedSAs = make([]string, len(rawSAs))
		for i, v := range rawSAs {
			tv := trimBlanks(v)
			if strings.IndexByte(tv, '\'') >= 0 {
				return rawTarget
			}
			trimmedSAs[i] = tv
		}
	}

	type disjunct struct {
		text       string
		spaceAfter int // offset of the space immediately following the attribute name, or -1 if none
	}
	var parts []disjunct
	addPart := func(text string, spaceAfter int) {
		for _, p := range parts {
			if p.text == text {
				return
			}
		}
		parts = append(parts, disjunct{text: text, spaceAfter: spaceAfter})
	}
	if m2m {
		addPart(isM2MTerm, -1)
	}
	if len(accounts) == 1 {
		addPart("subject.serviceAccount EQUALS '"+accounts[0]+"'", len("subject.serviceAccount"))
		addPart("subject.roles CONTAINS 'ROLE_"+accounts[0]+"'", len("subject.roles"))
	} else {
		var saBuf, roleBuf strings.Builder
		saBuf.WriteString(serviceAccountsTerm)
		saBuf.WriteByte('\'')
		roleBuf.WriteString(rolesAnyTerm)
		roleBuf.WriteByte('\'')
		for i, a := range accounts {
			if i > 0 {
				saBuf.WriteString("','")
				roleBuf.WriteString("','")
			}
			saBuf.WriteString(a)
			roleBuf.WriteString("ROLE_")
			roleBuf.WriteString(a)
		}
		saBuf.WriteByte('\'')
		roleBuf.WriteByte('\'')
		addPart(saBuf.String(), len("subject.serviceAccount"))
		addPart(roleBuf.String(), len("subject.roles"))
	}
	if len(others) > 0 {
		var b strings.Builder
		b.WriteString(rolesAnyTerm)
		b.WriteByte('\'')
		for i, o := range others {
			if i > 0 {
				b.WriteString("','")
			}
			b.WriteString(o)
		}
		b.WriteByte('\'')
		addPart(b.String(), len("subject.roles"))
	}
	if len(trimmedSAs) > 0 {
		var b strings.Builder
		b.WriteString(serviceAccountsTerm)
		b.WriteByte('\'')
		for i, sa := range trimmedSAs {
			if i > 0 {
				b.WriteString("','")
			}
			b.WriteString(sa)
		}
		b.WriteByte('\'')
		addPart(b.String(), len("subject.serviceAccount"))
	}

	var out strings.Builder
	var candSpaces [6]int
	nCandSpaces := 0
	for i, p := range parts {
		if i > 0 {
			out.WriteString(" OR ")
		}
		base := out.Len()
		out.WriteString(p.text)
		if p.spaceAfter >= 0 {
			candSpaces[nCandSpaces] = base + p.spaceAfter
			nCandSpaces++
		} else if i+1 < len(parts) {
			// subject.isM2M followed by " OR ..."
			candSpaces[nCandSpaces] = out.Len()
			nCandSpaces++
		}
	}
	cand := out.String()
	if hasSwallowedBracketAt(cand, candSpaces[:nCandSpaces]) {
		return rawTarget
	}
	return cand
}

func serviceAccountRoleName(role string) (string, bool) {
	const prefix = "ROLE_"
	if !strings.HasPrefix(role, prefix) || len(role) <= len(prefix) {
		return "", false
	}
	for i := len(prefix); i < len(role); i++ {
		c := role[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return "", false
		}
	}
	return role[len(prefix):], true
}

// hasSwallowedBracketAt mirrors policyir.attrScanner.tokenLen on each space
// position following a disjunct-head attribute token: if scanning forward over
// isLegacyAttrChar(c) || c == ' ' reaches ']', ADR-0090 lexing swallows the
// expression through ']' and ParseConditionSpans fails.
func hasSwallowedBracketAt(s string, spacePositions []int) bool {
	for _, pos := range spacePositions {
		j := pos
		for j < len(s) && (isLegacyAttrChar(s[j]) || s[j] == ' ') {
			j++
		}
		if j < len(s) && s[j] == ']' {
			return true
		}
	}
	return false
}

// isLegacyAttrChar matches internal/policyir/token.go:isAttrChar.
func isLegacyAttrChar(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
		return true
	}
	switch c {
	case '$', '@', ',', ':', '?', '*', '(', '=', ')', '-', '.', '~', '>', '<', '/', '&', '|', '!', '\'':
		return true
	}
	return false
}
