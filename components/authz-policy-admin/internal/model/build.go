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
// condition, or true when that is empty or absent, its name is reason, and its
// type is APPLICABLE_FOR_FRONTEND when applicableForFrontend is true and
// DEFAULT otherwise. Trimming removes the characters up to U+0020 from both
// ends, and ROLE_M2M among the trimmed roles stands for allowM2MAccess.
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
	var sets []*PolicySet
	setOf := map[[2]string]*PolicySet{}
	// lastPolicy maps a set and a target to the index of the last policy of
	// the set with that target.
	lastPolicy := map[*PolicySet]map[string]int{}
	seen := map[[3]string]bool{}
	var errs []Error
	firstSet, firstPolicy, firstRule := map[string]int{}, map[string]int{}, map[string]int{}
	claim := func(first map[string]int, id string, record int, what string) {
		if f, ok := first[id]; ok {
			errs = append(errs, Error{Code: DuplicateElement, Element: id, Record: record,
				Text: fmt.Sprintf("records %d and %d build two %s with this id", f, record, what)})
			return
		}
		first[id] = record
	}
	for i := range records {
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
			set = &PolicySet{
				PolicySetID:        setID,
				Name:               setName,
				Type:               typeSimplified,
				Domain:             domain,
				Component:          compPtr,
				Status:             statusActive,
				Target:             target(resourceTypeTarget, r.ResourceType),
				CombiningAlgorithm: denyUnlessPermit,
			}
			setOf[key] = set
			sets = append(sets, set)
			lastPolicy[set] = map[string]int{}
			claim(firstSet, setID, i, "policy sets")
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
			claim(firstPolicy, policyID, i, "policies")
		}
		rule := rule(r)
		rule.RuleID = ruleID
		set.Policies[p].Rules = append(set.Policies[p].Rules, rule)
		claim(firstRule, ruleID, i, "rules")
	}
	if errs != nil {
		return nil, errs
	}
	out := make([]PolicySet, len(sets))
	for i, s := range sets {
		out[i] = *s
	}
	return out, nil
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
	var roles, accounts []string
	for _, v := range r.Roles {
		if v = trimBlanks(v); v == roleM2M {
			m2m = true
		} else {
			roles = append(roles, v)
		}
	}
	for _, v := range r.ServiceAccounts {
		accounts = append(accounts, trimBlanks(v))
	}
	var terms []string
	if m2m {
		terms = append(terms, isM2MTerm)
	}
	if len(roles) > 0 {
		terms = append(terms, rolesAnyTerm+quoted(roles))
	}
	if len(accounts) > 0 {
		terms = append(terms, serviceAccountsTerm+quoted(accounts))
	}
	t := targetTrue
	if len(terms) > 0 {
		t = roleform.ToStored(strings.Join(terms, " OR "))
	}
	condition := targetTrue
	if r.Condition != nil && trimBlanks(*r.Condition) != "" {
		condition = trimBlanks(*r.Condition)
	}
	ruleType := ruleTypeDefault
	if r.ApplicableForFrontend != nil && *r.ApplicableForFrontend {
		ruleType = ruleTypeFrontend
	}
	mongo := r.MongoDBPredicate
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
		SQLPredicate:     r.SQLPredicate,
		MongoDBPredicate: mongo,
		Predicate:        r.Predicate,
	}
}

// quoted returns values in quotes, joined with ",".
func quoted(values []string) string {
	return "'" + strings.Join(values, "','") + "'"
}

// trimBlanks removes the characters up to U+0020 from both ends of s.
func trimBlanks(s string) string {
	return strings.TrimFunc(s, func(c rune) bool { return c <= ' ' })
}
