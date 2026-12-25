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
	"reflect"
	"regexp"
	"strings"
)

var (
	quotedValue  = regexp.MustCompile(`'([^']*)'`)
	quotedList   = `('[^']*'(?:,'[^']*')*)`
	rolesAnyForm = regexp.MustCompile(`^subject\.roles CONTAINS ANY ` + quotedList + `$`)
	accountsForm = regexp.MustCompile(`^subject\.serviceAccount IN ` + quotedList + `$`)
	accountForm  = regexp.MustCompile(`^subject\.serviceAccount EQUALS '([^']+)'$`)
)

// Restore returns the simplified policies of domain held in sets, one per rule
// of each set of type SIMPLIFIED and domain domain, at any depth and in any
// status, in the order of the sets, policies, and rules. With frontendOnly,
// only the rules of type APPLICABLE_FOR_FRONTEND are returned.
//
// A rule is returned only when the record restored from it passes the checks
// of [ReadPolicies], its id is a UUID in lower case, and [Build] builds from
// that record a set and a policy equal to the rule's own on every key other
// than the IDs, the names, the status, the nested policies and policy sets,
// and the unknown keys, and the rule itself on every key other than its ID and
// its unknown keys. So a record PUT domainPolicies would store under another rule, or
// that would lose a key of the stored rule, is not returned; the IDs of such
// rules are returned in skipped, in the same order.
//
// The record takes:
//   - component from the set;
//   - resourceType from the set target and operation from the policy target:
//     ALL for the target true, " ALL" for a target that names the value ALL,
//     and the named value otherwise;
//   - condition as stored, or none for true;
//   - reason from the rule name, applicableForFrontend from the rule type, and
//     id from the rule ID;
//   - the predicates from the rule: a non-empty mongodbPredicate inside
//     predicates;
//   - the subject from the terms of the rule target, in their order.
//
// Of the subject terms, subject.isM2M gives allowM2MAccess true;
// subject.serviceAccount EQUALS 'x' followed by subject.roles CONTAINS
// 'ROLE_x' gives the role ROLE_x; subject.serviceAccount IN with names
// followed by subject.roles CONTAINS ANY with the same names after ROLE_, in
// the same order, gives those roles; any other subject.roles CONTAINS ANY
// gives its values as roles; and any other subject.serviceAccount IN gives
// serviceAccounts.
func Restore(domain string, sets []PolicySet, frontendOnly bool) (records []Record, skipped []string) {
	var walk func(list []PolicySet)
	walk = func(list []PolicySet) {
		for i := range list {
			s := &list[i]
			if s.Type == typeSimplified && s.Domain == domain {
				for j := range s.Policies {
					p := &s.Policies[j]
					for k := range p.Rules {
						r := &p.Rules[k]
						if frontendOnly && r.RuleType != ruleTypeFrontend {
							continue
						}
						if rec, ok := restore(domain, s, p, r); ok {
							records = append(records, rec)
						} else {
							skipped = append(skipped, r.RuleID)
						}
					}
				}
			}
			walk(s.PolicySets)
		}
	}
	walk(sets)
	return records, skipped
}

// allDomainsRestoreCandidateOverhead is the fixed byte charge per candidate
// rule inspected by [RestoreAllDomains] against its work budget.
const allDomainsRestoreCandidateOverhead = 128

// RestoreAllDomains returns the simplified policies held in every SIMPLIFIED
// policy set of sets at any depth and in any status, matching domainFilter
// when non-empty (or every SIMPLIFIED set, including domainless ones, when
// domainFilter is empty).
//
// Uppercase migrated rule UUIDs are normalized to lowercase before restoration
// so they are exported rather than silently skipped. When maxWorkBytes is
// positive, each candidate rule charges its field byte lengths plus
// [allDomainsRestoreCandidateOverhead] before restoration; exceeding
// maxWorkBytes stops immediately and returns exceeded = true.
func RestoreAllDomains(sets []PolicySet, domainFilter string, maxWorkBytes int64) (records []AllDomainsPolicy, skipped []string, exceeded bool) {
	var workBytes int64
	var walk func(list []PolicySet) bool
	walk = func(list []PolicySet) bool {
		for i := range list {
			s := &list[i]
			if s.Type == typeSimplified && (domainFilter == "" || s.Domain == domainFilter) {
				for j := range s.Policies {
					p := &s.Policies[j]
					for k := range p.Rules {
						r := &p.Rules[k]
						if maxWorkBytes > 0 {
							workBytes += candidateRestoreCost(s, p, r)
							if workBytes > maxWorkBytes {
								exceeded = true
								return false
							}
						}
						ruleCopy := *r
						if lower := strings.ToLower(ruleCopy.RuleID); uuidForm.MatchString(lower) {
							ruleCopy.RuleID = lower
						}
						if rec, ok := restore(s.Domain, s, p, &ruleCopy); ok {
							roles := rec.Roles
							if roles == nil {
								roles = []string{}
							}
							accounts := rec.ServiceAccounts
							if accounts == nil {
								accounts = []string{}
							}
							records = append(records, AllDomainsPolicy{
								Domain:                s.Domain,
								Component:             rec.Component,
								Reason:                rec.Reason,
								ResourceType:          rec.ResourceType,
								Operation:             rec.Operation,
								Condition:             rec.Condition,
								RSQLPredicate:         rec.RSQLPredicate,
								Roles:                 roles,
								ApplicableForFrontend: rec.ApplicableForFrontend != nil && *rec.ApplicableForFrontend,
								ID:                    *rec.ID,
								AllowM2MAccess:        rec.AllowM2MAccess != nil && *rec.AllowM2MAccess,
								ServiceAccounts:       accounts,
								Predicates:            rec.Predicates,
							})
						} else {
							skipped = append(skipped, r.RuleID)
						}
					}
				}
			}
			if !walk(s.PolicySets) {
				return false
			}
		}
		return true
	}
	if !walk(sets) {
		return nil, nil, true
	}
	return records, skipped, false
}

func candidateRestoreCost(s *PolicySet, p *Policy, r *Rule) int64 {
	return int64(len(s.Domain) +
		strPtrLen(s.Component) +
		strPtrLen(s.Target) +
		strPtrLen(p.Target) +
		strPtrLen(r.Target) +
		strPtrLen(r.Condition) +
		strPtrLen(r.Name) +
		strPtrLen(r.RSQLPredicate) +
		strPtrLen(r.MongoDBPredicate) +
		len(r.RuleID) +
		allDomainsRestoreCandidateOverhead)
}

func strPtrLen(p *string) int {
	if p == nil {
		return 0
	}
	return len(*p)
}

// restore returns the record of rule r of policy p of set s, and reports
// whether PUT domainPolicies would store that record as r.
func restore(domain string, s *PolicySet, p *Policy, r *Rule) (Record, bool) {
	resourceType, ok1 := targetValue(s.Target, resourceTypeTarget)
	operation, ok2 := targetValue(p.Target, operationTarget)
	roles, accounts, m2m, ok3 := subject(r.Target)
	if !ok1 || !ok2 || !ok3 {
		return Record{}, false
	}
	var comp *string
	if s.Component != nil {
		c := *s.Component
		comp = &c
	}
	rec := Record{
		Component:       comp,
		ResourceType:    resourceType,
		Operation:       operation,
		Roles:           roles,
		ServiceAccounts: accounts,
		Condition:       r.Condition,
		RSQLPredicate:   r.RSQLPredicate,
		Reason:          r.Name,
	}
	if m2m {
		yes := true
		rec.AllowM2MAccess = &yes
	}
	if r.Condition != nil && *r.Condition == targetTrue {
		rec.Condition = nil
	}
	frontend := r.RuleType == ruleTypeFrontend
	rec.ApplicableForFrontend = &frontend
	id := r.RuleID
	rec.ID = &id
	if r.MongoDBPredicate != nil && *r.MongoDBPredicate != "" {
		rec.Predicates = &Predicates{MongoDBPredicate: *r.MongoDBPredicate}
	}
	if !uuidForm.MatchString(id) || rec.check() != nil {
		return Record{}, false
	}
	normalized := normalizeRecord(rec)
	built, errs := Build(domain, []Record{normalized})
	if errs != nil || len(built) != 1 {
		return Record{}, false
	}
	bs := &built[0]
	bp := &bs.Policies[0]
	br := bp.Rules[0]
	return rec, sameSet(bs, s) && samePolicy(bp, p) && sameRule(&br, r)
}

func normalizeRecord(r Record) Record {
	r.Component = normalizeStringPtr(r.Component)
	r.ResourceType = normalizeWhitespace(r.ResourceType)
	r.Operation = normalizeWhitespace(r.Operation)
	r.Roles = normalizeStrings(r.Roles)
	r.ServiceAccounts = normalizeStrings(r.ServiceAccounts)
	r.Condition = normalizeStringPtr(r.Condition)
	r.RSQLPredicate = normalizeStringPtr(r.RSQLPredicate)
	r.Reason = normalizeStringPtr(r.Reason)
	if r.Predicates != nil {
		p := Predicates{MongoDBPredicate: normalizeWhitespace(r.Predicates.MongoDBPredicate)}
		r.Predicates = &p
	}
	return r
}

// check returns the texts of the errors [ReadPolicies] finds in rec, other
// than those of its id, which restore checks on its own.
func (rec *Record) check() []string {
	var e recordErrors
	componentOK := rec.Component == nil || strings.TrimFunc(*rec.Component, blankOrSpace) != ""
	resourceTypeOK := strings.TrimFunc(rec.ResourceType, blankOrSpace) != ""
	operationOK := strings.TrimFunc(rec.Operation, blankOrSpace) != ""
	if !componentOK {
		e.add("component is blank")
	}
	if !resourceTypeOK {
		e.add("resourceType is blank")
	}
	if !operationOK {
		e.add("operation is blank")
	}
	if rec.Predicates != nil && rec.Predicates.MongoDBPredicate == "" {
		e.add("predicates.mongodbPredicate must be a non-empty string")
	}
	for _, text := range checkGlobalPolicy(rec, componentOK, resourceTypeOK, operationOK, rec.Predicates != nil) {
		e.add("%s", text)
	}
	for _, text := range checkSubject(rec) {
		e.add("%s", text)
	}
	return e.texts
}

// targetValue returns the value that target names after prefix: ALL for the
// target true, and " ALL" for the value ALL, which [Build] reads as a value
// and not as ALL.
func targetValue(target *string, prefix string) (string, bool) {
	switch {
	case target == nil:
		return "", false
	case *target == targetTrue:
		return all, true
	}
	v, ok := strings.CutPrefix(*target, prefix)
	if v, ok2 := strings.CutSuffix(v, "'"); ok && ok2 {
		if v == all {
			return " " + all, true
		}
		return v, true
	}
	return "", false
}

// subject reads the roles, the service accounts, and allowM2MAccess from a
// rule target, and reports false for a term of another form.
func subject(target *string) (roles, accounts []string, m2m, ok bool) {
	if target == nil {
		return nil, nil, false, false
	}
	terms := strings.Split(*target, " OR ")
	for i := 0; i < len(terms); i++ {
		term := terms[i]
		next := ""
		if i+1 < len(terms) {
			next = terms[i+1]
		}
		switch {
		case term == isM2MTerm:
			m2m = true
		case accountForm.MatchString(term) &&
			next == "subject.roles CONTAINS 'ROLE_"+accountForm.FindStringSubmatch(term)[1]+"'":
			roles = append(roles, "ROLE_"+accountForm.FindStringSubmatch(term)[1])
			i++
		case accountsForm.MatchString(term) && rolesAnyForm.MatchString(next) &&
			sameAccountRoles(term, next):
			roles = append(roles, values(next)...)
			i++
		case rolesAnyForm.MatchString(term):
			roles = append(roles, values(term)...)
		case accountsForm.MatchString(term):
			accounts = values(term)
		default:
			return nil, nil, false, false
		}
	}
	return roles, accounts, m2m, true
}

// sameAccountRoles reports whether the roles of rolesTerm are the service
// accounts of accountsTerm after ROLE_, in the same order.
func sameAccountRoles(accountsTerm, rolesTerm string) bool {
	names, roles := values(accountsTerm), values(rolesTerm)
	if len(names) != len(roles) {
		return false
	}
	for i := range names {
		if roles[i] != "ROLE_"+names[i] {
			return false
		}
	}
	return true
}

func values(term string) []string {
	var out []string
	for _, m := range quotedValue.FindAllStringSubmatch(term, -1) {
		out = append(out, m[1])
	}
	return out
}

func sameSet(built, stored *PolicySet) bool {
	a, b := *built, *stored
	for _, s := range []*PolicySet{&a, &b} {
		s.PolicySetID, s.Name, s.Status, s.Policies, s.PolicySets, s.Unknown = "", "", "", nil, nil, nil
	}
	return reflect.DeepEqual(a, b)
}

func samePolicy(built, stored *Policy) bool {
	a, b := *built, *stored
	for _, p := range []*Policy{&a, &b} {
		p.PolicyID, p.Name, p.Rules, p.Unknown = "", "", nil, nil
	}
	return reflect.DeepEqual(a, b)
}

func sameRule(built, stored *Rule) bool {
	a, b := *built, *stored
	for _, r := range []*Rule{&a, &b} {
		r.RuleID, r.Unknown = "", nil
	}
	return reflect.DeepEqual(a, b)
}
