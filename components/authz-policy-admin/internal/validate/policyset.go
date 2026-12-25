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

package validate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/roleform"
	"authz-agent/internal/policyir"
)

const (
	maxFormErrorsPerSet      = 64
	maxMissingPIPsPerSet     = 64
	maxUnsupportedLabelBytes = 256
	defaultMaxExprChars      = 64 << 10
)

// predicateSubjectRefRE matches ${subject.<key>} placeholders in filter
// predicate templates, matching extractPlaceholderKeys in simplifiedpolicies.
var predicateSubjectRefRE = regexp.MustCompile(`\$\{subject\.([^}]+)\}`)

var emptyPIPsDoc = []byte(`{"pips":[]}`)

// PolicySets validates each written top-level policy set on its own using
// [policyir.FromRegular] (ADR-0112 R1, R2, R10, R15, R19). Every set is
// checked regardless of its stored status. When FromRegular cannot build a
// tree for a set, PolicySets reports one [model.ElementUnreadable] error with
// the reader's message and reports no other error for that set (R19).
func PolicySets(tenant string, written []model.PolicySet, declaredPIPs map[string]struct{}, lim Limits) []model.Error {
	if len(written) == 0 {
		return nil
	}
	tenantJSON, err := encodeNoEscape(tenant)
	if err != nil {
		return []model.Error{{Code: model.ElementUnreadable, Record: -1, Text: err.Error()}}
	}
	var errs []model.Error
	for i := range written {
		errs = append(errs, validatePolicySet(tenant, tenantJSON, &written[i], declaredPIPs, lim)...)
	}
	return errs
}

func validatePolicySet(tenant string, tenantJSON json.RawMessage, s *model.PolicySet,
	declaredPIPs map[string]struct{}, lim Limits) []model.Error {
	// Wrap the top-level set with tenantId and status ACTIVE so FromRegular
	// reads inactive or draft top-level sets too (ADR-0112 R1). Nested sets
	// keep their own status. When any expression exceeds max(lim.MaxExprChars,
	// 65,536) runes, deep-clone before replacing oversized expressions with
	// "true" so policyir does not build giant parse tables while checkExprLengths
	// still inspects the untouched original s.
	skipThreshold := max(lim.MaxExprChars, defaultMaxExprChars)
	var wrapped model.PolicySet
	if hasOversizedExpr(s, skipThreshold) {
		wrapped = model.ClonePolicySet(s)
		replaceOversizedExprs(&wrapped, skipThreshold)
	} else {
		wrapped = *s
	}
	wrapped.Status = "ACTIVE"
	wrapped.Unknown = withKey(wrapped.Unknown, "tenantId", tenantJSON)
	setBytes, err := encodeNoEscape(wrapped)
	if err != nil {
		return []model.Error{{
			Code:    model.ElementUnreadable,
			Element: s.PolicySetID,
			Record:  -1,
			Text:    err.Error(),
		}}
	}
	setsDoc := make([]byte, 0, len(setBytes)+len(`{"policySets":[]}`))
	setsDoc = append(setsDoc, `{"policySets":[`...)
	setsDoc = append(setsDoc, setBytes...)
	setsDoc = append(setsDoc, `]}`...)

	exp, err := policyir.FromRegular(setsDoc, emptyPIPsDoc)
	if err != nil {
		return []model.Error{{
			Code:    model.ElementUnreadable,
			Element: s.PolicySetID,
			Record:  -1,
			Text:    err.Error(),
		}}
	}
	if failErr, failed := exp.Failed[tenant]; failed {
		return []model.Error{{
			Code:    model.ElementUnreadable,
			Element: s.PolicySetID,
			Record:  -1,
			Text:    failErr.Error(),
		}}
	}
	tree, ok := exp.Trees[tenant]
	if !ok {
		reason := "policy set did not produce a tree"
		if len(exp.Orphans) > 0 {
			reason = exp.Orphans[0].Error()
		}
		return []model.Error{{
			Code:    model.ElementUnreadable,
			Element: s.PolicySetID,
			Record:  -1,
			Text:    reason,
		}}
	}

	if iso := firstIsolated(s.PolicySetID, tree.Sets); iso != "" {
		return []model.Error{{
			Code:    model.ElementUnreadable,
			Element: s.PolicySetID,
			Record:  -1,
			Text:    iso,
		}}
	}

	var errs []model.Error
	remainingFormErrs := maxFormErrorsPerSet
	checkAlwaysFails(s.PolicySetID, tree.Sets, &errs, &remainingFormErrs)
	if remainingFormErrs > 0 {
		tree.VisitUnsupported(maxUnsupportedLabelBytes, func(f policyir.Finding) bool {
			errs = append(errs, model.Error{
				Code:    model.FormNotExecutable,
				Element: s.PolicySetID,
				Record:  -1,
				Text:    fmt.Sprintf("%s: unsupported %s: %s", f.Where, f.Form, f.Text),
			})
			remainingFormErrs--
			return remainingFormErrs > 0
		})
	}
	if remainingFormErrs > 0 {
		checkRoleForm(s.PolicySetID, s, skipThreshold, &errs, &remainingFormErrs)
	}

	missing := map[string]struct{}{}
	collectMissingPIPs(tree, declaredPIPs, missing)
	for name := range slices.Values(slices.Sorted(maps.Keys(missing))) {
		errs = append(errs, model.Error{
			Code:    model.PIPNotDeclared,
			Element: s.PolicySetID,
			Record:  -1,
			Text:    fmt.Sprintf("PIP %q is not declared", name),
		})
	}

	if depth := policySetDepth(s); depth > lim.MaxSetDepth {
		errs = append(errs, model.Error{
			Code:    model.LimitExceeded,
			Element: s.PolicySetID,
			Record:  -1,
			Text:    fmt.Sprintf("policy set nesting depth %d exceeds limit %d", depth, lim.MaxSetDepth),
		})
	}
	checkExprLengths(s.PolicySetID, s, lim.MaxExprChars, &errs)
	return errs
}

func isOversizedExpr(expr *string, limit int) bool {
	return expr != nil && utf8.RuneCountInString(*expr) > limit
}

func hasOversizedExpr(s *model.PolicySet, limit int) bool {
	if isOversizedExpr(s.Target, limit) {
		return true
	}
	for i := range s.Policies {
		p := &s.Policies[i]
		if isOversizedExpr(p.Target, limit) {
			return true
		}
		for j := range p.Rules {
			r := &p.Rules[j]
			if isOversizedExpr(r.Target, limit) || isOversizedExpr(r.Condition, limit) {
				return true
			}
		}
	}
	for i := range s.PolicySets {
		if hasOversizedExpr(&s.PolicySets[i], limit) {
			return true
		}
	}
	return false
}

func replaceOversizedExprs(s *model.PolicySet, limit int) {
	replace := func(expr **string) {
		if isOversizedExpr(*expr, limit) {
			t := "true"
			*expr = &t
		}
	}
	replace(&s.Target)
	for i := range s.Policies {
		p := &s.Policies[i]
		replace(&p.Target)
		for j := range p.Rules {
			r := &p.Rules[j]
			replace(&r.Target)
			replace(&r.Condition)
		}
	}
	for i := range s.PolicySets {
		replaceOversizedExprs(&s.PolicySets[i], limit)
	}
}

func firstIsolated(rootID string, sets []*policyir.PolicySet) string {
	for _, ps := range sets {
		if ps.Isolated != "" {
			if ps.ID != "" && ps.ID != rootID {
				return fmt.Sprintf("nested policy set %s: %s", ps.ID, ps.Isolated)
			}
			return ps.Isolated
		}
		if nested := firstIsolated(rootID, ps.Sets); nested != "" {
			return nested
		}
	}
	return ""
}

func checkAlwaysFails(rootID string, sets []*policyir.PolicySet, errs *[]model.Error, remainingFormErrs *int) {
	for _, ps := range sets {
		if ps.AlwaysFails != "" && *remainingFormErrs > 0 {
			text := ps.AlwaysFails
			if ps.ID != "" && ps.ID != rootID {
				text = fmt.Sprintf("nested policy set %s: %s", ps.ID, ps.AlwaysFails)
			}
			*errs = append(*errs, model.Error{
				Code:    model.FormNotExecutable,
				Element: rootID,
				Record:  -1,
				Text:    text,
			})
			*remainingFormErrs--
		}
		checkAlwaysFails(rootID, ps.Sets, errs, remainingFormErrs)
	}
}

func checkRoleForm(rootID string, s *model.PolicySet, skipThreshold int, errs *[]model.Error, remainingFormErrs *int) {
	if *remainingFormErrs <= 0 {
		return
	}
	checkExprRoleForm(rootID, "policy set "+s.PolicySetID+" target", s.Target, policyir.PlaceSetTarget, skipThreshold, errs, remainingFormErrs)
	for i := range s.Policies {
		p := &s.Policies[i]
		checkExprRoleForm(rootID, "policy "+p.PolicyID+" target", p.Target, policyir.PlacePolicyTarget, skipThreshold, errs, remainingFormErrs)
		for j := range p.Rules {
			r := &p.Rules[j]
			checkExprRoleForm(rootID, "rule "+r.RuleID+" target", r.Target, policyir.PlaceRuleTarget, skipThreshold, errs, remainingFormErrs)
			checkExprRoleForm(rootID, "rule "+r.RuleID+" condition", r.Condition, policyir.PlaceRuleCondition, skipThreshold, errs, remainingFormErrs)
		}
	}
	for i := range s.PolicySets {
		checkRoleForm(rootID, &s.PolicySets[i], skipThreshold, errs, remainingFormErrs)
	}
}

func checkExprRoleForm(rootID, where string, expr *string, place policyir.Place, skipThreshold int, errs *[]model.Error, remainingFormErrs *int) {
	if *remainingFormErrs <= 0 || expr == nil || *expr == "" || isOversizedExpr(expr, skipThreshold) {
		return
	}
	// If FromRegular already flagged the expression as a syntax error, do not
	// emit a second FORM_NOT_EXECUTABLE for the same expression.
	if _, err := policyir.ParseCondition(*expr, place, ""); err != nil {
		return
	}
	if _, err := roleform.ToRoleForm(*expr); errors.Is(err, roleform.ErrNoRoleForm) {
		*errs = append(*errs, model.Error{
			Code:    model.FormNotExecutable,
			Element: rootID,
			Record:  -1,
			Text:    fmt.Sprintf("%s: expression referencing subject.isM2M or subject.serviceAccount has no role form", where),
		})
		*remainingFormErrs--
	}
}

func collectMissingPIPs(tree *policyir.Tree, declared map[string]struct{}, missing map[string]struct{}) {
	for _, g := range tree.Simplified {
		for _, sp := range g.Policies {
			if len(missing) >= maxMissingPIPsPerSet {
				return
			}
			collectConditionPIPs(sp.Condition, declared, missing)
			collectPredicatePIPs(sp.Predicates, declared, missing)
		}
	}
	var walkSets func(sets []*policyir.PolicySet)
	walkSets = func(sets []*policyir.PolicySet) {
		for _, ps := range sets {
			if len(missing) >= maxMissingPIPsPerSet {
				return
			}
			collectConditionPIPs(ps.Target, declared, missing)
			if ps.Iterate != nil && len(missing) < maxMissingPIPsPerSet {
				if _, exists := declared["subject.permissionScope"]; !exists {
					missing["subject.permissionScope"] = struct{}{}
				}
			}
			for _, p := range ps.Policies {
				if len(missing) >= maxMissingPIPsPerSet {
					return
				}
				collectConditionPIPs(p.Target, declared, missing)
				for _, r := range p.Rules {
					if len(missing) >= maxMissingPIPsPerSet {
						return
					}
					collectConditionPIPs(r.Target, declared, missing)
					collectConditionPIPs(r.Condition, declared, missing)
					collectPredicatePIPs(r.Predicates, declared, missing)
				}
			}
			walkSets(ps.Sets)
		}
	}
	walkSets(tree.Sets)
}

func collectConditionPIPs(c *policyir.Condition, declared map[string]struct{}, missing map[string]struct{}) {
	if c == nil || len(missing) >= maxMissingPIPsPerSet {
		return
	}
	for _, d := range c.Disjuncts {
		for _, atom := range d {
			if len(missing) >= maxMissingPIPsPerSet {
				return
			}
			cmp, ok := atom.(policyir.Compare)
			if !ok {
				continue
			}
			for _, op := range []policyir.Operand{cmp.Left, cmp.Right} {
				if len(missing) >= maxMissingPIPsPerSet {
					return
				}
				switch o := op.(type) {
				case policyir.PIPRef:
					if _, exists := declared[o.Name]; !exists {
						missing[o.Name] = struct{}{}
					}
				case policyir.Subject:
					if o.Attr == policyir.SubjectPermissionScope {
						if _, exists := declared["subject.permissionScope"]; !exists {
							missing["subject.permissionScope"] = struct{}{}
						}
					}
				}
			}
		}
	}
}

func collectPredicatePIPs(preds policyir.Predicates, declared map[string]struct{}, missing map[string]struct{}) {
	if len(missing) >= maxMissingPIPsPerSet {
		return
	}
	for _, dialect := range policyir.Dialects() {
		tmpl, ok := preds.Text[dialect]
		if !ok {
			continue
		}
		for pos := 0; pos < len(tmpl) && len(missing) < maxMissingPIPsPerSet; {
			loc := predicateSubjectRefRE.FindStringSubmatchIndex(tmpl[pos:])
			if loc == nil {
				break
			}
			key := tmpl[pos+loc[2] : pos+loc[3]]
			pos += loc[1]
			if isBuiltInSubjectRef(key) {
				continue
			}
			name := "subject." + key
			if key == "permissionScope" || strings.HasPrefix(key, "permissionScope.") {
				name = "subject.permissionScope"
			}
			if _, exists := declared[name]; !exists {
				missing[name] = struct{}{}
			}
		}
	}
}

// isBuiltInSubjectRef reports whether key (the text after "subject.") names a
// built-in subject attribute that requires no PIP declaration.
func isBuiltInSubjectRef(key string) bool {
	switch key {
	case "id", "name", "type", "serviceAccount", "roles", "scopes", "permissions", "isM2M":
		return true
	}
	return false
}

func policySetDepth(s *model.PolicySet) int {
	maxChild := 0
	for i := range s.PolicySets {
		if d := policySetDepth(&s.PolicySets[i]); d > maxChild {
			maxChild = d
		}
	}
	return 1 + maxChild
}

func checkExprLengths(rootID string, s *model.PolicySet, limit int, errs *[]model.Error) {
	checkExprLen(rootID, "policy set "+s.PolicySetID+" target", s.Target, limit, errs)
	for i := range s.Policies {
		p := &s.Policies[i]
		checkExprLen(rootID, "policy "+p.PolicyID+" target", p.Target, limit, errs)
		for j := range p.Rules {
			r := &p.Rules[j]
			checkExprLen(rootID, "rule "+r.RuleID+" target", r.Target, limit, errs)
			checkExprLen(rootID, "rule "+r.RuleID+" condition", r.Condition, limit, errs)
		}
	}
	for i := range s.PolicySets {
		checkExprLengths(rootID, &s.PolicySets[i], limit, errs)
	}
}

func checkExprLen(rootID, where string, expr *string, limit int, errs *[]model.Error) {
	if expr == nil {
		return
	}
	if n := utf8.RuneCountInString(*expr); n > limit {
		*errs = append(*errs, model.Error{
			Code:    model.LimitExceeded,
			Element: rootID,
			Record:  -1,
			Text:    fmt.Sprintf("%s is %d characters long, exceeding limit %d", where, n, limit),
		})
	}
}

func encodeNoEscape(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func withKey(unknown map[string]json.RawMessage, key string, val json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(unknown)+1)
	maps.Copy(out, unknown)
	out[key] = val
	return out
}
