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
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestIsUUID(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"5f0c3a8e-6d0b-4c63-9b9e-0b7d1c2a4e11", true},
		{"00000000-0000-0000-0000-000000000000", true},
		{"5F0C3A8E-6D0B-4C63-9B9E-0B7D1C2A4E11", false},
		{"not-a-uuid", false},
		{"", false},
	}
	for _, c := range cases {
		if got := IsUUID(c.in); got != c.want {
			t.Errorf("IsUUID(%q) = %t, want %t", c.in, got, c.want)
		}
	}
}

func TestReadPolicySets_DefaultsAndUUIDGeneration(t *testing.T) {
	body := `[{"name":"min","policies":[{"name":"p","rules":[{"effect":"ALLOW"}]}]}]`
	got, errs := ReadPolicySets([]byte(body))
	if len(errs) > 0 || len(got) != 1 {
		t.Fatalf("ReadPolicySets(minimal) = %+v, errs %+v; want 1 set, no error", got, errs)
	}
	s := got[0]
	if !IsUUID(s.PolicySetID) || s.PolicySetID[14] != '4' || !strings.ContainsRune("89ab", rune(s.PolicySetID[19])) {
		t.Errorf("generated PolicySetID = %q, want lowercase RFC 4122 UUID v4", s.PolicySetID)
	}
	if s.Type != "DEFAULT" || s.Status != "" || s.CombiningAlgorithm != "DENY_UNLESS_PERMIT" {
		t.Errorf("set defaults = type %q status %q alg %q, want DEFAULT, empty, DENY_UNLESS_PERMIT",
			s.Type, s.Status, s.CombiningAlgorithm)
	}
	if s.Target == nil || *s.Target != "true" {
		t.Errorf("set Target = %v, want \"true\"", s.Target)
	}
	if len(s.Policies) != 1 {
		t.Fatalf("len(Policies) = %d, want 1", len(s.Policies))
	}
	p := s.Policies[0]
	if !IsUUID(p.PolicyID) || p.PolicyID[14] != '4' {
		t.Errorf("generated PolicyID = %q, want lowercase UUID v4", p.PolicyID)
	}
	if p.CombiningAlgorithm != "DENY_UNLESS_PERMIT" || p.Target == nil || *p.Target != "true" {
		t.Errorf("policy defaults = alg %q target %v, want DENY_UNLESS_PERMIT and \"true\"", p.CombiningAlgorithm, p.Target)
	}
	if len(p.Rules) != 1 {
		t.Fatalf("len(Rules) = %d, want 1", len(p.Rules))
	}
	r := p.Rules[0]
	if !IsUUID(r.RuleID) || r.RuleID[14] != '4' {
		t.Errorf("generated RuleID = %q, want lowercase UUID v4", r.RuleID)
	}
	if r.RuleType != "DEFAULT" || r.Effect != "ALLOW" ||
		r.Target == nil || *r.Target != "true" ||
		r.Condition == nil || *r.Condition != "true" {
		t.Errorf("rule defaults = type %q effect %q target %v cond %v", r.RuleType, r.Effect, r.Target, r.Condition)
	}
	for _, eff := range []string{"ALLOW", "DENY", "NOT_APPLICABLE", "USE_FILTER_CONDITION"} {
		effSets, effErrs := ReadPolicySets([]byte(`[{"policies":[{"rules":[{"effect":"` + eff + `"}]}]}]`))
		if len(effErrs) > 0 || len(effSets) != 1 || effSets[0].Policies[0].Rules[0].Effect != eff {
			t.Errorf("ReadPolicySets(effect=%q) = %+v, errs %+v; want accepted", eff, effSets, effErrs)
		}
	}
}

func TestReadPolicySets_TrimsIDsUpToU0020(t *testing.T) {
	cases := []struct {
		name string
		id   string // the JSON text of the ID members, without quotes
		want string
	}{
		{"space-padded UUID", ` AAAAAAAA-0000-0000-0000-000000000001 `, "aaaaaaaa-0000-0000-0000-000000000001"},
		{"tab- and line-break-padded UUID", `\t\r\nAAAAAAAA-0000-0000-0000-000000000001\n`,
			"aaaaaaaa-0000-0000-0000-000000000001"},
		{"UUID padded with U+0001 and U+001F", `\u0001aaaaaaaa-0000-0000-0000-000000000001\u001f`,
			"aaaaaaaa-0000-0000-0000-000000000001"},
		{"UUID padded with U+0000", `\u0000aaaaaaaa-0000-0000-0000-000000000001\u0000`,
			"aaaaaaaa-0000-0000-0000-000000000001"},
		{"space-padded UUID of no RFC 4122 version", ` 00000000-0000-0000-0000-0000000d0c10 `,
			"00000000-0000-0000-0000-0000000d0c10"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body := `[{"policySetId":"` + c.id + `","policies":[{"policyId":"` + c.id +
				`","rules":[{"ruleId":"` + c.id + `","effect":"ALLOW"}]}]}]`
			got, errs := ReadPolicySets([]byte(body))
			if len(errs) > 0 || len(got) != 1 {
				t.Fatalf("ReadPolicySets(%s) = %+v, errs %+v; want 1 set, no error", body, got, errs)
			}
			s := got[0]
			if s.PolicySetID != c.want || s.Policies[0].PolicyID != c.want || s.Policies[0].Rules[0].RuleID != c.want {
				t.Errorf("ReadPolicySets(%s) IDs = %q, %q, %q; want %q for each", body,
					s.PolicySetID, s.Policies[0].PolicyID, s.Policies[0].Rules[0].RuleID, c.want)
			}
		})
	}
}

// Every ID that is empty after trimming gets a fresh UUID v4 of its own, so
// two blank IDs of one kind in one body never collide.
func TestReadPolicySets_GeneratesIDsThatAreEmptyAfterTrimming(t *testing.T) {
	for _, id := range []string{``, ` `, `\t\r\n `, `\u0001\u0020`, `\u0000`} {
		policy := `{"policyId":"` + id + `","rules":[{"ruleId":"` + id + `","effect":"ALLOW"},` +
			`{"ruleId":"` + id + `","effect":"DENY"}]}`
		set := `{"policySetId":"` + id + `","policies":[` + policy + `,` + policy + `]}`
		body := `[` + set + `,` + set + `]`
		got, errs := ReadPolicySets([]byte(body))
		if len(errs) > 0 || len(got) != 2 {
			t.Fatalf("ReadPolicySets(%s) = %+v, errs %+v; want 2 sets, no error", body, got, errs)
		}
		var ids []string
		for _, s := range got {
			ids = append(ids, s.PolicySetID)
			for _, p := range s.Policies {
				ids = append(ids, p.PolicyID)
				for _, r := range p.Rules {
					ids = append(ids, r.RuleID)
				}
			}
		}
		seen := map[string]bool{}
		for _, got := range ids {
			if !IsUUID(got) || got[14] != '4' || seen[got] {
				t.Errorf("ReadPolicySets(%s) IDs = %q; want 14 distinct generated lowercase UUID v4 values", body, ids)
				break
			}
			seen[got] = true
		}
		if len(ids) != 14 {
			t.Errorf("ReadPolicySets(%s) gave %d IDs, want 14", body, len(ids))
		}
	}
}

// For a valid UUID, a ReadPolicySets or CheckStorable error names the trimmed,
// lowercase ID that import stores. For a non-empty non-UUID ID of at most 64
// Unicode characters after trimming, it echoes the trimmed string. When an
// element's ID is empty after trimming, longer than 64 characters, or not a
// string, ReadPolicySets names the nearest enclosing policy set or policy with
// an echoable ID and includes the relative path, while CheckStorable names only
// the top-level policySetId. Where no ID can be echoed, the error omits element
// and prefixes its text with "record <i>: ".
func TestReadPolicySets_NamesTheTrimmedIDInAnError(t *testing.T) {
	cases := []struct {
		name string
		body string
		want Error
	}{
		{"padded policySetId", `[{"policySetId":" AAAAAAAA-0000-0000-0000-000000000001\t","type":"OTHER"}]`,
			Error{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", 0,
				`type "OTHER" must be one of DEFAULT, SIMPLIFIED`}},
		{"padded policyId", `[{"policies":[{"policyId":"\tBBBBBBBB-0000-0000-0000-000000000002 ",` +
			`"combiningAlgorithm":"BAD"}]}]`,
			Error{FormatInvalid, "bbbbbbbb-0000-0000-0000-000000000002", 0,
				`combiningAlgorithm "BAD" must be one of DENY_UNLESS_PERMIT, PERMIT_UNLESS_DENY, DENY_OVERRIDES, ` +
					`PERMIT_OVERRIDES`}},
		{"padded ruleId", `[{"policies":[{"rules":[{"ruleId":" CCCCCCCC-0000-0000-0000-000000000003\n",` +
			`"effect":"PERMIT"}]}]}]`,
			Error{FormatInvalid, "cccccccc-0000-0000-0000-000000000003", 0,
				`effect "PERMIT" must be one of ALLOW, DENY, NOT_APPLICABLE, USE_FILTER_CONDITION`}},
		{"blank ruleId under a padded policyId", `[{"policies":[{"policyId":" BBBBBBBB-0000-0000-0000-000000000002 ",` +
			`"rules":[{"ruleId":" \t","effect":"PERMIT"}]}]}]`,
			Error{FormatInvalid, "bbbbbbbb-0000-0000-0000-000000000002", 0,
				`rules[0].effect "PERMIT" must be one of ALLOW, DENY, NOT_APPLICABLE, USE_FILTER_CONDITION`}},
		{"policySetId of 64 characters after trimming", `[{"policySetId":" ` + strings.Repeat("i", 64) + `\t"}]`,
			Error{FormatInvalid, strings.Repeat("i", 64), 0, "policySetId is not a UUID"}},
		{"policySetId of 64 multibyte characters after trimming", `[{"policySetId":" ` + strings.Repeat(`\u00e9`, 64) + `\t"}]`,
			Error{FormatInvalid, strings.Repeat("\u00e9", 64), 0, "policySetId is not a UUID"}},
		{"policySetId of 65 characters after trimming", `[{"policySetId":" ` + strings.Repeat("i", 65) + `"}]`,
			Error{FormatInvalid, "", 0, "record 0: policySetId is not a UUID"}},
		{"nested policyId of 64 characters after trimming", `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001",` +
			`"policies":[{"policyId":"\t` + strings.Repeat("i", 64) + `"}]}]`,
			Error{FormatInvalid, strings.Repeat("i", 64), 0, "policyId is not a UUID"}},
		{"nested policyId of 65 characters after trimming", `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001",` +
			`"policies":[{"policyId":"\t` + strings.Repeat("i", 65) + `"}]}]`,
			Error{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", 0, "policies[0].policyId is not a UUID"}},
		{"nested non-string policyId", `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001",` +
			`"policies":[{"policyId":999}]}]`,
			Error{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", 0, "policies[0].policyId must be a string"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, errs := ReadPolicySets([]byte(c.body))
			if want := []Error{c.want}; !reflect.DeepEqual(errs, want) {
				t.Errorf("ReadPolicySets(%s) errs = %+v, want %+v", c.body, errs, want)
			}
		})
	}
	storable := CheckStorable([]byte(`[{"policySetId":" AAAAAAAA-0000-0000-0000-000000000001 ","name":"\ud800"}]`),
		PolicySetBody, 64)
	if len(storable) != 1 || storable[0].Element != "aaaaaaaa-0000-0000-0000-000000000001" {
		t.Errorf("CheckStorable(policy set with padded ID and lone surrogate) = %+v, want one error with element "+
			"aaaaaaaa-0000-0000-0000-000000000001", storable)
	}
	nestedStorable := CheckStorable([]byte(
		`[{"policySetId":" AAAAAAAA-0000-0000-0000-000000000001 ",`+
			`"policies":[{"policyId":"bbbbbbbb-0000-0000-0000-000000000002","name":"\ud800"}]}]`),
		PolicySetBody, 64)
	wantNestedText := `policies[0].name: the string holds a \u escape of a surrogate that is not part of a pair`
	if len(nestedStorable) != 1 || nestedStorable[0].Element != "aaaaaaaa-0000-0000-0000-000000000001" ||
		nestedStorable[0].Text != wantNestedText {
		t.Errorf("CheckStorable(nested policy with own ID and lone surrogate) = %+v, want one error with element "+
			"aaaaaaaa-0000-0000-0000-000000000001 and text %q", nestedStorable, wantNestedText)
	}
}

// collectRawUUIDs reserves each caller-supplied ID in the form the import
// stores it; a random UUID colliding with one is too rare for any test of
// ReadPolicySets to observe.
func TestCollectRawUUIDs_ReservesTrimmedLowercaseIDs(t *testing.T) {
	raw := json.RawMessage(`{"policySetId":" AAAAAAAA-0000-0000-0000-000000000001\t",` +
		`"policies":[{"policyId":"\nBBBBBBBB-0000-0000-0000-000000000002","rules":[` +
		`{"ruleId":"CCCCCCCC-0000-0000-0000-000000000003 ","effect":"ALLOW"},{"ruleId":" bad-id ","effect":"ALLOW"}]}],` +
		`"policySets":[{"policySetId":"\t\tDDDDDDDD-0000-0000-0000-000000000004"}]}`)
	used := map[string]bool{}
	collectRawUUIDs(raw, used)
	want := map[string]bool{
		"aaaaaaaa-0000-0000-0000-000000000001": true,
		"bbbbbbbb-0000-0000-0000-000000000002": true,
		"cccccccc-0000-0000-0000-000000000003": true,
		"dddddddd-0000-0000-0000-000000000004": true,
	}
	if !reflect.DeepEqual(used, want) {
		t.Errorf("collectRawUUIDs(%s) reserved %v, want %v", raw, used, want)
	}
}

func TestReadPolicySets_FullFieldsNormalizationAndUnknownDropped(t *testing.T) {
	body := `[{
		"policySetId": "AAAAAAAA-0000-0000-0000-000000000001",
		"name": "set\tname",
		"type": "SIMPLIFIED",
		"domain": "dom\u00a01",
		"component": "comp\n1",
		"status": "INACTIVE",
		"target": "resourceType == 'A'\r\n",
		"combiningAlgorithm": "PERMIT_OVERRIDES",
		"externalId": "ext\t1",
		"description": "set\ndesc",
		"deprecated": true,
		"tenantId": "ignored",
		"Target": "ignored-case",
		"Status": "ACTIVE",
		"unknownKey": 123,
		"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES", "extra": 1},
		"policies": [{
			"policyId": "BBBBBBBB-0000-0000-0000-000000000002",
			"name": "pol\n1",
			"target": "operation == 'READ'",
			"combiningAlgorithm": "PERMIT_UNLESS_DENY",
			"description": "pol\tdesc",
			"deprecated": false,
			"rules": [{
				"ruleId": "CCCCCCCC-0000-0000-0000-000000000003",
				"name": "rule\r1",
				"ruleType": "APPLICABLE_FOR_FRONTEND",
				"target": "subject.roles CONTAINS 'R'",
				"condition": "resource.x == 1",
				"effect": "USE_FILTER_CONDITION",
				"rsqlPredicate": "a==\t1",
				"sqlPredicate": "a =\n1",
				"mongodbPredicate": "{\"a\":\u00a01}",
				"predicate": "p\t1",
				"description": "rule\ndesc",
				"deprecated": true,
				"customPredicate": {"predicate": "cp\t1", "params": {"s": "v\t1", "n": 1e2}, "ignored": true}
			}]
		}],
		"policySets": []
	}]`
	got, errs := ReadPolicySets([]byte(body))
	if len(errs) > 0 || len(got) != 1 {
		t.Fatalf("ReadPolicySets(full) = %+v, errs %+v; want 1 set, no error", got, errs)
	}
	s := got[0]
	if s.PolicySetID != "aaaaaaaa-0000-0000-0000-000000000001" || s.Name != "set\tname" || s.Domain == nil || *s.Domain != "dom\u00a01" ||
		*s.Component != "comp\n1" || s.Status != "INACTIVE" || *s.Target != "resourceType == 'A'\r\n" ||
		s.ExternalID != nil || *s.Description != "set\ndesc" || !*s.Deprecated || s.Unknown != nil {
		t.Errorf("parsed set = %+v", s)
	}
	if s.Iterate == nil || s.Iterate.Foreach != "subject.permissionScope" || s.Iterate.CombiningAlgorithm != "DENY_OVERRIDES" {
		t.Errorf("parsed iterate = %+v", s.Iterate)
	}
	if s.PolicySets == nil || len(s.PolicySets) != 0 {
		t.Errorf("PolicySets = %#v, want empty non-nil slice", s.PolicySets)
	}
	r := s.Policies[0].Rules[0]
	if r.RuleID != "cccccccc-0000-0000-0000-000000000003" || *r.RSQLPredicate != "a==\t1" ||
		*r.SQLPredicate != "a =\n1" || *r.MongoDBPredicate != "{\"a\":\u00a01}" || *r.Predicate != "p\t1" ||
		*r.Description != "rule\ndesc" || !*r.Deprecated {
		t.Errorf("parsed rule = %+v", r)
	}
	if r.CustomPredicate == nil || r.CustomPredicate.Predicate != "cp\t1" ||
		string(r.CustomPredicate.Params) != `{"s":"v\t1","n":1e2}` {
		t.Errorf("parsed customPredicate = %+v, params=%s", r.CustomPredicate, string(r.CustomPredicate.Params))
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("Marshal(PolicySet): %v", err)
	}
	var roundTrip PolicySet
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("Unmarshal(PolicySet): %v", err)
	}
	if roundTrip.Description == nil || *roundTrip.Description != "set\ndesc" ||
		roundTrip.Deprecated == nil || !*roundTrip.Deprecated {
		t.Errorf("roundTrip set description/deprecated = %v/%v, want set\\ndesc/true", roundTrip.Description, roundTrip.Deprecated)
	}
	rtPol := roundTrip.Policies[0]
	if rtPol.Description == nil || *rtPol.Description != "pol\tdesc" ||
		rtPol.Deprecated == nil || *rtPol.Deprecated {
		t.Errorf("roundTrip policy description/deprecated = %v/%v, want pol\\tdesc/false", rtPol.Description, rtPol.Deprecated)
	}
	rtRule := rtPol.Rules[0]
	if rtRule.Description == nil || *rtRule.Description != "rule\ndesc" ||
		rtRule.Deprecated == nil || !*rtRule.Deprecated {
		t.Errorf("roundTrip rule description/deprecated = %v/%v, want rule\\ndesc/true", rtRule.Description, rtRule.Deprecated)
	}
}

func TestReadPolicySets_RefusesInvalidFormat(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantElem string
		wantText string
	}{
		{"non-array body", `{}`, "", "the body is not a JSON array"},
		{"non-object set", `[1]`, "", "record 0: the policy set is not a JSON object"},
		{"non-UUID policySetId", `[{"policySetId":"bad-id"}]`, "bad-id", "policySetId is not a UUID"},
		{"no-break-space-padded policySetId refused", `[{"policySetId":"\u00a0aaaaaaaa-0000-0000-0000-000000000001\u00a0"}]`,
			"\u00a0aaaaaaaa-0000-0000-0000-000000000001\u00a0", "policySetId is not a UUID"},
		{"DEL-padded policySetId refused", `[{"policySetId":"\u007faaaaaaaa-0000-0000-0000-000000000001"}]`,
			"\u007faaaaaaaa-0000-0000-0000-000000000001", "policySetId is not a UUID"},
		{"policySetId led by U+0021 refused", `[{"policySetId":"!aaaaaaaa-0000-0000-0000-000000000001"}]`,
			"!aaaaaaaa-0000-0000-0000-000000000001", "policySetId is not a UUID"},
		{"policySetId that is no UUID after trimming refused", `[{"policySetId":" bad-id "}]`, "bad-id",
			"policySetId is not a UUID"},
		{"no-break space policySetId refused", `[{"policySetId":"\u00a0"}]`, "\u00a0", "policySetId is not a UUID"},
		{"unknown type", `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","type":"OTHER"}]`,
			"aaaaaaaa-0000-0000-0000-000000000001", `type "OTHER" must be one of`},
		{"unknown status", `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","status":"BOGUS"}]`,
			"aaaaaaaa-0000-0000-0000-000000000001", `status "BOGUS" must be one of`},
		{"unknown set combiningAlgorithm", `[{"combiningAlgorithm":"BAD"}]`, "", `combiningAlgorithm "BAD" must be one of`},
		{"string deprecated rejected (no scalar coercion)", `[{"deprecated":"true"}]`, "", "deprecated must be a boolean"},
		{"number description rejected", `[{"description":123}]`, "", "description must be a string"},
		{"non-object iterate", `[{"iterate":[]}]`, "", "iterate must be a JSON object"},
		{"non-array policies", `[{"policies":{}}]`, "", "policies must be a JSON array"},
		{"null item in policies", `[{"policies":[null]}]`, "", "policies[0].the policy is not a JSON object"},
		{"non-UUID policyId", `[{"policies":[{"policyId":"bad"}]}]`, "bad", "policyId is not a UUID"},
		{"no-break-space-padded policyId refused",
			`[{"policies":[{"policyId":"bbbbbbbb-0000-0000-0000-000000000002\u00a0"}]}]`,
			"bbbbbbbb-0000-0000-0000-000000000002\u00a0", "policyId is not a UUID"},
		{"no-break-space-padded ruleId refused",
			`[{"policies":[{"rules":[{"ruleId":"\u00a0cccccccc-0000-0000-0000-000000000003","effect":"ALLOW"}]}]}]`,
			"\u00a0cccccccc-0000-0000-0000-000000000003", "ruleId is not a UUID"},
		{"unknown policy combiningAlgorithm", `[{"policies":[{"combiningAlgorithm":"BAD"}]}]`, "", `policies[0].combiningAlgorithm "BAD" must be one of`},
		{"null item in rules", `[{"policies":[{"rules":[null]}]}]`, "", "policies[0].rules[0].the rule is not a JSON object"},
		{"missing rule effect", `[{"policies":[{"rules":[{"ruleId":"cccccccc-0000-0000-0000-000000000003"}]}]}]`,
			"cccccccc-0000-0000-0000-000000000003", "effect is required"},
		{"null rule effect", `[{"policies":[{"rules":[{"effect":null}]}]}]`, "", "policies[0].rules[0].effect is required"},
		{"unknown rule effect", `[{"policies":[{"rules":[{"effect":"PERMIT"}]}]}]`, "", `effect "PERMIT" must be one of`},
		{"unknown ruleType", `[{"policies":[{"rules":[{"effect":"ALLOW","ruleType":"X"}]}]}]`, "", `ruleType "X" must be one of`},
		{"non-object customPredicate", `[{"policies":[{"rules":[{"effect":"ALLOW","customPredicate":"x"}]}]}]`, "", "customPredicate must be a JSON object"},
		{"non-object customPredicate.params", `[{"policies":[{"rules":[{"effect":"ALLOW","customPredicate":{"predicate":"p","params":[]}}]}]}]`, "", "customPredicate.params must be a JSON object"},
		{"null item in nested policySets", `[{"policySets":[null]}]`, "", "policySets[0].the policy set is not a JSON object"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, errs := ReadPolicySets([]byte(c.body))
			if got != nil || len(errs) == 0 {
				t.Fatalf("ReadPolicySets(%s) = %+v, errs %+v; want format error", c.body, got, errs)
			}
			if errs[0].Code != FormatInvalid || errs[0].Element != c.wantElem || !strings.Contains(errs[0].Text, c.wantText) {
				t.Errorf("ReadPolicySets(%s) err[0] = %+v, want FormatInvalid element=%q containing %q",
					c.body, errs[0], c.wantElem, c.wantText)
			}
		})
	}
}

func TestReadPolicySets_DoesNotRefuseDuplicateIDs(t *testing.T) {
	body := `[{"policySetId":"aaaaaaaa-0000-0000-0000-000000000001","policies":[{"policyId":"bbbbbbbb-0000-0000-0000-000000000002","rules":[{"ruleId":"cccccccc-0000-0000-0000-000000000003","effect":"ALLOW"},{"ruleId":"cccccccc-0000-0000-0000-000000000003","effect":"ALLOW"}]}]}]`
	got, errs := ReadPolicySets([]byte(body))
	if len(errs) != 0 || len(got) != 1 {
		t.Fatalf("ReadPolicySets(duplicate rule IDs) = %+v, errs %+v; want 1 set, no error (R4 runs after R17)", got, errs)
	}
}

func TestExcisePolicySets_PreservesUnknownAndImmutability(t *testing.T) {
	root := sets(t, `[{
		"policySetId":"root",
		"x":"root-unk",
		"policySets":[
			{"policySetId":"child1","x":"c1-unk","policySets":[
				{"policySetId":"grand","x":"g-unk"}
			]},
			{"policySetId":"child2","x":"c2-unk"}
		]
	}]`)[0]

	t.Run("no match returns nil excised", func(t *testing.T) {
		_, excised := ExcisePolicySets(&root, map[string]bool{"missing": true, "root": true})
		if excised != nil {
			t.Errorf("ExcisePolicySets(missing/root) excised = %+v, want nil", excised)
		}
	})
	t.Run("excises depth 3 without mutating original", func(t *testing.T) {
		updated, excised := ExcisePolicySets(&root, map[string]bool{"grand": true})
		if len(excised) != 1 || excised[0].PolicySetID != "grand" || string(excised[0].Unknown["x"]) != `"g-unk"` {
			t.Fatalf("excised = %+v, want grand with unknown", excised)
		}
		if len(updated.PolicySets[0].PolicySets) != 0 || string(updated.Unknown["x"]) != `"root-unk"` {
			t.Errorf("updated = %+v, want grand removed and root unknown kept", updated)
		}
		if len(root.PolicySets[0].PolicySets) != 1 {
			t.Errorf("original root was mutated: len(grand) = %d, want 1", len(root.PolicySets[0].PolicySets))
		}
	})
	t.Run("excises depth 2 child and keeps sibling", func(t *testing.T) {
		updated, excised := ExcisePolicySets(&root, map[string]bool{"child1": true})
		if len(excised) != 1 || excised[0].PolicySetID != "child1" || len(excised[0].PolicySets) != 1 {
			t.Fatalf("excised = %+v, want child1 with grand subtree", excised)
		}
		if len(updated.PolicySets) != 1 || updated.PolicySets[0].PolicySetID != "child2" {
			t.Errorf("updated.PolicySets = %+v, want only child2", updated.PolicySets)
		}
	})
}

func TestCollectAndResolveStatusesAndSimplifiedCheck(t *testing.T) {
	stored := sets(t, `[
		{"policySetId":"s1","status":"INACTIVE","type":"DEFAULT","policySets":[{"policySetId":"n1","status":"DRAFT","type":"SIMPLIFIED"}]},
		{"policySetId":"s2","status":"ACTIVE","type":"SIMPLIFIED"}
	]`)
	statuses := CollectSetStatuses(stored)
	wantStatuses := map[string]string{"s1": "INACTIVE", "n1": "DRAFT", "s2": "ACTIVE"}
	if !reflect.DeepEqual(statuses, wantStatuses) {
		t.Errorf("CollectSetStatuses = %+v, want %+v", statuses, wantStatuses)
	}

	incoming := sets(t, `[{"policySetId":"s1","policySets":[{"policySetId":"n1"},{"policySetId":"brand-new"}]}]`)
	ResolveImportStatuses(incoming, statuses)
	if incoming[0].Status != "INACTIVE" || incoming[0].PolicySets[0].Status != "DRAFT" || incoming[0].PolicySets[1].Status != "ACTIVE" {
		t.Errorf("ResolveImportStatuses = %q / %q / %q, want INACTIVE / DRAFT / ACTIVE",
			incoming[0].Status, incoming[0].PolicySets[0].Status, incoming[0].PolicySets[1].Status)
	}

	errs := FindStoredSimplifiedSetIDs(sets(t, `[{"policySetId":"s2","policySets":[{"policySetId":"n1"},{"policySetId":"n1"}]}]`), stored)
	wantErrs := []Error{
		{DuplicateElement, "s2", -1, "a SIMPLIFIED policy set is changed only through domainPolicies"},
		{DuplicateElement, "n1", -1, "a SIMPLIFIED policy set is changed only through domainPolicies"},
	}
	if !reflect.DeepEqual(errs, wantErrs) {
		t.Errorf("FindStoredSimplifiedSetIDs = %+v, want %+v", errs, wantErrs)
	}

	// Sets with policies/rules (non-set occurrences), explicit incoming status,
	// empty stored status, and incoming with no simplified collisions.
	storedRich := sets(t, `[
		{"policySetId":"s-def","status":"","type":"DEFAULT","policies":[{"policyId":"p1","rules":[{"ruleId":"r1"}]}]},
		{"policySetId":"s-simp","status":"ACTIVE","type":"SIMPLIFIED","policies":[{"policyId":"p2","rules":[{"ruleId":"r2"}]}]}
	]`)
	richStatuses := CollectSetStatuses(storedRich)
	if len(richStatuses) != 2 || richStatuses["s-def"] != "" || richStatuses["s-simp"] != "ACTIVE" {
		t.Errorf("CollectSetStatuses(rich) = %+v, want only policy set IDs", richStatuses)
	}
	incRich := sets(t, `[
		{"policySetId":"s-def","status":"","policies":[{"policyId":"p1","rules":[{"ruleId":"r1"}]}]},
		{"policySetId":"s-simp","status":"ARCHIVED"}
	]`)
	ResolveImportStatuses(incRich, richStatuses)
	if incRich[0].Status != "ACTIVE" || incRich[1].Status != "ARCHIVED" {
		t.Errorf("ResolveImportStatuses(rich) = %q / %q, want ACTIVE / ARCHIVED", incRich[0].Status, incRich[1].Status)
	}
	if noSimp := FindStoredSimplifiedSetIDs(sets(t, `[{"policySetId":"s-def","policies":[{"policyId":"p2","rules":[{"ruleId":"r2"}]}]}]`), storedRich); len(noSimp) != 0 {
		t.Errorf("FindStoredSimplifiedSetIDs(default only + policy/rule IDs) = %+v, want none", noSimp)
	}
	if noStoredSimp := FindStoredSimplifiedSetIDs(sets(t, `[{"policySetId":"s-def"}]`), sets(t, `[{"policySetId":"s-def","type":"DEFAULT"}]`)); len(noStoredSimp) != 0 {
		t.Errorf("FindStoredSimplifiedSetIDs(no stored simplified) = %+v, want none", noStoredSimp)
	}
}

func TestReadPolicySets_NullsPathsErrorsAndFullFields(t *testing.T) {
	t.Run("non-array body returns nil sets and error", func(t *testing.T) {
		got, errs := ReadPolicySets([]byte(`{"policySetId":"11111111-1111-4111-8111-111111111111"}`))
		if got != nil || len(errs) == 0 {
			t.Fatalf("ReadPolicySets(object) = %+v, errs %+v; want nil sets and error", got, errs)
		}
	})

	t.Run("explicit nulls and normalized optional fields on set, policy, rule", func(t *testing.T) {
		body := `[{
			"policySetId": "11111111-1111-4111-8111-111111111111",
			"name": "s\t1",
			"externalId": "ext\u00a01",
			"status": null,
			"type": null,
			"combiningAlgorithm": null,
			"iterate": null,
			"policySets": null,
			"policies": [{
				"policyId": "11111111-1111-4111-8111-111111111112",
				"name": "pol\n1",
				"description": "pdesc\t1",
				"deprecated": true,
				"rules": [{
					"ruleId": "11111111-1111-4111-8111-111111111113",
					"name": "rule\r1",
					"effect": "ALLOW",
					"customPredicate": {"predicate": "fn", "params": null}
				}, {
					"ruleId": "11111111-1111-4111-8111-111111111114",
					"effect": "DENY",
					"customPredicate": null
				}]
			}]
		}]`
		got, errs := ReadPolicySets([]byte(body))
		if len(errs) != 0 || len(got) != 1 {
			t.Fatalf("ReadPolicySets(nulls/fields) = %+v, errs %+v; want 1 set, no errs", got, errs)
		}
		s := got[0]
		if s.ExternalID != nil || s.Iterate != nil || s.Status != "" {
			t.Errorf("set = externalId %v iterate %v status %q, want nil, nil, ''", s.ExternalID, s.Iterate, s.Status)
		}
		p := s.Policies[0]
		if p.Name != "pol\n1" || p.Description == nil || *p.Description != "pdesc\t1" || p.Deprecated == nil || !*p.Deprecated {
			t.Errorf("policy = name %q desc %v dep %v, want 'pol\\n1', 'pdesc\\t1', true", p.Name, p.Description, p.Deprecated)
		}
		r0, r1 := p.Rules[0], p.Rules[1]
		if r0.Name == nil || *r0.Name != "rule\r1" || r0.CustomPredicate == nil || r0.CustomPredicate.Params != nil {
			t.Errorf("rule0 = name %v cp %+v, want 'rule\\r1' and nil params", r0.Name, r0.CustomPredicate)
		}
		if r1.CustomPredicate != nil {
			t.Errorf("rule1.CustomPredicate = %+v, want nil", r1.CustomPredicate)
		}
	})

	t.Run("error record index, element attribution, and path prefixing", func(t *testing.T) {
		body := `[
			{"policySetId":"11111111-1111-4111-8111-111111111111"},
			{
				"policySetId": "22222222-2222-4222-8222-222222222222",
				"status": 123,
				"target": 456,
				"policies": [
					"not-an-object",
					{
						"policyId": "33333333-3333-4333-8333-333333333333",
						"rules": [
							"bad-rule",
							{"ruleId": "44444444-4444-4444-8444-444444444444", "effect": "BAD"},
							{"effect": "BAD2"}
						]
					},
					{"combiningAlgorithm": "NOPE", "rules": "not-an-array"}
				],
				"policySets": [
					"not-a-set",
					{"policySetId": "55555555-5555-4555-8555-555555555555", "status": "NOPE"},
					{"type": "NOPE"}
				]
			},
			{"policySetId": 999, "policies": {}}
		]`
		_, errs := ReadPolicySets([]byte(body))
		has := func(record int, elem, substr string) bool {
			for _, e := range errs {
				if e.Record == record && e.Element == elem && strings.Contains(e.Text, substr) {
					return true
				}
			}
			return false
		}
		checks := []struct {
			record int
			elem   string
			substr string
		}{
			{1, "22222222-2222-4222-8222-222222222222", "policies[0].the policy is not a JSON object"},
			{1, "33333333-3333-4333-8333-333333333333", "rules[0].the rule is not a JSON object"},
			{1, "44444444-4444-4444-8444-444444444444", `effect "BAD"`},
			{1, "33333333-3333-4333-8333-333333333333", `rules[2].effect "BAD2"`},
			{1, "22222222-2222-4222-8222-222222222222", "policies[2].rules must be a JSON array"},
			{1, "22222222-2222-4222-8222-222222222222", "policySets[0].the policy set is not a JSON object"},
			{1, "55555555-5555-4555-8555-555555555555", `status "NOPE"`},
			{1, "22222222-2222-4222-8222-222222222222", `policySets[2].type "NOPE"`},
			{2, "", "record 2: policySetId must be a string"},
			{2, "", "record 2: policies must be a JSON array"},
		}
		for _, c := range checks {
			if !has(c.record, c.elem, c.substr) {
				t.Errorf("missing error (record=%d, elem=%q, substr=%q) in %+v", c.record, c.elem, c.substr, errs)
			}
		}
		// Own ID errors must not prepend ancestor path segments.
		for _, e := range errs {
			if e.Element == "44444444-4444-4444-8444-444444444444" && strings.Contains(e.Text, "rules[") {
				t.Errorf("rule with own ID should not include path prefix: %+v", e)
			}
			if e.Element == "55555555-5555-4555-8555-555555555555" && strings.Contains(e.Text, "policySets[") {
				t.Errorf("nested set with own ID should not include path prefix: %+v", e)
			}
		}
	})
}

func TestClonePolicySet_DeepCopiesEveryField(t *testing.T) {
	str := func(s string) *string { return &s }
	bVal := func(b bool) *bool { return &b }
	orig := PolicySet{
		PolicySetID:        "s1",
		Name:               "Set",
		Type:               "DEFAULT",
		Domain:             str("dom"),
		Component:          str("comp"),
		Status:             "ACTIVE",
		Target:             str("resourceType == 'A'"),
		CombiningAlgorithm: "DENY_UNLESS_PERMIT",
		ExternalID:         str("ext"),
		Description:        str("s-desc"),
		Deprecated:         bVal(true),
		Iterate: &Iterate{
			Foreach:            "x",
			CombiningAlgorithm: "DENY_OVERRIDES",
			Unknown:            map[string]json.RawMessage{"iu": json.RawMessage(`1`)},
		},
		Unknown: map[string]json.RawMessage{"su": json.RawMessage(`"a"`)},
		Policies: []Policy{{
			PolicyID:           "p1",
			Name:               "Pol",
			Target:             str("operation == 'READ'"),
			CombiningAlgorithm: "PERMIT_OVERRIDES",
			Description:        str("p-desc"),
			Deprecated:         bVal(false),
			Unknown:            map[string]json.RawMessage{"pu": json.RawMessage(`2`)},
			Rules: []Rule{{
				RuleID:           "r1",
				Name:             str("Rule"),
				RuleType:         "DEFAULT",
				Target:           str("true"),
				Condition:        str("true"),
				Effect:           "ALLOW",
				RSQLPredicate:    str("a==1"),
				SQLPredicate:     str("a=1"),
				MongoDBPredicate: str(`{"a":1}`),
				Predicate:        str("A.a.eq(1)"),
				Description:      str("r-desc"),
				Deprecated:       bVal(true),
				CustomPredicate: &CustomPredicate{
					Predicate: "cp",
					Params:    json.RawMessage(`{"k":"v"}`),
					Unknown:   map[string]json.RawMessage{"cu": json.RawMessage(`3`)},
				},
				Unknown: map[string]json.RawMessage{"ru": json.RawMessage(`4`)},
			}},
		}},
		PolicySets: []PolicySet{{
			PolicySetID: "child",
			Name:        "Child",
		}},
	}
	cloned := ClonePolicySet(&orig)
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("ClonePolicySet mismatch:\ngot  %+v\nwant %+v", cloned, orig)
	}
	// Mutate every pointer, slice, and map in orig and assert cloned is unchanged.
	*orig.Domain = "mut"
	*orig.Component = "mut"
	*orig.Target = "mut"
	*orig.ExternalID = "mut"
	*orig.Description = "mut"
	*orig.Deprecated = false
	orig.Iterate.Foreach = "mut"
	orig.Iterate.Unknown["iu"][0] = '9'
	orig.Unknown["su"][1] = 'z'
	*orig.Policies[0].Target = "mut"
	*orig.Policies[0].Description = "mut"
	*orig.Policies[0].Deprecated = true
	orig.Policies[0].Unknown["pu"][0] = '9'
	*orig.Policies[0].Rules[0].Name = "mut"
	*orig.Policies[0].Rules[0].RSQLPredicate = "mut"
	*orig.Policies[0].Rules[0].SQLPredicate = "mut"
	*orig.Policies[0].Rules[0].MongoDBPredicate = "mut"
	*orig.Policies[0].Rules[0].Predicate = "mut"
	*orig.Policies[0].Rules[0].Description = "mut"
	*orig.Policies[0].Rules[0].Deprecated = false
	orig.Policies[0].Rules[0].CustomPredicate.Params[2] = 'x'
	orig.Policies[0].Rules[0].CustomPredicate.Unknown["cu"][0] = '9'
	orig.Policies[0].Rules[0].Unknown["ru"][0] = '9'
	orig.PolicySets[0].Name = "mut"

	if *cloned.Domain != "dom" || *cloned.Component != "comp" || *cloned.Target != "resourceType == 'A'" ||
		*cloned.ExternalID != "ext" || *cloned.Description != "s-desc" || !*cloned.Deprecated ||
		cloned.Iterate.Foreach != "x" || string(cloned.Iterate.Unknown["iu"]) != `1` ||
		string(cloned.Unknown["su"]) != `"a"` ||
		*cloned.Policies[0].Target != "operation == 'READ'" || *cloned.Policies[0].Description != "p-desc" ||
		*cloned.Policies[0].Deprecated || string(cloned.Policies[0].Unknown["pu"]) != `2` ||
		*cloned.Policies[0].Rules[0].Name != "Rule" ||
		*cloned.Policies[0].Rules[0].RSQLPredicate != "a==1" ||
		*cloned.Policies[0].Rules[0].SQLPredicate != "a=1" ||
		*cloned.Policies[0].Rules[0].MongoDBPredicate != `{"a":1}` ||
		*cloned.Policies[0].Rules[0].Predicate != "A.a.eq(1)" ||
		*cloned.Policies[0].Rules[0].Description != "r-desc" || !*cloned.Policies[0].Rules[0].Deprecated ||
		string(cloned.Policies[0].Rules[0].CustomPredicate.Params) != `{"k":"v"}` ||
		string(cloned.Policies[0].Rules[0].CustomPredicate.Unknown["cu"]) != `3` ||
		string(cloned.Policies[0].Rules[0].Unknown["ru"]) != `4` ||
		cloned.PolicySets[0].Name != "Child" {
		t.Errorf("ClonePolicySet shared mutable state with original: %+v", cloned)
	}
	// Empty cloneUnknown preserves nil.
	empty := ClonePolicySet(&PolicySet{PolicySetID: "e"})
	if empty.Unknown != nil || empty.Policies != nil || empty.PolicySets != nil {
		t.Errorf("ClonePolicySet(empty) = %+v, want nil Unknown/Policies/PolicySets", empty)
	}
	// ExcisePolicySets on nil nested sets returns nil excised.
	_, exc := ExcisePolicySets(&PolicySet{PolicySetID: "only"}, map[string]bool{"x": true})
	if exc != nil {
		t.Errorf("ExcisePolicySets(nil children) = %+v, want nil", exc)
	}
}

func TestFindStoredSimplifiedSetIDs_AncestorAndDescendantMutations(t *testing.T) {
	const msg = "a SIMPLIFIED policy set is changed only through domainPolicies"

	cases := []struct {
		name     string
		stored   string
		incoming string
		wantIDs  []string
	}{
		{
			name:     "promoting DEFAULT child out of top-level SIMPLIFIED parent is refused",
			stored:   `[{"policySetId":"s-root","type":"SIMPLIFIED","policySets":[{"policySetId":"d-child","type":"DEFAULT"}]}]`,
			incoming: `[{"policySetId":"d-child","type":"DEFAULT"}]`,
			wantIDs:  []string{"s-root"},
		},
		{
			name:     "promoting DEFAULT grandchild out of nested SIMPLIFIED ancestor is refused",
			stored:   `[{"policySetId":"d-root","type":"DEFAULT","policySets":[{"policySetId":"s-mid","type":"SIMPLIFIED","policySets":[{"policySetId":"d-leaf","type":"DEFAULT"}]}]}]`,
			incoming: `[{"policySetId":"d-leaf","type":"DEFAULT"}]`,
			wantIDs:  []string{"s-mid"},
		},
		{
			name:     "replacing DEFAULT root holding nested SIMPLIFIED set is refused",
			stored:   `[{"policySetId":"d-root","type":"DEFAULT","policySets":[{"policySetId":"s-child","type":"SIMPLIFIED"}]}]`,
			incoming: `[{"policySetId":"d-root","type":"DEFAULT"}]`,
			wantIDs:  []string{"s-child"},
		},
		{
			name:     "promoting nested DEFAULT ancestor holding SIMPLIFIED grandchild is refused",
			stored:   `[{"policySetId":"d-root","type":"DEFAULT","policySets":[{"policySetId":"d-mid","type":"DEFAULT","policySets":[{"policySetId":"s-leaf","type":"SIMPLIFIED"}]}]}]`,
			incoming: `[{"policySetId":"d-mid","type":"DEFAULT"}]`,
			wantIDs:  []string{"s-leaf"},
		},
		{
			name:     "earlier promoted sibling does not short-circuit visiting later SIMPLIFIED sibling",
			stored:   `[{"policySetId":"d-root","type":"DEFAULT","policySets":[{"policySetId":"d1","type":"DEFAULT"},{"policySetId":"s1","type":"SIMPLIFIED","policySets":[{"policySetId":"d2","type":"DEFAULT"}]}]}]`,
			incoming: `[{"policySetId":"d1","type":"DEFAULT"},{"policySetId":"d2","type":"DEFAULT"}]`,
			wantIDs:  []string{"s1"},
		},
		{
			name:     "positive control: promoting DEFAULT sibling leaves nested SIMPLIFIED sibling untouched",
			stored:   `[{"policySetId":"d-root","type":"DEFAULT","policySets":[{"policySetId":"d-sib","type":"DEFAULT"},{"policySetId":"s-sib","type":"SIMPLIFIED"}]}]`,
			incoming: `[{"policySetId":"d-sib","type":"DEFAULT"}]`,
			wantIDs:  nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FindStoredSimplifiedSetIDs(sets(t, tc.incoming), sets(t, tc.stored))
			var want []Error
			for _, id := range tc.wantIDs {
				want = append(want, Error{Code: DuplicateElement, Element: id, Record: -1, Text: msg})
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("FindStoredSimplifiedSetIDs = %+v, want %+v", got, want)
			}
		})
	}
}

func TestReadPolicySets_NestedObjectFieldErrorPrefixes(t *testing.T) {
	body := `[{
		"policySetId": "11111111-1111-4111-8111-111111111111",
		"iterate": {"foreach": 123, "combiningAlgorithm": true},
		"policies": [{
			"policyId": "11111111-1111-4111-8111-111111111112",
			"rules": [{
				"ruleId": "11111111-1111-4111-8111-111111111113",
				"effect": "ALLOW",
				"customPredicate": {"predicate": 456, "params": "bad"}
			}]
		}]
	}]`
	_, errs := ReadPolicySets([]byte(body))
	want := []struct {
		elem string
		text string
	}{
		{"11111111-1111-4111-8111-111111111111", "iterate.foreach must be a string"},
		{"11111111-1111-4111-8111-111111111111", "iterate.combiningAlgorithm must be a string"},
		{"11111111-1111-4111-8111-111111111113", "customPredicate.predicate must be a string"},
		{"11111111-1111-4111-8111-111111111113", "customPredicate.params must be a JSON object"},
	}
	if len(errs) != len(want) {
		t.Fatalf("ReadPolicySets(nested bad types) = %+v, want %d errors", errs, len(want))
	}
	for i, w := range want {
		if errs[i].Element != w.elem || errs[i].Text != w.text {
			t.Errorf("errs[%d] = %+v, want element %q text %q", i, errs[i], w.elem, w.text)
		}
	}
}

func TestReadPolicySetObject(t *testing.T) {
	t.Run("minimal object defaults status ACTIVE and generates UUID", func(t *testing.T) {
		got, errs := ReadPolicySetObject([]byte(`{"name":"root\t1","unknownKey":1}`))
		if len(errs) > 0 {
			t.Fatalf("ReadPolicySetObject(minimal) errs = %+v, want none", errs)
		}
		if !IsUUID(got.PolicySetID) || got.Status != "ACTIVE" || got.Type != "DEFAULT" ||
			got.CombiningAlgorithm != "DENY_UNLESS_PERMIT" || got.Name != "root\t1" ||
			got.Target == nil || *got.Target != "true" || got.Domain != nil {
			t.Errorf("ReadPolicySetObject(minimal) = %+v, unexpected defaults", got)
		}
		if got.Policies != nil || got.PolicySets != nil {
			t.Errorf("absent child arrays = (%v, %v), want (nil, nil)", got.Policies, got.PolicySets)
		}
	})

	t.Run("preserves explicit status and empty child arrays while omitting null arrays", func(t *testing.T) {
		got, errs := ReadPolicySetObject([]byte(`{"policySetId":"AAAAAAAA-0000-0000-0000-000000000001","status":"DRAFT","domain":"billing","policies":[],"policySets":null}`))
		if len(errs) > 0 {
			t.Fatalf("ReadPolicySetObject() errs = %+v, want none", errs)
		}
		if got.PolicySetID != "aaaaaaaa-0000-0000-0000-000000000001" || got.Status != "DRAFT" || got.Domain == nil || *got.Domain != "billing" {
			t.Errorf("ReadPolicySetObject() = %+v", got)
		}
		if got.Policies == nil || len(got.Policies) != 0 || got.PolicySets != nil {
			t.Errorf("child slices = (policies=%v, policySets=%v), want ([], nil)", got.Policies, got.PolicySets)
		}
	})

	t.Run("refuses SIMPLIFIED, non-empty child arrays, invalid domain, and never leaks generated UUID", func(t *testing.T) {
		cases := []struct {
			name     string
			body     string
			wantElem string
			wantSub  string
		}{
			{"SIMPLIFIED type", `{"type":"SIMPLIFIED"}`, "", "SIMPLIFIED"},
			{"non-empty policies", `{"policies":[1,2,3]}`, "", "must not contain child entities"},
			{"non-empty policySets", `{"policySets":[{}]}`, "", "must not contain child entities"},
			{"large numeric policies array checked without decoding", `{"policies":[` + strings.Repeat("1,", 5000) + `1]}`, "", "must not contain child entities"},
			{"non-array policies", `{"policies":{}}`, "", "policies must be a JSON array"},
			{"domain over 128 bytes", `{"domain":"` + strings.Repeat("d", MaxDomainBytes+1) + `"}`, "", "domain must be"},
			{"domain with slash", `{"domain":"a/b"}`, "", "domain must be"},
			{"domain with control char", `{"domain":"a\nb"}`, "", "domain must be"},
			{"invalid status attributes explicit policySetId", `{"policySetId":"AAAAAAAA-0000-0000-0000-000000000001","status":"BOGUS"}`, "aaaaaaaa-0000-0000-0000-000000000001", "status"},
			{"non-object body", `[]`, "", "not a JSON object"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, errs := ReadPolicySetObject([]byte(tc.body))
				if len(errs) == 0 || got.PolicySetID != "" {
					t.Fatalf("ReadPolicySetObject(%s) = (%+v, %+v), want error", tc.name, got, errs)
				}
				if errs[0].Code != FormatInvalid || errs[0].Record != -1 || errs[0].Element != tc.wantElem ||
					!strings.Contains(errs[0].Text, tc.wantSub) || strings.HasPrefix(errs[0].Text, "record -1:") {
					t.Errorf("ReadPolicySetObject(%s) err[0] = %+v, want FORMAT_INVALID Record=-1 Element=%q containing %q",
						tc.name, errs[0], tc.wantElem, tc.wantSub)
				}
			})
		}
	})
}

func TestReadPolicySetPatch(t *testing.T) {
	const tid = "aaaaaaaa-0000-0000-0000-000000000001"
	t.Run("valid fields, unknown dropped, empty name ignored, spaces name preserved, null target ignored", func(t *testing.T) {
		p1, errs := ReadPolicySetPatch([]byte(`{"name":"","target":null,"status":"INACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","extra":1}`), tid)
		if len(errs) > 0 {
			t.Fatalf("ReadPolicySetPatch() errs = %+v", errs)
		}
		want1 := PolicySetPatch{Status: "INACTIVE", CombiningAlgorithm: "PERMIT_OVERRIDES"}
		if p1 != want1 {
			t.Errorf("ReadPolicySetPatch() = %+v, want %+v", p1, want1)
		}
		p2, errs := ReadPolicySetPatch([]byte(`{"name":" \t ","target":"x == 1"}`), tid)
		if len(errs) > 0 {
			t.Fatalf("ReadPolicySetPatch(spaces name) errs = %+v", errs)
		}
		if p2.Name != " \t " || p2.Target != "x == 1" {
			t.Errorf("ReadPolicySetPatch(spaces name) = %+v, want Name=\" \\t \" Target=\"x == 1\"", p2)
		}
		base := PolicySet{PolicySetID: tid, Name: "orig", Status: "ACTIVE", Type: "DEFAULT", Target: ptr("true"), CombiningAlgorithm: "DENY_UNLESS_PERMIT"}
		_, patched, changed, _, transErr, found := ApplyPolicySetPatch(&base, tid, p2)
		if !found || transErr != nil || !changed || patched.Name != " \t " || patched.Target == nil || *patched.Target != "x == 1" {
			t.Errorf("ApplyPolicySetPatch(p2) = (target=%+v, changed=%t, err=%v, found=%t), want verbatim Name=\" \\t \" and Target=\"x == 1\"",
				patched, changed, transErr, found)
		}
	})

	t.Run("field errors attribute targetID while whole-body errors are anonymous", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			body     string
			wantElem string
			wantSub  string
		}{
			{"empty target", `{"target":""}`, tid, "target must not be blank"},
			{"whitespace target", `{"target":" \t\n "}`, tid, "target must not be blank"},
			{"invalid status", `{"status":"UNKNOWN"}`, tid, "status"},
			{"invalid combiningAlgorithm", `{"combiningAlgorithm":"BAD"}`, tid, "combiningAlgorithm"},
			{"non-string name", `{"name":123}`, tid, "name must be a string"},
			{"non-object array", `[]`, "", "not a JSON object"},
			{"malformed JSON", `{"a":}`, "", "not valid JSON"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, errs := ReadPolicySetPatch([]byte(tc.body), tid)
				if len(errs) == 0 || errs[0].Code != FormatInvalid || errs[0].Record != -1 ||
					errs[0].Element != tc.wantElem || !strings.Contains(errs[0].Text, tc.wantSub) ||
					strings.HasPrefix(errs[0].Text, "record -1:") {
					t.Errorf("ReadPolicySetPatch(%s) = %+v, want FORMAT_INVALID Element=%q containing %q",
						tc.name, errs, tc.wantElem, tc.wantSub)
				}
			})
		}
	})
}

func TestValidateStatusTransition_MatrixAndDraftRules(t *testing.T) {
	withRule := &PolicySet{
		PolicySetID: "s1",
		Policies:    []Policy{{PolicyID: "p1", Rules: []Rule{{RuleID: "r1", Effect: "ALLOW"}}}},
	}
	validPairs := map[[2]string]bool{
		{"DRAFT", "DRAFT"}:       true,
		{"DRAFT", "INACTIVE"}:    true,
		{"INACTIVE", "DRAFT"}:    true,
		{"INACTIVE", "INACTIVE"}: true,
		{"INACTIVE", "ACTIVE"}:   true,
		{"ACTIVE", "INACTIVE"}:   true,
		{"ACTIVE", "ACTIVE"}:     true,
		{"ACTIVE", "ARCHIVED"}:   true,
		{"ARCHIVED", "ACTIVE"}:   true,
		{"ARCHIVED", "ARCHIVED"}: true,
	}
	for _, oldSt := range validStatuses {
		for _, newSt := range validStatuses {
			s := *withRule
			s.Status = oldSt
			err := ValidateStatusTransition(&s, newSt)
			wantOK := validPairs[[2]string{oldSt, newSt}]
			if (err == nil) != wantOK {
				t.Errorf("ValidateStatusTransition(%s -> %s) = %v, wantOK %t", oldSt, newSt, err, wantOK)
			}
		}
	}

	// DRAFT -> INACTIVE checks direct policies only.
	noPolicies := &PolicySet{PolicySetID: "s-nop", Status: "DRAFT"}
	if err := ValidateStatusTransition(noPolicies, "INACTIVE"); err == nil || !strings.Contains(err.Text, "no policies") {
		t.Errorf("ValidateStatusTransition(0 policies) = %v, want 'no policies'", err)
	}
	emptyPolicy := &PolicySet{PolicySetID: "s-nor", Status: "DRAFT", Policies: []Policy{{PolicyID: "p1"}}}
	if err := ValidateStatusTransition(emptyPolicy, "INACTIVE"); err == nil || !strings.Contains(err.Text, "no rules") {
		t.Errorf("ValidateStatusTransition(0 rules) = %v, want 'no rules'", err)
	}
	onlyNestedRules := &PolicySet{
		PolicySetID: "s-nested",
		Status:      "DRAFT",
		PolicySets:  []PolicySet{{PolicySetID: "child", Policies: []Policy{{PolicyID: "p1", Rules: []Rule{{RuleID: "r1"}}}}}},
	}
	if err := ValidateStatusTransition(onlyNestedRules, "INACTIVE"); err == nil || !strings.Contains(err.Text, "no policies") {
		t.Errorf("ValidateStatusTransition(only nested rules) = %v, want 'no policies'", err)
	}
}

func TestTreeHelpers_FindAppendPatchAndCaseInsensitiveNormalization(t *testing.T) {
	const sharedID = "aaaaaaaa-0000-0000-0000-000000000001"
	const otherRoot = "00000000-0000-0000-0000-000000000001"

	// Top-level-first precedence when nested set under earlier root shares ID with top-level set.
	all := []PolicySet{
		{
			PolicySetID: otherRoot,
			Name:        "outer",
			Status:      "ACTIVE",
			Type:        "DEFAULT",
			PolicySets:  []PolicySet{{PolicySetID: strings.ToUpper(sharedID), Name: "nested-copy", Status: "ACTIVE", Type: "DEFAULT"}},
		},
		{
			PolicySetID: strings.ToUpper(sharedID),
			Name:        "top-level-copy",
			Status:      "DRAFT",
			Type:        "DEFAULT",
		},
	}
	gotFound, ok := FindPolicySet(all, sharedID)
	if !ok || gotFound.Name != "top-level-copy" {
		t.Errorf("FindPolicySet(sharedID) = (%q, %t), want (top-level-copy, true)", gotFound.Name, ok)
	}
	statuses := CollectSetStatuses(all)
	if statuses[sharedID] != "DRAFT" {
		t.Errorf("CollectSetStatuses[sharedID] = %q, want DRAFT (top-level precedence)", statuses[sharedID])
	}

	// Case-insensitive ExcisePolicySets, ResolveImportStatuses, FindStoredSimplifiedSetIDs.
	excisedRoot, excised := ExcisePolicySets(&all[0], map[string]bool{sharedID: true})
	if len(excised) != 1 || len(excisedRoot.PolicySets) != 0 {
		t.Errorf("ExcisePolicySets(uppercase nested) = (kept=%d, excised=%d), want (0, 1)", len(excisedRoot.PolicySets), len(excised))
	}
	inc := []PolicySet{{PolicySetID: sharedID}}
	ResolveImportStatuses(inc, statuses)
	if inc[0].Status != "DRAFT" {
		t.Errorf("ResolveImportStatuses() status = %q, want DRAFT", inc[0].Status)
	}
	simpStored := []PolicySet{{PolicySetID: strings.ToUpper(sharedID), Type: "SIMPLIFIED"}}
	if simpErrs := FindStoredSimplifiedSetIDs([]PolicySet{{PolicySetID: sharedID}}, simpStored); len(simpErrs) != 1 {
		t.Errorf("FindStoredSimplifiedSetIDs(uppercase stored) = %+v, want 1 error", simpErrs)
	}

	// AppendChildPolicySet and ApplyPolicySetPatch: nested depth-2/3, SIMPLIFIED ancestor, no-op, non-mutation.
	tgt := "true"
	root := PolicySet{
		PolicySetID:        strings.ToUpper(otherRoot),
		Name:               "root",
		Status:             "ACTIVE",
		Type:               "DEFAULT",
		Domain:             ptr("dom"),
		Target:             &tgt,
		CombiningAlgorithm: "DENY_UNLESS_PERMIT",
		Unknown:            map[string]json.RawMessage{"k": json.RawMessage(`1`)},
		PolicySets: []PolicySet{{
			PolicySetID:        strings.ToUpper(sharedID),
			Name:               "child",
			Status:             "ACTIVE",
			Type:               "DEFAULT",
			Target:             &tgt,
			CombiningAlgorithm: "DENY_UNLESS_PERMIT",
		}},
	}
	newChild := PolicySet{PolicySetID: "cccccccc-0000-0000-0000-000000000001", Name: "grandchild", Status: "ACTIVE", Type: "DEFAULT"}
	appended, isSimp, found := AppendChildPolicySet(&root, sharedID, newChild)
	if !found || isSimp || len(appended.PolicySets[0].PolicySets) != 1 || len(root.PolicySets[0].PolicySets) != 0 {
		t.Errorf("AppendChildPolicySet() = (found=%t, isSimp=%t, newLen=%d, origLen=%d)",
			found, isSimp, len(appended.PolicySets[0].PolicySets), len(root.PolicySets[0].PolicySets))
	}

	// No-op patch returns changed=false and preserves resolved fields without mutating root.
	_, noopTarget, changed, isSimp, transErr, found := ApplyPolicySetPatch(&root, sharedID, PolicySetPatch{Name: "child", Status: "ACTIVE"})
	if !found || isSimp || transErr != nil || changed || noopTarget.Name != "child" {
		t.Errorf("ApplyPolicySetPatch(noop) = (found=%t, isSimp=%t, transErr=%v, changed=%t)", found, isSimp, transErr, changed)
	}

	// Real patch updates target and preserves Unknown on root.
	updRoot, updTarget, changed, isSimp, transErr, found := ApplyPolicySetPatch(&root, sharedID, PolicySetPatch{Name: "renamed", Status: "INACTIVE"})
	if !found || isSimp || transErr != nil || !changed || updTarget.Name != "renamed" || updTarget.Status != "INACTIVE" ||
		string(updRoot.Unknown["k"]) != "1" || root.PolicySets[0].Name != "child" {
		t.Errorf("ApplyPolicySetPatch(edit) failed: target=%+v, root=%+v", updTarget, root)
	}

	// SIMPLIFIED ancestor rejects both AppendChildPolicySet and ApplyPolicySetPatch.
	simpParent := root
	simpParent.Type = "SIMPLIFIED"
	if _, simp, ok := AppendChildPolicySet(&simpParent, sharedID, newChild); !ok || !simp {
		t.Errorf("AppendChildPolicySet(SIMPLIFIED ancestor) = (simp=%t, ok=%t), want (true, true)", simp, ok)
	}
	if _, _, _, simp, _, ok := ApplyPolicySetPatch(&simpParent, sharedID, PolicySetPatch{Name: "x"}); !ok || !simp {
		t.Errorf("ApplyPolicySetPatch(SIMPLIFIED ancestor) = (simp=%t, ok=%t), want (true, true)", simp, ok)
	}
}

func TestFindStoredSimplifiedSetIDs_IgnoresNonSetElementsWithSameID(t *testing.T) {
	const id = "aaaaaaaa-0000-0000-0000-000000000001"
	stored := sets(t, `[{"policySetId":"`+id+`","type":"SIMPLIFIED"}]`)
	incoming := sets(t, `[{"policySetId":"bbbbbbbb-0000-0000-0000-000000000001","type":"DEFAULT",`+
		`"policies":[{"policyId":"`+id+`","rules":[{"ruleId":"`+id+`","effect":"ALLOW"}]}]}]`)
	if got := FindStoredSimplifiedSetIDs(incoming, stored); len(got) != 0 {
		t.Errorf("FindStoredSimplifiedSetIDs(policy/rule sharing SIMPLIFIED set ID) = %+v, want none", got)
	}
}

func TestReadPolicySetObject_OptionalFieldsEmptyDomainAndSingleChildError(t *testing.T) {
	t.Run("reads optional fields, empty domain, null and non-null iterate, and empty policySets", func(t *testing.T) {
		body := `{
			"policySetId":"AAAAAAAA-0000-0000-0000-000000000001",
			"name":"full",
			"domain":"",
			"component":"comp\t1",
			"externalId":"ext\t1",
			"description":"desc\t1",
			"deprecated":true,
			"iterate":{"foreach":"item\t1","combiningAlgorithm":"PERMIT_OVERRIDES"},
			"policySets":[]
		}`
		got, errs := ReadPolicySetObject([]byte(body))
		if len(errs) > 0 {
			t.Fatalf("ReadPolicySetObject(full) errs = %+v, want none", errs)
		}
		if got.Domain == nil || *got.Domain != "" ||
			got.Component == nil || *got.Component != "comp\t1" ||
			got.ExternalID == nil || *got.ExternalID != "ext\t1" ||
			got.Description == nil || *got.Description != "desc\t1" ||
			got.Deprecated == nil || !*got.Deprecated ||
			got.Iterate == nil || got.Iterate.Foreach != "item\t1" || got.Iterate.CombiningAlgorithm != "PERMIT_OVERRIDES" ||
			got.PolicySets == nil || len(got.PolicySets) != 0 {
			t.Errorf("ReadPolicySetObject(full) = %+v", got)
		}

		nullIter, errs := ReadPolicySetObject([]byte(`{"iterate":null}`))
		if len(errs) > 0 || nullIter.Iterate != nil {
			t.Errorf("ReadPolicySetObject(iterate:null) = (%+v, %+v), want nil iterate and no errors", nullIter.Iterate, errs)
		}
	})

	t.Run("reports child entities error once when both policies and policySets are non-empty", func(t *testing.T) {
		_, errs := ReadPolicySetObject([]byte(`{"policies":[{}],"policySets":[{}]}`))
		want := []Error{{Code: FormatInvalid, Record: -1, Text: "policy set must not contain child entities"}}
		if !reflect.DeepEqual(errs, want) {
			t.Errorf("ReadPolicySetObject(both child arrays) = %+v, want %+v", errs, want)
		}
	})

	t.Run("refuses invalid UTF-8 object body", func(t *testing.T) {
		_, errs := ReadPolicySetObject([]byte("{\"name\":\"\xff\"}"))
		want := []Error{{Code: FormatInvalid, Record: -1, Text: "the body is not valid UTF-8"}}
		if !reflect.DeepEqual(errs, want) {
			t.Errorf("ReadPolicySetObject(invalid UTF-8) = %+v, want %+v", errs, want)
		}
	})
}

func TestValidateStatusTransition_UnknownStatusesAndExactErrorFields(t *testing.T) {
	withRule := &PolicySet{
		PolicySetID: "s1",
		Policies:    []Policy{{PolicyID: "p1", Rules: []Rule{{RuleID: "r1", Effect: "ALLOW"}}}},
	}

	cases := []struct {
		name      string
		target    *PolicySet
		newStatus string
		want      *Error
	}{
		{
			name:      "unknown current status to DRAFT",
			target:    &PolicySet{PolicySetID: "s1", Status: "BOGUS"},
			newStatus: "DRAFT",
			want:      &Error{Code: FormatInvalid, Element: "s1", Record: -1, Text: `can't change policy set status from "BOGUS" to "DRAFT"`},
		},
		{
			name:      "DRAFT to unknown target status",
			target:    &PolicySet{PolicySetID: "s1", Status: "DRAFT"},
			newStatus: "BOGUS",
			want:      &Error{Code: FormatInvalid, Element: "s1", Record: -1, Text: `can't change policy set status from "DRAFT" to "BOGUS"`},
		},
		{
			name:      "disallowed jump DRAFT to ACTIVE carries full Error metadata",
			target:    &PolicySet{PolicySetID: "s1", Status: "DRAFT", Policies: withRule.Policies},
			newStatus: "ACTIVE",
			want:      &Error{Code: FormatInvalid, Element: "s1", Record: -1, Text: `can't change policy set status from "DRAFT" to "ACTIVE"`},
		},
		{
			name:      "DRAFT to DRAFT without policies is allowed",
			target:    &PolicySet{PolicySetID: "s1", Status: "DRAFT"},
			newStatus: "DRAFT",
			want:      nil,
		},
		{
			name:      "DRAFT to INACTIVE without policies carries full Error metadata",
			target:    &PolicySet{PolicySetID: "s-nop", Status: "DRAFT"},
			newStatus: "INACTIVE",
			want:      &Error{Code: FormatInvalid, Element: "s-nop", Record: -1, Text: "can't change policy set status: there are no policies"},
		},
		{
			name:      "DRAFT to INACTIVE with empty policy carries full Error metadata",
			target:    &PolicySet{PolicySetID: "s-nor", Status: "DRAFT", Policies: []Policy{{PolicyID: "p1"}}},
			newStatus: "INACTIVE",
			want:      &Error{Code: FormatInvalid, Element: "s-nor", Record: -1, Text: "can't change policy set status: policies contain no rules"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ValidateStatusTransition(tc.target, tc.newStatus)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ValidateStatusTransition(%s -> %s) = %+v, want %+v", tc.target.Status, tc.newStatus, got, tc.want)
			}
		})
	}
}

func TestTreeHelpers_NestedFindMissingIDsAndSingleFieldPatches(t *testing.T) {
	all := []PolicySet{
		{
			PolicySetID: "r1",
			Name:        "root1",
			PolicySets: []PolicySet{
				{PolicySetID: "c1", Name: "child1"},
				{
					PolicySetID: "c2",
					Name:        "child2",
					PolicySets:  []PolicySet{{PolicySetID: "GC2", Name: "grandchild2"}},
				},
			},
		},
		{
			PolicySetID: "r2",
			Name:        "root2",
			PolicySets:  []PolicySet{{PolicySetID: "C3", Name: "child3"}},
		},
	}

	if got, ok := FindPolicySet(all, "c3"); !ok || got.Name != "child3" {
		t.Errorf("FindPolicySet(c3 in second root) = (%q, %t), want (child3, true)", got.Name, ok)
	}
	if got, ok := FindPolicySet(all, "gc2"); !ok || got.Name != "grandchild2" {
		t.Errorf("FindPolicySet(gc2 depth 3) = (%q, %t), want (grandchild2, true)", got.Name, ok)
	}
	if got, ok := FindPolicySet(all, "missing"); ok || got.PolicySetID != "" {
		t.Errorf("FindPolicySet(missing) = (%+v, %t), want (zero, false)", got, ok)
	}

	if upd, simp, found := AppendChildPolicySet(&all[0], "missing", PolicySet{PolicySetID: "new"}); found || simp || upd.PolicySetID != "" {
		t.Errorf("AppendChildPolicySet(missing) = (%+v, simp=%t, found=%t), want (zero, false, false)", upd, simp, found)
	}

	tgt := "true"
	base := PolicySet{
		PolicySetID:        "s1",
		Name:               "orig",
		Status:             "ACTIVE",
		Type:               "DEFAULT",
		Target:             &tgt,
		CombiningAlgorithm: "DENY_UNLESS_PERMIT",
	}

	if _, _, _, _, _, found := ApplyPolicySetPatch(&base, "missing", PolicySetPatch{Name: "x"}); found {
		t.Errorf("ApplyPolicySetPatch(missing) found = true, want false")
	}

	if updRoot, updTgt, changed, simp, transErr, found := ApplyPolicySetPatch(&base, "s1", PolicySetPatch{Status: "DRAFT"}); !found ||
		changed || simp || transErr == nil || transErr.Code != FormatInvalid || updRoot.PolicySetID != "" || updTgt.PolicySetID != "" {
		t.Errorf("ApplyPolicySetPatch(ACTIVE->DRAFT) = (root=%q, tgt=%q, changed=%t, simp=%t, err=%+v, found=%t), want transition error",
			updRoot.PolicySetID, updTgt.PolicySetID, changed, simp, transErr, found)
	}

	// Single-field change and no-op cases.
	if _, _, changed, _, transErr, found := ApplyPolicySetPatch(&base, "s1", PolicySetPatch{}); !found || transErr != nil || changed {
		t.Errorf("ApplyPolicySetPatch(empty) = (changed=%t, err=%v, found=%t), want (false, nil, true)", changed, transErr, found)
	}
	if _, _, changed, _, transErr, found := ApplyPolicySetPatch(&base, "s1", PolicySetPatch{Target: "true", CombiningAlgorithm: "DENY_UNLESS_PERMIT"}); !found || transErr != nil || changed {
		t.Errorf("ApplyPolicySetPatch(same target and alg) = (changed=%t, err=%v, found=%t), want (false, nil, true)", changed, transErr, found)
	}
	if _, updTgt, changed, _, transErr, found := ApplyPolicySetPatch(&base, "s1", PolicySetPatch{Name: "newName"}); !found || transErr != nil || !changed || updTgt.Name != "newName" || updTgt.Status != "ACTIVE" {
		t.Errorf("ApplyPolicySetPatch(name only) = (tgt=%+v, changed=%t, err=%v, found=%t)", updTgt, changed, transErr, found)
	}
	if _, updTgt, changed, _, transErr, found := ApplyPolicySetPatch(&base, "s1", PolicySetPatch{Status: "INACTIVE"}); !found || transErr != nil || !changed || updTgt.Status != "INACTIVE" || updTgt.Name != "orig" {
		t.Errorf("ApplyPolicySetPatch(status only) = (tgt=%+v, changed=%t, err=%v, found=%t)", updTgt, changed, transErr, found)
	}
	if _, updTgt, changed, _, transErr, found := ApplyPolicySetPatch(&base, "s1", PolicySetPatch{Target: "x == 1"}); !found || transErr != nil || !changed || updTgt.Target == nil || *updTgt.Target != "x == 1" {
		t.Errorf("ApplyPolicySetPatch(target only) = (tgt=%+v, changed=%t, err=%v, found=%t)", updTgt, changed, transErr, found)
	}
	if _, updTgt, changed, _, transErr, found := ApplyPolicySetPatch(&base, "s1", PolicySetPatch{CombiningAlgorithm: "PERMIT_OVERRIDES"}); !found || transErr != nil || !changed || updTgt.CombiningAlgorithm != "PERMIT_OVERRIDES" {
		t.Errorf("ApplyPolicySetPatch(alg only) = (tgt=%+v, changed=%t, err=%v, found=%t)", updTgt, changed, transErr, found)
	}

	nilTarget := base
	nilTarget.Target = nil
	if _, updTgt, changed, _, transErr, found := ApplyPolicySetPatch(&nilTarget, "s1", PolicySetPatch{Target: "x == 1"}); !found || transErr != nil || !changed || updTgt.Target == nil || *updTgt.Target != "x == 1" {
		t.Errorf("ApplyPolicySetPatch(nil target -> x == 1) = (tgt=%+v, changed=%t, err=%v, found=%t)", updTgt, changed, transErr, found)
	}
}

func TestExcisePolicySets_ZeroAllocsOnLeafAndLowerHelper(t *testing.T) {
	largeIDs := make(map[string]bool, 200)
	for i := range 200 {
		largeIDs["aaaaaaaa-0000-4000-8000-"+strings.Repeat("0", 12-len(strconv.Itoa(i)))+strconv.Itoa(i)] = true
	}
	leaf := PolicySet{PolicySetID: "bbbbbbbb-0000-4000-8000-000000000001", Name: "leaf"}
	nested := PolicySet{
		PolicySetID: "bbbbbbbb-0000-4000-8000-000000000002",
		Name:        "parent",
		PolicySets: []PolicySet{{
			PolicySetID: "CCCCCCCC-0000-4000-8000-000000000003",
			Name:        "child",
		}},
	}

	// Empty ids short-circuits cleanly.
	if upd, exc := ExcisePolicySets(&nested, nil); upd.PolicySetID != "" || exc != nil {
		t.Errorf("ExcisePolicySets(nil ids) = (%q, %+v), want zero", upd.PolicySetID, exc)
	}
	if upd, exc := ExcisePolicySetsLower(&nested, nil); upd.PolicySetID != "" || exc != nil {
		t.Errorf("ExcisePolicySetsLower(nil ids) = (%q, %+v), want zero", upd.PolicySetID, exc)
	}
	// Leaf root never rebuilds lowerIDs map (0 allocs even with 200 incoming IDs).
	if allocs := testing.AllocsPerRun(50, func() {
		upd, exc := ExcisePolicySets(&leaf, largeIDs)
		if upd.PolicySetID != "" || exc != nil {
			t.Fatalf("ExcisePolicySets(leaf) = (id=%q, len(excised)=%d), want (\"\", 0)", upd.PolicySetID, len(exc))
		}
	}); allocs != 0 {
		t.Errorf("ExcisePolicySets(leaf, 200 ids) allocs = %.1f, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		upd, exc := ExcisePolicySetsLower(&leaf, largeIDs)
		if upd.PolicySetID != "" || exc != nil {
			t.Fatalf("ExcisePolicySetsLower(leaf) = (id=%q, len(excised)=%d), want (\"\", 0)", upd.PolicySetID, len(exc))
		}
	}); allocs != 0 {
		t.Errorf("ExcisePolicySetsLower(leaf, 200 ids) allocs = %.1f, want 0", allocs)
	}
	// Mixed-case key in ExcisePolicySets matches uppercase nested child.
	updMixed, excMixed := ExcisePolicySets(&nested, map[string]bool{"CcCcCcCc-0000-4000-8000-000000000003": true})
	if len(excMixed) != 1 || excMixed[0].Name != "child" || len(updMixed.PolicySets) != 0 {
		t.Errorf("ExcisePolicySets(mixed-case key) = (kept=%d, exc=%d), want (0, 1)", len(updMixed.PolicySets), len(excMixed))
	}
	// ExcisePolicySetsLower matches uppercase nested child with pre-lowercased map without mutating input.
	matchLower := map[string]bool{"cccccccc-0000-4000-8000-000000000003": true}
	upd, exc := ExcisePolicySetsLower(&nested, matchLower)
	if len(exc) != 1 || exc[0].Name != "child" || len(upd.PolicySets) != 0 || len(nested.PolicySets) != 1 {
		t.Errorf("ExcisePolicySetsLower(uppercase nested) = (kept=%d, exc=%d, orig=%d), want (0, 1, 1)",
			len(upd.PolicySets), len(exc), len(nested.PolicySets))
	}
	// ExcisePolicySetsLower on non-matching nested set does not rebuild the 200-entry map (<= 1 alloc from ToLower on child ID).
	if allocs := testing.AllocsPerRun(50, func() {
		u, e := ExcisePolicySetsLower(&nested, largeIDs)
		if u.PolicySetID != "" || e != nil {
			t.Fatalf("ExcisePolicySetsLower(non-matching nested) = (id=%q, len(excised)=%d), want (\"\", 0)", u.PolicySetID, len(e))
		}
	}); allocs > 2 {
		t.Errorf("ExcisePolicySetsLower(non-matching nested, 200 ids) allocs = %.1f, want <= 2 (no map rebuild)", allocs)
	}
}

func TestCarryUnknownWithExcised_PreservesAncestorPaths(t *testing.T) {
	const (
		rootPID  = "10000000-0000-4000-8000-000000000001"
		midQID   = "10000000-0000-4000-8000-000000000002"
		sharedID = "10000000-0000-4000-8000-000000000003"
		promID   = "10000000-0000-4000-8000-000000000004"
	)

	// Parent P contains nested sharedID (with origin:"nested") and deeper Q -> promID (with origin:"deep").
	parentP := PolicySet{
		PolicySetID: rootPID,
		Name:        "ParentP",
		Type:        typeDefault,
		Status:      statusActive,
		PolicySets: []PolicySet{
			{
				PolicySetID: sharedID,
				Name:        "NestedName",
				Type:        typeDefault,
				Status:      statusActive,
				Unknown:     map[string]json.RawMessage{"origin": json.RawMessage(`"nested"`)},
			},
			{
				PolicySetID: midQID,
				Name:        "MidQ",
				Type:        typeDefault,
				Status:      statusActive,
				PolicySets: []PolicySet{
					{
						PolicySetID: promID,
						Name:        "PromotedOnly",
						Type:        typeDefault,
						Status:      statusActive,
						Unknown:     map[string]json.RawMessage{"origin": json.RawMessage(`"deep"`)},
					},
				},
			},
		},
	}

	// Top-level sharedID has different Name ("TopOld") and distinct unknown key origin:"top".
	topShared := PolicySet{
		PolicySetID: sharedID,
		Name:        "TopOld",
		Type:        typeDefault,
		Status:      statusActive,
		Unknown:     map[string]json.RawMessage{"origin": json.RawMessage(`"top"`)},
	}

	updP, excised := ExcisePolicySetsLowerWithAncestors(&parentP, map[string]bool{sharedID: true, promID: true})
	if len(excised) != 2 || len(updP.PolicySets) != 1 || len(updP.PolicySets[0].PolicySets) != 0 {
		t.Fatalf("ExcisePolicySetsLowerWithAncestors = (excised=%d, kept=%d), want (2, 1)", len(excised), len(updP.PolicySets))
	}
	if len(excised[0].Ancestors) != 1 || excised[0].Ancestors[0] != rootPID {
		t.Errorf("excised[0].Ancestors = %v, want [%s]", excised[0].Ancestors, rootPID)
	}
	if len(excised[1].Ancestors) != 2 || excised[1].Ancestors[0] != rootPID || excised[1].Ancestors[1] != midQID {
		t.Errorf("excised[1].Ancestors = %v, want [%s %s]", excised[1].Ancestors, rootPID, midQID)
	}

	// Importing top-level sharedID edited to Name:"NestedName" must match topShared by ancestor path ([]),
	// NOT the excised nested copy (ancestors [rootPID]), while pure promotion of promID carries origin:"deep".
	incoming := []PolicySet{
		{PolicySetID: sharedID, Name: "NestedName", Type: typeDefault, Status: statusActive},
		{PolicySetID: promID, Name: "PromotedEdited", Type: typeDefault, Status: statusActive},
	}
	CarryUnknownWithExcised([]PolicySet{topShared}, excised, incoming)
	if got := string(incoming[0].Unknown["origin"]); got != `"top"` {
		t.Errorf("top-level sharedID origin = %s, want %q (must not steal excised nested metadata)", got, `"top"`)
	}
	if got := string(incoming[1].Unknown["origin"]); got != `"deep"` {
		t.Errorf("promoted promID origin = %s, want %q", got, `"deep"`)
	}
}

func TestReadPolicySets_ParityDomainExternalIDAndRuleOperationCondition(t *testing.T) {
	t.Run("absent domain stays nil and omitted in JSON while explicit empty domain is preserved", func(t *testing.T) {
		body := `[
			{"policySetId":"11111111-1111-4111-8111-111111111111","name":"absent"},
			{"policySetId":"11111111-1111-4111-8111-111111111112","name":"empty","domain":""}
		]`
		got, errs := ReadPolicySets([]byte(body))
		if len(errs) != 0 || len(got) != 2 {
			t.Fatalf("ReadPolicySets(domains) = (%+v, %+v)", got, errs)
		}
		if got[0].Domain != nil || got[1].Domain == nil || *got[1].Domain != "" {
			t.Fatalf("domains = (%v, %v), want (nil, ptr(\"\"))", got[0].Domain, got[1].Domain)
		}
		raw0 := mustMarshal(t, got[0])
		raw1 := mustMarshal(t, got[1])
		if strings.Contains(raw0, `"domain"`) {
			t.Errorf("absent domain marshaled with domain key: %s", raw0)
		}
		if !strings.Contains(raw1, `"domain":""`) {
			t.Errorf("explicit empty domain marshaled without domain:\"\": %s", raw1)
		}

		objAbsent, errs := ReadPolicySetObject([]byte(`{"name":"obj-absent"}`))
		if len(errs) != 0 || objAbsent.Domain != nil || strings.Contains(mustMarshal(t, objAbsent), `"domain"`) {
			t.Errorf("ReadPolicySetObject(absent domain) = (%+v, %+v), want nil/omitted", objAbsent, errs)
		}
		objEmpty, errs := ReadPolicySetObject([]byte(`{"name":"obj-empty","domain":""}`))
		if len(errs) != 0 || objEmpty.Domain == nil || *objEmpty.Domain != "" || !strings.Contains(mustMarshal(t, objEmpty), `"domain":""`) {
			t.Errorf("ReadPolicySetObject(empty domain) = (%+v, %+v), want ptr(\"\")", objEmpty, errs)
		}
	})

	t.Run("ReadPolicySets drops externalId even when non-string while ReadPolicySetObject preserves it", func(t *testing.T) {
		got, errs := ReadPolicySets([]byte(`[{"policySetId":"11111111-1111-4111-8111-111111111111","externalId":{"nested":123}}]`))
		if len(errs) != 0 || len(got) != 1 || got[0].ExternalID != nil {
			t.Errorf("ReadPolicySets(non-string externalId) = (%+v, %+v), want accepted with nil ExternalID", got, errs)
		}
		obj, errs := ReadPolicySetObject([]byte(`{"name":"obj","externalId":"ext-keep"}`))
		if len(errs) != 0 || obj.ExternalID == nil || *obj.ExternalID != "ext-keep" {
			t.Errorf("ReadPolicySetObject(externalId) = (%+v, %+v), want ExternalID=ext-keep", obj, errs)
		}
	})

	t.Run("ReadPolicySets refuses operation operand in top-level, nested, and boundary rule conditions", func(t *testing.T) {
		exactPrefix := "resource.big == '"
		exactSuffix := "' AND operation == 'READ'"
		exactLimitCond := exactPrefix + strings.Repeat("a", MaxExprCharsForSizing-len(exactPrefix)-len(exactSuffix)) + exactSuffix

		refused := []struct {
			name string
			body string
		}{
			{"top-level rule condition", `[{"policySetId":"11111111-1111-4111-8111-111111111111","policies":[{"policyId":"11111111-1111-4111-8111-111111111112","rules":[{"ruleId":"11111111-1111-4111-8111-111111111113","effect":"ALLOW","condition":"operation == 'READ'"}]}]}]`},
			{"nested policySet rule condition", `[{"policySetId":"11111111-1111-4111-8111-111111111111","policySets":[{"policySetId":"11111111-1111-4111-8111-111111111114","policies":[{"policyId":"11111111-1111-4111-8111-111111111112","rules":[{"ruleId":"11111111-1111-4111-8111-111111111113","effect":"ALLOW","condition":"operation == 'READ#1' AND ']' == resource.x"}]}]}]}]`},
			{"line-break after space in IN condition", `[{"policySetId":"11111111-1111-4111-8111-111111111111","policies":[{"policyId":"11111111-1111-4111-8111-111111111112","rules":[{"ruleId":"11111111-1111-4111-8111-111111111113","effect":"ALLOW","condition":"operation IN \n1,2,3"}]}]}]`},
			{"exact MaxExprCharsForSizing boundary condition", `[{"policySetId":"11111111-1111-4111-8111-111111111111","policies":[{"policyId":"11111111-1111-4111-8111-111111111112","rules":[{"ruleId":"11111111-1111-4111-8111-111111111113","effect":"ALLOW","condition":"` + exactLimitCond + `"}]}]}]`},
		}
		for _, tc := range refused {
			t.Run("refuses_"+tc.name, func(t *testing.T) {
				got, errs := ReadPolicySets([]byte(tc.body))
				if got != nil || len(errs) != 1 || errs[0].Code != FormatInvalid || !strings.Contains(errs[0].Text, "operation is not supported in condition") {
					t.Errorf("ReadPolicySets(%s) = (%v, %+v), want FORMAT_INVALID referencing operation", tc.name, got, errs)
				}
			})
		}

		// Positive controls: operation == 'READ' in Policy.Target / Rule.Target and
		// 'subject allowed' in Rule.Condition are accepted.
		accepted := `[{"policySetId":"11111111-1111-4111-8111-111111111111","policies":[{"policyId":"11111111-1111-4111-8111-111111111112","target":"operation == 'READ'","rules":[{"ruleId":"11111111-1111-4111-8111-111111111113","effect":"ALLOW","target":"operation == 'READ'","condition":"subject allowed 'READ' on resource"}]}]}]`
		if got, errs := ReadPolicySets([]byte(accepted)); len(errs) != 0 || len(got) != 1 {
			t.Errorf("ReadPolicySets(operation in target + subject allowed in condition) = (%+v, %+v), want accepted", got, errs)
		}
	})
}
