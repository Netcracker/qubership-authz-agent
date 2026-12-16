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
	"strings"
	"testing"

	"authz-agent/internal/acconfig"
)

const viewer = `"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_Viewer"]`

func TestReadPoliciesRefusesABody(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []Error
	}{
		{"not UTF-8", "[{\"component\":\"\xff\"}]",
			[]Error{{FormatInvalid, "", -1, "the body is not valid UTF-8"}}},
		{"two values", `[] []`,
			[]Error{{FormatInvalid, "", -1, "the body is not valid JSON: it holds 2 values"}}},
		{"an object", `{}`,
			[]Error{{FormatInvalid, "", -1, "the body is not a JSON array"}}},
		{"null", `null`,
			[]Error{{FormatInvalid, "", -1, "the body is not a JSON array"}}},
		{"65 levels", strings.Repeat("[", 65) + strings.Repeat("]", 65),
			[]Error{{FormatInvalid, "", -1, "the body nests deeper than 64 levels"}}},
		{"a null record", `[null]`,
			[]Error{{FormatInvalid, "", 0, "record 0: the record is not a JSON object"}}},
		{"a record of another case", `[{"Component":"c","resourceType":"R","operation":"READ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component is required"}}},
		{"a blank component", `[{"component":" \t","resourceType":"R","operation":"READ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component is blank"}}},
		{"a condition that is a number", `[{` + viewer + `,"condition":1}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: condition must be a string"}}},
		{"a role that is a number", `[{"component":"c","resourceType":"R","operation":"READ","roles":[1]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: roles must be an array of strings"}}},
		{"a role that is null", `[{"component":"c","resourceType":"R","operation":"READ","roles":["a",null]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: roles must be an array of strings"}}},
		{"no subject", `[{"component":"c","resourceType":"R","operation":"READ","roles":[],"allowM2MAccess":false}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: the record names no subject: roles and serviceAccounts are empty and allowM2MAccess is not true"}}},
		{"an id that is not a UUID", `[{` + viewer + `,"id":"R1","condition":1}]`,
			[]Error{
				{FormatInvalid, "R1", 0, "id is not a UUID"},
				{FormatInvalid, "R1", 0, "condition must be a string"},
			}},
		{"an id that is a number", `[{` + viewer + `,"id":1}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: id must be a string"}}},
		{"an error of a record with an id", `[{` + viewer + `,"id":"AAAAAAAA-0000-0000-0000-000000000001","reason":true}]`,
			[]Error{{FormatInvalid, "aaaaaaaa-0000-0000-0000-000000000001", 0, "reason must be a string"}}},
		{"predicates without mongodbPredicate", `[{` + viewer + `,"predicates":{}}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: predicates.mongodbPredicate must be a non-empty string"}}},
		{"predicates with an empty mongodbPredicate", `[{` + viewer + `,"predicates":{"mongodbPredicate":""}}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: predicates.mongodbPredicate must be a non-empty string"}}},
		{"predicates with a mongodbPredicate that is a number", `[{` + viewer + `,"predicates":{"mongodbPredicate":5}}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: predicates.mongodbPredicate must be a non-empty string"}}},
		{"predicates that are an array", `[{` + viewer + `,"predicates":[]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: predicates must be a JSON object"}}},
		{"errors of two records", `[{"resourceType":"R","operation":"READ","roles":["a"]},{` + viewer + `,"rsqlPredicate":[]}]`,
			[]Error{
				{FormatInvalid, "", 0, "record 0: component is required"},
				{FormatInvalid, "", 1, "record 1: rsqlPredicate must be a string"},
			}},
		{"an id of a refused record that a later record repeats", `[{` + viewer + `,"id":"` + id1 + `","reason":1},` +
			`{` + viewer + `,"id":"` + id1 + `"}]`,
			[]Error{{FormatInvalid, id1, 0, "reason must be a string"}}},
		{"an id two records share", `[{` + viewer + `,"id":"aaaaaaaa-0000-0000-0000-000000000001"},` +
			`{` + viewer + `,"id":"AAAAAAAA-0000-0000-0000-000000000001"}]`,
			[]Error{{DuplicateElement, "aaaaaaaa-0000-0000-0000-000000000001", 1, "records 0 and 1 have this id"}}},
		{"resourceType ALL with concrete component", `[{"component":"c","resourceType":"ALL","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: resourceType ALL is allowed only when component is ALL"}}},
		{"resourceType ALL with lowercase all component", `[{"component":"all","resourceType":"ALL","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: resourceType ALL is allowed only when component is ALL"}}},
		{"resourceType ALL with padded ALL component", `[{"component":" ALL ","resourceType":"ALL","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: resourceType ALL is allowed only when component is ALL"}}},
		{"component ALL with concrete resourceType", `[{"component":"ALL","resourceType":"R","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: resourceType must be ALL when component is ALL"}}},
		{"component ALL with lowercase resourceType all", `[{"component":"ALL","resourceType":"all","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: resourceType must be ALL when component is ALL"}}},
		{"component ALL with padded resourceType ALL", `[{"component":"ALL","resourceType":" ALL ","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: resourceType must be ALL when component is ALL"}}},
		{"component ALL with wildcard resourceType", `[{"component":"ALL","resourceType":"*","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: resourceType must be ALL when component is ALL"}}},
		{"component ALL with concrete operation", `[{"component":"ALL","resourceType":"ALL","operation":"READ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: operation must be ALL when component is ALL"}}},
		{"component ALL with lowercase operation all", `[{"component":"ALL","resourceType":"ALL","operation":"all","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: operation must be ALL when component is ALL"}}},
		{"component ALL with padded operation ALL", `[{"component":"ALL","resourceType":"ALL","operation":" ALL ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: operation must be ALL when component is ALL"}}},
		{"component ALL with empty condition", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"],"condition":""}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: condition is not allowed when component is ALL"}}},
		{"component ALL with condition", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"],"condition":"x == 1"}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: condition is not allowed when component is ALL"}}},
		{"component ALL with empty rsqlPredicate", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"],"rsqlPredicate":""}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: rsqlPredicate is not allowed when component is ALL"}}},
		{"component ALL with rsqlPredicate", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"],"rsqlPredicate":"a==1"}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: rsqlPredicate is not allowed when component is ALL"}}},
		{"component ALL with predicates", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"],"predicates":{"mongodbPredicate":"{}"}}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: predicates is not allowed when component is ALL"}}},
		{"component ALL with empty predicates object", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"],"predicates":{}}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: predicates is not allowed when component is ALL"}}},
		{"component ALL with empty predicates.mongodbPredicate", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"],"predicates":{"mongodbPredicate":""}}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: predicates is not allowed when component is ALL"}}},
		{"component ALL with non-object predicates", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"],"predicates":[]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: predicates must be a JSON object"}}},
		{"component ALL with top-level mongodbPredicate", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"],"mongodbPredicate":"{}"}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: mongodbPredicate is not allowed when component is ALL"}}},
		{"component ALL with empty top-level mongodbPredicate", `[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["a"],"mongodbPredicate":""}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: mongodbPredicate is not allowed when component is ALL"}}},
		{"component ALL reports all global policy violations together",
			`[{"component":"ALL","resourceType":"R","operation":"READ","roles":["a"],"condition":"","rsqlPredicate":"","predicates":{"mongodbPredicate":"{}"},"mongodbPredicate":"{}"}]`,
			[]Error{
				{FormatInvalid, "", 0, "record 0: resourceType must be ALL when component is ALL"},
				{FormatInvalid, "", 0, "record 0: operation must be ALL when component is ALL"},
				{FormatInvalid, "", 0, "record 0: condition is not allowed when component is ALL"},
				{FormatInvalid, "", 0, "record 0: rsqlPredicate is not allowed when component is ALL"},
				{FormatInvalid, "", 0, "record 0: predicates is not allowed when component is ALL"},
				{FormatInvalid, "", 0, "record 0: mongodbPredicate is not allowed when component is ALL"},
			}},
		{"missing component with resourceType ALL reports only missing component",
			`[{"resourceType":"ALL","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component is required"}}},
		{"component ALL with missing resourceType and blank operation reports only field errors",
			`[{"component":"ALL","operation":" ","roles":["a"]}]`,
			[]Error{
				{FormatInvalid, "", 0, "record 0: resourceType is required"},
				{FormatInvalid, "", 0, "record 0: operation is blank"},
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			records, errs := ReadPolicies([]byte(c.body))
			if !reflect.DeepEqual(errs, c.want) || records != nil {
				t.Errorf("ReadPolicies(%q) = %v,\n%+v\nwant nil,\n%+v", c.body, records, errs, c.want)
			}
		})
	}
}

func TestReadPoliciesRefusesABodyThatIsNotJSON(t *testing.T) {
	_, errs := ReadPolicies([]byte(`[{]`))
	if len(errs) != 1 || errs[0].Code != FormatInvalid || errs[0].Record != -1 ||
		!strings.HasPrefix(errs[0].Text, "the body is not valid JSON: ") {
		t.Errorf("ReadPolicies(`[{]`) errors = %+v, want one FORMAT_INVALID about the body that says it is not valid JSON",
			errs)
	}
}

// TestReadPoliciesRefusesARoleTheTargetCannotCarry covers the values of roles
// and serviceAccounts that [Build] could not write into a rule target as
// they are, or that a reader of the target would read as no role.
func TestReadPoliciesRefusesARoleTheTargetCannotCarry(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  string
	}{
		{"a space", ` `, `is empty or holds only white space and control characters`},
		{"a tab", "\t", `is empty or holds only white space and control characters`},
		{"a control character Build trims", "\u0001", `is empty or holds only white space and control characters`},
		{"a no-break space the agent trims", " ", `is empty or holds only white space and control characters`},
		{"a quote", `ROLE_a'b`, `holds "'"`},
		{"OR between spaces", `a OR b`, `holds " OR "`},
		{"an unclosed parenthesis", `Viewer(`, `holds 1 "(" and 0 ")"`},
		{"an unopened parenthesis", `a)`, `holds 0 "(" and 1 ")"`},
	}
	for _, c := range cases {
		for _, member := range []string{"roles", "serviceAccounts"} {
			t.Run(c.name+" in "+member, func(t *testing.T) {
				value, _ := json.Marshal(c.value)
				body := `[{"component":"c","resourceType":"R","operation":"READ","allowM2MAccess":true,"` +
					member + `":["x",` + string(value) + `]}]`
				want := []Error{{FormatInvalid, "", 0, "record 0: " + member + "[1] " + c.want}}
				if _, errs := ReadPolicies([]byte(body)); !reflect.DeepEqual(errs, want) {
					t.Errorf("ReadPolicies(%q) errors =\n%+v\nwant\n%+v", body, errs, want)
				}
			})
		}
	}
}

func TestReadPoliciesAcceptsABody(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"64 levels", `[{` + viewer + `,"x":` + strings.Repeat("[", 62) + strings.Repeat("]", 62) + `}]`,
			`[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_Viewer"],"serviceAccounts":null,` +
				`"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
				`"applicableForFrontend":null,"id":null,"predicate":null,"sqlPredicate":null,"mongodbPredicate":null}]`},
		{"every member", `[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_M2M"],` +
			`"serviceAccounts":["s"],"allowM2MAccess":false,"condition":" x ","rsqlPredicate":"a==1",` +
			`"predicates":{"mongodbPredicate":"{}"},"reason":"why","applicableForFrontend":true,` +
			`"id":"AAAAAAAA-0000-0000-0000-000000000001","predicate":"p","sqlPredicate":"a = 1",` +
			`"mongodbPredicate":"","unknown":1e400}]`,
			`[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_M2M"],"serviceAccounts":["s"],` +
				`"allowM2MAccess":false,"condition":" x ","rsqlPredicate":"a==1","predicates":{"mongodbPredicate":"{}"},` +
				`"reason":"why","applicableForFrontend":true,"id":"aaaaaaaa-0000-0000-0000-000000000001",` +
				`"predicate":"p","sqlPredicate":"a = 1","mongodbPredicate":""}]`},
		{"null members", `[{` + viewer + `,"condition":null,"predicates":null,"roles":null,"serviceAccounts":["s"]}]`,
			`[{"component":"c","resourceType":"R","operation":"READ","roles":null,"serviceAccounts":["s"],` +
				`"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
				`"applicableForFrontend":null,"id":null,"predicate":null,"sqlPredicate":null,"mongodbPredicate":null}]`},
		{"roles the target carries", `[{"component":"c","resourceType":"R","operation":"READ",` +
			`"roles":[")(","ROLE_admin(eu)","a,b"," ROLE_M2M "]}]`,
			`[{"component":"c","resourceType":"R","operation":"READ","roles":[")(","ROLE_admin(eu)","a,b"," ROLE_M2M "],` +
				`"serviceAccounts":null,"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,` +
				`"reason":null,"applicableForFrontend":null,"id":null,"predicate":null,"sqlPredicate":null,` +
				`"mongodbPredicate":null}]`},
		{"ROLE_M2M as the only subject", `[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_M2M"]}]`,
			`[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_M2M"],"serviceAccounts":null,` +
				`"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
				`"applicableForFrontend":null,"id":null,"predicate":null,"sqlPredicate":null,"mongodbPredicate":null}]`},
		{"global ALL policy with null predicates", `[{"component":"ALL","resourceType":"ALL","operation":"ALL",` +
			`"roles":["ROLE_Admin"],"condition":null,"rsqlPredicate":null,"predicates":null,"mongodbPredicate":null}]`,
			`[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["ROLE_Admin"],"serviceAccounts":null,` +
				`"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
				`"applicableForFrontend":null,"id":null,"predicate":null,"sqlPredicate":null,"mongodbPredicate":null}]`},
		{"operation ALL on concrete resourceType with predicates", `[{"component":"c","resourceType":"R","operation":"ALL",` +
			`"roles":["ROLE_Viewer"],"condition":"x == 1","rsqlPredicate":"a==1","predicates":{"mongodbPredicate":"{}"}}]`,
			`[{"component":"c","resourceType":"R","operation":"ALL","roles":["ROLE_Viewer"],"serviceAccounts":null,` +
				`"allowM2MAccess":null,"condition":"x == 1","rsqlPredicate":"a==1","predicates":{"mongodbPredicate":"{}"},` +
				`"reason":null,"applicableForFrontend":null,"id":null,"predicate":null,"sqlPredicate":null,"mongodbPredicate":null}]`},
		{"non-exact ALL spellings on component and resourceType are concrete values",
			`[{"component":"all","resourceType":" ALL ","operation":"*","roles":["ROLE_Viewer"],"condition":"x == 1"}]`,
			`[{"component":"all","resourceType":" ALL ","operation":"*","roles":["ROLE_Viewer"],"serviceAccounts":null,` +
				`"allowM2MAccess":null,"condition":"x == 1","rsqlPredicate":null,"predicates":null,"reason":null,` +
				`"applicableForFrontend":null,"id":null,"predicate":null,"sqlPredicate":null,"mongodbPredicate":null}]`},
		{"an empty body", ` [ ] `, `[]`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			records, errs := ReadPolicies([]byte(c.body))
			if got := mustMarshal(t, records); errs != nil || got != c.want {
				t.Errorf("ReadPolicies(%q) =\n%s, %+v\nwant\n%s, no error", c.body, got, errs, c.want)
			}
		})
	}
}

func TestReadPIPsRefusesADeclaration(t *testing.T) {
	long := strings.Repeat("a", 257)
	cases := []struct {
		name string
		body string
		want []Error
	}{
		{"an object", `{}`, []Error{{FormatInvalid, "", -1, "the body is not a JSON array"}}},
		{"a record that is not an object", `[[]]`,
			[]Error{{FormatInvalid, "", 0, "record 0: the record is not a JSON object"}}},
		{"no name", `[{"url":"u"}]`, []Error{{FormatInvalid, "", 0, "record 0: name is required"}}},
		{"a name that is null", `[{"name":null}]`, []Error{{FormatInvalid, "", 0, "record 0: name is required"}}},
		{"an error of the second record", `[{"name":"a"},{"name":"b","url":1}]`,
			[]Error{{FormatInvalid, "b", 1, "url must be a string"}}},
		{"two errors of decoded members", `[{"name":"n","query":[],"cacheable":1}]`,
			[]Error{
				{FormatInvalid, "n", 0, "query must be a JSON object of strings"},
				{FormatInvalid, "n", 0, "cacheable must be a boolean"},
			}},
		{"an empty name", `[{"name":""}]`, []Error{{FormatInvalid, "", 0, "record 0: name is empty"}}},
		{"a name that is not a string", `[{"name":1}]`, []Error{{FormatInvalid, "", 0, "record 0: name must be a string"}}},
		{"an error of a declaration whose name has 256 characters", `[{"name":"` + long[1:] + `","url":1}]`,
			[]Error{{FormatInvalid, long[1:], 0, "url must be a string"}}},
		{"a name of 257 characters", `[{"name":"` + long + `"}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: name is 257 characters long, longer than 256"}}},
		{"a name with U+0000", `[{"name":"a\u0000"}]`,
			[]Error{{FormatInvalid, "a\u0000", 0, "name holds a control character"}}},
		{"a url that is a number", `[{"name":"n","url":1}]`, []Error{{FormatInvalid, "n", 0, "url must be a string"}}},
		{"a domain that is a number", `[{"name":"n","domain":1}]`, []Error{{FormatInvalid, "n", 0, "domain must be a string"}}},
		{"a query of numbers", `[{"name":"n","query":{"q":1}}]`,
			[]Error{{FormatInvalid, "n", 0, "query must be a JSON object of strings"}}},
		{"requestAttributes that are an array", `[{"name":"n","requestAttributes":[]}]`,
			[]Error{{FormatInvalid, "n", 0, "requestAttributes must be a JSON object"}}},
		{"timeoutSeconds with a fraction", `[{"name":"n","timeoutSeconds":5.0}]`,
			[]Error{{FormatInvalid, "n", 0, "timeoutSeconds must be a JSON integer without a fraction or an exponent"}}},
		{"cachePeriod with an exponent", `[{"name":"n","cachePeriod":1e2}]`,
			[]Error{{FormatInvalid, "n", 0, "cachePeriod must be a JSON integer without a fraction or an exponent"}}},
		{"cacheable that is a string", `[{"name":"n","cacheable":"true"}]`,
			[]Error{{FormatInvalid, "n", 0, "cacheable must be a boolean"}}},
		{"a name two declarations share", `[{"name":"n"},{"name":"n"}]`,
			[]Error{{DuplicateElement, "n", 1, "records 0 and 1 have this name"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pips, errs := ReadPIPs([]byte(c.body), "d")
			if !reflect.DeepEqual(errs, c.want) || pips != nil {
				t.Errorf("ReadPIPs(%q) = %v,\n%+v\nwant nil,\n%+v", c.body, pips, errs, c.want)
			}
		})
	}
}

// TestReadPIPsRefusesWhatTheAgentRefuses decodes each refused value into the
// type the agent reads the v3 pips array with, so that a value the agent
// decodes is never refused and a value it refuses never stored.
func TestReadPIPsRefusesWhatTheAgentRefuses(t *testing.T) {
	for _, member := range []string{`"query":{"q":1}`, `"requestAttributes":[]`, `"timeoutSeconds":5.0`,
		`"cachePeriod":1e2`, `"cacheable":"true"`, `"url":1`} {
		var p acconfig.PIPV3
		if err := json.Unmarshal([]byte(`{`+member+`}`), &p); err == nil {
			t.Errorf("json.Unmarshal of {%s} into acconfig.PIPV3 = nil error, want an error", member)
		}
	}
	pips, errs := ReadPIPs([]byte(`[`+fullPIP+`]`), "d")
	if errs != nil {
		t.Fatalf("ReadPIPs(%s) errors = %+v, want none", fullPIP, errs)
	}
	var p acconfig.PIPV3
	if err := json.Unmarshal([]byte(mustMarshal(t, pips[0])), &p); err != nil {
		t.Errorf("json.Unmarshal of the stored %s into acconfig.PIPV3: %v", fullPIP, err)
	}
}

func TestReadPIPsStoresTheDeclaration(t *testing.T) {
	body := `[{"name":"` + strings.Repeat("\U0001F600", 256) + `","domain":"other","tenantId":"t","Url":"u",` +
		`"defaultValue":1e400,"cachePeriod":9007199254740993,"headers":"A,B","query":null}]`
	want := `[{"name":"` + strings.Repeat("\U0001F600", 256) + `","domain":"d","defaultValue":1e400,"headers":"A,B",` +
		`"cachePeriod":9007199254740993}]`
	pips, errs := ReadPIPs([]byte(body), "d")
	if got := mustMarshal(t, pips); errs != nil || got != want {
		t.Errorf("ReadPIPs(%q) =\n%s, %+v\nwant\n%s, no error", body, got, errs, want)
	}
}
