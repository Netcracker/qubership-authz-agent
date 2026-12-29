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
	"fmt"
	"reflect"
	"strings"
	"testing"

	"authz-agent/internal/acconfig"
	"authz-agent/internal/policyir"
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
		{"a record of another case", `[{"component":"c","ResourceType":"R","operation":"READ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: resourceType is required"}}},
		{"a null component", `[{"component":null,"resourceType":"R","operation":"READ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component is required"}}},
		{"an omitted component", `[{"resourceType":"R","operation":"READ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component is required"}}},
		{"a numeric component", `[{"component":5,"resourceType":"R","operation":"READ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component must be a string"}}},
		{"a blank component", `[{"component":" \t","resourceType":"R","operation":"READ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component is blank"}}},
		{"an NBSP component", `[{"component":"\u00a0","resourceType":"R","operation":"READ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component is blank"}}},
		{"an NBSP resourceType", `[{"component":"c","resourceType":"\u00a0","operation":"READ","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: resourceType is blank"}}},
		{"an NBSP operation", `[{"component":"c","resourceType":"R","operation":"\u00a0","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: operation is blank"}}},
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
		{"an id of 64 characters that is not a UUID", `[{` + viewer + `,"id":"` + strings.Repeat("i", 64) + `"}]`,
			[]Error{{FormatInvalid, strings.Repeat("i", 64), 0, "id is not a UUID"}}},
		{"an id of 65 characters that is not a UUID", `[{` + viewer + `,"id":"` + strings.Repeat("i", 65) + `"}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: id is not a UUID"}}},
		{"an id that is a number", `[{` + viewer + `,"id":1}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: id must be a string"}}},
		{"an empty id", `[{` + viewer + `,"id":""}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: id is not a UUID"}}},
		{"an id of one space", `[{` + viewer + `,"id":" "}]`,
			[]Error{{FormatInvalid, " ", 0, "id is not a UUID"}}},
		{"a space-padded UUID id", `[{` + viewer + `,"id":" aaaaaaaa-0000-0000-0000-000000000001 "}]`,
			[]Error{{FormatInvalid, " aaaaaaaa-0000-0000-0000-000000000001 ", 0, "id is not a UUID"}}},
		{"a no-break-space-padded UUID id", `[{` + viewer + `,"id":"\u00a0aaaaaaaa-0000-0000-0000-000000000001"}]`,
			[]Error{{FormatInvalid, "\u00a0aaaaaaaa-0000-0000-0000-000000000001", 0, "id is not a UUID"}}},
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
		{"errors of two records", `[{"component":"c","operation":"READ","roles":["a"]},{` + viewer + `,"rsqlPredicate":[]}]`,
			[]Error{
				{FormatInvalid, "", 0, "record 0: resourceType is required"},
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
		{"component ALL reports all global policy violations together",
			`[{"component":"ALL","resourceType":"R","operation":"READ","roles":["a"],"condition":"","rsqlPredicate":"","predicates":{"mongodbPredicate":"{}"}}]`,
			[]Error{
				{FormatInvalid, "", 0, "record 0: resourceType must be ALL when component is ALL"},
				{FormatInvalid, "", 0, "record 0: operation must be ALL when component is ALL"},
				{FormatInvalid, "", 0, "record 0: condition is not allowed when component is ALL"},
				{FormatInvalid, "", 0, "record 0: rsqlPredicate is not allowed when component is ALL"},
				{FormatInvalid, "", 0, "record 0: predicates is not allowed when component is ALL"},
			}},
		{"omitted component with resourceType ALL is refused",
			`[{"resourceType":"ALL","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component is required"}}},
		{"null component with resourceType ALL reports only component error",
			`[{"component":null,"resourceType":"ALL","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component is required"}}},
		{"blank component with resourceType ALL reports only component error",
			`[{"component":" ","resourceType":"ALL","operation":"ALL","roles":["a"]}]`,
			[]Error{{FormatInvalid, "", 0, "record 0: component is blank"}}},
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
				`"applicableForFrontend":null,"id":null}]`},
		{"every member and dropped transitional predicates", `[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_M2M"],` +
			`"serviceAccounts":["s"],"allowM2MAccess":false,"condition":" x ","rsqlPredicate":"a==1",` +
			`"predicates":{"mongodbPredicate":"{}"},"reason":"why","applicableForFrontend":true,` +
			`"id":"AAAAAAAA-0000-0000-0000-000000000001","predicate":"p","sqlPredicate":"a = 1",` +
			`"mongodbPredicate":"","unknown":1e400}]`,
			`[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_M2M"],"serviceAccounts":["s"],` +
				`"allowM2MAccess":false,"condition":" x ","rsqlPredicate":"a==1","predicates":{"mongodbPredicate":"{}"},` +
				`"reason":"why","applicableForFrontend":true,"id":"aaaaaaaa-0000-0000-0000-000000000001"}]`},
		{"null members", `[{` + viewer + `,"condition":null,"predicates":null,"roles":null,"serviceAccounts":["s"]}]`,
			`[{"component":"c","resourceType":"R","operation":"READ","roles":null,"serviceAccounts":["s"],` +
				`"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
				`"applicableForFrontend":null,"id":null}]`},
		{"roles the target carries", `[{"component":"c","resourceType":"R","operation":"READ",` +
			`"roles":[")(","ROLE_admin(eu)","a,b"," ROLE_M2M "]}]`,
			`[{"component":"c","resourceType":"R","operation":"READ","roles":[")(","ROLE_admin(eu)","a,b"," ROLE_M2M "],` +
				`"serviceAccounts":null,"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,` +
				`"reason":null,"applicableForFrontend":null,"id":null}]`},
		{"ROLE_M2M as the only subject", `[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_M2M"]}]`,
			`[{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_M2M"],"serviceAccounts":null,` +
				`"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
				`"applicableForFrontend":null,"id":null}]`},
		{"non-ASCII and control whitespace preserved verbatim outside condition", `[{"component":"c\t1","resourceType":"R\n1","operation":"READ\r1",` +
			`"roles":["ROLE_a\t1"],"serviceAccounts":["svc\n1"],"condition":"a == '1\t2'","rsqlPredicate":"x==1\r\n",` +
			`"predicates":{"mongodbPredicate":"{a:\n1}"},"reason":"line1\r\nline2\u00a0end"}]`,
			`[{"component":"c\t1","resourceType":"R\n1","operation":"READ\r1","roles":["ROLE_a\t1"],"serviceAccounts":["svc\n1"],` +
				`"allowM2MAccess":null,"condition":"a == '1\t2'","rsqlPredicate":"x==1\r\n","predicates":{"mongodbPredicate":"{a:\n1}"},` +
				`"reason":"line1\r\nline2` + "\u00a0" + `end","applicableForFrontend":null,"id":null}]`},
		{"global ALL policy with null predicates", `[{"component":"ALL","resourceType":"ALL","operation":"ALL",` +
			`"roles":["ROLE_Admin"],"condition":null,"rsqlPredicate":null,"predicates":null}]`,
			`[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["ROLE_Admin"],"serviceAccounts":null,` +
				`"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
				`"applicableForFrontend":null,"id":null}]`},
		{"global ALL policy drops an unknown top-level mongodbPredicate", `[{"component":"ALL","resourceType":"ALL",` +
			`"operation":"ALL","roles":["ROLE_Admin"],"mongodbPredicate":"{a: 1}"}]`,
			`[{"component":"ALL","resourceType":"ALL","operation":"ALL","roles":["ROLE_Admin"],"serviceAccounts":null,` +
				`"allowM2MAccess":null,"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,` +
				`"applicableForFrontend":null,"id":null}]`},
		{"operation ALL on concrete resourceType with predicates", `[{"component":"c","resourceType":"R","operation":"ALL",` +
			`"roles":["ROLE_Viewer"],"condition":"x == 1","rsqlPredicate":"a==1","predicates":{"mongodbPredicate":"{}"}}]`,
			`[{"component":"c","resourceType":"R","operation":"ALL","roles":["ROLE_Viewer"],"serviceAccounts":null,` +
				`"allowM2MAccess":null,"condition":"x == 1","rsqlPredicate":"a==1","predicates":{"mongodbPredicate":"{}"},` +
				`"reason":null,"applicableForFrontend":null,"id":null}]`},
		{"non-exact ALL spellings on component and resourceType are concrete values",
			`[{"component":"all","resourceType":" ALL ","operation":"*","roles":["ROLE_Viewer"],"condition":"x == 1"}]`,
			`[{"component":"all","resourceType":" ALL ","operation":"*","roles":["ROLE_Viewer"],"serviceAccounts":null,` +
				`"allowM2MAccess":null,"condition":"x == 1","rsqlPredicate":null,"predicates":null,"reason":null,` +
				`"applicableForFrontend":null,"id":null}]`},
		{"an empty body", ` [ ] `, `[]`},
		{"empty roles with allowM2MAccess keeps non-nil slice",
			`[{"component":"c","resourceType":"R","operation":"READ","roles":[],"allowM2MAccess":true}]`,
			`[{"component":"c","resourceType":"R","operation":"READ","roles":[],"serviceAccounts":null,"allowM2MAccess":true,` +
				`"condition":null,"rsqlPredicate":null,"predicates":null,"reason":null,"applicableForFrontend":null,` +
				`"id":null}]`},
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
		{"description that is a number", `[{"name":"n","description":5}]`,
			[]Error{{FormatInvalid, "n", 0, "description must be a string"}}},
		{"deprecated that is a string", `[{"name":"n","deprecated":"false"}]`,
			[]Error{{FormatInvalid, "n", 0, "deprecated must be a boolean"}}},
		{"deprecated that is empty string", `[{"name":"n","deprecated":""}]`,
			[]Error{{FormatInvalid, "n", 0, "deprecated must be a boolean"}}},
		{"headers that is a number", `[{"name":"n","headers":5}]`,
			[]Error{{FormatInvalid, "n", 0, "headers must be a string"}}},
		{"headers array of strings", `[{"name":"n","headers":["X-A"]}]`,
			[]Error{{FormatInvalid, "n", 0, "headers must be a string"}}},
		{"headers array with null", `[{"name":"n","headers":["X-A",null]}]`,
			[]Error{{FormatInvalid, "n", 0, "headers must be a string"}}},
		{"headers array with number", `[{"name":"n","headers":[1]}]`,
			[]Error{{FormatInvalid, "n", 0, "headers must be a string"}}},
		{"headers object of strings", `[{"name":"n","headers":{"X-A":"v"}}]`,
			[]Error{{FormatInvalid, "n", 0, "headers must be a string"}}},
		{"headers object with number", `[{"name":"n","headers":{"X-A":1}}]`,
			[]Error{{FormatInvalid, "n", 0, "headers must be a string"}}},
		{"headers object with null", `[{"name":"n","headers":{"X-A":null}}]`,
			[]Error{{FormatInvalid, "n", 0, "headers must be a string"}}},
		{"defaultValue that is a number", `[{"name":"n","defaultValue":1}]`,
			[]Error{{FormatInvalid, "n", 0, "defaultValue must be a string"}}},
		{"defaultValue that is a boolean", `[{"name":"n","defaultValue":true}]`,
			[]Error{{FormatInvalid, "n", 0, "defaultValue must be a string"}}},
		{"defaultValue that is an array", `[{"name":"n","defaultValue":["a"]}]`,
			[]Error{{FormatInvalid, "n", 0, "defaultValue must be a string"}}},
		{"defaultValue that is an object", `[{"name":"n","defaultValue":{"a":1}}]`,
			[]Error{{FormatInvalid, "n", 0, "defaultValue must be a string"}}},
		{"query with null value", `[{"name":"n","query":{"q":null}}]`,
			[]Error{{FormatInvalid, "n", 0, "query must be a JSON object of strings"}}},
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
		`"description":"a\nb","deprecated":true,"defaultValue":"fallback\tvalue","cachePeriod":9007199254740993,` +
		`"headers":"A,B","requestAttributes":{"big":1e400},"query":null}]`
	want := `[{"name":"` + strings.Repeat("\U0001F600", 256) + `","pipType":"GENERAL","type":"UUID","domain":"d",` +
		`"description":"a\nb","deprecated":true,"defaultValue":"fallback\tvalue","headers":"A,B",` +
		`"requestAttributes":{"big":1e400},"cacheable":true,"cachePeriod":9007199254740993}]`
	pips, errs := ReadPIPs([]byte(body), "d")
	if got := mustMarshal(t, pips); errs != nil || got != want {
		t.Errorf("ReadPIPs(%q) =\n%s, %+v\nwant\n%s, no error", body, got, errs, want)
	}
}

func TestReadPIPsAppliesDefaultsAndNormalization(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"absent pipType and type default to GENERAL, UUID, cacheable true",
			`[{"name":"subject.a","url":"http://u","httpMethod":"POST"}]`,
			`[{"name":"subject.a","pipType":"GENERAL","type":"UUID","domain":"d","url":"http://u","httpMethod":"POST","cacheable":true}]`},
		{"null pipType, type, and cacheable default to GENERAL, UUID, cacheable true",
			`[{"name":"subject.nulls","pipType":null,"type":null,"cacheable":null,"url":"http://u"}]`,
			`[{"name":"subject.nulls","pipType":"GENERAL","type":"UUID","domain":"d","url":"http://u","cacheable":true}]`},
		{"GENERAL keeps explicit cacheable false",
			`[{"name":"subject.g","pipType":"GENERAL","url":"http://u","cacheable":false}]`,
			`[{"name":"subject.g","pipType":"GENERAL","type":"UUID","domain":"d","url":"http://u","cacheable":false}]`},
		{"type trims surrounding spaces and newlines",
			`[{"name":"subject.a","type":" \n JSON \t ","url":"http://u"}]`,
			`[{"name":"subject.a","pipType":"GENERAL","type":"JSON","domain":"d","url":"http://u","cacheable":true}]`},
		{"HEADER forces cacheable false and drops httpMethod",
			`[{"name":"subject.h","pipType":"HEADER","header":"X-H","cacheable":true,"httpMethod":"GET"}]`,
			`[{"name":"subject.h","pipType":"HEADER","type":"UUID","domain":"d","header":"X-H","cacheable":false}]`},
		{"TOKEN forces cacheable false and drops httpMethod",
			`[{"name":"subject.t","pipType":"TOKEN","claim":"email","cacheable":true,"httpMethod":"POST"}]`,
			`[{"name":"subject.t","pipType":"TOKEN","type":"UUID","domain":"d","claim":"email","cacheable":false}]`},
		{"PERMISSION_SCOPE forces cacheable true, defaults null or absent cachePeriod to 60, drops httpMethod",
			`[{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"http://u","cacheable":false,"cachePeriod":null,"httpMethod":"POST"}]`,
			`[{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","type":"UUID","domain":"d","url":"http://u","cacheable":true,"cachePeriod":60}]`},
		{"PERMISSION_SCOPE keeps explicit cachePeriod including zero",
			`[{"name":"subject.ps1","pipType":"PERMISSION_SCOPE","url":"http://u","cachePeriod":120},` +
				`{"name":"subject.ps0","pipType":"PERMISSION_SCOPE","url":"http://u","cachePeriod":0}]`,
			`[{"name":"subject.ps1","pipType":"PERMISSION_SCOPE","type":"UUID","domain":"d","url":"http://u","cacheable":true,"cachePeriod":120},` +
				`{"name":"subject.ps0","pipType":"PERMISSION_SCOPE","type":"UUID","domain":"d","url":"http://u","cacheable":true,"cachePeriod":0}]`},
		{"MAPPING and FILTERED default cacheable to true, keep explicit false, and drop httpMethod",
			`[{"name":"subject.m","pipType":"MAPPING","httpMethod":"GET"},` +
				`{"name":"subject.mfalse","pipType":"MAPPING","cacheable":false,"httpMethod":"GET"},` +
				`{"name":"subject.fdefault","pipType":"FILTERED","httpMethod":"POST"},` +
				`{"name":"subject.f","pipType":"FILTERED","cacheable":false,"httpMethod":"POST"}]`,
			`[{"name":"subject.m","pipType":"MAPPING","type":"UUID","domain":"d","cacheable":true},` +
				`{"name":"subject.mfalse","pipType":"MAPPING","type":"UUID","domain":"d","cacheable":false},` +
				`{"name":"subject.fdefault","pipType":"FILTERED","type":"UUID","domain":"d","cacheable":true},` +
				`{"name":"subject.f","pipType":"FILTERED","type":"UUID","domain":"d","cacheable":false}]`},
		{"whitespace preserved verbatim in name, string fields, and JSON values",
			`[{"name":"subject.w\u00a01","pipType":"GENERAL","url":"http://u\t1","defaultValue":"a\nb<&>",` +
				`"headers":"X-A\u00a0,X-B","beanName":"b\u2028n","header":"X\rH","claim":"c\fn","query":{"q":"k\r\nv"},` +
				`"requestAttributes":{"k\tn":"v\n1","nums":[1.50,1e2,true,false,null],"arr":["x\u00a0y","z\tw"]}}]`,
			`[{"name":"subject.w` + "\u00a0" + `1","pipType":"GENERAL","type":"UUID","domain":"d","url":"http://u\t1",` +
				`"header":"X\rH","claim":"c\fn","beanName":"b\u2028n","defaultValue":"a\nb<&>",` +
				`"headers":"X-A\u00a0,X-B","requestAttributes":{"k\tn":"v\n1","nums":[1.50,1e2,true,false,null],` +
				`"arr":["x\u00a0y","z\tw"]},"cacheable":true,"query":{"q":"k\r\nv"}}]`},
		{"type trims ASCII blanks <= U+0020 while preserving Unicode whitespace; pipType and httpMethod stay untrimmed",
			`[{"name":"subject.t1","pipType":"GENERAL","type":" \t\u000bUUID\r\n ","url":"http://u","httpMethod":" GET "},` +
				`{"name":"subject.t2","pipType":"GENERAL","type":"\u00a0UUID\u00a0","url":"http://u"},` +
				`{"name":"subject.t3","pipType":"GENERAL","type":"\u2028UUID\u2028","url":"http://u"},` +
				`{"name":"subject.t4","pipType":"TOKEN","claim":"c","httpMethod":" GET "},` +
				`{"name":"subject.t5","pipType":" GENERAL ","url":"http://u"}]`,
			`[{"name":"subject.t1","pipType":"GENERAL","type":"UUID","domain":"d","url":"http://u","httpMethod":" GET ","cacheable":true},` +
				`{"name":"subject.t2","pipType":"GENERAL","type":"` + "\u00a0UUID\u00a0" + `","domain":"d","url":"http://u","cacheable":true},` +
				`{"name":"subject.t3","pipType":"GENERAL","type":"\u2028UUID\u2028","domain":"d","url":"http://u","cacheable":true},` +
				`{"name":"subject.t4","pipType":"TOKEN","type":"UUID","domain":"d","claim":"c","cacheable":false},` +
				`{"name":"subject.t5","pipType":" GENERAL ","type":"UUID","domain":"d","url":"http://u"}]`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pips, errs := ReadPIPs([]byte(c.body), "d")
			if got := mustMarshal(t, pips); errs != nil || got != c.want {
				t.Errorf("ReadPIPs(%q) =\n%s, %+v\nwant\n%s, no error", c.body, got, errs, c.want)
			}
		})
	}
}

func TestReadPIPsValidatesPermissionMappings(t *testing.T) {
	for _, valid := range []string{
		`[{"name":"subject.m","pipType":"MAPPING","productMapping":null,"customMapping":null}]`,
		`[{"name":"subject.m","pipType":"MAPPING","productMapping":{},"customMapping":{"subject.roles":{"ROLE_A":[]}}}]`,
		`[{"name":"subject.m","pipType":"MAPPING","productMapping":{"subject.roles":{"ROLE_A":["p1"]}}}]`,
	} {
		if _, errs := ReadPIPs([]byte(valid), "d"); errs != nil {
			t.Errorf("ReadPIPs(%s) = %+v, want no error", valid, errs)
		}
	}
	for _, field := range []string{"productMapping", "customMapping"} {
		for _, value := range []string{`123`, `[]`, `{"a":null}`, `{"a":{"b":null}}`, `{"a":{"b":[null]}}`, `{"a":{"b":[1]}}`} {
			body := `[{"name":"subject.m","pipType":"MAPPING","` + field + `":` + value + `}]`
			_, errs := ReadPIPs([]byte(body), "d")
			wantText := field + " must be a JSON object mapping names to objects of string arrays"
			if len(errs) != 1 || errs[0].Code != FormatInvalid || errs[0].Text != wantText {
				t.Errorf("ReadPIPs(%s) = %+v, want FORMAT_INVALID %q", body, errs, wantText)
			}
		}
	}
}

func TestValidDomain(t *testing.T) {
	valid := []string{
		"a",
		"a.b",
		".a",
		"...",
		"my domain",
		"a\u00a0b",
		"\u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0430",
		strings.Repeat("d", MaxDomainBytes),
		strings.Repeat("\u0430", MaxDomainBytes/2),
	}
	for _, d := range valid {
		if !ValidDomain(d) {
			t.Errorf("ValidDomain(%q) = false, want true", d)
		}
	}
	invalid := []string{
		"",
		".",
		"..",
		"a/b",
		"bad\nname",
		"bad\tname",
		"bad\x00name",
		"bad\x7fname",
		"bad\u0085name",
		"a\xffb",
		strings.Repeat("d", MaxDomainBytes+1),
		strings.Repeat("\u0430", MaxDomainBytes/2+1),
	}
	for _, d := range invalid {
		if ValidDomain(d) {
			t.Errorf("ValidDomain(%q) = true, want false", d)
		}
	}
}

func TestReadImportedPIPs_AcceptsDomainlessAndVerbatimDomains(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "absent, null, and empty domain become domainless",
			body: `[{"name":"subject.a","pipType":"TOKEN","claim":"a"},` +
				`{"name":"subject.b","pipType":"TOKEN","claim":"b","domain":null},` +
				`{"name":"subject.c","pipType":"TOKEN","claim":"c","domain":""}]`,
			want: `[{"name":"subject.a","pipType":"TOKEN","type":"UUID","claim":"a","cacheable":false},` +
				`{"name":"subject.b","pipType":"TOKEN","type":"UUID","claim":"b","cacheable":false},` +
				`{"name":"subject.c","pipType":"TOKEN","type":"UUID","claim":"c","cacheable":false}]`,
		},
		{
			name: "non-empty domain and claim kept verbatim including NBSP",
			body: `[{"name":"subject.a","pipType":"TOKEN","claim":"c\u00a01","domain":"a\u00a0b"}]`,
			want: `[{"name":"subject.a","pipType":"TOKEN","type":"UUID","domain":"` + "a\u00a0b" + `","claim":"` + "c\u00a01" + `","cacheable":false}]`,
		},
		{
			name: "defaults match ReadPIPs",
			body: `[{"name":"subject.g","url":"http://u","domain":"billing"}]`,
			want: `[{"name":"subject.g","pipType":"GENERAL","type":"UUID","domain":"billing","url":"http://u","cacheable":true}]`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pips, errs := ReadImportedPIPs([]byte(c.body))
			if got := mustMarshal(t, pips); errs != nil || got != c.want {
				t.Errorf("ReadImportedPIPs(%q) =\n%s, %+v\nwant\n%s, no error", c.body, got, errs, c.want)
			}
		})
	}
}

func TestReadImportedPIPs_RefusesInvalidDomainAndDuplicates(t *testing.T) {
	invalidDomains := []struct {
		name string
		body string
		want Code
		elem string
	}{
		{"wrong type", `[{"name":"subject.a","pipType":"TOKEN","claim":"a","domain":123}]`, FormatInvalid, "subject.a"},
		{"newline control char", `[{"name":"subject.a","pipType":"TOKEN","claim":"a","domain":"bad\nname"}]`, FormatInvalid, "subject.a"},
		{"tab control char", `[{"name":"subject.a","pipType":"TOKEN","claim":"a","domain":"bad\tname"}]`, FormatInvalid, "subject.a"},
		{"slash", `[{"name":"subject.a","pipType":"TOKEN","claim":"a","domain":"a/b"}]`, FormatInvalid, "subject.a"},
		{"dot", `[{"name":"subject.a","pipType":"TOKEN","claim":"a","domain":"."}]`, FormatInvalid, "subject.a"},
		{"dot dot", `[{"name":"subject.a","pipType":"TOKEN","claim":"a","domain":".."}]`, FormatInvalid, "subject.a"},
		{"over 128 bytes", `[{"name":"subject.a","pipType":"TOKEN","claim":"a","domain":"` + strings.Repeat("d", MaxDomainBytes+1) + `"}]`, FormatInvalid, "subject.a"},
		{"duplicate across domains", `[{"name":"subject.dup","pipType":"TOKEN","claim":"a","domain":"dom1"},{"name":"subject.dup","pipType":"TOKEN","claim":"b","domain":"dom2"}]`, DuplicateElement, "subject.dup"},
		{"duplicate within one domain", `[{"name":"subject.dup","pipType":"TOKEN","claim":"a","domain":"dom1"},{"name":"subject.dup","pipType":"TOKEN","claim":"b","domain":"dom1"}]`, DuplicateElement, "subject.dup"},
	}
	for _, c := range invalidDomains {
		t.Run(c.name, func(t *testing.T) {
			pips, errs := ReadImportedPIPs([]byte(c.body))
			if pips != nil || len(errs) == 0 {
				t.Fatalf("ReadImportedPIPs(%s) = (%v, %+v), want error %s", c.body, pips, errs, c.want)
			}
			found := false
			for _, err := range errs {
				if err.Code == c.want && err.Element == c.elem {
					found = true
				}
			}
			if !found {
				t.Errorf("ReadImportedPIPs(%s) errors = %+v, want code %s element %q", c.body, errs, c.want, c.elem)
			}
		})
	}
	t.Run("missing name uses record prefix for domain error", func(t *testing.T) {
		body := `[{"pipType":"TOKEN","claim":"a","domain":"a/b"}]`
		pips, errs := ReadImportedPIPs([]byte(body))
		if pips != nil || len(errs) == 0 {
			t.Fatalf("ReadImportedPIPs(%s) = (%v, %+v), want FORMAT_INVALID", body, pips, errs)
		}
		found := false
		for _, err := range errs {
			if err.Code == FormatInvalid && err.Element == "" && strings.HasPrefix(err.Text, "record 0: domain ") {
				found = true
			}
		}
		if !found {
			t.Errorf("ReadImportedPIPs(%s) errors = %+v, want FORMAT_INVALID with empty element and 'record 0: domain ' prefix", body, errs)
		}
	})
}

func TestReadPolicies_TwoPassSubjectValidationAndExplicitBlankPipType(t *testing.T) {
	t.Run("early, late, and whitespace-normalized invalid subject arrays fail in Pass 1 with 1 error", func(t *testing.T) {
		cases := []struct {
			name    string
			roles   string
			wantSub string
		}{
			{"early empty", `["","a","a"]`, "roles[0] is empty"},
			{"late null", `["a","a","a",null]`, "roles must be an array of strings"},
			{"late empty", `["a","a","a",""]`, "roles[3] is empty"},
			{"literal OR", `["a OR b","a OR b"]`, `roles[0] holds " OR "`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body := `[{"component":"c","resourceType":"R","operation":"READ","roles":` + tc.roles + `}]`
				recs, errs := ReadPolicies([]byte(body))
				if recs != nil || len(errs) != 1 || errs[0].Code != FormatInvalid || !strings.Contains(errs[0].Text, tc.wantSub) {
					t.Errorf("ReadPolicies(%s) = (%v, %+v), want 1 FORMAT_INVALID containing %q", tc.name, recs, errs, tc.wantSub)
				}
			})
		}
	})

	t.Run("over 16384 repeated ROLE_M2M entries remain accepted", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString(`[{"component":"c","resourceType":"R","operation":"READ","roles":[`)
		for i := range 20000 {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`"ROLE_M2M"`)
		}
		sb.WriteString(`]}]`)
		recs, errs := ReadPolicies([]byte(sb.String()))
		if len(errs) > 0 || len(recs) != 1 || len(recs[0].Roles) != 20000 {
			t.Fatalf("ReadPolicies(20000 ROLE_M2M) = (len=%d, errs=%+v), want 1 record with 20000 roles", len(recs), errs)
		}
		built, bErrs := Build("d", recs)
		if len(bErrs) > 0 || len(built) != 1 || *built[0].Policies[0].Rules[0].Target != "subject.isM2M" {
			t.Errorf("Build(20000 ROLE_M2M) = (%+v, %+v), want target subject.isM2M", built, bErrs)
		}
	})

	t.Run("explicit blank pipType refused during format reading while absent or null defaults to GENERAL", func(t *testing.T) {
		for _, bad := range []string{`""`, `"   "`, `"\t"`} {
			_, errs := ReadPIPs([]byte(`[{"name":"subject.a","pipType":`+bad+`,"url":"http://u"}]`), "d")
			if len(errs) != 1 || errs[0].Code != FormatInvalid || errs[0].Text != "pipType must not be blank" {
				t.Errorf("ReadPIPs(pipType=%s) = %+v, want FORMAT_INVALID 'pipType must not be blank'", bad, errs)
			}
		}
		pips, errs := ReadPIPs([]byte(`[{"name":"subject.a","pipType":null,"url":"http://u"}]`), "d")
		if len(errs) > 0 || len(pips) != 1 || *pips[0].PipType != "GENERAL" {
			t.Errorf("ReadPIPs(pipType=null) = (%+v, %+v), want GENERAL", pips, errs)
		}
	})
}

func TestReadAllDomains(t *testing.T) {
	t.Run("valid policies and PIPs with blank domain normalization and empty subject slice to nil", func(t *testing.T) {
		body := `{
			"extraTop": 123,
			"domainPolicies": [
				{"component":"c","resourceType":"R","operation":"READ","roles":["ROLE_A"],"serviceAccounts":[],"domain":""},
				{"component":"c","resourceType":"R","operation":"WRITE","roles":[],"serviceAccounts":["svc"],"domain":"   "},
				{"component":"c","resourceType":"R","operation":"DELETE","allowM2MAccess":true,"domain":"\u00a0"},
				{"component":"c","resourceType":"R","operation":"GET","roles":["ROLE_B"],"domain":"billing"}
			],
			"domainPIPs": [
				{"name":"subject.a","pipType":"TOKEN","claim":"a"},
				{"name":"subject.b","pipType":"TOKEN","claim":"b","domain":" \t "},
				{"name":"subject.c","pipType":"TOKEN","claim":"c","domain":"billing"}
			]
		}`
		got, errs := ReadAllDomains([]byte(body))
		if len(errs) > 0 {
			t.Fatalf("ReadAllDomains() errs = %+v, want none", errs)
		}
		if len(got.DomainPolicies) != 4 || len(got.DomainPIPs) != 3 {
			t.Fatalf("ReadAllDomains() counts = (%d, %d), want (4, 3)", len(got.DomainPolicies), len(got.DomainPIPs))
		}
		if got.DomainPolicies[0].Domain != DefaultDomain || got.DomainPolicies[0].ServiceAccounts != nil {
			t.Errorf("policy 0 = (domain=%q, sa=%v), want (default, nil)", got.DomainPolicies[0].Domain, got.DomainPolicies[0].ServiceAccounts)
		}
		if got.DomainPolicies[1].Domain != DefaultDomain || got.DomainPolicies[1].Roles != nil {
			t.Errorf("policy 1 = (domain=%q, roles=%v), want (default, nil)", got.DomainPolicies[1].Domain, got.DomainPolicies[1].Roles)
		}
		if got.DomainPolicies[2].Domain != DefaultDomain || got.DomainPolicies[3].Domain != "billing" {
			t.Errorf("policy 2/3 domains = (%q, %q), want (default, billing)", got.DomainPolicies[2].Domain, got.DomainPolicies[3].Domain)
		}
		if *got.DomainPIPs[0].Domain != DefaultDomain || *got.DomainPIPs[1].Domain != DefaultDomain || *got.DomainPIPs[2].Domain != "billing" {
			t.Errorf("PIP domains = (%q, %q, %q), want (default, default, billing)",
				*got.DomainPIPs[0].Domain, *got.DomainPIPs[1].Domain, *got.DomainPIPs[2].Domain)
		}
	})

	t.Run("refuses empty object, empty arrays, invalid entries without spurious empty-config error, duplicate PIPs, and entry cap", func(t *testing.T) {
		for _, empty := range []string{`{}`, `{"domainPolicies":[],"domainPIPs":[]}`, `{"domainPolicies":null}`} {
			_, errs := ReadAllDomains([]byte(empty))
			if len(errs) != 1 || errs[0].Code != FormatInvalid || !strings.Contains(errs[0].Text, "at least one entry") {
				t.Errorf("ReadAllDomains(%s) = %+v, want 1 empty-config FORMAT_INVALID", empty, errs)
			}
		}
		// {"domainPolicies":[null]} must emit ONLY the non-object error, not a spurious empty-config error.
		_, errs := ReadAllDomains([]byte(`{"domainPolicies":[null]}`))
		if len(errs) != 1 || errs[0].Text != "domainPolicies[0]: the record is not a JSON object" {
			t.Errorf("ReadAllDomains([null]) = %+v, want single non-object error", errs)
		}
		// Duplicate PIP name reports DuplicateElement with domainPIPs[i] indices.
		_, errs = ReadAllDomains([]byte(`{"domainPIPs":[{"name":"subject.d","pipType":"TOKEN","claim":"a","domain":"d1"},{"name":"subject.d","pipType":"TOKEN","claim":"b","domain":"d2"}]}`))
		if len(errs) != 1 || errs[0].Code != DuplicateElement || errs[0].Element != "subject.d" || !strings.Contains(errs[0].Text, "domainPIPs[0] and domainPIPs[1]") {
			t.Errorf("ReadAllDomains(dup PIP) = %+v", errs)
		}
		// Duplicate explicit policy IDs are deferred to BuildAllDomains.
		dupPol, errs := ReadAllDomains([]byte(`{"domainPolicies":[{` + viewer + `,"id":"` + id1 + `"},{` + viewer + `,"id":"` + id1 + `"}]}`))
		if len(errs) > 0 || len(dupPol.DomainPolicies) != 2 {
			t.Errorf("ReadAllDomains(dup policy IDs) = (%d, %+v), want deferred to BuildAllDomains", len(dupPol.DomainPolicies), errs)
		}
		// Entry cap stops early with LIMIT_EXCEEDED.
		_, errs = readAllDomains([]byte(`{"domainPolicies":[null,null,null]}`), 2)
		wantCap := []Error{{Code: LimitExceeded, Record: -1, Text: "simplified configuration holds more than 2 entries"}}
		if !reflect.DeepEqual(errs, wantCap) {
			t.Errorf("readAllDomains(over cap) = %+v, want %+v", errs, wantCap)
		}
	})

	t.Run("handles body errors, record indices, non-arrays, null domainPIPs, normalization, equal counts, and combined caps", func(t *testing.T) {
		// Whole-body non-object and invalid JSON errors.
		for _, bad := range []struct {
			name string
			body string
			want string
		}{
			{"non-object array", `[]`, "the body is not a JSON object"},
			{"malformed JSON", `{"a":}`, "the body is not valid JSON"},
		} {
			_, errs := ReadAllDomains([]byte(bad.body))
			if len(errs) != 1 || errs[0].Code != FormatInvalid || errs[0].Record != -1 || !strings.Contains(errs[0].Text, bad.want) {
				t.Errorf("ReadAllDomains(%s) = %+v, want FORMAT_INVALID Record=-1 containing %q", bad.name, errs, bad.want)
			}
		}

		// Empty config reports Record -1.
		_, errs := ReadAllDomains([]byte(`{}`))
		if len(errs) != 1 || errs[0].Code != FormatInvalid || errs[0].Record != -1 {
			t.Errorf("ReadAllDomains({}) = %+v, want FORMAT_INVALID Record=-1", errs)
		}

		// Record index and prefix attribution for domainPolicies[1] and domainPIPs[1].
		_, errs = ReadAllDomains([]byte(`{"domainPolicies":[{` + viewer + `},null]}`))
		wantPolIdx := []Error{{Code: FormatInvalid, Record: 1, Text: "domainPolicies[1]: the record is not a JSON object"}}
		if !reflect.DeepEqual(errs, wantPolIdx) {
			t.Errorf("ReadAllDomains(domainPolicies[1] null) = %+v, want %+v", errs, wantPolIdx)
		}

		_, errs = ReadAllDomains([]byte(`{"domainPolicies":[{` + viewer + `,"domain":"a/b"}]}`))
		if len(errs) != 1 || errs[0].Code != FormatInvalid || errs[0].Record != 0 || !strings.Contains(errs[0].Text, "domainPolicies[0]: domain must be") {
			t.Errorf("ReadAllDomains(invalid policy domain) = %+v", errs)
		}

		_, errs = ReadAllDomains([]byte(`{"domainPIPs":[{"name":"subject.a","pipType":"TOKEN","claim":"a"},null]}`))
		wantPIPIdx := []Error{{Code: FormatInvalid, Record: 1, Text: "domainPIPs[1]: the record is not a JSON object"}}
		if !reflect.DeepEqual(errs, wantPIPIdx) {
			t.Errorf("ReadAllDomains(domainPIPs[1] null) = %+v, want %+v", errs, wantPIPIdx)
		}

		// Duplicate PIP carries Record index of the duplicate element.
		_, errs = ReadAllDomains([]byte(`{"domainPIPs":[{"name":"subject.d","pipType":"TOKEN","claim":"a"},{"name":"subject.d","pipType":"TOKEN","claim":"b"}]}`))
		wantDupPIP := []Error{{Code: DuplicateElement, Element: "subject.d", Record: 1, Text: "domainPIPs[0] and domainPIPs[1] have this name"}}
		if !reflect.DeepEqual(errs, wantDupPIP) {
			t.Errorf("ReadAllDomains(dup PIP) = %+v, want %+v", errs, wantDupPIP)
		}

		// Non-array domainPolicies or domainPIPs emits a single type error without an empty-config error.
		for _, tc := range []struct {
			name string
			body string
			want Error
		}{
			{"object domainPolicies", `{"domainPolicies":{}}`, Error{Code: FormatInvalid, Record: -1, Text: "domainPolicies must be a JSON array"}},
			{"closing-bracket string domainPolicies", `{"domainPolicies":"]"}`, Error{Code: FormatInvalid, Record: -1, Text: "domainPolicies must be a JSON array"}},
			{"object domainPIPs", `{"domainPIPs":{}}`, Error{Code: FormatInvalid, Record: -1, Text: "domainPIPs must be a JSON array"}},
		} {
			_, errs := ReadAllDomains([]byte(tc.body))
			if !reflect.DeepEqual(errs, []Error{tc.want}) {
				t.Errorf("ReadAllDomains(%s) = %+v, want [%+v]", tc.name, errs, tc.want)
			}
		}

		// Null domainPIPs is ignored; equal nonzero counts (1 policy + 1 PIP) succeed and normalize PIPs.
		gotNullPIPs, errs := ReadAllDomains([]byte(`{"domainPolicies":[{` + viewer + `}],"domainPIPs":null}`))
		if len(errs) > 0 || len(gotNullPIPs.DomainPolicies) != 1 || len(gotNullPIPs.DomainPIPs) != 0 {
			t.Errorf("ReadAllDomains(domainPIPs:null) = (%+v, %+v), want 1 policy and 0 PIPs", gotNullPIPs, errs)
		}

		equalBody := `{"domainPolicies":[{` + viewer + `}],"domainPIPs":[{"name":"subject.a","pipType":"TOKEN","claim":"a"}]}`
		gotEqual, errs := ReadAllDomains([]byte(equalBody))
		if len(errs) > 0 || len(gotEqual.DomainPolicies) != 1 || len(gotEqual.DomainPIPs) != 1 {
			t.Fatalf("ReadAllDomains(1 policy + 1 PIP) = (%+v, %+v), want (1, 1)", gotEqual, errs)
		}
		if gotEqual.DomainPIPs[0].Type == nil || *gotEqual.DomainPIPs[0].Type != "UUID" ||
			string(gotEqual.DomainPIPs[0].Cacheable) != "false" {
			t.Errorf("ReadAllDomains normalized PIP = %+v, want Type=UUID Cacheable=false", gotEqual.DomainPIPs[0])
		}

		// Combined entry cap boundaries (unlimited maxEntries=0, exact fit, and overflow in domainPIPs).
		if _, errs := readAllDomains([]byte(equalBody), 0); len(errs) > 0 {
			t.Errorf("readAllDomains(maxEntries=0) errs = %+v, want none", errs)
		}
		if _, errs := readAllDomains([]byte(`{"domainPolicies":[{`+viewer+`},{`+viewer+`}]}`), 2); len(errs) > 0 {
			t.Errorf("readAllDomains(2 policies at cap 2) errs = %+v, want none", errs)
		}
		if _, errs := readAllDomains([]byte(equalBody), 2); len(errs) > 0 {
			t.Errorf("readAllDomains(1 policy + 1 PIP at cap 2) errs = %+v, want none", errs)
		}
		overPIPs := `{"domainPolicies":[{` + viewer + `}],"domainPIPs":[{"name":"subject.a","pipType":"TOKEN","claim":"a"},{"name":"subject.b","pipType":"TOKEN","claim":"b"}]}`
		wantCap := []Error{{Code: LimitExceeded, Record: -1, Text: "simplified configuration holds more than 2 entries"}}
		if _, errs := readAllDomains([]byte(overPIPs), 2); !reflect.DeepEqual(errs, wantCap) {
			t.Errorf("readAllDomains(1 policy + 2 PIPs at cap 2) = %+v, want %+v", errs, wantCap)
		}
	})
}

func TestReadPolicies_SubjectTypeErrorSuppressesMissingSubjectAndRefusesBracketString(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []Error
	}{
		{
			name: "bad serviceAccounts does not also emit missing-subject error",
			body: `[{"component":"c","resourceType":"R","operation":"READ","serviceAccounts":123}]`,
			want: []Error{{Code: FormatInvalid, Record: 0, Text: "record 0: serviceAccounts must be an array of strings"}},
		},
		{
			name: "bad allowM2MAccess does not also emit missing-subject error",
			body: `[{"component":"c","resourceType":"R","operation":"READ","allowM2MAccess":"yes"}]`,
			want: []Error{{Code: FormatInvalid, Record: 0, Text: "record 0: allowM2MAccess must be a boolean"}},
		},
		{
			name: "roles string holding closing bracket is refused as non-array",
			body: `[{"component":"c","resourceType":"R","operation":"READ","roles":"]"}]`,
			want: []Error{{Code: FormatInvalid, Record: 0, Text: "record 0: roles must be an array of strings"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recs, errs := ReadPolicies([]byte(tc.body))
			if recs != nil || !reflect.DeepEqual(errs, tc.want) {
				t.Errorf("ReadPolicies(%s) = (%v, %+v), want (nil, %+v)", tc.body, recs, errs, tc.want)
			}
		})
	}
}

func TestStructuralCheckDepthAndZeroCopyObjectScanners(t *testing.T) {
	// checkDepth: 64 valid, 65 and 10,005 rejected with nesting message, 1e400 valid,
	// 0 values / 2 values / malformed JSON preserve fallback error text, and valid
	// 1 MiB JSON string allocates 0 bytes.
	nest := func(n int) []byte {
		return []byte(strings.Repeat("[", n) + strings.Repeat("]", n))
	}
	if err := checkDepth(nest(maxDepth)); err != nil {
		t.Errorf("checkDepth(depth=%d) = %v, want nil", maxDepth, err)
	}
	for _, n := range []int{maxDepth + 1, 10005} {
		err := checkDepth(nest(n))
		want := fmt.Sprintf("the body nests deeper than %d levels", maxDepth)
		if err == nil || err.Error() != want {
			t.Errorf("checkDepth(depth=%d) = %v, want %q", n, err, want)
		}
	}
	if err := checkDepth([]byte(`{"n":1e400,"s":"[{{{{{{{{{[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["}`)); err != nil {
		t.Errorf("checkDepth(1e400 + brackets in string) = %v, want nil", err)
	}
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"empty", "", "it holds 0 values"},
		{"two values", "{}{}", "it holds 2 values"},
		{"malformed", `[{"a":}]`, "the body is not valid JSON:"},
	} {
		err := checkDepth([]byte(tc.body))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("checkDepth(%s) = %v, want substring %q", tc.name, err, tc.want)
		}
	}
	bigValid := []byte(`{"k":"` + strings.Repeat("a", 1<<20) + `"}`)
	depthBench := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			if err := checkDepth(bigValid); err != nil {
				b.Fatalf("checkDepth(bigValid): %v", err)
			}
		}
	})
	if depthBench.AllocedBytesPerOp() >= 4096 {
		t.Errorf("checkDepth(1 MiB valid JSON) allocated %d B/op, want < 4 KiB/op", depthBench.AllocedBytesPerOp())
	}

	// scanJSONObjectMap & findJSONObjectMember: escaped keys, duplicate last-key-wins,
	// nested values, non-object rejection, and oversized escaped key skipped without unmarshal.
	objBytes := []byte(`{"a":1,"nested":{"x":[1,2]},"i\u0064":"first","id":"second"}`)
	members, ok := scanJSONObjectMap(objBytes)
	if !ok || string(members["a"]) != "1" || string(members["nested"]) != `{"x":[1,2]}` || string(members["id"]) != `"second"` {
		t.Fatalf("scanJSONObjectMap = (%+v, %v), want last-key-wins id=second", members, ok)
	}
	if _, ok := scanJSONObjectMap([]byte(`[]`)); ok {
		t.Error("scanJSONObjectMap([]) = true, want false")
	}
	if _, ok := scanJSONObjectMap([]byte(`{} extra`)); ok {
		t.Error("scanJSONObjectMap trailing = true, want false")
	}
	gotID, found := findJSONObjectMember(objBytes, "id")
	if !found || string(gotID) != `"second"` {
		t.Errorf("findJSONObjectMember(id) = (%q, %v), want (\"second\", true)", gotID, found)
	}
	escOnly := []byte(`{"\u0069\u0064":"escaped","` + strings.Repeat(`\u0061`, 200) + `":"skip"}`)
	gotEsc, foundEsc := findJSONObjectMember(escOnly, "id")
	if !foundEsc || string(gotEsc) != `"escaped"` {
		t.Errorf("findJSONObjectMember(escaped id) = (%q, %v), want (\"escaped\", true)", gotEsc, foundEsc)
	}
	// Oversized escaped key (> 6*len("id")+2) must not allocate during findJSONObjectMember.
	hugeEscKey := []byte(`{"` + strings.Repeat(`\u0061`, 50000) + `":"v","id":"ok"}`)
	if allocs := testing.AllocsPerRun(5, func() {
		v, ok := findJSONObjectMember(hugeEscKey, "id")
		if !ok || string(v) != `"ok"` {
			t.Fatalf("findJSONObjectMember(hugeEscKey) = (%q, %v)", v, ok)
		}
	}); allocs != 0 {
		t.Errorf("findJSONObjectMember with oversized escaped key allocated %.0f objects, want 0", allocs)
	}

	// importIDElement: whitespace-padded 1 MiB invalid ID returns "" without unmarshaling,
	// while whitespace-padded valid UUID still decodes and normalizes to lowercase.
	paddedUUID := map[string]json.RawMessage{
		"id": json.RawMessage(`"` + strings.Repeat(" ", 2000) + `11111111-1111-4111-8111-111111111111` + strings.Repeat(`\u0020`, 200) + `"`),
	}
	if got := importIDElement(paddedUUID, "id"); got != "11111111-1111-4111-8111-111111111111" {
		t.Errorf("importIDElement(padded UUID) = %q, want lowercase UUID", got)
	}
	paddedHugeBad := map[string]json.RawMessage{
		"id": json.RawMessage(`"   ` + strings.Repeat("Z", 1<<20) + `   "`),
	}
	if allocs := testing.AllocsPerRun(5, func() {
		if got := importIDElement(paddedHugeBad, "id"); got != "" {
			t.Fatalf("importIDElement(paddedHugeBad) = %q, want empty", got)
		}
	}); allocs != 0 {
		t.Errorf("importIDElement(padded 1 MiB bad ID) allocated %.0f objects, want 0", allocs)
	}

	// trimRawJSONBlanks: cover leading/trailing ASCII blanks, UTF-8 NBSP, \t\n\r\f\b,
	// \uXXXX (lowercase/uppercase/non-blank/invalid hex), and escaped backslashes before trailing escapes.
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"leading and trailing ascii and nbsp", " \u00a0core\u00a0 ", "core"},
		{"leading and trailing short escapes", `\t\n\r\f\bcore\b\f\r\n\t`, "core"},
		{"leading and trailing unicode blank escapes", `\u0020\u00a0\u00A0\u2003core\u2003\u00A0\u00a0\u0020`, "core"},
		{"non-blank unicode escape kept", `\u0041core\u0042`, `\u0041core\u0042`},
		{"invalid hex unicode escape kept", `\u00zzcore\u00zz`, `\u00zzcore\u00zz`},
		{"escaped backslash before trailing t kept", `core\\t`, `core\\t`},
		{"triple backslash before trailing t trims escape", `core\\\t`, `core\\`},
		{"escaped backslash before trailing unicode blank kept", `core\\u0020`, `core\\u0020`},
		{"triple backslash before trailing unicode blank trims escape", `core\\\u0020`, `core\\`},
	} {
		if got := string(trimRawJSONBlanks([]byte(tc.in))); got != tc.want {
			t.Errorf("trimRawJSONBlanks(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestReadPolicies_ConditionValidationRules(t *testing.T) {
	exactPrefix := "resource.big == '"
	exactSuffix := "' AND operation == 'READ'"
	exactLimitCond := exactPrefix + strings.Repeat("a", MaxExprCharsForSizing-len(exactPrefix)-len(exactSuffix)) + exactSuffix
	overLimitCond := exactPrefix + strings.Repeat("a", MaxExprCharsForSizing-len(exactPrefix)-len(exactSuffix)+1) + exactSuffix

	refused := []struct {
		name    string
		cond    string
		wantSub string
	}{
		{"empty condition", `""`, "condition must not be blank"},
		{"ASCII spaces only", `"   \t "`, "condition must not be blank"},
		{"ASCII control only", `"\u0001"`, "condition must not be blank"},
		{"mixed-case True", `"True"`, "condition boolean literal must be lowercase or uppercase"},
		{"mixed-case tRuE", `"tRuE"`, "condition boolean literal must be lowercase or uppercase"},
		{"mixed-case False", `"False"`, "condition boolean literal must be lowercase or uppercase"},
		{"tab outside quotes", `"resource.x ==\t'v'"`, "non-space whitespace"},
		{"tab inside multi-word operator", `"resource.x GREATER \tTHAN 5 OR resource.a == 'y'"`, "non-space whitespace"},
		{"tab after MATCH apostrophe pattern with paren", `"resource.x MATCH a'b('c \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after MATCH paren-apostrophe pattern", `"resource.x MATCH foo('bar \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after double-space MATCH paren-apostrophe pattern", `"resource.x MATCH  foo('bar \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after MATCH bracketed OR paren-apostrophe pattern", `"resource.x MATCH foo[a OR ('b] \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after NOT MATCH paren-apostrophe pattern", `"resource.x NOT MATCH foo('bar \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after non-MATCH paren-apostrophe attribute", `"resource.foo('bar \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after non-MATCH comma-apostrophe attribute", `"resource.foo,'bar \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after non-MATCH dot-of-paren-apostrophe attribute", `"resource.foo.of('bar \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after tight string MATCH space-bracket pattern", `"'foo'MATCH foo 'bar] \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after wildcard slash MATCH pattern with apostrophe", `"resource.x MATCH /1/'b \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after wildcard slash-bracket MATCH pattern with apostrophe", `"resource.x MATCH /1/['b \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after wildcard star MATCH pattern with apostrophe", `"resource.x MATCH *'b \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after non-MATCH slash-apostrophe token", `"resource.x == /1/'b \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab after bracketed hyphen-apostrophe before equality", `"resource.x MATCH O'Brien OR resource[a-'b] \t== resource['d']"`, "non-space whitespace"},
		{"tab inside bracketed hyphen-apostrophe", `"resource.x MATCH O'Brien OR 'ok' == resource[a-'b \tc]"`, "non-space whitespace"},
		{"tab outside quotes inside bracketed JSONPath filter", `"resource[?(@.k \t== 'a')] IS NOT NULL"`, "non-space whitespace"},
		{"tab after bracketed JSONPath key before operator", `"resource['a \tb'] \t== 'ok'"`, "non-space whitespace"},
		{"tab after MATCH nested bracket pattern", `"resource.x MATCH foo[a'b [c] 'd] \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab inside bracketed MATCH pattern with apostrophe and nested bracket", `"resource.x MATCH foo[a'b \t[c] 'd]"`, "non-space whitespace"},
		{"tab after MATCH space-bracket pattern", `"'x' MATCH foo'a 'bar] \tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab directly after MATCH O'Brien pattern", `"resource.x MATCH O'Brien\tOR resource.y == 'ok'"`, "non-space whitespace"},
		{"tab beside space after MATCH O'Brien in gap", `"resource.x MATCH O'Brien \tOR resource.y == 'a \tb'"`, "non-space whitespace"},
		{"tab beside space before operator after left string", `"'a \tb' \tMATCH O'Brien"`, "non-space whitespace"},
		{"tab beside space between operator and string", `"resource.x == \t 'a'"`, "non-space whitespace"},
		{"tab inside unquoted bracketed MATCH pattern", `"resource.x MATCH foo[a \tb]"`, "non-space whitespace"},
		{"tab between IN list elements", `"resource.x IN 'a', \t'b'"`, "non-space whitespace"},
		{"tab between entitledResources as arguments", `"subject.entitledResources.of('a').as('b', \t'c') CONTAINS resource.id"`, "non-space whitespace"},
		{"tab before FILTERED keyword", `"resource.x IN subject.owners \tFILTERED 'READ\tX'"`, "non-space whitespace"},
		{"tab outside quotes in subject allowed", `"subject allowed \t'READ' on resource"`, "non-space whitespace"},
		{"NBSP wrapping condition", `"\u00a0resource.a == 'y'\u00a0"`, "non-space whitespace"},
		{"line separator wrapping condition", `"\u2028resource.a == 'y'\u2028"`, "non-space whitespace"},
		{"bracketed unclosed quote after open bracket does not cross ] to swallow tab", `"resource.x MATCH O'Brien OR resource['a] \t== resource['d']"`, "non-space whitespace"},
		{"bracketed unclosed quote after paren does not cross ] to swallow tab", `"resource.x MATCH O'Brien OR resource[a('b] \t== resource['d']"`, "non-space whitespace"},
		{"bracketed unclosed quote after space does not cross ] to swallow tab", `"resource.x MATCH O'Brien OR resource[a 'b] \t== resource['d']"`, "non-space whitespace"},
		{"operation operand on left", `"operation == 'READ'"`, "operation is not supported in condition"},
		{"operation dot operand on left", `"operation. == 'READ'"`, "operation is not supported in condition"},
		{"operation operand on right", `"'READ' == operation"`, "operation is not supported in condition"},
		{"operation operand with hash and bracket in quoted strings", `"operation == 'READ#1' AND ']' == resource.x"`, "operation is not supported in condition"},
		{"bracketed quoted JSONPath key with operation operand", `"resource['name'] == 'ok' AND operation == 'READ'"`, "operation is not supported in condition"},
		{"bracketed quoted JSONPath key with inner bracket and operation operand", `"resource['k[0]'] == 'ok' AND operation == 'READ'"`, "operation is not supported in condition"},
		{"non-nested open brackets before operation with hash and bracket literal", `"resource[a[b] == 'x' AND operation == 'READ#1' AND ']' == resource.x"`, "operation is not supported in condition"},
		{"regex bracket inside filter before operation with hash and bracket literal", `"resource[?(@.k =~ /[/)] == 'x' AND operation == 'READ#1' AND ']' == resource.x"`, "operation is not supported in condition"},
		{"tight single-char equals after number with operation", `"111=operation"`, "operation is not supported in condition"},
		{"tight single-char less-than after number with operation", `"111<operation"`, "operation is not supported in condition"},
		{"tight single-char greater-than after number with operation", `"111>operation"`, "operation is not supported in condition"},
		{"operation IN bool list", `"operation IN true , true"`, "operation is not supported in condition"},
		{"operation MATCH subject-prefixed non-PIP pattern", `"operation MATCH subject.a-x"`, "operation is not supported in condition"},
		{"exact MaxExprCharsForSizing boundary with operation operand", `"` + exactLimitCond + `"`, "operation is not supported in condition"},
	}
	for _, tc := range refused {
		t.Run("refuses_"+tc.name, func(t *testing.T) {
			body := `[{` + viewer + `,"condition":` + tc.cond + `}]`
			recs, errs := ReadPolicies([]byte(body))
			if recs != nil || len(errs) != 1 || errs[0].Code != FormatInvalid || !strings.Contains(errs[0].Text, tc.wantSub) {
				t.Errorf("ReadPolicies(cond=%s) = (%v, %+v), want 1 FORMAT_INVALID containing %q", tc.name, recs, errs, tc.wantSub)
			}
		})
	}

	accepted := []struct {
		name       string
		cond       string
		wantParsed bool
	}{
		{"lowercase true", `"true"`, true},
		{"uppercase TRUE", `"TRUE"`, true},
		{"lowercase false", `"false"`, true},
		{"uppercase FALSE", `"FALSE"`, true},
		{"leading and trailing ASCII space and tab", `" \t resource.a == 'a\tb' \t "`, true},
		{"MATCH O'Brien apostrophe before quoted NBSP", `"resource.x MATCH O'Brien OR resource.y == 'a\u00a0b'"`, true},
		{"MATCH O'Brien apostrophe before quoted space-tab", `"resource.x MATCH O'Brien OR resource.y == 'a \tb'"`, true},
		{"MATCH O'Brien apostrophe before quoted tab-space", `"resource.x MATCH O'Brien OR resource.y == 'a\t b'"`, true},
		{"MATCH O'Brien apostrophe before quoted leading space-tab", `"resource.x MATCH O'Brien OR resource.y == ' \tb'"`, true},
		{"MATCH O'Brien apostrophe before quoted trailing tab-space", `"resource.x MATCH O'Brien OR resource.y == 'a\t '"`, true},
		{"MATCH O'Brien apostrophe before quoted space-LF", `"resource.x MATCH O'Brien OR resource.y == 'a \nb'"`, true},
		{"MATCH O'Brien apostrophe before quoted space-CR", `"resource.x MATCH O'Brien OR resource.y == 'a \rb'"`, true},
		{"MATCH O'Brien before left String with space-tab", `"resource.x MATCH O'Brien OR 'a \tb' == resource.y"`, true},
		{"MATCH O'Brien before string List with space-tab and space-LF", `"resource.x MATCH O'Brien OR resource.y IN 'a \tb', 'c \nd'"`, true},
		{"MATCH O'Brien before Access with space-tab", `"resource.x MATCH O'Brien OR subject allowed 'READ \tX' on resource"`, true},
		{"MATCH O'Brien before left Entitled with space-tab", `"resource.x MATCH O'Brien OR subject.entitledResources.of('a \tb').as('c \nd', 'e \rf') CONTAINS resource.id"`, true},
		{"MATCH O'Brien before right Entitled with space-tab", `"resource.x MATCH O'Brien OR resource.id IN subject.entitledResources.of('a \tb').as('c \nd')"`, true},
		{"MATCH O'Brien before PIPRef FILTERED with space-tab", `"resource.x MATCH O'Brien OR resource.y IN subject.owners FILTERED 'READ \tX'"`, true},
		{"MATCH O'Brien before left bracketed JSONPath key with space-tab", `"resource.x MATCH O'Brien OR resource['a \tb'] == 'ok'"`, true},
		{"MATCH O'Brien before right bracketed JSONPath key with space-tab", `"resource.x MATCH O'Brien OR 'ok' == resource['a \tb']"`, true},
		{"MATCH O'Brien before unary bracketed JSONPath filter with space-tab", `"resource.x MATCH O'Brien OR resource[?(@.k == 'a \tb')] IS NOT NULL"`, true},
		{"MATCH O'Brien before permissionScope bracketed key with space-tab", `"resource.x MATCH O'Brien OR subject.permissionScope.a['x \ty'] == 'ok'"`, true},
		{"MATCH O'Brien before JSONPath filter tight && with quoted tab", `"resource.x MATCH O'Brien OR resource[?(@.a==1&&'b \tc' == @.b)] IS NOT NULL"`, true},
		{"MATCH unclosed bracket before quoted JSONPath filter tab", `"resource.x MATCH foo[a OR resource[?(@.k=='x\ty')] == 'ok'"`, false},
		{"tight JSONPath filter equality with quoted tab", `"resource[?(@.k=='a\tb')] == 'ok'"`, false},
		{"fallback accepts wildcard slash MATCH pattern before quoted tab", `"resource.x MATCH /1/'b OR resource.y == 'a\tb'"`, false},
		{"MATCH pattern with paren and apostrophe before quoted NBSP", `"resource.x MATCH foo('bar OR resource.y == 'a\u00a0b'"`, true},
		{"MATCH pattern with nested bracket and apostrophe before quoted NBSP", `"resource.x MATCH foo[a [b] 'c] OR resource.y == 'a\u00a0b'"`, true},
		{"MATCH pattern with space-bracket and apostrophe before quoted NBSP", `"'x' MATCH foo 'bar] OR resource.y == 'a\u00a0b'"`, true},
		{"tight string before MATCH O'Brien and quoted NBSP", `"'foo'MATCH O'Brien OR resource.y == 'a\u00a0b'"`, true},
		{"attribute with hyphen and apostrophe before quoted NBSP", `"resource.a-'b == 'a\u00a0b'"`, true},
		{"subject allowed with quoted NBSP", `"subject allowed 'READ\u00a0' on resource"`, true},
		{"entitledResources with quoted NBSP and tab", `"subject.entitledResources.of('a\u00a0b').as('c\td') CONTAINS resource.id"`, true},
		{"PIPRef FILTERED with quoted tab and NBSP", `"resource.x IN subject.owners FILTERED 'READ\t\u00a0X'"`, true},
		{"IN string list with quoted tab and NBSP", `"resource.x IN 'a\tb', 'c\u00a0d'"`, true},
		{"subject allowed on resource", `"subject allowed 'READ' on resource"`, true},
		{"MATCH regex containing operation", `"resource.x MATCH /operation/*"`, true},
		{"hyphenated attribute containing operation", `"resource.last-operation IN 1,2,3"`, true},
		{"bracketed attribute containing operation", `"resource[operation] IN 1,2,3"`, true},
		{"JSONPath filter containing operation", `"resource[?(@.a == operation && @.b == 1)] IN 1,2,3"`, true},
		{"bracketed quoted JSONPath key without operation", `"resource['name'] == 'ok'"`, true},
		{"fallback accepts MATCH paren-apostrophe before quoted tab", `"resource.x MATCH foo('bar OR resource.y == 'a\tb'"`, false},
		{"fallback accepts unclosed bracket in MATCH before quoted tab", `"resource.x MATCH foo[a OR resource.y == 'a\tb'"`, false},
		{"fallback accepts unparseable entitledResources with quoted NBSP and tab", `"subject.entitledResources.of('a\u00a0b').as('c\td')"`, false},
		{"fallback accepts bracketed JSONPath with quoted tab", `"resource['a\tb'] == 'ok'"`, false},
		{"fallback accepts tight number comparison with quoted tab", `"111='a\tb'"`, false},
		{"fallback accepts tight IN list with quoted tab", `"resource.x IN 'a','b\tc'"`, false},
		{"oversized condition skips policyir in ReadPolicies and is refused by validate.PolicySets R10", `"` + overLimitCond + `"`, false},
	}
	for _, tc := range accepted {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			if tc.wantParsed {
				var rawCond string
				if err := json.Unmarshal([]byte(tc.cond), &rawCond); err != nil {
					t.Fatalf("unmarshal cond fixture: %v", err)
				}
				if _, err := policyir.ParseConditionSpans(trimBlanks(rawCond), policyir.PlaceRuleCondition, ""); err != nil {
					t.Fatalf("fixture %q failed policyir.ParseConditionSpans (must exercise parsed path, not fallback): %v", rawCond, err)
				}
			}
			body := `[{` + viewer + `,"condition":` + tc.cond + `}]`
			recs, errs := ReadPolicies([]byte(body))
			if len(errs) > 0 || len(recs) != 1 {
				t.Errorf("ReadPolicies(cond=%s) = (%v, %+v), want 1 record and no errors", tc.name, recs, errs)
			}
		})
	}

	t.Run("ReadAllDomains refuses missing component", func(t *testing.T) {
		_, errs := ReadAllDomains([]byte(`{"domainPolicies":[{"resourceType":"R","operation":"READ","roles":["ROLE_A"]}]}`))
		want := []Error{{Code: FormatInvalid, Record: 0, Text: "domainPolicies[0]: component is required"}}
		if !reflect.DeepEqual(errs, want) {
			t.Errorf("ReadAllDomains(missing component) = %+v, want %+v", errs, want)
		}
	})
}
