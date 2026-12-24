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
	"encoding/json"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

// A key with a slash, a right side with a comma, and an index list with
// spaces decide as the parity goldens of legacy record: resource.x/y reads
// the member "x/y", true,false the member "true,false", and [ 0 , 1 ] the
// elements 0 and 1. A request without the member "true,false" and with a == y
// is left out: legacy ends the condition there, an interruption the agent
// does not reproduce.
func TestASlashACommaAndAnIndexListWithSpacesDecideAsLegacy(t *testing.T) {
	for _, tc := range []struct {
		golden, condition, resource string
		want                        bool
	}{
		{"o70-bool-key-true read-a-n", "resource.x IN true,false OR resource.a == 'y'",
			`{"a": "n", "x": true, "true,false": [true]}`, true},
		{"o70-bool-key-false read-a-n", "resource.x IN true,false OR resource.a == 'y'",
			`{"a": "n", "x": true, "true,false": [false]}`, false},
		{"o70-bool-key-false read-a-y", "resource.x IN true,false OR resource.a == 'y'",
			`{"a": "y", "x": true, "true,false": [false]}`, true},
		{"o70-bool-no-key read-a-n", "resource.x IN true,false OR resource.a == 'y'", `{"a": "n", "x": true}`, false},
		{"s16-slash-in-a-path probe", "resource.x/y == 'v' OR resource.a == 'y'",
			`{"a": "n", "x/y": "v", "x": {"y": "v"}}`, true},
		{"o72-index-spaces-two second-a-n", "resource.l[ 0 , 1 ] CONTAINS 'w' OR resource.a == 'y'",
			`{"a": "n", "l": ["v", "w"]}`, true},
		{"o72-index-spaces-two neither-a-n", "resource.l[ 0 , 1 ] CONTAINS 'w' OR resource.a == 'y'",
			`{"a": "n", "l": ["v", "x"]}`, false},
	} {
		got := evalPIPCondition(t, tc.condition, "", "null",
			`{"operation": "read", "type": "doc", "resource": `+tc.resource+`}`)
		if got != tc.want {
			t.Errorf("%s: allow of %s over %s = %v, want %v", tc.golden, tc.condition, tc.resource, got, tc.want)
		}
	}
}

func TestANumberLiteralIsHeldAsAJSONNumber(t *testing.T) {
	for text, want := range map[string]string{
		"0": "0", "000": "0", "005": "5", "0.5": "0.5", "00.5": "0.5", "001.10": "1.10", "-0.5": "-0.5", "100": "100",
	} {
		for _, o := range []struct {
			operand policyir.Operand
			want    string
		}{
			{policyir.Number{Text: text}, want},
			{policyir.List{Items: []policyir.Literal{policyir.Number{Text: text}}}, "[" + want + "]"},
		} {
			l, err := literal(o.operand)
			if err != nil {
				t.Errorf("literal(%#v): %v", o.operand, err)
				continue
			}
			if got := jsonvalue.Encode(l.value); got != o.want || !json.Valid([]byte(got)) {
				t.Errorf("literal(%#v) = %s, want %s", o.operand, got, o.want)
			}
		}
	}
}
