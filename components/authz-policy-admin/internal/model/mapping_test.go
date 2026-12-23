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
	"testing"
)

func TestMergeMappingPIPs(t *testing.T) {
	mustPIPs := func(raw string) []PIP {
		t.Helper()
		var out []PIP
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("json.Unmarshal(%s): %v", raw, err)
		}
		return out
	}

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"no MAPPING PIPs passes through unchanged, including nil pipType",
			`[{"name":"subject.a","pipType":"TOKEN","type":"UUID","domain":"d","claim":"a","cacheable":false},` +
				`{"name":"subject.nil","domain":"d"}]`,
			`[{"name":"subject.a","pipType":"TOKEN","type":"UUID","domain":"d","claim":"a","cacheable":false},` +
				`{"name":"subject.nil","domain":"d"}]`},
		{"merges multiple MAPPING PIPs into one subject.permissions in name order before multiple later PIPs",
			`[{"name":"subject.a","pipType":"TOKEN","type":"UUID","domain":"d1","claim":"a","cacheable":false},` +
				`{"name":"subject.permissions.m1","pipType":"MAPPING","type":"UUID","domain":"d1",` +
				`"productMapping":{"subject.roles":{"R1":["P","P","Q"],"R2":["X"]}},` +
				`"customMapping":{"subject.roles":{"R1":["C1"]}},"cacheable":true},` +
				`{"name":"subject.permissions.m2","pipType":"MAPPING","type":"UUID","domain":"d2",` +
				`"productMapping":{"subject.roles":{"R1":["O","P"]}},` +
				`"customMapping":{"subject.roles":{"R1":["C1","C2"]}},"cacheable":true},` +
				`{"name":"subject.x","pipType":"HEADER","type":"UUID","domain":"d2","header":"X-X","cacheable":false},` +
				`{"name":"subject.z","pipType":"HEADER","type":"UUID","domain":"d2","header":"X-Z","cacheable":false}]`,
			`[{"name":"subject.a","pipType":"TOKEN","type":"UUID","domain":"d1","claim":"a","cacheable":false},` +
				`{"name":"subject.permissions","pipType":"MAPPING","type":"UUID",` +
				`"productMapping":{"subject.roles":{"R1":["O","P","Q"],"R2":["X"]}},` +
				`"customMapping":{"subject.roles":{"R1":["C1","C2"]}},"cacheable":true},` +
				`{"name":"subject.x","pipType":"HEADER","type":"UUID","domain":"d2","header":"X-X","cacheable":false},` +
				`{"name":"subject.z","pipType":"HEADER","type":"UUID","domain":"d2","header":"X-Z","cacheable":false}]`},
		{"emits merged entry when only productMapping is set",
			`[{"name":"subject.permissions.m","pipType":"MAPPING","type":"UUID","domain":"d",` +
				`"productMapping":{"subject.roles":{"R1":["P"]}},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID",` +
				`"productMapping":{"subject.roles":{"R1":["P"]}},"cacheable":true}]`},
		{"emits merged entry when only empty customMapping is set",
			`[{"name":"subject.permissions.m","pipType":"MAPPING","type":"UUID","domain":"d",` +
				`"customMapping":{},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","customMapping":{},"cacheable":true}]`},
		{"preserves empty customMapping object alongside productMapping",
			`[{"name":"subject.permissions.m","pipType":"MAPPING","type":"UUID","domain":"d",` +
				`"productMapping":{"subject.roles":{"R1":["P"]}},"customMapping":{},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID",` +
				`"productMapping":{"subject.roles":{"R1":["P"]}},"customMapping":{},"cacheable":true}]`},
		{"preserves explicit empty permission arrays",
			`[{"name":"subject.permissions.m1","pipType":"MAPPING","type":"UUID","domain":"d1",` +
				`"productMapping":{"subject.roles":{"R_EMPTY":[]}},"customMapping":{"subject.roles":{"ROLE_ADMIN":[]}},"cacheable":true},` +
				`{"name":"subject.permissions.m2","pipType":"MAPPING","type":"UUID","domain":"d2",` +
				`"customMapping":{"subject.roles":{"ROLE_ADMIN":["p1"]}},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID",` +
				`"productMapping":{"subject.roles":{"R_EMPTY":[]}},` +
				`"customMapping":{"subject.roles":{"ROLE_ADMIN":["p1"]}},"cacheable":true}]`},
		{"omits MAPPING PIPs with empty productMapping and no customMapping",
			`[{"name":"subject.permissions.empty","pipType":"MAPPING","type":"UUID","domain":"d","productMapping":{},"cacheable":true}]`,
			`[]`},
		{"omits MAPPING PIPs with null, null-element, or malformed mapping payloads",
			`[{"name":"subject.permissions.null","pipType":"MAPPING","type":"UUID","domain":"d","productMapping":null,"customMapping":null,"cacheable":true},` +
				`{"name":"subject.permissions.nullinner","pipType":"MAPPING","type":"UUID","domain":"d","productMapping":{"subject.roles":null},"cacheable":true},` +
				`{"name":"subject.permissions.nullslice","pipType":"MAPPING","type":"UUID","domain":"d","customMapping":{"subject.roles":{"R":null}},"cacheable":true},` +
				`{"name":"subject.permissions.nullelem","pipType":"MAPPING","type":"UUID","domain":"d","customMapping":{"subject.roles":{"R":["p1",null]}},"cacheable":true},` +
				`{"name":"subject.permissions.bad","pipType":"MAPPING","type":"UUID","domain":"d","productMapping":123,"cacheable":true},` +
				`{"name":"subject.z","pipType":"TOKEN","type":"UUID","domain":"d","claim":"z","cacheable":false}]`,
			`[{"name":"subject.z","pipType":"TOKEN","type":"UUID","domain":"d","claim":"z","cacheable":false}]`},
		{"inserts merged entry after an existing non-mapping PIP of the same name",
			`[{"name":"subject.permissions","pipType":"TOKEN","type":"UUID","domain":"d","claim":"p","cacheable":false},` +
				`{"name":"subject.permissions.m","pipType":"MAPPING","type":"UUID","domain":"d","customMapping":{},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"TOKEN","type":"UUID","domain":"d","claim":"p","cacheable":false},` +
				`{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","customMapping":{},"cacheable":true}]`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := mustMarshal(t, MergeMappingPIPs(mustPIPs(c.in)))
			if got != c.want {
				t.Errorf("MergeMappingPIPs(%s) =\n%s\nwant\n%s", c.in, got, c.want)
			}
		})
	}
}
