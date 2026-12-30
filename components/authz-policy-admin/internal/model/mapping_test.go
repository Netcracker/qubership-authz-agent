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
	"strings"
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
		{"emits merged entry with empty productMapping when only empty customMapping is set",
			`[{"name":"subject.permissions.m","pipType":"MAPPING","type":"UUID","domain":"d",` +
				`"customMapping":{},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"customMapping":{},"cacheable":true}]`},
		{"lone subject.permissions preserves domain, cacheable false, and empty maps",
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","domain":"billing",` +
				`"productMapping":{},"customMapping":{},"cacheable":false}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","domain":"billing",` +
				`"productMapping":{},"customMapping":{},"cacheable":false}]`},
		{"lone bare subject.permissions emits even when both mappings are absent",
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":true}]`},
		{"lone bare subject.permissions defaults absent cacheable to true and drops non-v3 fields",
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cachePeriod":60,"description":"drop","deprecated":true,"extra":"drop"}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":true}]`},
		{"lone bare subject.permissions defaults null cacheable to true and drops non-v3 fields",
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":null,"cachePeriod":60,"description":"drop","deprecated":false,"extra":"drop"}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","cacheable":true}]`},
		{"lone subject.permissions with only empty productMapping still emits",
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","domain":"d","productMapping":{},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","domain":"d","productMapping":{},"cacheable":true}]`},
		{"subject.permissions merged with suffixed MAPPING drops domain and forces cacheable true",
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","domain":"d1","cacheable":false},` +
				`{"name":"subject.permissions.m","pipType":"MAPPING","type":"UUID","domain":"d2","customMapping":{"subject.roles":{"R1":["p1"]}},"cacheable":false}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"customMapping":{"subject.roles":{"R1":["p1"]}},"cacheable":true}]`},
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
		{"emits merged entry with empty productMapping when suffixed MAPPING has empty productMapping and no customMapping",
			`[{"name":"subject.permissions.empty","pipType":"MAPPING","type":"UUID","domain":"d","productMapping":{},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"cacheable":true}]`},
		{"emits merged entry with empty productMapping when suffixed MAPPING has absent mappings",
			`[{"name":"subject.permissions.bare","pipType":"MAPPING","type":"UUID","domain":"d","cacheable":false}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"cacheable":true}]`},
		{"emits merged entry with empty productMapping when suffixed MAPPING has explicit null mappings",
			`[{"name":"subject.permissions.null","pipType":"MAPPING","type":"UUID","domain":"d","productMapping":null,"customMapping":null,"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"cacheable":true}]`},
		{"ignores malformed MAPPING and still merges subsequent valid MAPPING declarations",
			`[{"name":"subject.permissions.bad","pipType":"MAPPING","type":"UUID","domain":"d1","productMapping":123,"cacheable":true},` +
				`{"name":"subject.permissions.good","pipType":"MAPPING","type":"UUID","domain":"d2","productMapping":{"subject.roles":{"R1":["P1"]}},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{"subject.roles":{"R1":["P1"]}},"cacheable":true}]`},
		{"discards entire MAPPING declaration when productMapping is valid and customMapping is malformed",
			`[{"name":"subject.permissions.partial1","pipType":"MAPPING","type":"UUID","domain":"d1",` +
				`"productMapping":{"subject.roles":{"R1":["P1"]}},"customMapping":123,"cacheable":true}]`,
			`[]`},
		{"discards entire MAPPING declaration when productMapping is malformed and customMapping is valid",
			`[{"name":"subject.permissions.partial2","pipType":"MAPPING","type":"UUID","domain":"d1",` +
				`"productMapping":123,"customMapping":{"subject.roles":{"R1":["C1"]}},"cacheable":true}]`,
			`[]`},
		{"discards partially malformed MAPPING declarations without leaking valid sibling fields alongside a valid declaration",
			`[{"name":"subject.permissions.partial1","pipType":"MAPPING","type":"UUID","domain":"d1",` +
				`"productMapping":{"subject.roles":{"R1":["LEAK_P"]}},"customMapping":"bad","cacheable":true},` +
				`{"name":"subject.permissions.partial2","pipType":"MAPPING","type":"UUID","domain":"d2",` +
				`"productMapping":"bad","customMapping":{"subject.roles":{"R1":["LEAK_C"]}},"cacheable":true},` +
				`{"name":"subject.permissions.good","pipType":"MAPPING","type":"UUID","domain":"d3",` +
				`"productMapping":{"subject.roles":{"R2":["KEEP"]}},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{"subject.roles":{"R2":["KEEP"]}},"cacheable":true}]`},
		{"omits MAPPING PIPs with malformed mapping payloads",
			`[{"name":"subject.permissions.nullinner","pipType":"MAPPING","type":"UUID","domain":"d","productMapping":{"subject.roles":null},"cacheable":true},` +
				`{"name":"subject.permissions.nullslice","pipType":"MAPPING","type":"UUID","domain":"d","customMapping":{"subject.roles":{"R":null}},"cacheable":true},` +
				`{"name":"subject.permissions.nullelem","pipType":"MAPPING","type":"UUID","domain":"d","customMapping":{"subject.roles":{"R":["p1",null]}},"cacheable":true},` +
				`{"name":"subject.permissions.bad","pipType":"MAPPING","type":"UUID","domain":"d","productMapping":123,"cacheable":true},` +
				`{"name":"subject.z","pipType":"TOKEN","type":"UUID","domain":"d","claim":"z","cacheable":false}]`,
			`[{"name":"subject.z","pipType":"TOKEN","type":"UUID","domain":"d","claim":"z","cacheable":false}]`},
		{"inserts merged entry after an existing non-mapping PIP of the same name",
			`[{"name":"subject.permissions","pipType":"TOKEN","type":"UUID","domain":"d","claim":"p","cacheable":false},` +
				`{"name":"subject.permissions.m","pipType":"MAPPING","type":"UUID","domain":"d","customMapping":{},"cacheable":true}]`,
			`[{"name":"subject.permissions","pipType":"TOKEN","type":"UUID","domain":"d","claim":"p","cacheable":false},` +
				`{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","productMapping":{},"customMapping":{},"cacheable":true}]`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := mustMarshal(t, MergeMappingPIPs(mustPIPs(c.in)))
			if got != c.want {
				t.Errorf("MergeMappingPIPs(%s) =\n%s\nwant\n%s", c.in, got, c.want)
			}
		})
	}

	t.Run("large outer key with many inner values and repeated empty permissions deduplicates smoothly", func(t *testing.T) {
		longAttr := "subject." + strings.Repeat("a", 4096)
		var inner strings.Builder
		inner.WriteByte('{')
		for i := range 200 {
			if i > 0 {
				inner.WriteByte(',')
			}
			fmt.Fprintf(&inner, `"v%d":["p1","p1"]`, i)
		}
		inner.WriteString(`,"manyEmpty":[`)
		for i := range 5000 {
			if i > 0 {
				inner.WriteByte(',')
			}
			inner.WriteString(`""`)
		}
		inner.WriteString(`]}`)
		rawMapping := json.RawMessage(`{"` + longAttr + `":` + inner.String() + `}`)
		if !validPermissionMapping(rawMapping) {
			t.Fatalf("validPermissionMapping(large valid) = false, want true")
		}
		pipType := "MAPPING"
		merged := MergeMappingPIPs([]PIP{{Name: "subject.permissions.big", PipType: &pipType, ProductMapping: rawMapping}})
		if len(merged) != 1 {
			t.Fatalf("len(MergeMappingPIPs) = %d, want 1", len(merged))
		}
		var decoded map[string]map[string][]string
		if err := json.Unmarshal(merged[0].ProductMapping, &decoded); err != nil {
			t.Fatalf("json.Unmarshal(merged.ProductMapping): %v", err)
		}
		if got := decoded[longAttr]["manyEmpty"]; len(got) != 1 || got[0] != "" {
			t.Errorf("decoded[longAttr][manyEmpty] = %q, want [\"\"]", got)
		}
		parsed, ok := parsePermissionMapping(rawMapping)
		if !ok || len(parsed[longAttr]) != 201 {
			t.Fatalf("parsePermissionMapping(large valid) = (ok=%t, len=%d), want (true, 201)", ok, len(parsed[longAttr]))
		}
		if _, hasEmpty := parsed[longAttr]["manyEmpty"][""]; len(parsed[longAttr]["manyEmpty"]) != 1 || !hasEmpty {
			t.Errorf("parsed[longAttr][manyEmpty] = %v, want single empty-string entry", parsed[longAttr]["manyEmpty"])
		}
		if len(merged[0].ProductMapping) >= len(rawMapping)/2 {
			t.Errorf("merged ProductMapping len = %d, want < %d (deduplicated)", len(merged[0].ProductMapping), len(rawMapping)/2)
		}
	})

	t.Run("ignores MAPPING PIPs with truncated or trailing-token raw JSON payloads", func(t *testing.T) {
		pipType := "MAPPING"
		cases := []struct {
			name string
			raw  json.RawMessage
		}{
			{"missing closing outer brace", json.RawMessage(`{"subject.roles":{"R1":["P"]}`)},
			{"trailing token after object", json.RawMessage(`{"subject.roles":{"R1":["P"]}}{}`)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := MergeMappingPIPs([]PIP{{
					Name:           "subject.permissions.bad",
					PipType:        &pipType,
					ProductMapping: tc.raw,
					CustomMapping:  tc.raw,
				}})
				if len(got) != 0 {
					t.Errorf("MergeMappingPIPs(%s) = %+v, want empty", tc.raw, got)
				}
			})
		}
	})
}

func TestMergeMappingPIPs_LoneNullCacheableAndEmptyDomain(t *testing.T) {
	mp := "MAPPING"
	emptyDomain := ""
	got := MergeMappingPIPs([]PIP{{
		Name:      "subject.permissions",
		PipType:   &mp,
		Domain:    &emptyDomain,
		Cacheable: json.RawMessage("null"),
	}})
	if len(got) != 1 {
		t.Fatalf("MergeMappingPIPs = %+v, want 1 item", got)
	}
	if string(got[0].Cacheable) != "true" {
		t.Errorf("Cacheable = %s, want true when stored cacheable is null", got[0].Cacheable)
	}
	if got[0].Domain != nil {
		t.Errorf("Domain = %q, want nil when stored domain is empty", *got[0].Domain)
	}

	gotPadded := MergeMappingPIPs([]PIP{{
		Name:           "subject.permissions.padded",
		PipType:        &mp,
		ProductMapping: json.RawMessage(" null "),
		CustomMapping:  json.RawMessage("   "),
	}})
	if len(gotPadded) != 1 || string(gotPadded[0].ProductMapping) != "{}" || len(gotPadded[0].CustomMapping) != 0 {
		t.Errorf("MergeMappingPIPs(whitespace-padded null/blank) = %+v, want merged subject.permissions with productMapping:{} and no customMapping", gotPadded)
	}
}

func BenchmarkValidPermissionMappingAndParse(b *testing.B) {
	longAttr := "subject." + strings.Repeat("a", 4096)
	var inner strings.Builder
	inner.WriteString(`{"manyEmpty":[`)
	for i := range 5000 {
		if i > 0 {
			inner.WriteByte(',')
		}
		inner.WriteString(`""`)
	}
	inner.WriteString(`]}`)
	rawMapping := json.RawMessage(`{"` + longAttr + `":` + inner.String() + `}`)

	b.Run("validPermissionMapping", func(b *testing.B) {
		for b.Loop() {
			if !validPermissionMapping(rawMapping) {
				b.Fatal("validPermissionMapping returned false")
			}
		}
	})
	b.Run("parsePermissionMapping", func(b *testing.B) {
		for b.Loop() {
			if _, ok := parsePermissionMapping(rawMapping); !ok {
				b.Fatal("parsePermissionMapping returned false")
			}
		}
	})
	b.Run("jsonUnmarshal", func(b *testing.B) {
		for b.Loop() {
			var m map[string]map[string][]string
			if err := json.Unmarshal(rawMapping, &m); err != nil {
				b.Fatal(err)
			}
		}
	})
}
