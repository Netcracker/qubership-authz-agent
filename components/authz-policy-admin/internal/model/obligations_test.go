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
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestJsonEncodedLen_MatchesEncode(t *testing.T) {
	samples := []string{
		"",
		"plain ascii 123",
		`quotes " and \ backslashes`,
		"html <tag> & ampersand",
		"controls \n \r \t \b \f \x00 \x01 \x1f",
		"separators \u2028 and \u2029",
		"unicode \u00a0 \u0131 \u2003 \U0001f600",
		string([]byte{0xff, 'a', 0xfe}),
	}
	for b := range 0x80 {
		samples = append(samples, string([]byte{byte(b)}))
	}
	for _, s := range samples {
		enc, err := encode(s)
		if err != nil {
			t.Fatalf("encode(%q): %v", s, err)
		}
		if got, want := jsonEncodedLen(s), int64(len(enc)); got != want {
			t.Errorf("jsonEncodedLen(%q) = %d, want %d (encoded: %s)", s, got, want, string(enc))
		}
	}
}

func TestBlankDomain(t *testing.T) {
	cases := []struct {
		domain string
		want   bool
	}{
		{"", true},
		{"   ", true},
		{"\t\r\n", true},
		{"\u00a0", true},
		{"\u2003", true},
		{" \u00a0 ", true},
		{"billing", false},
		{" billing ", false},
		{"a\u00a0b", false},
	}
	for _, tc := range cases {
		if got := BlankDomain(tc.domain); got != tc.want {
			t.Errorf("BlankDomain(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}

func TestReadObligations_ValidAndNormalized(t *testing.T) {
	body := []byte(`[
		{
			"id": "  11111111-1111-4111-8111-111111111111\t",
			"domain": "ignored-domain",
			"tenantId": "ignored-tenant",
			"unknownKey": 42,
			"component": "comp\u00a0one",
			"resourceType": "All",
			"reason": "because\u00a0reasons",
			"roles": ["R2", "R1", "R2", "R\u00a03"],
			"fieldPolicyOperation": "ALL",
			"fieldPolicyType": "WHITELIST",
			"fields": ["b", "a", "b", "c\u00a0d"]
		},
		{
			"id": null,
			"component": "svc",
			"resourceType": "Order",
			"roles": ["ADMIN"],
			"fieldPolicyOperation": "READ",
			"fieldPolicyType": "FULL_ACCESS",
			"fields": null
		},
		{
			"id": "   ",
			"component": "svc",
			"resourceType": "ALL",
			"roles": ["VIEWER"],
			"fieldPolicyOperation": "WRITE",
			"fieldPolicyType": "FULL_ACCESS",
			"fields": []
		}
	]`)
	obs, errs := ReadObligations(body, "billing")
	if len(errs) != 0 {
		t.Fatalf("ReadObligations returned errors: %+v", errs)
	}
	if len(obs) != 3 {
		t.Fatalf("len(obs) = %d, want 3", len(obs))
	}
	if obs[0].ID != "11111111-1111-4111-8111-111111111111" {
		t.Errorf("obs[0].ID = %q, want lowercased trimmed UUID", obs[0].ID)
	}
	if obs[0].Domain != "billing" || obs[1].Domain != "billing" || obs[2].Domain != "billing" {
		t.Errorf("domains = (%q, %q, %q), want all billing", obs[0].Domain, obs[1].Domain, obs[2].Domain)
	}
	if obs[0].Component != "comp\u00a0one" {
		t.Errorf("obs[0].Component = %q, want %q", obs[0].Component, "comp\u00a0one")
	}
	if obs[0].ResourceType != "all" || obs[2].ResourceType != "all" {
		t.Errorf("folded resourceTypes = (%q, %q), want (all, all)", obs[0].ResourceType, obs[2].ResourceType)
	}
	if obs[0].Reason == nil || *obs[0].Reason != "because\u00a0reasons" {
		t.Errorf("obs[0].Reason = %v, want %q", obs[0].Reason, "because\u00a0reasons")
	}
	if want := []string{"R1", "R2", "R\u00a03"}; !slices.Equal(obs[0].Roles, want) {
		t.Errorf("obs[0].Roles = %v, want %v", obs[0].Roles, want)
	}
	if want := []string{"a", "b", "c\u00a0d"}; !slices.Equal(obs[0].Fields, want) {
		t.Errorf("obs[0].Fields = %v, want %v", obs[0].Fields, want)
	}
	if !IsUUID(obs[1].ID) || !IsUUID(obs[2].ID) || obs[1].ID == obs[2].ID {
		t.Errorf("generated IDs = (%q, %q), want distinct UUIDs", obs[1].ID, obs[2].ID)
	}
	if obs[1].Reason != nil {
		t.Errorf("obs[1].Reason = %v, want nil", obs[1].Reason)
	}
	if obs[1].Fields == nil || len(obs[1].Fields) != 0 {
		t.Errorf("obs[1].Fields = %#v, want non-nil empty slice", obs[1].Fields)
	}
	raw, err := encode(obs[1])
	if err != nil {
		t.Fatalf("encode(obs[1]): %v", err)
	}
	if strings.Contains(string(raw), `"reason"`) || !strings.Contains(string(raw), `"fields":[]`) {
		t.Errorf("encoded obs[1] = %s, want omitted reason and fields:[]", string(raw))
	}

	empty, errs := ReadObligations([]byte(`[]`), "billing")
	if len(errs) != 0 || empty == nil || len(empty) != 0 {
		t.Errorf("ReadObligations([]) = (%#v, %+v), want non-nil empty slice and nil errors", empty, errs)
	}
}

func TestReadObligations_ValidationErrors(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantCode Code
		wantSub  string
	}{
		{"not array", `{}`, FormatInvalid, "not a JSON array"},
		{"not object element", `[123]`, FormatInvalid, "not a JSON object"},
		{"non-string domain", `[{"domain":123,"component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, FormatInvalid, "domain must be a string"},
		{"nbsp-padded uuid refused", `[{"id":"\u00a011111111-1111-4111-8111-111111111111","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, FormatInvalid, "id is not a UUID"},
		{"non-uuid id", `[{"id":"not-a-uuid","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, FormatInvalid, "id is not a UUID"},
		{"blank component", `[{"component":" \u00a0 ","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, FormatInvalid, "component is blank"},
		{"blank resourceType", `[{"component":"c","resourceType":" ","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, FormatInvalid, "resourceType is blank"},
		{"empty roles", `[{"component":"c","resourceType":"Order","roles":[],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, FormatInvalid, "roles must not be empty"},
		{"null role item", `[{"component":"c","resourceType":"Order","roles":[null],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, FormatInvalid, "roles[0] must be a string"},
		{"hash in role", `[{"component":"c","resourceType":"Order","roles":["R#1"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, FormatInvalid, "must not contain '#'"},
		{"blank role", `[{"component":"c","resourceType":"Order","roles":[" \u00a0 "],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`, FormatInvalid, "roles[0] is blank"},
		{"bad operation case", `[{"component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"read","fieldPolicyType":"FULL_ACCESS"}]`, FormatInvalid, "fieldPolicyOperation"},
		{"bad type", `[{"component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"BLACKLIST"}]`, FormatInvalid, "fieldPolicyType"},
		{"whitelist missing fields", `[{"component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST"}]`, FormatInvalid, "fields must not be empty"},
		{"full access with fields", `[{"component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS","fields":["a"]}]`, FormatInvalid, "fields must be empty"},
		{"hash in field", `[{"component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["a#b"]}]`, FormatInvalid, "must not contain '#'"},
		{"null in fields", `[{"component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[null]}]`, FormatInvalid, "fields[0] must be a string"},
		{"duplicate id case-insensitive", `[
			{"id":"11111111-1111-4111-8111-111111111111","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"},
			{"id":"11111111-1111-4111-8111-111111111111","component":"c","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"FULL_ACCESS"}
		]`, DuplicateElement, "records 0 and 1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, errs := ReadObligations([]byte(tc.body), "billing")
			if len(errs) == 0 {
				t.Fatalf("expected error %s containing %q, got nil", tc.wantCode, tc.wantSub)
			}
			found := false
			for _, e := range errs {
				if e.Code == tc.wantCode && strings.Contains(e.Text, tc.wantSub) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("errs = %+v, want code %s with substring %q", errs, tc.wantCode, tc.wantSub)
			}
		})
	}
}

func TestReadObligations_CapsAndOverflowWithStorableErrors(t *testing.T) {
	// Large invalid inner array [0,0,...] stops at MaxObligationDiagnostics.
	var zeros strings.Builder
	zeros.WriteString(`[{"component":"c","resourceType":"Order","roles":[`)
	for i := range 2000 {
		if i > 0 {
			zeros.WriteByte(',')
		}
		zeros.WriteByte('0')
	}
	zeros.WriteString(`],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`)
	_, errs := ReadObligations([]byte(zeros.String()), "billing")
	if len(errs) != MaxObligationDiagnostics {
		t.Errorf("invalid roles error count = %d, want %d", len(errs), MaxObligationDiagnostics)
	}

	// Zero budget returns nil, nil immediately.
	obs, errs := ReadObligationsWithBudget([]byte(`[{"bad":1}]`), "billing", 0)
	if obs != nil || errs != nil {
		t.Errorf("zero budget returned (%v, %v), want (nil, nil)", obs, errs)
	}

	// Exact boundary: 50,000 entries pass CheckStorable(ObligationBody) and ReadObligationsWithBudget without LIMIT_EXCEEDED.
	var exact50k strings.Builder
	exact50k.WriteByte('[')
	for i := range maxObligationUploadEntries {
		if i > 0 {
			exact50k.WriteByte(',')
		}
		exact50k.WriteString(`{"component":"c","resourceType":"O","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`)
	}
	exact50k.WriteByte(']')
	exact50kBytes := []byte(exact50k.String())
	if errs := CheckStorable(exact50kBytes, ObligationBody, 1000); len(errs) != 0 {
		t.Fatalf("CheckStorable on %d valid obligations = %d errors, want 0", maxObligationUploadEntries, len(errs))
	}
	if obs, errs := ReadObligationsWithBudget(exact50kBytes, "billing", MaxObligationDiagnostics); len(errs) != 0 || len(obs) != maxObligationUploadEntries {
		t.Fatalf("ReadObligationsWithBudget(%d) = (len=%d, errs=%+v), want (%d, 0)", maxObligationUploadEntries, len(obs), errs, maxObligationUploadEntries)
	}

	// 50,001 entries where the first 64 ALSO carry storable-value errors (\u0000):
	// CheckStorable(ObligationBody) returns nil on overflow so ReadObligationsWithBudget
	// gets full budget and emits the single LIMIT_EXCEEDED error.
	var big strings.Builder
	big.WriteByte('[')
	for i := range maxObligationUploadEntries + 1 {
		if i > 0 {
			big.WriteByte(',')
		}
		if i < 64 {
			big.WriteString(`{"component":"bad\u0000","resourceType":"O","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`)
		} else {
			big.WriteString(`{}`)
		}
	}
	big.WriteByte(']')
	bigBytes := []byte(big.String())

	storableErrs := CheckStorable(bigBytes, ObligationBody, 1000)
	if len(storableErrs) != 0 {
		t.Fatalf("CheckStorable on 50,001 obligations = %d errors, want 0 so ReadObligationsWithBudget emits LIMIT_EXCEEDED", len(storableErrs))
	}
	_, readErrs := ReadObligationsWithBudget(bigBytes, "billing", MaxObligationDiagnostics-len(storableErrs))
	if len(readErrs) != 1 || readErrs[0].Code != LimitExceeded {
		t.Fatalf("ReadObligationsWithBudget(50001) = %+v, want single LIMIT_EXCEEDED", readErrs)
	}

	// CheckStorable ObligationBody attribution on <= 50,000 entries.
	storableBody := []byte(`[
		{"id":"11111111-1111-4111-8111-111111111111","component":"a\u0000b"},
		{"component":"c\u0000d"}
	]`)
	got := CheckStorable(storableBody, ObligationBody, 1000)
	if len(got) != 2 {
		t.Fatalf("CheckStorable(ObligationBody) = %+v, want 2 errors", got)
	}
	if got[0].Element != "11111111-1111-4111-8111-111111111111" || strings.HasPrefix(got[0].Text, "record 0:") {
		t.Errorf("got[0] = %+v, want attributed to UUID without record prefix", got[0])
	}
	if got[1].Element != "" || !strings.HasPrefix(got[1].Text, "record 1: ") {
		t.Errorf("got[1] = %+v, want unnamed with 'record 1: ' prefix", got[1])
	}

	// Oversized invalid fieldPolicyOperation and fieldPolicyType do not echo payload
	// or decode/allocate the 1 MiB strings directly through ReadObligations; 64-rune escaped values
	// still echo; and exhausted diagnostic budgets skip decoding subsequent multi-megabyte fields
	// and trailing records.
	hugeVal := strings.Repeat("Z", 1<<20) // 1 MiB each -> 2 MiB combined
	hugeBody := []byte(fmt.Sprintf(`[{"component":"c","resourceType":"O","roles":["R"],"fieldPolicyOperation":%q,"fieldPolicyType":%q}]`, hugeVal, hugeVal))
	_, hugeErrs := ReadObligations(hugeBody, "billing")
	if len(hugeErrs) != 2 {
		t.Fatalf("oversized enum errors = %d (%+v), want 2", len(hugeErrs), hugeErrs)
	}
	for _, e := range hugeErrs {
		if len(e.Text) > 100 || strings.Contains(e.Text, "ZZZZ") {
			t.Errorf("oversized enum diagnostic echoed payload: len=%d text=%q", len(e.Text), e.Text[:min(80, len(e.Text))])
		}
	}
	hugeBench := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			_, _ = ReadObligations(hugeBody, "billing")
		}
	})
	if hugeBench.AllocedBytesPerOp() >= 64*1024 {
		t.Errorf("oversized enum ReadObligations allocated %d B/op (want < 64 KiB/op directly on 2 MiB body)", hugeBench.AllocedBytesPerOp())
	}

	shortBadBody := `[{"component":"c","resourceType":"O","roles":["R"],"fieldPolicyOperation":"DELETE","fieldPolicyType":"BLACKLIST"}]`
	_, shortErrs := ReadObligations([]byte(shortBadBody), "billing")
	if len(shortErrs) != 2 || !strings.Contains(shortErrs[0].Text, `"DELETE"`) || !strings.Contains(shortErrs[1].Text, `"BLACKLIST"`) {
		t.Errorf("short invalid enum errors = %+v, want quoted DELETE and BLACKLIST", shortErrs)
	}

	// 64-rune \uXXXX-escaped invalid enum (386 raw bytes > 256, <= maxRawEchoedStringBytes = 770) still echoes.
	escaped64 := strings.Repeat(`\u0041`, maxIDElement)
	escaped64Body := []byte(`[{"component":"c","resourceType":"O","roles":["R"],"fieldPolicyOperation":"` + escaped64 + `","fieldPolicyType":"` + escaped64 + `"}]`)
	_, esc64Errs := ReadObligations(escaped64Body, "billing")
	wantA64 := strings.Repeat("A", maxIDElement)
	if len(esc64Errs) != 2 || !strings.Contains(esc64Errs[0].Text, wantA64) || !strings.Contains(esc64Errs[1].Text, wantA64) {
		t.Errorf("64-rune escaped invalid enum errors = %+v, want echoed %q", esc64Errs, wantA64)
	}

	// Exhausted diagnostic budget (roles array consumes all 64 diagnostics) must skip decoding/allocating
	// subsequent multi-megabyte invalid enums and a 10,000-element fields array directly through ReadObligations.
	var exhausted strings.Builder
	exhausted.WriteString(`[{"component":"c","resourceType":"O","roles":[`)
	for i := range MaxObligationDiagnostics + 5 {
		if i > 0 {
			exhausted.WriteByte(',')
		}
		exhausted.WriteByte('0')
	}
	fmt.Fprintf(&exhausted, `],"fieldPolicyOperation":%q,"fieldPolicyType":%q,"fields":[`, hugeVal, hugeVal)
	for i := range 10000 {
		if i > 0 {
			exhausted.WriteByte(',')
		}
		fmt.Fprintf(&exhausted, `"f%05d"`, i)
	}
	exhausted.WriteString(`]}]`)
	exhaustedBytes := []byte(exhausted.String())
	_, exhErrs := ReadObligations(exhaustedBytes, "billing")
	if len(exhErrs) != MaxObligationDiagnostics {
		t.Fatalf("exhausted budget errors = %d, want %d", len(exhErrs), MaxObligationDiagnostics)
	}
	for _, e := range exhErrs {
		if strings.Contains(e.Text, "fieldPolicyOperation") || strings.Contains(e.Text, "fieldPolicyType") {
			t.Errorf("exhausted budget unexpectedly formatted enum error: %+v", e)
		}
	}
	exhBench := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			_, _ = ReadObligations(exhaustedBytes, "billing")
		}
	})
	if exhBench.AllocedBytesPerOp() >= 64*1024 {
		t.Errorf("exhausted-budget ReadObligations allocated %d B/op (want < 64 KiB/op directly on >2 MiB body)", exhBench.AllocedBytesPerOp())
	}

	// Scalar error exhausting maxErrs=1 on domain/component skips decoding subsequent 1 MiB
	// resourceType/reason/fields AND 5,000 trailing records with explicit IDs (no Pass 1 scan).
	var earlyScalar strings.Builder
	fmt.Fprintf(&earlyScalar, `[{"domain":123,"id":"   %s   ","component":%q,"resourceType":%q,"reason":%q,"roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`,
		hugeVal, hugeVal, hugeVal, hugeVal)
	for i := range 5000 {
		fmt.Fprintf(&earlyScalar, `,{"id":"11111111-1111-4111-8111-%012d","component":"c","resourceType":"O","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`, i)
	}
	earlyScalar.WriteByte(']')
	earlyScalarBytes := []byte(earlyScalar.String())
	_, earlyScalarErrs := ReadObligationsWithBudget(earlyScalarBytes, "billing", 1)
	if len(earlyScalarErrs) != 1 || !strings.Contains(earlyScalarErrs[0].Text, "domain must be a string") {
		t.Fatalf("early scalar maxErrs=1 errs = %+v, want 1 domain error", earlyScalarErrs)
	}
	earlyScalarBench := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			_, _ = ReadObligationsWithBudget(earlyScalarBytes, "billing", 1)
		}
	})
	if earlyScalarBench.AllocedBytesPerOp() >= 64*1024 {
		t.Errorf("early scalar ReadObligationsWithBudget(maxErrs=1) allocated %d B/op (want < 64 KiB/op)", earlyScalarBench.AllocedBytesPerOp())
	}

	// Valid batch without Pass 1 still generates distinct UUIDs that do not collide with later explicit UUIDs.
	const laterExplicit = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	genObs, genErrs := ReadObligations([]byte(`[
		{"component":"c","resourceType":"O","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"},
		{"id":"   ","component":"c","resourceType":"O","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"},
		{"id":"`+laterExplicit+`","component":"c","resourceType":"O","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}
	]`), "billing")
	if len(genErrs) != 0 || len(genObs) != 3 {
		t.Fatalf("generated+explicit batch = (%d obs, %+v), want 3 obs, 0 errs", len(genObs), genErrs)
	}
	if genObs[0].ID == "" || genObs[1].ID == "" || genObs[0].ID == genObs[1].ID ||
		genObs[0].ID == laterExplicit || genObs[1].ID == laterExplicit || genObs[2].ID != laterExplicit {
		t.Errorf("generated IDs = [%q, %q, %q], want distinct valid UUIDs preserving explicit %q",
			genObs[0].ID, genObs[1].ID, genObs[2].ID, laterExplicit)
	}

	// Equal-length short invalid vs valid enums under exhausted budget must perform identical work
	// (reverting if remBudget() > 0 would decode and format two extra error strings on exhShortBytes).
	var exhShort strings.Builder
	exhShort.WriteString(`[{"component":"c","resourceType":"O","roles":[`)
	for i := range MaxObligationDiagnostics + 5 {
		if i > 0 {
			exhShort.WriteByte(',')
		}
		exhShort.WriteByte('0')
	}
	exhShort.WriteString(`],"fieldPolicyOperation":"XBAD","fieldPolicyType":"BAD_TYPE_XX"}]`)
	exhShortBytes := []byte(exhShort.String())
	exhShortValid := []byte(strings.ReplaceAll(strings.ReplaceAll(exhShort.String(), `"XBAD"`, `"READ"`), `"BAD_TYPE_XX"`, `"FULL_ACCESS"`))
	exhShortBadBench := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			_, _ = ReadObligations(exhShortBytes, "billing")
		}
	})
	exhShortValidBench := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			_, _ = ReadObligations(exhShortValid, "billing")
		}
	})
	if exhShortBadBench.AllocsPerOp() != exhShortValidBench.AllocsPerOp() {
		t.Errorf("exhausted budget allocs/op with short invalid enums = %d, with valid enums = %d (must be equal when remBudget() <= 0 skips both checks)",
			exhShortBadBench.AllocsPerOp(), exhShortValidBench.AllocsPerOp())
	}
}

func TestRemovalOnlyAndWrittenObligations_RawCanonicalComparison(t *testing.T) {
	ob1 := Obligation{
		ID:                   "11111111-1111-4111-8111-111111111111",
		Domain:               "billing",
		Component:            "svc",
		ResourceType:         "Order",
		Roles:                []string{"ADMIN"},
		FieldPolicyOperation: "READ",
		FieldPolicyType:      "WHITELIST",
		Fields:               []string{"id"},
	}
	ob2 := Obligation{
		ID:                   "22222222-2222-4222-8222-222222222222",
		Domain:               "billing",
		Component:            "svc",
		ResourceType:         "Invoice",
		Roles:                []string{"ADMIN"},
		FieldPolicyOperation: "WRITE",
		FieldPolicyType:      "FULL_ACCESS",
		Fields:               []string{},
	}
	storedRaw, err := encode([]Obligation{ob1, ob2})
	if err != nil {
		t.Fatalf("encode stored: %v", err)
	}
	storedCanon, err := Canonical(storedRaw)
	if err != nil {
		t.Fatalf("Canonical stored: %v", err)
	}

	if !RemovalOnlyObligations(storedCanon, nil) {
		t.Error("RemovalOnlyObligations(storedCanon, nil) = false, want true")
	}
	if !RemovalOnlyObligations(storedCanon, []Obligation{ob1}) {
		t.Error("RemovalOnlyObligations(storedCanon, [ob1]) = false, want true")
	}
	if got := WrittenObligations(storedCanon, []Obligation{ob1}); len(got) != 0 {
		t.Errorf("WrittenObligations(exact subset) = %+v, want empty", got)
	}

	// Stored obligation carrying extra JSON member or explicit "reason": null
	// must NOT match a rewritten Obligation that drops them.
	storedExtra := []byte(`[
		{"component":"svc","domain":"billing","extra":true,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["id"],"id":"11111111-1111-4111-8111-111111111111","resourceType":"Order","roles":["ADMIN"]},
		{"component":"svc","domain":"billing","fieldPolicyOperation":"WRITE","fieldPolicyType":"FULL_ACCESS","fields":[],"id":"22222222-2222-4222-8222-222222222222","reason":null,"resourceType":"Invoice","roles":["ADMIN"]}
	]`)
	if RemovalOnlyObligations(storedExtra, []Obligation{ob1}) {
		t.Error("RemovalOnlyObligations(storedExtra, [ob1]) = true, want false (dropped extra JSON member)")
	}
	if RemovalOnlyObligations(storedExtra, []Obligation{ob2}) {
		t.Error("RemovalOnlyObligations(storedExtra, [ob2]) = true, want false (dropped explicit reason:null)")
	}
	if got := WrittenObligations(storedExtra, []Obligation{ob1, ob2}); len(got) != 2 {
		t.Errorf("WrittenObligations(extra/null) len = %d, want 2", len(got))
	}
	// Clearing even a corrupt non-array stored document with [] is removal-only.
	if !RemovalOnlyObligations([]byte(`{"corrupt":true}`), []Obligation{}) {
		t.Error("RemovalOnlyObligations(corrupt, []) = false, want true")
	}
}

func TestCheckObligationDuplicates_PartiallyCorruptSiblingAndCap(t *testing.T) {
	// Sibling domain mixes valid uppercase/space-padded UUID with corrupt field
	// types and non-object elements; valid UUIDs must still block collisions.
	otherDocs := map[string][]byte{
		"alpha": []byte(`[
			"not-an-object",
			{"id":"  11111111-1111-4111-8111-111111111111 ","roles":123},
			{"id":"22222222-2222-4222-8222-222222222222"}
		]`),
		"beta": []byte(`{"corrupt":"not-an-array"}`),
	}
	written := []Obligation{
		{ID: "11111111-1111-4111-8111-111111111111"},
		{ID: "33333333-3333-4333-8333-333333333333"},
	}
	errs := CheckObligationDuplicates(otherDocs, written)
	if len(errs) != 1 || errs[0].Code != DuplicateElement || errs[0].Element != written[0].ID || !strings.Contains(errs[0].Text, `"alpha"`) {
		t.Fatalf("CheckObligationDuplicates = %+v, want 1 duplicate in alpha", errs)
	}

	// Verify MaxObligationDiagnostics cap on 70 collisions.
	var sb strings.Builder
	sb.WriteByte('[')
	written70 := make([]Obligation, 70)
	for i := range 70 {
		id := fmt.Sprintf("11111111-1111-4111-8111-%012d", i)
		written70[i] = Obligation{ID: id}
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{"id":"`)
		sb.WriteString(strings.ToUpper(id))
		sb.WriteString(`"}`)
	}
	sb.WriteByte(']')
	capped := CheckObligationDuplicates(map[string][]byte{"other": []byte(sb.String())}, written70)
	if len(capped) != MaxObligationDiagnostics {
		t.Errorf("CheckObligationDuplicates cap = %d, want %d", len(capped), MaxObligationDiagnostics)
	}
}

func TestReadObligationsWithBudget_ExhaustedBudgetSkipsListsAndPreservesCounts(t *testing.T) {
	makeDoc := func(nFields int) []byte {
		var sb strings.Builder
		sb.WriteString(`[{"component":"c","resourceType":"Order","roles":[`)
		for i := range 64 {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString("123")
		}
		sb.WriteString(`],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[`)
		for i := range nFields {
			if i > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, `"f%05d"`, i)
		}
		sb.WriteString(`]}]`)
		return []byte(sb.String())
	}

	doc10 := makeDoc(10)
	doc10k := makeDoc(10000)

	_, errs10 := ReadObligationsWithBudget(doc10, "billing", MaxObligationDiagnostics)
	_, errs10k := ReadObligationsWithBudget(doc10k, "billing", MaxObligationDiagnostics)
	if len(errs10) != MaxObligationDiagnostics || len(errs10k) != MaxObligationDiagnostics {
		t.Fatalf("exhausted diagnostics = (%d, %d), want (%d, %d)",
			len(errs10), len(errs10k), MaxObligationDiagnostics, MaxObligationDiagnostics)
	}

	// Verify directly through ReadObligationsWithBudget (including structural checkDepth
	// and zero-copy object scanning): 64 invalid roles followed by 10,000 valid fields
	// allocates virtually identical bytes to 10 fields and stays well under 64 KiB/op.
	bench10 := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			_, _ = ReadObligationsWithBudget(doc10, "billing", MaxObligationDiagnostics)
		}
	})
	bench10k := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			_, _ = ReadObligationsWithBudget(doc10k, "billing", MaxObligationDiagnostics)
		}
	})
	if bench10k.AllocedBytesPerOp() >= 64*1024 {
		t.Errorf("ReadObligationsWithBudget(doc10k) allocated %d B/op, want < 64 KiB/op", bench10k.AllocedBytesPerOp())
	}
	if diff := bench10k.AllocsPerOp() - bench10.AllocsPerOp(); diff > 10 || diff < -10 {
		t.Errorf("ReadObligationsWithBudget allocs/op delta (10k vs 10 fields) = %d (%d vs %d), want within +/-10",
			diff, bench10k.AllocsPerOp(), bench10.AllocsPerOp())
	}

	// Scalar error exhausting maxErrs=1 skips a 10,000-element valid fields array.
	var sbScalar strings.Builder
	sbScalar.WriteString(`[{"component":"","resourceType":"Order","roles":["R"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[`)
	for i := range 10000 {
		if i > 0 {
			sbScalar.WriteByte(',')
		}
		fmt.Fprintf(&sbScalar, `"f%05d"`, i)
	}
	sbScalar.WriteString(`]}]`)
	_, scalarErrs := ReadObligationsWithBudget([]byte(sbScalar.String()), "billing", 1)
	if len(scalarErrs) != 1 || !strings.Contains(scalarErrs[0].Text, "component") {
		t.Errorf("scalar maxErrs=1 errs = %+v, want 1 component error", scalarErrs)
	}

	// Earlier scalar error with remaining budget > 0 still checks fields emptiness/non-emptiness
	// accurately without falsely reporting "roles must not be empty" or "fields must not be empty".
	_, fullErrs := ReadObligationsWithBudget([]byte(`[{
		"component":"",
		"resourceType":"Order",
		"roles":["ADMIN"],
		"fieldPolicyOperation":"READ",
		"fieldPolicyType":"FULL_ACCESS",
		"fields":["f1"]
	}]`), "billing", MaxObligationDiagnostics)
	if len(fullErrs) != 2 ||
		!strings.Contains(fullErrs[0].Text, "component") ||
		!strings.Contains(fullErrs[1].Text, "fields must be empty when fieldPolicyType is FULL_ACCESS") {
		t.Errorf("scalar err + FULL_ACCESS non-empty fields = %+v, want component + FULL_ACCESS fields error", fullErrs)
	}

	_, wlErrs := ReadObligationsWithBudget([]byte(`[{
		"component":"",
		"resourceType":"Order",
		"roles":["ADMIN"],
		"fieldPolicyOperation":"READ",
		"fieldPolicyType":"WHITELIST",
		"fields":["f1"]
	}]`), "billing", MaxObligationDiagnostics)
	if len(wlErrs) != 1 || !strings.Contains(wlErrs[0].Text, "component") {
		t.Errorf("scalar err + WHITELIST non-empty fields = %+v, want only component error", wlErrs)
	}
}

func TestMeasurementStringLenAndEncodedJSON(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    string
	}{
		{"space 0x20", "a b"},
		{"quote and backslash", `a"b\c`},
		{"non-standard controls < 0x20", "\x00\x01\x07\x1f"},
		{"standard 2-byte escapes", "\b\f\n\r\t"},
		{"line and paragraph separators", "\u2028\u2029"},
	} {
		enc, err := encode(tc.s)
		if err != nil {
			t.Fatalf("encode(%s): %v", tc.name, err)
		}
		want, err := MeasurementBytes(enc)
		if err != nil {
			t.Fatalf("MeasurementBytes(%s): %v", tc.name, err)
		}
		if got := measurementStringLen(tc.s); got != want {
			t.Errorf("measurementStringLen(%s) = %d, want %d", tc.name, got, want)
		}
	}

	// Exercise measurementLenOfEncodedJSON on explicit \u0008, \u000c, \u000C, \u2028, \u2029,
	// nearby non-matching escapes (\u0007, \u2027, \u1008, \u0108, \u0018, \u2128, \u2038),
	// escaped backslashes, and trailing-escape bounds.
	for _, tc := range []struct {
		name string
		raw  string
		want int64
	}{
		{"u0008", `"\u0008"`, 4},
		{"u000c", `"\u000c"`, 4},
		{"u000C", `"\u000C"`, 4},
		{"u2028", `"\u2028"`, 5},
		{"u2029", `"\u2029"`, 5},
		{"nearby u0007", `"\u0007"`, 8},
		{"nearby u1008", `"\u1008"`, 8},
		{"nearby u0108", `"\u0108"`, 8},
		{"nearby u0018", `"\u0018"`, 8},
		{"nearby u2027", `"\u2027"`, 8},
		{"nearby u3028", `"\u3028"`, 8},
		{"nearby u2128", `"\u2128"`, 8},
		{"nearby u2038", `"\u2038"`, 8},
		{"escaped backslash before u0008", `"\\u0008"`, 9},
		{"multiple escapes accumulated", `"\u0008\u000c\u2028\u2029"`, 12},
	} {
		if got := measurementLenOfEncodedJSON([]byte(tc.raw)); got != tc.want {
			t.Errorf("measurementLenOfEncodedJSON(%s) = %d, want %d", tc.name, got, tc.want)
		}
	}
}
