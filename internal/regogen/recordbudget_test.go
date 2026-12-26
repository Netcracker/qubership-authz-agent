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
	"fmt"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
)

// recordCost is what [records.answer] charges for rec.
func recordCost(rec Record) int { return rec.cost(rec.term(nil)) }

func TestAStringListThatFitsIsNeverRefusedEarly(t *testing.T) {
	for _, raw := range []string{
		`["a","A","a","á","Á","K","k","İ","i","", "t:a", "s:a", "x:a"]`,
		`["1","1.0","1.00","١","1E2","1e2","100","1e40000"]`,
		`["x","x","x","x"]`,
		`["x",true,2,null,{}]`,
	} {
		fields := []string{fieldList, fieldElementKeys, fieldElementStringKeys, fieldTextKey}
		v := resolved(t, "VALUE", raw)
		for mask := 0; mask < 1<<len(fields); mask++ {
			r := Read{Ref: &Ref{}, read: fieldsKnown}
			for i, f := range fields {
				if mask&(1<<i) != 0 {
					r.read |= fieldBit(f)
				}
			}
			cost := recordCost(record(r, v))
			ctx := regobuiltins.WithCalls(t.Context())
			left, _ := regobuiltins.RemainingAnswerBudget(ctx)
			if !regobuiltins.Charge(ctx, left-cost) {
				t.Fatalf("Charge(%d) with %d bytes left refused, so the record's %d bytes cannot be left alone", left-cost, left, cost)
			}
			if cannotFitRecord(ctx, r, v) {
				t.Fatalf("list %s, fields %b: rejected with exactly %d bytes", raw, mask, cost)
			}
		}
	}
}

func TestTheRecordBudgetDoesNotHideAnotherRefusal(t *testing.T) {
	ctx := regobuiltins.WithCalls(t.Context())
	left, _ := regobuiltins.RemainingAnswerBudget(ctx)
	regobuiltins.Charge(ctx, left)
	r := Read{Ref: &Ref{}, read: fieldsKnown | fieldBit(fieldList) | fieldBit(fieldSubsetLeft)}
	for _, tc := range []struct {
		name string
		v    Resolved
		want string
	}{
		{"value", resolved(t, "VALUE", `["`+strings.Repeat("a", maxTextBytes+1)+`"]`), regobuiltins.RefusedTooBigValue},
		{"index", resolved(t, "VALUE", tooBigSpellings(func(s string) string { return s })), regobuiltins.RefusedIndex},
		{"failed", Resolved{State: "ERROR"}, ""},
	} {
		if cannotFitRecord(ctx, r, tc.v) {
			t.Fatalf("early refusal of %s", tc.name)
		}
		var why string
		sourceRecord(r, tc.v, func() {}, func(rr refusal) { why = rr.reason })
		if why != tc.want {
			t.Errorf("%s reason %q, want %q", tc.name, why, tc.want)
		}
	}
	l := make([]jsonvalue.Value, maxValueElements)
	for i := range l {
		l[i] = fmt.Sprint(i)
	}
	v := Resolved{State: "VALUE", Value: l, PIPList: true}
	r = Read{Ref: &Ref{}, read: fieldsKnown | fieldBit(fieldList)}
	if !cannotFitRecord(ctx, r, v) {
		t.Errorf("cannotFitRecord of a list of %d with no room left = false, want true", len(l))
	}
	if cannotFitRecord(t.Context(), r, v) {
		t.Errorf("cannotFitRecord of a list of %d without a budget = true, want false", len(l))
	}
}
