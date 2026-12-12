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
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
)

func TestAStringListThatFitsIsNeverRefusedEarly(t *testing.T) {
	for _, raw := range []string{
		`["a","A","a","á","Á","K","k","İ","i","", "t:a", "s:a", "x:a"]`,
		`["1","1.0","1.00","١","1E2","1e2","100","1e40000"]`,
		`["x","x","x","x"]`,
		`["x",true,2,null,{}]`,
	} {
		fields := []string{fieldEqAlts, fieldEqIndex, fieldElementAlts, fieldElementIndex, fieldSubsetIndex, fieldElementKeys, fieldElementOwnKeys, fieldElementStringKeys, fieldTextKey}
		v := resolved(t, "VALUE", raw)
		for mask := 0; mask < 1<<len(fields); mask++ {
			r := &Ref{read: fieldsKnown}
			for i, f := range fields {
				if mask&(1<<i) != 0 {
					r.read |= fieldBit(f)
				}
			}
			cost := termCost(record(r, v).term())
			ctx := regobuiltins.WithCalls(t.Context())
			left, _ := regobuiltins.RemainingAnswerBudget(ctx)
			if !regobuiltins.Charge(ctx, left-cost) {
				t.Fatal("cannot leave the exact cost")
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
	r := &Ref{read: fieldsKnown | fieldBit(fieldEqAlts)}
	for _, tc := range []struct {
		name string
		v    Resolved
		want string
	}{
		{"value", resolved(t, "VALUE", `["`+strings.Repeat("a", maxTextBytes+1)+`"]`), regobuiltins.RefusedTooBigValue},
		{"index", resolved(t, "VALUE", tooBigSpellings(func(s string) string { return s })), regobuiltins.RefusedIndex},
		{"failed", Resolved{State: "ERROR"}, ""},
	} {
		ref := *r
		if tc.name == "index" {
			ref.read |= fieldBit(fieldSubsetIDs)
		}
		if cannotFitRecord(ctx, &ref, tc.v) {
			t.Fatalf("early refusal of %s", tc.name)
		}
		var why string
		sourceRecord(&ref, tc.v, func() {}, func(rr refusal) { why = rr.reason })
		if why != tc.want {
			t.Errorf("%s reason %q, want %q", tc.name, why, tc.want)
		}
	}
	l := make([]jsonvalue.Value, maxValueElements)
	for i := range l {
		l[i] = fmt.Sprint(i)
	}
	v := Resolved{State: "VALUE", Value: l, PIPList: true}
	if !cannotFitRecord(ctx, r, v) {
		t.Error("did not skip a record with no room left")
	}
	if cannotFitRecord(t.Context(), r, v) {
		t.Error("refused a record without a budget")
	}
}

func TestAnAnswerWithNoBudgetSkipsTheRecordBuild(t *testing.T) {
	const pip = "subject.g"
	q := ast.MustParseTerm(`{"pip":"subject.g"}`)
	r := &Ref{read: fieldsKnown | fieldBit(fieldEqAlts) | fieldBit(fieldElementAlts)}
	l := make([]jsonvalue.Value, 256)
	for i := range l {
		l[i] = fmt.Sprint(i)
	}
	v := Resolved{State: "VALUE", Value: l, PIPList: true}
	resolve := func() (Resolved, error) { return v, nil }
	cost := termCost(record(r, v).term())
	allocations := func(bytes int) float64 {
		return testing.AllocsPerRun(3, func() {
			in := &Input{records: &records{}}
			ctx := in.Context(regobuiltins.WithCalls(t.Context()))
			left, _ := regobuiltins.RemainingAnswerBudget(ctx)
			if !regobuiltins.Charge(ctx, left-bytes) {
				t.Fatal("failed to set remaining bytes")
			}
			_, err := answerRecord(rego.BuiltinContext{Context: ctx}, PIPRecordDecl.Name, q, entAnswer(200, "[]"), ast.ObjectTerm(), r, resolve)
			if err != nil {
				t.Fatal(err)
			}
			if failed := slices.Contains(regobuiltins.FailedPIPs(ctx), pip); failed != (bytes < cost) {
				t.Fatalf("%d bytes left for %d: failed = %v", bytes, cost, failed)
			}
			want := bytes
			if bytes >= cost {
				want -= cost
			}
			if left, _ := regobuiltins.RemainingAnswerBudget(ctx); left != want {
				t.Fatalf("%d bytes left, want %d", left, want)
			}
		})
	}
	allocations(cost)
	// Both calls refuse the same list. A shortfall of one byte needs the
	// exact charge, but an empty budget should avoid building the indexes.
	if empty, short := allocations(0), allocations(cost-1); empty >= short {
		t.Errorf("empty budget took %.0f allocations, full build took %.0f", empty, short)
	}
}
