//go:build unix && complexity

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
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
)

func TestAnAnswerWithNoBudgetSkipsTheRecordBuild(t *testing.T) {
	const pip = "subject.g"
	q := ast.MustParseTerm(`{"pip":"subject.g"}`)
	r := Read{Ref: &Ref{ID: pip}, read: fieldsKnown | fieldBit(fieldList)}
	l := make([]jsonvalue.Value, 256)
	for i := range l {
		l[i] = fmt.Sprint(i)
	}
	v := Resolved{State: "VALUE", Value: l, PIPList: true}
	resolve := func(Read) (Resolved, error) { return v, nil }
	cost := recordCost(record(r, v))
	allocations := func(bytes int) float64 {
		return testing.AllocsPerRun(3, func() {
			in := &Input{records: &records{}, refs: []Read{r}, module: &Module{network: map[string]*Ref{pip: r.Ref}}}
			ctx := in.Context(regobuiltins.WithCalls(t.Context()))
			left, _ := regobuiltins.RemainingAnswerBudget(ctx)
			if !regobuiltins.Charge(ctx, left-bytes) {
				t.Fatal("failed to set remaining bytes")
			}
			_, err := answerRecord(rego.BuiltinContext{Context: ctx}, PIPRecordDecl.Name, q, entAnswer(200, "[]"), ast.StringTerm(pip), resolve)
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
