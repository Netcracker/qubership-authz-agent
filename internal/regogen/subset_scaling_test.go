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

//go:build unix && complexity

package regogen

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/regobuiltins"
)

// listOperands are the operands a list comparison of a bulk request reads,
// by whether the items share their value: a TOKEN and a GENERAL PIP whose
// call reads only the subject are shared, and a resource attribute and a
// GENERAL PIP whose call reads the item's resource differ per item. Each
// has a key in the shared request, where a PIP's value is what its call
// answers.
var listOperands = []struct {
	name, key string
	shared    bool
}{
	{"subject.t", `["subj","t"]`, true},
	{"subject.u", `["subj","u"]`, true},
	{"subject.g", `["subj","g"]`, true},
	{"subject.h", `["subj","h"]`, true},
	{"resource.a", "", false},
	{"subject.r", `["subj","r"]`, false},
}

// listOperandPIPs declares the PIPs of listOperands.
const listOperandPIPs = `{"name": "subject.t", "pipType": "TOKEN", "claim": "t"},
	{"name": "subject.u", "pipType": "TOKEN", "claim": "u"},
	{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
	{"name": "subject.h", "pipType": "GENERAL", "url": "http://h"},
	{"name": "subject.r", "pipType": "GENERAL", "url": "http://r", "requestAttributes": {"id": "${resource.id}"}}`

// The list operators == , IS SUBSET, and CONTAINS ANY cost a bulk request
// linearly in its items and in a shared list together, whichever operands
// they compare: a shared list is walked at most once per request, and a
// list that differs per item once per item. The shared list has one more
// element than the items, and an operand that differs per item holds two.
// Where both operands are shared they hold lists of the shared length,
// equal for == and IS SUBSET, and disjoint for CONTAINS ANY, so that IS
// SUBSET and CONTAINS ANY need a pass over a whole list; == does not hold,
// since a list of the subject or a PIP on its right is compared only where
// it holds one value.
func TestBulkCostOfAListComparisonIsLinearInTheItemsAndASharedList(t *testing.T) {
	type operand = struct {
		name, key string
		shared    bool
	}
	for _, op := range []struct {
		name, elem string
		// holds answers the comparison of a shared list with one that
		// differs per item, and of two shared lists
		perItem, bothShared bool
	}{
		{"==", `["%s"]`, false, false},
		{"IS SUBSET", `"%s"`, false, true},
		{"CONTAINS ANY", `"%s"`, false, false},
	} {
		for _, L := range listOperands {
			for _, R := range listOperands {
				if L.name == R.name || !L.shared && !R.shared {
					continue
				}
				if L.shared && R.shared && (L.name[len(L.name)-1] > R.name[len(R.name)-1]) {
					// one order of two shared operands is enough
					continue
				}
				cond := L.name + " " + op.name + " " + R.name
				t.Run(cond, func(t *testing.T) {
					checkListComparisonGrowth(t, cond, op.elem, L, R,
						map[bool]bool{false: op.perItem, true: op.bothShared}[L.shared && R.shared],
						op.name == "CONTAINS ANY")
				})
			}
		}
	}
}

// checkListComparisonGrowth runs checkGrowth over a bulk of n items whose
// condition cond compares L with R, and checks each item's answer is want.
// A shared operand holds the n+1 elements elem of g0..gn, or, where both are
// shared and disjoint is set, the second one those of h0..hn; an operand that
// differs per item holds the elements of g0 and x, or of x0 and x1 where
// disjoint is set.
func checkListComparisonGrowth(t *testing.T, cond, elem string, L, R struct {
	name, key string
	shared    bool
}, want, disjoint bool) {
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, listOperandPIPs),
		table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	pq, _ := prepareModule(t, m)
	list := func(prefix string, n int) string {
		elems := make([]string, n)
		for i := range elems {
			elems[i] = fmt.Sprintf(elem, fmt.Sprintf("%s%d", prefix, i))
		}
		return "[" + strings.Join(elems, ", ") + "]"
	}
	small := "[" + fmt.Sprintf(elem, "g0") + ", " + fmt.Sprintf(elem, "x") + "]"
	if disjoint {
		small = "[" + fmt.Sprintf(elem, "x0") + ", " + fmt.Sprintf(elem, "x1") + "]"
	}
	checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
		values := map[string]Resolved{}
		second := false
		for _, s := range []struct {
			name, key string
			shared    bool
		}{L, R} {
			switch {
			case s.key == "":
			case !s.shared:
				values[s.key] = resolved(t, "VALUE", small)
			case second && disjoint:
				values[s.key] = resolved(t, "VALUE", list("h", n+1))
			default:
				values[s.key] = resolved(t, "VALUE", list("g", n+1))
			}
			second = second || s.shared
		}
		bodies := make([]Body, n)
		for i := range bodies {
			b, err := ReadBody([]byte(fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"id": "%d", "a": %s}}`,
				i, small)))
			if err != nil {
				t.Fatalf("ReadBody: %v", err)
			}
			bodies[i] = b
		}
		shared := Request{Values: values}
		answers := &hostAnswers{answers: map[string]fixedAnswer{}, hits: map[string]int{}}
		for _, s := range []struct {
			name, key string
			shared    bool
		}{L, R} {
			if v, ok := values[s.key]; ok && strings.HasPrefix(s.key, `["subj","`) && s.name != "subject.t" && s.name != "subject.u" {
				_, body, err := pipAnswer(v, "")
				if err != nil {
					t.Fatalf("pipAnswer: %v", err)
				}
				answers.answers[strings.TrimPrefix(s.name, "subject.")] = fixedAnswer{http.StatusOK, body}
			}
		}
		h := &regobuiltins.HTTP{Client: &http.Client{Transport: answers}, Token: func() (string, error) { return "own", nil }}
		ctx := regobuiltins.WithCalls(h.Context(context.Background()))
		return func() {
			bulk, err := NewBulk(m, shared)
			if err != nil {
				t.Fatalf("NewBulk: %v", err)
			}
			for i, b := range bodies {
				in := bulkItem(t, bulk, b)
				rs, err := pq.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
				if err != nil {
					t.Fatalf("Eval: %v", err)
				}
				if rs.Allowed() != want {
					t.Fatalf("allow of item %d at size %d = %v, want %v", i, n, rs.Allowed(), want)
				}
			}
		}
	})
}
