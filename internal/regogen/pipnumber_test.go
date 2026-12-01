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
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/regobuiltins"
)

// A number that a GENERAL PIP returns makes an ordering comparison false,
// as in legacy, whichever side it is on and whatever the resource holds;
// the same digits returned as a string compare by value. The parity cases
// general-pip-dict of rows 2, 3, and 7 record this answer.
func TestAnOrderingComparisonWithANumberFromAGeneralPIPIsFalse(t *testing.T) {
	for _, tc := range []struct {
		cond, maxAmount, amount string
		allow                   bool
	}{
		{"resource.amount <= subject.m", `1000`, `500`, false},
		{"resource.amount <= subject.m", `1000`, `1500`, false},
		{"subject.m >= resource.amount", `1000`, `500`, false},
		{"resource.amount < subject.m", `1000.5`, `500`, false},
		{"resource.amount <= subject.m", `"1000"`, `500`, true},
		{"resource.amount <= subject.m", `"1000"`, `1500`, false},
	} {
		name := fmt.Sprintf("%s with maxAmount %s and amount %s", tc.cond, tc.maxAmount, tc.amount)
		t.Run(name, func(t *testing.T) {
			tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", tc.cond,
				`{"name": "subject.m", "pipType": "GENERAL", "type": "JSON", "jsonPath": "$.maxAmount", "url": "http://g/u"}`)
			m, err := Generate(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			h := &regobuiltins.HTTP{Client: &http.Client{Transport: fixedAnswer{http.StatusOK,
				`{"maxAmount": ` + tc.maxAmount + `}`}}, Token: func() (string, error) { return "own", nil }}
			ctx := regobuiltins.WithCalls(h.Context(context.Background()))
			body := Body{Operation: "read", ResourceType: "doc", HasResource: true,
				Resource: mustDecode(t, `{"amount": `+tc.amount+`}`)}
			values := subjectValues(t, `"u1"`)
			m.Resolve(body, values)
			in, err := Project(m, Request{Body: body, Values: values})
			if err != nil {
				t.Fatalf("Project: %v", err)
			}
			query := fmt.Sprintf("data.%s.allow", DefaultOptions().Package)
			rs, err := rego.New(append(Builtins(), rego.Query(query), rego.Module("gen.rego", m.Text),
				rego.ParsedInput(in.Value()))...).Eval(in.Context(ctx))
			if err != nil || len(rs) != 1 {
				t.Fatalf("Eval(%s) = %v, %v", query, rs, err)
			}
			if got := rs[0].Expressions[0].Value; got != tc.allow {
				t.Errorf("allow = %v, want %v", got, tc.allow)
			}
			if failed := regobuiltins.FailedPIPs(ctx); len(failed) != 0 {
				t.Errorf("FailedPIPs = %q, want none", failed)
			}
		})
	}
}
