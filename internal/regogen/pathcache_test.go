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
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
)

// A lazily read path that two queries of one request reach is built once for
// the request: the second query, with a built-in cache of its own, reads the
// record the first one kept in the request.
func TestALazyPathIsBuiltOnceForTheQueriesOfARequest(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a[0] CONTAINS ANY resource.b[0]"),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"a": [["x"]], "b": [["y"]]}}`))
	if err != nil {
		t.Fatalf("ReadBody: %v", err)
	}
	req := Request{Body: body, Values: map[string]Resolved{}}
	m.Resolve(body, req.Values)
	in, err := Project(m, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	pq := allowQuery(t, m)
	eval := func() bool {
		t.Helper()
		rs, err := pq.Eval(in.Context(context.Background()), rego.EvalParsedInput(in.Value()))
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		return len(rs) == 1 && rs[0].Expressions[0].Value == true
	}
	if eval() {
		t.Fatalf("allow over a = [[\"x\"]] and b = [[\"y\"]] = true, want false")
	}
	if len(in.paths.m) != 2 {
		t.Fatalf("the request kept the records of %d paths, want 2", len(in.paths.m))
	}
	// the record of a[0] is replaced with one of the value of b[0], so a
	// second query that reads the kept record allows, and one that builds
	// the record again does not
	for k := range in.paths.m {
		if k.path == "$.a[0]" || strings.HasSuffix(k.path, ".a[0]") {
			var b Resolved
			for p, v := range in.selections {
				if strings.HasSuffix(p, ".b[0]") {
					b = v
				}
			}
			r, err := selectedPathRecord(&in.records.lists, b, k.path, k.read)
			if err != nil {
				t.Fatalf("selectedPathRecord: %v", err)
			}
			in.paths.m[k] = r
		}
	}
	if !eval() {
		t.Errorf("allow after the record of a[0] was replaced = false, want true: the second query built the record again")
	}
}
