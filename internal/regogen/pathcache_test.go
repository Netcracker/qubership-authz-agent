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
	"maps"
	"slices"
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
	paths := map[string]*builtRecord{}
	for r, b := range in.view.records {
		if r.Path != "" {
			paths[r.ID] = b
		}
	}
	a, b := paths["resource.a[0]"], paths["resource.b[0]"]
	if len(paths) != 2 || a == nil || b == nil {
		t.Fatalf("the request kept the records of the paths %v, want resource.a[0] and resource.b[0]", slices.Sorted(maps.Keys(paths)))
	}
	// the record of a[0] is replaced with one of the value of b[0], so a
	// second query that reads the kept record allows, and one that builds
	// the record again does not
	a.term = b.term
	if !eval() {
		t.Errorf("allow after the record of a[0] was replaced = false, want true: the second query built the record again")
	}
}
