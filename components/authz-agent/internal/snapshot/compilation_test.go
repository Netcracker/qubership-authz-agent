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

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"unsafe"
	"weak"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen"
	"authz-agent/internal/regogen/spectables"
)

func sameSet(tenant string) string {
	return strings.Replace(set(tenant, "true"), `"s-`+tenant+`"`, `"s"`, 1)
}

func TestConcurrentTenantsCompileTheSameQueriesOnce(t *testing.T) {
	for _, workers := range []int{2, 3} {
		for _, outcome := range []string{"success", "error", "panic"} {
			t.Run(fmt.Sprintf("%d workers %s", workers, outcome), func(t *testing.T) {
				r := New(Config{Workers: workers}, tab(t), quiet{})
				sets, pips := documents("", sameSet("a"), sameSet("b"), sameSet("c"))
				var mu sync.Mutex
				calls := map[string]int{}
				var sum LoadSummary
				var err error
				synctest.Test(t, func(t *testing.T) {
					ctx := t.Context()
					resume := make(chan struct{})
					r.prepareQuery = func(_ context.Context, _, file, _ string) (rego.PreparedEvalQuery, error) {
						mu.Lock()
						calls[file]++
						mu.Unlock()
						if file == "tenant.rego" {
							<-resume
							switch outcome {
							case "panic":
								panic("compiler failed")
							case "error":
								return rego.PreparedEvalQuery{}, errors.New("compiler failed")
							}
						}
						return rego.PreparedEvalQuery{}, nil
					}
					go func() { sum, err = r.Load(ctx, sets, pips) }()
					synctest.Wait()
					close(resume)
				})
				if err != nil {
					t.Fatal(err)
				}
				want := map[string]int{"tenant.rego": 1}
				if outcome == "success" {
					want["decision.rego"], want["filter.rego"] = 1, 1
				}
				if !maps.Equal(calls, want) {
					t.Errorf("query preparations = %v, want %v", calls, want)
				}
				if outcome != "success" {
					if len(sum.RejectedTenants) != 3 {
						t.Errorf("rejections = %+v, want all three tenants", sum.RejectedTenants)
					}
					for _, rej := range sum.RejectedTenants {
						if rej.Stage != "compile" || !strings.Contains(rej.Reason, "compiler failed") {
							t.Errorf("rejection = %+v, want the compiler failure", rej)
						}
					}
					return
				}
				if sum.Compiled != 1 {
					t.Errorf("compiled modules = %d, want 1", sum.Compiled)
				}
				var first *Snapshot
				for _, name := range []string{"a", "b", "c"} {
					s, ok := r.Snapshot(name)
					if !ok {
						t.Fatalf("no snapshot for %s", name)
					}
					if first == nil {
						first = s
					}
					if first.Hash != s.Hash || first.q != s.q {
						t.Errorf("queries of tenants a and %s = %p, %p, want one compiled set", name, first.q, s.q)
					}
				}
			})
		}
	}
}

func TestALoadSharesOnlyTheMatchingQueriesOfThePreviousLoad(t *testing.T) {
	r := New(Config{Workers: 2}, tab(t), quiet{})
	load(t, r, "", sameSet("a"))
	a, _ := r.Snapshot("a")
	sum := load(t, r, "", sameSet("b"), set("c", "false"))
	b, _ := r.Snapshot("b")
	c, _ := r.Snapshot("c")
	if sum.Compiled != 1 || a.q != b.q || a.q == c.q {
		t.Errorf("compiled %d modules, a=%p b=%p c=%p, want one new module for c and the same queries for a and b",
			sum.Compiled, a.q, b.q, c.q)
	}
}

func TestPublishedSnapshotsReleaseTheTreeAndGeneratedSource(t *testing.T) {
	for _, tenants := range [][]string{{"a"}, {"a", "b"}} {
		t.Run(strings.Join(tenants, " and "), func(t *testing.T) {
			r := New(Config{Workers: 1}, tab(t), quiet{})
			var texts []weak.Pointer[byte]
			var trees []weak.Pointer[policyir.Tree]
			type generate func(*policyir.Tree, *spectables.Table, regogen.Options) (*regogen.Module, error)
			capture := func(gen generate) generate {
				return func(tree *policyir.Tree, tab *spectables.Table, opt regogen.Options) (*regogen.Module, error) {
					trees = append(trees, weak.Make(tree))
					m, err := gen(tree, tab, opt)
					if err == nil {
						for _, source := range []string{m.Text, m.DecisionText} {
							if source != "" {
								texts = append(texts, weak.Make(unsafe.StringData(source)))
							}
						}
					}
					return m, err
				}
			}
			r.generate = capture(r.generate)
			r.generateFilter = capture(r.generateFilter)
			var sets []string
			for _, name := range tenants {
				scope := strings.NewReplacer(`"s-`+name+`"`, `"scope"`, "resource.a", "'x'",
					"resourceType == 'doc'", "resourceType == 'other'", "operation == 'read'", "true").Replace(scopeSet(name))
				sets = append(sets, sameSet(name), scope)
			}
			sum := load(t, r, "", sets...)
			if len(texts) != 3*len(tenants) || sum.Compiled != 1 {
				t.Fatalf("captured %d texts, compiled %d modules, want 3 texts per tenant and 1 module", len(texts), sum.Compiled)
			}
			// An object in a sync.Pool can survive the first collection.
			runtime.GC()
			runtime.GC()
			for _, tree := range trees {
				if tree.Value() != nil {
					t.Error("published snapshot still holds the input tree")
				}
			}
			for i, w := range texts {
				if w.Value() != nil {
					t.Errorf("generated %s source for tenant %s is still live after compilation",
						[]string{"allow", "decision", "filter"}[i%3], tenants[i/3])
				}
			}
			for _, name := range tenants {
				s, _ := r.Snapshot(name)
				if s.q.shared == nil {
					t.Fatal("the iterate did not produce a shared query")
				}
				if got := decide(t, r, readDoc(t, name, "x", 2)); len(got) != 2 || !got[0].Allowed || !got[1].Allowed {
					t.Errorf("Decide(%s) = %+v, want both allowed", name, got)
				}
				if got := filterOf(t, r, name, "read"); got != allow {
					t.Errorf("Filter(%s) = %s, want %s", name, got, allow)
				}
			}
		})
	}
}
