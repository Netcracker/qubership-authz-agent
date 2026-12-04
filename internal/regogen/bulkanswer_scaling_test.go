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
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"authz-agent/internal/regobuiltins"
)

// The bytes and the time of a bulk request grow linearly when its items and
// the answer of the source they all read grow together: the items send the
// same call, so the record of its answer is built once per request, not once
// per item.
func TestASharedSourceAnswerCostsABulkRequestLinearly(t *testing.T) {
	for _, tc := range []struct {
		name, condition, pip string
		answer               func(ids []string) string
	}{
		{"GENERAL PIP", "resource.l CONTAINS ANY subject.g", `"url": "%s"`, func(ids []string) string {
			return "[" + strings.Join(ids, ",") + "]"
		}},
		{"entitlements service", "resource.l CONTAINS ANY subject.entitledResources.of('order').as('owner')", "",
			func(ids []string) string {
				rs := make([]string, len(ids))
				for i, id := range ids {
					rs[i] = `{"resourceId": ` + id + `}`
				}
				return `{"entitlements": [{"resourceType": "order", "references": [{"name": "owner",
					"resources": [` + strings.Join(rs, ",") + `]}]}]}`
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body atomic.Pointer[string]
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(*body.Load()))
			}))
			t.Cleanup(srv.Close)
			pip := ""
			if tc.pip != "" {
				pip = `{"name": "subject.g", "pipType": "GENERAL", ` + fmt.Sprintf(tc.pip, srv.URL) + `}`
			}
			m, pq := bulkAnswerModule(t, tc.condition, pip)
			h := &regobuiltins.HTTP{Transport: srv.Client().Transport, Token: own}
			checkGrowth(t, 1024, 3, requestBudget, true, func(n int) func() {
				ids := make([]string, n)
				for i := range ids {
					ids[i] = fmt.Sprintf(`"id-%d"`, i)
				}
				answer := tc.answer(ids)
				bodies := make([]string, n)
				for i := range bodies {
					bodies[i] = fmt.Sprintf(`{"operation": "read", "type": "doc",
						"resource": {"a": "id-%d", "l": ["id-%d"]}}`, i, i)
				}
				return func() {
					body.Store(&answer)
					b := serviceBulk(t, m, srv.URL)
					ctx := h.Context(regobuiltins.WithCalls(context.Background()))
					for _, data := range bodies {
						if !evalBulkItem(t, pq, b, ctx, data) {
							t.Fatalf("the item %s of size %d is denied, want allowed", data, n)
						}
					}
				}
			})
		})
	}
}
