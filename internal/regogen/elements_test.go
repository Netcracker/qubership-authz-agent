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
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/badrequest"
)

// nestedElements is a JSON list of n objects {"k": [i, i]}, each of which
// counts four elements: itself in the list, its member, and the member's two
// numbers. The strings of extra follow the objects in the list.
func nestedElements(n int, extra ...string) string {
	elems := make([]string, 0, n+len(extra))
	for i := range n {
		elems = append(elems, fmt.Sprintf(`{"k": [%d, %d]}`, i, i))
	}
	for _, e := range extra {
		elems = append(elems, fmt.Sprintf("%q", e))
	}
	return "[" + strings.Join(elems, ",") + "]"
}

// A value the request carries fails the request with a 400 where it holds
// more than 10000 elements counted at every level, though no list or object
// in it holds more than 2501. A value of 10000 such elements is compared.
func TestARequestWithAValueOfTooManyElementsFails(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "PERMIT_UNLESS_DENY", "DENY", "resource.b == resource.c"), table(t),
		DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	project := func(b string) (*Input, error) {
		t.Helper()
		body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"c": "z", "b": ` + b + `}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		req := Request{Body: body, Values: map[string]Resolved{}}
		m.Resolve(body, req.Values)
		return Project(m, req)
	}
	t.Run("10000 elements", func(t *testing.T) {
		in, err := project(nestedElements(2500))
		if err != nil {
			t.Fatalf("Project: %v, want no error", err)
		}
		if got := evalInput(t, m, in, "allow"); got != true {
			t.Errorf("allow = %v, want true: resource.b differs from resource.c", got)
		}
	})
	t.Run("10001 elements", func(t *testing.T) {
		_, err := project(nestedElements(2500, "x"))
		if !errors.Is(err, errTooManyElements) {
			t.Fatalf("Project: err = %v, want errTooManyElements", err)
		}
		var br *badrequest.Error
		if !errors.As(err, &br) {
			t.Fatalf("Project: err = %#v, want a *badrequest.Error", err)
		}
		if want := "the value of resource.b: " + errTooManyElements.Error(); br.Message != want {
			t.Errorf("message = %q, want %q", br.Message, want)
		}
	})
}

// A value at a jsonPath of the resource that holds more than 10000 elements
// fails the request before evaluation, though the comparison reads no index
// of it, whether the path is the whole condition or follows an alternative of
// an OR that holds. A value of 10000 elements is compared.
func TestARequestWithAPathOfTooManyElementsFails(t *testing.T) {
	for _, tc := range []struct {
		condition string
		// allow is the answer at 10000 elements, where resource.x is "1"
		allow bool
	}{
		{"resource.a[0] == 'z'", true},
		{"resource.x == '1' OR resource.a[0] == 'z'", false},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			m, err := Generate(tenantWithSet(t, "PERMIT_UNLESS_DENY", "DENY", tc.condition), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			project := func(a string) (*Input, error) {
				t.Helper()
				body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"x": "1", "a": [` +
					a + `]}}`))
				if err != nil {
					t.Fatalf("ReadBody: %v", err)
				}
				req := Request{Body: body, Values: map[string]Resolved{}}
				m.Resolve(body, req.Values)
				return Project(m, req)
			}
			in, err := project(nestedElements(2500))
			if err != nil {
				t.Fatalf("Project at 10000 elements: %v, want no error", err)
			}
			if got := evalInput(t, m, in, "allow"); got != tc.allow {
				t.Errorf("allow at 10000 elements = %v, want %v", got, tc.allow)
			}
			_, err = project(nestedElements(2500, "x"))
			if !errors.Is(err, errTooManyElements) {
				t.Fatalf("Project at 10001 elements: err = %v, want errTooManyElements", err)
			}
			var br *badrequest.Error
			if !errors.As(err, &br) {
				t.Errorf("Project at 10001 elements: err = %#v, want a *badrequest.Error", err)
			}
		})
	}
}

// A pass of the permission scope whose value holds more than 10000 elements
// reads as a permission scope that failed, named among the failed sources.
// A pass of 10000 elements is compared.
func TestAScopePassOfTooManyElementsReadsAsAFailedScope(t *testing.T) {
	const domain = `["subj","permissionScope.domain"]`
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", "resource.a CONTAINS ANY subject.permissionScope.domain"),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	project := func(pass string) *Input {
		t.Helper()
		scope := Scope{Passes: []map[string]Resolved{{domain: resolved(t, "VALUE", pass)}}}
		in, err := Project(m, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Scope: &scope,
			Values: map[string]Resolved{keyA: resolved(t, "VALUE", `["z"]`)}})
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		return in
	}
	in := project(nestedElements(2499, "z", "y", "x", "w"))
	if in.ScopeFailed {
		t.Errorf("ScopeFailed with a pass of 10000 elements = true, want false")
	}
	if got := evalInput(t, m, in, "allow"); got != true {
		t.Errorf("allow with a pass of 10000 elements that holds z = %v, want true", got)
	}
	in = project(nestedElements(2499, "z", "y", "x", "w", "v"))
	if !in.ScopeFailed {
		t.Errorf("ScopeFailed with a pass of 10001 elements = false, want true")
	}
	if got := in.FailedSources(); !slices.Contains(got, ScopePIP) {
		t.Errorf("FailedSources() = %q, want it to name %s", got, ScopePIP)
	}
}

// An answer of a GENERAL PIP of more than 10000 elements reads as a PIP that
// failed rather than failing the request, as an answer too big to look up
// does. An answer of 10000 elements is compared.
func TestAPIPAnswerOfTooManyElementsReadsAsAFailedPIP(t *testing.T) {
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a CONTAINS ANY subject.g",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`)
	opt := DefaultOptions()
	opt.Decision = true
	m, err := Generate(tree, table(t), opt)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	decision := func(g Resolved) any {
		return evalRule(t, m, Request{Body: Body{Operation: "read", ResourceType: "doc"},
			Values: map[string]Resolved{keyA: resolved(t, "VALUE", `["z"]`), `["subj","g"]`: g}}, "decision")
	}
	failed := decision(resolved(t, "ERROR", ""))
	if got := decision(resolved(t, "VALUE", nestedElements(2499, "z", "y", "x", "w"))); got != "permit" {
		t.Errorf("decision with an answer of 10000 elements that holds z = %v, want permit", got)
	}
	if got := decision(resolved(t, "VALUE", nestedElements(2499, "z", "y", "x", "w", "v"))); got != failed {
		t.Errorf("decision with an answer of 10001 elements = %v, want %v as with a failed PIP", got, failed)
	}
}

func TestOverElementsCountsEveryLevel(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		limit       int
		want        bool
	}{
		{"scalar", `"x"`, 0, false},
		{"list at the limit", `[1, 2]`, 2, false},
		{"list over the limit", `[1, 2, 3]`, 2, true},
		{"object members", `{"a": 1, "b": 2, "c": 3}`, 2, true},
		{"nested list", `[[1, 2]]`, 2, true},
		{"list in an object", `{"a": [1, 2]}`, 2, true},
		{"object in a list", `[{"a": 1}]`, 2, false},
		{"object in a list over", `[{"a": 1, "b": 2}]`, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := overElements(resolved(t, "VALUE", tc.value).Value, tc.limit); got != tc.want {
				t.Errorf("overElements(%s, %d) = %v, want %v", tc.value, tc.limit, got, tc.want)
			}
		})
	}
}
