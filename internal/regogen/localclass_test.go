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
	"slices"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen/spectables"
)

// The classes of a TOKEN or a HEADER PIP in state VALUE are those its
// resolver gives, read as a condition reads them: each must be a class of
// the domain of the kind, or the module has no cell for the comparison.
func TestALocalPIPGivesOnlyTheClassesOfItsKind(t *testing.T) {
	tab := table(t)
	claims := []string{`"x"`, `5`, `true`, `null`, `[]`, `["x"]`, `["x", "y"]`, `[5]`, `[null]`, `[null, null]`,
		`[null, "x"]`, `[["x"]]`, `[{"a": 1}]`, `{"a": 1}`, `{}`, `[[]]`}
	headers := []string{"x", "x,y", "x, x", " ", ",", "5", "null", "[null]"}
	check := func(t *testing.T, kind spectables.Kind, pips string, reqs map[string]Request) {
		t.Helper()
		m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.p == 'x'", pips), tab,
			DefaultOptions())
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		i := slices.IndexFunc(m.Refs, func(r *Ref) bool { return r.Key == `["subj","p"]` })
		if i < 0 {
			t.Fatalf("the module has no reference of subject.p")
		}
		r := m.Refs[i]
		dom, ok := tab.Domain(kind)
		if !ok {
			t.Fatalf("kind %s has no domain", kind)
		}
		for name, req := range reqs {
			m.ResolveSubject(&req)
			v := req.Values[r.Key]
			if v.State != spectables.StateValue {
				continue
			}
			cl := spectables.Class(buildRecord(r, v).Class)
			if slices.Contains(dom.Classes, cl) {
				continue
			}
			t.Errorf("%s gives the class %s, outside the domain %v of kind %s", name, cl, dom.Classes, kind)
		}
	}
	t.Run("TOKEN", func(t *testing.T) {
		reqs := map[string]Request{}
		for _, c := range claims {
			reqs["the claim "+c] = Request{Claims: mustDecode(t, `{"c": `+c+`}`).(*jsonvalue.Object)}
		}
		check(t, spectables.KindPIPToken, `{"name": "subject.p", "pipType": "TOKEN", "claim": "c"}`, reqs)
	})
	t.Run("HEADER", func(t *testing.T) {
		reqs := map[string]Request{}
		for _, h := range headers {
			reqs["the header "+h] = Request{Headers: map[string]string{"x-p": h}}
		}
		check(t, spectables.KindPIPHeader, `{"name": "subject.p", "pipType": "HEADER", "header": "X-P"}`, reqs)
	})
}
