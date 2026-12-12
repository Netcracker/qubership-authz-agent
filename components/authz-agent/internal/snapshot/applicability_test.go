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
	"reflect"
	"strings"
	"testing"

	"authz-agent/internal/regobuiltins"
)

func TestAnInapplicableSetDoesNotReadThePermissionScope(t *testing.T) {
	srv, calls := countingServer(t, "/api/v1/permission-scope/user/u1/policies",
		`{"permissionScope":[{"policies":[{"scopeItems":[{"key":"domain","values":[{"id":"y"}]}]}]}]}`)
	r := New(Config{HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	pips := `{"tenantId":"a","name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"` + srv.URL + `"}`
	user := strings.NewReplacer("s-a", "userSet", "'doc'", "'user'").Replace(set("a", "true"))
	req := readDoc(t, "a", "y", 2)
	for i := range req.Items {
		req.Items[i].ResourceType = "user"
	}
	read := func() []any {
		single := req
		single.Items = req.Items[:1]
		f, err := r.Filter(t.Context(), FilterRequest{Subject: req.Subject, ResourceType: "user"})
		if err != nil {
			t.Fatal(err)
		}
		return []any{decide(t, r, single), decide(t, r, req), f}
	}
	load(t, r, pips, user)
	want := read()
	load(t, r, pips, user, scopeSet("a"))
	if got := read(); !reflect.DeepEqual(got, want) {
		t.Errorf("check, bulk, filter with a doc set = %+v, want %+v", got, want)
	}
	if got := calls(); len(got) != 0 {
		t.Errorf("calls for user = %v, want none", got)
	}
	req.Items[1].ResourceType = "doc"
	if got := decide(t, r, req); !got[0].Allowed || !got[1].Allowed {
		t.Errorf("mixed bulk = %+v, want both allowed", got)
	}
	if got := calls(); len(got) != 1 {
		t.Errorf("calls including mixed bulk = %v, want one", got)
	}
}
