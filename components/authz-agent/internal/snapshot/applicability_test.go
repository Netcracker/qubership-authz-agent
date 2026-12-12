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
	"errors"
	"fmt"
	"net/http"

	"authz-agent/internal/badrequest"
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
	for _, target := range []string{"'doc' == resourceType", "resourceType != 'user'", "false", "resourceType == ''", "resourceType == 'doc'"} {
		load(t, r, pips, user, strings.Replace(scopeSet("a"), "resourceType == 'doc'", target, 1))
		before := len(calls())
		if got := read(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: check, bulk, filter = %+v, want %+v", target, got, want)
		}
		if got := len(calls()) - before; got != 0 {
			t.Errorf("%s: %d scope calls, want none", target, got)
		}
	}
	before := len(calls())
	req.Items[1].ResourceType = "doc"
	if got := decide(t, r, req); !got[0].Allowed || !got[1].Allowed {
		t.Errorf("mixed bulk = %+v, want both allowed", got)
	}
	if got := calls()[before:]; len(got) != 1 {
		t.Errorf("calls including mixed bulk = %v, want one", got)
	}
}

func TestAnInvalidLastItemStopsTheWholeBulkBeforeTheFirstPIPCall(t *testing.T) {
	for _, workers := range []int{1, 4} {
		for _, path := range []string{"resource.a", "resource.a[0]"} {
			t.Run(fmt.Sprintf("%d workers/%s", workers, path), func(t *testing.T) {
				srv, calls := pipServer(t, http.StatusOK, `["x"]`)
				r := New(Config{BulkWorkers: workers, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
				load(t, r, generalPIP(srv.URL, ""), set("a", "subject.g == 'x' OR "+path+" == 'x'"))
				req := readDoc(t, "a", "y", 20)
				good := req.Items[19]
				v := "\"" + strings.Repeat("x", 65537) + "\""
				if path == "resource.a[0]" {
					v = "[" + v + "]"
				}
				req.Items[19].Resource = mustObject(t, `{"a":`+v+`}`)
				got, err := r.Decide(t.Context(), req)
				var bad *badrequest.Error
				if got != nil || !errors.As(err, &bad) {
					t.Fatalf("Decide returned %d results and %v, want no results and a bad request", len(got), err)
				}
				if n := calls.Load(); n != 0 {
					t.Fatalf("made %d calls before checking the last item", n)
				}
				req.Items[19] = good
				if ok := decide(t, r, req); len(ok) != 20 || !ok[19].Allowed || calls.Load() != 1 {
					t.Fatalf("valid request returned %v after %d calls", ok, calls.Load())
				}
			})
		}
	}
}
