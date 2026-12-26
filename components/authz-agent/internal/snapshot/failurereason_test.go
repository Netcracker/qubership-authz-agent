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
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
)

// reportFailure fails t with what a check found for the input key; failure is
// "" where the input meets the check.
func reportFailure(t *testing.T, key, failure string) {
	t.Helper()
	if failure != "" {
		t.Errorf("%s: %s", key, failure)
	}
}

// tooBigToLookUp is a JSON list of sixteen strings, each spelling 0 its own
// way, so that a lookup among them on the left of IS SUBSET is over the
// limit; item wraps each string, as in {"resourceId": %s}.
func tooBigToLookUp(item string) string {
	elems := make([]string, 16)
	for i := range elems {
		elems[i] = fmt.Sprintf(item, fmt.Sprintf(`"0e%d"`, i))
	}
	return "[" + strings.Join(elems, ", ") + "]"
}

// A denial that rests on a source whose value the agent could not read names
// that source in its reason, whatever made the source fail: an error of the
// transport, a status, an answer too big to look up on the left of IS SUBSET,
// or a declaration the load refuses. The source is a GENERAL or
// FILTERED PIP, the permission scope, the mapping tables, or the
// entitlements service.
func TestADenialNamesTheSourceThatFailed(t *testing.T) {
	failing, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	answers, calls := pipServer(t, http.StatusOK, `["x"]`)
	tooBig, _ := pipServer(t, http.StatusOK, tooBigToLookUp("%s"))
	closed, _ := pipServer(t, http.StatusOK, `["x"]`)
	closed.Close()
	entitlements := func(resources string) string {
		srv, _ := pipServer(t, http.StatusOK, `{"entitlements": [{"resourceType": "doc", "references": [
			{"name": "owner", "resources": `+resources+`}]}]}`)
		return srv.URL
	}
	pip := func(name, typ, url string) string {
		return fmt.Sprintf(`{"tenantId": "a", "name": %q, "pipType": %q, "url": %q, "httpMethod": "GET"}`,
			name, typ, url)
	}
	const (
		overG   = "resource.a CONTAINS ANY subject.g"
		subsetG = "subject.g IS SUBSET resource.a"
		overEnt = "resource.a CONTAINS ANY subject.entitledResources.of('doc').as('owner')"
		// a source on the left of IS SUBSET, where an answer too big to look
		// up fails it
		subsetPerms = "subject.permissions IS SUBSET resource.a"
		subsetEnt   = "subject.entitledResources.of('doc').as('owner') IS SUBSET resource.a"
	)
	for _, tc := range []struct {
		name, pips, set, entitlements, source string
	}{
		{"a GENERAL PIP that answers 500", pip("subject.g", "GENERAL", failing.URL), set("a", overG), "", "subject.g"},
		{"a GENERAL PIP that cannot be reached", pip("subject.g", "GENERAL", closed.URL), set("a", overG), "",
			"subject.g"},
		{"a GENERAL PIP whose answer is too big to look up", pip("subject.g", "GENERAL", tooBig.URL),
			set("a", subsetG), "", "subject.g"},
		{"a FILTERED PIP that answers 500", pip("subject.g", "FILTERED", failing.URL), set("a", overG), "",
			"subject.g"},
		{"a FILTERED PIP whose answer is too big to look up", pip("subject.g", "FILTERED", tooBig.URL),
			set("a", subsetG), "", "subject.g"},
		{"a GENERAL PIP rejected at load because its URL names another PIP",
			pip("subject.g", "GENERAL", answers.URL+"/u/${subject.b}") + "," + pip("subject.b", "GENERAL", answers.URL),
			set("a", overG), "", "subject.g"},
		{"a permission scope service that answers 500",
			pip("subject.permissionScope", "PERMISSION_SCOPE", failing.URL), scopeSet("a"), "",
			"subject.permissionScope"},
		{"a mapped permission too big to look up", `{"tenantId": "a", "name": "subject.permissions",
			"pipType": "MAPPING", "customMapping": {"subject.roles": {"R": ` + tooBigToLookUp("%s") + `}}}`,
			set("a", subsetPerms), "", "subject.permissions"},
		{"an entitlements service that answers 500", ``, set("a", overEnt), failing.URL,
			"subject.entitledResources"},
		{"an entitlements answer too big to look up", ``, set("a", subsetEnt),
			entitlements(tooBigToLookUp(`{"resourceId": %s}`)), "subject.entitledResources"},
	} {
		key := t.Name() + "/" + tc.name
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{Entitlements: tc.entitlements, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
			load(t, r, tc.pips, tc.set)
			req := readDoc(t, "a", "", 0)
			req.Entries = []regogen.Entry{readEntry(t, `{"a": [["z"]]}`)}
			got := decide(t, r, req)[0]
			failure := ""
			names, _ := strings.CutPrefix(namedSources([]Result{got})[0].Reason, ReasonUnknown+": ")
			if got.Allowed || !strings.HasPrefix(got.Reason, ReasonUnknown) ||
				!slices.Contains(strings.Split(names, ", "), tc.source) {
				failure = fmt.Sprintf("Decide = %+v, want a denial whose reason names %s", got, tc.source)
			}
			reportFailure(t, key, failure)
		})
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("calls for the rejected declaration = %d, want none", n)
	}
}
