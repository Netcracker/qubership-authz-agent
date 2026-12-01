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
	"bufio"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
)

// knownFailureList is the list of inputs a check of a class of defects fails
// on today, read from testdata/known-failures/<class>.txt: per line a key, a
// tab, and the id of the finding the input belongs to with a short note; a
// line starting with # is a comment. A listed input that fails is logged, an
// unlisted one fails the test, and a listed one that passes fails it too, so
// the change that fixes an input also deletes its line.
type knownFailureList struct {
	file    string
	entries map[string]string
	mu      sync.Mutex
	ran     map[string]bool
}

// loadKnownFailureList reads the list of class; a missing file is an empty
// list.
func loadKnownFailureList(t *testing.T, class string) *knownFailureList {
	t.Helper()
	k := &knownFailureList{file: filepath.Join("testdata", "known-failures", class+".txt"),
		entries: map[string]string{}, ran: map[string]bool{}}
	f, err := os.Open(k.file)
	if os.IsNotExist(err) {
		return k
	}
	if err != nil {
		t.Fatalf("open %s: %v", k.file, err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, why, ok := strings.Cut(line, "\t")
		if !ok || strings.TrimSpace(why) == "" {
			t.Fatalf("%s:%d: want a key, a tab, and the finding id; got %q", k.file, n, line)
		}
		if _, dup := k.entries[key]; dup {
			t.Fatalf("%s:%d: key %q is listed twice", k.file, n, key)
		}
		k.entries[key] = why
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read %s: %v", k.file, err)
	}
	return k
}

// report records the outcome of the input key: failure is "" where the input
// meets the check, and otherwise what the check found.
func (k *knownFailureList) report(t *testing.T, key, failure string) {
	t.Helper()
	k.mu.Lock()
	k.ran[key] = true
	k.mu.Unlock()
	why, listed := k.entries[key]
	switch {
	case failure == "" && listed:
		t.Errorf("%s passes now: delete its line (%s) from %s", key, why, k.file)
	case failure != "" && listed:
		t.Logf("%s: known failure (%s): %s", key, why, failure)
	case failure != "":
		t.Errorf("%s: %s\n(list it in %s only with the id of the finding it belongs to)", key, failure, k.file)
	}
}

// checkListed fails t for each listed key with prefix that no case reported.
// It checks nothing when -run selects subtests.
func (k *knownFailureList) checkListed(t *testing.T, prefix string) {
	t.Helper()
	if f := flag.Lookup("test.run"); f != nil && strings.Contains(f.Value.String(), "/") {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	var stale []string
	for key := range k.entries {
		if strings.HasPrefix(key, prefix) && !k.ran[key] {
			stale = append(stale, key)
		}
	}
	slices.Sort(stale)
	for _, key := range stale {
		t.Errorf("%s is listed in %s, but no case has this key: delete its line", key, k.file)
	}
}

// tooBigToLookUp is a JSON list of sixteen lists of four texts of numbers,
// each spelling 0 its own way, so that a lookup among them is over the limit;
// item wraps each list, as in {"id": %s}.
func tooBigToLookUp(item string) string {
	elems := make([]string, 16)
	for i := range elems {
		elems[i] = fmt.Sprintf(item, fmt.Sprintf(`["1", "2", "3", "0e%d"]`, i))
	}
	return "[" + strings.Join(elems, ", ") + "]"
}

// A denial that rests on a source whose value the agent could not read names
// that source in its reason, whatever made the source fail: an error of the
// transport, a status, an answer too big to look up, or the failure of
// another PIP whose value the url of the PIP needs. The source is a GENERAL or
// FILTERED PIP, the permission scope, the mapping tables, or the
// entitlements service.
func TestADenialNamesTheSourceThatFailed(t *testing.T) {
	failing, _ := pipServer(t, http.StatusInternalServerError, `oops`)
	answers, _ := pipServer(t, http.StatusOK, `["x"]`)
	tooBig, _ := pipServer(t, http.StatusOK, tooBigToLookUp("%s"))
	closed, _ := pipServer(t, http.StatusOK, `["x"]`)
	closed.Close()
	scope := func(values string) string {
		srv, _ := pipServer(t, http.StatusOK, `{"permissionScope": [{"policies": [{"scopeItems": [
			{"key": "domain", "values": `+values+`}]}]}]}`)
		return srv.URL
	}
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
		overG     = "resource.a CONTAINS ANY subject.g"
		overScope = "resource.a CONTAINS ANY subject.permissionScope.domain"
		overPerms = "resource.a CONTAINS ANY subject.permissions"
		overEnt   = "resource.a CONTAINS ANY subject.entitledResources.of('doc').as('owner')"
	)
	known := loadKnownFailureList(t, "c22")
	for _, tc := range []struct {
		name, pips, set, entitlements, source string
	}{
		{"a GENERAL PIP that answers 500", pip("subject.g", "GENERAL", failing.URL), set("a", overG), "", "subject.g"},
		{"a GENERAL PIP that cannot be reached", pip("subject.g", "GENERAL", closed.URL), set("a", overG), "",
			"subject.g"},
		{"a GENERAL PIP whose answer is too big to look up", pip("subject.g", "GENERAL", tooBig.URL), set("a", overG),
			"", "subject.g"},
		{"a FILTERED PIP that answers 500", pip("subject.g", "FILTERED", failing.URL), set("a", overG), "",
			"subject.g"},
		{"a FILTERED PIP whose answer is too big to look up", pip("subject.g", "FILTERED", tooBig.URL),
			set("a", overG), "", "subject.g"},
		{"a GENERAL PIP whose url path reads a GENERAL PIP that answers 500",
			pip("subject.g", "GENERAL", answers.URL+"/u/${subject.b}") + "," + pip("subject.b", "GENERAL", failing.URL),
			set("a", overG), "", "subject.g"},
		{"a GENERAL PIP whose url query reads a GENERAL PIP that answers 500",
			pip("subject.g", "GENERAL", answers.URL+"/u?b=${subject.b}") + "," + pip("subject.b", "GENERAL", failing.URL),
			set("a", overG), "", "subject.g"},
		{"a GENERAL PIP whose url path reads a GENERAL PIP that cannot be reached",
			pip("subject.g", "GENERAL", answers.URL+"/u/${subject.b}") + "," + pip("subject.b", "GENERAL", closed.URL),
			set("a", overG), "", "subject.g"},
		{"a GENERAL PIP whose url path reads a GENERAL PIP whose answer is too big to look up",
			pip("subject.g", "GENERAL", answers.URL+"/u/${subject.b}") + "," + pip("subject.b", "GENERAL", tooBig.URL),
			set("a", overG), "", "subject.g"},
		{"a permission scope service that answers 500",
			pip("subject.permissionScope", "PERMISSION_SCOPE", failing.URL), scopeSet("a"), "",
			"subject.permissionScope"},
		{"a permission scope pass too big to look up",
			pip("subject.permissionScope", "PERMISSION_SCOPE", scope(tooBigToLookUp(`{"id": %s}`))),
			strings.Replace(scopeSet("a"), "subject.permissionScope.domain CONTAINS resource.a", overScope, 1), "",
			"subject.permissionScope"},
		{"a mapped permission too big to look up", `{"tenantId": "a", "name": "subject.permissions",
			"pipType": "MAPPING", "customMapping": {"subject.roles": {"R": ` + tooBigToLookUp("%s") + `}}}`,
			set("a", overPerms), "", "subject.permissions"},
		{"an entitlements service that answers 500", ``, set("a", overEnt), failing.URL,
			"subject.entitledResources"},
		{"an entitlements answer too big to look up", ``, set("a", overEnt),
			entitlements(tooBigToLookUp(`{"resourceId": %s}`)), "subject.entitledResources"},
	} {
		key := t.Name() + "/" + tc.name
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{Entitlements: tc.entitlements, HTTP: &regobuiltins.HTTP{Client: &http.Client{},
				Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
			load(t, r, tc.pips, tc.set)
			req := readDoc(t, "a", "", 0)
			req.Items = []regogen.Body{{Operation: "read", ResourceType: "doc", Resource: mustObject(t, `{"a": [["z"]]}`),
				HasResource: true}}
			got := decide(t, r, req)[0]
			failure := ""
			names, _ := strings.CutPrefix(namedSources([]Result{got})[0].Reason, ReasonUnknown+": ")
			if got.Allowed || !strings.HasPrefix(got.Reason, ReasonUnknown) ||
				!slices.Contains(strings.Split(names, ", "), tc.source) {
				failure = fmt.Sprintf("Decide = %+v, want a denial whose reason names %s", got, tc.source)
			}
			known.report(t, key, failure)
		})
	}
	known.checkListed(t, t.Name()+"/")
}
