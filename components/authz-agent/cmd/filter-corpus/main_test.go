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

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"authz-agent/components/authz-agent/internal/snapshot"
	"authz-agent/internal/regogen"
)

// allowAll and denyAll are the answers of check/filter that allow every row
// and none.
const (
	allowAll = `{"calculationResult": "ALLOW", "filterCondition": null, "mongodbFilterCondition": null,
		"rsqlFilterCondition": null, "sqlFilterCondition": null, "customFilterCondition": null}`
	denyAll = `{"calculationResult": "DENY", "filterCondition": null, "mongodbFilterCondition": null,
		"rsqlFilterCondition": null, "sqlFilterCondition": null, "customFilterCondition": null}`
)

// TestMain runs main in place of the tests in the child process that
// [runFilterCorpus] starts.
func TestMain(m *testing.M) {
	if os.Getenv("TEST_RUN_FILTER_CORPUS_MAIN") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runFilterCorpus runs filter-corpus with -bundles and -out, and returns what
// it wrote to stderr and its error, which is nil for the exit status 0.
func runFilterCorpus(bundles, out string) (string, error) {
	cmd := exec.Command(os.Args[0], "-bundles="+bundles, "-out="+out)
	cmd.Env = append(os.Environ(), "TEST_RUN_FILTER_CORPUS_MAIN=1")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stderr.String(), err
}

func TestMain_KeepsThePreviousReportWhenTheBundlesCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.jsonl")
	if err := os.WriteFile(broken, []byte("{}\nnot JSON\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, bundles, wantStderr string }{
		{"no such file", filepath.Join(dir, "absent.jsonl"), "absent.jsonl"},
		{"a later line that does not parse", broken, "invalid character"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := previousReport(t)
			stderr, err := runFilterCorpus(tc.bundles, out)
			if exit := (*exec.ExitError)(nil); !errors.As(err, &exit) || exit.ExitCode() != 2 {
				t.Errorf("filter-corpus = %v, want exit status 2", err)
			}
			if !strings.Contains(stderr, tc.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tc.wantStderr)
			}
			if got, err := os.ReadFile(out); err != nil || string(got) != "previous report\n" {
				t.Errorf("-out after the run = %q, %v, want the previous report", got, err)
			}
		})
	}
}

func TestMain_ReplacesThePreviousReportWhenTheBundlesAreRead(t *testing.T) {
	bundles := filepath.Join(t.TempDir(), "bundles.jsonl")
	if err := os.WriteFile(bundles, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out := previousReport(t)
	if _, err := runFilterCorpus(bundles, out); err != nil {
		t.Fatalf("filter-corpus = %v, want exit status 0", err)
	}
	if got, err := os.ReadFile(out); err != nil || len(got) != 0 {
		t.Errorf("-out after a run over no bundles = %q, %v, want it empty", got, err)
	}
}

// previousReport returns a file that holds the report of an earlier run.
func previousReport(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "answers.jsonl")
	if err := os.WriteFile(out, []byte("previous report\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestKnownPaths_KeepsTheFirstAnswerOfEachPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundles.jsonl")
	text := `{"requests": [{"http": {"/a": [200, "first"]}}]}
{"requests": [{"http": {"/a": [500, "second"], "/b": [200, "b"]}}]}
`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := knownPaths(path)
	if want := "map[/a:[200 first] /b:[200 b]]"; err != nil || fmt.Sprint(got) != want {
		t.Errorf("knownPaths = %v, %v, want %s", got, err, want)
	}
	if got, err := knownPaths(t.TempDir()); err == nil {
		t.Errorf("knownPaths of a directory = %v, <nil>, want an error", got)
	}
}

func TestVerdict_ComparesTheAnswerOfTheAgentProfile(t *testing.T) {
	ok := func(result string) answer { return answer{Status: 200, Result: json.RawMessage(result)} }
	for _, tc := range []struct {
		name string
		q    request
		got  string
		want string
	}{
		{"the read answer", request{Agent: map[string]answer{"read": ok(allowAll)}}, allowAll, "match"},
		{"the skip answer", request{Agent: map[string]answer{"read": ok(denyAll), "skip": ok(allowAll)}}, allowAll, "match skip"},
		{"another answer", request{Agent: map[string]answer{"read": ok(denyAll), "skip": ok(denyAll)}}, allowAll, "mismatch"},
		{"a request that names a user", request{UserID: "u1", Agent: map[string]answer{"read": ok(allowAll)}}, allowAll,
			"not compared: userId"},
		{"an agent status other than 200", request{Agent: map[string]answer{"read": {Status: 400}}}, allowAll,
			"not compared: agent status 400"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := verdict(tc.q, json.RawMessage(tc.got)); got != tc.want {
				t.Errorf("verdict = %q, want %q", got, tc.want)
			}
		})
	}
}

// set is a policy set of tenant that allows reading a doc where condition
// holds.
func set(tenant, condition string) string {
	return fmt.Sprintf(`{"policySetId": "s-%[1]s", "name": "s", "status": "ACTIVE", "tenantId": %[1]q,
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"policies": [{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": %[1]q, "rules": [{"ruleId": "r", "target": "operation == 'read'",
				"condition": %[2]q, "effect": "ALLOW", "tenantId": %[1]q}]}]}`, tenant, condition)
}

// filter is a check/filter request of a user to read docs in tenant, which the
// agent profile answered with result.
func filter(id, tenant, result string) request {
	claims := `{"sub": "u1"}`
	return request{ID: id, Query: map[string]any{"resourceType": "doc", "operation": "read", "tenant_id": tenant},
		Claims: &claims, Headers: map[string]string{"Authorization": "Bearer u"},
		Agent: map[string]answer{"read": {Status: 200, Result: json.RawMessage(result)}}}
}

// A request in a tenant whose candidate the registry rejected is recorded as
// rejected with the stage of the rejection, not compared; a request in any
// other tenant of the bundle is compared.
func TestAnswerBundle_RecordsARejectedTenantAsRejected(t *testing.T) {
	tab, err := regogen.DefaultTable()
	if err != nil {
		t.Fatal(err)
	}
	// $.a.concat('x') is a jsonPath the agent does not compile, so tenant b,
	// which reads subject.g with it, is rejected
	b := bundle{Key: "k", Tenant: "a",
		PolicySets: json.RawMessage(`{"policySets": [` + set("a", "true") + `, ` + set("b", "subject.g == 'x'") + `]}`),
		PIPs: json.RawMessage(`{"pips": [{"tenantId": "b", "name": "subject.g", "pipType": "GENERAL", "type": "JSON",
			"url": "http://pip.invalid", "jsonPath": "$.a.concat('x')"}]}`),
		Requests: []request{filter("allowed", "a", allowAll), filter("recorded as denied", "a", denyAll),
			filter("rejected", "b", denyAll), filter("unnamed", "c", denyAll)}}
	recs, _ := answerBundle(b, options{tab: tab})
	var got []string
	for _, r := range recs {
		got = append(got, r.ID+": "+r.Verdict)
		if r.Verdict == "rejected" && !strings.Contains(r.Error, "unsupported") {
			t.Errorf("record %s: error = %q, want the stage unsupported", r.ID, r.Error)
		}
	}
	want := []string{"allowed: match", "recorded as denied: mismatch", "rejected: rejected", "unnamed: match"}
	if strings.Join(got, "; ") != strings.Join(want, "; ") {
		t.Errorf("verdicts = %q, want %q", got, want)
	}
}

// A -check decision that fails adds its error to the record of the request
// and leaves its verdict as the filter decided it.
func TestAnswerBundle_RecordsTheErrorOfACheck(t *testing.T) {
	tab, err := regogen.DefaultTable()
	if err != nil {
		t.Fatal(err)
	}
	b := bundle{Key: "k", Tenant: "a", PolicySets: json.RawMessage(`{"policySets": [` + set("a", "true") + `]}`),
		PIPs: json.RawMessage(`{"pips": []}`), Requests: []request{filter("allowed", "a", allowAll)}}
	fail := func(*snapshot.Registry, context.Context, snapshot.Request) ([]snapshot.Result, error) {
		return nil, errors.New("decide failed")
	}
	recs, tm := answerBundle(b, options{tab: tab, check: true, decide: fail})
	if len(recs) != 1 || recs[0].Verdict != "match" || recs[0].Error != "check: decide failed" || recs[0].Check != nil {
		t.Errorf("records = %+v, want one match with error %q and no check result", recs, "check: decide failed")
	}
	if tm.checked != 1 {
		t.Errorf("checked = %d, want 1", tm.checked)
	}
}
