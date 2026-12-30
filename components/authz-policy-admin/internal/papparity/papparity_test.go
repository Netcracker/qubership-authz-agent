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

package papparity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/internal/policyir"
)

func repoTestdata(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	for {
		candidate := filepath.Join(dir, "test", "parity", "suite", "testdata")
		if _, err := os.Stat(filepath.Join(candidate, "pap-operations.json")); err == nil {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate test/parity/suite/testdata above working directory")
		}
		dir = parent
	}
}

func TestBindingOf_ResolvesExplicitPrimaryAndContractFallback(t *testing.T) {
	opBoth := Operation{
		Kind: "write",
		Bindings: map[string]Binding{
			"put":  {Method: "PUT", Path: "/p", Tier: "primary"},
			"post": {Method: "POST", Path: "/c", Tier: "contract"},
		},
	}
	b, name, ok := BindingOf(opBoth, "post")
	if !ok || name != "post" || b.Method != "POST" {
		t.Errorf("BindingOf(explicit post) = (%+v, %q, %v), want POST/post/true", b, name, ok)
	}
	b, name, ok = BindingOf(opBoth, "")
	if !ok || name != "put" || b.Method != "PUT" {
		t.Errorf("BindingOf(empty with primary+contract) = (%+v, %q, %v), want PUT/put/true", b, name, ok)
	}
	if _, _, ok := BindingOf(opBoth, "missing"); ok {
		t.Errorf("BindingOf(missing) = true, want false")
	}

	opContractOnly := Operation{
		Kind: "read",
		Bindings: map[string]Binding{
			"get": {Method: "GET", Path: "/access/v3/config/policySets", Tier: "contract"},
		},
	}
	b, name, ok = BindingOf(opContractOnly, "")
	if !ok || name != "get" || b.Path != "/access/v3/config/policySets" {
		t.Errorf("BindingOf(contract-only) = (%+v, %q, %v), want get/contract/true", b, name, ok)
	}

	opVariantOnly := Operation{
		Kind: "write",
		Bindings: map[string]Binding{
			"patch": {Method: "PATCH", Path: "/v", Tier: "variant"},
		},
	}
	if _, _, ok := BindingOf(opVariantOnly, ""); ok {
		t.Errorf("BindingOf(variant-only, empty) = true, want false")
	}
}

func TestBuildCallAndRequest_HandlesQueryArgsPlaceholdersAndPerCallBody(t *testing.T) {
	b := Binding{
		Method: "PUT",
		Path:   "/access/v1/simplifiedPolicies/domainPIPs/{domain}",
		Query:  []string{"level", "flag", "absent"},
	}
	args := map[string]any{
		"domain": "DOM_{{resourceType}}/a b",
		"level":  "product_{{resourceTypeLowerCase}}",
		"flag":   true,
	}
	writeCall, err := BuildCall("write-domain-pips", "put", b, args, "PARITY_RT", json.RawMessage(`[]`))
	if err != nil {
		t.Fatalf("BuildCall(write): %v", err)
	}
	req, err := BuildRequest(writeCall, "tenant-a", "tok-1")
	if err != nil {
		t.Fatalf("BuildRequest(write): %v", err)
	}
	if got, want := req.URL.EscapedPath(), "/access/v1/simplifiedPolicies/domainPIPs/DOM_PARITY_RT%2Fa%20b"; got != want {
		t.Errorf("EscapedPath = %q, want %q", got, want)
	}
	q := req.URL.Query()
	if q.Get("tenant_id") != "tenant-a" || q.Get("level") != "product_parity_rt" || q.Get("flag") != "true" || q.Has("absent") {
		t.Errorf("Query = %v, want tenant_id=tenant-a level=product_parity_rt flag=true and no absent", q)
	}
	if got := req.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("write Content-Type = %q, want application/json", got)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer tok-1" {
		t.Errorf("Authorization = %q, want Bearer tok-1", got)
	}

	// Bodyless write omits Content-Type.
	bodylessCall, err := BuildCall("write-domain-policies", "put", b, args, "PARITY_RT", nil)
	if err != nil {
		t.Fatalf("BuildCall(bodyless): %v", err)
	}
	reqNoBody, err := BuildRequest(bodylessCall, "tenant-a", "tok-1")
	if err != nil {
		t.Fatalf("BuildRequest(bodyless): %v", err)
	}
	if got := reqNoBody.Header.Get("Content-Type"); got != "" {
		t.Errorf("bodyless Content-Type = %q, want empty", got)
	}

	// Explicit JSON null body sends literal null with Content-Type: application/json.
	nullCall, err := BuildCall("write-domain-policies", "put", b, args, "PARITY_RT", json.RawMessage("null"))
	if err != nil {
		t.Fatalf("BuildCall(null): %v", err)
	}
	reqNull, err := BuildRequest(nullCall, "tenant-a", "tok-1")
	if err != nil {
		t.Fatalf("BuildRequest(null): %v", err)
	}
	nullBytes, _ := io.ReadAll(reqNull.Body)
	if string(nullBytes) != "null" || reqNull.Header.Get("Content-Type") != "application/json" {
		t.Errorf("null request = (%q, %q), want (\"null\", \"application/json\")", string(nullBytes), reqNull.Header.Get("Content-Type"))
	}

	// Missing path parameter fails BuildCall.
	if _, err := BuildCall("write-domain-pips", "put", b, map[string]any{}, "RT", nil); err == nil {
		t.Errorf("BuildCall(missing domain) = nil, want error")
	}
}

func TestSelectCases_PreservesFileOrderAndBuildsBodylessObservationGETs(t *testing.T) {
	ops := OperationsTable{
		"write-domain-pips": {
			Kind: "write",
			Bindings: map[string]Binding{
				"put":   {Method: "PUT", Path: "/access/v1/simplifiedPolicies/domainPIPs/{domain}", Tier: "primary", Golden: "load-simplified-policies-v1"},
				"patch": {Method: "PATCH", Path: "/access/v1/simplifiedPolicies/domainPIPs/{domain}", Tier: "variant", Golden: "load-simplified-policies-v1"},
			},
		},
		"read-domain-pips": {
			Kind: "read",
			Bindings: map[string]Binding{
				"get": {Method: "GET", Path: "/access/v1/simplifiedPolicies/domainPIPs/{domain}", Tier: "primary", Golden: "pap-read"},
			},
		},
		"customize-pips": {
			Kind: "write",
			Bindings: map[string]Binding{
				"post": {Method: "POST", Path: "/access/v1/pip/customization/import", Tier: "primary", Golden: "pap-status-v1"},
			},
		},
	}
	cf := CaseFile{
		ResourceTypePrefix: "PRE_",
		Cases: []CaseSpec{
			{ID: "z-first", Steps: []StepSpec{{
				Name: "w1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"},
				Body: json.RawMessage(`[{"name":"{{resourceType}}"}]`), Observe: []string{"status", "read:read-domain-pips"},
			}}},
			{ID: "skip-sets", Sets: json.RawMessage(`[{}]`), Steps: []StepSpec{{Name: "s", Op: "read-domain-pips", Args: map[string]any{"domain": "D"}}}},
			{ID: "skip-patch", Steps: []StepSpec{{Name: "s", Op: "write-domain-pips", Binding: "patch", Args: map[string]any{"domain": "D"}}}},
			{ID: "skip-customize", Steps: []StepSpec{{Name: "s", Op: "customize-pips"}}},
			{ID: "a-second", Steps: []StepSpec{{
				Name: "r1", Op: "read-domain-pips", Args: map[string]any{"domain": "D2"},
			}}},
		},
	}
	selected, err := SelectCases(ops, "f.json", cf)
	if err != nil {
		t.Fatalf("SelectCases: %v", err)
	}
	if len(selected) != 2 || selected[0].Spec.ID != "z-first" || selected[1].Spec.ID != "a-second" {
		t.Fatalf("selected IDs = %v, want [z-first a-second] in original file order", []string{selected[0].Spec.ID, selected[1].Spec.ID})
	}
	wStep := selected[0].Steps[0]
	if wStep.PrimaryCall == nil || string(wStep.PrimaryCall.Body) != `[{"name":"PRE_Z_FIRST"}]` {
		t.Errorf("expanded primary body = %q, want [{\"name\":\"PRE_Z_FIRST\"}]", string(wStep.PrimaryCall.Body))
	}
	readObs := wStep.Observations[1]
	if readObs.ReadCall == nil || readObs.ReadCall.Body != nil || readObs.ReadCall.Method != http.MethodGet {
		t.Fatalf("attached read call = %+v, want bodyless GET", readObs.ReadCall)
	}
	getReq, err := BuildRequest(*readObs.ReadCall, wStep.EffectiveTenant, "tok")
	if err != nil {
		t.Fatalf("BuildRequest(attached GET): %v", err)
	}
	if ct := getReq.Header.Get("Content-Type"); ct != "" {
		t.Errorf("attached GET Content-Type = %q, want empty", ct)
	}
}

func TestLoadCorpus_MatchesExactFrozenTotalsAndDecodesObjectMessages(t *testing.T) {
	_, files, err := LoadCorpus(repoTestdata(t))
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	ordered, byKey, err := ExpectedObservations(files)
	if err != nil {
		t.Fatalf("ExpectedObservations: %v", err)
	}
	totalCases, totalSteps := 0, 0
	for _, lf := range files {
		totalCases += len(lf.Cases)
		for _, sc := range lf.Cases {
			totalSteps += len(sc.Steps)
		}
	}
	if len(files) != 58 || totalCases != 1064 || totalSteps != 4351 || len(ordered) != 4791 {
		t.Fatalf("corpus counts = (files=%d, cases=%d, steps=%d, obs=%d), want (58, 1064, 4351, 4791)",
			len(files), totalCases, totalSteps, len(ordered))
	}

	// Verify FixtureFiles matches an independent disk walk of both cases/ and golden/round*/.
	walkRelJSON := func(root string, roundOnly bool) []string {
		var found []string
		if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".json") {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if roundOnly && !strings.HasPrefix(rel, "round") {
				return nil
			}
			found = append(found, rel)
			return nil
		}); err != nil {
			t.Fatalf("WalkDir(%s): %v", root, err)
		}
		slices.Sort(found)
		return found
	}
	wantFixtureSet := slices.Clone(FixtureFiles)
	slices.Sort(wantFixtureSet)
	td := repoTestdata(t)
	if gotCases := walkRelJSON(filepath.Join(td, "cases"), false); !slices.Equal(gotCases, wantFixtureSet) {
		t.Errorf("cases/ files on disk = %v, want FixtureFiles %v", gotCases, wantFixtureSet)
	}
	if gotGoldens := walkRelJSON(filepath.Join(td, "golden"), true); !slices.Equal(gotGoldens, wantFixtureSet) {
		t.Errorf("golden/round*/ files on disk = %v, want FixtureFiles %v", gotGoldens, wantFixtureSet)
	}

	// Verify both string and object PolicyLoadOutcome.Message decode cleanly from real recordings.
	for _, key := range []string{
		"round47/paporacle-must.json::p47-o004::write-2::status",
		"round50/papfields-must.json::p50f-pip-claim-absent::w-absent::status",
	} {
		exp, ok := byKey[key]
		if !ok {
			t.Fatalf("missing expected key %s", key)
		}
		var out PolicyLoadOutcome
		if err := json.Unmarshal(exp.GoldenRaw, &out); err != nil {
			t.Errorf("json.Unmarshal(%s): %v", key, err)
		}
		if out.Status != http.StatusBadRequest || len(out.Message) == 0 {
			t.Errorf("%s decoded as (%d, %q), want (400, non-empty)", key, out.Status, string(out.Message))
		}
	}
}

func TestCheckResponseContentType_EnforcesOperationBodyPresenceAndJSON(t *testing.T) {
	okCases := []struct {
		name, op, binding, ct string
		status                int
		body                  []byte
	}{
		{"200 read-config-sets JSON", "read-config-sets", "get", "application/json; charset=utf-8", 200, []byte(`{"policySets":[]}`)},
		{"201 PUT domainPIPs JSON", "write-domain-pips", "put", "application/json", 201, []byte(`[]`)},
		{"200 PUT domainPolicies empty", "write-domain-policies", "put", "", 200, nil},
		{"404 GET domainPIPs empty", "read-domain-pips", "get", "", 404, nil},
		{"409 POST domainPIPs empty", "write-domain-pips", "post", "", 409, nil},
		{"400 refusal JSON", "write-domain-pips", "put", "application/json", 400, []byte(`{"message":"refused","errors":[]}`)},
	}
	for _, tc := range okCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckResponseContentType(tc.op, tc.binding, tc.status, tc.ct, tc.body); err != nil {
				t.Errorf("CheckResponseContentType = %v, want nil", err)
			}
		})
	}

	badCases := []struct {
		name, op, binding, ct string
		status                int
		body                  []byte
	}{
		{"JSON bytes served as text/plain", "read-config-sets", "get", "text/plain", 200, []byte(`{"policySets":[]}`)},
		{"JSON bytes missing Content-Type", "read-config-sets", "get", "", 200, []byte(`{"policySets":[]}`)},
		{"non-empty non-JSON text/plain body", "write-domain-pips", "put", "text/plain", 400, []byte("plain failure")},
		{"application/json with invalid JSON bytes", "write-domain-pips", "put", "application/json", 400, []byte("{bad")},
		{"empty 201 on PUT domainPIPs", "write-domain-pips", "put", "", 201, nil},
		{"non-empty JSON 409 on POST domainPIPs", "write-domain-pips", "post", "application/json", 409, []byte(`{"message":"dup","errors":[]}`)},
		{"empty 200 PUT domainPolicies carrying Content-Type", "write-domain-policies", "put", "application/json", 200, nil},
		{"non-empty 200 PUT domainPolicies", "write-domain-policies", "put", "application/json", 200, []byte(`{}`)},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckResponseContentType(tc.op, tc.binding, tc.status, tc.ct, tc.body); err == nil {
				t.Errorf("CheckResponseContentType(%s/%s %d %q %q) = nil, want error", tc.op, tc.binding, tc.status, tc.ct, string(tc.body))
			}
		})
	}
}

func TestExtractLiveErrorCodes_RejectsDoubleEncodedAndMalformedEnvelopes(t *testing.T) {
	// Valid ADR-0112 R15 envelope.
	codes, err := ExtractLiveErrorCodes([]byte(`{"message":"refused","errors":[{"code":"FORMAT_INVALID","text":"bad"}]}`))
	if err != nil || !slices.Equal(codes, []string{"FORMAT_INVALID"}) {
		t.Fatalf("ExtractLiveErrorCodes(valid) = (%v, %v), want ([FORMAT_INVALID], nil)", codes, err)
	}
	// Empty body returns nil, nil.
	if codes, err := ExtractLiveErrorCodes(nil); err != nil || len(codes) != 0 {
		t.Fatalf("ExtractLiveErrorCodes(empty) = (%v, %v), want (nil, nil)", codes, err)
	}
	// Double-encoded JSON string must fail (even when inner text is valid ADR-0112 JSON).
	doubleEncoded, _ := json.Marshal(`{"message":"refused","errors":[{"code":"FORMAT_INVALID","text":"bad"}]}`)
	if _, err := ExtractLiveErrorCodes(doubleEncoded); err == nil {
		t.Errorf("ExtractLiveErrorCodes(double-encoded string) = nil, want error")
	}
	// Unknown error code outside ADR-0112 R15 must fail.
	if _, err := ExtractLiveErrorCodes([]byte(`{"message":"refused","errors":[{"code":"MADE_UP","text":"bad"}]}`)); err == nil {
		t.Errorf("ExtractLiveErrorCodes(unknown code) = nil, want error")
	}
	// Explicit JSON nulls in message, errors, error entry, code, or text must fail.
	for _, raw := range []string{
		`{"message":null,"errors":[]}`,
		`{"message":"refused","errors":null}`,
		`{"message":"refused","errors":[null]}`,
		`{"message":"refused","errors":[{"code":null,"text":"bad"}]}`,
		`{"message":"refused","errors":[{"code":"FORMAT_INVALID","text":null}]}`,
	} {
		if _, err := ExtractLiveErrorCodes([]byte(raw)); err == nil {
			t.Errorf("ExtractLiveErrorCodes(%s) = nil, want error", raw)
		}
	}
	// Golden extractor still unwraps stringified JSON.
	gCodes := ExtractGoldenErrorCodes(doubleEncoded)
	if !slices.Equal(gCodes, []string{"FORMAT_INVALID"}) {
		t.Errorf("ExtractGoldenErrorCodes(stringified JSON) = %v, want [FORMAT_INVALID]", gCodes)
	}
}

func TestRawStepRead_SeparatesCollectionFilteringFromScopedLeakCheckAndSorts(t *testing.T) {
	const testExportMeta = `"hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","lastModificationTimestamp":"2026-01-01T00:00:00.000000"`
	// All-tenant read filters out other tenants and preserves same-tenant elements.
	allBody := []byte(`{` + testExportMeta + `,"pips":[{"name":"b","tenantId":"t1"},{"name":"a","tenantId":"t2"},{"name":"u","tenantId":"t1"}]}`)
	out, err := RawStepRead(200, allBody, "t1", "read-config-pips")
	if err != nil {
		t.Fatalf("RawStepRead(all-tenant): %v", err)
	}
	gotJSON, _ := CanonicalJSON(out)
	wantJSON := `{"status":200,"body":{"pips":[{"name":"b","tenantId":"t1"},{"name":"u","tenantId":"t1"}]}}`
	if string(gotJSON) != wantJSON {
		t.Errorf("RawStepRead(all-tenant) = %s, want %s", gotJSON, wantJSON)
	}

	// Tenant-scoped read rejects any differently tagged element instead of silently dropping it.
	leakBody := []byte(`[{"name":"ok","tenantId":"t1"},{"name":"leaked","tenantId":"t2"}]`)
	if _, err := RawStepRead(200, leakBody, "t1", "read-domain-pips"); err == nil {
		t.Errorf("RawStepRead(read-domain-pips with cross-tenant element) = nil, want error")
	}

	// Tenant-scoped read still canonicalizes and sorts outer array (p48-state-import-pips/mid order).
	unsortedScoped := []byte(`[{"name":"subject.parityP015B","createdWhen":1},{"name":"subject.parityP015A","createdWhen":2}]`)
	scopedOut, err := RawStepRead(200, unsortedScoped, "t1", "read-domain-pips")
	if err != nil {
		t.Fatalf("RawStepRead(scoped unsorted): %v", err)
	}
	scopedJSON, _ := CanonicalJSON(scopedOut)
	wantScoped := `{"status":200,"body":[{"name":"subject.parityP015A"},{"name":"subject.parityP015B"}]}`
	if string(scopedJSON) != wantScoped {
		t.Errorf("RawStepRead(scoped unsorted) = %s, want %s", scopedJSON, wantScoped)
	}

	// read-domain-pips canonicalizes elements as PIPs even when unknown extension
	// members reuse policy/rule key names (rules, policies, combiningAlgorithm).
	unknownExtPIP := []byte(`[{"name":"subject.ext","pipType":"MAPPING","combiningAlgorithm":"custom","rules":[2,1],"policies":[{"createdBy":"alice"}],"productMapping":{"subject.roles":{"R":["b","a"]}}}]`)
	extOut, err := RawStepRead(200, unknownExtPIP, "t1", "read-domain-pips")
	if err != nil {
		t.Fatalf("RawStepRead(read-domain-pips unknown extension keys): %v", err)
	}
	extJSON, _ := CanonicalJSON(extOut)
	wantExt := `{"status":200,"body":[{"combiningAlgorithm":"custom","name":"subject.ext","pipType":"MAPPING","policies":[{"createdBy":"alice"}],"productMapping":{"subject.roles":{"R":["a","b"]}},"rules":[2,1]}]}`
	if string(extJSON) != wantExt {
		t.Errorf("RawStepRead(read-domain-pips unknown extension keys) = %s, want %s", extJSON, wantExt)
	}
}

func TestCompareObservation_SingleKindPrecedenceAndErrorCodePinning(t *testing.T) {
	// Status mismatch with new error code emits ONLY status_mismatch (carrying got_error_codes).
	expStatus := ExpectedObservation{
		Key:       "f.json::c1::s1::status",
		ObsKind:   "status",
		GoldenRaw: json.RawMessage(`{"status":500,"message":"internal"}`),
	}
	m, _, err := CompareObservation(expStatus, 400, []byte(`{"message":"bad","errors":[{"code":"FORMAT_INVALID","text":"bad"}]}`), GeneratedIDs{}, nil)
	if err != nil || m == nil || m.Kind != MismatchStatus || !slices.Equal(m.GotErrorCodes, []string{"FORMAT_INVALID"}) {
		t.Fatalf("CompareObservation(500->400) = (%+v, %v), want status_mismatch with [FORMAT_INVALID]", m, err)
	}

	// Equal-status 400 refusal rejects substituting one valid ADR-0112 code for another.
	expEq := ExpectedObservation{
		Key:       "f.json::c1::w1::status",
		ObsKind:   "status",
		GoldenRaw: json.RawMessage(`{"status":400,"message":"bad"}`),
	}
	pinned := map[string][]string{"f.json::c1::w1::status": {"FORMAT_INVALID"}}
	mOK, consumed, err := CompareObservation(expEq, 400, []byte(`{"message":"bad","errors":[{"code":"FORMAT_INVALID","text":"bad"}]}`), GeneratedIDs{}, pinned)
	if err != nil || mOK != nil || !consumed {
		t.Fatalf("CompareObservation(matching pinned code) = (%+v, %v, %v), want (nil, true, nil)", mOK, consumed, err)
	}
	mSub, _, err := CompareObservation(expEq, 400, []byte(`{"message":"bad","errors":[{"code":"LIMIT_EXCEEDED","text":"bad"}]}`), GeneratedIDs{}, pinned)
	if err != nil || mSub == nil || mSub.Kind != MismatchErrorCode {
		t.Fatalf("CompareObservation(substituted code) = (%+v, %v), want error_code_mismatch", mSub, err)
	}

	// Synthetic golden carrying machine-readable error codes compares directly.
	expGoldenCode := ExpectedObservation{
		Key:       "f.json::c1::w2::error-class",
		ObsKind:   "error-class",
		GoldenRaw: json.RawMessage(`{"status":400,"body":{"errors":[{"code":"DUPLICATE_ELEMENT"}]}}`),
	}
	mGC, _, err := CompareObservation(expGoldenCode, 400, []byte(`{"message":"bad","errors":[{"code":"FORMAT_INVALID","text":"bad"}]}`), GeneratedIDs{}, nil)
	if err != nil || mGC == nil || mGC.Kind != MismatchErrorCode {
		t.Fatalf("CompareObservation(golden code mismatch) = (%+v, %v), want error_code_mismatch", mGC, err)
	}

	// Successful 2xx write projections: status ignores 201 body, error-class projects 201 body to null.
	exp201Status := ExpectedObservation{Key: "f::c::w::status", ObsKind: "status", GoldenRaw: json.RawMessage(`{"status":201}`)}
	if m, _, err := CompareObservation(exp201Status, 201, []byte(`[{"name":"x"}]`), GeneratedIDs{}, nil); err != nil || m != nil {
		t.Errorf("CompareObservation(201 status) = (%+v, %v), want (nil, nil)", m, err)
	}
	exp201Err := ExpectedObservation{Key: "f::c::w::error-class", ObsKind: "error-class", GoldenRaw: json.RawMessage(`{"status":201,"body":null}`)}
	if m, _, err := CompareObservation(exp201Err, 201, []byte(`[{"name":"x"}]`), GeneratedIDs{}, nil); err != nil || m != nil {
		t.Errorf("CompareObservation(201 error-class) = (%+v, %v), want (nil, nil)", m, err)
	}

	// Narrow scoped read must reject cross-tenant leak BEFORE marker filtering drops it.
	expScopedRead := ExpectedObservation{
		Key:             "f::c::r::read",
		ObsKind:         "read",
		ReadOp:          "read-domain-pips",
		EffectiveTenant: "tenant-a",
		Step:            ResolvedStep{Markers: []string{"own-marker"}},
		GoldenRaw:       json.RawMessage(`{"status":200,"body":[{"name":"subject.own-marker"}]}`),
	}
	leakedBody := []byte(`[{"name":"subject.own-marker","tenantId":"tenant-a"},{"name":"subject.other","tenantId":"elsewhere"}]`)
	if _, _, err := CompareObservation(expScopedRead, 200, leakedBody, GeneratedIDs{}, nil); err == nil || !strings.Contains(err.Error(), "leaked element") {
		t.Errorf("CompareObservation(scoped read with unmarked foreign tenantId) err = %v, want cross-tenant leak error", err)
	}
	// All-tenant narrow read still admits elements from other tenants (and ignores empty markers).
	expAllTenantRead := ExpectedObservation{
		Key:             "f::c::all::read",
		ObsKind:         "read",
		ReadOp:          "read-config-pips",
		EffectiveTenant: "tenant-a",
		Step:            ResolvedStep{Markers: []string{"", "own-marker"}},
		GoldenRaw:       json.RawMessage(`{"status":200,"body":{"pips":[{"name":"subject.own-marker","tenantId":"tenant-a"}]},"keptTenants":["tenant-a"]}`),
	}
	const testExportMeta = `"hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","lastModificationTimestamp":"2026-01-01T00:00:00.000000"`
	allTenantBody := []byte(`{` + testExportMeta + `,"pips":[{"name":"subject.own-marker","tenantId":"tenant-a"},{"name":"subject.other","tenantId":"elsewhere"}]}`)
	if m, _, err := CompareObservation(expAllTenantRead, 200, allTenantBody, GeneratedIDs{}, nil); err != nil || m != nil {
		t.Errorf("CompareObservation(all-tenant read with empty marker) = (%+v, %v), want (nil, nil)", m, err)
	}

	// Exact decimal comparison: 1 == 1.0, while 1 != 1.00000000000000000001 on both read and read-raw.
	expNumRead := ExpectedObservation{
		Key:             "f::c::num::read",
		ObsKind:         "read",
		ReadOp:          "read-config-pips",
		EffectiveTenant: "t1",
		Step:            ResolvedStep{Markers: []string{"m1"}},
		GoldenRaw:       json.RawMessage(`{"status":200,"keptTenants":["t1"],"body":{"pips":[{"name":"m1","tenantId":"t1","cachePeriod":1}]}}`),
	}
	if m, _, err := CompareObservation(expNumRead, 200, []byte(`{`+testExportMeta+`,"pips":[{"name":"m1","tenantId":"t1","cachePeriod":1.0}]}`), GeneratedIDs{}, nil); err != nil || m != nil {
		t.Errorf("CompareObservation(1 vs 1.0 read) = (%+v, %v), want (nil, nil)", m, err)
	}
	if m, _, err := CompareObservation(expNumRead, 200, []byte(`{`+testExportMeta+`,"pips":[{"name":"m1","tenantId":"t1","cachePeriod":1.00000000000000000001}]}`), GeneratedIDs{}, nil); err != nil || m == nil || m.Kind != MismatchBody {
		t.Errorf("CompareObservation(1 vs 1.00000000000000000001 read) = (%+v, %v), want body_mismatch", m, err)
	}
	expNumRaw := ExpectedObservation{
		Key:             "f::c::num::read-raw",
		ObsKind:         "read-raw",
		ReadOp:          "read-domain-pips",
		EffectiveTenant: "t1",
		GoldenRaw:       json.RawMessage(`{"status":200,"body":[{"name":"m1","cachePeriod":1}]}`),
	}
	if m, _, err := CompareObservation(expNumRaw, 200, []byte(`[{"name":"m1","cachePeriod":1.0}]`), GeneratedIDs{}, nil); err != nil || m != nil {
		t.Errorf("CompareObservation(1 vs 1.0 read-raw) = (%+v, %v), want (nil, nil)", m, err)
	}
	if m, _, err := CompareObservation(expNumRaw, 200, []byte(`[{"name":"m1","cachePeriod":1.00000000000000000001}]`), GeneratedIDs{}, nil); err != nil || m == nil || m.Kind != MismatchBody {
		t.Errorf("CompareObservation(1 vs 1.00000000000000000001 read-raw) = (%+v, %v), want body_mismatch", m, err)
	}
}

func TestVerifyPreseededStandPreservation_EmptyAndCaseWideMarkers(t *testing.T) {
	// Legitimate emptiness passes when 0 golden elements match case markers.
	wantEmpty := &PapReadRawOutcome{
		Status: 200,
		Body:   map[string]any{"pips": []any{map[string]any{"name": "subject.parityDepartment"}}},
	}
	gotEmpty := &PapReadRawOutcome{
		Status: 200,
		Body:   map[string]any{"pips": []any{}},
	}
	if err := VerifyPreseededStandPreservation(wantEmpty, gotEmpty, []string{"p45-own-domain", "PARITY_OWN"}); err != nil {
		t.Errorf("VerifyPreseededStandPreservation(legitimate empty) = %v, want nil", err)
	}

	// Cross-step case marker (p45-own-domain/write-the-policy-raw-pips): pinning empty [] MUST fail
	// because case-wide markers match the case's domain declaration.
	wantOwned := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{"pips": []any{
			map[string]any{"name": "subject.parityDepartment"},
			map[string]any{"name": "subject.own", "domain": "PARITY_P45_OWN_DOM"},
		}},
	}
	if err := VerifyPreseededStandPreservation(wantOwned, gotEmpty, []string{"p45-own-domain", "PARITY_P45_OWN_DOM"}); err == nil {
		t.Errorf("VerifyPreseededStandPreservation(dropped case-owned element) = nil, want error")
	}
	// Unexpected extra element not in golden fails.
	gotExtra := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{"pips": []any{
			map[string]any{"name": "subject.own", "domain": "PARITY_P45_OWN_DOM"},
			map[string]any{"name": "subject.bogus"},
		}},
	}
	if err := VerifyPreseededStandPreservation(wantOwned, gotExtra, []string{"p45-own-domain", "PARITY_P45_OWN_DOM"}); err == nil {
		t.Errorf("VerifyPreseededStandPreservation(extra element) = nil, want error")
	}
}

func TestVerifyCustomizationLeakEquality(t *testing.T) {
	approved := []string{
		`{"cacheable":false,"name":"subject.parityR29CpGeneral","pipType":"GENERAL","type":"JSON"}`,
	}
	want := &PapReadOutcome{
		Status: 200,
		Body: map[string]any{"pips": []any{
			map[string]any{"name": "subject.keep", "tenantId": "t1"},
			map[string]any{"cacheable": false, "name": "subject.parityR29CpGeneral", "pipType": "GENERAL", "type": "JSON", "tenantId": "t2"},
		}},
		KeptTenants: []string{"t1", "t2"},
	}
	gotMatch := &PapReadOutcome{
		Status:      200,
		Body:        map[string]any{"pips": []any{map[string]any{"name": "subject.keep", "tenantId": "t1"}}},
		KeptTenants: []string{"t1"},
	}
	if err := VerifyCustomizationLeakEquality(want, gotMatch, approved); err != nil {
		t.Errorf("VerifyCustomizationLeakEquality(exact match) = %v, want nil", err)
	}
	// Missing non-leaked element fails.
	gotMissing := &PapReadOutcome{
		Status: 200,
		Body:   map[string]any{"pips": []any{}},
	}
	if err := VerifyCustomizationLeakEquality(want, gotMissing, approved); err == nil {
		t.Errorf("VerifyCustomizationLeakEquality(missing non-leaked element) = nil, want error")
	}
	// Unrelated element containing the marker substring in description must NOT be removed.
	wantSubstr := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{"pips": []any{
			map[string]any{"name": "subject.unrelated", "description": "mentions subject.parityR29CpGeneral"},
			map[string]any{"cacheable": false, "name": "subject.parityR29CpGeneral", "pipType": "GENERAL", "type": "JSON"},
		}},
	}
	if err := VerifyCustomizationLeakEquality(wantSubstr, &PapReadRawOutcome{Status: 200, Body: map[string]any{"pips": []any{}}}, approved); err == nil {
		t.Errorf("VerifyCustomizationLeakEquality(removed unrelated substring element) = nil, want error")
	}
	// Duplicate leaked element exceeding multiplicity 1 fails.
	wantDup := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{"pips": []any{
			map[string]any{"cacheable": false, "name": "subject.parityR29CpGeneral", "pipType": "GENERAL", "type": "JSON", "tenantId": "t1"},
			map[string]any{"cacheable": false, "name": "subject.parityR29CpGeneral", "pipType": "GENERAL", "type": "JSON", "tenantId": "t2"},
		}},
	}
	if err := VerifyCustomizationLeakEquality(wantDup, &PapReadRawOutcome{Status: 200, Body: map[string]any{"pips": []any{}}}, approved); err == nil {
		t.Errorf("VerifyCustomizationLeakEquality(multiplicity > 1) = nil, want error")
	}
	// Difference in KeptTenants or non-pips field fails.
	gotBadTenants := &PapReadOutcome{
		Status:      200,
		Body:        map[string]any{"pips": []any{map[string]any{"name": "subject.keep", "tenantId": "t1"}}},
		KeptTenants: []string{"t1", "extra"},
	}
	if err := VerifyCustomizationLeakEquality(want, gotBadTenants, approved); err == nil {
		t.Errorf("VerifyCustomizationLeakEquality(keptTenants mismatch) = nil, want error")
	}
}

func TestStrictManifestParsing_RejectsTrailingDocsAndMissingExplicitFields(t *testing.T) {
	// Trailing YAML document rejected for both parsers.
	twoDocsAllow := []byte("departures: []\nrecording_artifacts: []\n---\ndepartures:\n  - observation: bogus\n")
	if _, err := ParseAllowedDifferences(twoDocsAllow); err == nil || !strings.Contains(err.Error(), "trailing YAML document") {
		t.Errorf("ParseAllowedDifferences(two docs) = %v, want trailing document error", err)
	}
	twoDocsCodes := []byte("observations: []\n---\nobservations:\n  - observation: bogus\n")
	if _, err := ParseExpectedErrorCodes(twoDocsCodes); err == nil || !strings.Contains(err.Error(), "trailing YAML document") {
		t.Errorf("ParseExpectedErrorCodes(two docs) = %v, want trailing document error", err)
	}
	_, files, err := LoadCorpus(repoTestdata(t))
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	ordered, byKey, err := ExpectedObservations(files)
	if err != nil {
		t.Fatalf("ExpectedObservations: %v", err)
	}

	// Explicit YAML null on got_error_codes leaves Present=false and is rejected during validation.
	nullCodesAllow, err := ParseAllowedDifferences([]byte(`
departures:
  - observation: "round53/papseq-must.json::p53s-0240::target::status"
    departure_class: r7_unsupported_method_405
    kind: status_mismatch
    want_status: 500
    got_status: 405
    got_error_codes: null
    adr: "ADR-0112 R7"
    widens_access: false
    reason: "null got_error_codes"
`))
	if err != nil {
		t.Fatalf("ParseAllowedDifferences(got_error_codes: null): %v", err)
	}
	if _, err := ValidateAllowlist(files, ordered, byKey, nullCodesAllow); err == nil || !strings.Contains(err.Error(), "got_error_codes is required") {
		t.Errorf("ValidateAllowlist(got_error_codes: null) = %v, want got_error_codes is required", err)
	}
	nullCodesManifest, err := ParseExpectedErrorCodes([]byte(`
observations:
  - observation: "round45/tenant-domain.json::p45-own-domain-before::domain-pips::read"
    status: 404
    got_error_codes: null
`))
	if err != nil {
		t.Fatalf("ParseExpectedErrorCodes(got_error_codes: null): %v", err)
	}
	if _, err := ValidateExpectedErrorCodes(nullCodesManifest, byKey); err == nil || !strings.Contains(err.Error(), "got_error_codes is required") {
		t.Errorf("ValidateExpectedErrorCodes(got_error_codes: null) = %v, want got_error_codes is required", err)
	}

	// Omitted widens_access and omitted got_error_codes on 500->405 departure rejected.
	omittedWidens, err := ParseAllowedDifferences([]byte(`
departures:
  - observation: "round53/papseq-must.json::p53s-0240::target::status"
    departure_class: r7_unsupported_method_405
    kind: status_mismatch
    want_status: 500
    got_status: 405
    got_error_codes: []
    adr: "ADR-0112 R7"
    reason: "missing widens_access"
`))
	if err != nil {
		t.Fatalf("ParseAllowedDifferences(omitted widens_access): %v", err)
	}
	if _, err := ValidateAllowlist(files, ordered, byKey, omittedWidens); err == nil || !strings.Contains(err.Error(), "widens_access is required") {
		t.Errorf("ValidateAllowlist(omitted widens_access) = %v, want widens_access is required", err)
	}

	omittedDepCodes, err := ParseAllowedDifferences([]byte(`
departures:
  - observation: "round53/papseq-must.json::p53s-0240::target::status"
    departure_class: r7_unsupported_method_405
    kind: status_mismatch
    want_status: 500
    got_status: 405
    adr: "ADR-0112 R7"
    widens_access: false
    reason: "missing got_error_codes"
`))
	if err != nil {
		t.Fatalf("ParseAllowedDifferences(omitted got_error_codes): %v", err)
	}
	if _, err := ValidateAllowlist(files, ordered, byKey, omittedDepCodes); err == nil || !strings.Contains(err.Error(), "got_error_codes is required") {
		t.Errorf("ValidateAllowlist(omitted got_error_codes) = %v, want got_error_codes is required", err)
	}

	// Omitted got_error_codes and mismatched status in expected-error-codes.yaml rejected.
	omittedErrCodes, err := ParseExpectedErrorCodes([]byte(`
observations:
  - observation: "round45/tenant-domain.json::p45-own-domain-before::domain-pips::read"
    status: 404
`))
	if err != nil {
		t.Fatalf("ParseExpectedErrorCodes(omitted got_error_codes): %v", err)
	}
	if _, err := ValidateExpectedErrorCodes(omittedErrCodes, byKey); err == nil || !strings.Contains(err.Error(), "got_error_codes is required") {
		t.Errorf("ValidateExpectedErrorCodes(omitted got_error_codes) = %v, want got_error_codes is required", err)
	}

	wrongStatusManifest := ExpectedErrorCodesManifest{Observations: []ExpectedErrorCodeEntry{{
		Observation:   "round45/tenant-domain.json::p45-own-domain-before::domain-pips::read",
		Status:        503,
		GotErrorCodes: ExplicitCodes(),
	}}}
	if _, err := ValidateExpectedErrorCodes(wrongStatusManifest, byKey); err == nil || !strings.Contains(err.Error(), "does not match golden status 404") {
		t.Errorf("ValidateExpectedErrorCodes(status 503 on 404 golden) = %v, want golden status mismatch", err)
	}
}

func TestAllowlistInputPredicates_ExactTypesAndCommittedState(t *testing.T) {
	// Valid PIP string headers, object requestAttributes, object query, int cachePeriod/timeoutSeconds -> no type mismatch.
	validPIP := map[string]any{
		"name":              "subject.p1",
		"pipType":           "GENERAL",
		"type":              "JSON",
		"url":               "http://pip-mock:8090/p/${subject.id}",
		"headers":           "X-Custom, X-Other",
		"requestAttributes": map[string]any{"k": "${subject.tok}", "nested": []any{"${subject.h}"}},
		"query":             map[string]any{"q": "v"},
		"cachePeriod":       json.Number("60"),
		"timeoutSeconds":    json.Number("5"),
	}
	if pipHasTypeMismatch(validPIP) {
		t.Errorf("pipHasTypeMismatch(valid PIP) = true, want false")
	}

	// Invalid container/scalar types on PIP fields must trigger pipHasTypeMismatch.
	for _, tc := range []struct {
		name  string
		field string
		val   any
	}{
		{"array headers", "headers", []any{"X-A"}},
		{"array requestAttributes", "requestAttributes", []any{"x"}},
		{"non-string query value", "query", map[string]any{"q": json.Number("1")}},
		{"float cachePeriod", "cachePeriod", json.Number("1.5")},
		{"string timeoutSeconds", "timeoutSeconds", "5"},
	} {
		bad := map[string]any{"name": "subject.p1", tc.field: tc.val}
		if !pipHasTypeMismatch(bad) {
			t.Errorf("pipHasTypeMismatch(%s) = false, want true", tc.name)
		}
	}

	// Valid simplified policy with object predicates and string id -> no type mismatch.
	validSP := map[string]any{
		"id":           "11111111-1111-4111-8111-111111111111",
		"component":    "c",
		"resourceType": "r",
		"operation":    "READ",
		"predicates":   map[string]any{"mongodbPredicate": "{}"},
	}
	if simplifiedPolicyHasTypeMismatch(validSP) {
		t.Errorf("simplifiedPolicyHasTypeMismatch(valid) = true, want false")
	}
	if !simplifiedPolicyHasTypeMismatch(map[string]any{"id": json.Number("1")}) {
		t.Errorf("simplifiedPolicyHasTypeMismatch(int id) = false, want true")
	}
	if !simplifiedPolicyHasTypeMismatch(map[string]any{"predicates": []any{"{}"}}) {
		t.Errorf("simplifiedPolicyHasTypeMismatch(array predicates) = false, want true")
	}

	// Committed-state simulation: refused write or PUT A [] clears domain A so later POST B is NOT a duplicate,
	// and empty [] with no dependents is NOT an R20 semantic violation.
	ops := OperationsTable{
		"write-domain-pips": {
			Kind: "write",
			Bindings: map[string]Binding{
				"put":  {Method: "PUT", Path: "/access/v1/simplifiedPolicies/domainPIPs/{domain}", Tier: "primary", Golden: "load-simplified-policies-v1"},
				"post": {Method: "POST", Path: "/access/v1/simplifiedPolicies/domainPIPs/{domain}", Tier: "contract", Golden: "load-simplified-policies-v1"},
			},
		},
	}
	cf := CaseFile{
		Tenant: "t1",
		Cases: []CaseSpec{{
			ID: "c1",
			Steps: []StepSpec{
				{Name: "w1", Op: "write-domain-pips", Binding: "put", Args: map[string]any{"domain": "A"},
					Body: json.RawMessage(`[{"name":"subject.x","pipType":"HEADER","header":"X-A"}]`), Observe: []string{"status"}},
				{Name: "w2", Op: "write-domain-pips", Binding: "put", Args: map[string]any{"domain": "A"},
					Body: json.RawMessage(`[]`), Observe: []string{"status"}},
				{Name: "w3", Op: "write-domain-pips", Binding: "post", Args: map[string]any{"domain": "B"},
					Body: json.RawMessage(`[{"name":"subject.x","pipType":"HEADER","header":"X-B"}]`), Observe: []string{"status"}},
			},
		}},
	}
	sel, err := SelectCases(ops, "sim.json", cf)
	if err != nil {
		t.Fatalf("SelectCases(sim): %v", err)
	}
	lf := LoadedFile{
		Rel: "sim.json", File: cf, Cases: sel,
		Golden: GoldenBundle{"c1": {
			"load-simplified-policies-v1/sequence/w1": json.RawMessage(`{"status":201}`),
			"load-simplified-policies-v1/sequence/w2": json.RawMessage(`{"status":201}`),
			"load-simplified-policies-v1/sequence/w3": json.RawMessage(`{"status":409}`),
		}},
	}
	ord, byKey, err := ExpectedObservations([]LoadedFile{lf})
	if err != nil {
		t.Fatalf("ExpectedObservations(sim): %v", err)
	}
	// Because w2 cleared domain A, w3 has no cross-domain collision under R4.
	adDup := AllowedDifferences{Departures: []DepartureEntry{{
		Observation: "sim.json::c1::w3::status", DepartureClass: "r4_duplicate_pip_400",
		Kind: MismatchStatus, WantStatus: 409, GotStatus: 400, GotErrorCodes: ExplicitCodes("DUPLICATE_ELEMENT"),
		ADR: "ADR-0112 R4", WidensAccess: BoolPtr(false), Reason: "cleared by w2",
	}}}
	if _, err := ValidateAllowlist([]LoadedFile{lf}, ord, byKey, adDup); err == nil || !strings.Contains(err.Error(), "neither request-local duplicate") {
		t.Errorf("ValidateAllowlist(cleared prior domain) = %v, want no duplicate collision error", err)
	}
	// Empty [] write w2 has no remaining dependents, so R20 must reject it.
	adEmptyR20 := AllowedDifferences{Departures: []DepartureEntry{{
		Observation: "sim.json::c1::w2::status", DepartureClass: "r20_pip_semantic",
		Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("PIP_NOT_DECLARED"),
		ADR: "ADR-0112 R20", WidensAccess: BoolPtr(true), Reason: "no dependents",
	}}}
	if _, err := ValidateAllowlist([]LoadedFile{lf}, ord, byKey, adEmptyR20); err == nil || !strings.Contains(err.Error(), "no R20") {
		t.Errorf("ValidateAllowlist(empty [] with no dependents) = %v, want no R20 violation error", err)
	}
}

func TestValidateAllowlist_RejectsUnauthorizedSubstitutionsAndScopeViolations(t *testing.T) {
	_, files, err := LoadCorpus(repoTestdata(t))
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	ordered, byKey, err := ExpectedObservations(files)
	if err != nil {
		t.Fatalf("ExpectedObservations: %v", err)
	}

	validSHA := "sha256:" + strings.Repeat("a", 64)

	badManifests := []struct {
		name          string
		wantErrSubstr string
		ad            AllowedDifferences
	}{
		{
			name:          "rejects non-departure ADR-0112 R14",
			wantErrSubstr: "does not match class r7_unsupported_method_405 requirement",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round53/papseq-must.json::p53s-0240::target::status", DepartureClass: "r7_unsupported_method_405",
				Kind: MismatchStatus, WantStatus: 500, GotStatus: 405, GotErrorCodes: ExplicitCodes(),
				ADR: "ADR-0112 R14", WidensAccess: BoolPtr(false), Reason: "bad adr",
			}}},
		},
		{
			name:          "rejects R4/false assigned to change-set-status 500->405",
			wantErrSubstr: "not allowed for class r4_duplicate_pip_400",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round53/papseq-must.json::p53s-0240::target::status", DepartureClass: "r4_duplicate_pip_400",
				Kind: MismatchStatus, WantStatus: 500, GotStatus: 405, GotErrorCodes: ExplicitCodes(),
				ADR: "ADR-0112 R4", WidensAccess: BoolPtr(false), Reason: "wrong class",
			}}},
		},
		{
			name:          "rejects R7/false on 201->400 scalar coercion",
			wantErrSubstr: "widens_access=false, class r7_scalar_coercion requires true",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-pip-claim-other-type::w-other-type::status", DepartureClass: "r7_scalar_coercion",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(false), Reason: "flipped widens_access",
			}}},
		},
		{
			name:          "rejects swapping r8_pip_structural onto scalar coercion claim:5",
			wantErrSubstr: "belongs to r7_scalar_coercion",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-pip-claim-other-type::w-other-type::status", DepartureClass: "r8_pip_structural",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R8", WidensAccess: BoolPtr(true), Reason: "swapped R8 onto R7",
			}}},
		},
		{
			name:          "rejects swapping r7_scalar_coercion onto blank claim string",
			wantErrSubstr: "has no JSON scalar/container type mismatch",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-pip-claim-blank-space::w-blank-space::status", DepartureClass: "r7_scalar_coercion",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "swapped R7 onto R8",
			}}},
		},
		{
			name:          "rejects r7_write_blank_required_string on control-char tab role",
			wantErrSubstr: "belongs to r7_write_control_char",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round67/fields-assign.json::sp67-assign-role-blank-tab::assign::status", DepartureClass: "r7_write_blank_required_string",
				Kind: MismatchStatus, WantStatus: 200, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "wrong precedence",
			}}},
		},
		{
			name:          "rejects r4_duplicate_pip_400 on populated-domain fresh PIP POST p48-state-post/w2",
			wantErrSubstr: "neither request-local duplicate names nor a cross-domain collision",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round48/papstate-should.json::p48-state-post::w2::status", DepartureClass: "r4_duplicate_pip_400",
				Kind: MismatchStatus, WantStatus: 409, GotStatus: 400, GotErrorCodes: ExplicitCodes("DUPLICATE_ELEMENT"),
				ADR: "ADR-0112 R4", WidensAccess: BoolPtr(false), Reason: "not a duplicate",
			}}},
		},
		{
			name:          "rejects disabled unused departure classes r2_undeclared_pip and r18_raw_body_or_number",
			wantErrSubstr: "unknown departure_class",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-simplifiedpolicy-reason-absent::w-absent::status", DepartureClass: "r2_undeclared_pip",
				Kind: MismatchStatus, WantStatus: 200, GotStatus: 400, GotErrorCodes: ExplicitCodes("PIP_NOT_DECLARED"),
				ADR: "ADR-0112 R2", WidensAccess: BoolPtr(true), Reason: "disabled class",
			}}},
		},
		{
			name:          "rejects disabled unused r18_raw_body_or_number",
			wantErrSubstr: "unknown departure_class",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-simplifiedpolicy-reason-absent::w-absent::status", DepartureClass: "r18_raw_body_or_number",
				Kind: MismatchStatus, WantStatus: 200, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R18", WidensAccess: BoolPtr(true), Reason: "disabled class",
			}}},
		},
		{
			name:          "rejects r8_pip_structural on valid HEADER PIP with type REGULAR",
			wantErrSubstr: "no R8 single-declaration PIP structural",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round47/paporacle-should.json::p47-o138::prior-1::status", DepartureClass: "r8_pip_structural",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R8", WidensAccess: BoolPtr(true), Reason: "REGULAR is valid",
			}}},
		},
		{
			name:          "rejects r20_pip_semantic on valid GENERAL JSON PIP with $.groups",
			wantErrSubstr: "no R20 prohibited header",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-pip-beanname-null::w-null::status", DepartureClass: "r20_pip_semantic",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R20", WidensAccess: BoolPtr(true), Reason: "$.groups is valid",
			}}},
		},
		{
			name:          "rejects r7_read_control_char_400 on ClassDistribution read-config-sets p54s-0220",
			wantErrSubstr: "not allowed for class r7_read_control_char_400",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round54/papseq-should.json::p54s-0220::target::read", DepartureClass: "r7_read_control_char_400",
				Kind: MismatchReadStatus, WantStatus: 200, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(false), Reason: "distribution ignores tenant selector",
			}}},
		},
		{
			name:          "rejects non-widening r7_http_500_to_4xx cited in caused_by",
			wantErrSubstr: "must be a widening 2xx->4xx/5xx write refusal",
			ad: AllowedDifferences{Departures: []DepartureEntry{
				{
					Observation: "round48/papstate-must.json::p48-state-assign::w6::status", DepartureClass: "r7_http_500_to_4xx",
					Kind: MismatchStatus, WantStatus: 500, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
					ADR: "ADR-0112 R7", WidensAccess: BoolPtr(false), Reason: "500 to 400",
				},
				{
					Observation: "round48/papstate-must.json::p48-state-assign::after::read", DepartureClass: "prior_refused_write_body_delta",
					Kind: MismatchBody, WantStatus: 200, GotStatus: 200, GotErrorCodes: ExplicitCodes(),
					ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true),
					CausedBy:              []string{"round48/papstate-must.json::p48-state-assign::w6::status"},
					ExpectedGotBodySHA256: validSHA,
					Reason:                "invalid non-widening cause",
				},
			}},
		},
		{
			name:          "rejects wrong-tenant caused_by on scoped read-domain-pips 200->404",
			wantErrSubstr: "causal scope mismatch",
			ad: AllowedDifferences{Departures: []DepartureEntry{
				{
					Observation: "round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status", DepartureClass: "r7_scalar_coercion",
					Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
					ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "url scalar coercion",
				},
				{
					Observation: "round50/papfields-must.json::p50f-pip-claim-other-type::r-other-type::read-raw", DepartureClass: "prior_refused_write_read_missing_404",
					Kind: MismatchReadStatus, WantStatus: 200, GotStatus: 404, GotErrorCodes: ExplicitCodes(),
					ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true),
					CausedBy: []string{"round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status"},
					Reason:   "wrong tenant/domain cause",
				},
			}},
		},
		{
			name:          "rejects body_mismatch departure without expected_got_body_sha256",
			wantErrSubstr: "body_mismatch requires valid expected_got_body_sha256",
			ad: AllowedDifferences{Departures: []DepartureEntry{
				{
					Observation: "round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status", DepartureClass: "r7_scalar_coercion",
					Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
					ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "url scalar coercion",
				},
				{
					Observation: "round50/papfields-must.json::p50f-pip-url-null::rc-null::read", DepartureClass: "prior_refused_write_body_delta",
					Kind: MismatchBody, WantStatus: 200, GotStatus: 200, GotErrorCodes: ExplicitCodes(),
					ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true),
					CausedBy: []string{"round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status"},
					Reason:   "missing body pin",
				},
			}},
		},
		{
			name:          "rejects multi-ADR consequential read when adrs omits one contributing ADR",
			wantErrSubstr: "do not equal caused_by union",
			ad: AllowedDifferences{Departures: []DepartureEntry{
				{
					Observation: "round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status", DepartureClass: "r7_scalar_coercion",
					Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
					ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "url scalar coercion",
				},
				{
					Observation: "round50/papfields-must.json::p50f-pip-url-edge-space::w-edge-space::status", DepartureClass: "r20_pip_semantic",
					Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
					ADR: "ADR-0112 R20", WidensAccess: BoolPtr(true), Reason: "url edge whitespace",
				},
				{
					Observation: "round50/papfields-must.json::p50f-pip-url-null::rc-null::read", DepartureClass: "prior_refused_write_body_delta",
					Kind: MismatchBody, WantStatus: 200, GotStatus: 200, GotErrorCodes: ExplicitCodes(),
					ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true),
					CausedBy: []string{
						"round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status",
						"round50/papfields-must.json::p50f-pip-url-edge-space::w-edge-space::status",
					},
					ExpectedGotBodySHA256: validSHA,
					Reason:                "missing R20",
				},
			}},
		},
	}

	for _, tc := range badManifests {
		t.Run(tc.name, func(t *testing.T) {
			for _, d := range tc.ad.Departures {
				if _, ok := byKey[d.Observation]; !ok {
					t.Fatalf("fixture observation %q does not exist in frozen corpus", d.Observation)
				}
				for _, cb := range d.CausedBy {
					if _, ok := byKey[cb]; !ok {
						t.Fatalf("fixture caused_by %q does not exist in frozen corpus", cb)
					}
				}
			}
			_, err := ValidateAllowlist(files, ordered, byKey, tc.ad)
			if err == nil {
				t.Fatalf("ValidateAllowlist(%s) = nil, want error containing %q", tc.name, tc.wantErrSubstr)
			}
			if !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Errorf("ValidateAllowlist(%s) err = %q, want substring %q", tc.name, err.Error(), tc.wantErrSubstr)
			}
		})
	}

	// Positive multi-ADR consequential read (R7 + R20) and exact SHA-256 mismatch detection.
	goodMulti := AllowedDifferences{
		Departures: []DepartureEntry{
			{
				Observation: "round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status", DepartureClass: "r7_scalar_coercion",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "url scalar coercion",
			},
			{
				Observation: "round50/papfields-must.json::p50f-pip-url-edge-space::w-edge-space::status", DepartureClass: "r20_pip_semantic",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R20", WidensAccess: BoolPtr(true), Reason: "url edge whitespace",
			},
			{
				Observation: "round50/papfields-must.json::p50f-pip-url-null::rc-null::read", DepartureClass: "prior_refused_write_body_delta",
				Kind: MismatchBody, WantStatus: 200, GotStatus: 200, GotErrorCodes: ExplicitCodes(),
				ADRs: []string{"ADR-0112 R20", "ADR-0112 R7"}, WidensAccess: BoolPtr(true),
				CausedBy: []string{
					"round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status",
					"round50/papfields-must.json::p50f-pip-url-edge-space::w-edge-space::status",
				},
				ExpectedGotBodySHA256: validSHA,
				Reason:                "missing both R7 and R20 refused tenants",
			},
		},
		RecordingArtifacts: []RecordingArtifactEntry{{
			Observation:           "round47/paporacle-may.json::p47-o139::write-3::read-raw",
			ArtifactClass:         ArtifactRecordingStand500ConfigSets,
			Kind:                  MismatchReadStatus,
			WantStatus:            500,
			GotStatus:             200,
			GotErrorCodes:         ExplicitCodes(),
			ExpectedGotBodySHA256: validSHA,
			Reason:                "stand 500 on read-config-sets",
		}},
	}
	va, err := ValidateAllowlist(files, ordered, byKey, goodMulti)
	if err != nil {
		t.Fatalf("ValidateAllowlist(valid multi-ADR + artifact) = %v, want nil", err)
	}
	// Dropping an unrelated tenant alters GotBodySHA256 and MUST fail Match on departure.
	if _, err := va.Match(Mismatch{
		Key:           "round50/papfields-must.json::p50f-pip-url-null::rc-null::read",
		Kind:          MismatchBody,
		WantStatus:    200,
		GotStatus:     200,
		GotBodySHA256: "sha256:" + strings.Repeat("b", 64),
	}, nil); err == nil || !strings.Contains(err.Error(), "expects body sha256") {
		t.Errorf("Match(drifted departure body SHA256) = %v, want sha256 mismatch error", err)
	}
	// Artifact hash enforcement on recording_stand_500_config_sets rejects empty policySets hash.
	emptySetsSHA, err := CanonicalBodySHA256(&PapReadRawOutcome{Status: 200, Body: map[string]any{"policySets": []any{}}})
	if err != nil {
		t.Fatalf("CanonicalBodySHA256: %v", err)
	}
	if _, err := va.Match(Mismatch{
		Key:           "round47/paporacle-may.json::p47-o139::write-3::read-raw",
		Kind:          MismatchReadStatus,
		WantStatus:    500,
		GotStatus:     200,
		GotBodySHA256: emptySetsSHA,
	}, nil); err == nil || !strings.Contains(err.Error(), "expects body sha256") {
		t.Errorf("Match(drifted artifact body SHA256) = %v, want sha256 mismatch error", err)
	}
	if ok, err := va.Match(Mismatch{
		Key:           "round47/paporacle-may.json::p47-o139::write-3::read-raw",
		Kind:          MismatchReadStatus,
		WantStatus:    500,
		GotStatus:     200,
		GotBodySHA256: validSHA,
	}, nil); err != nil || !ok {
		t.Errorf("Match(matching artifact body SHA256) = (%v, %v), want (true, nil)", ok, err)
	}
	// Stale allowlist entry detection in ValidateCoverage.
	if probs := ValidateCoverage(nil, nil, nil, va, nil); len(probs) == 0 || !strings.Contains(strings.Join(probs, "; "), "stale allowed-differences.yaml entry") {
		t.Errorf("ValidateCoverage(stale allowlist) = %v, want stale allowed-differences.yaml entry", probs)
	}
}

func TestRunFile_EnforcesOnRefusalStopContentTypeAndDispatchErrors(t *testing.T) {
	ops := OperationsTable{
		"write-domain-pips": {
			Kind: "write",
			Bindings: map[string]Binding{
				"put": {Method: "PUT", Path: "/access/v1/simplifiedPolicies/domainPIPs/{domain}", Tier: "primary", Golden: "load-simplified-policies-v1"},
			},
		},
		"read-domain-pips": {
			Kind: "read",
			Bindings: map[string]Binding{
				"get": {Method: "GET", Path: "/access/v1/simplifiedPolicies/domainPIPs/{domain}", Tier: "primary", Golden: "pap-read"},
			},
		},
	}
	cf := CaseFile{
		Cases: []CaseSpec{
			{
				ID: "stop-case",
				Steps: []StepSpec{
					{
						Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"},
						Body: json.RawMessage(`[]`), Observe: []string{"status", "error-class", "read:read-domain-pips"},
						// Empty OnRefusal defaults to stop.
					},
					{
						Name: "s2", Op: "read-domain-pips", Args: map[string]any{"domain": "D1"},
						Observe: []string{"read:read-domain-pips"},
					},
				},
			},
			{
				ID: "next-case",
				Steps: []StepSpec{
					{Name: "s1", Op: "read-domain-pips", Args: map[string]any{"domain": "D2"}, Observe: []string{"read:read-domain-pips"}},
				},
			},
		},
	}
	selected, err := SelectCases(ops, "synth.json", cf)
	if err != nil {
		t.Fatalf("SelectCases: %v", err)
	}
	lf := LoadedFile{
		Rel:   "synth.json",
		File:  cf,
		Cases: selected,
		Golden: GoldenBundle{
			"stop-case": {
				"load-simplified-policies-v1/sequence/s1": json.RawMessage(`{"status":400}`),
				"pap-error-v1/sequence/s1":                json.RawMessage(`{"status":400,"body":{"message":"bad"}}`),
				"pap-read/sequence/s1":                    json.RawMessage(`{"status":404}`),
				"pap-read/sequence/s2":                    json.RawMessage(`{"status":404}`),
			},
			"next-case": {
				"pap-read/sequence/s1": json.RawMessage(`{"status":404}`),
			},
		},
	}
	ordered, byKey, err := ExpectedObservations([]LoadedFile{lf})
	if err != nil {
		t.Fatalf("ExpectedObservations: %v", err)
	}
	pinned := map[string][]string{
		"synth.json::stop-case::s1::status":      {"FORMAT_INVALID"},
		"synth.json::stop-case::s1::error-class": {"FORMAT_INVALID"},
		"synth.json::next-case::s1::read":        nil,
	}

	var dispatched []string
	doer := func(_ context.Context, req *http.Request) (HTTPResponse, error) {
		dispatched = append(dispatched, req.Method+" "+req.URL.Path)
		if req.Method == http.MethodPut {
			return HTTPResponse{
				Status:      400,
				ContentType: "application/json",
				Body:        []byte(`{"message":"bad","errors":[{"code":"FORMAT_INVALID","text":"bad"}]}`),
			}, nil
		}
		return HTTPResponse{Status: 404, ContentType: "", Body: nil}, nil
	}

	fr := RunFile(context.Background(), lf, byKey, "tok", doer, nil, pinned)
	// Same-step trailing read and step s2 of stop-case must NOT be dispatched, while next-case MUST run.
	wantDispatched := []string{
		"PUT /access/v1/simplifiedPolicies/domainPIPs/D1",
		"GET /access/v1/simplifiedPolicies/domainPIPs/D2",
	}
	if !slices.Equal(dispatched, wantDispatched) {
		t.Errorf("dispatched = %v, want %v", dispatched, wantDispatched)
	}
	if len(fr.Failures) != 0 || len(fr.Unmatched) != 0 {
		t.Fatalf("unexpected failures=%v unmatched=%v", fr.Failures, fr.Unmatched)
	}
	if problems := ValidateCoverage(ordered, byKey, []FileRunResult{fr}, nil, pinned); len(problems) != 0 {
		t.Errorf("ValidateCoverage = %v, want empty", problems)
	}

	// Wrong Content-Type fails immediately even when status matches.
	badCTDoer := func(_ context.Context, req *http.Request) (HTTPResponse, error) {
		if req.Method == http.MethodPut {
			return HTTPResponse{
				Status:      400,
				ContentType: "text/plain",
				Body:        []byte(`{"message":"bad","errors":[{"code":"FORMAT_INVALID","text":"bad"}]}`),
			}, nil
		}
		return HTTPResponse{Status: 404}, nil
	}
	frBadCT := RunFile(context.Background(), lf, byKey, "tok", badCTDoer, nil, pinned)
	if len(frBadCT.Failures) == 0 {
		t.Errorf("RunFile(text/plain on 400 JSON) failures = 0, want > 0")
	}

	// Dispatch error fails immediately.
	errDoer := func(context.Context, *http.Request) (HTTPResponse, error) {
		return HTTPResponse{}, errors.New("timeout")
	}
	frErr := RunFile(context.Background(), lf, byKey, "tok", errDoer, nil, pinned)
	if len(frErr.Failures) == 0 {
		t.Errorf("RunFile(dispatch error) failures = 0, want > 0")
	}

	// ValidateCoverage rejects stale expected-error-codes and unjustified short-circuits.
	stalePinned := map[string][]string{
		"synth.json::stop-case::s1::status":      {"FORMAT_INVALID"},
		"synth.json::stop-case::s1::error-class": {"FORMAT_INVALID"},
		"synth.json::next-case::s1::read":        nil,
		"synth.json::stale::s1::status":          {"FORMAT_INVALID"},
	}
	if probs := ValidateCoverage(ordered, byKey, []FileRunResult{fr}, nil, stalePinned); len(probs) == 0 {
		t.Errorf("ValidateCoverage(stale expected code) = empty, want error")
	}
	badShortCircuit := fr
	badShortCircuit.Results = map[string]ObservationResult{
		"synth.json::stop-case::s1::status":      {Key: "synth.json::stop-case::s1::status", Outcome: OutcomeExecuted},
		"synth.json::stop-case::s1::error-class": {Key: "synth.json::stop-case::s1::error-class", Outcome: OutcomeShortCircuitedByRefusal, JustifiedByStep: "synth.json::stop-case::s1::status"},
		"synth.json::stop-case::s1::read":        {Key: "synth.json::stop-case::s1::read", Outcome: OutcomeShortCircuitedByRefusal, JustifiedByStep: "synth.json::stop-case::s1::status"},
		"synth.json::stop-case::s2::read":        {Key: "synth.json::stop-case::s2::read", Outcome: OutcomeShortCircuitedByRefusal, JustifiedByStep: "synth.json::stop-case::s1::status"},
		"synth.json::next-case::s1::read":        {Key: "synth.json::next-case::s1::read", Outcome: OutcomeExecuted},
	}
	if probs := ValidateCoverage(ordered, byKey, []FileRunResult{badShortCircuit}, nil, pinned); len(probs) == 0 {
		t.Errorf("ValidateCoverage(unjustified short circuit) = empty, want error")
	}

	// Refusing stop step observing only error-class (without status) still justifies short-circuiting trailing reads.
	ecCF := CaseFile{
		Cases: []CaseSpec{{
			ID: "ec-stop",
			Steps: []StepSpec{{
				Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"},
				Body: json.RawMessage(`[]`), Observe: []string{"error-class", "read:read-domain-pips"},
			}},
		}},
	}
	ecSel, err := SelectCases(ops, "ec.json", ecCF)
	if err != nil {
		t.Fatalf("SelectCases(ec-stop): %v", err)
	}
	ecLF := LoadedFile{
		Rel: "ec.json", File: ecCF, Cases: ecSel,
		Golden: GoldenBundle{"ec-stop": {
			"pap-error-v1/sequence/s1": json.RawMessage(`{"status":400,"body":{"message":"bad"}}`),
			"pap-read/sequence/s1":     json.RawMessage(`{"status":404}`),
		}},
	}
	ecOrd, ecByKey, err := ExpectedObservations([]LoadedFile{ecLF})
	if err != nil {
		t.Fatalf("ExpectedObservations(ec-stop): %v", err)
	}
	ecPinned := map[string][]string{"ec.json::ec-stop::s1::error-class": {"FORMAT_INVALID"}}
	ecFR := RunFile(context.Background(), ecLF, ecByKey, "tok", doer, nil, ecPinned)
	if len(ecFR.Failures) != 0 || len(ecFR.Unmatched) != 0 {
		t.Fatalf("ec-stop failures=%v unmatched=%v", ecFR.Failures, ecFR.Unmatched)
	}
	if probs := ValidateCoverage(ecOrd, ecByKey, []FileRunResult{ecFR}, nil, ecPinned); len(probs) != 0 {
		t.Errorf("ValidateCoverage(ec-stop) = %v, want empty", probs)
	}
}

func TestVerifyOutsideTenantsPreservedAndCausalTenantCoverage(t *testing.T) {
	td := repoTestdata(t)
	_, files, err := LoadCorpus(td)
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	ordered, byKey, err := ExpectedObservations(files)
	if err != nil {
		t.Fatalf("ExpectedObservations: %v", err)
	}

	// Model p50f-pip-url-null::rc-null::read: golden carries two tenants
	// (other-type + edge-space) in their written domains and live carries neither.
	otherExp := byKey["round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status"]
	edgeExp := byKey["round50/papfields-must.json::p50f-pip-url-edge-space::w-edge-space::status"]
	otherTypeTenant := otherExp.EffectiveTenant
	otherTypeDomain := argString(otherExp.Step.Spec.Args, "domain", otherExp.Case.ResourceType)
	edgeSpaceTenant := edgeExp.EffectiveTenant
	edgeSpaceDomain := argString(edgeExp.Step.Spec.Args, "domain", edgeExp.Case.ResourceType)
	const untouchedTenant = "parity-untouched"
	wantTwoTenants := &PapReadOutcome{
		Status:      200,
		KeptTenants: []string{edgeSpaceTenant, otherTypeTenant},
		Body: map[string]any{
			"pips": []any{
				map[string]any{"name": "subject.a", "tenantId": otherTypeTenant, "domain": otherTypeDomain},
				map[string]any{"name": "subject.b", "tenantId": edgeSpaceTenant, "domain": edgeSpaceDomain},
			},
		},
	}
	gotEmpty := &PapReadOutcome{
		Status: 200,
		Body:   map[string]any{"pips": []any{}},
	}
	emptySHA, err := CanonicalBodySHA256(gotEmpty)
	if err != nil {
		t.Fatalf("CanonicalBodySHA256: %v", err)
	}

	// Missing one tenant's cause (edge-space omitted) passes ValidateAllowlist's
	// union check but MUST fail Match via VerifyOutsideScopePreserved.
	missingCauseAD := AllowedDifferences{
		Departures: []DepartureEntry{
			{
				Observation: "round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status", DepartureClass: "r7_scalar_coercion",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "url scalar coercion",
			},
			{
				Observation: "round50/papfields-must.json::p50f-pip-url-null::rc-null::read", DepartureClass: "prior_refused_write_body_delta",
				Kind: MismatchBody, WantStatus: 200, GotStatus: 200, GotErrorCodes: ExplicitCodes(),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true),
				CausedBy:              []string{"round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status"},
				ExpectedGotBodySHA256: emptySHA,
				Reason:                "omits edge-space cause",
			},
		},
	}
	vaMissing, err := ValidateAllowlist(files, ordered, byKey, missingCauseAD)
	if err != nil {
		t.Fatalf("ValidateAllowlist(missingCauseAD) = %v, want nil", err)
	}
	if ok, err := vaMissing.Match(Mismatch{
		Key:            "round50/papfields-must.json::p50f-pip-url-null::rc-null::read",
		Kind:           MismatchBody,
		WantStatus:     200,
		GotStatus:      200,
		GotBodySHA256:  emptySHA,
		WantNormalized: wantTwoTenants,
		GotNormalized:  gotEmpty,
	}, nil); err == nil || ok || !strings.Contains(err.Error(), "causal scope coverage failed") {
		t.Errorf("Match(omitted second tenant cause) = (%v, %v), want causal scope coverage error", ok, err)
	}

	// Citing both changed tenants succeeds.
	fullCauseAD := AllowedDifferences{
		Departures: []DepartureEntry{
			{
				Observation: "round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status", DepartureClass: "r7_scalar_coercion",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "url scalar coercion",
			},
			{
				Observation: "round50/papfields-must.json::p50f-pip-url-edge-space::w-edge-space::status", DepartureClass: "r20_pip_semantic",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R20", WidensAccess: BoolPtr(true), Reason: "url edge space",
			},
			{
				Observation: "round50/papfields-must.json::p50f-pip-url-null::rc-null::read", DepartureClass: "prior_refused_write_body_delta",
				Kind: MismatchBody, WantStatus: 200, GotStatus: 200, GotErrorCodes: ExplicitCodes(),
				ADRs: []string{"ADR-0112 R20", "ADR-0112 R7"}, WidensAccess: BoolPtr(true),
				CausedBy: []string{
					"round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status",
					"round50/papfields-must.json::p50f-pip-url-edge-space::w-edge-space::status",
				},
				ExpectedGotBodySHA256: emptySHA,
				Reason:                "cites both changed tenants",
			},
		},
	}
	vaFull, err := ValidateAllowlist(files, ordered, byKey, fullCauseAD)
	if err != nil {
		t.Fatalf("ValidateAllowlist(fullCauseAD) = %v, want nil", err)
	}
	if ok, err := vaFull.Match(Mismatch{
		Key:            "round50/papfields-must.json::p50f-pip-url-null::rc-null::read",
		Kind:           MismatchBody,
		WantStatus:     200,
		GotStatus:      200,
		GotBodySHA256:  emptySHA,
		WantNormalized: wantTwoTenants,
		GotNormalized:  gotEmpty,
	}, nil); err != nil || !ok {
		t.Errorf("Match(both tenants cited) = (%v, %v), want (true, nil)", ok, err)
	}

	// same-tenant untouched domain preservation (modeled on
	// p50i-domain-policies-spelled-trail-tab::w2-raw-sets::read-raw).
	w2Exp := byKey["round50/papident-must.json::p50i-domain-policies-spelled-trail-tab::w2::status"]
	w2Tenant := w2Exp.EffectiveTenant
	w2Domain := argString(w2Exp.Step.Spec.Args, "domain", w2Exp.Case.ResourceType)
	w1Domain := strings.TrimRight(w2Domain, "\t")
	wantTwoDomains := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"policySets": []any{
				map[string]any{"policySetId": "id-w1", "type": "SIMPLIFIED", "status": "ACTIVE", "tenantId": w2Tenant, "domain": w1Domain},
				map[string]any{"policySetId": "id-w2", "type": "SIMPLIFIED", "status": "ACTIVE", "tenantId": w2Tenant, "domain": w2Domain},
			},
		},
	}
	gotW1Kept := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"policySets": []any{
				map[string]any{"policySetId": "id-w1", "type": "SIMPLIFIED", "status": "ACTIVE", "tenantId": w2Tenant, "domain": w1Domain},
			},
		},
	}
	gotBothDropped := &PapReadRawOutcome{
		Status: 200,
		Body:   map[string]any{"policySets": []any{}},
	}
	w1KeptSHA, _ := CanonicalBodySHA256(gotW1Kept)
	bothDroppedSHA, _ := CanonicalBodySHA256(gotBothDropped)
	makeDomainAD := func(sha string) AllowedDifferences {
		return AllowedDifferences{Departures: []DepartureEntry{
			{
				Observation: "round50/papident-must.json::p50i-domain-policies-spelled-trail-tab::w2::status", DepartureClass: "r7_write_control_char",
				Kind: MismatchStatus, WantStatus: 200, GotStatus: 400, GotErrorCodes: ExplicitCodes(),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "trailing tab in domain path",
			},
			{
				Observation: "round50/papident-must.json::p50i-domain-policies-spelled-trail-tab::w2-raw-sets::read-raw", DepartureClass: "prior_refused_write_body_delta",
				Kind: MismatchBody, WantStatus: 200, GotStatus: 200, GotErrorCodes: ExplicitCodes(),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true),
				CausedBy:              []string{"round50/papident-must.json::p50i-domain-policies-spelled-trail-tab::w2::status"},
				ExpectedGotBodySHA256: sha,
				Reason:                "w2 domain refused",
			},
		}}
	}
	vaDropBoth, err := ValidateAllowlist(files, ordered, byKey, makeDomainAD(bothDroppedSHA))
	if err != nil {
		t.Fatalf("ValidateAllowlist(domain drop both): %v", err)
	}
	if ok, err := vaDropBoth.Match(Mismatch{
		Key:            "round50/papident-must.json::p50i-domain-policies-spelled-trail-tab::w2-raw-sets::read-raw",
		Kind:           MismatchBody,
		WantStatus:     200,
		GotStatus:      200,
		GotBodySHA256:  bothDroppedSHA,
		WantNormalized: wantTwoDomains,
		GotNormalized:  gotBothDropped,
	}, nil); err == nil || ok || !strings.Contains(err.Error(), "causal scope coverage failed") {
		t.Errorf("Match(same-tenant w1 domain dropped) = (%v, %v), want causal scope coverage error", ok, err)
	}
	vaKeepW1, err := ValidateAllowlist(files, ordered, byKey, makeDomainAD(w1KeptSHA))
	if err != nil {
		t.Fatalf("ValidateAllowlist(domain keep w1): %v", err)
	}
	if ok, err := vaKeepW1.Match(Mismatch{
		Key:            "round50/papident-must.json::p50i-domain-policies-spelled-trail-tab::w2-raw-sets::read-raw",
		Kind:           MismatchBody,
		WantStatus:     200,
		GotStatus:      200,
		GotBodySHA256:  w1KeptSHA,
		WantNormalized: wantTwoDomains,
		GotNormalized:  gotW1Kept,
	}, nil); err != nil || !ok {
		t.Errorf("Match(same-tenant w1 domain preserved) = (%v, %v), want (true, nil)", ok, err)
	}

	// Direct VerifyOutsideScopePreserved checks: non-MAPPING write preserves
	// subject.permissions and other-domain GENERAL; MAPPING write allows
	// subject.permissions delta while preserving other-domain GENERAL; import-pips
	// name scope preserves unrelated PIPs in the same tenant.
	wantPIPsRaw := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"pips": []any{
				map[string]any{"name": "subject.a", "pipType": "GENERAL", "tenantId": otherTypeTenant, "domain": "D1"},
				map[string]any{"name": "subject.b", "pipType": "GENERAL", "tenantId": otherTypeTenant, "domain": "D2"},
				map[string]any{"name": "subject.permissions", "pipType": "MAPPING", "tenantId": otherTypeTenant},
				map[string]any{"name": "subject.keep", "pipType": "GENERAL", "tenantId": untouchedTenant, "domain": "D1"},
			},
		},
	}
	gotOnlyD2AndKeep := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"pips": []any{
				map[string]any{"name": "subject.b", "pipType": "GENERAL", "tenantId": otherTypeTenant, "domain": "D2"},
				map[string]any{"name": "subject.keep", "pipType": "GENERAL", "tenantId": untouchedTenant, "domain": "D1"},
			},
		},
	}
	nonMappingD1Scope := CausalReadScope{
		TenantPIPDomains: map[TenantDomainKey]bool{{Tenant: otherTypeTenant, Domain: "D1"}: true},
	}
	if err := VerifyOutsideScopePreserved(wantPIPsRaw, gotOnlyD2AndKeep, nonMappingD1Scope); err == nil {
		t.Errorf("VerifyOutsideScopePreserved(non-MAPPING D1 scope dropped subject.permissions) = nil, want error")
	}
	mappingD1Scope := CausalReadScope{
		TenantPIPDomains: map[TenantDomainKey]bool{{Tenant: otherTypeTenant, Domain: "D1"}: true},
		MappingTenants:   map[string]bool{otherTypeTenant: true},
	}
	if err := VerifyOutsideScopePreserved(wantPIPsRaw, gotOnlyD2AndKeep, mappingD1Scope); err != nil {
		t.Errorf("VerifyOutsideScopePreserved(MAPPING D1 scope preserved D2 + untouched) = %v, want nil", err)
	}
	gotDroppedD2Too := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"pips": []any{
				map[string]any{"name": "subject.keep", "pipType": "GENERAL", "tenantId": untouchedTenant, "domain": "D1"},
			},
		},
	}
	if err := VerifyOutsideScopePreserved(wantPIPsRaw, gotDroppedD2Too, mappingD1Scope); err == nil {
		t.Errorf("VerifyOutsideScopePreserved(MAPPING D1 scope dropped D2 GENERAL) = nil, want error")
	}
	importNameScope := CausalReadScope{
		TenantPIPNames: map[TenantElementKey]bool{{Tenant: otherTypeTenant, Element: "subject.a"}: true},
	}
	if err := VerifyOutsideScopePreserved(wantPIPsRaw, gotOnlyD2AndKeep, importNameScope); err == nil {
		t.Errorf("VerifyOutsideScopePreserved(import-pips name scope dropped subject.permissions) = nil, want error")
	}

	// Exercise addCauseToScope directly for empty import-pips ([]), write-domain-pips
	// (non-MAPPING vs MAPPING vs PUT over prior-committed MAPPING), and import-pips name scoping.
	newScope := func() CausalReadScope {
		return CausalReadScope{
			WholeTenants:                  make(map[string]bool),
			IDLessWholeTenants:            make(map[string]bool),
			TenantPIPDomains:              make(map[TenantDomainKey]bool),
			TenantSimplifiedPolicyDomains: make(map[TenantDomainKey]bool),
			TenantPolicySetDomains:        make(map[TenantDomainKey]bool),
			TenantPIPNames:                make(map[TenantElementKey]bool),
			TenantPolicySetIDs:            make(map[TenantElementKey]bool),
			ProtectedPolicySetIDs:         make(map[TenantElementKey]bool),
			MappingTenants:                make(map[string]bool),
		}
	}
	emptyScope := newScope()
	addCauseToScope(&emptyScope, ExpectedObservation{
		Op: "import-pips", EffectiveTenant: "t1",
		Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(`[]`)}},
	}, LoadedFile{}, nil)
	if !emptyScope.IsEmpty() {
		t.Errorf("addCauseToScope(import-pips []) = %+v, want empty scope", emptyScope)
	}
	// Empty scope stored in va.causeScopes MUST fail Match rather than bypass preservation.
	vaEmptyScope := &ValidatedAllowlist{
		departures: map[string]DepartureEntry{
			"k": {Observation: "k", DepartureClass: "prior_refused_write_body_delta", Kind: MismatchBody, WantStatus: 200, GotStatus: 200, ExpectedGotBodySHA256: emptySHA},
		},
		causeScopes: map[string]CausalReadScope{"k": emptyScope},
	}
	if ok, err := vaEmptyScope.Match(Mismatch{
		Key: "k", Kind: MismatchBody, WantStatus: 200, GotStatus: 200, GotBodySHA256: emptySHA,
		WantNormalized: wantPIPsRaw, GotNormalized: gotOnlyD2AndKeep,
	}, nil); err == nil || ok || !strings.Contains(err.Error(), "missing causal scope") {
		t.Errorf("Match(empty scope) = (%v, %v), want missing causal scope error", ok, err)
	}

	// write-domain-pips PUT non-MAPPING without prior MAPPING -> no MappingTenants;
	// PUT non-MAPPING replacing a domain that held a prior MAPPING -> adds MappingTenants.
	priorMappingLF := LoadedFile{
		Rel: "pm.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{{
				Spec:            StepSpec{Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}},
				ResolvedBinding: "put",
				EffectiveTenant: "t1",
				PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.permissions.d1","pipType":"MAPPING"}]`)},
				Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
			}},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":201}`)}},
	}
	nonMapScope := newScope()
	addCauseToScope(&nonMapScope, ExpectedObservation{
		Op: "write-domain-pips", Binding: "put", EffectiveTenant: "t1", CaseIndex: 0, StepIndex: 1,
		Step: ResolvedStep{Spec: StepSpec{Args: map[string]any{"domain": "D2"}}, PrimaryCall: &Call{Body: json.RawMessage(`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g"}]`)}},
	}, priorMappingLF, nil)
	if nonMapScope.MappingTenants["t1"] || !nonMapScope.TenantPIPDomains[TenantDomainKey{Tenant: "t1", Domain: "D2"}] {
		t.Errorf("addCauseToScope(PUT D2 non-MAPPING) = %+v, want TenantPIPDomains={t1/D2} and no MappingTenants", nonMapScope)
	}
	priorMapScope := newScope()
	addCauseToScope(&priorMapScope, ExpectedObservation{
		Op: "write-domain-pips", Binding: "put", EffectiveTenant: "t1", CaseIndex: 0, StepIndex: 1,
		Step: ResolvedStep{Spec: StepSpec{Args: map[string]any{"domain": "D1"}}, PrimaryCall: &Call{Body: json.RawMessage(`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g"}]`)}},
	}, priorMappingLF, nil)
	if !priorMapScope.MappingTenants["t1"] {
		t.Errorf("addCauseToScope(PUT D1 over prior MAPPING) = %+v, want MappingTenants[t1]=true", priorMapScope)
	}
	impScope := newScope()
	addCauseToScope(&impScope, ExpectedObservation{
		Op: "import-pips", EffectiveTenant: "t1",
		Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(`[{"name":"subject.a","pipType":"GENERAL","url":"https://example.com/a"}]`)}},
	}, LoadedFile{}, nil)
	if !impScope.TenantPIPNames[TenantElementKey{Tenant: "t1", Element: "subject.a"}] || impScope.MappingTenants["t1"] || impScope.WholeTenants["t1"] {
		t.Errorf("addCauseToScope(import-pips non-MAPPING named) = %+v, want TenantPIPNames only", impScope)
	}
}

func TestValidateAllowlist_TightenedInputPredicatesAndPerCauseErrorCodes(t *testing.T) {
	td := repoTestdata(t)
	_, files, err := LoadCorpus(td)
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	ordered, byKey, err := ExpectedObservations(files)
	if err != nil {
		t.Fatalf("ExpectedObservations: %v", err)
	}
	validSHA := "sha256:" + strings.Repeat("a", 64)

	cases := []struct {
		name          string
		wantErrSubstr string
		ad            AllowedDifferences
	}{
		{
			name:          "rejects r7_scalar_coercion on frozen unknown simplified-policy sqlPredicate",
			wantErrSubstr: "no JSON scalar/container type mismatch",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round65/papfields-should.json::p65f-simplifiedpolicy-sqlpredicate-other-type::w-other-type::status", DepartureClass: "r7_scalar_coercion",
				Kind: MismatchStatus, WantStatus: 200, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "unknown member dropped under R6",
			}}},
		},
		{
			name:          "rejects r8_pip_structural on frozen whitespace-padded valid type UUID",
			wantErrSubstr: "no R8 single-declaration PIP structural",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-pip-type-edge-space::w-edge-space::status", DepartureClass: "r8_pip_structural",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R8", WidensAccess: BoolPtr(true), Reason: "edge spaces trimmed on type",
			}}},
		},
		{
			name:          "rejects r20_pip_semantic on frozen literal subject.* requestAttribute value",
			wantErrSubstr: "no R20 prohibited header",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round47/paporacle-must.json::p47-o009::prior-1::status", DepartureClass: "r20_pip_semantic",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("PIP_NOT_DECLARED"),
				ADR: "ADR-0112 R20", WidensAccess: BoolPtr(true), Reason: "literal string not placeholder",
			}}},
		},
		{
			name:          "rejects r8_pip_structural with ELEMENT_UNREADABLE on blank claim",
			wantErrSubstr: "does not equal exact required codes",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-pip-claim-blank-space::w-blank-space::status", DepartureClass: "r8_pip_structural",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("ELEMENT_UNREADABLE"),
				ADR: "ADR-0112 R8", WidensAccess: BoolPtr(true), Reason: "wrong code",
			}}},
		},
		{
			name:          "rejects r8_pip_structural with FORM_NOT_EXECUTABLE on blank claim",
			wantErrSubstr: "does not equal exact required codes",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-pip-claim-blank-space::w-blank-space::status", DepartureClass: "r8_pip_structural",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORM_NOT_EXECUTABLE"),
				ADR: "ADR-0112 R8", WidensAccess: BoolPtr(true), Reason: "wrong code for PIP structural",
			}}},
		},
		{
			name:          "rejects r20_pip_semantic with PIP_NOT_DECLARED on edge-space URL",
			wantErrSubstr: "does not equal exact required codes",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-pip-url-edge-space::w-edge-space::status", DepartureClass: "r20_pip_semantic",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("PIP_NOT_DECLARED"),
				ADR: "ADR-0112 R20", WidensAccess: BoolPtr(true), Reason: "URL error does not justify PIP_NOT_DECLARED",
			}}},
		},
		{
			name:          "rejects r20_pip_semantic with FORM_NOT_EXECUTABLE on edge-space URL",
			wantErrSubstr: "does not equal exact required codes",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-pip-url-edge-space::w-edge-space::status", DepartureClass: "r20_pip_semantic",
				Kind: MismatchStatus, WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORM_NOT_EXECUTABLE"),
				ADR: "ADR-0112 R20", WidensAccess: BoolPtr(true), Reason: "URL error does not justify FORM_NOT_EXECUTABLE",
			}}},
		},
		{
			name:          "rejects r7_http_500_to_4xx 500->415 with non-empty codes",
			wantErrSubstr: "500->415 requires empty got_error_codes",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round53/papseq-may.json::p53s-1589::target::status", DepartureClass: "r7_http_500_to_4xx",
				Kind: MismatchStatus, WantStatus: 500, GotStatus: 415, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(false), Reason: "415 has empty body",
			}}},
		},
		{
			name:          "rejects missing-body p53s-1589 listed as 500->400",
			wantErrSubstr: "no missing body (415) or malformed JSON",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round53/papseq-may.json::p53s-1589::target::status", DepartureClass: "r7_http_500_to_4xx",
				Kind: MismatchStatus, WantStatus: 500, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(false), Reason: "missing body belongs to 415",
			}}},
		},
		{
			name:          "rejects r7_http_500_to_4xx 500->400 with empty codes",
			wantErrSubstr: "500->400 requires got_error_codes [FORMAT_INVALID]",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round48/papstate-must.json::p48-state-assign::w6::status", DepartureClass: "r7_http_500_to_4xx",
				Kind: MismatchStatus, WantStatus: 500, GotStatus: 400, GotErrorCodes: ExplicitCodes(),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(false), Reason: "400 requires FORMAT_INVALID",
			}}},
		},
		{
			name:          "rejects r4_duplicate_pip_400 two-code variant on pure duplicate",
			wantErrSubstr: "does not equal exact required codes",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round47/paporacle-must.json::p47-o033::write-2::status", DepartureClass: "r4_duplicate_pip_400",
				Kind: MismatchStatus, WantStatus: 409, GotStatus: 400, GotErrorCodes: ExplicitCodes("DUPLICATE_ELEMENT", "FORMAT_INVALID"),
				ADR: "ADR-0112 R4", WidensAccess: BoolPtr(false), Reason: "pure duplicate has no FORMAT_INVALID cause",
			}}},
		},
		{
			name:          "rejects p47-o009 cross-domain dup omitting required FORMAT_INVALID",
			wantErrSubstr: "does not equal exact required codes",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round47/paporacle-must.json::p47-o009::write-2::status", DepartureClass: "r4_duplicate_pip_400",
				Kind: MismatchStatus, WantStatus: 409, GotStatus: 400, GotErrorCodes: ExplicitCodes("DUPLICATE_ELEMENT"),
				ADR: "ADR-0112 R4", WidensAccess: BoolPtr(false), Reason: "omits required FORMAT_INVALID",
			}}},
		},
		{
			name:          "rejects assign-permissions role control char with empty codes",
			wantErrSubstr: "requires got_error_codes [FORMAT_INVALID]",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round67/fields-assign.json::sp67-assign-role-blank-tab::assign::status", DepartureClass: "r7_write_control_char",
				Kind: MismatchStatus, WantStatus: 200, GotStatus: 400, GotErrorCodes: ExplicitCodes(),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "role control char emits FORMAT_INVALID",
			}}},
		},
		{
			name:          "rejects domain path control char write with FORMAT_INVALID",
			wantErrSubstr: "requires got_error_codes []",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papident-must.json::p50i-domain-policies-spelled-trail-tab::w2::status", DepartureClass: "r7_write_control_char",
				Kind: MismatchStatus, WantStatus: 200, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "path domain emits empty 400",
			}}},
		},
		{
			name:          "rejects domain path control char read with FORMAT_INVALID",
			wantErrSubstr: "requires got_error_codes []",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papident-should.json::p50i-domain-pips-spelled-trail-tab::before-spelled::read-raw", DepartureClass: "r7_read_control_char_400",
				Kind: MismatchReadStatus, WantStatus: 404, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(false), Reason: "path domain read emits empty 400",
			}}},
		},
		{
			name:          "rejects read-permissions role control char with empty codes",
			wantErrSubstr: "requires got_error_codes [FORMAT_INVALID]",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round53/papseq-should.json::p53s-1072::target::read-raw", DepartureClass: "r7_read_control_char_400",
				Kind: MismatchReadStatus, WantStatus: 200, GotStatus: 400, GotErrorCodes: ExplicitCodes(),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(false), Reason: "role read emits FORMAT_INVALID",
			}}},
		},
		{
			name:          "rejects departure want_status disagreeing with golden status",
			wantErrSubstr: "want_status 200 does not match golden status 201",
			ad: AllowedDifferences{Departures: []DepartureEntry{{
				Observation: "round50/papfields-must.json::p50f-pip-url-other-type::w-other-type::status", DepartureClass: "r7_scalar_coercion",
				Kind: MismatchStatus, WantStatus: 200, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
				ADR: "ADR-0112 R7", WidensAccess: BoolPtr(true), Reason: "wrong want_status",
			}}},
		},
		{
			name:          "rejects recording artifact with class-valid want_status 500 disagreeing with golden 200",
			wantErrSubstr: "want_status 500 does not match golden status 200",
			ad: AllowedDifferences{RecordingArtifacts: []RecordingArtifactEntry{{
				Observation: "round47/paporacle-may.json::p47-control-first-may::before::read-raw", ArtifactClass: ArtifactRecordingStand500ConfigSets,
				Kind: MismatchReadStatus, WantStatus: 500, GotStatus: 200, GotErrorCodes: ExplicitCodes(),
				ExpectedGotBodySHA256: validSHA, Reason: "golden status is 200, not 500",
			}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, d := range tc.ad.Departures {
				if _, ok := byKey[d.Observation]; !ok {
					t.Fatalf("fixture observation %q does not exist", d.Observation)
				}
			}
			for _, a := range tc.ad.RecordingArtifacts {
				if _, ok := byKey[a.Observation]; !ok {
					t.Fatalf("fixture artifact observation %q does not exist", a.Observation)
				}
			}
			_, err := ValidateAllowlist(files, ordered, byKey, tc.ad)
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Errorf("ValidateAllowlist(%s) = %v, want substring %q", tc.name, err, tc.wantErrSubstr)
			}
		})
	}

	// Positive check: p47-o009::write-2 (cross-domain collision + MAPPING referencing prior GENERAL)
	// accepts ["DUPLICATE_ELEMENT", "FORMAT_INVALID"].
	dupTwoCode := AllowedDifferences{Departures: []DepartureEntry{{
		Observation: "round47/paporacle-must.json::p47-o009::write-2::status", DepartureClass: "r4_duplicate_pip_400",
		Kind: MismatchStatus, WantStatus: 409, GotStatus: 400, GotErrorCodes: ExplicitCodes("DUPLICATE_ELEMENT", "FORMAT_INVALID"),
		ADR: "ADR-0112 R4", WidensAccess: BoolPtr(false), Reason: "cross-domain dup + non-HEADER/TOKEN ref",
	}}}
	if _, err := ValidateAllowlist(files, ordered, byKey, dupTwoCode); err != nil {
		t.Errorf("ValidateAllowlist(p47-o009 two-code dup) = %v, want nil", err)
	}

	// positive checks: missing-body p53s-1589 accepted as 500->415 [] and
	// malformed-body p48-state-assign::w6 accepted as 500->400 ["FORMAT_INVALID"].
	missingBody415 := AllowedDifferences{Departures: []DepartureEntry{{
		Observation: "round53/papseq-may.json::p53s-1589::target::status", DepartureClass: "r7_http_500_to_4xx",
		Kind: MismatchStatus, WantStatus: 500, GotStatus: 415, GotErrorCodes: ExplicitCodes(),
		ADR: "ADR-0112 R7", WidensAccess: BoolPtr(false), Reason: "missing body returns 415",
	}}}
	if _, err := ValidateAllowlist(files, ordered, byKey, missingBody415); err != nil {
		t.Errorf("ValidateAllowlist(p53s-1589 500->415) = %v, want nil", err)
	}
	malformedBody400 := AllowedDifferences{Departures: []DepartureEntry{{
		Observation: "round48/papstate-must.json::p48-state-assign::w6::status", DepartureClass: "r7_http_500_to_4xx",
		Kind: MismatchStatus, WantStatus: 500, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
		ADR: "ADR-0112 R7", WidensAccess: BoolPtr(false), Reason: "malformed body returns 400",
	}}}
	if _, err := ValidateAllowlist(files, ordered, byKey, malformedBody400); err != nil {
		t.Errorf("ValidateAllowlist(p48-state-assign::w6 500->400) = %v, want nil", err)
	}
}

func TestInputCauseHelpers_DirectAxes(t *testing.T) {
	// unknown simplified-policy members ignored in both scalar coercion and blank checks.
	if simplifiedPolicyHasTypeMismatch(map[string]any{"sqlPredicate": 5, "mongodbPredicate": 5, "deprecated": "yes", "pipNames": 5}) {
		t.Errorf("simplifiedPolicyHasTypeMismatch flagged unknown R6 members")
	}
	if !simplifiedPolicyHasTypeMismatch(map[string]any{"predicates": map[string]any{"mongodbPredicate": 5}}) {
		t.Errorf("simplifiedPolicyHasTypeMismatch missed predicates.mongodbPredicate scalar coercion")
	}
	if writeHasBlankRequiredString(ExpectedObservation{
		Op: "write-domain-policies",
		Step: ResolvedStep{PrimaryCall: &Call{
			Body: json.RawMessage(`[{"component":"C","resourceType":"R","operation":"READ","roles":["R1"],"pipNames":[" "]}]`),
		}},
	}) {
		t.Errorf("writeHasBlankRequiredString flagged unknown pipNames field")
	}

	// policySetHasTypeMismatch checks container types and deprecated bool explicitly and ignores unknown members.
	for _, bad := range []map[string]any{
		{"policies": 123},
		{"policySets": 123},
		{"policies": []any{map[string]any{"rules": 123}}},
		{"iterate": 123},
		{"policies": []any{map[string]any{"rules": []any{map[string]any{"customPredicate": 123}}}}},
		{"deprecated": "yes"},
		{"policies": []any{map[string]any{"deprecated": "yes"}}},
		{"policies": []any{map[string]any{"rules": []any{map[string]any{"deprecated": "yes"}}}}},
	} {
		if !policySetHasTypeMismatch(bad) {
			t.Errorf("policySetHasTypeMismatch(%v) = false, want true", bad)
		}
	}
	if policySetHasTypeMismatch(map[string]any{"algorithm": 123, "tenantId": 123}) {
		t.Errorf("policySetHasTypeMismatch flagged unknown members")
	}

	// R8 PIP return-type normalization trims <= 0x20, keeps NBSP, and checks JSON on non-GENERAL.
	makePIPExp := func(body string) ExpectedObservation {
		return ExpectedObservation{
			Op:              "write-domain-pips",
			Binding:         "put",
			EffectiveTenant: "t1",
			Step: ResolvedStep{
				Spec:        StepSpec{Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}},
				PrimaryCall: &Call{Body: json.RawMessage(body)},
			},
		}
	}
	emptyLF := LoadedFile{Rel: "synth.json"}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.h","pipType":"HEADER","header":"X-A","type":" UUID "}]`), emptyLF, nil); ref.stage != pipWriteStageOK {
		t.Errorf("derivePIPWriteRefusal(HEADER type ' UUID ') = %+v, want ok", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.h","pipType":"HEADER","header":"X-A","type":" JSON "}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR8 || !ref.codes["FORMAT_INVALID"] {
		t.Errorf("derivePIPWriteRefusal(HEADER type ' JSON ') = %+v, want store R8 FORMAT_INVALID", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a","type":" JSON "}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR8 || !ref.codes["FORMAT_INVALID"] {
		t.Errorf("derivePIPWriteRefusal(GENERAL type ' JSON ' without jsonPath) = %+v, want store R8 FORMAT_INVALID", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.h","pipType":"HEADER","header":"X-A","type":"\u00a0UUID\u00a0"}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR8 || !ref.codes["FORMAT_INVALID"] {
		t.Errorf("derivePIPWriteRefusal(NBSP-padded UUID) = %+v, want store R8 FORMAT_INVALID", ref)
	}

	// placeholder extraction, invalid identifiers, URL fragment, jsonPath trailing space,
	// and untouched-PIP target deletion vs re-typing.
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a","requestAttributes":{"outer":[{"k":"${subject.undeclared}"}]}}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["PIP_NOT_DECLARED"] || ref.codes["FORMAT_INVALID"] {
		t.Errorf("derivePIPWriteRefusal(nested undeclared placeholder) = %+v, want store R20 {PIP_NOT_DECLARED}", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.permissions","pipType":"MAPPING","customMapping":{"subject.undeclared":{"a":["p"]}}}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["PIP_NOT_DECLARED"] || ref.codes["FORMAT_INVALID"] {
		t.Errorf("derivePIPWriteRefusal(MAPPING undeclared key) = %+v, want store R20 {PIP_NOT_DECLARED}", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a","requestAttributes":{"k":"${subject.bad-name}"}}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["FORMAT_INVALID"] || ref.codes["PIP_NOT_DECLARED"] {
		t.Errorf("derivePIPWriteRefusal(invalid identifier placeholder) = %+v, want store R20 {FORMAT_INVALID}", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.permissions","pipType":"MAPPING","customMapping":{"subject.":{"a":["p"]}}}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["FORMAT_INVALID"] || ref.codes["PIP_NOT_DECLARED"] {
		t.Errorf("derivePIPWriteRefusal(invalid MAPPING key 'subject.') = %+v, want store R20 {FORMAT_INVALID}", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a","requestAttributes":{"${subject.undeclared}":"v"}}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["FORMAT_INVALID"] || ref.codes["PIP_NOT_DECLARED"] {
		t.Errorf("derivePIPWriteRefusal(placeholder in map key) = %+v, want store R20 {FORMAT_INVALID}", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a#${subject.id}"}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["FORMAT_INVALID"] || ref.codes["PIP_NOT_DECLARED"] {
		t.Errorf("derivePIPWriteRefusal(URL fragment placeholder) = %+v, want store R20 {FORMAT_INVALID}", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a/${subject.other}"}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["FORMAT_INVALID"] || ref.codes["PIP_NOT_DECLARED"] {
		t.Errorf("derivePIPWriteRefusal(URL disallowed subject placeholder) = %+v, want store R20 {FORMAT_INVALID}", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a","type":"JSON","jsonPath":"$.a "}]`), emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["FORM_NOT_EXECUTABLE"] || ref.codes["FORMAT_INVALID"] {
		t.Errorf("derivePIPWriteRefusal(trailing-space jsonPath on GENERAL+JSON) = %+v, want store R20 {FORM_NOT_EXECUTABLE}", ref)
	}
	if ref := derivePIPWriteRefusal(makePIPExp(`[{"name":"subject.h","pipType":"HEADER","header":"X-A","jsonPath":"$.a "}]`), emptyLF, nil); ref.stage != pipWriteStageOK {
		t.Errorf("derivePIPWriteRefusal(jsonPath on HEADER) = %+v, want ok", ref)
	}

	// Untouched PIP dependency broken by deletion (PIP_NOT_DECLARED) vs re-typing (FORMAT_INVALID).
	priorLF := LoadedFile{
		Rel: "synth.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{
				{
					Spec:            StepSpec{Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}},
					ResolvedBinding: "put",
					EffectiveTenant: "t1",
					PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.hdr","pipType":"HEADER","header":"X-H"}]`)},
					Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
				},
				{
					Spec:            StepSpec{Name: "s2", Op: "write-domain-pips", Args: map[string]any{"domain": "D2"}},
					ResolvedBinding: "put",
					EffectiveTenant: "t1",
					PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.consumer","pipType":"GENERAL","url":"https://example.com/c","requestAttributes":{"h":"${subject.hdr}"}}]`)},
					Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s2"}},
				},
			},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":201}`), "s2": json.RawMessage(`{"status":201}`)}},
	}
	delExp := makePIPExp(`[]`)
	delExp.CaseIndex = 0
	delExp.StepIndex = 2
	if ref := derivePIPWriteRefusal(delExp, priorLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["PIP_NOT_DECLARED"] || ref.codes["FORMAT_INVALID"] {
		t.Errorf("derivePIPWriteRefusal(untouched target deleted) = %+v, want store R20 {PIP_NOT_DECLARED}", ref)
	}
	retypeExp := makePIPExp(`[{"name":"subject.hdr","pipType":"GENERAL","url":"https://example.com/new"}]`)
	retypeExp.CaseIndex = 0
	retypeExp.StepIndex = 2
	if ref := derivePIPWriteRefusal(retypeExp, priorLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["FORMAT_INVALID"] || ref.codes["PIP_NOT_DECLARED"] {
		t.Errorf("derivePIPWriteRefusal(untouched target retyped to GENERAL) = %+v, want store R20 {FORMAT_INVALID}", ref)
	}
}

func TestRunFile_ReportsUnlistedDifferencesAndReadContentTypeOnAllowlistedArtifact(t *testing.T) {
	ops := OperationsTable{
		"write-domain-pips": {
			Kind: "write",
			Bindings: map[string]Binding{
				"put": {Method: "PUT", Path: "/access/v1/simplifiedPolicies/domainPIPs/{domain}", Tier: "primary", Golden: "load-simplified-policies-v1"},
			},
		},
		"read-config-sets": {
			Kind: "read",
			Bindings: map[string]Binding{
				"get": {Method: "GET", Path: "/access/v3/config/policySets", Tier: "primary", Golden: "pap-read-raw"},
			},
		},
	}

	// RunFile appends unlisted status and read-body mismatches to Unmatched
	// and ValidateCoverage reports them.
	cfUnlisted := CaseFile{
		Cases: []CaseSpec{{
			ID: "c-unlisted",
			Steps: []StepSpec{
				{
					Name: "w1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"},
					Body: json.RawMessage(`[]`), Observe: []string{"status"}, OnRefusal: "continue",
				},
				{
					Name: "r1", Op: "read-config-sets",
					Observe: []string{"read-raw:read-config-sets"},
				},
			},
		}},
	}
	selU, err := SelectCases(ops, "unlisted.json", cfUnlisted)
	if err != nil {
		t.Fatalf("SelectCases: %v", err)
	}
	lfU := LoadedFile{
		Rel: "unlisted.json", File: cfUnlisted, Cases: selU,
		Golden: GoldenBundle{"c-unlisted": {
			"load-simplified-policies-v1/sequence/w1": json.RawMessage(`{"status":201}`),
			"pap-read-raw-v1/sequence/r1":             json.RawMessage(`{"status":200,"body":{"policySets":[]}}`),
		}},
	}
	ordU, byKeyU, err := ExpectedObservations([]LoadedFile{lfU})
	if err != nil {
		t.Fatalf("ExpectedObservations: %v", err)
	}
	doerU := func(_ context.Context, req *http.Request) (HTTPResponse, error) {
		if req.Method == http.MethodPut {
			return HTTPResponse{
				Status:      400,
				ContentType: "application/json",
				Body:        []byte(`{"message":"bad","errors":[{"code":"FORMAT_INVALID","text":"bad"}]}`),
			}, nil
		}
		const testExportMeta = `"hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","lastModificationTimestamp":"2026-01-01T00:00:00.000000"`
		return HTTPResponse{Status: 200, ContentType: "application/json", Body: []byte(`{` + testExportMeta + `,"policySets":[{"policySetId":"11111111-1111-4111-8111-111111111111","name":"unexpected","type":"SIMPLIFIED","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","policySets":[],"tenantId":"default"}]}`)}, nil
	}
	frU := RunFile(context.Background(), lfU, byKeyU, "tok", doerU, nil, nil)
	if len(frU.Unmatched) != 2 {
		t.Fatalf("len(Unmatched) = %d (%+v), want 2", len(frU.Unmatched), frU.Unmatched)
	}
	if frU.Unmatched[0].Key != "unlisted.json::c-unlisted::w1::status" || frU.Unmatched[0].Kind != MismatchStatus {
		t.Errorf("Unmatched[0] = %+v, want w1::status / status_mismatch", frU.Unmatched[0])
	}
	if frU.Unmatched[1].Key != "unlisted.json::c-unlisted::r1::read-raw" || frU.Unmatched[1].Kind != MismatchBody {
		t.Errorf("Unmatched[1] = %+v, want r1::read-raw / body_mismatch", frU.Unmatched[1])
	}
	probsU := ValidateCoverage(ordU, byKeyU, []FileRunResult{frU}, nil, nil)
	joinedU := strings.Join(probsU, "\n")
	if !strings.Contains(joinedU, "unlisted.json::c-unlisted::w1::status") || !strings.Contains(joinedU, "unlisted.json::c-unlisted::r1::read-raw") {
		t.Errorf("ValidateCoverage(unlisted) = %v, want both unmatched observation keys", probsU)
	}

	// allowlisted 500->200 read artifact served with text/plain matches
	// the allowlist hash yet MUST fail Content-Type check and ValidateCoverage.
	artRel := "round47/paporacle-may.json"
	cfArt := CaseFile{
		Cases: []CaseSpec{{
			ID: "c-art",
			Steps: []StepSpec{{
				Name: "r1", Op: "read-config-sets",
				Observe: []string{"read-raw:read-config-sets"},
			}},
		}},
	}
	selA, err := SelectCases(ops, artRel, cfArt)
	if err != nil {
		t.Fatalf("SelectCases(art): %v", err)
	}
	lfA := LoadedFile{
		Rel: artRel, File: cfArt, Cases: selA,
		Golden: GoldenBundle{"c-art": {
			"pap-read-raw-v1/sequence/r1": json.RawMessage(`{"status":500,"body":{"message":"stand 500"}}`),
		}},
	}
	ordA, byKeyA, err := ExpectedObservations([]LoadedFile{lfA})
	if err != nil {
		t.Fatalf("ExpectedObservations(art): %v", err)
	}
	const artExportMeta = `"hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","lastModificationTimestamp":"2026-01-01T00:00:00.000000"`
	artKey := artRel + "::c-art::r1::read-raw"
	artBody := []byte(`{` + artExportMeta + `,"policySets":[]}`)
	normArt := &PapReadRawOutcome{Status: 200, Body: map[string]any{"policySets": []any{}}}
	artSHA, err := CanonicalBodySHA256(normArt)
	if err != nil {
		t.Fatalf("CanonicalBodySHA256: %v", err)
	}
	vaArt, err := ValidateAllowlist([]LoadedFile{lfA}, ordA, byKeyA, AllowedDifferences{
		RecordingArtifacts: []RecordingArtifactEntry{{
			Observation:           artKey,
			ArtifactClass:         ArtifactRecordingStand500ConfigSets,
			Kind:                  MismatchReadStatus,
			WantStatus:            500,
			GotStatus:             200,
			GotErrorCodes:         ExplicitCodes(),
			ExpectedGotBodySHA256: artSHA,
			Reason:                "stand 500 on read-config-sets",
		}},
	})
	if err != nil {
		t.Fatalf("ValidateAllowlist(art): %v", err)
	}

	// Control: application/json passes cleanly.
	frGood := RunFile(context.Background(), lfA, byKeyA, "tok", func(context.Context, *http.Request) (HTTPResponse, error) {
		return HTTPResponse{Status: 200, ContentType: "application/json", Body: artBody}, nil
	}, vaArt, nil)
	if len(frGood.Failures) != 0 || len(frGood.Unmatched) != 0 || !frGood.MatchedAllow[artKey] {
		t.Fatalf("good allowlisted read = (failures=%v unmatched=%v matched=%v), want clean match", frGood.Failures, frGood.Unmatched, frGood.MatchedAllow[artKey])
	}
	if probs := ValidateCoverage(ordA, byKeyA, []FileRunResult{frGood}, vaArt, nil); len(probs) != 0 {
		t.Errorf("ValidateCoverage(good allowlisted read) = %v, want empty", probs)
	}

	// Negative: text/plain on same pinned body still triggers Content-Type failure.
	frBad := RunFile(context.Background(), lfA, byKeyA, "tok", func(context.Context, *http.Request) (HTTPResponse, error) {
		return HTTPResponse{Status: 200, ContentType: "text/plain", Body: artBody}, nil
	}, vaArt, nil)
	if !frBad.MatchedAllow[artKey] {
		t.Errorf("expected allowlist body/status match even when Content-Type fails")
	}
	if len(frBad.Failures) == 0 || !strings.Contains(strings.Join(frBad.Failures, "; "), "Content-Type") {
		t.Errorf("frBad.Failures = %v, want Content-Type failure", frBad.Failures)
	}
	probsBad := ValidateCoverage(ordA, byKeyA, []FileRunResult{frBad}, vaArt, nil)
	if len(probsBad) == 0 || !strings.Contains(strings.Join(probsBad, "; "), artKey) {
		t.Errorf("ValidateCoverage(bad Content-Type on allowlisted read) = %v, want problem naming %s", probsBad, artKey)
	}

	// malformed export envelopes (including empty object {} and null policies)
	// on a pinned empty-collection recording_stand_500_config_sets artifact MUST fail before narrowing/filtering.
	for _, malformedBody := range []string{
		`{"policySets":[null]}`,
		`{"policySets":["scalar"]}`,
		`{"policySets":null}`,
		`{}`,
		`{"policySets":[{}]}`,
		`{"policySets":[{"policySetId":"11111111-1111-4111-8111-111111111111","type":"SIMPLIFIED","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"default","policySets":[],"policies":null}]}`,
	} {
		frMal := RunFile(context.Background(), lfA, byKeyA, "tok", func(context.Context, *http.Request) (HTTPResponse, error) {
			return HTTPResponse{Status: 200, ContentType: "application/json", Body: []byte(malformedBody)}, nil
		}, vaArt, nil)
		if len(frMal.Failures) == 0 {
			t.Errorf("RunFile(malformed export %s) failures = 0, want envelope validation error", malformedBody)
		}
		if probs := ValidateCoverage(ordA, byKeyA, []FileRunResult{frMal}, vaArt, nil); len(probs) == 0 {
			t.Errorf("ValidateCoverage(malformed export %s) = empty, want failure", malformedBody)
		}
	}
	if _, _, err := CompareObservation(ExpectedObservation{
		Key:       "narrow::read",
		ObsKind:   "read",
		ReadOp:    "read-config-pips",
		GoldenRaw: json.RawMessage(`{"status":200,"body":{"pips":[]}}`),
	}, 200, []byte(`{"pips":[null]}`), GeneratedIDs{}, nil); err == nil {
		t.Errorf("CompareObservation(read-config-pips [null]) = nil, want envelope validation error")
	}
}

func TestValidateAllowlist_ExactStageCodesApplicabilityAndInheritance(t *testing.T) {
	makePIPExp := func(op, binding, domain, body string) ExpectedObservation {
		return ExpectedObservation{
			Op:              op,
			Binding:         binding,
			EffectiveTenant: "t1",
			Step: ResolvedStep{
				Spec:        StepSpec{Op: op, Args: map[string]any{"domain": domain}},
				PrimaryCall: &Call{Body: json.RawMessage(body)},
			},
		}
	}
	emptyLF := LoadedFile{Rel: "synth.json"}

	// exact two-directional code checks across combined R8+R20, multi-violation R20,
	// and request-local duplicate (decode stage) isolation.
	combinedR8R20 := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.g","pipType":"GENERAL","type":"JSON","jsonPath":"$.a "}]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, combinedR8R20, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(combined R8+R20 missing FORM_NOT_EXECUTABLE) = nil, want error")
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("FORMAT_INVALID", "FORM_NOT_EXECUTABLE"),
	}, combinedR8R20, emptyLF, nil); err != nil {
		t.Errorf("validateInputCause(combined R8+R20 exact pair) = %v, want nil", err)
	}

	multiR20 := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.g","pipType":"GENERAL","url":"ftp://bad","requestAttributes":{"k":"${subject.missing}"}}]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r20_pip_semantic", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, multiR20, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(multi-R20 subset missing PIP_NOT_DECLARED) = nil, want error")
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r20_pip_semantic", GotErrorCodes: ExplicitCodes("FORMAT_INVALID", "PIP_NOT_DECLARED"),
	}, multiR20, emptyLF, nil); err != nil {
		t.Errorf("validateInputCause(multi-R20 exact pair) = %v, want nil", err)
	}

	localDupWithR20 := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.g","pipType":"GENERAL","url":"ftp://bad"},{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/ok"}]`)
	if err := validateDuplicatePIPInput(localDupWithR20, emptyLF, nil, []string{"DUPLICATE_ELEMENT"}); err != nil {
		t.Errorf("validateDuplicatePIPInput(local dup decode-stage isolation) = %v, want nil", err)
	}
	if err := validateDuplicatePIPInput(localDupWithR20, emptyLF, nil, []string{"DUPLICATE_ELEMENT", "FORMAT_INVALID"}); err == nil {
		t.Errorf("validateDuplicatePIPInput(local dup claiming store-stage FORMAT_INVALID) = nil, want error")
	}

	// R20 headers/url applicability by PIP type.
	beanWithAuthHdr := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.g","pipType":"GENERAL","beanName":"myBean","headers":"Authorization"}]`)
	if ref := derivePIPWriteRefusal(beanWithAuthHdr, emptyLF, nil); ref.stage != pipWriteStageOK {
		t.Errorf("derivePIPWriteRefusal(bean-only GENERAL with Authorization headers) = %+v, want ok", ref)
	}
	tokenWithBadURL := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.tok","pipType":"TOKEN","claim":"sub","url":"ftp://bad"}]`)
	if ref := derivePIPWriteRefusal(tokenWithBadURL, emptyLF, nil); ref.stage != pipWriteStageOK {
		t.Errorf("derivePIPWriteRefusal(TOKEN with unused bad url) = %+v, want ok", ref)
	}
	urlBackedAuthHdr := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a","headers":"Authorization"}]`)
	if ref := derivePIPWriteRefusal(urlBackedAuthHdr, emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["FORMAT_INVALID"] {
		t.Errorf("derivePIPWriteRefusal(URL-backed GENERAL with Authorization headers) = %+v, want store R20 FORMAT_INVALID", ref)
	}
	scopeBadURL := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"ftp://bad"}]`)
	if ref := derivePIPWriteRefusal(scopeBadURL, emptyLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["FORMAT_INVALID"] {
		t.Errorf("derivePIPWriteRefusal(PERMISSION_SCOPE bad url) = %+v, want store R20 FORMAT_INVALID", ref)
	}

	// real ADR-0090 roleform non-projectability via validate.PolicySets.
	for _, expr := range []string{"subject.isM2M", "subject.serviceAccount EQUALS 'svc'"} {
		if _, err := policyir.ParseCondition(expr, policyir.PlaceRuleCondition, ""); err != nil {
			t.Fatalf("ParseCondition(%q) = %v, want valid ADR-0090 expression", expr, err)
		}
	}
	makePolExp := func(op, body string) ExpectedObservation {
		return ExpectedObservation{
			Op:              op,
			EffectiveTenant: "t1",
			Step: ResolvedStep{
				Spec:        StepSpec{Op: op, Args: map[string]any{"domain": "D1"}},
				PrimaryCall: &Call{Body: json.RawMessage(body)},
			},
		}
	}
	if ref := derivePolicyWriteRefusal(makePolExp("write-domain-policies",
		`[{"component":"C","resourceType":"R","operation":"READ","roles":["R1"],"reason":"subject.isM2M","condition":"resource.x EQUALS 'a'"}]`), emptyLF, nil); ref.stage != policyWriteStageOK {
		t.Errorf("derivePolicyWriteRefusal(reason contains subject.isM2M) = %+v, want ok", ref)
	}
	if ref := derivePolicyWriteRefusal(makePolExp("write-domain-policies",
		`[{"component":"C","resourceType":"R","operation":"READ","roles":["R1"],"condition":"subject.isM2M"}]`), emptyLF, nil); ref.stage != policyWriteStageOK {
		t.Errorf("derivePolicyWriteRefusal(projectable subject.isM2M) = %+v, want ok", ref)
	}
	if ref := derivePolicyWriteRefusal(makePolExp("write-domain-policies",
		`[{"component":"C","resourceType":"R","operation":"READ","roles":["R1"],"condition":"subject.serviceAccount EQUALS 'svc'"}]`), emptyLF, nil); ref.stage != policyWriteStageOK {
		t.Errorf("derivePolicyWriteRefusal(projectable subject.serviceAccount EQUALS 'svc') = %+v, want ok", ref)
	}
	if ref := derivePolicyWriteRefusal(makePolExp("write-domain-policies",
		`[{"component":"C","resourceType":"R","operation":"READ","roles":["R1"],"condition":"subject.serviceAccount EQUALS ''"}]`), emptyLF, nil); ref.stage != policyWriteStageStore || !ref.hasR8Policy || !ref.codes["FORM_NOT_EXECUTABLE"] {
		t.Errorf("derivePolicyWriteRefusal(non-projectable simplified condition) = %+v, want store R8 FORM_NOT_EXECUTABLE", ref)
	}
	if ref := derivePolicyWriteRefusal(makePolExp("import-sets",
		`[{"name":"S","policies":[{"name":"P","rules":[{"effect":"ALLOW","condition":"subject.serviceAccount EQUALS resource.owner"}]}]}]`), emptyLF, nil); ref.stage != policyWriteStageStore || !ref.hasR8Policy || !ref.codes["FORM_NOT_EXECUTABLE"] {
		t.Errorf("derivePolicyWriteRefusal(non-projectable import-sets condition) = %+v, want store R8 FORM_NOT_EXECUTABLE", ref)
	}
	if ref := derivePolicyWriteRefusal(makePolExp("write-domain-policies",
		`[{"component":"C","resourceType":"R","operation":"READ","roles":["R1"],"condition":"subject.isM2M AND ("}]`), emptyLF, nil); ref.stage != policyWriteStageStore || ref.hasR8Policy || !ref.codes["FORM_NOT_EXECUTABLE"] {
		t.Errorf("derivePolicyWriteRefusal(unparseable expression) = %+v, want store {FORM_NOT_EXECUTABLE} with hasR8Policy=false", ref)
	}
	oversizedExpr := "subject.serviceAccount EQUALS '" + strings.Repeat("a", model.MaxExprCharsForSizing) + "'"
	if ref := derivePolicyWriteRefusal(makePolExp("write-domain-policies",
		`[{"component":"C","resourceType":"R","operation":"READ","roles":["R1"],"condition":"`+oversizedExpr+`"}]`), emptyLF, nil); ref.hasR8Policy || ref.codes["FORM_NOT_EXECUTABLE"] {
		t.Errorf("derivePolicyWriteRefusal(oversized >65536-rune expression) = %+v, want no FORM_NOT_EXECUTABLE/hasR8Policy", ref)
	}

	// all 415/400 axes (raw == nil 415 accepted / 400 rejected, raw != nil 415 rejected / malformed 400 accepted,
	// delete-set bad UUID rejected for both 400 and 415 because handleDeletePolicySet returns 404).
	nilBodyExp := ExpectedObservation{
		Op:              "write-domain-pips",
		EffectiveTenant: "t1",
		Step:            ResolvedStep{Spec: StepSpec{Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}}, PrimaryCall: &Call{Body: nil}},
	}
	if !writeHas500To4xxFormatInput(nilBodyExp, http.StatusUnsupportedMediaType) {
		t.Errorf("writeHas500To4xxFormatInput(raw == nil, 415) = false, want true")
	}
	if writeHas500To4xxFormatInput(nilBodyExp, http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(raw == nil, 400) = true, want false")
	}
	if writeHas500To4xxFormatInput(makePIPExp("write-domain-pips", "put", "D1", `[]`), http.StatusUnsupportedMediaType) {
		t.Errorf("writeHas500To4xxFormatInput(raw != nil, 415) = true, want false")
	}
	if !writeHas500To4xxFormatInput(makePIPExp("write-domain-pips", "put", "D1", `[null]`), http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(raw != nil malformed, 400) = false, want true")
	}
	delBadUUID := ExpectedObservation{
		Op:   "delete-set",
		Step: ResolvedStep{Spec: StepSpec{Op: "delete-set", Args: map[string]any{"id": "not-a-uuid"}}},
	}
	if writeHas500To4xxFormatInput(delBadUUID, http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(delete-set bad UUID, 400) = true, want false (handleDeletePolicySet returns 404)")
	}
	if writeHas500To4xxFormatInput(delBadUUID, http.StatusUnsupportedMediaType) {
		t.Errorf("writeHas500To4xxFormatInput(delete-set bad UUID, 415) = true, want false")
	}

	// access.Guard.Authorize validates tenant_id first and returns ["FORMAT_INVALID"],
	// taking precedence over path domain (empty []) and body control chars.
	tenantAndBodyCtrl := ExpectedObservation{
		Op:              "assign-permissions",
		EffectiveTenant: "bad\ttenant",
		Step:            ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(`{"role":"bad\trole","mapping":[]}`)}},
	}
	if codes, ok := writeControlCharRequiredCodes(tenantAndBodyCtrl); !ok || !slices.Equal(codes, []string{"FORMAT_INVALID"}) {
		t.Errorf("writeControlCharRequiredCodes(tenant+body ctrl) = (%v, %v), want ([FORMAT_INVALID], true)", codes, ok)
	}
	tenantAndDomainCtrl := ExpectedObservation{
		Op:              "write-domain-pips",
		EffectiveTenant: "bad\ttenant",
		Step:            ResolvedStep{Spec: StepSpec{Op: "write-domain-pips", Args: map[string]any{"domain": "bad\tdom"}}},
	}
	if codes, ok := writeControlCharRequiredCodes(tenantAndDomainCtrl); !ok || !slices.Equal(codes, []string{"FORMAT_INVALID"}) {
		t.Errorf("writeControlCharRequiredCodes(tenant+domain ctrl) = (%v, %v), want ([FORMAT_INVALID], true)", codes, ok)
	}
	readTenantCtrl := ExpectedObservation{
		Op:              "read-domain-pips",
		EffectiveTenant: "bad\ttenant",
		Step:            ResolvedStep{Spec: StepSpec{Op: "read-domain-pips", Args: map[string]any{"domain": "bad\tdom"}}},
	}
	if codes, ok := readControlCharRequiredCodes(readTenantCtrl); !ok || !slices.Equal(codes, []string{"FORMAT_INVALID"}) {
		t.Errorf("readControlCharRequiredCodes(tenant+domain ctrl) = (%v, %v), want ([FORMAT_INVALID], true)", codes, ok)
	}
	readDomainOnlyCtrl := ExpectedObservation{
		Op:              "read-domain-pips",
		EffectiveTenant: "t1",
		Step:            ResolvedStep{Spec: StepSpec{Op: "read-domain-pips", Args: map[string]any{"domain": "bad\tdom"}}},
	}
	if codes, ok := readControlCharRequiredCodes(readDomainOnlyCtrl); !ok || len(codes) != 0 {
		t.Errorf("readControlCharRequiredCodes(domain-only ctrl) = (%v, %v), want ([], true)", codes, ok)
	}

	// ignored assign-permissions/PIP fields and null collection elements.
	makeAssignExp := func(body string) ExpectedObservation {
		return ExpectedObservation{
			Op:   "assign-permissions",
			Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(body)}},
		}
	}
	if writeHasScalarCoercion(makeAssignExp(`{"role":"R","mapping":[],"permission":42}`)) {
		t.Errorf("writeHasScalarCoercion flagged ignored top-level permission")
	}
	if writeHasBlankRequiredString(makeAssignExp(`{"role":"R","mapping":[],"permission":" "}`)) {
		t.Errorf("writeHasBlankRequiredString flagged ignored top-level permission")
	}
	if writeHas500To4xxFormatInput(makeAssignExp(`{"role":"R","mapping":[],"permissions":[null]}`), 400) {
		t.Errorf("writeHas500To4xxFormatInput flagged ignored top-level permissions")
	}
	if !writeHasScalarCoercion(makeAssignExp(`{"role":"R","mapping":[{"permission":42}]}`)) {
		t.Errorf("writeHasScalarCoercion missed mapping[].permission coercion")
	}
	if !writeHasScalarCoercion(makeAssignExp(`{"role":"R","mapping":[{"permission":"p","pipNames":[null]}]}`)) {
		t.Errorf("writeHasScalarCoercion missed null mapping[].pipNames element")
	}
	if !writeHasBlankRequiredString(makeAssignExp(`{"role":"R","mapping":[{"permission":"p","pipNames":[" "]}]}`)) {
		t.Errorf("writeHasBlankRequiredString missed blank mapping[].pipNames element")
	}
	if pipHasTypeMismatch(map[string]any{"name": "subject.a", "tenantId": json.Number("42")}) {
		t.Errorf("pipHasTypeMismatch flagged dropped tenantId")
	}
	if pipHasTypeMismatch(map[string]any{"name": "subject.permissions", "productMapping": nil}) {
		t.Errorf("pipHasTypeMismatch flagged top-level nullable productMapping: null")
	}
	for _, badMapping := range []map[string]any{
		{"subject.roles": nil},
		{"subject.roles": map[string]any{"R": nil}},
		{"subject.roles": map[string]any{"R": []any{nil}}},
	} {
		if !pipHasTypeMismatch(map[string]any{"name": "subject.permissions", "productMapping": badMapping}) {
			t.Errorf("pipHasTypeMismatch(%v) = false, want true", badMapping)
		}
	}
	if !simplifiedPolicyHasTypeMismatch(map[string]any{"roles": []any{nil}}) {
		t.Errorf("simplifiedPolicyHasTypeMismatch missed null roles element")
	}
	if !simplifiedPolicyHasTypeMismatch(map[string]any{"serviceAccounts": []any{nil}}) {
		t.Errorf("simplifiedPolicyHasTypeMismatch missed null serviceAccounts element")
	}
	if simplifiedPolicyHasTypeMismatch(map[string]any{"roles": nil}) {
		t.Errorf("simplifiedPolicyHasTypeMismatch flagged top-level nullable roles: null")
	}

	// POST populated-domain precedence in R4 duplicate validation.
	postLF := LoadedFile{
		Rel: "post.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{
				{
					Spec:            StepSpec{Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "DA"}},
					ResolvedBinding: "put",
					EffectiveTenant: "t1",
					PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.x","pipType":"HEADER","header":"X-A"}]`)},
					Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
				},
				{
					Spec:            StepSpec{Name: "s2", Op: "write-domain-pips", Args: map[string]any{"domain": "DB"}},
					ResolvedBinding: "put",
					EffectiveTenant: "t1",
					PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.y","pipType":"HEADER","header":"X-B"}]`)},
					Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s2"}},
				},
			},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":201}`), "s2": json.RawMessage(`{"status":201}`)}},
	}
	postPopCross := makePIPExp("write-domain-pips", "post", "DB", `[{"name":"subject.x","pipType":"HEADER","header":"X-A"}]`)
	postPopCross.CaseIndex, postPopCross.StepIndex = 0, 2
	if err := validateDuplicatePIPInput(postPopCross, postLF, nil, []string{"DUPLICATE_ELEMENT"}); err == nil {
		t.Errorf("validateDuplicatePIPInput(POST populated DB cross-domain dup) = nil, want error")
	}
	postEmptyCross := makePIPExp("write-domain-pips", "post", "DC", `[{"name":"subject.x","pipType":"HEADER","header":"X-A"}]`)
	postEmptyCross.CaseIndex, postEmptyCross.StepIndex = 0, 2
	if err := validateDuplicatePIPInput(postEmptyCross, postLF, nil, []string{"DUPLICATE_ELEMENT"}); err != nil {
		t.Errorf("validateDuplicatePIPInput(POST empty DC cross-domain dup) = %v, want nil", err)
	}
	postPopLocal := makePIPExp("write-domain-pips", "post", "DB", `[{"name":"subject.z","pipType":"HEADER","header":"X-Z"},{"name":"subject.z","pipType":"HEADER","header":"X-Z"}]`)
	postPopLocal.CaseIndex, postPopLocal.StepIndex = 0, 2
	if err := validateDuplicatePIPInput(postPopLocal, postLF, nil, []string{"DUPLICATE_ELEMENT"}); err != nil {
		t.Errorf("validateDuplicatePIPInput(POST populated DB request-local dup) = %v, want nil", err)
	}
	putPopCross := makePIPExp("write-domain-pips", "put", "DB", `[{"name":"subject.x","pipType":"HEADER","header":"X-A"}]`)
	putPopCross.CaseIndex, putPopCross.StepIndex = 0, 2
	if err := validateDuplicatePIPInput(putPopCross, postLF, nil, []string{"DUPLICATE_ELEMENT"}); err != nil {
		t.Errorf("validateDuplicatePIPInput(PUT populated DB cross-domain dup) = %v, want nil", err)
	}

	// import-pips MAPPING upsert without productMapping inherits productRefs
	// in both candidate-state (2-step) and committed-state (3-step) simulation.
	inheritBaseLF := LoadedFile{
		Rel: "inh.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{
				{
					Spec:            StepSpec{Name: "s1", Op: "import-pips"},
					ResolvedBinding: "post",
					EffectiveTenant: "t1",
					PrimaryCall: &Call{Body: json.RawMessage(`[
						{"name":"subject.hdr","pipType":"HEADER","header":"X-H","domain":"D1"},
						{"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.hdr":{"v":["p"]}}}
					]`)},
					Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
				},
				{
					Spec:            StepSpec{Name: "s2", Op: "import-pips"},
					ResolvedBinding: "post",
					EffectiveTenant: "t1",
					PrimaryCall: &Call{Body: json.RawMessage(`[
						{"name":"subject.permissions","pipType":"MAPPING","customMapping":{"subject.roles":{"R":["c"]}}}
					]`)},
					Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "s2"}},
				},
			},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":200}`), "s2": json.RawMessage(`{"status":200}`)}},
	}
	// 2-step: step 2 re-imports subject.permissions without productMapping AND re-types subject.hdr to GENERAL.
	twoStep := makePIPExp("import-pips", "post", "", `[
		{"name":"subject.hdr","pipType":"GENERAL","url":"https://example.com/g","domain":"D1"},
		{"name":"subject.permissions","pipType":"MAPPING","customMapping":{"subject.roles":{"R":["c"]}}}
	]`)
	twoStep.CaseIndex, twoStep.StepIndex = 0, 1
	if ref := derivePIPWriteRefusal(twoStep, inheritBaseLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["FORMAT_INVALID"] {
		t.Errorf("derivePIPWriteRefusal(2-step import-pips candidate inheritance + retype) = %+v, want store R20 FORMAT_INVALID", ref)
	}
	// 3-step: after committed step 2 omitted productMapping, step 3 deletes subject.hdr via PUT D1 [].
	threeStep := makePIPExp("write-domain-pips", "put", "D1", `[]`)
	threeStep.CaseIndex, threeStep.StepIndex = 0, 2
	if ref := derivePIPWriteRefusal(threeStep, inheritBaseLF, nil); ref.stage != pipWriteStageStore || !ref.hasR20 || !ref.codes["PIP_NOT_DECLARED"] {
		t.Errorf("derivePIPWriteRefusal(3-step committed inheritance + delete) = %+v, want store R20 PIP_NOT_DECLARED", ref)
	}
	// Control: step 2 explicitly sends productMapping: {} -> clears productRefs, so deleting subject.hdr yields ok.
	overwriteLF := inheritBaseLF
	overwriteLF.Cases = []SelectedCase{{
		Spec: CaseSpec{ID: "c1"},
		Steps: []ResolvedStep{
			inheritBaseLF.Cases[0].Steps[0],
			{
				Spec:            StepSpec{Name: "s2", Op: "import-pips"},
				ResolvedBinding: "post",
				EffectiveTenant: "t1",
				PrimaryCall: &Call{Body: json.RawMessage(`[
					{"name":"subject.permissions","pipType":"MAPPING","productMapping":{},"customMapping":{"subject.roles":{"R":["c"]}}}
				]`)},
				Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "s2"}},
			},
		},
	}}
	if ref := derivePIPWriteRefusal(threeStep, overwriteLF, nil); ref.stage != pipWriteStageOK {
		t.Errorf("derivePIPWriteRefusal(explicit empty productMapping overwrote refs) = %+v, want ok", ref)
	}
	// Control: write-domain-pips PUT does NOT inherit prior productMapping.
	putReplaceNoInherit := makePIPExp("write-domain-pips", "put", "D1", `[
		{"name":"subject.permissions","pipType":"MAPPING","customMapping":{"subject.roles":{"R":["c"]}}}
	]`)
	putReplaceNoInherit.CaseIndex, putReplaceNoInherit.StepIndex = 0, 1
	putLF := LoadedFile{
		Rel: "put-no-inh.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{{
				Spec:            StepSpec{Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}},
				ResolvedBinding: "put",
				EffectiveTenant: "t1",
				PrimaryCall: &Call{Body: json.RawMessage(`[
					{"name":"subject.hdr","pipType":"HEADER","header":"X-H"},
					{"name":"subject.permissions","pipType":"MAPPING","productMapping":{"subject.hdr":{"v":["p"]}}}
				]`)},
				Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
			}},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":201}`)}},
	}
	if ref := derivePIPWriteRefusal(putReplaceNoInherit, putLF, nil); ref.stage != pipWriteStageOK {
		t.Errorf("derivePIPWriteRefusal(write-domain-pips PUT replacing MAPPING without productMapping) = %+v, want ok", ref)
	}

	// R8 structural checks vs unreadable (ELEMENT_UNREADABLE) declarations.
	for _, tc := range []struct {
		name     string
		body     string
		wantCode string // "" means ok
		wantR8   bool
	}{
		{"invalid PIP identifier name", `[{"name":"subject.bad-name","pipType":"HEADER","header":"X-H"}]`, "FORMAT_INVALID", true},
		{"non-subject PIP name", `[{"name":"other.attr","pipType":"HEADER","header":"X-H"}]`, "ELEMENT_UNREADABLE", false},
		{"unknown pipType CUSTOM", `[{"name":"subject.c","pipType":"CUSTOM"}]`, "ELEMENT_UNREADABLE", false},
		{"PERMISSION_SCOPE missing url", `[{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE"}]`, "FORMAT_INVALID", true},
		{"PERMISSION_SCOPE with url", `[{"name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"https://example.com/s"}]`, "", false},
		{"MAPPING wrong name", `[{"name":"subject.other","pipType":"MAPPING"}]`, "FORMAT_INVALID", true},
		{"MAPPING valid suffixed name", `[{"name":"subject.permissions.billing","pipType":"MAPPING"}]`, "", false},
		{"HEADER using reserved subject.permissions", `[{"name":"subject.permissions","pipType":"HEADER","header":"X-H"}]`, "FORMAT_INVALID", true},
		{"GENERAL using reserved subject.permissionScope", `[{"name":"subject.permissionScope","pipType":"GENERAL","url":"https://example.com/g"}]`, "FORMAT_INVALID", true},
		{"GENERAL URL-backed invalid httpMethod", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g","httpMethod":"DELETE"}]`, "FORMAT_INVALID", true},
		{"GENERAL URL-backed valid httpMethod", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g","httpMethod":"POST"}]`, "", false},
	} {
		ref := derivePIPWriteRefusal(makePIPExp("write-domain-pips", "put", "D1", tc.body), emptyLF, nil)
		if tc.wantCode == "" {
			if ref.stage != pipWriteStageOK {
				t.Errorf("derivePIPWriteRefusal(%s) = %+v, want ok", tc.name, ref)
			}
			continue
		}
		if ref.stage != pipWriteStageStore || ref.hasR8 != tc.wantR8 || !ref.codes[tc.wantCode] || len(ref.codes) != 1 {
			t.Errorf("derivePIPWriteRefusal(%s) = (stage=%s hasR8=%v codes=%v), want store hasR8=%v {%s}", tc.name, ref.stage, ref.hasR8, ref.codes, tc.wantR8, tc.wantCode)
		}
	}

	// R20 URL port/placeholder/percent-escape rules and requestAttributes resource/key rules.
	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{"URL port out of range", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com:99999/a"}]`, true},
		{"URL empty port", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com:/a"}]`, true},
		{"URL empty placeholder", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/${}"}]`, true},
		{"URL unterminated placeholder", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/${unclosed"}]`, true},
		{"URL bad percent escape", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a%ZZ"}]`, true},
		{"URL valid port and placeholders", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com:8443/p/${subject.id}?k=${resource.items[0].id}"}]`, false},
		{"requestAttributes invalid resource attr", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a","requestAttributes":{"k":"${resource.bad-attr}"}}]`, true},
		{"requestAttributes empty placeholder in key", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a","requestAttributes":{"${}":"v"}}]`, true},
		{"requestAttributes empty placeholder in value allowed by validate/pip", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a","requestAttributes":{"k":"${}"}}]`, false},
		{"requestAttributes valid indexed resource attr", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/a","requestAttributes":{"k":"${resource.items[0].id}"}}]`, false},
	} {
		ref := derivePIPWriteRefusal(makePIPExp("write-domain-pips", "put", "D1", tc.body), emptyLF, nil)
		got := ref.stage == pipWriteStageStore && ref.hasR20 && ref.codes["FORMAT_INVALID"]
		if got != tc.want {
			t.Errorf("derivePIPWriteRefusal(%s) R20 FORMAT_INVALID = %v (ref=%+v), want %v", tc.name, got, ref, tc.want)
		}
	}
}

func TestValidateAllowlist_CausalScopeAndStagePrecedence(t *testing.T) {
	emptyLF := LoadedFile{Rel: "synth.json"}
	makePIPExp := func(op, binding, domain, body string) ExpectedObservation {
		return ExpectedObservation{
			Op:              op,
			Binding:         binding,
			EffectiveTenant: "t1",
			Step: ResolvedStep{
				Spec:        StepSpec{Op: op, Args: map[string]any{"domain": domain}},
				PrimaryCall: &Call{Body: json.RawMessage(body)},
			},
		}
	}

	// V3PolicySet, V3PIP, hash, and lastModificationTimestamp validation before filtering.
	const meta = `"hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","lastModificationTimestamp":"2026-01-01T00:00:00.000000"`
	for _, tc := range []struct {
		name    string
		op      string
		body    string
		wantErr bool
	}{
		{"policySets missing hash", "read-config-sets", `{"lastModificationTimestamp":"2026-01-01T00:00:00.000000","policySets":[]}`, true},
		{"policySets non-hex hash", "read-config-sets", `{"hash":"not-a-hash","lastModificationTimestamp":"2026-01-01T00:00:00.000000","policySets":[]}`, true},
		{"policySets missing timestamp", "read-config-sets", `{"hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","policySets":[]}`, true},
		{"policySets bad timestamp", "read-config-sets", `{"hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","lastModificationTimestamp":"not-a-timestamp","policySets":[]}`, true},
		{"policySets empty object", "read-config-sets", `{` + meta + `,"policySets":[{}]}`, true},
		{"policySets nested empty object", "read-config-sets", `{` + meta + `,"policySets":[{"policySetId":"id1","name":"S","type":"SIMPLIFIED","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","policySets":[{}]}]}`, true},
		{"policySets missing name", "read-config-sets", `{` + meta + `,"policySets":[{"policySetId":"id1","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","policySets":[]}]}`, true},
		{"policySets policy missing name", "read-config-sets", `{` + meta + `,"policySets":[{"policySetId":"id1","name":"","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","policySets":[],"policies":[{"policyId":"p1","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1"}]}]}`, true},
		{"policySets non-string name", "read-config-sets", `{` + meta + `,"policySets":[{"policySetId":"id1","name":42,"type":"SIMPLIFIED","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","policySets":[]}]}`, true},
		{"policySets null policies", "read-config-sets", `{` + meta + `,"policySets":[{"policySetId":"id1","name":"S","type":"SIMPLIFIED","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","policySets":[],"policies":null}]}`, true},
		{"policySets malformed policy element", "read-config-sets", `{` + meta + `,"policySets":[{"policySetId":"id1","name":"S","type":"SIMPLIFIED","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","policySets":[],"policies":[{}]}]}`, true},
		{"policySets malformed rule element", "read-config-sets", `{` + meta + `,"policySets":[{"policySetId":"id1","name":"S","type":"SIMPLIFIED","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","policySets":[],"policies":[{"policyId":"p1","name":"P","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","rules":[{}]}]}]}`, true},
		{"policySets valid empty name", "read-config-sets", `{` + meta + `,"policySets":[{"policySetId":"id1","name":"","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","policySets":[],"policies":[{"policyId":"p1","name":"","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","rules":[{"ruleId":"r1","ruleType":"REGULAR","effect":"ALLOW","tenantId":"t1"}]}]}]}`, false},
		{"policySets valid with name", "read-config-sets", `{` + meta + `,"policySets":[{"policySetId":"id1","name":"S","type":"SIMPLIFIED","status":"ACTIVE","combiningAlgorithm":"DENY_OVERRIDES","tenantId":"t1","domain":"D1","policySets":[]}]}`, false},
		{"pips missing hash", "read-config-pips", `{"lastModificationTimestamp":"2026-01-01T00:00:00.000000","pips":[]}`, true},
		{"pips empty object", "read-config-pips", `{` + meta + `,"pips":[{}]}`, true},
		{"pips non-string tenantId", "read-config-pips", `{` + meta + `,"pips":[{"name":"subject.a","tenantId":123}]}`, true},
		{"pips valid", "read-config-pips", `{` + meta + `,"pips":[{"name":"subject.a","tenantId":"t1","domain":"D1","pipType":"HEADER"}]}`, false},
	} {
		err := validateReadResponseEnvelope(tc.op, 200, []byte(tc.body))
		if (err != nil) != tc.wantErr {
			t.Errorf("validateReadResponseEnvelope(%s) err = %v, wantErr=%v", tc.name, err, tc.wantErr)
		}
	}

	// operation-specific CausalReadScope preserves same-domain DEFAULT and INACTIVE
	// policy sets on write-domain-policies, and preserves sibling policy sets in the same
	// domain when import-sets specifies policySetId.
	wantSets := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"policySets": []any{
				map[string]any{"policySetId": "aaaa", "type": "SIMPLIFIED", "status": "ACTIVE", "domain": "D1", "tenantId": "t1"},
				map[string]any{"policySetId": "bbbb", "type": "DEFAULT", "status": "ACTIVE", "domain": "D1", "tenantId": "t1"},
				map[string]any{"policySetId": "cccc", "type": "SIMPLIFIED", "status": "INACTIVE", "domain": "D1", "tenantId": "t1"},
			},
		},
	}
	gotOnlyActiveSimpDropped := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"policySets": []any{
				map[string]any{"policySetId": "bbbb", "type": "DEFAULT", "status": "ACTIVE", "domain": "D1", "tenantId": "t1"},
				map[string]any{"policySetId": "cccc", "type": "SIMPLIFIED", "status": "INACTIVE", "domain": "D1", "tenantId": "t1"},
			},
		},
	}
	gotDefaultAlsoDropped := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"policySets": []any{
				map[string]any{"policySetId": "cccc", "type": "SIMPLIFIED", "status": "INACTIVE", "domain": "D1", "tenantId": "t1"},
			},
		},
	}
	gotInactiveAlsoDropped := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"policySets": []any{
				map[string]any{"policySetId": "bbbb", "type": "DEFAULT", "status": "ACTIVE", "domain": "D1", "tenantId": "t1"},
			},
		},
	}
	newScope := func() CausalReadScope {
		return CausalReadScope{
			WholeTenants:                  make(map[string]bool),
			IDLessWholeTenants:            make(map[string]bool),
			TenantPIPDomains:              make(map[TenantDomainKey]bool),
			TenantSimplifiedPolicyDomains: make(map[TenantDomainKey]bool),
			TenantPolicySetDomains:        make(map[TenantDomainKey]bool),
			TenantPIPNames:                make(map[TenantElementKey]bool),
			TenantPolicySetIDs:            make(map[TenantElementKey]bool),
			ProtectedPolicySetIDs:         make(map[TenantElementKey]bool),
			MappingTenants:                make(map[string]bool),
		}
	}
	putPolScope := newScope()
	addCauseToScope(&putPolScope, ExpectedObservation{
		Op: "write-domain-policies", EffectiveTenant: "t1",
		Step: ResolvedStep{Spec: StepSpec{Args: map[string]any{"domain": "D1"}}},
	}, emptyLF, nil)
	if err := VerifyOutsideScopePreserved(wantSets, gotOnlyActiveSimpDropped, putPolScope); err != nil {
		t.Errorf("write-domain-policies scope dropping ACTIVE SIMPLIFIED = %v, want nil", err)
	}
	if err := VerifyOutsideScopePreserved(wantSets, gotDefaultAlsoDropped, putPolScope); err == nil {
		t.Errorf("write-domain-policies scope dropping same-domain DEFAULT = nil, want error")
	}
	if err := VerifyOutsideScopePreserved(wantSets, gotInactiveAlsoDropped, putPolScope); err == nil {
		t.Errorf("write-domain-policies scope dropping same-domain INACTIVE SIMPLIFIED = nil, want error")
	}

	importIDScope := newScope()
	addCauseToScope(&importIDScope, ExpectedObservation{
		Op: "import-sets", EffectiveTenant: "t1",
		Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(`[{"policySetId":"AAAA","domain":"D1"}]`)}},
	}, emptyLF, nil)
	if len(importIDScope.TenantPolicySetDomains) != 0 || !importIDScope.TenantPolicySetIDs[TenantElementKey{Tenant: "t1", Element: "aaaa"}] {
		t.Errorf("import-sets with ID scope = %+v, want TenantPolicySetIDs={t1/aaaa} and empty TenantPolicySetDomains", importIDScope)
	}
	if err := VerifyOutsideScopePreserved(wantSets, gotOnlyActiveSimpDropped, importIDScope); err != nil {
		t.Errorf("import-sets ID scope dropping matching set AAAA = %v, want nil", err)
	}
	if err := VerifyOutsideScopePreserved(wantSets, gotDefaultAlsoDropped, importIDScope); err == nil {
		t.Errorf("import-sets ID scope dropping sibling set BBBB in same domain = nil, want error")
	}

	importNoIDScope := newScope()
	addCauseToScope(&importNoIDScope, ExpectedObservation{
		Op: "import-sets", EffectiveTenant: "t1",
		Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(`[{"name":"S","domain":"D1"}]`)}},
	}, emptyLF, nil)
	if !importNoIDScope.TenantPolicySetDomains[TenantDomainKey{Tenant: "t1", Domain: "D1"}] || importNoIDScope.WholeTenants["t1"] {
		t.Errorf("import-sets ID-less with domain = %+v, want TenantPolicySetDomains[t1/D1] only", importNoIDScope)
	}
	importNoIDNoDomScope := newScope()
	addCauseToScope(&importNoIDNoDomScope, ExpectedObservation{
		Op: "import-sets", EffectiveTenant: "t1",
		Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(`[{"name":"S"}]`)}},
	}, emptyLF, nil)
	if !importNoIDNoDomScope.IDLessWholeTenants["t1"] {
		t.Errorf("import-sets ID-less without domain = %+v, want IDLessWholeTenants[t1]", importNoIDNoDomScope)
	}

	// decode-stage duplicate exclusion for failed records, null record alongside valid dups,
	// and pre-decode bad path-domain guard.
	badSecondDup := makePIPExp("write-domain-pips", "put", "D1", `[
		{"name":"subject.x","pipType":"TOKEN","claim":"x"},
		{"name":"subject.x","pipType":"TOKEN","claim":5}
	]`)
	if err := validateDuplicatePIPInput(badSecondDup, emptyLF, nil, []string{"DUPLICATE_ELEMENT", "FORMAT_INVALID"}); err == nil {
		t.Errorf("validateDuplicatePIPInput(second dup failed decode) = nil, want error (only FORMAT_INVALID produced)")
	}
	validDupsPlusNull := makePIPExp("write-domain-pips", "put", "D1", `[
		{"name":"subject.x","pipType":"TOKEN","claim":"x"},
		{"name":"subject.x","pipType":"TOKEN","claim":"x"},
		null
	]`)
	if err := validateDuplicatePIPInput(validDupsPlusNull, emptyLF, nil, []string{"DUPLICATE_ELEMENT"}); err == nil {
		t.Errorf("validateDuplicatePIPInput(valid dups + null, missing FORMAT_INVALID) = nil, want error")
	}
	if err := validateDuplicatePIPInput(validDupsPlusNull, emptyLF, nil, []string{"DUPLICATE_ELEMENT", "FORMAT_INVALID"}); err != nil {
		t.Errorf("validateDuplicatePIPInput(valid dups + null, exact pair) = %v, want nil", err)
	}
	badDomainDup := makePIPExp("write-domain-pips", "put", "bad\tdom", `[
		{"name":"subject.x","pipType":"TOKEN","claim":"x"},
		{"name":"subject.x","pipType":"TOKEN","claim":"x"}
	]`)
	if err := validateDuplicatePIPInput(badDomainDup, emptyLF, nil, []string{"DUPLICATE_ELEMENT"}); err == nil {
		t.Errorf("validateDuplicatePIPInput(bad path domain) = nil, want error (pre-decode stops first)")
	}

	// PUT domain A with colliding name from domain B while removing subject.h
	// rechecks domain B's retained GENERAL subject.g and requires [DUPLICATE_ELEMENT, PIP_NOT_DECLARED].
	f34LF := LoadedFile{
		Rel: "f34.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{
				{
					Spec:            StepSpec{Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "A"}},
					ResolvedBinding: "put",
					EffectiveTenant: "t1",
					PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.h","pipType":"HEADER","header":"X-H"}]`)},
					Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
				},
				{
					Spec:            StepSpec{Name: "s2", Op: "write-domain-pips", Args: map[string]any{"domain": "B"}},
					ResolvedBinding: "put",
					EffectiveTenant: "t1",
					PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g","requestAttributes":{"k":"${subject.h}"}}]`)},
					Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s2"}},
				},
			},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":201}`), "s2": json.RawMessage(`{"status":201}`)}},
	}
	f34PutA := makePIPExp("write-domain-pips", "put", "A", `[{"name":"subject.g","pipType":"TOKEN","claim":"sub"}]`)
	f34PutA.CaseIndex, f34PutA.StepIndex = 0, 2
	if err := validateDuplicatePIPInput(f34PutA, f34LF, nil, []string{"DUPLICATE_ELEMENT"}); err == nil {
		t.Errorf("validateDuplicatePIPInput(colliding PUT omitting PIP_NOT_DECLARED) = nil, want error")
	}
	if err := validateDuplicatePIPInput(f34PutA, f34LF, nil, []string{"DUPLICATE_ELEMENT", "PIP_NOT_DECLARED"}); err != nil {
		t.Errorf("validateDuplicatePIPInput(colliding PUT exact pair) = %v, want nil", err)
	}

	// accepted assign-permissions {"role":"R","mapping":[]} on empty tenant creates
	// domainless subject.permissions MAPPING in simulated committed state.
	f35LF := LoadedFile{
		Rel: "f35.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{{
				Spec:            StepSpec{Name: "s1", Op: "assign-permissions"},
				ResolvedBinding: "post",
				EffectiveTenant: "t1",
				PrimaryCall:     &Call{Body: json.RawMessage(`{"role":"R","mapping":[]}`)},
				Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
			}},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":200}`)}},
	}
	f35Collide := makePIPExp("write-domain-pips", "put", "D1", `[{"name":"subject.permissions","pipType":"MAPPING"}]`)
	f35Collide.CaseIndex, f35Collide.StepIndex = 0, 1
	if err := validateDuplicatePIPInput(f35Collide, f35LF, nil, []string{"DUPLICATE_ELEMENT"}); err != nil {
		t.Errorf("validateDuplicatePIPInput(domain PUT colliding with assign-created domainless subject.permissions) = %v, want nil", err)
	}
	f35RefPerms := makePIPExp("write-domain-pips", "put", "D1", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g","requestAttributes":{"k":"${subject.permissions}"}}]`)
	f35RefPerms.CaseIndex, f35RefPerms.StepIndex = 0, 1
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r20_pip_semantic", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, f35RefPerms, f35LF, nil); err != nil {
		t.Errorf("validateInputCause(r20_pip_semantic ref to assign-created MAPPING) = %v, want nil", err)
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r20_pip_semantic", GotErrorCodes: ExplicitCodes("PIP_NOT_DECLARED"),
	}, f35RefPerms, f35LF, nil); err == nil {
		t.Errorf("validateInputCause(wrong PIP_NOT_DECLARED for assign-created MAPPING) = nil, want error")
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, f35RefPerms, f35LF, nil); err == nil {
		t.Errorf("validateInputCause(pure R20 ref misfiled as r8_pip_structural) = nil, want error")
	}

	// policy-set pure PIP_NOT_DECLARED (including MAPPING excluded from declaredPIPs)
	// must be rejected under r8_pip_structural.
	f36PolicyMissingPIP := ExpectedObservation{
		Op: "write-domain-policies", EffectiveTenant: "t1", CaseIndex: 0, StepIndex: 1,
		Step: ResolvedStep{
			Spec:        StepSpec{Op: "write-domain-policies", Args: map[string]any{"domain": "D1"}},
			PrimaryCall: &Call{Body: json.RawMessage(`[{"component":"C","resourceType":"R","operation":"READ","roles":["R1"],"condition":"subject.undeclared EQUALS 'x'"}]`)},
		},
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("PIP_NOT_DECLARED"),
	}, f36PolicyMissingPIP, f35LF, nil); err == nil {
		t.Errorf("validateInputCause(pure PIP_NOT_DECLARED policy misfiled as r8_pip_structural) = nil, want error")
	}

	// GENERAL with bad url + unsupported query extension produces both FORMAT_INVALID (R20)
	// and FORM_NOT_EXECUTABLE (unsupported extension, pipDiagOther): accepted under r20_pip_semantic with
	// exact pair, rejected with single code, and rejected under r8_pip_structural (no R8 structural violation).
	f37ExtAndURL := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.g","pipType":"GENERAL","url":"ftp://bad","query":{"a":"1"}}]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r20_pip_semantic", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, f37ExtAndURL, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(omitting FORM_NOT_EXECUTABLE) = nil, want error")
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r20_pip_semantic", GotErrorCodes: ExplicitCodes("FORMAT_INVALID", "FORM_NOT_EXECUTABLE"),
	}, f37ExtAndURL, emptyLF, nil); err != nil {
		t.Errorf("validateInputCause(r20_pip_semantic exact pair) = %v, want nil", err)
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("FORMAT_INVALID", "FORM_NOT_EXECUTABLE"),
	}, f37ExtAndURL, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(url+query without R8 structural cause under r8_pip_structural) = nil, want error")
	}

	// blank forwarded header names and trailing commas in R20 headers validation.
	f38BlankHdrAndRef := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g","headers":"X-Ok, ,X-Two","requestAttributes":{"k":"${subject.missing}"}}]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r20_pip_semantic", GotErrorCodes: ExplicitCodes("PIP_NOT_DECLARED"),
	}, f38BlankHdrAndRef, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(blank header + missing ref omitting FORMAT_INVALID) = nil, want error")
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r20_pip_semantic", GotErrorCodes: ExplicitCodes("FORMAT_INVALID", "PIP_NOT_DECLARED"),
	}, f38BlankHdrAndRef, emptyLF, nil); err != nil {
		t.Errorf("validateInputCause(blank header + missing ref exact pair) = %v, want nil", err)
	}
	// Trailing comma alone is stripped by validatePIPHeaders (matching Java String.split(",")),
	// whereas trailing space after comma ("X-Ok, ") or leading comma (",X-Ok") is a blank header name.
	f38TrailingComma := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g","headers":"X-Ok,"}]`)
	if ref := derivePIPWriteRefusal(f38TrailingComma, emptyLF, nil); ref.stage != pipWriteStageOK {
		t.Errorf("derivePIPWriteRefusal(trailing comma stripped by validatePIPHeaders) = %+v, want ok", ref)
	}
	f38TrailingBlank := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g","headers":"X-Ok, "}]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r20_pip_semantic", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, f38TrailingBlank, emptyLF, nil); err != nil {
		t.Errorf("validateInputCause(trailing blank after comma under r20_pip_semantic) = %v, want nil", err)
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, f38TrailingBlank, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(trailing blank misfiled as r8_pip_structural) = nil, want error")
	}

	// import-sets absent name and space-padded UUID are valid under model.ReadPolicySets
	// and MUST NOT authorize r7_http_500_to_4xx 500->400, whereas invalid UUID or null element does.
	makeImportSetsExp := func(body string) ExpectedObservation {
		return ExpectedObservation{
			Op:              "import-sets",
			EffectiveTenant: "t1",
			Step:            ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(body)}},
		}
	}
	if writeHas500To4xxFormatInput(makeImportSetsExp(`[{"policySetId":"11111111-1111-4111-8111-111111111111"}]`), http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(import-sets absent name) = true, want false")
	}
	if writeHas500To4xxFormatInput(makeImportSetsExp(`[{"policySetId":" 11111111-1111-4111-8111-111111111111 ","name":"S"}]`), http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(import-sets space-padded UUID) = true, want false")
	}
	if !writeHas500To4xxFormatInput(makeImportSetsExp(`[{"policySetId":"not-a-uuid","name":"S"}]`), http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(import-sets invalid UUID) = false, want true")
	}
	if !writeHas500To4xxFormatInput(makeImportSetsExp(`[null]`), http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(import-sets null element) = false, want true")
	}

	// removal-only PUT control: removing one PIP while keeping another unchanged invalid PIP
	// skips validate.PIPs (mirroring store.putPIPs RemovalOnlyPIPs).
	f34RemLF := LoadedFile{
		Rel: "f34-rem.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{{
				Spec:            StepSpec{Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "A"}},
				ResolvedBinding: "put",
				EffectiveTenant: "t1",
				PrimaryCall: &Call{Body: json.RawMessage(`[
					{"name":"subject.bad","pipType":"GENERAL","url":"ftp://bad"},
					{"name":"subject.keep","pipType":"HEADER","header":"X-K"}
				]`)},
				Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
			}},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":201}`)}},
	}
	f34RemPut := makePIPExp("write-domain-pips", "put", "A", `[{"name":"subject.bad","pipType":"GENERAL","url":"ftp://bad"}]`)
	f34RemPut.CaseIndex, f34RemPut.StepIndex = 0, 1
	if ref := derivePIPWriteRefusal(f34RemPut, f34RemLF, nil); ref.stage != pipWriteStageOK {
		t.Errorf("derivePIPWriteRefusal(removal-only PUT keeping unchanged PIP) = %+v, want ok", ref)
	}

	// domain-scoped MAPPING preservation: assign-permissions updating a domain-scoped
	// MAPPING PIP preserves its domain in simulateCommittedTenantPIPs, and declaredPIPs
	// excludes MAPPING PIPs for policy-set validation.
	f35DomLF := LoadedFile{
		Rel: "f35-dom.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{
				{
					Spec:            StepSpec{Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}},
					ResolvedBinding: "put",
					EffectiveTenant: "t1",
					PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.permissions.extra","pipType":"MAPPING","productMapping":{"subject.roles":{"R1":["p1"]}}}]`)},
					Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
				},
				{
					Spec:            StepSpec{Name: "s2", Op: "assign-permissions"},
					ResolvedBinding: "post",
					EffectiveTenant: "t1",
					PrimaryCall:     &Call{Body: json.RawMessage(`{"role":"R1","level":"product","mapping":[{"permission":"p2","pipNames":["subject.permissions.extra"]}]}`)},
					Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s2"}},
				},
			},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":201}`), "s2": json.RawMessage(`{"status":200}`)}},
	}
	f35DomTarget := makePIPExp("write-domain-pips", "put", "D2", `[]`)
	f35DomTarget.CaseIndex, f35DomTarget.StepIndex = 0, 2
	simDom := simulateCommittedTenantPIPs(f35DomLF, f35DomTarget, nil)
	if info, ok := simDom["subject.permissions.extra"]; !ok || !info.hasDomain || info.domain != "D1" {
		t.Errorf("simulateCommittedTenantPIPs(assign-permissions on domain-scoped MAPPING) = (%+v, %v), want hasDomain=true domain=D1", info, ok)
	}
	f36RefMappingPol := ExpectedObservation{
		Op: "write-domain-policies", EffectiveTenant: "t1", CaseIndex: 0, StepIndex: 2,
		Step: ResolvedStep{
			Spec:        StepSpec{Op: "write-domain-policies", Args: map[string]any{"domain": "D1"}},
			PrimaryCall: &Call{Body: json.RawMessage(`[{"component":"C","resourceType":"R","operation":"READ","roles":["R1"],"condition":"subject.permissions.extra EQUALS 'x'"}]`)},
		},
	}
	if ref := derivePolicyWriteRefusal(f36RefMappingPol, f35DomLF, nil); ref.stage != policyWriteStageStore || !ref.codes["PIP_NOT_DECLARED"] || ref.hasR8Policy {
		t.Errorf("derivePolicyWriteRefusal(policy referencing MAPPING PIP) = %+v, want store PIP_NOT_DECLARED with hasR8Policy=false", ref)
	}
}

func TestValidateAllowlist_MalformedBodyAndScopedPreservation(t *testing.T) {
	emptyLF := LoadedFile{Rel: "synth.json"}
	makePIPExp := func(op, binding, domain, body string) ExpectedObservation {
		return ExpectedObservation{
			Op:              op,
			Binding:         binding,
			EffectiveTenant: "t1",
			Step: ResolvedStep{
				Spec:        StepSpec{Op: op, Args: map[string]any{"domain": domain}},
				PrimaryCall: &Call{Body: json.RawMessage(body)},
			},
		}
	}

	// ordinary malformed non-M2M syntax must be rejected under r8_pip_structural.
	badSyntaxPol := ExpectedObservation{
		Op: "import-sets", EffectiveTenant: "t1",
		Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(`[{"name":"S","policies":[{"name":"P","rules":[{"effect":"ALLOW","condition":"resource.x EQUALS 'a' AND ("}]}]}]`)}},
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("FORM_NOT_EXECUTABLE"),
	}, badSyntaxPol, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(ordinary syntax error under r8_pip_structural) = nil, want error")
	}

	// standalone CUSTOM / unsupported query rejected under r8_pip_structural;
	// blank claim + CUSTOM requires exact [ELEMENT_UNREADABLE, FORMAT_INVALID];
	// httpMethod "GET in productMapping" classified as R8 (not R20).
	customOnly := makePIPExp("write-domain-pips", "put", "D1", `[{"name":"subject.c","pipType":"CUSTOM"}]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("ELEMENT_UNREADABLE"),
	}, customOnly, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(standalone CUSTOM under r8_pip_structural) = nil, want error")
	}
	queryOnly := makePIPExp("write-domain-pips", "put", "D1", `[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g","query":{"a":"1"}}]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("FORM_NOT_EXECUTABLE"),
	}, queryOnly, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(standalone query extension under r8_pip_structural) = nil, want error")
	}
	r8PlusCustom := makePIPExp("write-domain-pips", "put", "D1", `[
		{"name":"subject.t","pipType":"TOKEN","claim":" "},
		{"name":"subject.c","pipType":"CUSTOM"}
	]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("ELEMENT_UNREADABLE", "FORMAT_INVALID"),
	}, r8PlusCustom, emptyLF, nil); err != nil {
		t.Errorf("validateInputCause(blank claim + CUSTOM exact pair) = %v, want nil", err)
	}
	echoedMethod := makePIPExp("write-domain-pips", "put", "D1",
		`[{"name":"subject.g","pipType":"GENERAL","url":"https://example.com/g","httpMethod":"GET in productMapping"}]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, echoedMethod, emptyLF, nil); err != nil {
		t.Errorf("validateInputCause(httpMethod with echoed substring under r8_pip_structural) = %v, want nil", err)
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r20_pip_semantic", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, echoedMethod, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(httpMethod with echoed substring misfiled as r20_pip_semantic) = nil, want error")
	}

	// pure R18 CheckStorable refusal (NUL or >64-digit number in unknown member)
	// must NOT authorize non-widening r7_http_500_to_4xx 500->400.
	makeAssign := func(body string) ExpectedObservation {
		return ExpectedObservation{
			Op: "assign-permissions", EffectiveTenant: "t1",
			Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(body)}},
		}
	}
	if writeHas500To4xxFormatInput(makeAssign(`{"role":"R","mapping":[],"unused":"\u0000"}`), http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(NUL in unknown member) = true, want false")
	}
	if writeHas500To4xxFormatInput(makeAssign(`{"role":"R","mapping":[],"unused":`+strings.Repeat("9", 70)+`}`), http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(70-digit number in unknown member) = true, want false")
	}
	if !writeHas500To4xxFormatInput(makeAssign(`{`), http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(malformed JSON syntax) = false, want true")
	}
	if !writeHas500To4xxFormatInput(makeAssign(`{"role":"R"}`), http.StatusBadRequest) {
		t.Errorf("writeHas500To4xxFormatInput(missing mapping) = false, want true")
	}

	// scoped read envelope validation (read-domain-pips and read-permissions) rejects null/{}/malformed elements before marker filtering.
	for _, tc := range []struct {
		name    string
		op      string
		body    string
		wantErr bool
	}{
		{"read-domain-pips null element", "read-domain-pips", `[null]`, true},
		{"read-domain-pips empty object", "read-domain-pips", `[{}]`, true},
		{"read-domain-pips valid plus null", "read-domain-pips", `[{"name":"subject.a"},null]`, true},
		{"read-domain-pips valid", "read-domain-pips", `[{"name":"subject.a","pipType":"HEADER","domain":"D1"}]`, false},
		{"read-permissions null element", "read-permissions", `{"level":"product","permissions":[null]}`, true},
		{"read-permissions empty object", "read-permissions", `{"level":"product","permissions":[{}]}`, true},
		{"read-permissions invalid level", "read-permissions", `{"level":"invalid","permissions":[]}`, true},
		{"read-permissions null pipNames", "read-permissions", `{"level":"product","permissions":[{"permission":"p1","pipNames":null}]}`, true},
		{"read-permissions valid", "read-permissions", `{"level":"custom","permissions":[{"permission":"p1","pipNames":["subject.permissions"]}]}`, false},
	} {
		err := validateReadResponseEnvelope(tc.op, 200, []byte(tc.body))
		if (err != nil) != tc.wantErr {
			t.Errorf("validateReadResponseEnvelope(%s) err = %v, wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
	if _, _, err := CompareObservation(ExpectedObservation{
		Key: "f::c::s::read", ObsKind: "read", ReadOp: "read-domain-pips", EffectiveTenant: "t1",
		Step:      ResolvedStep{Markers: []string{"subject.keep"}},
		GoldenRaw: json.RawMessage(`{"status":200,"body":[{"name":"subject.keep"}]}`),
	}, 200, []byte(`[{"name":"subject.keep"},{}]`), GeneratedIDs{}, nil); err == nil {
		t.Errorf("CompareObservation(read-domain-pips with appended {}) = nil, want envelope error")
	}
	if _, _, err := CompareObservation(ExpectedObservation{
		Key: "f::c::s::read", ObsKind: "read", ReadOp: "read-permissions", EffectiveTenant: "t1",
		Step:      ResolvedStep{Markers: []string{"perm.keep"}},
		GoldenRaw: json.RawMessage(`{"status":200,"body":{"level":"product","permissions":[{"permission":"perm.keep","pipNames":["subject.permissions"]}]}}`),
	}, 200, []byte(`{"level":"product","permissions":[{"permission":"perm.keep","pipNames":["subject.permissions"]},{}]}`), GeneratedIDs{}, nil); err == nil {
		t.Errorf("CompareObservation(read-permissions with appended {}) = nil, want envelope error")
	}
	// RunFile negative tests for both scoped read routes.
	scopedOps := OperationsTable{
		"read-domain-pips": {
			Kind: "read",
			Bindings: map[string]Binding{
				"get": {Method: "GET", Path: "/access/v1/simplifiedPolicies/domainPIPs/{domain}", Tier: "primary", Golden: "pap-read-raw"},
			},
		},
		"read-permissions": {
			Kind: "read",
			Bindings: map[string]Binding{
				"get": {Method: "GET", Path: "/access/v1/permissions/list/{role}", Tier: "primary", Golden: "pap-read-raw"},
			},
		},
	}
	cfScoped := CaseFile{
		Cases: []CaseSpec{{
			ID: "c-scoped",
			Steps: []StepSpec{
				{Name: "r-pips", Op: "read-domain-pips", Args: map[string]any{"domain": "D1"}, Observe: []string{"read-raw:read-domain-pips"}},
				{Name: "r-perms", Op: "read-permissions", Args: map[string]any{"role": "R1"}, Observe: []string{"read-raw:read-permissions"}},
			},
		}},
	}
	selScoped, err := SelectCases(scopedOps, "scoped.json", cfScoped)
	if err != nil {
		t.Fatalf("SelectCases(scoped): %v", err)
	}
	lfScoped := LoadedFile{
		Rel: "scoped.json", File: cfScoped, Cases: selScoped,
		Golden: GoldenBundle{"c-scoped": {
			"pap-read-raw-v1/sequence/r-pips":  json.RawMessage(`{"status":200,"body":[{"name":"subject.a"}]}`),
			"pap-read-raw-v1/sequence/r-perms": json.RawMessage(`{"status":200,"body":{"level":"product","permissions":[]}}`),
		}},
	}
	_, byKeyScoped, err := ExpectedObservations([]LoadedFile{lfScoped})
	if err != nil {
		t.Fatalf("ExpectedObservations(scoped): %v", err)
	}
	frScoped := RunFile(context.Background(), lfScoped, byKeyScoped, "tok", func(_ context.Context, req *http.Request) (HTTPResponse, error) {
		if strings.Contains(req.URL.Path, "domainPIPs") {
			return HTTPResponse{Status: 200, ContentType: "application/json", Body: []byte(`[{"name":"subject.a"},{}]`)}, nil
		}
		return HTTPResponse{Status: 200, ContentType: "application/json", Body: []byte(`{"level":"product","permissions":[{}]}`)}, nil
	}, nil, nil)
	if len(frScoped.Failures) != 2 {
		t.Errorf("RunFile(scoped malformed elements) failures = %v, want 2 envelope failures", frScoped.Failures)
	}

	// ID-less import-sets preserves previously committed policy sets (including writes between cause and read).
	const setAID = "11111111-1111-4111-8111-111111111111"
	const setCID = "33333333-3333-4333-8333-333333333333"
	f48LF := LoadedFile{
		Rel: "f48.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{
				{
					Spec:            StepSpec{Name: "s1", Op: "import-sets"},
					ResolvedBinding: "post", EffectiveTenant: "t1",
					PrimaryCall:  &Call{Body: json.RawMessage(`[{"policySetId":"` + setAID + `","name":"A","domain":"D1"}]`)},
					Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
				},
				{
					Spec:            StepSpec{Name: "s2", Op: "import-sets", OnRefusal: "continue"},
					ResolvedBinding: "post", EffectiveTenant: "t1",
					PrimaryCall:  &Call{Body: json.RawMessage(`[{"name":"B","domain":"D1"}]`)},
					Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "s2"}},
				},
				{
					Spec:            StepSpec{Name: "s3", Op: "import-sets"},
					ResolvedBinding: "post", EffectiveTenant: "t1",
					PrimaryCall:  &Call{Body: json.RawMessage(`[{"policySetId":"` + setCID + `","name":"C","domain":"D1"}]`)},
					Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "s3"}},
				},
			},
		}},
		Golden: GoldenBundle{"c1": {
			"s1": json.RawMessage(`{"status":200}`),
			"s2": json.RawMessage(`{"status":200}`),
			"s3": json.RawMessage(`{"status":200}`),
		}},
	}
	f48Refused := map[stepRef]bool{{fileRel: "f48.json", caseIndex: 0, stepIndex: 1}: true}
	f48Scope := CausalReadScope{
		WholeTenants:                  make(map[string]bool),
		IDLessWholeTenants:            make(map[string]bool),
		TenantPIPDomains:              make(map[TenantDomainKey]bool),
		TenantSimplifiedPolicyDomains: make(map[TenantDomainKey]bool),
		TenantPolicySetDomains:        make(map[TenantDomainKey]bool),
		TenantPIPNames:                make(map[TenantElementKey]bool),
		TenantPolicySetIDs:            make(map[TenantElementKey]bool),
		ProtectedPolicySetIDs:         make(map[TenantElementKey]bool),
		MappingTenants:                make(map[string]bool),
	}
	addCauseToScope(&f48Scope, ExpectedObservation{
		Op: "import-sets", EffectiveTenant: "t1", CaseIndex: 0, StepIndex: 1,
		Step: f48LF.Cases[0].Steps[1],
	}, f48LF, f48Refused)
	populateProtectedPolicySetIDs(&f48Scope, f48LF, ExpectedObservation{CaseIndex: 0, StepIndex: 3}, "t1", f48Refused)
	wantF48 := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"policySets": []any{
				map[string]any{"policySetId": setAID, "domain": "D1", "tenantId": "t1"},
				map[string]any{"policySetId": "22222222-2222-4222-8222-222222222222", "domain": "D1", "tenantId": "t1"},
				map[string]any{"policySetId": setCID, "domain": "D1", "tenantId": "t1"},
			},
		},
	}
	gotKeepAC := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"policySets": []any{
				map[string]any{"policySetId": setAID, "domain": "D1", "tenantId": "t1"},
				map[string]any{"policySetId": setCID, "domain": "D1", "tenantId": "t1"},
			},
		},
	}
	gotDropA := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"policySets": []any{
				map[string]any{"policySetId": setCID, "domain": "D1", "tenantId": "t1"},
			},
		},
	}
	gotDropC := &PapReadRawOutcome{
		Status: 200,
		Body: map[string]any{
			"policySets": []any{
				map[string]any{"policySetId": setAID, "domain": "D1", "tenantId": "t1"},
			},
		},
	}
	if err := VerifyOutsideScopePreserved(wantF48, gotKeepAC, f48Scope); err != nil {
		t.Errorf("ID-less import keeping A and C = %v, want nil", err)
	}
	if err := VerifyOutsideScopePreserved(wantF48, gotDropA, f48Scope); err == nil {
		t.Errorf("ID-less import dropping prior set A = nil, want error")
	}
	if err := VerifyOutsideScopePreserved(wantF48, gotDropC, f48Scope); err == nil {
		t.Errorf("ID-less import dropping later accepted set C = nil, want error")
	}
	// ID-less import without domain (IDLessWholeTenants) still preserves prior set A.
	f48NoDomScope := CausalReadScope{
		WholeTenants:                  make(map[string]bool),
		IDLessWholeTenants:            make(map[string]bool),
		TenantPIPDomains:              make(map[TenantDomainKey]bool),
		TenantSimplifiedPolicyDomains: make(map[TenantDomainKey]bool),
		TenantPolicySetDomains:        make(map[TenantDomainKey]bool),
		TenantPIPNames:                make(map[TenantElementKey]bool),
		TenantPolicySetIDs:            make(map[TenantElementKey]bool),
		ProtectedPolicySetIDs:         make(map[TenantElementKey]bool),
		MappingTenants:                make(map[string]bool),
	}
	addCauseToScope(&f48NoDomScope, ExpectedObservation{
		Op: "import-sets", EffectiveTenant: "t1", CaseIndex: 0, StepIndex: 1,
		Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(`[{"name":"B"}]`)}},
	}, f48LF, f48Refused)
	populateProtectedPolicySetIDs(&f48NoDomScope, f48LF, ExpectedObservation{CaseIndex: 0, StepIndex: 3}, "t1", f48Refused)
	if err := VerifyOutsideScopePreserved(wantF48, gotKeepAC, f48NoDomScope); err != nil {
		t.Errorf("ID-less no-domain import keeping A and C = %v, want nil", err)
	}
	if err := VerifyOutsideScopePreserved(wantF48, gotDropA, f48NoDomScope); err == nil {
		t.Errorf("ID-less no-domain import dropping prior set A = nil, want error")
	}

	// import-sets with two roots sharing an explicit ID + non-projectable M2M expression
	// requires [DUPLICATE_ELEMENT, FORM_NOT_EXECUTABLE], rejecting single-code [FORM_NOT_EXECUTABLE];
	// unchanged-set skip control skips validation on an already-stored identical set.
	dupAndM2M := ExpectedObservation{
		Op: "import-sets", EffectiveTenant: "t1",
		Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(`[
			{"policySetId":"` + setAID + `","name":"A1","policies":[{"name":"P","rules":[{"effect":"ALLOW","condition":"subject.serviceAccount EQUALS ''"}]}]},
			{"policySetId":"` + setAID + `","name":"A2"}
		]`)}},
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("FORM_NOT_EXECUTABLE"),
	}, dupAndM2M, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(dup explicit ID + M2M omitting DUPLICATE_ELEMENT) = nil, want error")
	}
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r8_pip_structural", GotErrorCodes: ExplicitCodes("DUPLICATE_ELEMENT", "FORM_NOT_EXECUTABLE"),
	}, dupAndM2M, emptyLF, nil); err != nil {
		t.Errorf("validateInputCause(dup explicit ID + M2M exact pair) = %v, want nil", err)
	}
	f49UnchangedBody := `[{"policySetId":"` + setAID + `","name":"A","status":"ACTIVE","type":"DEFAULT","combiningAlgorithm":"DENY_OVERRIDES","policies":[{"policyId":"44444444-4444-4444-8444-444444444444","name":"P","combiningAlgorithm":"DENY_OVERRIDES","rules":[{"ruleId":"55555555-5555-4555-8555-555555555555","ruleType":"DEFAULT","effect":"ALLOW","condition":"subject.serviceAccount EQUALS ''"}]}]}]`
	f49PriorLF := LoadedFile{
		Rel: "f49.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{{
				Spec:            StepSpec{Name: "s1", Op: "import-sets"},
				ResolvedBinding: "post", EffectiveTenant: "t1",
				PrimaryCall:  &Call{Body: json.RawMessage(f49UnchangedBody)},
				Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
			}},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":200}`)}},
	}
	f49Reimport := ExpectedObservation{
		Op: "import-sets", EffectiveTenant: "t1", CaseIndex: 0, StepIndex: 1,
		Step: ResolvedStep{PrimaryCall: &Call{Body: json.RawMessage(f49UnchangedBody)}},
	}
	if ref := derivePolicyWriteRefusal(f49Reimport, f49PriorLF, nil); ref.stage != policyWriteStageOK {
		t.Errorf("derivePolicyWriteRefusal(unchanged re-import control) = %+v, want ok", ref)
	}

	// handler precedence & complete decode codes for r7_scalar_coercion and r7_write_blank_required_string.
	tabDomainScalar := makePIPExp("write-domain-pips", "put", "bad\tdom", `[{"name":"subject.t","pipType":"TOKEN","claim":5}]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r7_scalar_coercion", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, tabDomainScalar, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(bad domain + scalar coercion under r7_scalar_coercion) = nil, want error")
	}
	dupPlusScalar := makePIPExp("write-domain-pips", "put", "D1", `[
		{"name":"subject.x","pipType":"TOKEN","claim":"x"},
		{"name":"subject.x","pipType":"TOKEN","claim":"x"},
		{"name":"subject.y","pipType":"TOKEN","claim":5}
	]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r7_scalar_coercion", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, dupPlusScalar, emptyLF, nil); err == nil {
		t.Errorf("validateInputCause(valid dups + scalar coercion omitting DUPLICATE_ELEMENT) = nil, want error")
	}
	blankPipType := makePIPExp("write-domain-pips", "put", "D1", `[{"name":"subject.x","pipType":" ","url":"https://example.com/x"}]`)
	if err := validateInputCause(DepartureEntry{
		DepartureClass: "r7_write_blank_required_string", GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
	}, blankPipType, emptyLF, nil); err != nil {
		t.Errorf("validateInputCause(store-stage blank pipType under r7_write_blank_required_string) = %v, want nil", err)
	}

	// tenant-scoped read causal scope rejects unrelated import-pips / non-MAPPING writes.
	readDomD1 := ExpectedObservation{
		ReadOp: "read-domain-pips", EffectiveTenant: "t1",
		Step: ResolvedStep{Spec: StepSpec{Args: map[string]any{"domain": "D1"}}},
	}
	impOtherDom := makePIPExp("import-pips", "post", "", `[{"name":"subject.new","pipType":"TOKEN","claim":"sub","domain":"D2"}]`)
	if err := validateCausalScope(readDomD1, impOtherDom, emptyLF, nil); err == nil {
		t.Errorf("validateCausalScope(read-domain-pips D1 vs import-pips D2) = nil, want error")
	}
	impSameDom := makePIPExp("import-pips", "post", "", `[{"name":"subject.new","pipType":"TOKEN","claim":"sub","domain":"D1"}]`)
	if err := validateCausalScope(readDomD1, impSameDom, emptyLF, nil); err != nil {
		t.Errorf("validateCausalScope(read-domain-pips D1 vs import-pips D1) = %v, want nil", err)
	}
	f51PriorLF := LoadedFile{
		Rel: "f51.json",
		Cases: []SelectedCase{{
			Spec: CaseSpec{ID: "c1"},
			Steps: []ResolvedStep{{
				Spec:            StepSpec{Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}},
				ResolvedBinding: "put", EffectiveTenant: "t1",
				PrimaryCall:  &Call{Body: json.RawMessage(`[{"name":"subject.permissions","pipType":"MAPPING"}]`)},
				Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "s1"}},
			}},
		}},
		Golden: GoldenBundle{"c1": {"s1": json.RawMessage(`{"status":201}`)}},
	}
	impMoveFromD1 := makePIPExp("import-pips", "post", "", `[{"name":"subject.permissions","pipType":"MAPPING","domain":"D2"}]`)
	impMoveFromD1.CaseIndex, impMoveFromD1.StepIndex = 0, 1
	if err := validateCausalScope(readDomD1, impMoveFromD1, f51PriorLF, nil); err != nil {
		t.Errorf("validateCausalScope(read-domain-pips D1 vs import-pips moving existing D1 PIP) = %v, want nil", err)
	}
	readPerms := ExpectedObservation{ReadOp: "read-permissions", EffectiveTenant: "t1"}
	tokWrite := makePIPExp("write-domain-pips", "put", "D1", `[{"name":"subject.tok","pipType":"TOKEN","claim":"sub"}]`)
	if err := validateCausalScope(readPerms, tokWrite, emptyLF, nil); err == nil {
		t.Errorf("validateCausalScope(read-permissions vs non-MAPPING write into empty domain) = nil, want error")
	}
	tokWrite.CaseIndex, tokWrite.StepIndex = 0, 1
	if err := validateCausalScope(readPerms, tokWrite, f51PriorLF, nil); err != nil {
		t.Errorf("validateCausalScope(read-permissions vs PUT replacing prior MAPPING domain) = %v, want nil", err)
	}
	impTokOnly := makePIPExp("import-pips", "post", "", `[{"name":"subject.tok","pipType":"TOKEN","claim":"sub"}]`)
	if err := validateCausalScope(readPerms, impTokOnly, emptyLF, nil); err == nil {
		t.Errorf("validateCausalScope(read-permissions vs non-MAPPING import-pips) = nil, want error")
	}
	impRetypeMap := makePIPExp("import-pips", "post", "", `[{"name":"subject.permissions","pipType":"TOKEN","claim":"sub"}]`)
	impRetypeMap.CaseIndex, impRetypeMap.StepIndex = 0, 1
	if err := validateCausalScope(readPerms, impRetypeMap, f51PriorLF, nil); err != nil {
		t.Errorf("validateCausalScope(read-permissions vs import-pips updating prior MAPPING) = %v, want nil", err)
	}
	mapWrite := makePIPExp("write-domain-pips", "put", "D1", `[{"name":"subject.permissions","pipType":"MAPPING"}]`)
	if err := validateCausalScope(readPerms, mapWrite, emptyLF, nil); err != nil {
		t.Errorf("validateCausalScope(read-permissions vs MAPPING write) = %v, want nil", err)
	}

	// complete tenant selector validation (>128 bytes, C1 Unicode control char \u0085).
	longTenant := strings.Repeat("a", 129)
	longTenantDup := ExpectedObservation{
		Op: "write-domain-pips", Binding: "put", EffectiveTenant: longTenant,
		Step: ResolvedStep{
			Spec:        StepSpec{Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}},
			PrimaryCall: &Call{Body: json.RawMessage(`[{"name":"subject.x","pipType":"TOKEN","claim":"x"},{"name":"subject.x","pipType":"TOKEN","claim":"x"}]`)},
		},
	}
	if ref := derivePIPWriteRefusal(longTenantDup, emptyLF, nil); ref.stage != pipWriteStagePreDecode {
		t.Errorf("derivePIPWriteRefusal(129-byte tenant) = %+v, want pre-decode", ref)
	}
	// 129-byte printable ASCII stops pre-decode but is NOT an R7 control-character departure.
	if codes, ok := writeControlCharRequiredCodes(longTenantDup); ok {
		t.Errorf("writeControlCharRequiredCodes(129-byte printable tenant) = (%v, true), want (_, false)", codes)
	}
	if codes, ok := readControlCharRequiredCodes(ExpectedObservation{Op: "read-domain-pips", EffectiveTenant: longTenant}); ok {
		t.Errorf("readControlCharRequiredCodes(129-byte printable tenant) = (%v, true), want (_, false)", codes)
	}
	if !hasControlChar("bad\u0085val") {
		t.Errorf("hasControlChar(C1 control char U+0085) = false, want true")
	}

	// optional assign-permissions level is excluded from r7_write_blank_required_string,
	// while required role and mapping[].permission stay covered.
	if writeHasBlankRequiredString(makeAssign(`{"role":"R","mapping":[],"level":""}`)) {
		t.Errorf("writeHasBlankRequiredString(assign-permissions level='') = true, want false")
	}
	if writeHasBlankRequiredString(makeAssign(`{"role":"R","mapping":[],"level":" "}`)) {
		t.Errorf("writeHasBlankRequiredString(assign-permissions level=' ') = true, want false")
	}
	if !writeHasBlankRequiredString(makeAssign(`{"role":" ","mapping":[]}`)) {
		t.Errorf("writeHasBlankRequiredString(blank role) = false, want true")
	}
	if !writeHasBlankRequiredString(makeAssign(`{"role":"R","mapping":[{"permission":" "}]}`)) {
		t.Errorf("writeHasBlankRequiredString(blank mapping[].permission) = false, want true")
	}
}

func TestValidateAllowlist_MultiStepPreservationAndCanonicalization(t *testing.T) {
	validateTestAllowlist := func(t *testing.T, ad *AllowedDifferences, files []LoadedFile) (*ValidatedAllowlist, error) {
		t.Helper()
		ordered, byKey, err := ExpectedObservations(files)
		if err != nil {
			t.Fatalf("ExpectedObservations: %v", err)
		}
		return ValidateAllowlist(files, ordered, byKey, *ad)
	}
	t.Run("AuditNamedApplicationDataPreserved", func(t *testing.T) {
		canonBytes := func(raw string) []byte {
			t.Helper()
			b, err := CanonicalJSON(CanonicalExportValue(decodeRawNumberPreserving(json.RawMessage(raw))))
			if err != nil {
				t.Fatalf("CanonicalJSON(%s): %v", raw, err)
			}
			return b
		}
		// customMapping role named "createdBy" must NOT be stripped.
		pipBase := `{"pips":[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","tenantId":"t1","createdBy":"admin","customMapping":{"subject.roles":{"R":["p1"]}}}]}`
		pipWithCreatedByRole := `{"pips":[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","tenantId":"t1","createdBy":"other","customMapping":{"subject.roles":{"R":["p1"],"createdBy":["p2"]}}}]}`
		if bytes.Equal(canonBytes(pipBase), canonBytes(pipWithCreatedByRole)) {
			t.Fatalf("customMapping role named 'createdBy' was stripped by CanonicalExportValue")
		}
		// productMapping role named "lastModifiedWhen" must NOT be stripped.
		pipProdBase := `{"pips":[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","tenantId":"t1","productMapping":{"subject.roles":{"R":["p1"]}}}]}`
		pipProdAuditKey := `{"pips":[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","tenantId":"t1","productMapping":{"subject.roles":{"R":["p1"],"lastModifiedWhen":["p2"]}}}]}`
		if bytes.Equal(canonBytes(pipProdBase), canonBytes(pipProdAuditKey)) {
			t.Fatalf("productMapping role named 'lastModifiedWhen' was stripped by CanonicalExportValue")
		}
		// requestAttributes field named "createdBy" must NOT be stripped.
		pipReqBase := `{"pips":[{"name":"subject.gen","pipType":"GENERAL","type":"STRING","url":"http://example","tenantId":"t1","requestAttributes":{"a":"1"}}]}`
		pipReqAuditKey := `{"pips":[{"name":"subject.gen","pipType":"GENERAL","type":"STRING","url":"http://example","tenantId":"t1","requestAttributes":{"a":"1","createdBy":"user1"}}]}`
		if bytes.Equal(canonBytes(pipReqBase), canonBytes(pipReqAuditKey)) {
			t.Fatalf("requestAttributes.createdBy was stripped by CanonicalExportValue")
		}
		// Rule.customPredicate.params field named "lastModifiedBy" must NOT be stripped.
		psRuleBase := `{"policySets":[{"policySetId":"ps1","name":"s","type":"CUSTOM","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","tenantId":"t1","policies":[{"policyId":"p1","name":"p","combiningAlgorithm":"PERMIT_OVERRIDES","rules":[{"ruleId":"r1","name":"r","ruleType":"DEFAULT","effect":"ALLOW","customPredicate":{"predicate":"fn","params":{"x":1}}}]}]}]}`
		psRuleAudit := `{"policySets":[{"policySetId":"ps1","name":"s","type":"CUSTOM","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","tenantId":"t1","policies":[{"policyId":"p1","name":"p","combiningAlgorithm":"PERMIT_OVERRIDES","rules":[{"ruleId":"r1","name":"r","ruleType":"DEFAULT","effect":"ALLOW","customPredicate":{"predicate":"fn","params":{"x":1,"lastModifiedBy":"u"}}}]}]}]}`
		if bytes.Equal(canonBytes(psRuleBase), canonBytes(psRuleAudit)) {
			t.Fatalf("Rule.customPredicate.params.lastModifiedBy was stripped by CanonicalExportValue")
		}
		// Unknown "obligations" member on PolicySet must NOT strip audit-named keys.
		psUnkBase := `{"policySets":[{"policySetId":"ps1","name":"s","type":"CUSTOM","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","tenantId":"t1","obligations":[{"a":1}]}]}`
		psUnkAudit := `{"policySets":[{"policySetId":"ps1","name":"s","type":"CUSTOM","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","tenantId":"t1","obligations":[{"a":1,"createdBy":"u"}]}]}`
		if bytes.Equal(canonBytes(psUnkBase), canonBytes(psUnkAudit)) {
			t.Fatalf("unknown PolicySet.obligations[].createdBy was stripped by CanonicalExportValue")
		}
		// Standalone Policy with combiningAlgorithm must classify as Policy (strip audit fields on Policy and nested Rule).
		polA := `{"policyId":"p1","name":"p","combiningAlgorithm":"PERMIT_OVERRIDES","createdBy":"u1","rules":[{"ruleId":"r1","name":"r","ruleType":"DEFAULT","lastModifiedWhen":"2026-01-01"},{"ruleId":"r2","name":"r2","ruleType":"DEFAULT"}]}`
		polB := `{"policyId":"p1","name":"p","combiningAlgorithm":"PERMIT_OVERRIDES","createdBy":"u2","rules":[{"ruleId":"r2","name":"r2","ruleType":"DEFAULT"},{"ruleId":"r1","name":"r","ruleType":"DEFAULT","lastModifiedWhen":"2026-02-02"}]}`
		if !bytes.Equal(canonBytes(polA), canonBytes(polB)) {
			t.Fatalf("standalone Policy with combiningAlgorithm failed to strip Rule audit metadata or sort rules:\nA=%s\nB=%s", canonBytes(polA), canonBytes(polB))
		}
		// Positive control: top-level audit metadata on PolicySet, Policy, Rule, PIP are still stripped.
		psMetaA := `{"policySets":[{"policySetId":"ps1","name":"s","type":"CUSTOM","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","tenantId":"t1","createdBy":"u1","createdWhen":"t1","policies":[{"policyId":"p1","name":"p","combiningAlgorithm":"PERMIT_OVERRIDES","lastModifiedBy":"u1","rules":[{"ruleId":"r1","name":"r","ruleType":"DEFAULT","lastModifiedWhen":"t1"}]}]}]}`
		psMetaB := `{"policySets":[{"policySetId":"ps1","name":"s","type":"CUSTOM","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","tenantId":"t1","createdBy":"u2","createdWhen":"t2","policies":[{"policyId":"p1","name":"p","combiningAlgorithm":"PERMIT_OVERRIDES","lastModifiedBy":"u2","rules":[{"ruleId":"r1","name":"r","ruleType":"DEFAULT","lastModifiedWhen":"t2"}]}]}]}`
		if !bytes.Equal(canonBytes(psMetaA), canonBytes(psMetaB)) {
			t.Fatalf("resource-level audit metadata on PolicySet/Policy/Rule was not stripped")
		}
		pipMetaA := `{"pips":[{"name":"subject.tok","pipType":"TOKEN","type":"STRING","claim":"sub","tenantId":"t1","createdBy":"u1","lastModifiedWhen":"t1"}]}`
		pipMetaB := `{"pips":[{"name":"subject.tok","pipType":"TOKEN","type":"STRING","claim":"sub","tenantId":"t1","createdBy":"u2","lastModifiedWhen":"t2"}]}`
		if !bytes.Equal(canonBytes(pipMetaA), canonBytes(pipMetaB)) {
			t.Fatalf("resource-level audit metadata on PIP was not stripped")
		}
	})

	t.Run("AssignPermissionsCausalScopeChecksRoleAndLevel", func(t *testing.T) {
		mkRead := func(role, level string, caseIdx, stepIdx int) ExpectedObservation {
			args := map[string]any{"role": role}
			if level != "" {
				args["level"] = level
			}
			return ExpectedObservation{
				ReadOp:          "read-permissions",
				Op:              "read-permissions",
				EffectiveTenant: "t1",
				CaseIndex:       caseIdx,
				StepIndex:       stepIdx,
				Step:            ResolvedStep{Spec: StepSpec{Op: "read-permissions", Args: args}},
			}
		}
		mkAssign := func(body string, caseIdx, stepIdx int) ExpectedObservation {
			return ExpectedObservation{
				Op:              "assign-permissions",
				Binding:         "post",
				EffectiveTenant: "t1",
				CaseIndex:       caseIdx,
				StepIndex:       stepIdx,
				Step: ResolvedStep{
					Spec:        StepSpec{Op: "assign-permissions"},
					PrimaryCall: &Call{Body: json.RawMessage(body)},
				},
			}
		}
		emptyLF := LoadedFile{Rel: "f56.json"}
		// Frozen sp58-assign-role-blank-space shape: assign role " " at custom vs read ROLE_PARITY_READER at custom -> rejected.
		causeBlank := mkAssign(`{"role":" ","level":"custom","mapping":[{"permission":"p1","pipNames":["subject.permissions"]}]}`, 0, 0)
		if err := validateCausalScope(mkRead("ROLE_PARITY_READER", "custom", 0, 1), causeBlank, emptyLF, nil); err == nil {
			t.Errorf("validateCausalScope accepted assign role ' ' for explicit read of ROLE_PARITY_READER")
		}
		// Same role, different explicit level (product vs custom) -> rejected.
		causeProd := mkAssign(`{"role":"ROLE_PARITY_READER","level":"product","mapping":[]}`, 0, 0)
		if err := validateCausalScope(mkRead("ROLE_PARITY_READER", "custom", 0, 1), causeProd, emptyLF, nil); err == nil {
			t.Errorf("validateCausalScope accepted assign at level=product for explicit read at level=custom")
		}
		// Same role, matching explicit level -> accepted.
		causeMatch := mkAssign(`{"role":"ROLE_PARITY_READER","level":"custom","mapping":[]}`, 0, 0)
		if err := validateCausalScope(mkRead("ROLE_PARITY_READER", "custom", 0, 1), causeMatch, emptyLF, nil); err != nil {
			t.Errorf("validateCausalScope rejected matching role+level assign: %v", err)
		}
		// Different role, omitted read level, committed state is product, refused assign is custom -> accepted (can flip effective level).
		if err := validateCausalScope(mkRead("ROLE_PARITY_READER", "", 0, 1), causeBlank, emptyLF, nil); err != nil {
			t.Errorf("validateCausalScope rejected custom assign for omitted-level read when committed state is product: %v", err)
		}
		// Different role, omitted read level, committed state ALREADY has customMapping -> rejected.
		customCommittedLF := LoadedFile{
			Rel: "f56.json",
			Cases: []SelectedCase{{
				Spec: CaseSpec{ID: "c1"},
				Steps: []ResolvedStep{{
					Spec:            StepSpec{Name: "seed", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}},
					EffectiveTenant: "t1",
					ResolvedBinding: "put",
					PrimaryCall: &Call{
						Body: json.RawMessage(`[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","customMapping":{"subject.roles":{"OTHER":["p0"]}}}]`),
					},
					Observations: []ResolvedObservation{{Kind: "status", GoldenKey: "seed::status"}},
				}},
			}},
			Golden: map[string]map[string]json.RawMessage{
				"c1": {"seed::status": json.RawMessage(`{"status":201}`)},
			},
		}
		if err := validateCausalScope(mkRead("ROLE_PARITY_READER", "", 0, 2), mkAssign(`{"role":" ","level":"custom","mapping":[]}`, 0, 1), customCommittedLF, nil); err == nil {
			t.Errorf("validateCausalScope accepted different-role custom assign when omitted-level read is already at custom level")
		}
	})

	t.Run("ProtectedGeneratedPolicySetIdentity", func(t *testing.T) {
		// Step 0: accepted ID-less import-sets A (omits "policySets" so live v3 export adds "policySets":[]).
		// Step 1: refused ID-less import-sets B in same domain D1 (and a second variant without domain).
		bodyA := `[{"name":"set-A","domain":"D1","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","policies":[{"name":"pol-A","combiningAlgorithm":"PERMIT_OVERRIDES","rules":[{"name":"rule-A","ruleType":"DEFAULT","effect":"ALLOW"}]}]}]`
		bodyB := `[{"name":"set-B","domain":"D1","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","policies":[{"name":"pol-B","combiningAlgorithm":"PERMIT_OVERRIDES","rules":[{"name":"rule-B","ruleType":"DEFAULT","effect":"ALLOW","condition":"subject.isM2M || subject.serviceAccount == 'x'"}]}]}]`
		bodyBNoDom := `[{"name":"set-B-nodom","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","policies":[{"name":"pol-B","combiningAlgorithm":"PERMIT_OVERRIDES","rules":[{"name":"rule-B","ruleType":"DEFAULT","effect":"ALLOW","condition":"subject.isM2M || subject.serviceAccount == 'x'"}]}]}]`

		runVariant := func(variantName, refusedBody string) {
			t.Helper()
			lf := LoadedFile{
				Rel: "f57.json",
				Cases: []SelectedCase{{
					Spec: CaseSpec{ID: "c1"},
					Steps: []ResolvedStep{
						{
							Spec:            StepSpec{Name: "s0", Op: "import-sets", OnRefusal: "continue"},
							EffectiveTenant: "t1",
							ResolvedBinding: "post",
							PrimaryCall:     &Call{Body: json.RawMessage(bodyA)},
							Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s0::status"}},
						},
						{
							Spec:            StepSpec{Name: "s1", Op: "import-sets", OnRefusal: "continue"},
							EffectiveTenant: "t1",
							ResolvedBinding: "post",
							PrimaryCall:     &Call{Body: json.RawMessage(refusedBody)},
							Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s1::status"}},
						},
					},
				}},
				Golden: map[string]map[string]json.RawMessage{
					"c1": {
						"s0::status": json.RawMessage(`{"status":200}`),
						"s1::status": json.RawMessage(`{"status":200}`),
					},
				},
			}
			refused := map[stepRef]bool{{fileRel: "f57.json", caseIndex: 0, stepIndex: 1}: true}
			scope := CausalReadScope{
				WholeTenants:                   make(map[string]bool),
				IDLessWholeTenants:             make(map[string]bool),
				TenantPIPDomains:               make(map[TenantDomainKey]bool),
				TenantSimplifiedPolicyDomains:  make(map[TenantDomainKey]bool),
				TenantPolicySetDomains:         make(map[TenantDomainKey]bool),
				TenantPIPNames:                 make(map[TenantElementKey]bool),
				TenantPolicySetIDs:             make(map[TenantElementKey]bool),
				ProtectedPolicySetIDs:          make(map[TenantElementKey]bool),
				ProtectedPolicySetFingerprints: make(map[TenantElementKey]int),
				MappingTenants:                 make(map[string]bool),
			}
			addCauseToScope(&scope, ExpectedObservation{
				Op: "import-sets", EffectiveTenant: "t1", Step: lf.Cases[0].Steps[1],
			}, lf, refused)
			populateProtectedPolicySetIDs(&scope, lf, ExpectedObservation{
				CaseIndex: 0, StepIndex: 2, EffectiveTenant: "t1",
			}, "t1", refused)

			exportA := map[string]any{
				"policySetId": "<generated UUID>", "name": "set-A", "domain": "D1", "type": "DEFAULT",
				"status": "ACTIVE", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1", "policySets": []any{},
				"policies": []any{map[string]any{
					"policyId": "<generated UUID>", "name": "pol-A", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
					"rules": []any{map[string]any{
						"ruleId": "<generated UUID>", "name": "rule-A", "ruleType": "DEFAULT", "target": "true", "condition": "true", "effect": "ALLOW", "tenantId": "t1",
					}},
				}},
			}
			exportAMutated := map[string]any{
				"policySetId": "<generated UUID>", "name": "set-A-MUTATED", "domain": "D1", "type": "DEFAULT",
				"status": "ACTIVE", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1", "policySets": []any{},
				"policies": exportA["policies"],
			}
			exportB := map[string]any{
				"policySetId": "<generated UUID>", "name": "set-B", "domain": "D1", "type": "DEFAULT",
				"status": "ACTIVE", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1", "policySets": []any{},
				"policies": []any{},
			}
			if refusedBody == bodyBNoDom {
				delete(exportB, "domain")
			}

			want := &PapReadRawOutcome{Status: 200, Body: map[string]any{"policySets": []any{exportA, exportB}}}
			gotPreserved := &PapReadRawOutcome{Status: 200, Body: map[string]any{"policySets": []any{exportA}}}
			gotDropped := &PapReadRawOutcome{Status: 200, Body: map[string]any{"policySets": []any{}}}
			gotMutated := &PapReadRawOutcome{Status: 200, Body: map[string]any{"policySets": []any{exportAMutated}}}

			if err := VerifyOutsideScopePreserved(want, gotPreserved, scope); err != nil {
				t.Errorf("%s: preserved committed ID-less set A failed: %v", variantName, err)
			}
			if err := VerifyOutsideScopePreserved(want, gotDropped, scope); err == nil {
				t.Errorf("%s: dropped committed ID-less set A passed VerifyOutsideScopePreserved, want error", variantName)
			}
			if err := VerifyOutsideScopePreserved(want, gotMutated, scope); err == nil {
				t.Errorf("%s: mutated committed ID-less set A passed VerifyOutsideScopePreserved, want error", variantName)
			}

			// Duplicate-content refused ID-less set identical to committed A: golden has 2 copies, live has 1 -> passes; live has 0 -> fails.
			wantDup := &PapReadRawOutcome{Status: 200, Body: map[string]any{"policySets": []any{exportA, exportA}}}
			if err := VerifyOutsideScopePreserved(wantDup, gotPreserved, scope); err != nil {
				t.Errorf("%s: duplicate-content refused ID-less set with 1 preserved copy failed: %v", variantName, err)
			}
			if err := VerifyOutsideScopePreserved(wantDup, gotDropped, scope); err == nil {
				t.Errorf("%s: duplicate-content refused ID-less set with 0 copies passed, want error", variantName)
			}
		}
		runVariant("same-domain", bodyB)
		runVariant("tenant-wide-no-domain", bodyBNoDom)
	})

	t.Run("SameStepCommittedWriteProtected", func(t *testing.T) {
		explicitID := "11111111-1111-1111-1111-111111111111"
		refusedBody := `[{"name":"refused-nodom","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","policies":[{"name":"p","combiningAlgorithm":"PERMIT_OVERRIDES","rules":[{"name":"r","ruleType":"DEFAULT","effect":"ALLOW","condition":"subject.isM2M || subject.serviceAccount == 'x'"}]}]}]`
		acceptedExplicitBody := `[{"policySetId":"` + explicitID + `","name":"same-step-set","domain":"D1","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","policies":[]}]`
		acceptedIDLessBody := `[{"name":"same-step-idless","domain":"D1","type":"DEFAULT","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","policies":[]}]`
		acceptedSimplifiedBody := `[{"component":"COMP","resourceType":"RT1","operation":"READ","roles":["ROLE_USER"]}]`
		lf := LoadedFile{
			Rel: "f58.json",
			Cases: []SelectedCase{{
				Spec: CaseSpec{ID: "c1"},
				Steps: []ResolvedStep{
					{
						Spec:            StepSpec{Name: "s0", Op: "import-sets", OnRefusal: "continue"},
						EffectiveTenant: "t1",
						ResolvedBinding: "post",
						PrimaryCall:     &Call{Body: json.RawMessage(refusedBody)},
						Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s0::status"}},
					},
					{
						Spec:            StepSpec{Name: "s1", Op: "import-sets", OnRefusal: "continue"},
						EffectiveTenant: "t1",
						ResolvedBinding: "post",
						PrimaryCall:     &Call{Body: json.RawMessage(acceptedExplicitBody)},
						Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s1::status"}},
					},
					{
						Spec:            StepSpec{Name: "s2", Op: "import-sets", OnRefusal: "continue"},
						EffectiveTenant: "t1",
						ResolvedBinding: "post",
						PrimaryCall:     &Call{Body: json.RawMessage(acceptedIDLessBody)},
						Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s2::status"}},
					},
					{
						Spec:            StepSpec{Name: "s3", Op: "write-domain-policies", Args: map[string]any{"domain": "D2"}, OnRefusal: "continue"},
						EffectiveTenant: "t1",
						ResolvedBinding: "put",
						PrimaryCall:     &Call{Body: json.RawMessage(acceptedSimplifiedBody)},
						Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "s3::status"}},
					},
				},
			}},
			Golden: map[string]map[string]json.RawMessage{
				"c1": {
					"s0::status": json.RawMessage(`{"status":200}`),
					"s1::status": json.RawMessage(`{"status":200}`),
					"s2::status": json.RawMessage(`{"status":200}`),
					"s3::status": json.RawMessage(`{"status":200}`),
				},
			},
		}
		refused := map[stepRef]bool{{fileRel: "f58.json", caseIndex: 0, stepIndex: 0}: true}
		scope := CausalReadScope{
			IDLessWholeTenants:             map[string]bool{"t1": true},
			ProtectedPolicySetIDs:          make(map[TenantElementKey]bool),
			ProtectedPolicySetFingerprints: make(map[TenantElementKey]int),
		}
		// Same-step read on step 1 (explicit-ID accepted write): must protect explicitID.
		populateProtectedPolicySetIDs(&scope, lf, ExpectedObservation{CaseIndex: 0, StepIndex: 1, EffectiveTenant: "t1"}, "t1", refused)
		if !scope.ProtectedPolicySetIDs[TenantElementKey{Tenant: "t1", Element: explicitID}] {
			t.Fatalf("same-step accepted explicit-ID write at step 1 not protected")
		}
		// Same-step read on step 0 (refused write): must NOT protect step 0's refused set.
		scopeS0 := CausalReadScope{
			IDLessWholeTenants:             map[string]bool{"t1": true},
			ProtectedPolicySetIDs:          make(map[TenantElementKey]bool),
			ProtectedPolicySetFingerprints: make(map[TenantElementKey]int),
		}
		populateProtectedPolicySetIDs(&scopeS0, lf, ExpectedObservation{CaseIndex: 0, StepIndex: 0, EffectiveTenant: "t1"}, "t1", refused)
		if len(scopeS0.ProtectedPolicySetIDs) != 0 || len(scopeS0.ProtectedPolicySetFingerprints) != 0 {
			t.Fatalf("refused same-step write at step 0 was wrongly protected: ids=%v fps=%v", scopeS0.ProtectedPolicySetIDs, scopeS0.ProtectedPolicySetFingerprints)
		}
		// Same-step read on step 2 (accepted ID-less write): must protect its fingerprint.
		scopeS2 := CausalReadScope{
			IDLessWholeTenants:             map[string]bool{"t1": true},
			ProtectedPolicySetIDs:          make(map[TenantElementKey]bool),
			ProtectedPolicySetFingerprints: make(map[TenantElementKey]int),
		}
		populateProtectedPolicySetIDs(&scopeS2, lf, ExpectedObservation{CaseIndex: 0, StepIndex: 2, EffectiveTenant: "t1"}, "t1", refused)
		if len(scopeS2.ProtectedPolicySetFingerprints) != 1 {
			t.Fatalf("same-step accepted ID-less write at step 2 not protected by fingerprint: %v", scopeS2.ProtectedPolicySetFingerprints)
		}
		// Same-step read on step 3 (accepted write-domain-policies): must protect deterministic simplified set ID.
		scopeS3 := CausalReadScope{
			IDLessWholeTenants:             map[string]bool{"t1": true},
			ProtectedPolicySetIDs:          make(map[TenantElementKey]bool),
			ProtectedPolicySetFingerprints: make(map[TenantElementKey]int),
		}
		populateProtectedPolicySetIDs(&scopeS3, lf, ExpectedObservation{CaseIndex: 0, StepIndex: 3, EffectiveTenant: "t1"}, "t1", refused)
		if len(scopeS3.ProtectedPolicySetIDs) != 2 {
			t.Fatalf("same-step accepted write-domain-policies at step 3 not protected (got %d protected IDs, want 2: explicit + simplified)", len(scopeS3.ProtectedPolicySetIDs))
		}
		setS1 := map[string]any{
			"policySetId": explicitID, "name": "same-step-set", "domain": "D1", "type": "DEFAULT",
			"status": "ACTIVE", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1", "policySets": []any{}, "policies": []any{},
		}
		want := &PapReadRawOutcome{Status: 200, Body: map[string]any{"policySets": []any{setS1}}}
		gotPreserved := &PapReadRawOutcome{Status: 200, Body: map[string]any{"policySets": []any{setS1}}}
		gotDropped := &PapReadRawOutcome{Status: 200, Body: map[string]any{"policySets": []any{}}}
		if err := VerifyOutsideScopePreserved(want, gotPreserved, scope); err != nil {
			t.Fatalf("preserved same-step committed set failed VerifyOutsideScopePreserved: %v", err)
		}
		if err := VerifyOutsideScopePreserved(want, gotDropped, scope); err == nil {
			t.Fatalf("dropped same-step committed set passed VerifyOutsideScopePreserved, want error")
		}
	})

	t.Run("MissingDomain404RejectedWhenDomainPopulated", func(t *testing.T) {
		mkFile := func(seedDomain string, clearD1 bool) LoadedFile {
			steps := []ResolvedStep{
				{
					Spec:            StepSpec{Name: "seed", Op: "write-domain-pips", Args: map[string]any{"domain": seedDomain}, OnRefusal: "continue"},
					EffectiveTenant: "t1",
					ResolvedBinding: "put",
					PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.good","pipType":"TOKEN","type":"STRING","claim":"sub"}]`)},
					Observations:    []ResolvedObservation{{Key: "f59.json::c1::seed::status", Kind: "status", GoldenKey: "seed::status"}},
				},
			}
			golden := map[string]json.RawMessage{
				"seed::status": json.RawMessage(`{"status":201}`),
			}
			if clearD1 {
				steps = append(steps, ResolvedStep{
					Spec:            StepSpec{Name: "clear", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}, OnRefusal: "continue"},
					EffectiveTenant: "t1",
					ResolvedBinding: "put",
					PrimaryCall:     &Call{Body: json.RawMessage(`[]`)},
					Observations:    []ResolvedObservation{{Key: "f59.json::c1::clear::status", Kind: "status", GoldenKey: "clear::status"}},
				})
				golden["clear::status"] = json.RawMessage(`{"status":201}`)
			}
			steps = append(steps,
				ResolvedStep{
					Spec:            StepSpec{Name: "bad", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}, OnRefusal: "continue"},
					EffectiveTenant: "t1",
					ResolvedBinding: "put",
					PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.bad","pipType":"TOKEN","type":"STRING","claim":" "}]`)},
					Observations:    []ResolvedObservation{{Key: "f59.json::c1::bad::status", Kind: "status", GoldenKey: "bad::status"}},
				},
				ResolvedStep{
					Spec:            StepSpec{Name: "read", Op: "read-domain-pips", Args: map[string]any{"domain": "D1"}},
					EffectiveTenant: "t1",
					ResolvedBinding: "get",
					Observations: []ResolvedObservation{{
						Key:       "f59.json::c1::read::read",
						Kind:      "read",
						ReadOp:    "read-domain-pips",
						GoldenKey: "read::read",
						ReadCall:  &Call{Op: "read-domain-pips", Binding: "get"},
					}},
				},
			)
			golden["bad::status"] = json.RawMessage(`{"status":201}`)
			golden["read::read"] = json.RawMessage(`{"status":200,"body":[]}`)
			return LoadedFile{
				Rel:    "f59.json",
				Cases:  []SelectedCase{{Spec: CaseSpec{ID: "c1"}, Steps: steps}},
				Golden: map[string]map[string]json.RawMessage{"c1": golden},
			}
		}
		trueVal := true
		ad := &AllowedDifferences{
			Departures: []DepartureEntry{
				{
					Observation:    "f59.json::c1::bad::status",
					DepartureClass: "r8_pip_structural",
					Kind:           MismatchStatus,
					WantStatus:     201,
					GotStatus:      400,
					GotErrorCodes:  ExplicitCodes("FORMAT_INVALID"),
					ADR:            "ADR-0112 R8",
					WidensAccess:   &trueVal,
					Reason:         "blank claim refused",
				},
				{
					Observation:    "f59.json::c1::read::read",
					DepartureClass: "prior_refused_write_read_missing_404",
					Kind:           MismatchReadStatus,
					WantStatus:     200,
					GotStatus:      404,
					GotErrorCodes:  ExplicitCodes(),
					ADR:            "ADR-0112 R8",
					WidensAccess:   &trueVal,
					CausedBy:       []string{"f59.json::c1::bad::status"},
					Reason:         "domain empty after refused write",
				},
			},
		}
		// Domain D1 already has committed PIP -> must REJECT prior_refused_write_read_missing_404.
		if _, err := validateTestAllowlist(t, ad, []LoadedFile{mkFile("D1", false)}); err == nil {
			t.Errorf("ValidateAllowlist accepted prior_refused_write_read_missing_404 when domain D1 still had committed PIP")
		}
		// Domain D1 cleared via empty PUT [] before refused write -> must ACCEPT.
		if _, err := validateTestAllowlist(t, ad, []LoadedFile{mkFile("D1", true)}); err != nil {
			t.Errorf("ValidateAllowlist rejected prior_refused_write_read_missing_404 after D1 was cleared: %v", err)
		}
		// PIP committed in different domain D2 -> must ACCEPT 404 on D1.
		if _, err := validateTestAllowlist(t, ad, []LoadedFile{mkFile("D2", false)}); err != nil {
			t.Errorf("ValidateAllowlist rejected prior_refused_write_read_missing_404 when only D2 was populated: %v", err)
		}
	})

	t.Run("InvalidNonControlSelectorRejectedByControlCharClasses", func(t *testing.T) {
		longPrintable := strings.Repeat("a", 129)
		invalidUTF8 := "bad\xfftenant"
		ctrlTenant := "t\x01"
		longWithCtrl := strings.Repeat("a", 128) + "\x01"

		// Even when domain/body has a control char, a non-control invalid tenant stops pre-decode first -> rejected.
		wLongWithCtrlBody := ExpectedObservation{
			Op: "write-domain-pips", Binding: "put", EffectiveTenant: longPrintable,
			Step: ResolvedStep{
				Spec:        StepSpec{Op: "write-domain-pips", Args: map[string]any{"domain": "D\t1"}},
				PrimaryCall: &Call{Body: json.RawMessage(`[{"name":"subject.a\t","pipType":"TOKEN","claim":"sub"}]`)},
			},
		}
		if _, ok := writeControlCharRequiredCodes(wLongWithCtrlBody); ok {
			t.Errorf("writeControlCharRequiredCodes accepted 129-byte printable tenant selector")
		}
		if _, _, stopped := writePreDecodeRefusal(wLongWithCtrlBody); !stopped {
			t.Errorf("writePreDecodeRefusal did not stop on 129-byte printable tenant selector")
		}
		if _, ok := readControlCharRequiredCodes(ExpectedObservation{
			Op: "read-domain-pips", EffectiveTenant: longPrintable,
			Step: ResolvedStep{Spec: StepSpec{Op: "read-domain-pips", Args: map[string]any{"domain": "D\t1"}}},
		}); ok {
			t.Errorf("readControlCharRequiredCodes accepted 129-byte printable tenant selector")
		}
		if _, ok := writeControlCharRequiredCodes(ExpectedObservation{Op: "write-domain-pips", Binding: "put", EffectiveTenant: invalidUTF8}); ok {
			t.Errorf("writeControlCharRequiredCodes accepted invalid UTF-8 non-control tenant selector")
		}
		if _, ok := readControlCharRequiredCodes(ExpectedObservation{Op: "read-domain-pips", EffectiveTenant: invalidUTF8}); ok {
			t.Errorf("readControlCharRequiredCodes accepted invalid UTF-8 non-control tenant selector")
		}
		for _, tc := range []string{ctrlTenant, longWithCtrl} {
			if codes, ok := writeControlCharRequiredCodes(ExpectedObservation{Op: "write-domain-pips", Binding: "put", EffectiveTenant: tc}); !ok || !slices.Equal(codes, []string{"FORMAT_INVALID"}) {
				t.Errorf("writeControlCharRequiredCodes(%q) = (%v, %v), want ([FORMAT_INVALID], true)", tc, codes, ok)
			}
			if codes, ok := readControlCharRequiredCodes(ExpectedObservation{Op: "read-domain-pips", EffectiveTenant: tc}); !ok || !slices.Equal(codes, []string{"FORMAT_INVALID"}) {
				t.Errorf("readControlCharRequiredCodes(%q) = (%v, %v), want ([FORMAT_INVALID], true)", tc, codes, ok)
			}
		}
	})

	t.Run("WriteControlCharDerivesCompleteDecodeCodes", func(t *testing.T) {
		dupAndCtrlBody := `[{"name":"subject.a","pipType":"TOKEN","type":"STRING","claim":"c1"},{"name":"subject.a","pipType":"TOKEN","type":"STRING","claim":"c2"},{"name":"subject.b\t","pipType":"TOKEN","type":"STRING","claim":"c3"}]`
		lf := LoadedFile{
			Rel: "f61.json",
			Cases: []SelectedCase{{
				Spec: CaseSpec{ID: "c1"},
				Steps: []ResolvedStep{{
					Spec:            StepSpec{Name: "w1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}},
					EffectiveTenant: "t1",
					ResolvedBinding: "put",
					PrimaryCall:     &Call{Body: json.RawMessage(dupAndCtrlBody)},
					Observations:    []ResolvedObservation{{Key: "f61.json::c1::w1::status", Kind: "status", GoldenKey: "w1::status"}},
				}},
			}},
			Golden: map[string]map[string]json.RawMessage{
				"c1": {"w1::status": json.RawMessage(`{"status":201}`)},
			},
		}
		trueVal := true
		mkAD := func(codes []string) *AllowedDifferences {
			return &AllowedDifferences{
				Departures: []DepartureEntry{{
					Observation:    "f61.json::c1::w1::status",
					DepartureClass: "r7_write_control_char",
					Kind:           MismatchStatus,
					WantStatus:     201,
					GotStatus:      400,
					GotErrorCodes:  StrictStringSlice{Present: true, Values: codes},
					ADR:            "ADR-0112 R7",
					WidensAccess:   &trueVal,
					Reason:         "control char with duplicate element",
				}},
			}
		}
		// Subset ["FORMAT_INVALID"] alone must be REJECTED.
		if _, err := validateTestAllowlist(t, mkAD([]string{"FORMAT_INVALID"}), []LoadedFile{lf}); err == nil {
			t.Errorf("ValidateAllowlist accepted incomplete [FORMAT_INVALID] for duplicate+control-char PIP write")
		}
		// Complete ["DUPLICATE_ELEMENT", "FORMAT_INVALID"] must be ACCEPTED.
		if _, err := validateTestAllowlist(t, mkAD([]string{"DUPLICATE_ELEMENT", "FORMAT_INVALID"}), []LoadedFile{lf}); err != nil {
			t.Errorf("ValidateAllowlist rejected complete [DUPLICATE_ELEMENT, FORMAT_INVALID]: %v", err)
		}
		// Single control char -> [FORMAT_INVALID].
		singleCtrl := ExpectedObservation{
			Op: "write-domain-pips", Binding: "put", EffectiveTenant: "t1",
			Step: ResolvedStep{
				Spec:        StepSpec{Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}},
				PrimaryCall: &Call{Body: json.RawMessage(`[{"name":"subject.b\t","pipType":"TOKEN","type":"STRING","claim":"c3"}]`)},
			},
		}
		if codes, ok := writeControlCharRequiredCodes(singleCtrl); !ok || !slices.Equal(codes, []string{"FORMAT_INVALID"}) {
			t.Errorf("single body control char = (%v, %v), want ([FORMAT_INVALID], true)", codes, ok)
		}
		// Invalid non-control domain "" stops pre-decode before body -> rejected.
		badDom := singleCtrl
		badDom.Step.Spec.Args = map[string]any{"domain": ""}
		if _, ok := writeControlCharRequiredCodes(badDom); ok {
			t.Errorf("writeControlCharRequiredCodes accepted empty non-control domain with body control char")
		}
		// Control-char domain stops before body duplicates -> empty [].
		ctrlDom := ExpectedObservation{
			Op: "write-domain-pips", Binding: "put", EffectiveTenant: "t1",
			Step: ResolvedStep{
				Spec:        StepSpec{Op: "write-domain-pips", Args: map[string]any{"domain": "D\t1"}},
				PrimaryCall: &Call{Body: json.RawMessage(dupAndCtrlBody)},
			},
		}
		if codes, ok := writeControlCharRequiredCodes(ctrlDom); !ok || len(codes) != 0 {
			t.Errorf("control-char domain with duplicate body = (%v, %v), want ([], true)", codes, ok)
		}
	})

	t.Run("500To4xxRequiresR7StructuralCause", func(t *testing.T) {
		mk := func(op, tenant, dom, body string) ExpectedObservation {
			var raw json.RawMessage
			if body != "" {
				raw = json.RawMessage(body)
			}
			args := map[string]any{}
			if dom != "" {
				args["domain"] = dom
			}
			var pc *Call
			if raw != nil {
				pc = &Call{Body: raw}
			}
			return ExpectedObservation{
				Op: op, Binding: "post", EffectiveTenant: tenant,
				Step: ResolvedStep{Spec: StepSpec{Op: op, Args: args}, PrimaryCall: pc},
			}
		}
		// Optional enum level: "bogus" must be REJECTED.
		if writeHas500To4xxFormatInput(mk("assign-permissions", "t1", "", `{"role":"R","mapping":[],"level":"bogus"}`), 400) {
			t.Errorf("writeHas500To4xxFormatInput accepted optional enum level='bogus'")
		}
		// 129-byte printable tenant selector 500->400 must be REJECTED.
		if writeHas500To4xxFormatInput(mk("assign-permissions", strings.Repeat("a", 129), "", `{"role":"R","mapping":[]}`), 400) {
			t.Errorf("writeHas500To4xxFormatInput accepted 129-byte tenant selector for 500->400")
		}
		// Pure R18 CheckStorable oversized number must be REJECTED.
		oversized := strings.Repeat("9", 70)
		if writeHas500To4xxFormatInput(mk("assign-permissions", "t1", "", `{"role":"R","mapping":[],"extra":`+oversized+`}`), 400) {
			t.Errorf("writeHas500To4xxFormatInput accepted pure R18 CheckStorable oversized number")
		}
		// Valid R7 500->4xx causes must be ACCEPTED.
		acceptedCases := []struct {
			name   string
			exp    ExpectedObservation
			status int
		}{
			{"missing_role", mk("assign-permissions", "t1", "", `{"mapping":[]}`), 400},
			{"null_mapping", mk("assign-permissions", "t1", "", `{"role":"R","mapping":null}`), 400},
			{"null_permission", mk("assign-permissions", "t1", "", `{"role":"R","mapping":[{"permission":null}]}`), 400},
			{"null_pip_elem", mk("write-domain-pips", "t1", "D1", `[null]`), 400},
			{"null_policy_elem", mk("write-domain-policies", "t1", "D1", `[null]`), 400},
			{"non_array_root", mk("write-domain-pips", "t1", "D1", `{}`), 400},
			{"malformed_json", mk("assign-permissions", "t1", "", `{bad`), 400},
			{"bodyless_415", mk("assign-permissions", "t1", "", ``), 415},
		}
		for _, tc := range acceptedCases {
			if !writeHas500To4xxFormatInput(tc.exp, tc.status) {
				t.Errorf("writeHas500To4xxFormatInput rejected valid R7 cause %s", tc.name)
			}
		}
	})

	t.Run("OpaqueNestedArrayOrderPreserved", func(t *testing.T) {
		canonBytes := func(raw string) []byte {
			t.Helper()
			b, err := CanonicalJSON(CanonicalExportValue(decodeRawNumberPreserving(json.RawMessage(raw))))
			if err != nil {
				t.Fatalf("CanonicalJSON: %v", err)
			}
			return b
		}
		// GENERAL PIP requestAttributes ordered arrays must NOT be sorted.
		reqA := `{"pips":[{"name":"subject.gen","pipType":"GENERAL","type":"STRING","url":"http://example","tenantId":"t1","requestAttributes":{"coordinates":[10,20],"steps":[{"a":1},{"a":2}]}}]}`
		reqB := `{"pips":[{"name":"subject.gen","pipType":"GENERAL","type":"STRING","url":"http://example","tenantId":"t1","requestAttributes":{"coordinates":[20,10],"steps":[{"a":1},{"a":2}]}}]}`
		reqC := `{"pips":[{"name":"subject.gen","pipType":"GENERAL","type":"STRING","url":"http://example","tenantId":"t1","requestAttributes":{"coordinates":[10,20],"steps":[{"a":2},{"a":1}]}}]}`
		if bytes.Equal(canonBytes(reqA), canonBytes(reqB)) {
			t.Fatalf("requestAttributes scalar array [10,20] vs [20,10] compared equal")
		}
		if bytes.Equal(canonBytes(reqA), canonBytes(reqC)) {
			t.Fatalf("requestAttributes object array order was not preserved")
		}
		// Rule.customPredicate.params array order must be preserved.
		cpA := `{"policySets":[{"policySetId":"ps1","name":"s","type":"CUSTOM","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","tenantId":"t1","policies":[{"policyId":"p1","name":"p","combiningAlgorithm":"PERMIT_OVERRIDES","rules":[{"ruleId":"r1","name":"r","ruleType":"DEFAULT","effect":"ALLOW","customPredicate":{"predicate":"fn","params":{"order":[1,2]}}}]}]}]}`
		cpB := `{"policySets":[{"policySetId":"ps1","name":"s","type":"CUSTOM","status":"ACTIVE","combiningAlgorithm":"PERMIT_OVERRIDES","tenantId":"t1","policies":[{"policyId":"p1","name":"p","combiningAlgorithm":"PERMIT_OVERRIDES","rules":[{"ruleId":"r1","name":"r","ruleType":"DEFAULT","effect":"ALLOW","customPredicate":{"predicate":"fn","params":{"order":[2,1]}}}]}]}]}`
		if bytes.Equal(canonBytes(cpA), canonBytes(cpB)) {
			t.Fatalf("Rule.customPredicate.params array [1,2] vs [2,1] compared equal")
		}
		// Controls: ADR-0114 item 2 order-insensitive collections MUST still sort.
		mapA := `{"pips":[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","tenantId":"t1","productMapping":{"subject.roles":{"R":["p2","p1"]}}}]}`
		mapB := `{"pips":[{"name":"subject.permissions","pipType":"MAPPING","type":"UUID","tenantId":"t1","productMapping":{"subject.roles":{"R":["p1","p2"]}}}]}`
		if !bytes.Equal(canonBytes(mapA), canonBytes(mapB)) {
			t.Fatalf("productMapping leaf permission order was not sorted")
		}
		rpA := `{"level":"product","permissions":[{"permission":"b","pipNames":["p2","p1"]},{"permission":"a","pipNames":["p1"]}]}`
		rpB := `{"level":"product","permissions":[{"permission":"a","pipNames":["p1"]},{"permission":"b","pipNames":["p1","p2"]}]}`
		if !bytes.Equal(canonBytes(rpA), canonBytes(rpB)) {
			t.Fatalf("read-permissions permissions/pipNames order was not sorted")
		}
		obA := `{"obligations":[{"obligationId":"o1","resourceType":"RT","read":{"whitelist":{"fields":["f2","f1"]}},"write":{"whitelist":{"fields":["w2","w1"]}}}]}`
		obB := `{"obligations":[{"obligationId":"o1","resourceType":"RT","read":{"whitelist":{"fields":["f1","f2"]}},"write":{"whitelist":{"fields":["w1","w2"]}}}]}`
		if !bytes.Equal(canonBytes(obA), canonBytes(obB)) {
			t.Fatalf("V3RoleObligation read/write whitelist.fields order was not sorted")
		}
	})

	t.Run("ReadPermissionsAllowsEmptyPermissionString", func(t *testing.T) {
		if err := validateReadResponseEnvelope("read-permissions", 200, []byte(`{"level":"product","permissions":[{"permission":"","pipNames":["subject.permissions"]}]}`)); err != nil {
			t.Errorf("validateReadResponseEnvelope rejected valid empty permission string: %v", err)
		}
		for _, bad := range []string{
			`{"level":"product","permissions":[{"permission":null,"pipNames":["subject.permissions"]}]}`,
			`{"level":"product","permissions":[{"pipNames":["subject.permissions"]}]}`,
			`{"level":"product","permissions":[{"permission":123,"pipNames":["subject.permissions"]}]}`,
		} {
			if err := validateReadResponseEnvelope("read-permissions", 200, []byte(bad)); err == nil {
				t.Errorf("validateReadResponseEnvelope accepted invalid read-permissions body %s", bad)
			}
		}
	})

	t.Run("BlankPipNameUsesRefusedStepsInPass2", func(t *testing.T) {
		trueVal := true
		// Axis 1: earlier widening-refused R8 PIP write in D1 -> POST write-domain-pips to D1 with whitespace-only name " "
		// must NOT fail as conflict-409 because refused step 0 is excluded in Pass 2.
		// Whitespace-only PIP name passes model.ReadPIPs decode and fails validate.PIPs via policyir.NewTree (ELEMENT_UNREADABLE).
		lf1 := LoadedFile{
			Rel: "f65a.json",
			Cases: []SelectedCase{{
				Spec: CaseSpec{ID: "c1"},
				Steps: []ResolvedStep{
					{
						Spec:            StepSpec{Name: "s0", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}, OnRefusal: "continue"},
						EffectiveTenant: "t1",
						ResolvedBinding: "post",
						PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.bad","pipType":"TOKEN","type":"REGULAR","claim":" "}]`)},
						Observations:    []ResolvedObservation{{Key: "f65a.json::c1::s0::status", Kind: "status", GoldenKey: "s0::status"}},
					},
					{
						Spec:            StepSpec{Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}, OnRefusal: "continue"},
						EffectiveTenant: "t1",
						ResolvedBinding: "post",
						PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":" ","pipType":"TOKEN","type":"REGULAR","claim":"sub"}]`)},
						Observations:    []ResolvedObservation{{Key: "f65a.json::c1::s1::status", Kind: "status", GoldenKey: "s1::status"}},
					},
				},
			}},
			Golden: map[string]map[string]json.RawMessage{
				"c1": {"s0::status": json.RawMessage(`{"status":201}`), "s1::status": json.RawMessage(`{"status":201}`)},
			},
		}
		ad1 := &AllowedDifferences{
			Departures: []DepartureEntry{
				{
					Observation: "f65a.json::c1::s0::status", DepartureClass: "r8_pip_structural", Kind: MismatchStatus,
					WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
					ADR: "ADR-0112 R8", WidensAccess: &trueVal, Reason: "blank claim refused",
				},
				{
					Observation: "f65a.json::c1::s1::status", DepartureClass: "r7_write_blank_required_string", Kind: MismatchStatus,
					WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("ELEMENT_UNREADABLE"),
					ADR: "ADR-0112 R7", WidensAccess: &trueVal, Reason: "whitespace-only name refused",
				},
			},
		}
		if _, err := validateTestAllowlist(t, ad1, []LoadedFile{lf1}); err != nil {
			t.Errorf("Axis 1: ValidateAllowlist falsely rejected blank-name POST after refused R8 write: %v", err)
		}

		// Axis 2: earlier widening-refused R8 HEADER PIP subject.h -> PUT write-domain-pips with whitespace-only name " "
		// and sibling GENERAL PIP referencing ${subject.h} produces BOTH ELEMENT_UNREADABLE and PIP_NOT_DECLARED.
		lf2 := LoadedFile{
			Rel: "f65b.json",
			Cases: []SelectedCase{{
				Spec: CaseSpec{ID: "c1"},
				Steps: []ResolvedStep{
					{
						Spec:            StepSpec{Name: "s0", Op: "write-domain-pips", Args: map[string]any{"domain": "D1"}, OnRefusal: "continue"},
						EffectiveTenant: "t1",
						ResolvedBinding: "put",
						PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"subject.h","pipType":"HEADER","type":"REGULAR","header":" "}]`)},
						Observations:    []ResolvedObservation{{Key: "f65b.json::c1::s0::status", Kind: "status", GoldenKey: "s0::status"}},
					},
					{
						Spec:            StepSpec{Name: "s1", Op: "write-domain-pips", Args: map[string]any{"domain": "D2"}, OnRefusal: "continue"},
						EffectiveTenant: "t1",
						ResolvedBinding: "put",
						PrimaryCall: &Call{Body: json.RawMessage(`[
							{"name":" ","pipType":"TOKEN","type":"REGULAR","claim":"sub"},
							{"name":"subject.gen","pipType":"GENERAL","type":"REGULAR","url":"http://example","requestAttributes":{"h":"${subject.h}"}}
						]`)},
						Observations: []ResolvedObservation{{Key: "f65b.json::c1::s1::status", Kind: "status", GoldenKey: "s1::status"}},
					},
				},
			}},
			Golden: map[string]map[string]json.RawMessage{
				"c1": {"s0::status": json.RawMessage(`{"status":201}`), "s1::status": json.RawMessage(`{"status":201}`)},
			},
		}
		mkAD2 := func(s1Codes []string) *AllowedDifferences {
			return &AllowedDifferences{
				Departures: []DepartureEntry{
					{
						Observation: "f65b.json::c1::s0::status", DepartureClass: "r8_pip_structural", Kind: MismatchStatus,
						WantStatus: 201, GotStatus: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID"),
						ADR: "ADR-0112 R8", WidensAccess: &trueVal, Reason: "blank header refused",
					},
					{
						Observation: "f65b.json::c1::s1::status", DepartureClass: "r7_write_blank_required_string", Kind: MismatchStatus,
						WantStatus: 201, GotStatus: 400, GotErrorCodes: StrictStringSlice{Present: true, Values: s1Codes},
						ADR: "ADR-0112 R7", WidensAccess: &trueVal, Reason: "blank name + undeclared ref",
					},
				},
			}
		}
		if _, err := validateTestAllowlist(t, mkAD2([]string{"ELEMENT_UNREADABLE"}), []LoadedFile{lf2}); err == nil {
			t.Errorf("Axis 2: ValidateAllowlist accepted [ELEMENT_UNREADABLE] alone when PIP_NOT_DECLARED also fired")
		}
		if _, err := validateTestAllowlist(t, mkAD2([]string{"ELEMENT_UNREADABLE", "PIP_NOT_DECLARED"}), []LoadedFile{lf2}); err != nil {
			t.Errorf("Axis 2: ValidateAllowlist rejected complete [ELEMENT_UNREADABLE, PIP_NOT_DECLARED]: %v", err)
		}
	})
}

func TestGeneratedIDTracker_RejectsSubstitutedUUIDsAcrossRequests(t *testing.T) {
	const (
		setID      = "6065e3ec-8798-462d-453e-6a3d066573a2"
		polUUID1   = "11111111-1111-4111-8111-111111111111"
		polUUID2   = "22222222-2222-4222-8222-222222222222"
		rulUUID1   = "33333333-3333-4333-8333-333333333333"
		rulUUID2   = "44444444-4444-4444-8444-444444444444"
		tenant     = "parity-gen-id-stability"
		exportMeta = `"hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","lastModificationTimestamp":"2026-01-01T00:00:00.000000"`
	)
	importBody := json.RawMessage(`[{
		"policySetId":"` + setID + `",
		"name":"s1",
		"combiningAlgorithm":"DENY_UNLESS_PERMIT",
		"target":"resourceType == 'ORDER'",
		"policySets":[],
		"policies":[{
			"name":"p1",
			"combiningAlgorithm":"DENY_UNLESS_PERMIT",
			"target":"true",
			"rules":[{
				"name":"r1",
				"target":"operation == 'READ'",
				"condition":"true",
				"effect":"ALLOW"
			}]
		}],
		"status":"ACTIVE"
	}]`)
	var expanded any
	if err := json.Unmarshal(importBody, &expanded); err != nil {
		t.Fatalf("unmarshal importBody: %v", err)
	}
	genIDs := CaseGeneratedIDs([]any{expanded})

	makeCaseFile := func() LoadedFile {
		return LoadedFile{
			Rel: "gen-id-stability.json",
			Cases: []SelectedCase{{
				FileRel:      "gen-id-stability.json",
				Spec:         CaseSpec{ID: "c1"},
				CaseTenant:   tenant,
				GeneratedIDs: genIDs,
				Steps: []ResolvedStep{{
					Spec:            StepSpec{Name: "w1", Op: "import-sets"},
					OpKind:          "write",
					ResolvedBinding: "post",
					EffectiveTenant: tenant,
					PrimaryCall: &Call{
						Op: "import-sets", Binding: "post", Method: http.MethodPost,
						Path: "/access/v1/config/import", Body: importBody,
					},
					Observations: []ResolvedObservation{
						{Key: "gen-id-stability.json::c1::w1::status", Kind: "status", GoldenKey: "w1::status"},
						{
							Key: "gen-id-stability.json::c1::w1::read-raw:read-config-sets", Kind: "read-raw",
							ReadOp: "read-config-sets", GoldenKey: "w1::read-raw:read-config-sets",
							ReadCall: &Call{
								Op: "read-config-sets", Binding: "get", Method: http.MethodGet,
								Path: "/access/v3/config/policySets",
							},
						},
					},
				}},
			}},
			Golden: GoldenBundle{"c1": {
				"w1::status": json.RawMessage(`{"status":200}`),
				"w1::read-raw:read-config-sets": json.RawMessage(`{"status":200,"body":{"policySets":[{
					"policySetId":"` + setID + `","name":"s1","tenantId":"` + tenant + `","type":"DEFAULT",
					"combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"resourceType == 'ORDER'",
					"status":"ACTIVE","policySets":[],
					"policies":[{
						"policyId":"<generated UUID>","name":"p1","tenantId":"` + tenant + `",
						"combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true",
						"rules":[{
							"ruleId":"<generated UUID>","name":"r1","tenantId":"` + tenant + `","ruleType":"BACKEND",
							"target":"operation == 'READ'","condition":"true","effect":"ALLOW"
						}]
					}]
				}]}}`),
			}},
		}
	}

	makeImportResp := func(pID, rID string) []byte {
		return []byte(`[{
			"policySetId":"` + setID + `","name":"s1","type":"DEFAULT","combiningAlgorithm":"DENY_UNLESS_PERMIT",
			"target":"resourceType == 'ORDER'","status":"ACTIVE","policySets":[],
			"policies":[{
				"policyId":"` + pID + `","name":"p1","tenantId":"` + tenant + `","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true",
				"rules":[{"ruleId":"` + rID + `","name":"r1","tenantId":"` + tenant + `","ruleType":"BACKEND","target":"operation == 'READ'","condition":"true","effect":"ALLOW"}]
			}]
		}]`)
	}
	makeExportResp := func(pID, rID string) []byte {
		return []byte(`{` + exportMeta + `,"policySets":[{
			"policySetId":"` + setID + `","name":"s1","tenantId":"` + tenant + `","type":"DEFAULT",
			"combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"resourceType == 'ORDER'",
			"status":"ACTIVE","policySets":[],
			"policies":[{
				"policyId":"` + pID + `","name":"p1","tenantId":"` + tenant + `","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true",
				"rules":[{"ruleId":"` + rID + `","name":"r1","tenantId":"` + tenant + `","ruleType":"BACKEND","target":"operation == 'READ'","condition":"true","effect":"ALLOW"}]
			}]
		}]}`)
	}

	t.Run("stable_uuids_across_import_and_export_pass", func(t *testing.T) {
		lf := makeCaseFile()
		_, byKey, err := ExpectedObservations([]LoadedFile{lf})
		if err != nil {
			t.Fatalf("ExpectedObservations: %v", err)
		}
		fr := RunFile(context.Background(), lf, byKey, "tok", func(_ context.Context, req *http.Request) (HTTPResponse, error) {
			if req.Method == http.MethodPost {
				return HTTPResponse{Status: 200, ContentType: "application/json", Body: makeImportResp(polUUID1, rulUUID1)}, nil
			}
			// Uppercase hex on export still represents the same UUID.
			return HTTPResponse{Status: 200, ContentType: "application/json", Body: makeExportResp(strings.ToUpper(polUUID1), rulUUID1)}, nil
		}, nil, nil)
		if len(fr.Failures) != 0 || len(fr.Unmatched) != 0 {
			t.Errorf("RunFile(stable generated UUIDs) = (failures=%v, unmatched=%v), want empty", fr.Failures, fr.Unmatched)
		}
	})

	t.Run("substituted_policy_or_rule_uuid_fails_before_masking", func(t *testing.T) {
		lf := makeCaseFile()
		_, byKey, err := ExpectedObservations([]LoadedFile{lf})
		if err != nil {
			t.Fatalf("ExpectedObservations: %v", err)
		}
		fr := RunFile(context.Background(), lf, byKey, "tok", func(_ context.Context, req *http.Request) (HTTPResponse, error) {
			if req.Method == http.MethodPost {
				return HTTPResponse{Status: 200, ContentType: "application/json", Body: makeImportResp(polUUID1, rulUUID1)}, nil
			}
			return HTTPResponse{Status: 200, ContentType: "application/json", Body: makeExportResp(polUUID2, rulUUID1)}, nil
		}, nil, nil)
		if len(fr.Failures) != 1 || !strings.Contains(fr.Failures[0], "policyId") || !strings.Contains(fr.Failures[0], polUUID1) || !strings.Contains(fr.Failures[0], polUUID2) {
			t.Errorf("RunFile(substituted policyId) failures = %v, want 1 failure naming policyId, %s, and %s", fr.Failures, polUUID1, polUUID2)
		}
	})

	t.Run("substituted_uuid_across_two_reads_and_rebind_on_rewrite_or_delete", func(t *testing.T) {
		tracker := NewGeneratedIDTracker(genIDs)
		if err := tracker.VerifyRead("r1", tenant, makeExportResp(polUUID1, rulUUID1)); err != nil {
			t.Fatalf("VerifyRead(r1) = %v, want nil", err)
		}
		if err := tracker.VerifyRead("r2", tenant, makeExportResp(polUUID1, rulUUID2)); err == nil || !strings.Contains(err.Error(), "ruleId") {
			t.Errorf("VerifyRead(r2 substituted ruleId) = %v, want ruleId stability error", err)
		}
		// Re-importing without explicit child IDs legitimately re-binds to the fresh UUIDs.
		if err := tracker.RecordPrimaryWrite("w2", "import-sets", tenant, importBody, makeImportResp(polUUID2, rulUUID2)); err != nil {
			t.Fatalf("RecordPrimaryWrite(w2 re-import) = %v, want nil", err)
		}
		if err := tracker.VerifyRead("r3", tenant, makeExportResp(polUUID2, rulUUID2)); err != nil {
			t.Errorf("VerifyRead(r3 after re-import) = %v, want nil", err)
		}
		// Deleting clears tenant bindings so a later recreate can generate new UUIDs.
		if err := tracker.RecordPrimaryWrite("del", "delete-set", tenant, nil, nil); err != nil {
			t.Fatalf("RecordPrimaryWrite(del) = %v, want nil", err)
		}
		if err := tracker.VerifyRead("r4", tenant, makeExportResp(polUUID1, rulUUID1)); err != nil {
			t.Errorf("VerifyRead(r4 after delete) = %v, want nil", err)
		}
	})
}

func TestAllowlistHelpersAndNumberCanonicalization(t *testing.T) {
	t.Run("policySetHasStructuralFormatCause_all_branches", func(t *testing.T) {
		const validUUID = "11111111-1111-4111-8111-111111111111"
		cases := []struct {
			name string
			obj  map[string]any
			want bool
		}{
			{"valid_nested", map[string]any{
				"policySetId": validUUID,
				"policies":    []any{map[string]any{"policyId": validUUID, "rules": []any{map[string]any{"ruleId": validUUID}}}},
				"policySets":  []any{map[string]any{"policySetId": validUUID}},
			}, false},
			{"malformed_policySetId", map[string]any{"policySetId": "bad-id"}, true},
			{"non_array_policies", map[string]any{"policies": "not-array"}, true},
			{"non_object_policy", map[string]any{"policies": []any{"bad"}}, true},
			{"malformed_policyId", map[string]any{"policies": []any{map[string]any{"policyId": "bad-id"}}}, true},
			{"non_array_rules", map[string]any{"policies": []any{map[string]any{"rules": 42}}}, true},
			{"non_object_rule", map[string]any{"policies": []any{map[string]any{"rules": []any{true}}}}, true},
			{"malformed_ruleId", map[string]any{"policies": []any{map[string]any{"rules": []any{map[string]any{"ruleId": "bad-id"}}}}}, true},
			{"non_array_policySets", map[string]any{"policySets": map[string]any{}}, true},
			{"non_object_nested_policySet", map[string]any{"policySets": []any{123}}, true},
			{"malformed_nested_policySet", map[string]any{"policySets": []any{map[string]any{"policySetId": "bad-id"}}}, true},
		}
		for _, tc := range cases {
			if got := policySetHasStructuralFormatCause(tc.obj); got != tc.want {
				t.Errorf("policySetHasStructuralFormatCause(%s) = %v, want %v", tc.name, got, tc.want)
			}
		}
	})

	t.Run("transitionStatus_and_simulateCommittedTenantPolicySets", func(t *testing.T) {
		for _, tc := range []struct {
			in   string
			want string
			ok   bool
		}{
			{"activate", "ACTIVE", true},
			{"DEACTIVATE", "INACTIVE", true},
			{" draft ", "DRAFT", true},
			{"archive", "ARCHIVED", true},
			{"unknown", "", false},
		} {
			got, ok := transitionStatus(tc.in)
			if got != tc.want || ok != tc.ok {
				t.Errorf("transitionStatus(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
			}
		}

		const setID = "11111111-1111-4111-8111-111111111111"
		lf := LoadedFile{
			Rel: "sim.json",
			Cases: []SelectedCase{{
				Spec: CaseSpec{ID: "c1"},
				Steps: []ResolvedStep{
					{
						Spec:            StepSpec{Name: "w-dom", Op: "write-domain-policies", Args: map[string]any{"domain": "D1"}},
						EffectiveTenant: "t1",
						PrimaryCall:     &Call{Body: json.RawMessage(`[{"name":"p1","resourceType":"ORDER","component":"c1","operation":"READ","roles":["R1"],"effect":"ALLOW"}]`)},
						Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "w-dom::status"}},
					},
					{
						Spec:            StepSpec{Name: "w-dom2", Op: "write-domain-policies", Args: map[string]any{"domain": "D1"}},
						EffectiveTenant: "t1",
						PrimaryCall:     &Call{Body: json.RawMessage(`[]`)},
						Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "w-dom2::status"}},
					},
					{
						Spec:            StepSpec{Name: "w-imp", Op: "import-sets"},
						EffectiveTenant: "t1",
						PrimaryCall:     &Call{Body: json.RawMessage(`[{"policySetId":"` + setID + `","name":"s1","combiningAlgorithm":"DENY_UNLESS_PERMIT","target":"true","status":"ACTIVE","policySets":[],"policies":[]}]`)},
						Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "w-imp::status"}},
					},
					{
						Spec:            StepSpec{Name: "w-deact", Op: "change-set-status", Args: map[string]any{"id": setID, "transition": "deactivate"}},
						EffectiveTenant: "t1",
						PrimaryCall:     &Call{},
						Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "w-deact::status"}},
					},
					{
						Spec:            StepSpec{Name: "w-del", Op: "delete-set", Args: map[string]any{"id": setID}},
						EffectiveTenant: "t1",
						PrimaryCall:     &Call{},
						Observations:    []ResolvedObservation{{Kind: "status", GoldenKey: "w-del::status"}},
					},
				},
			}},
			Golden: GoldenBundle{"c1": {
				"w-dom::status":  json.RawMessage(`{"status":201}`),
				"w-dom2::status": json.RawMessage(`{"status":201}`),
				"w-imp::status":   json.RawMessage(`{"status":200}`),
				"w-deact::status": json.RawMessage(`{"status":200}`),
				"w-del::status":   json.RawMessage(`{"status":200}`),
			}},
		}
		afterDeact := simulateCommittedTenantPolicySets(lf, 0, 4, "t1", nil)
		if st, ok := afterDeact[setID]; !ok || st.status != "INACTIVE" {
			t.Errorf("simulateCommittedTenantPolicySets(after deactivate) = %+v, want INACTIVE set %s", afterDeact, setID)
		}
		afterDel := simulateCommittedTenantPolicySets(lf, 0, 5, "t1", nil)
		if len(afterDel) != 0 {
			t.Errorf("simulateCommittedTenantPolicySets(after delete) = %+v, want empty", afterDel)
		}
	})

	t.Run("canonicalizeJSONNumber_and_read_context_helpers", func(t *testing.T) {
		for _, tc := range []struct {
			in, want string
		}{
			{"", ""},
			{"-0.0", "0"},
			{"+1.500e2", "150"},
			{"1.250", "1.25"},
			{"5e-3", "0.005"},
			{"-1e200", "-1e200"},
			{"1.23e200", "1.23e200"},
			{"1e99999999999999999999", "1e99999999999999999999"},
		} {
			if got := string(canonicalizeJSONNumber(json.Number(tc.in))); got != tc.want {
				t.Errorf("canonicalizeJSONNumber(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}

		if got := readOpArrayElementContext("read-domain-sets"); got != canonPolicySet {
			t.Errorf("readOpArrayElementContext(read-domain-sets) = %v, want canonPolicySet", got)
		}
		if got := readOpArrayElementContext("read-domain-obligations"); got != canonObligation {
			t.Errorf("readOpArrayElementContext(read-domain-obligations) = %v, want canonObligation", got)
		}
		if got := readOpRootContext("read-set"); got != canonPolicySet {
			t.Errorf("readOpRootContext(read-set) = %v, want canonPolicySet", got)
		}
		if got := readOpRootContext("read-domain-sets"); got != canonPolicySetList {
			t.Errorf("readOpRootContext(read-domain-sets) = %v, want canonPolicySetList", got)
		}
		if got := readOpRootContext("read-domain-obligations"); got != canonObligationList {
			t.Errorf("readOpRootContext(read-domain-obligations) = %v, want canonObligationList", got)
		}

		if out := NarrowStepRead(500, []byte(`{"error":"x"}`), nil); out.Status != 500 || out.Body != nil {
			t.Errorf("NarrowStepRead(500) = %+v, want status=500 nil body", out)
		}
		if out := NarrowStepRead(200, []byte(`not-json`), nil); out.Body != "not-json" {
			t.Errorf("NarrowStepRead(not-json) = %+v, want raw string", out)
		}
		if out := NarrowStepRead(200, []byte(`[{"name":"subject.a","tenantId":"t1"}]`), []string{"subject.a"}); len(out.KeptTenants) != 1 || out.KeptTenants[0] != "t1" {
			t.Errorf("NarrowStepRead(array) KeptTenants = %v, want [t1]", out.KeptTenants)
		}
	})

	t.Run("ValidateExpectedErrorCodes_and_loaders_reject_invalid_inputs", func(t *testing.T) {
		byKey := map[string]ExpectedObservation{
			"k400": {Key: "k400", GoldenRaw: json.RawMessage(`{"status":400}`)},
			"k200": {Key: "k200", GoldenRaw: json.RawMessage(`{"status":200}`)},
			"kbad": {Key: "kbad", GoldenRaw: json.RawMessage(`not-json`)},
		}
		badManifests := []ExpectedErrorCodesManifest{
			{Observations: []ExpectedErrorCodeEntry{{}}},
			{Observations: []ExpectedErrorCodeEntry{{Observation: "k400", Status: 400, GotErrorCodes: ExplicitCodes()}, {Observation: "k400", Status: 400, GotErrorCodes: ExplicitCodes()}}},
			{Observations: []ExpectedErrorCodeEntry{{Observation: "missing", Status: 400, GotErrorCodes: ExplicitCodes()}}},
			{Observations: []ExpectedErrorCodeEntry{{Observation: "k400", Status: 400}}},
			{Observations: []ExpectedErrorCodeEntry{{Observation: "k400", Status: 200, GotErrorCodes: ExplicitCodes()}}},
			{Observations: []ExpectedErrorCodeEntry{{Observation: "kbad", Status: 400, GotErrorCodes: ExplicitCodes()}}},
			{Observations: []ExpectedErrorCodeEntry{{Observation: "k200", Status: 400, GotErrorCodes: ExplicitCodes()}}},
			{Observations: []ExpectedErrorCodeEntry{{Observation: "k400", Status: 404, GotErrorCodes: ExplicitCodes()}}},
			{Observations: []ExpectedErrorCodeEntry{{Observation: "k400", Status: 400, GotErrorCodes: ExplicitCodes("UNKNOWN_CODE")}}},
			{Observations: []ExpectedErrorCodeEntry{{Observation: "k400", Status: 400, GotErrorCodes: ExplicitCodes("FORMAT_INVALID", "DUPLICATE_ELEMENT")}}},
		}
		for i, m := range badManifests {
			if _, err := ValidateExpectedErrorCodes(m, byKey); err == nil {
				t.Errorf("ValidateExpectedErrorCodes(invalid case %d) = nil, want error", i)
			}
		}
		if got, err := ValidateExpectedErrorCodes(ExpectedErrorCodesManifest{
			Observations: []ExpectedErrorCodeEntry{{Observation: "k400", Status: 400, GotErrorCodes: ExplicitCodes()}},
		}, byKey); err != nil || len(got) != 1 || got["k400"] != nil {
			t.Errorf("ValidateExpectedErrorCodes(empty codes) = (%v, %v), want map[k400:nil]", got, err)
		}

		tmpDir := t.TempDir()
		badJSON := filepath.Join(tmpDir, "bad.json")
		if err := os.WriteFile(badJSON, []byte(`{bad`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOperations(filepath.Join(tmpDir, "missing.json")); err == nil {
			t.Errorf("LoadOperations(missing) = nil, want error")
		}
		if _, err := LoadOperations(badJSON); err == nil {
			t.Errorf("LoadOperations(bad JSON) = nil, want error")
		}
		if _, err := LoadCaseFile(filepath.Join(tmpDir, "missing.json")); err == nil {
			t.Errorf("LoadCaseFile(missing) = nil, want error")
		}
		if _, err := LoadCaseFile(badJSON); err == nil {
			t.Errorf("LoadCaseFile(bad JSON) = nil, want error")
		}
		if _, err := LoadGoldenBundle(filepath.Join(tmpDir, "missing.json")); err == nil {
			t.Errorf("LoadGoldenBundle(missing) = nil, want error")
		}
		if _, err := LoadGoldenBundle(badJSON); err == nil {
			t.Errorf("LoadGoldenBundle(bad JSON) = nil, want error")
		}
	})
}
