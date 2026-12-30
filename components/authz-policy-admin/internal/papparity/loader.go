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
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// DefaultTenant is the recording stand default tenant when a file, case, and
// step omit tenant selection.
const DefaultTenant = "default"

// FixtureFiles lists the exact 58 frozen case and golden relative paths in
// replay order.
var FixtureFiles = []string{
	"round45/tenant-domain.json",
	"round45/tenant-fresh.json",
	"round47/paporacle-may.json",
	"round47/paporacle-must.json",
	"round47/paporacle-should.json",
	"round48/papstate-must.json",
	"round48/papstate-should.json",
	"round49/papmeta-may.json",
	"round49/papmeta-must.json",
	"round49/papmeta-should.json",
	"round50/papfields-must.json",
	"round50/papfields-should.json",
	"round50/papident-may.json",
	"round50/papident-must.json",
	"round50/papident-should.json",
	"round51/papident-must.json",
	"round52/papident-must.json",
	"round52/papident-should.json",
	"round53/papseq-may.json",
	"round53/papseq-must.json",
	"round53/papseq-should.json",
	"round54/papfields-may.json",
	"round54/papfields-must.json",
	"round54/papfields-should.json",
	"round54/papseq-may.json",
	"round54/papseq-must.json",
	"round54/papseq-should.json",
	"round54/papstate-must.json",
	"round55/papstatus-must.json",
	"round55/papstatus-should.json",
	"round56/claims-filter-groups.json",
	"round57/papexport-must.json",
	"round58/fields-assign.json",
	"round59/diff2pap-must.json",
	"round59/diff2pap-should.json",
	"round65/diff2pap-may.json",
	"round65/diff2pap-must.json",
	"round65/diff2pap-should.json",
	"round65/open-gaps.json",
	"round65/open-misc.json",
	"round65/open-survivors.json",
	"round65/papfields-may.json",
	"round65/papfields-must.json",
	"round65/papfields-should.json",
	"round65/papseq-may.json",
	"round65/papseq-must.json",
	"round66/open-gaps.json",
	"round66/open-survivors.json",
	"round66/papfields-may.json",
	"round66/papfields-should.json",
	"round66/papmeta-must.json",
	"round66/papmeta-should.json",
	"round67/fields-assign.json",
	"round67/open-single.json",
	"round69/scope-querydsl.json",
	"round71/open-gaps.json",
	"round71/papmeta-should.json",
	"round76/axes-179.json",
}

// OpBinding pairs a PAP operation name with its resolved binding name.
type OpBinding struct {
	Op      string
	Binding string
}

// SupportedOperationBindings is the closed 12-entry set of PAP operation and
// binding pairs replayed by this package.
var SupportedOperationBindings = map[OpBinding]bool{
	{Op: "write-domain-pips", Binding: "put"}:     true,
	{Op: "write-domain-pips", Binding: "post"}:    true,
	{Op: "write-domain-policies", Binding: "put"}: true,
	{Op: "import-sets", Binding: "post"}:          true,
	{Op: "import-pips", Binding: "post"}:          true,
	{Op: "delete-set", Binding: "delete"}:         true,
	{Op: "assign-permissions", Binding: "post"}:   true,
	{Op: "change-set-status", Binding: "post"}:    true,
	{Op: "read-config-sets", Binding: "get"}:      true,
	{Op: "read-config-pips", Binding: "get"}:      true,
	{Op: "read-domain-pips", Binding: "get"}:      true,
	{Op: "read-permissions", Binding: "get"}:      true,
}

// Operation is one PAP operation entry in pap-operations.json.
type Operation struct {
	Kind     string             `json:"kind"`
	Bindings map[string]Binding `json:"bindings"`
}

// Binding is one HTTP endpoint binding in pap-operations.json.
type Binding struct {
	Method string              `json:"method"`
	Path   string              `json:"path"`
	Query  []string            `json:"query"`
	Tier   string              `json:"tier"`
	Golden string              `json:"golden"`
	Args   map[string][]string `json:"args"`
}

// OperationsTable maps PAP operation names to their definitions.
type OperationsTable map[string]Operation

// CaseFile is the decoded JSON structure of one parity case file.
type CaseFile struct {
	ResourceTypePrefix string     `json:"resourceTypePrefix"`
	Tenant             string     `json:"tenant"`
	Cases              []CaseSpec `json:"cases"`
}

// CaseSpec is one case entry in a [CaseFile].
type CaseSpec struct {
	ID           string          `json:"id"`
	ResourceType string          `json:"resourceType"`
	Tenant       string          `json:"tenant"`
	Sets         json.RawMessage `json:"sets"`
	Steps        []StepSpec      `json:"steps"`
}

// StepSpec is one step inside a sequence [CaseSpec].
type StepSpec struct {
	Name      string          `json:"name"`
	Op        string          `json:"op"`
	Binding   string          `json:"binding"`
	Args      map[string]any  `json:"args"`
	Body      json.RawMessage `json:"body"`
	Observe   []string        `json:"observe"`
	OnRefusal string          `json:"onRefusal"`
	Markers   []string        `json:"markers"`
	Tenant    *string         `json:"tenant"`
}

// Observation is one parsed entry of [StepSpec.Observe].
type Observation struct {
	Kind string
	Arg  string
}

// Call is one resolved HTTP request before tenant_id injection and header
// construction.
type Call struct {
	Op      string
	Binding string
	Method  string
	Path    string
	Query   url.Values
	Body    json.RawMessage
}

// GoldenBundle maps case ID to golden key to raw JSON golden outcome.
type GoldenBundle map[string]map[string]json.RawMessage

// PolicyLoadOutcome is the golden shape of a status observation. Message uses
// json.RawMessage because frozen goldens store both JSON strings and JSON
// objects in that field.
type PolicyLoadOutcome struct {
	Status  int             `json:"status"`
	Message json.RawMessage `json:"message,omitempty"`
}

// PapErrorOutcome is the golden shape of an error-class observation.
type PapErrorOutcome struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// PapReadOutcome is the golden shape of a narrowed read observation.
type PapReadOutcome struct {
	Status      int      `json:"status"`
	Body        any      `json:"body,omitempty"`
	KeptTenants []string `json:"keptTenants,omitempty"`
}

// PapReadRawOutcome is the golden shape of a raw read observation.
type PapReadRawOutcome struct {
	Status int `json:"status"`
	Body   any `json:"body,omitempty"`
}

// ResolvedObservation is one PAP observation belonging to a [ResolvedStep].
type ResolvedObservation struct {
	Key       string
	Kind      string
	ReadOp    string
	GoldenKey string
	ReadCall  *Call
}

// ResolvedStep is a validated, resolved step inside a [SelectedCase].
type ResolvedStep struct {
	Spec            StepSpec
	OpKind          string
	ResolvedBinding string
	GoldenDir       string
	EffectiveTenant string
	Markers         []string
	PrimaryCall     *Call
	Observations    []ResolvedObservation
}

// SelectedCase is a whole sequence case selected for PAP parity replay,
// preserving the file's original case order.
type SelectedCase struct {
	FileRel      string
	IndexInFile  int
	Spec         CaseSpec
	ResourceType string
	CaseTenant   string
	Markers      []string
	GeneratedIDs GeneratedIDs
	Steps        []ResolvedStep
}

// LoadedFile holds one fixture file's selected cases and frozen golden bundle.
type LoadedFile struct {
	Rel    string
	File   CaseFile
	Cases  []SelectedCase
	Golden GoldenBundle
}

// ExpectedObservation indexes one PAP observation across the loaded corpus.
type ExpectedObservation struct {
	Key             string
	FileRel         string
	CaseIndex       int
	StepIndex       int
	ObsIndex        int
	CaseID          string
	StepName        string
	ObsKind         string
	Op              string
	Binding         string
	ReadOp          string
	EffectiveTenant string
	GoldenKey       string
	GoldenRaw       json.RawMessage
	Step            ResolvedStep
	Case            SelectedCase
}

var pathParamPattern = regexp.MustCompile(`\{(\w+)\}`)

// LoadOperations reads pap-operations.json from path.
func LoadOperations(path string) (OperationsTable, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read operations %s: %w", path, err)
	}
	var table struct {
		Ops OperationsTable `json:"ops"`
	}
	if err := json.Unmarshal(data, &table); err != nil {
		return nil, fmt.Errorf("parse operations %s: %w", path, err)
	}
	if len(table.Ops) == 0 {
		return nil, fmt.Errorf("operations table %s has no ops", path)
	}
	return table.Ops, nil
}

// LoadCaseFile reads one parity case file from path.
func LoadCaseFile(path string) (CaseFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return CaseFile{}, fmt.Errorf("read case file %s: %w", path, err)
	}
	var cf CaseFile
	if err := json.Unmarshal(data, &cf); err != nil {
		return CaseFile{}, fmt.Errorf("parse case file %s: %w", path, err)
	}
	return cf, nil
}

// LoadGoldenBundle reads one frozen golden bundle from path.
func LoadGoldenBundle(path string) (GoldenBundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read golden bundle %s: %w", path, err)
	}
	var g GoldenBundle
	if err := json.Unmarshal(data, &g); err != nil {
		return nil, fmt.Errorf("parse golden bundle %s: %w", path, err)
	}
	return g, nil
}

// LoadCorpus loads pap-operations.json and all 58 case and golden files under
// testdataDir in [FixtureFiles] order.
func LoadCorpus(testdataDir string) (OperationsTable, []LoadedFile, error) {
	ops, err := LoadOperations(filepath.Join(testdataDir, "pap-operations.json"))
	if err != nil {
		return nil, nil, err
	}
	files := make([]LoadedFile, 0, len(FixtureFiles))
	for _, rel := range FixtureFiles {
		cf, err := LoadCaseFile(filepath.Join(testdataDir, "cases", rel))
		if err != nil {
			return nil, nil, err
		}
		gb, err := LoadGoldenBundle(filepath.Join(testdataDir, "golden", rel))
		if err != nil {
			return nil, nil, err
		}
		selected, err := SelectCases(ops, rel, cf)
		if err != nil {
			return nil, nil, fmt.Errorf("select cases in %s: %w", rel, err)
		}
		files = append(files, LoadedFile{
			Rel:    rel,
			File:   cf,
			Cases:  selected,
			Golden: gb,
		})
	}
	return ops, files, nil
}

// BindingOf resolves name in op.Bindings, or when name is empty returns the
// first binding in sorted key order with Tier "primary", falling back to Tier
// "contract".
func BindingOf(op Operation, name string) (Binding, string, bool) {
	if name != "" {
		b, ok := op.Bindings[name]
		return b, name, ok
	}
	for _, tier := range []string{"primary", "contract"} {
		for _, k := range slices.Sorted(maps.Keys(op.Bindings)) {
			if op.Bindings[k].Tier == tier {
				return op.Bindings[k], k, true
			}
		}
	}
	return Binding{}, "", false
}

// ParseObservation splits a step observation entry at the first colon.
func ParseObservation(text string) Observation {
	kind, arg, _ := strings.Cut(text, ":")
	return Observation{Kind: kind, Arg: arg}
}

// StepObserve returns the observations declared on st, or the default
// observation for op.Kind when st.Observe is empty.
func StepObserve(st StepSpec, op Operation) []string {
	if len(st.Observe) > 0 {
		return st.Observe
	}
	if op.Kind == "read" {
		return []string{"read:" + st.Op}
	}
	return []string{"status"}
}

// CaseResourceType returns c.ResourceType when set, or derives the resource
// type from prefix and c.ID.
func CaseResourceType(prefix string, c CaseSpec) string {
	if c.ResourceType != "" {
		return c.ResourceType
	}
	return prefix + strings.ToUpper(strings.ReplaceAll(c.ID, "-", "_"))
}

// EffectiveTenant returns the effective tenant_id using step > case > file >
// [DefaultTenant] precedence.
func EffectiveTenant(fileTenant, caseTenant string, stepTenant *string) string {
	if stepTenant != nil && *stepTenant != "" {
		return *stepTenant
	}
	if caseTenant != "" {
		return caseTenant
	}
	if fileTenant != "" {
		return fileTenant
	}
	return DefaultTenant
}

func resourceTypeReplacer(rt string) *strings.Replacer {
	return strings.NewReplacer("{{resourceType}}", rt, "{{resourceTypeLowerCase}}", strings.ToLower(rt))
}

// ArgText formats a step argument value with resource-type placeholder
// expansion for strings and lowercase boolean formatting for booleans.
func ArgText(v any, rt string) string {
	switch x := v.(type) {
	case string:
		return resourceTypeReplacer(rt).Replace(x)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(v)
	}
}

// StepMarkers returns the markers used to narrow a read observation on st.
func StepMarkers(caseID, rt string, st StepSpec) []string {
	markers := make([]string, 0, 2+len(st.Markers)+len(st.Args))
	markers = append(markers, caseID, rt)
	markers = append(markers, st.Markers...)
	for _, k := range slices.Sorted(maps.Keys(st.Args)) {
		if s, ok := st.Args[k].(string); ok {
			markers = append(markers, resourceTypeReplacer(rt).Replace(s))
		}
	}
	return markers
}

// CaseMarkers returns the deduplicated union of [StepMarkers] across every step
// of c in deterministic order.
func CaseMarkers(c CaseSpec, rt string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, st := range c.Steps {
		for _, m := range StepMarkers(c.ID, rt, st) {
			if m == "" || seen[m] {
				continue
			}
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// ObservationKey builds the unique manifest identifier for one PAP observation.
func ObservationKey(fileRel, caseID, stepName, obsKind string) string {
	return fileRel + "::" + caseID + "::" + stepName + "::" + obsKind
}

func hasNonEmptySets(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("[]")) {
		return false
	}
	return true
}

func decodeRawNumberPreserving(raw json.RawMessage) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return raw
	}
	return v
}

func replaceResourceTypeInValue(v any, rt string) any {
	switch x := v.(type) {
	case string:
		return resourceTypeReplacer(rt).Replace(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = replaceResourceTypeInValue(val, rt)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = replaceResourceTypeInValue(val, rt)
		}
		return out
	default:
		return v
	}
}

func expandStepBody(raw json.RawMessage, rt string) (json.RawMessage, any, error) {
	if raw == nil {
		return nil, nil, nil
	}
	decoded := decodeRawNumberPreserving(raw)
	expandedVal := replaceResourceTypeInValue(decoded, rt)
	if !bytes.Contains(raw, []byte("{{resourceType")) {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return json.RawMessage("null"), nil, nil
		}
		return slices.Clone(trimmed), expandedVal, nil
	}
	if expandedVal == nil {
		return json.RawMessage("null"), nil, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(expandedVal); err != nil {
		return nil, nil, fmt.Errorf("marshal expanded body: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), expandedVal, nil
}

// BuildCall resolves path parameters and query parameters from b and args.
// Pass nil body for bodyless writes and for all observation GET calls.
func BuildCall(opName, bindingName string, b Binding, args map[string]any, rt string, body json.RawMessage) (Call, error) {
	var missing []string
	resolvedPath := pathParamPattern.ReplaceAllStringFunc(b.Path, func(m string) string {
		name := m[1 : len(m)-1]
		v, ok := args[name]
		if !ok {
			missing = append(missing, name)
			return m
		}
		return url.PathEscape(ArgText(v, rt))
	})
	if len(missing) > 0 {
		return Call{}, fmt.Errorf("missing path parameter(s) %s for %s/%s", strings.Join(missing, ", "), opName, bindingName)
	}
	query := url.Values{}
	for _, name := range b.Query {
		if v, ok := args[name]; ok {
			query.Set(name, ArgText(v, rt))
		}
	}
	return Call{
		Op:      opName,
		Binding: bindingName,
		Method:  b.Method,
		Path:    resolvedPath,
		Query:   query,
		Body:    body,
	}, nil
}

// BuildRequest builds an *http.Request for call, injecting tenant_id
// unconditionally and setting Content-Type: application/json only when
// call.Body is non-nil.
func BuildRequest(call Call, effectiveTenant, bearerToken string) (*http.Request, error) {
	q := url.Values{}
	for k, vals := range call.Query {
		q[k] = slices.Clone(vals)
	}
	q.Set("tenant_id", effectiveTenant)
	target := call.Path
	if encoded := q.Encode(); encoded != "" {
		target += "?" + encoded
	}
	var reader *bytes.Reader
	if call.Body != nil {
		reader = bytes.NewReader(call.Body)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(call.Method, target, reader)
	if err != nil {
		return nil, fmt.Errorf("new request %s %s: %w", call.Method, target, err)
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	if call.Body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

// SelectCases selects complete sequence cases in cf whose every step primary
// (op, binding) and every read/read-raw target (op, binding) belongs to
// [SupportedOperationBindings]. Selected cases preserve the exact slice order
// of cf.Cases.
func SelectCases(ops OperationsTable, fileRel string, cf CaseFile) ([]SelectedCase, error) {
	selected := make([]SelectedCase, 0, len(cf.Cases))
	for _, c := range cf.Cases {
		if hasNonEmptySets(c.Sets) || len(c.Steps) == 0 {
			continue
		}
		if !caseSupported(ops, c) {
			continue
		}
		rt := CaseResourceType(cf.ResourceTypePrefix, c)
		resolvedSteps := make([]ResolvedStep, 0, len(c.Steps))
		expandedBodies := make([]any, 0, len(c.Steps))
		for _, st := range c.Steps {
			op := ops[st.Op]
			b, bname, ok := BindingOf(op, st.Binding)
			if !ok {
				return nil, fmt.Errorf("case %s step %s: binding %q not found on %s", c.ID, st.Name, st.Binding, st.Op)
			}
			effTenant := EffectiveTenant(cf.Tenant, c.Tenant, st.Tenant)
			var primaryCall *Call
			if op.Kind != "read" {
				rawBody, expandedVal, err := expandStepBody(st.Body, rt)
				if err != nil {
					return nil, fmt.Errorf("case %s step %s: %w", c.ID, st.Name, err)
				}
				if rawBody != nil {
					expandedBodies = append(expandedBodies, expandedVal)
				}
				call, err := BuildCall(st.Op, bname, b, st.Args, rt, rawBody)
				if err != nil {
					return nil, fmt.Errorf("case %s step %s: %w", c.ID, st.Name, err)
				}
				primaryCall = &call
			}
			obsList := StepObserve(st, op)
			resolvedObs := make([]ResolvedObservation, 0, len(obsList))
			for _, rawObs := range obsList {
				o := ParseObservation(rawObs)
				switch o.Kind {
				case "status":
					resolvedObs = append(resolvedObs, ResolvedObservation{
						Key:       ObservationKey(fileRel, c.ID, st.Name, "status"),
						Kind:      "status",
						GoldenKey: b.Golden + "/sequence/" + st.Name,
					})
				case "error-class":
					resolvedObs = append(resolvedObs, ResolvedObservation{
						Key:       ObservationKey(fileRel, c.ID, st.Name, "error-class"),
						Kind:      "error-class",
						GoldenKey: "pap-error-v1/sequence/" + st.Name,
					})
				case "read", "read-raw":
					readOp := ops[o.Arg]
					rb, rbName, ok := BindingOf(readOp, "")
					if !ok {
						return nil, fmt.Errorf("case %s step %s: read op %q has no binding", c.ID, st.Name, o.Arg)
					}
					rc, err := BuildCall(o.Arg, rbName, rb, st.Args, rt, nil)
					if err != nil {
						return nil, fmt.Errorf("case %s step %s read %s: %w", c.ID, st.Name, o.Arg, err)
					}
					gKey := "pap-read/sequence/" + st.Name
					if o.Kind == "read-raw" {
						gKey = "pap-read-raw-v1/sequence/" + st.Name
					}
					resolvedObs = append(resolvedObs, ResolvedObservation{
						Key:       ObservationKey(fileRel, c.ID, st.Name, o.Kind),
						Kind:      o.Kind,
						ReadOp:    o.Arg,
						GoldenKey: gKey,
						ReadCall:  &rc,
					})
				case "decide", "pip-call":
					// Outside PAP parity scope (ADR-0114 Terms).
				default:
					return nil, fmt.Errorf("case %s step %s: unknown observation %q", c.ID, st.Name, rawObs)
				}
			}
			resolvedSteps = append(resolvedSteps, ResolvedStep{
				Spec:            st,
				OpKind:          op.Kind,
				ResolvedBinding: bname,
				GoldenDir:       b.Golden,
				EffectiveTenant: effTenant,
				Markers:         StepMarkers(c.ID, rt, st),
				PrimaryCall:     primaryCall,
				Observations:    resolvedObs,
			})
		}
		selected = append(selected, SelectedCase{
			FileRel:      fileRel,
			IndexInFile:  len(selected),
			Spec:         c,
			ResourceType: rt,
			CaseTenant:   EffectiveTenant(cf.Tenant, c.Tenant, nil),
			Markers:      CaseMarkers(c, rt),
			GeneratedIDs: CaseGeneratedIDs(expandedBodies),
			Steps:        resolvedSteps,
		})
	}
	return selected, nil
}

func caseSupported(ops OperationsTable, c CaseSpec) bool {
	for _, st := range c.Steps {
		op, ok := ops[st.Op]
		if !ok {
			return false
		}
		_, bname, ok := BindingOf(op, st.Binding)
		if !ok {
			return false
		}
		if !SupportedOperationBindings[OpBinding{Op: st.Op, Binding: bname}] {
			return false
		}
		for _, rawObs := range StepObserve(st, op) {
			o := ParseObservation(rawObs)
			if o.Kind == "read" || o.Kind == "read-raw" {
				readOp, ok := ops[o.Arg]
				if !ok || readOp.Kind != "read" {
					return false
				}
				_, rbName, ok := BindingOf(readOp, "")
				if !ok || !SupportedOperationBindings[OpBinding{Op: o.Arg, Binding: rbName}] {
					return false
				}
			}
		}
	}
	return true
}

// ExpectedObservations enumerates every PAP observation across files in replay
// order, rejecting duplicate keys and missing golden bundle entries.
func ExpectedObservations(files []LoadedFile) ([]ExpectedObservation, map[string]ExpectedObservation, error) {
	var ordered []ExpectedObservation
	byKey := make(map[string]ExpectedObservation)
	for _, lf := range files {
		for ci, sc := range lf.Cases {
			caseGolden, ok := lf.Golden[sc.Spec.ID]
			if !ok {
				return nil, nil, fmt.Errorf("%s: missing golden entry for case %s", lf.Rel, sc.Spec.ID)
			}
			for si, st := range sc.Steps {
				for oi, obs := range st.Observations {
					gRaw, ok := caseGolden[obs.GoldenKey]
					if !ok {
						return nil, nil, fmt.Errorf("%s: case %s step %s: missing golden key %q", lf.Rel, sc.Spec.ID, st.Spec.Name, obs.GoldenKey)
					}
					if _, dup := byKey[obs.Key]; dup {
						return nil, nil, fmt.Errorf("duplicate observation key %q", obs.Key)
					}
					opName := st.Spec.Op
					bindingName := st.ResolvedBinding
					if obs.ReadCall != nil {
						opName = obs.ReadCall.Op
						bindingName = obs.ReadCall.Binding
					}
					exp := ExpectedObservation{
						Key:             obs.Key,
						FileRel:         lf.Rel,
						CaseIndex:       ci,
						StepIndex:       si,
						ObsIndex:        oi,
						CaseID:          sc.Spec.ID,
						StepName:        st.Spec.Name,
						ObsKind:         obs.Kind,
						Op:              opName,
						Binding:         bindingName,
						ReadOp:          obs.ReadOp,
						EffectiveTenant: st.EffectiveTenant,
						GoldenKey:       obs.GoldenKey,
						GoldenRaw:       gRaw,
						Step:            st,
						Case:            sc,
					}
					ordered = append(ordered, exp)
					byKey[obs.Key] = exp
				}
			}
		}
	}
	return ordered, byKey, nil
}
