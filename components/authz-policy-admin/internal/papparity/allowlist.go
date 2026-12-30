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
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

// ArtifactClass identifies one of the three reviewed recording-stand artifact
// classes permitted in allowed-differences.yaml.
type ArtifactClass string

const (
	ArtifactDefaultTenantPreseededStand     ArtifactClass = "default_tenant_preseeded_stand"
	ArtifactRecordingStand500ConfigSets     ArtifactClass = "recording_stand_500_config_sets"
	ArtifactRecordingStandCustomizationLeak ArtifactClass = "recording_stand_customization_leak_pips"
)

// AllowedDifferences is the YAML manifest enforcing ADR-0114 R1 and R2 over
// all replayed PAP observations.
type AllowedDifferences struct {
	Departures         []DepartureEntry         `yaml:"departures"`
	RecordingArtifacts []RecordingArtifactEntry `yaml:"recording_artifacts"`
}

// StrictStringSlice wraps a YAML string sequence while distinguishing an
// explicitly provided sequence (including []) from an omitted or null field.
type StrictStringSlice struct {
	Present bool
	Values  []string
}

// ExplicitCodes constructs a present [StrictStringSlice] for tests and callers.
func ExplicitCodes(codes ...string) StrictStringSlice {
	return StrictStringSlice{Present: true, Values: slices.Clone(codes)}
}

// BoolPtr returns a pointer to v for building [DepartureEntry] values.
func BoolPtr(v bool) *bool { return &v }

// UnmarshalYAML implements [yaml.Unmarshaler], requiring a YAML sequence of
// strings and rejecting null or scalar values.
func (s *StrictStringSlice) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.SequenceNode {
		return fmt.Errorf("got_error_codes must be a YAML sequence, got tag %q", value.Tag)
	}
	vals := make([]string, 0, len(value.Content))
	for i, item := range value.Content {
		if item.Kind != yaml.ScalarNode || item.Tag != "!!str" {
			return fmt.Errorf("got_error_codes[%d] must be a YAML string, got tag %q", i, item.Tag)
		}
		vals = append(vals, item.Value)
	}
	s.Present = true
	s.Values = vals
	return nil
}

// DepartureEntry authorizes one ADR-0114 R2 departure on a single observation.
type DepartureEntry struct {
	Observation           string            `yaml:"observation"`
	DepartureClass        string            `yaml:"departure_class"`
	Kind                  MismatchKind      `yaml:"kind"`
	WantStatus            int               `yaml:"want_status"`
	GotStatus             int               `yaml:"got_status"`
	GotErrorCodes         StrictStringSlice `yaml:"got_error_codes"`
	ADR                   string            `yaml:"adr,omitempty"`
	ADRs                  []string          `yaml:"adrs,omitempty"`
	WidensAccess          *bool             `yaml:"widens_access"`
	CausedBy              []string          `yaml:"caused_by,omitempty"`
	ExpectedGotBodySHA256 string            `yaml:"expected_got_body_sha256,omitempty"`
	Reason                string            `yaml:"reason"`
}

// RecordingArtifactEntry authorizes one recording-stand artifact on a single
// observation.
type RecordingArtifactEntry struct {
	Observation           string            `yaml:"observation"`
	ArtifactClass         ArtifactClass     `yaml:"artifact_class"`
	Kind                  MismatchKind      `yaml:"kind"`
	WantStatus            int               `yaml:"want_status"`
	GotStatus             int               `yaml:"got_status"`
	GotErrorCodes         StrictStringSlice `yaml:"got_error_codes"`
	ExpectedGotBodySHA256 string            `yaml:"expected_got_body_sha256"`
	Reason                string            `yaml:"reason"`
}

// ExpectedErrorCodesManifest pins exact ADR-0112 R15 error codes for every
// equal-status non-2xx observation whose frozen golden carries no error code.
type ExpectedErrorCodesManifest struct {
	Observations []ExpectedErrorCodeEntry `yaml:"observations"`
}

// ExpectedErrorCodeEntry pins the exact HTTP status and sorted error codes for
// one equal-status non-2xx observation.
type ExpectedErrorCodeEntry struct {
	Observation   string            `yaml:"observation"`
	Status        int               `yaml:"status"`
	GotErrorCodes StrictStringSlice `yaml:"got_error_codes"`
}

// ValidatedAllowlist is an indexed, validated [AllowedDifferences] manifest.
type ValidatedAllowlist struct {
	departures  map[string]DepartureEntry
	artifacts   map[string]RecordingArtifactEntry
	causeScopes map[string]CausalReadScope
	allKeys     []string
}

// AuthorizedADRDepartures lists the closed set of (adr, widens_access) pairs
// that carry an explicit ADR-0114 R2 departure clause in ADR-0110 or ADR-0112.
// Non-departure rules such as ADR-0112 R14 and ADR-0112 R15 are excluded.
var AuthorizedADRDepartures = map[ADRDepartureKey]bool{
	{ADR: "ADR-0110 R3", WidensAccess: true}:   true,
	{ADR: "ADR-0110 R4", WidensAccess: true}:   true,
	{ADR: "ADR-0110 R10", WidensAccess: false}: true,
	{ADR: "ADR-0110 R13", WidensAccess: true}:  true,
	{ADR: "ADR-0110 R16", WidensAccess: true}:  true,
	{ADR: "ADR-0112 R2", WidensAccess: true}:   true,
	{ADR: "ADR-0112 R4", WidensAccess: false}:  true,
	{ADR: "ADR-0112 R7", WidensAccess: true}:   true,
	{ADR: "ADR-0112 R7", WidensAccess: false}:  true,
	{ADR: "ADR-0112 R8", WidensAccess: true}:   true,
	{ADR: "ADR-0112 R13", WidensAccess: true}:  true,
	{ADR: "ADR-0112 R17", WidensAccess: true}:  true,
	{ADR: "ADR-0112 R18", WidensAccess: true}:  true,
	{ADR: "ADR-0112 R20", WidensAccess: true}:  true,
	{ADR: "ADR-0112 R21", WidensAccess: true}:  true,
}

// ADRDepartureKey pairs a numbered ADR rule with its ADR-0114 R2 widens_access
// classification.
type ADRDepartureKey struct {
	ADR          string
	WidensAccess bool
}

// PreseededStandFiles is the exact 10-file scope for
// [ArtifactDefaultTenantPreseededStand].
var PreseededStandFiles = map[string]bool{
	"round45/tenant-domain.json": true,
	"round45/tenant-fresh.json":  true,
	"round53/papseq-may.json":    true,
	"round53/papseq-must.json":   true,
	"round53/papseq-should.json": true,
	"round54/papseq-may.json":    true,
	"round54/papseq-must.json":   true,
	"round54/papseq-should.json": true,
	"round65/papseq-may.json":    true,
	"round65/papseq-must.json":   true,
}

// RecordingStand500Files is the exact 8-file scope for
// [ArtifactRecordingStand500ConfigSets].
var RecordingStand500Files = map[string]bool{
	"round47/paporacle-may.json":    true,
	"round47/paporacle-should.json": true,
	"round49/papmeta-may.json":      true,
	"round53/papseq-may.json":       true,
	"round53/papseq-must.json":      true,
	"round54/papseq-must.json":      true,
	"round55/papstatus-must.json":   true,
	"round55/papstatus-should.json": true,
}

// RecordingStandCustomizationLeaks maps each file affected by a skipped
// customize-pips case leaking declarations across tenants on the recording
// stand to the exact approved canonical PIP JSON shapes (without tenantId)
// permitted to be absent from live responses (up to multiplicity 1 each).
var RecordingStandCustomizationLeaks = map[string][]string{
	"round47/paporacle-should.json": {
		`{"cacheable":false,"headers":"X-Parity-Cp-Fwd","httpMethod":"POST","jsonPath":"$.a","name":"subject.parityR29CpGeneral","pipType":"GENERAL","requestAttributes":{"case":"r29structure-cpip"},"type":"JSON","url":"http://pip-mock:8090/api/v1/pip/r29structure-cpip"}`,
	},
	"round49/papmeta-must.json": {
		`{"cacheable":true,"customMapping":{"subject.roles":{"ROLE_PARITY_READER":["parity_p49_meta_273_n"]}},"name":"subject.permissions","pipType":"MAPPING","productMapping":{},"type":"UUID"}`,
	},
	"round53/papseq-should.json": {
		`{"cacheable":false,"defaultValue":"none","header":"x-subject-parityp53s0418n1","name":"subject.parityP53S0418N1","pipType":"HEADER","type":"REGULAR"}`,
		`{"cacheable":false,"defaultValue":"none","header":"x-subject-parityp53s0418n4","name":"subject.parityP53S0418N4","pipType":"HEADER","type":"REGULAR"}`,
		`{"cacheable":false,"defaultValue":"none","header":"x-subject-parityp53s0418n5","name":"subject.parityP53S0418N5","pipType":"HEADER","type":"REGULAR"}`,
	},
}

type departureClassSpec struct {
	adr           string // empty for consequential read classes that inherit ADRs from caused_by
	widensAccess  bool
	consequential bool
	kinds         map[MismatchKind]bool
	ops           map[OpBinding]bool
	checkStatus   func(want, got int) bool
	checkCodes    func(codes []string) bool
}

var (
	allWriteOps = map[OpBinding]bool{
		{Op: "write-domain-pips", Binding: "put"}:     true,
		{Op: "write-domain-pips", Binding: "post"}:    true,
		{Op: "write-domain-policies", Binding: "put"}: true,
		{Op: "import-sets", Binding: "post"}:          true,
		{Op: "import-pips", Binding: "post"}:          true,
		{Op: "delete-set", Binding: "delete"}:         true,
		{Op: "assign-permissions", Binding: "post"}:   true,
	}
	pipWriteOps = map[OpBinding]bool{
		{Op: "write-domain-pips", Binding: "put"}:  true,
		{Op: "write-domain-pips", Binding: "post"}: true,
		{Op: "import-pips", Binding: "post"}:       true,
	}
	allReadOps = map[OpBinding]bool{
		{Op: "read-config-sets", Binding: "get"}: true,
		{Op: "read-config-pips", Binding: "get"}: true,
		{Op: "read-domain-pips", Binding: "get"}: true,
		{Op: "read-permissions", Binding: "get"}: true,
	}
	scopedReadOps = map[OpBinding]bool{
		{Op: "read-domain-pips", Binding: "get"}: true,
		{Op: "read-permissions", Binding: "get"}: true,
	}
)

var authorizedDepartureClasses = map[string]departureClassSpec{
	"r7_scalar_coercion": {
		adr:          "ADR-0112 R7",
		widensAccess: true,
		kinds:        map[MismatchKind]bool{MismatchStatus: true},
		ops:          allWriteOps,
		checkStatus:  func(want, got int) bool { return is2xx(want) && got == http.StatusBadRequest },
		checkCodes:   onlyFormatInvalid,
	},
	"r7_write_control_char": {
		adr:          "ADR-0112 R7",
		widensAccess: true,
		kinds:        map[MismatchKind]bool{MismatchStatus: true},
		ops:          allWriteOps,
		checkStatus:  func(want, got int) bool { return is2xx(want) && got == http.StatusBadRequest },
		checkCodes: func(codes []string) bool {
			if len(codes) == 0 {
				return true
			}
			if !slices.Contains(codes, "FORMAT_INVALID") {
				return false
			}
			for _, c := range codes {
				if c != "FORMAT_INVALID" && c != "DUPLICATE_ELEMENT" && c != "LIMIT_EXCEEDED" {
					return false
				}
			}
			return true
		},
	},
	"r7_write_blank_required_string": {
		adr:          "ADR-0112 R7",
		widensAccess: true,
		kinds:        map[MismatchKind]bool{MismatchStatus: true},
		ops:          allWriteOps,
		checkStatus:  func(want, got int) bool { return is2xx(want) && got == http.StatusBadRequest },
		checkCodes: func(codes []string) bool {
			if !slices.Contains(codes, "FORMAT_INVALID") && !slices.Contains(codes, "ELEMENT_UNREADABLE") {
				return false
			}
			for _, c := range codes {
				if c != "DUPLICATE_ELEMENT" && c != "ELEMENT_UNREADABLE" && c != "FORMAT_INVALID" && c != "FORM_NOT_EXECUTABLE" && c != "LIMIT_EXCEEDED" && c != "PIP_NOT_DECLARED" {
					return false
				}
			}
			return true
		},
	},
	"r7_read_control_char_400": {
		adr:          "ADR-0112 R7",
		widensAccess: false,
		kinds:        map[MismatchKind]bool{MismatchReadStatus: true},
		ops:          scopedReadOps,
		checkStatus: func(want, got int) bool {
			return (want == http.StatusOK || want == http.StatusNotFound) && got == http.StatusBadRequest
		},
		checkCodes: emptyOrFormatInvalid,
	},
	"r7_unsupported_method_405": {
		adr:          "ADR-0112 R7",
		widensAccess: false,
		kinds:        map[MismatchKind]bool{MismatchStatus: true},
		ops:          map[OpBinding]bool{{Op: "change-set-status", Binding: "post"}: true},
		checkStatus: func(want, got int) bool {
			return want == http.StatusInternalServerError && got == http.StatusMethodNotAllowed
		},
		checkCodes: func(codes []string) bool { return len(codes) == 0 },
	},
	"r7_http_500_to_4xx": {
		adr:          "ADR-0112 R7",
		widensAccess: false,
		kinds:        map[MismatchKind]bool{MismatchStatus: true},
		ops:          allWriteOps,
		checkStatus: func(want, got int) bool {
			return want == http.StatusInternalServerError && (got == http.StatusBadRequest || got == http.StatusUnsupportedMediaType)
		},
		checkCodes: func(codes []string) bool {
			return len(codes) == 0 || slices.Equal(codes, []string{"FORMAT_INVALID"})
		},
	},
	"r4_duplicate_pip_400": {
		adr:          "ADR-0112 R4",
		widensAccess: false,
		kinds:        map[MismatchKind]bool{MismatchStatus: true},
		ops:          pipWriteOps,
		checkStatus:  func(want, got int) bool { return want == http.StatusConflict && got == http.StatusBadRequest },
		checkCodes: func(codes []string) bool {
			if !slices.Contains(codes, "DUPLICATE_ELEMENT") {
				return false
			}
			for _, c := range codes {
				if c != "DUPLICATE_ELEMENT" && c != "ELEMENT_UNREADABLE" && c != "FORMAT_INVALID" && c != "FORM_NOT_EXECUTABLE" && c != "PIP_NOT_DECLARED" {
					return false
				}
			}
			return true
		},
	},
	"r8_pip_structural": {
		adr:          "ADR-0112 R8",
		widensAccess: true,
		kinds:        map[MismatchKind]bool{MismatchStatus: true},
		ops:          allWriteOps,
		checkStatus:  func(want, got int) bool { return is2xx(want) && got == http.StatusBadRequest },
		checkCodes: func(codes []string) bool {
			if len(codes) == 0 {
				return false
			}
			for _, c := range codes {
				if c != "DUPLICATE_ELEMENT" && c != "ELEMENT_UNREADABLE" && c != "FORMAT_INVALID" && c != "FORM_NOT_EXECUTABLE" && c != "PIP_NOT_DECLARED" {
					return false
				}
			}
			return true
		},
	},
	"r20_pip_semantic": {
		adr:          "ADR-0112 R20",
		widensAccess: true,
		kinds:        map[MismatchKind]bool{MismatchStatus: true},
		ops:          pipWriteOps,
		checkStatus:  func(want, got int) bool { return is2xx(want) && got == http.StatusBadRequest },
		checkCodes: func(codes []string) bool {
			if len(codes) == 0 {
				return false
			}
			for _, c := range codes {
				if c != "ELEMENT_UNREADABLE" && c != "FORMAT_INVALID" && c != "FORM_NOT_EXECUTABLE" && c != "PIP_NOT_DECLARED" {
					return false
				}
			}
			return true
		},
	},
	"prior_refused_write_body_delta": {
		widensAccess:  true,
		consequential: true,
		kinds:         map[MismatchKind]bool{MismatchBody: true},
		ops:           allReadOps,
		checkStatus:   func(want, got int) bool { return want == http.StatusOK && got == http.StatusOK },
		checkCodes:    func(codes []string) bool { return len(codes) == 0 },
	},
	"prior_refused_write_read_missing_404": {
		widensAccess:  true,
		consequential: true,
		kinds:         map[MismatchKind]bool{MismatchReadStatus: true},
		ops:           map[OpBinding]bool{{Op: "read-domain-pips", Binding: "get"}: true},
		checkStatus:   func(want, got int) bool { return want == http.StatusOK && got == http.StatusNotFound },
		checkCodes:    func(codes []string) bool { return len(codes) == 0 },
	},
}

var sha256PinRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func is2xx(status int) bool {
	return status >= 200 && status <= 299
}

func onlyFormatInvalid(codes []string) bool {
	return slices.Equal(codes, []string{"FORMAT_INVALID"})
}

func emptyOrFormatInvalid(codes []string) bool {
	return len(codes) == 0 || slices.Equal(codes, []string{"FORMAT_INVALID"})
}

// LoadAllowedDifferences reads and strictly unmarshals allowed-differences.yaml
// from path, rejecting unknown fields.
func LoadAllowedDifferences(path string) (AllowedDifferences, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return AllowedDifferences{}, fmt.Errorf("read allowlist %s: %w", path, err)
	}
	return ParseAllowedDifferences(data)
}

// ParseAllowedDifferences decodes YAML bytes into [AllowedDifferences],
// rejecting unknown fields and trailing YAML documents.
func ParseAllowedDifferences(data []byte) (AllowedDifferences, error) {
	var ad AllowedDifferences
	if len(bytes.TrimSpace(data)) == 0 {
		return ad, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&ad); err != nil {
		return AllowedDifferences{}, fmt.Errorf("parse allowed-differences YAML: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return AllowedDifferences{}, fmt.Errorf("parse allowed-differences YAML: trailing YAML document is forbidden")
	}
	return ad, nil
}

// LoadExpectedErrorCodes reads and strictly unmarshals expected-error-codes.yaml
// from path, rejecting unknown fields and trailing YAML documents.
func LoadExpectedErrorCodes(path string) (ExpectedErrorCodesManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ExpectedErrorCodesManifest{}, fmt.Errorf("read expected error codes %s: %w", path, err)
	}
	return ParseExpectedErrorCodes(data)
}

// ParseExpectedErrorCodes decodes YAML bytes into [ExpectedErrorCodesManifest],
// rejecting unknown fields and trailing YAML documents.
func ParseExpectedErrorCodes(data []byte) (ExpectedErrorCodesManifest, error) {
	var m ExpectedErrorCodesManifest
	if len(bytes.TrimSpace(data)) == 0 {
		return m, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return ExpectedErrorCodesManifest{}, fmt.Errorf("parse expected-error-codes YAML: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ExpectedErrorCodesManifest{}, fmt.Errorf("parse expected-error-codes YAML: trailing YAML document is forbidden")
	}
	return m, nil
}

func goldenStatusOf(raw json.RawMessage) (int, error) {
	var gs struct {
		Status int `json:"status"`
	}
	if err := json.Unmarshal(raw, &gs); err != nil {
		return 0, err
	}
	return gs.Status, nil
}

// ValidateExpectedErrorCodes validates manifest against the corpus expected
// observations and returns the observation-key-to-codes lookup map.
func ValidateExpectedErrorCodes(manifest ExpectedErrorCodesManifest, byKey map[string]ExpectedObservation) (map[string][]string, error) {
	out := make(map[string][]string, len(manifest.Observations))
	for i, e := range manifest.Observations {
		if e.Observation == "" {
			return nil, fmt.Errorf("expected_error_codes[%d]: observation is required", i)
		}
		if _, exists := out[e.Observation]; exists {
			return nil, fmt.Errorf("expected_error_codes[%d]: duplicate observation %q", i, e.Observation)
		}
		exp, known := byKey[e.Observation]
		if !known {
			return nil, fmt.Errorf("expected_error_codes[%d]: unknown observation %q", i, e.Observation)
		}
		if !e.GotErrorCodes.Present {
			return nil, fmt.Errorf("expected_error_codes[%d] (%s): got_error_codes is required", i, e.Observation)
		}
		if e.Status < 400 || e.Status > 599 {
			return nil, fmt.Errorf("expected_error_codes[%d] (%s): status %d must be non-2xx error status", i, e.Observation, e.Status)
		}
		goldenStatus, err := goldenStatusOf(exp.GoldenRaw)
		if err != nil {
			return nil, fmt.Errorf("expected_error_codes[%d] (%s): decode golden status: %w", i, e.Observation, err)
		}
		if goldenStatus < 400 || goldenStatus > 599 {
			return nil, fmt.Errorf("expected_error_codes[%d] (%s): golden status %d is not a non-2xx error status", i, e.Observation, goldenStatus)
		}
		if e.Status != goldenStatus {
			return nil, fmt.Errorf("expected_error_codes[%d] (%s): status %d does not match golden status %d", i, e.Observation, e.Status, goldenStatus)
		}
		if err := validateSortedADR0112Codes(e.GotErrorCodes.Values); err != nil {
			return nil, fmt.Errorf("expected_error_codes[%d] (%s): %w", i, e.Observation, err)
		}
		codes := e.GotErrorCodes.Values
		if len(codes) == 0 {
			codes = nil
		}
		out[e.Observation] = codes
	}
	return out, nil
}

func validateSortedADR0112Codes(codes []string) error {
	for i, c := range codes {
		if !ADR0112R15ErrorCodes[c] {
			return fmt.Errorf("error code %q is outside ADR-0112 R15", c)
		}
		if i > 0 && codes[i-1] >= c {
			return fmt.Errorf("got_error_codes %v must be strictly sorted and unique", codes)
		}
	}
	return nil
}

// ValidateAllowlist validates ad against the loaded corpus and returns an
// indexed [ValidatedAllowlist]. It rejects unknown observations, duplicates,
// unauthorized ADR citations, incompatible departure classes, unbacked input
// causes, invalid causal scope on caused_by, missing body SHA-256 pins, and
// out-of-scope recording artifacts.
func ValidateAllowlist(files []LoadedFile, ordered []ExpectedObservation, byKey map[string]ExpectedObservation, ad AllowedDifferences) (*ValidatedAllowlist, error) {
	orderIndex := make(map[string]int, len(ordered))
	for i, exp := range ordered {
		orderIndex[exp.Key] = i
	}
	fileByRel := make(map[string]LoadedFile, len(files))
	for _, lf := range files {
		fileByRel[lf.Rel] = lf
	}

	va := &ValidatedAllowlist{
		departures:  make(map[string]DepartureEntry, len(ad.Departures)),
		artifacts:   make(map[string]RecordingArtifactEntry, len(ad.RecordingArtifacts)),
		causeScopes: make(map[string]CausalReadScope),
		allKeys:     make([]string, 0, len(ad.Departures)+len(ad.RecordingArtifacts)),
	}

	// Pass 1: register and validate departures (non-state checks + duplicates).
	for i, d := range ad.Departures {
		if d.Observation == "" {
			return nil, fmt.Errorf("departures[%d]: observation is required", i)
		}
		if _, dup := va.departures[d.Observation]; dup {
			return nil, fmt.Errorf("departures[%d]: duplicate observation %q", i, d.Observation)
		}
		exp, ok := byKey[d.Observation]
		if !ok {
			return nil, fmt.Errorf("departures[%d]: unknown observation %q", i, d.Observation)
		}
		if strings.TrimSpace(d.Reason) == "" {
			return nil, fmt.Errorf("departures[%d] (%s): reason is required", i, d.Observation)
		}
		if d.WidensAccess == nil {
			return nil, fmt.Errorf("departures[%d] (%s): widens_access is required", i, d.Observation)
		}
		if !d.GotErrorCodes.Present {
			return nil, fmt.Errorf("departures[%d] (%s): got_error_codes is required", i, d.Observation)
		}
		spec, ok := authorizedDepartureClasses[d.DepartureClass]
		if !ok {
			return nil, fmt.Errorf("departures[%d] (%s): unknown departure_class %q", i, d.Observation, d.DepartureClass)
		}
		if err := validateSortedADR0112Codes(d.GotErrorCodes.Values); err != nil {
			return nil, fmt.Errorf("departures[%d] (%s): %w", i, d.Observation, err)
		}
		if *d.WidensAccess != spec.widensAccess {
			return nil, fmt.Errorf("departures[%d] (%s): widens_access=%v, class %s requires %v", i, d.Observation, *d.WidensAccess, d.DepartureClass, spec.widensAccess)
		}
		if !spec.kinds[d.Kind] {
			return nil, fmt.Errorf("departures[%d] (%s): kind %q not allowed for class %s", i, d.Observation, d.Kind, d.DepartureClass)
		}
		ob := OpBinding{Op: exp.Op, Binding: exp.Binding}
		if !spec.ops[ob] {
			return nil, fmt.Errorf("departures[%d] (%s): op %s/%s not allowed for class %s", i, d.Observation, exp.Op, exp.Binding, d.DepartureClass)
		}
		if !spec.checkStatus(d.WantStatus, d.GotStatus) {
			return nil, fmt.Errorf("departures[%d] (%s): status transition %d->%d not allowed for class %s", i, d.Observation, d.WantStatus, d.GotStatus, d.DepartureClass)
		}
		goldenStatus, err := goldenStatusOf(exp.GoldenRaw)
		if err != nil {
			return nil, fmt.Errorf("departures[%d] (%s): decode golden status: %w", i, d.Observation, err)
		}
		if d.WantStatus != goldenStatus {
			return nil, fmt.Errorf("departures[%d] (%s): want_status %d does not match golden status %d", i, d.Observation, d.WantStatus, goldenStatus)
		}
		if !spec.checkCodes(d.GotErrorCodes.Values) {
			return nil, fmt.Errorf("departures[%d] (%s): got_error_codes %v not allowed for class %s", i, d.Observation, d.GotErrorCodes.Values, d.DepartureClass)
		}
		if d.Kind == MismatchBody {
			if !sha256PinRe.MatchString(d.ExpectedGotBodySHA256) {
				return nil, fmt.Errorf("departures[%d] (%s): body_mismatch requires valid expected_got_body_sha256", i, d.Observation)
			}
		} else if d.ExpectedGotBodySHA256 != "" {
			return nil, fmt.Errorf("departures[%d] (%s): expected_got_body_sha256 forbidden on kind %q", i, d.Observation, d.Kind)
		}

		if !spec.consequential {
			if len(d.CausedBy) > 0 {
				return nil, fmt.Errorf("departures[%d] (%s): caused_by is only allowed on consequential read classes", i, d.Observation)
			}
			if len(d.ADRs) > 0 {
				return nil, fmt.Errorf("departures[%d] (%s): use single adr field for non-consequential class %s", i, d.Observation, d.DepartureClass)
			}
			if d.ADR != spec.adr {
				return nil, fmt.Errorf("departures[%d] (%s): adr %q does not match class %s requirement %q", i, d.Observation, d.ADR, d.DepartureClass, spec.adr)
			}
			if !AuthorizedADRDepartures[ADRDepartureKey{ADR: d.ADR, WidensAccess: *d.WidensAccess}] {
				return nil, fmt.Errorf("departures[%d] (%s): (%q, widens_access=%v) is not an authorized ADR-0114 R2 departure", i, d.Observation, d.ADR, *d.WidensAccess)
			}
			if d.DepartureClass != "r4_duplicate_pip_400" && d.DepartureClass != "r8_pip_structural" &&
				d.DepartureClass != "r20_pip_semantic" && d.DepartureClass != "r7_write_blank_required_string" {
				if err := validateInputCause(d, exp, fileByRel[exp.FileRel], nil); err != nil {
					return nil, fmt.Errorf("departures[%d] (%s): input cause check failed for %s: %w", i, d.Observation, d.DepartureClass, err)
				}
			}
		} else {
			if len(d.CausedBy) == 0 {
				return nil, fmt.Errorf("departures[%d] (%s): consequential class %s requires non-empty caused_by", i, d.Observation, d.DepartureClass)
			}
			if d.ADR != "" && len(d.ADRs) > 0 {
				return nil, fmt.Errorf("departures[%d] (%s): set either adr or adrs, not both", i, d.Observation)
			}
			if d.ADR == "" && len(d.ADRs) == 0 {
				return nil, fmt.Errorf("departures[%d] (%s): consequential class requires adr or adrs", i, d.Observation)
			}
		}

		va.departures[d.Observation] = d
		va.allKeys = append(va.allKeys, d.Observation)
	}

	// Build map of steps refused by widening write departures so committed-state
	// checks (R4 duplicate PIP and R20 cross-PIP dependency) ignore refused writes.
	refusedSteps := make(map[stepRef]bool)
	for _, d := range ad.Departures {
		spec := authorizedDepartureClasses[d.DepartureClass]
		if !spec.consequential && *d.WidensAccess && is2xx(d.WantStatus) && d.GotStatus >= 400 {
			exp := byKey[d.Observation]
			refusedSteps[stepRef{fileRel: exp.FileRel, caseIndex: exp.CaseIndex, stepIndex: exp.StepIndex}] = true
		}
	}

	// Pass 2: validate state-dependent write departures (R4, R7 blank string, R8, R20)
	// and caused_by links, inherited ADR authority, and causal scope for consequential reads.
	for i, d := range ad.Departures {
		spec := authorizedDepartureClasses[d.DepartureClass]
		if !spec.consequential {
			if d.DepartureClass == "r4_duplicate_pip_400" || d.DepartureClass == "r8_pip_structural" ||
				d.DepartureClass == "r20_pip_semantic" || d.DepartureClass == "r7_write_blank_required_string" {
				exp := byKey[d.Observation]
				if err := validateInputCause(d, exp, fileByRel[exp.FileRel], refusedSteps); err != nil {
					return nil, fmt.Errorf("departures[%d] (%s): input cause check failed for %s: %w", i, d.Observation, d.DepartureClass, err)
				}
			}
			continue
		}
		readExp := byKey[d.Observation]
		readIdx := orderIndex[d.Observation]
		derivedADRs := make(map[string]bool)
		seenCauses := make(map[string]bool, len(d.CausedBy))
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
		idLessImportTenants := make(map[string]bool)
		for _, causeKey := range d.CausedBy {
			if seenCauses[causeKey] {
				return nil, fmt.Errorf("departures[%d] (%s): duplicate caused_by %q", i, d.Observation, causeKey)
			}
			seenCauses[causeKey] = true
			causeDep, ok := va.departures[causeKey]
			if !ok {
				return nil, fmt.Errorf("departures[%d] (%s): caused_by %q is not in departures", i, d.Observation, causeKey)
			}
			causeSpec := authorizedDepartureClasses[causeDep.DepartureClass]
			if causeSpec.consequential {
				return nil, fmt.Errorf("departures[%d] (%s): caused_by %q must be a write refusal, not consequential read", i, d.Observation, causeKey)
			}
			if !*causeDep.WidensAccess || !is2xx(causeDep.WantStatus) || causeDep.GotStatus < 400 {
				return nil, fmt.Errorf("departures[%d] (%s): caused_by %q must be a widening 2xx->4xx/5xx write refusal (got widens_access=%v %d->%d)",
					i, d.Observation, causeKey, *causeDep.WidensAccess, causeDep.WantStatus, causeDep.GotStatus)
			}
			causeExp := byKey[causeKey]
			if causeExp.FileRel != readExp.FileRel {
				return nil, fmt.Errorf("departures[%d] (%s): caused_by %q belongs to different file %s", i, d.Observation, causeKey, causeExp.FileRel)
			}
			if orderIndex[causeKey] >= readIdx {
				return nil, fmt.Errorf("departures[%d] (%s): caused_by %q does not precede read in replay order", i, d.Observation, causeKey)
			}
			if err := validateCausalScope(readExp, causeExp, fileByRel[causeExp.FileRel], refusedSteps); err != nil {
				return nil, fmt.Errorf("departures[%d] (%s): caused_by %q causal scope mismatch: %w", i, d.Observation, causeKey, err)
			}
			derivedADRs[causeDep.ADR] = true
			if d.DepartureClass == "prior_refused_write_body_delta" && IsAllTenantCollectionRead(readExp.ReadOp) {
				beforeDom := len(scope.TenantPolicySetDomains)
				beforeWhole := len(scope.IDLessWholeTenants)
				addCauseToScope(&scope, causeExp, fileByRel[causeExp.FileRel], refusedSteps)
				if len(scope.TenantPolicySetDomains) > beforeDom || len(scope.IDLessWholeTenants) > beforeWhole {
					idLessImportTenants[causeExp.EffectiveTenant] = true
				}
			}
		}
		if d.DepartureClass == "prior_refused_write_read_missing_404" {
			readDomain := argString(readExp.Step.Spec.Args, "domain", readExp.Case.ResourceType)
			committedPIPs := simulateCommittedTenantPIPsAt(fileByRel[readExp.FileRel], readExp.CaseIndex, readExp.StepIndex+1, readExp.EffectiveTenant, refusedSteps)
			for _, name := range slices.Sorted(maps.Keys(committedPIPs)) {
				info := committedPIPs[name]
				if info.hasDomain && info.domain == readDomain {
					return nil, fmt.Errorf("departures[%d] (%s): prior_refused_write_read_missing_404 invalid because domain %q in tenant %q still has committed PIP %q",
						i, d.Observation, readDomain, readExp.EffectiveTenant, name)
				}
			}
		}
		if d.DepartureClass == "prior_refused_write_body_delta" && IsAllTenantCollectionRead(readExp.ReadOp) {
			for tid := range idLessImportTenants {
				populateProtectedPolicySetIDs(&scope, fileByRel[readExp.FileRel], readExp, tid, refusedSteps)
			}
			va.causeScopes[d.Observation] = scope
		}
		wantADRs := slices.Sorted(maps.Keys(derivedADRs))
		gotADRs := d.ADRs
		if d.ADR != "" {
			gotADRs = []string{d.ADR}
		}
		if !slices.Equal(gotADRs, wantADRs) {
			return nil, fmt.Errorf("departures[%d] (%s): declared ADRs %v do not equal caused_by union %v", i, d.Observation, gotADRs, wantADRs)
		}
		for _, adr := range gotADRs {
			if !AuthorizedADRDepartures[ADRDepartureKey{ADR: adr, WidensAccess: true}] {
				return nil, fmt.Errorf("departures[%d] (%s): inherited ADR %q is not an authorized widening departure", i, d.Observation, adr)
			}
		}
	}

	// Pass 3: validate recording_artifacts.
	for i, a := range ad.RecordingArtifacts {
		if a.Observation == "" {
			return nil, fmt.Errorf("recording_artifacts[%d]: observation is required", i)
		}
		if _, dup := va.departures[a.Observation]; dup {
			return nil, fmt.Errorf("recording_artifacts[%d]: observation %q also listed in departures", i, a.Observation)
		}
		if _, dup := va.artifacts[a.Observation]; dup {
			return nil, fmt.Errorf("recording_artifacts[%d]: duplicate observation %q", i, a.Observation)
		}
		exp, ok := byKey[a.Observation]
		if !ok {
			return nil, fmt.Errorf("recording_artifacts[%d]: unknown observation %q", i, a.Observation)
		}
		if strings.TrimSpace(a.Reason) == "" {
			return nil, fmt.Errorf("recording_artifacts[%d] (%s): reason is required", i, a.Observation)
		}
		if !a.GotErrorCodes.Present {
			return nil, fmt.Errorf("recording_artifacts[%d] (%s): got_error_codes is required", i, a.Observation)
		}
		if len(a.GotErrorCodes.Values) > 0 {
			return nil, fmt.Errorf("recording_artifacts[%d] (%s): recording artifacts expect empty got_error_codes, got %v", i, a.Observation, a.GotErrorCodes.Values)
		}
		if !sha256PinRe.MatchString(a.ExpectedGotBodySHA256) {
			return nil, fmt.Errorf("recording_artifacts[%d] (%s): valid expected_got_body_sha256 is required", i, a.Observation)
		}
		goldenStatus, err := goldenStatusOf(exp.GoldenRaw)
		if err != nil {
			return nil, fmt.Errorf("recording_artifacts[%d] (%s): decode golden status: %w", i, a.Observation, err)
		}
		if a.WantStatus != goldenStatus {
			return nil, fmt.Errorf("recording_artifacts[%d] (%s): want_status %d does not match golden status %d", i, a.Observation, a.WantStatus, goldenStatus)
		}
		switch a.ArtifactClass {
		case ArtifactDefaultTenantPreseededStand:
			if !PreseededStandFiles[exp.FileRel] {
				return nil, fmt.Errorf("recording_artifacts[%d] (%s): file %s is outside default_tenant_preseeded_stand 10-file scope", i, a.Observation, exp.FileRel)
			}
			if exp.ObsKind != "read-raw" || exp.EffectiveTenant != DefaultTenant || !IsAllTenantCollectionRead(exp.ReadOp) {
				return nil, fmt.Errorf("recording_artifacts[%d] (%s): default_tenant_preseeded_stand requires default-tenant all-tenant read-raw", i, a.Observation)
			}
			if a.Kind != MismatchBody || a.WantStatus != http.StatusOK || a.GotStatus != http.StatusOK {
				return nil, fmt.Errorf("recording_artifacts[%d] (%s): default_tenant_preseeded_stand requires body_mismatch 200->200", i, a.Observation)
			}
		case ArtifactRecordingStand500ConfigSets:
			if !RecordingStand500Files[exp.FileRel] {
				return nil, fmt.Errorf("recording_artifacts[%d] (%s): file %s is outside recording_stand_500_config_sets 8-file scope", i, a.Observation, exp.FileRel)
			}
			if (exp.ObsKind != "read" && exp.ObsKind != "read-raw") || exp.ReadOp != "read-config-sets" {
				return nil, fmt.Errorf("recording_artifacts[%d] (%s): recording_stand_500_config_sets requires read or read-raw on read-config-sets", i, a.Observation)
			}
			if a.Kind != MismatchReadStatus || a.WantStatus != http.StatusInternalServerError || a.GotStatus != http.StatusOK {
				return nil, fmt.Errorf("recording_artifacts[%d] (%s): recording_stand_500_config_sets requires read_status_mismatch 500->200", i, a.Observation)
			}
		case ArtifactRecordingStandCustomizationLeak:
			if _, ok := RecordingStandCustomizationLeaks[exp.FileRel]; !ok {
				return nil, fmt.Errorf("recording_artifacts[%d] (%s): file %s is outside recording_stand_customization_leak_pips 3-file scope", i, a.Observation, exp.FileRel)
			}
			if (exp.ObsKind != "read" && exp.ObsKind != "read-raw") || exp.ReadOp != "read-config-pips" {
				return nil, fmt.Errorf("recording_artifacts[%d] (%s): recording_stand_customization_leak_pips requires read or read-raw on read-config-pips", i, a.Observation)
			}
			if a.Kind != MismatchBody || a.WantStatus != http.StatusOK || a.GotStatus != http.StatusOK {
				return nil, fmt.Errorf("recording_artifacts[%d] (%s): recording_stand_customization_leak_pips requires body_mismatch 200->200", i, a.Observation)
			}
		default:
			return nil, fmt.Errorf("recording_artifacts[%d] (%s): unknown artifact_class %q", i, a.Observation, a.ArtifactClass)
		}

		va.artifacts[a.Observation] = a
		va.allKeys = append(va.allKeys, a.Observation)
	}

	return va, nil
}

// Match checks whether mismatch is authorized by va. When authorized, it
// returns (true, nil). When listed in va but mismatched on status, error codes,
// body hash, or stand preservation, it returns (false, err) explaining the exact
// violation. When not listed in va, it returns (false, nil).
func (va *ValidatedAllowlist) Match(m Mismatch, caseMarkers []string) (bool, error) {
	if va == nil {
		return false, nil
	}
	if d, ok := va.departures[m.Key]; ok {
		if m.Kind != d.Kind || m.WantStatus != d.WantStatus || m.GotStatus != d.GotStatus {
			return false, fmt.Errorf("allowlist departure %s expects kind=%s %d->%d, got kind=%s %d->%d",
				m.Key, d.Kind, d.WantStatus, d.GotStatus, m.Kind, m.WantStatus, m.GotStatus)
		}
		if !slices.Equal(m.GotErrorCodes, d.GotErrorCodes.Values) {
			return false, fmt.Errorf("allowlist departure %s expects got_error_codes=%v, got %v",
				m.Key, d.GotErrorCodes.Values, m.GotErrorCodes)
		}
		if d.Kind == MismatchBody && m.GotBodySHA256 != d.ExpectedGotBodySHA256 {
			return false, fmt.Errorf("allowlist departure %s expects body sha256 %s, got %s",
				m.Key, d.ExpectedGotBodySHA256, m.GotBodySHA256)
		}
		if scope, ok := va.causeScopes[m.Key]; ok {
			if err := VerifyOutsideScopePreserved(m.WantNormalized, m.GotNormalized, scope); err != nil {
				return false, fmt.Errorf("allowlist departure %s causal scope coverage failed: %w", m.Key, err)
			}
		}
		return true, nil
	}
	if a, ok := va.artifacts[m.Key]; ok {
		if m.Kind != a.Kind || m.WantStatus != a.WantStatus || m.GotStatus != a.GotStatus {
			return false, fmt.Errorf("allowlist artifact %s expects kind=%s %d->%d, got kind=%s %d->%d",
				m.Key, a.Kind, a.WantStatus, a.GotStatus, m.Kind, m.WantStatus, m.GotStatus)
		}
		if !slices.Equal(m.GotErrorCodes, a.GotErrorCodes.Values) {
			return false, fmt.Errorf("allowlist artifact %s expects got_error_codes=%v, got %v",
				m.Key, a.GotErrorCodes.Values, m.GotErrorCodes)
		}
		if m.GotBodySHA256 != a.ExpectedGotBodySHA256 {
			return false, fmt.Errorf("allowlist artifact %s expects body sha256 %s, got %s",
				m.Key, a.ExpectedGotBodySHA256, m.GotBodySHA256)
		}
		if a.ArtifactClass == ArtifactDefaultTenantPreseededStand {
			wantRaw, _ := m.WantNormalized.(*PapReadRawOutcome)
			gotRaw, _ := m.GotNormalized.(*PapReadRawOutcome)
			if err := VerifyPreseededStandPreservation(wantRaw, gotRaw, caseMarkers); err != nil {
				return false, fmt.Errorf("allowlist artifact %s stand preservation failed: %w", m.Key, err)
			}
		}
		if a.ArtifactClass == ArtifactRecordingStandCustomizationLeak {
			fileRel, _, _ := strings.Cut(m.Key, "::")
			approvedLeaks := RecordingStandCustomizationLeaks[fileRel]
			if err := VerifyCustomizationLeakEquality(m.WantNormalized, m.GotNormalized, approvedLeaks); err != nil {
				return false, fmt.Errorf("allowlist artifact %s customization-leak check failed: %w", m.Key, err)
			}
		}
		return true, nil
	}
	return false, nil
}

// AllKeys returns all observation keys declared in departures and
// recording_artifacts.
func (va *ValidatedAllowlist) AllKeys() []string {
	if va == nil {
		return nil
	}
	return slices.Clone(va.allKeys)
}

// --- Input/state cause predicates and causal scope validators ---

type stepRef struct {
	fileRel   string
	caseIndex int
	stepIndex int
}

const maxStoredNumber = 64

func addCauseToScope(scope *CausalReadScope, causeExp ExpectedObservation, lf LoadedFile, refusedSteps map[stepRef]bool) {
	tid := causeExp.EffectiveTenant
	switch causeExp.Op {
	case "write-domain-policies":
		dom := argString(causeExp.Step.Spec.Args, "domain", causeExp.Case.ResourceType)
		scope.TenantSimplifiedPolicyDomains[TenantDomainKey{Tenant: tid, Domain: dom}] = true
	case "write-domain-pips":
		dom := argString(causeExp.Step.Spec.Args, "domain", causeExp.Case.ResourceType)
		scope.TenantPIPDomains[TenantDomainKey{Tenant: tid, Domain: dom}] = true
		val, raw := stepBodyValue(causeExp)
		arr, isArr := val.([]any)
		if raw == nil || !isArr {
			scope.MappingTenants[tid] = true
			return
		}
		for _, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				scope.MappingTenants[tid] = true
				return
			}
			if pt, _ := obj["pipType"].(string); pt == "MAPPING" {
				scope.MappingTenants[tid] = true
				return
			}
		}
		if causeExp.Binding == "put" {
			prior := simulateCommittedTenantPIPs(lf, causeExp, refusedSteps)
			for _, info := range prior {
				if info.hasDomain && info.domain == dom && effectivePIPType(&info.pip) == "MAPPING" {
					scope.MappingTenants[tid] = true
					return
				}
			}
		}
	case "import-pips":
		val, _ := stepBodyValue(causeExp)
		arr, isArr := val.([]any)
		if !isArr {
			scope.WholeTenants[tid] = true
			return
		}
		var prior map[string]simulatedPIP
		for _, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				scope.WholeTenants[tid] = true
				return
			}
			name, ok := obj["name"].(string)
			if !ok || name == "" {
				scope.WholeTenants[tid] = true
				return
			}
			scope.TenantPIPNames[TenantElementKey{Tenant: tid, Element: name}] = true
			if pt, _ := obj["pipType"].(string); pt == "MAPPING" {
				scope.MappingTenants[tid] = true
				continue
			}
			if prior == nil {
				prior = simulateCommittedTenantPIPs(lf, causeExp, refusedSteps)
			}
			if old, existed := prior[name]; existed && effectivePIPType(&old.pip) == "MAPPING" {
				scope.MappingTenants[tid] = true
			}
		}
	case "import-sets":
		val, _ := stepBodyValue(causeExp)
		arr, isArr := val.([]any)
		if !isArr {
			scope.WholeTenants[tid] = true
			return
		}
		for _, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				scope.WholeTenants[tid] = true
				return
			}
			psID, _ := obj["policySetId"].(string)
			trimmedID := strings.TrimSpace(psID)
			if trimmedID != "" {
				// store.importPolicySets upserts strictly by lowercase policySetId, never by domain.
				scope.TenantPolicySetIDs[TenantElementKey{Tenant: tid, Element: strings.ToLower(trimmedID)}] = true
				continue
			}
			if dom, ok := obj["domain"].(string); ok && dom != "" {
				scope.TenantPolicySetDomains[TenantDomainKey{Tenant: tid, Domain: dom}] = true
				continue
			}
			if scope.IDLessWholeTenants == nil {
				scope.IDLessWholeTenants = make(map[string]bool)
			}
			scope.IDLessWholeTenants[tid] = true
		}
	case "delete-set":
		id := strings.TrimSpace(argString(causeExp.Step.Spec.Args, "id", causeExp.Case.ResourceType))
		if id != "" {
			scope.TenantPolicySetIDs[TenantElementKey{Tenant: tid, Element: strings.ToLower(id)}] = true
		} else {
			scope.WholeTenants[tid] = true
		}
	case "assign-permissions":
		scope.MappingTenants[tid] = true
	default:
		scope.WholeTenants[tid] = true
	}
}

func populateProtectedPolicySetIDs(scope *CausalReadScope, lf LoadedFile, readExp ExpectedObservation, tenant string, refusedSteps map[stepRef]bool) {
	if scope.ProtectedPolicySetIDs == nil {
		scope.ProtectedPolicySetIDs = make(map[TenantElementKey]bool)
	}
	if scope.ProtectedPolicySetFingerprints == nil {
		scope.ProtectedPolicySetFingerprints = make(map[TenantElementKey]int)
	}
	prior := simulateCommittedTenantPolicySets(lf, readExp.CaseIndex, readExp.StepIndex+1, tenant, refusedSteps)
	tenantJSON, err := json.Marshal(tenant)
	if err != nil {
		tenantJSON = []byte(`""`)
	}
	for _, id := range slices.Sorted(maps.Keys(prior)) {
		s := prior[id]
		if !s.generatedID {
			scope.ProtectedPolicySetIDs[TenantElementKey{Tenant: tenant, Element: id}] = true
			continue
		}
		if s.status != "ACTIVE" {
			continue
		}
		canonDoc, err := model.CanonicalPolicySetWithMetadata(s.canonical, s.set.PolicySetID, s.status, s.typ, s.domain, s.hasDomain)
		if err != nil {
			continue
		}
		v3Bytes, err := model.ExportPolicySetV3BytesOrFallback(canonDoc, tenantJSON, false)
		if err != nil {
			continue
		}
		obj, ok := decodeRawNumberPreserving(v3Bytes).(map[string]any)
		if !ok {
			continue
		}
		if fp, err := policySetIdentityFingerprint(obj); err == nil {
			scope.ProtectedPolicySetFingerprints[TenantElementKey{Tenant: tenant, Element: fp}]++
		}
	}
}

func validateCausalScope(readExp, causeExp ExpectedObservation, lf LoadedFile, refusedSteps map[stepRef]bool) error {
	if IsAllTenantCollectionRead(readExp.ReadOp) {
		switch readExp.ReadOp {
		case "read-config-sets":
			if causeExp.Op != "write-domain-policies" && causeExp.Op != "import-sets" && causeExp.Op != "delete-set" {
				return fmt.Errorf("cause op %s does not write policySets collection", causeExp.Op)
			}
		case "read-config-pips":
			if causeExp.Op != "write-domain-pips" && causeExp.Op != "import-pips" && causeExp.Op != "assign-permissions" {
				return fmt.Errorf("cause op %s does not write pips collection", causeExp.Op)
			}
		}
		tenants := goldenTenants(readExp)
		if !tenants[causeExp.EffectiveTenant] {
			return fmt.Errorf("cause tenant %q does not appear in golden read tenants %v", causeExp.EffectiveTenant, slices.Sorted(maps.Keys(tenants)))
		}
		return nil
	}
	// Tenant-scoped reads: read-domain-pips and read-permissions.
	if causeExp.EffectiveTenant != readExp.EffectiveTenant {
		return fmt.Errorf("cause tenant %q != scoped read tenant %q", causeExp.EffectiveTenant, readExp.EffectiveTenant)
	}
	if readExp.ReadOp == "read-domain-pips" {
		readDomain := argString(readExp.Step.Spec.Args, "domain", readExp.Case.ResourceType)
		switch causeExp.Op {
		case "write-domain-pips":
			causeDomain := argString(causeExp.Step.Spec.Args, "domain", causeExp.Case.ResourceType)
			if causeDomain != readDomain {
				return fmt.Errorf("cause domain %q != read-domain-pips domain %q", causeDomain, readDomain)
			}
		case "import-pips":
			if !importPIPsCanAffectDomain(causeExp, readDomain, lf, refusedSteps) {
				return fmt.Errorf("import-pips cause does not target or modify domain %q", readDomain)
			}
		default:
			return fmt.Errorf("cause op %s does not write domain PIPs", causeExp.Op)
		}
	}
	if readExp.ReadOp == "read-permissions" {
		switch causeExp.Op {
		case "assign-permissions":
			if !assignPermissionsCanAffectRead(readExp, causeExp, lf, refusedSteps) {
				return fmt.Errorf("assign-permissions cause does not target role/level of read-permissions in tenant %q", causeExp.EffectiveTenant)
			}
			return nil
		case "write-domain-pips", "import-pips":
			if !pipWriteCanAffectPermissions(causeExp, lf, refusedSteps) {
				return fmt.Errorf("cause op %s does not write or replace a MAPPING PIP in tenant %q", causeExp.Op, causeExp.EffectiveTenant)
			}
		default:
			return fmt.Errorf("cause op %s does not affect permissions", causeExp.Op)
		}
	}
	return nil
}

func scalarAsString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		return strconv.FormatBool(x), true
	default:
		return "", false
	}
}

func effectiveLevelOfPIPs(state map[string]simulatedPIP) string {
	names := slices.Sorted(maps.Keys(state))
	pips := make([]model.PIP, 0, len(names))
	for _, name := range names {
		pips = append(pips, state[name].pip)
	}
	level, err := model.EffectivePermissionsLevel(pips)
	if err != nil {
		return model.PermissionLevelProduct
	}
	return level
}

func assignPermissionsCanAffectRead(readExp, causeExp ExpectedObservation, lf LoadedFile, refusedSteps map[stepRef]bool) bool {
	val, raw := stepBodyValue(causeExp)
	if raw == nil {
		return false
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return false
	}
	causeRole, ok := scalarAsString(obj["role"])
	if !ok {
		return false
	}
	var effCauseLevel string
	if rawLevel, present := obj["level"]; present && rawLevel != nil {
		lv, ok := scalarAsString(rawLevel)
		if !ok {
			return false
		}
		effCauseLevel = lv
	} else {
		priorAtCause := simulateCommittedTenantPIPsAt(lf, causeExp.CaseIndex, causeExp.StepIndex, causeExp.EffectiveTenant, refusedSteps)
		effCauseLevel = effectiveLevelOfPIPs(priorAtCause)
	}
	if effCauseLevel != model.PermissionLevelProduct && effCauseLevel != model.PermissionLevelCustom {
		return false
	}
	readRole := argString(readExp.Step.Spec.Args, "role", readExp.Case.ResourceType)
	readLevel := argString(readExp.Step.Spec.Args, "level", readExp.Case.ResourceType)
	if readLevel != "" {
		return causeRole == readRole && effCauseLevel == readLevel
	}
	priorAtRead := simulateCommittedTenantPIPsAt(lf, readExp.CaseIndex, readExp.StepIndex+1, readExp.EffectiveTenant, refusedSteps)
	effReadLevel := effectiveLevelOfPIPs(priorAtRead)
	if causeRole == readRole && effCauseLevel == effReadLevel {
		return true
	}
	// An omitted-level read selects "product" when no customMapping exists; a
	// refused custom assignment for another role could have introduced a
	// customMapping and flipped EffectivePermissionsLevel to "custom".
	return effCauseLevel == model.PermissionLevelCustom && effReadLevel == model.PermissionLevelProduct
}

func importPIPsCanAffectDomain(causeExp ExpectedObservation, readDomain string, lf LoadedFile, refusedSteps map[stepRef]bool) bool {
	val, raw := stepBodyValue(causeExp)
	arr, isArr := val.([]any)
	if raw == nil || !isArr {
		return true
	}
	var prior map[string]simulatedPIP
	for _, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok {
			return true
		}
		if dom, ok := obj["domain"].(string); ok && dom == readDomain {
			return true
		}
		if name, ok := obj["name"].(string); ok && name != "" {
			if prior == nil {
				prior = simulateCommittedTenantPIPs(lf, causeExp, refusedSteps)
			}
			if old, existed := prior[name]; existed && old.hasDomain && old.domain == readDomain {
				return true
			}
		}
	}
	return false
}

func pipWriteCanAffectPermissions(causeExp ExpectedObservation, lf LoadedFile, refusedSteps map[stepRef]bool) bool {
	val, raw := stepBodyValue(causeExp)
	arr, isArr := val.([]any)
	if raw == nil || !isArr {
		return true
	}
	for _, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok {
			return true
		}
		if pt, _ := obj["pipType"].(string); pt == "MAPPING" {
			return true
		}
	}
	prior := simulateCommittedTenantPIPs(lf, causeExp, refusedSteps)
	if causeExp.Op == "write-domain-pips" {
		if causeExp.Binding != "put" {
			return false
		}
		dom := argString(causeExp.Step.Spec.Args, "domain", causeExp.Case.ResourceType)
		for _, info := range prior {
			if info.hasDomain && info.domain == dom && effectivePIPType(&info.pip) == "MAPPING" {
				return true
			}
		}
		return false
	}
	// import-pips: check if any incoming name updates an existing MAPPING PIP.
	for _, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok {
			return true
		}
		if name, ok := obj["name"].(string); ok && name != "" {
			if old, existed := prior[name]; existed && effectivePIPType(&old.pip) == "MAPPING" {
				return true
			}
		}
	}
	return false
}

func goldenTenants(exp ExpectedObservation) map[string]bool {
	out := make(map[string]bool)
	switch exp.ObsKind {
	case "read":
		var g PapReadOutcome
		if json.Unmarshal(exp.GoldenRaw, &g) == nil {
			for _, t := range g.KeptTenants {
				out[t] = true
			}
			collectTenants(g.Body, out)
		}
	case "read-raw":
		var g PapReadRawOutcome
		if json.Unmarshal(exp.GoldenRaw, &g) == nil {
			collectTenants(g.Body, out)
		}
	}
	return out
}

func argString(args map[string]any, key, rt string) string {
	v, ok := args[key]
	if !ok {
		return ""
	}
	return ArgText(v, rt)
}

const maxTenantSelectorBytes = 128

func hasControlChar(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

func invalidTenantSelector(s string) bool {
	return len(s) > maxTenantSelectorBytes || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl)
}

func isBlankString(s string) bool {
	return strings.TrimSpace(s) == ""
}

func stepBodyValue(exp ExpectedObservation) (any, json.RawMessage) {
	if exp.Step.PrimaryCall == nil || exp.Step.PrimaryCall.Body == nil {
		return nil, nil
	}
	return decodeRawNumberPreserving(exp.Step.PrimaryCall.Body), exp.Step.PrimaryCall.Body
}

func validateInputCause(d DepartureEntry, exp ExpectedObservation, lf LoadedFile, refusedSteps map[stepRef]bool) error {
	switch d.DepartureClass {
	case "r7_unsupported_method_405":
		return nil
	case "r7_read_control_char_400":
		wantCodes, ok := readControlCharRequiredCodes(exp)
		if !ok {
			return fmt.Errorf("op %s has no control character in tenant_id, domain, or role", exp.Op)
		}
		if !slices.Equal(d.GotErrorCodes.Values, wantCodes) {
			return fmt.Errorf("r7_read_control_char_400 requires got_error_codes %v for failing field, got %v", wantCodes, d.GotErrorCodes.Values)
		}
		return nil

	case "r7_write_control_char":
		wantCodes, ok := writeControlCharRequiredCodes(exp)
		if !ok {
			return fmt.Errorf("step has no control character in domain, tenant_id, PIP name, or role")
		}
		if !slices.Equal(d.GotErrorCodes.Values, wantCodes) {
			return fmt.Errorf("r7_write_control_char requires got_error_codes %v for failing field, got %v", wantCodes, d.GotErrorCodes.Values)
		}
		return nil

	case "r7_write_blank_required_string":
		if _, _, stopped := writePreDecodeRefusal(exp); stopped {
			return fmt.Errorf("step stops at pre-decode stage before blank-required-string decoding")
		}
		// Control-character validation takes precedence over blankness (matching model/permissions.go).
		if writeBodyHasControlChar(exp) {
			return fmt.Errorf("step contains a control character, which belongs to r7_write_control_char")
		}
		if !writeHasBlankRequiredString(exp) {
			return fmt.Errorf("step has no empty or whitespace-only R7 required string field")
		}
		if errs, failed := deriveWriteDecodeErrors(exp); failed {
			return checkExactRequiredCodes(d.GotErrorCodes.Values, errorCodeSet(errs))
		}
		if exp.Op == "write-domain-pips" || exp.Op == "import-pips" {
			ref := derivePIPWriteRefusal(exp, lf, refusedSteps)
			if ref.stage == pipWriteStageStore && (ref.hasR8 || ref.codes[string(model.ElementUnreadable)]) {
				return checkExactRequiredCodes(d.GotErrorCodes.Values, ref.codes)
			}
		}
		return fmt.Errorf("step does not fail decode or blank required string validation")

	case "r7_scalar_coercion":
		if _, _, stopped := writePreDecodeRefusal(exp); stopped {
			return fmt.Errorf("step stops at pre-decode stage before scalar-coercion decoding")
		}
		if !writeHasScalarCoercion(exp) {
			return fmt.Errorf("step body has no JSON scalar/container type mismatch on typed fields")
		}
		errs, failed := deriveWriteDecodeErrors(exp)
		if !failed {
			return fmt.Errorf("step body does not fail decode stage for r7_scalar_coercion")
		}
		return checkExactRequiredCodes(d.GotErrorCodes.Values, errorCodeSet(errs))

	case "r7_http_500_to_4xx":
		if d.GotStatus == http.StatusUnsupportedMediaType && len(d.GotErrorCodes.Values) != 0 {
			return fmt.Errorf("r7_http_500_to_4xx 500->415 requires empty got_error_codes, got %v", d.GotErrorCodes.Values)
		}
		if d.GotStatus == http.StatusBadRequest && !slices.Equal(d.GotErrorCodes.Values, []string{"FORMAT_INVALID"}) {
			return fmt.Errorf("r7_http_500_to_4xx 500->400 requires got_error_codes [FORMAT_INVALID], got %v", d.GotErrorCodes.Values)
		}
		if writeHas500To4xxFormatInput(exp, d.GotStatus) {
			return nil
		}
		return fmt.Errorf("step input has no missing body (415) or malformed JSON / missing required field (400)")

	case "r4_duplicate_pip_400":
		if err := validateDuplicatePIPInput(exp, lf, refusedSteps, d.GotErrorCodes.Values); err != nil {
			return err
		}
		return nil

	case "r8_pip_structural":
		if writeHasScalarCoercion(exp) {
			return fmt.Errorf("step body has scalar type coercion, which belongs to r7_scalar_coercion")
		}
		if exp.Op == "write-domain-pips" || exp.Op == "import-pips" {
			ref := derivePIPWriteRefusal(exp, lf, refusedSteps)
			if ref.stage != pipWriteStageStore || !ref.hasR8 {
				return fmt.Errorf("step body has no R8 single-declaration PIP structural, unreadable, or unsupported violation (stage=%s)", ref.stage)
			}
			return checkExactRequiredCodes(d.GotErrorCodes.Values, ref.codes)
		}
		if exp.Op == "write-domain-policies" || exp.Op == "import-sets" {
			ref := derivePolicyWriteRefusal(exp, lf, refusedSteps)
			if ref.stage != policyWriteStageStore || !ref.hasR8Policy {
				return fmt.Errorf("step body has no R8 non-executable or unreadable policy-set violation (stage=%s)", ref.stage)
			}
			return checkExactRequiredCodes(d.GotErrorCodes.Values, ref.codes)
		}
		return fmt.Errorf("op %s has no R8 structural predicate", exp.Op)

	case "r20_pip_semantic":
		if writeHasScalarCoercion(exp) {
			return fmt.Errorf("step body has scalar type coercion, which belongs to r7_scalar_coercion")
		}
		ref := derivePIPWriteRefusal(exp, lf, refusedSteps)
		if ref.stage != pipWriteStageStore || !ref.hasR20 {
			return fmt.Errorf("step body has no R20 prohibited header, invalid jsonPath/url, or cross-PIP reference violation (stage=%s)", ref.stage)
		}
		return checkExactRequiredCodes(d.GotErrorCodes.Values, ref.codes)

	default:
		return fmt.Errorf("no input predicate for class %q", d.DepartureClass)
	}
}

func readControlCharRequiredCodes(exp ExpectedObservation) ([]string, bool) {
	// access.Guard.Authorize validates tenant_id first (length/UTF-8/control chars)
	// and answers 400 FORMAT_INVALID. Only an actual control character qualifies
	// as r7_read_control_char_400; non-control selector failures stop pre-decode
	// before domain/role checks and are rejected.
	if invalidTenantSelector(exp.EffectiveTenant) {
		if hasControlChar(exp.EffectiveTenant) {
			return []string{"FORMAT_INVALID"}, true
		}
		return nil, false
	}
	switch exp.Op {
	case "read-domain-pips":
		if hasControlChar(argString(exp.Step.Spec.Args, "domain", exp.Case.ResourceType)) {
			return nil, true
		}
	case "read-permissions":
		if hasControlChar(argString(exp.Step.Spec.Args, "role", exp.Case.ResourceType)) {
			return []string{"FORMAT_INVALID"}, true
		}
	}
	return nil, false
}

func writeBodyHasControlChar(exp ExpectedObservation) bool {
	val, _ := stepBodyValue(exp)
	if val == nil {
		return false
	}
	switch exp.Op {
	case "write-domain-pips", "import-pips":
		for _, pip := range extractPIPObjects(val) {
			if name, ok := pip["name"].(string); ok && hasControlChar(name) {
				return true
			}
		}
	case "assign-permissions":
		if obj, ok := val.(map[string]any); ok {
			if role, ok := obj["role"].(string); ok && hasControlChar(role) {
				return true
			}
		}
	}
	return false
}

func writeControlCharRequiredCodes(exp ExpectedObservation) ([]string, bool) {
	// access.Guard.Authorize runs before handlers and returns 400 FORMAT_INVALID.
	// Only an actual control character qualifies as r7_write_control_char.
	if invalidTenantSelector(exp.EffectiveTenant) {
		if hasControlChar(exp.EffectiveTenant) {
			return []string{"FORMAT_INVALID"}, true
		}
		return nil, false
	}
	// domainAndTenant runs before body decoding and returns empty 400.
	if exp.Op == "write-domain-pips" || exp.Op == "write-domain-policies" {
		dom := argString(exp.Step.Spec.Args, "domain", exp.Case.ResourceType)
		if !model.ValidDomain(dom) {
			if hasControlChar(dom) {
				return nil, true
			}
			return nil, false
		}
	}
	if exp.Step.PrimaryCall == nil || exp.Step.PrimaryCall.Body == nil {
		return nil, false
	}
	if !writeBodyHasControlChar(exp) {
		return nil, false
	}
	errs, failed := deriveWriteDecodeErrors(exp)
	if !failed {
		return nil, false
	}
	return slices.Sorted(maps.Keys(errorCodeSet(errs))), true
}

func writeHasBlankRequiredString(exp ExpectedObservation) bool {
	val, _ := stepBodyValue(exp)
	if val == nil {
		return false
	}
	switch exp.Op {
	case "write-domain-policies":
		arr, ok := val.([]any)
		if !ok {
			return false
		}
		for _, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			for _, field := range []string{"component", "resourceType", "operation"} {
				if s, ok := obj[field].(string); ok && isBlankString(s) {
					return true
				}
			}
			for _, listField := range []string{"roles", "serviceAccounts"} {
				if elems, ok := obj[listField].([]any); ok {
					for _, e := range elems {
						if s, ok := e.(string); ok && isBlankString(s) {
							return true
						}
					}
				}
			}
			if comp, _ := obj["component"].(string); comp == "ALL" {
				for _, f := range []string{"condition", "rsqlPredicate"} {
					if s, ok := obj[f].(string); ok && s == "" {
						return true
					}
				}
			}
		}
	case "write-domain-pips", "import-pips":
		for _, pip := range extractPIPObjects(val) {
			if pt, ok := pip["pipType"].(string); ok && isBlankString(pt) {
				return true
			}
			if name, ok := pip["name"].(string); ok && isBlankString(name) {
				return true
			}
		}
	case "assign-permissions":
		if obj, ok := val.(map[string]any); ok {
			if s, ok := obj["role"].(string); ok && isBlankString(s) {
				return true
			}
			if mapping, ok := obj["mapping"].([]any); ok {
				for _, item := range mapping {
					entry, ok := item.(map[string]any)
					if !ok {
						continue
					}
					if s, ok := entry["permission"].(string); ok && isBlankString(s) {
						return true
					}
					if pipNames, ok := entry["pipNames"].([]any); ok {
						for _, pn := range pipNames {
							if s, ok := pn.(string); ok && isBlankString(s) {
								return true
							}
						}
					}
				}
			}
		}
	}
	return false
}

func writeHasScalarCoercion(exp ExpectedObservation) bool {
	val, _ := stepBodyValue(exp)
	if val == nil {
		return false
	}
	switch exp.Op {
	case "write-domain-pips", "import-pips":
		for _, pip := range extractPIPObjects(val) {
			if pipHasTypeMismatch(pip) {
				return true
			}
		}
	case "write-domain-policies":
		arr, ok := val.([]any)
		if !ok {
			return false
		}
		for _, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if simplifiedPolicyHasTypeMismatch(obj) {
				return true
			}
		}
	case "import-sets":
		arr, ok := val.([]any)
		if !ok {
			return false
		}
		for _, item := range arr {
			if obj, ok := item.(map[string]any); ok && policySetHasTypeMismatch(obj) {
				return true
			}
		}
	case "assign-permissions":
		if obj, ok := val.(map[string]any); ok {
			for _, f := range []string{"role", "level"} {
				if v, present := obj[f]; present && v != nil {
					if _, isStr := v.(string); !isStr {
						return true
					}
				}
			}
			if v, present := obj["mapping"]; present && v != nil {
				elems, isArr := v.([]any)
				if !isArr {
					return true
				}
				for _, item := range elems {
					entry, ok := item.(map[string]any)
					if !ok {
						return true
					}
					if pv, present := entry["permission"]; present && pv != nil {
						if _, isStr := pv.(string); !isStr {
							return true
						}
					}
					if nv, present := entry["pipNames"]; present && nv != nil {
						names, isArr := nv.([]any)
						if !isArr {
							return true
						}
						for _, n := range names {
							if _, isStr := n.(string); !isStr {
								return true
							}
						}
					}
				}
			}
		}
	}
	return false
}

func isJSONInt(v any) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	_, err := strconv.ParseInt(n.String(), 10, 64)
	return err == nil
}

func pipHasTypeMismatch(pip map[string]any) bool {
	strFields := []string{
		"name", "pipType", "type", "claim", "header", "headers", "url", "beanName",
		"jsonPath", "httpMethod", "resourceType", "description", "defaultValue", "domain",
	}
	for _, f := range strFields {
		if v, present := pip[f]; present && v != nil {
			if _, ok := v.(string); !ok {
				return true
			}
		}
	}
	for _, f := range []string{"cacheable", "deprecated"} {
		if v, present := pip[f]; present && v != nil {
			if _, ok := v.(bool); !ok {
				return true
			}
		}
	}
	for _, f := range []string{"cachePeriod", "timeoutSeconds"} {
		if v, present := pip[f]; present && v != nil {
			if !isJSONInt(v) {
				return true
			}
		}
	}
	if v, present := pip["requestAttributes"]; present && v != nil {
		if _, ok := v.(map[string]any); !ok {
			return true
		}
	}
	if v, present := pip["query"]; present && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return true
		}
		for _, val := range m {
			if _, isStr := val.(string); !isStr {
				return true
			}
		}
	}
	for _, f := range []string{"productMapping", "customMapping"} {
		if v, present := pip[f]; present && v != nil {
			m, ok := v.(map[string]any)
			if !ok {
				return true
			}
			for _, inner := range m {
				im, ok := inner.(map[string]any)
				if !ok {
					return true
				}
				for _, listVal := range im {
					list, ok := listVal.([]any)
					if !ok {
						return true
					}
					for _, e := range list {
						if _, isStr := e.(string); !isStr {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func simplifiedPolicyHasTypeMismatch(obj map[string]any) bool {
	strFields := []string{
		"id", "component", "resourceType", "operation", "condition", "rsqlPredicate", "reason",
	}
	for _, f := range strFields {
		if v, present := obj[f]; present && v != nil {
			if _, ok := v.(string); !ok {
				return true
			}
		}
	}
	for _, f := range []string{"allowM2MAccess", "applicableForFrontend"} {
		if v, present := obj[f]; present && v != nil {
			if _, ok := v.(bool); !ok {
				return true
			}
		}
	}
	for _, f := range []string{"roles", "serviceAccounts"} {
		if v, present := obj[f]; present && v != nil {
			elems, ok := v.([]any)
			if !ok {
				return true
			}
			for _, e := range elems {
				if _, isStr := e.(string); !isStr {
					return true
				}
			}
		}
	}
	if v, present := obj["predicates"]; present && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return true
		}
		if mp, ok := m["mongodbPredicate"]; ok && mp != nil {
			if _, isStr := mp.(string); !isStr {
				return true
			}
		}
	}
	return false
}

func policySetHasTypeMismatch(obj map[string]any) bool {
	for _, f := range []string{
		"policySetId", "name", "type", "domain", "component", "status", "target", "combiningAlgorithm", "description",
	} {
		if v, present := obj[f]; present && v != nil {
			if _, ok := v.(string); !ok {
				return true
			}
		}
	}
	if v, present := obj["deprecated"]; present && v != nil {
		if _, ok := v.(bool); !ok {
			return true
		}
	}
	if v, present := obj["iterate"]; present && v != nil {
		it, ok := v.(map[string]any)
		if !ok {
			return true
		}
		for _, f := range []string{"foreach", "combiningAlgorithm"} {
			if iv, has := it[f]; has && iv != nil {
				if _, isStr := iv.(string); !isStr {
					return true
				}
			}
		}
	}
	if v, present := obj["policies"]; present && v != nil {
		policies, ok := v.([]any)
		if !ok {
			return true
		}
		for _, p := range policies {
			pm, ok := p.(map[string]any)
			if !ok {
				return true
			}
			for _, f := range []string{"policyId", "name", "target", "combiningAlgorithm", "description"} {
				if fv, has := pm[f]; has && fv != nil {
					if _, isStr := fv.(string); !isStr {
						return true
					}
				}
			}
			if dv, has := pm["deprecated"]; has && dv != nil {
				if _, isBool := dv.(bool); !isBool {
					return true
				}
			}
			if rv, has := pm["rules"]; has && rv != nil {
				rules, ok := rv.([]any)
				if !ok {
					return true
				}
				for _, r := range rules {
					rm, ok := r.(map[string]any)
					if !ok {
						return true
					}
					for _, f := range []string{
						"ruleId", "name", "ruleType", "target", "condition", "effect",
						"rsqlPredicate", "sqlPredicate", "mongodbPredicate", "predicate", "description",
					} {
						if rfv, has := rm[f]; has && rfv != nil {
							if _, isStr := rfv.(string); !isStr {
								return true
							}
						}
					}
					if dv, has := rm["deprecated"]; has && dv != nil {
						if _, isBool := dv.(bool); !isBool {
							return true
						}
					}
					if cpv, has := rm["customPredicate"]; has && cpv != nil {
						cp, ok := cpv.(map[string]any)
						if !ok {
							return true
						}
						if pv, has := cp["predicate"]; has && pv != nil {
							if _, isStr := pv.(string); !isStr {
								return true
							}
						}
						if pv, has := cp["params"]; has && pv != nil {
							if _, isObj := pv.(map[string]any); !isObj {
								return true
							}
						}
					}
				}
			}
		}
	}
	if v, present := obj["policySets"]; present && v != nil {
		nested, ok := v.([]any)
		if !ok {
			return true
		}
		for _, ns := range nested {
			nm, ok := ns.(map[string]any)
			if !ok {
				return true
			}
			if policySetHasTypeMismatch(nm) {
				return true
			}
		}
	}
	return false
}

// writePreDecodeRefusal mirrors the exact pre-decode request checks executed
// before body parsing: access.Guard.Authorize (tenant_id), domainAndTenant
// (path domain), and writableBody (missing body / Content-Type -> 415).
func writePreDecodeRefusal(exp ExpectedObservation) (status int, codes []string, stopped bool) {
	if invalidTenantSelector(exp.EffectiveTenant) {
		return http.StatusBadRequest, []string{"FORMAT_INVALID"}, true
	}
	if exp.Op == "write-domain-pips" || exp.Op == "write-domain-policies" {
		dom := argString(exp.Step.Spec.Args, "domain", exp.Case.ResourceType)
		if !model.ValidDomain(dom) {
			return http.StatusBadRequest, nil, true
		}
	}
	if exp.Op != "delete-set" && (exp.Step.PrimaryCall == nil || exp.Step.PrimaryCall.Body == nil) {
		return http.StatusUnsupportedMediaType, nil, true
	}
	return 0, nil, false
}

func deriveWriteDecodeParts(exp ExpectedObservation) (storableErrs, readerErrs []model.Error) {
	if _, _, stopped := writePreDecodeRefusal(exp); stopped {
		return nil, nil
	}
	if exp.Step.PrimaryCall == nil || exp.Step.PrimaryCall.Body == nil {
		return nil, nil
	}
	raw := []byte(exp.Step.PrimaryCall.Body)
	switch exp.Op {
	case "write-domain-pips":
		dom := argString(exp.Step.Spec.Args, "domain", exp.Case.ResourceType)
		storableErrs = model.CheckStorable(raw, model.PIPBody, maxStoredNumber)
		_, readerErrs = model.ReadPIPs(raw, dom)
		return storableErrs, readerErrs
	case "import-pips":
		storableErrs = model.CheckStorable(raw, model.PIPBody, maxStoredNumber)
		_, readerErrs = model.ReadImportedPIPs(raw)
		return storableErrs, readerErrs
	case "write-domain-policies":
		dom := argString(exp.Step.Spec.Args, "domain", exp.Case.ResourceType)
		storableErrs = model.CheckStorable(raw, model.PolicyBody, maxStoredNumber)
		recs, ferrs := model.ReadPolicies(raw)
		readerErrs = ferrs
		if len(storableErrs)+len(readerErrs) > 0 {
			return storableErrs, readerErrs
		}
		_, berrs := model.Build(dom, recs)
		return nil, berrs
	case "import-sets":
		storableErrs = model.CheckStorable(raw, model.PolicySetBody, maxStoredNumber)
		_, readerErrs = model.ReadPolicySets(raw)
		return storableErrs, readerErrs
	case "assign-permissions":
		storableErrs = model.CheckStorable(raw, model.ObjectBody, maxStoredNumber)
		_, readerErrs = model.ReadAssignPermissionsWithBudget(raw, model.MaxAssignDiagnostics-len(storableErrs))
		return storableErrs, readerErrs
	default:
		return nil, nil
	}
}

func deriveWriteDecodeErrors(exp ExpectedObservation) ([]model.Error, bool) {
	storableErrs, readerErrs := deriveWriteDecodeParts(exp)
	errs := make([]model.Error, 0, len(storableErrs)+len(readerErrs))
	errs = append(errs, storableErrs...)
	errs = append(errs, readerErrs...)
	return errs, len(errs) > 0
}

func errorCodeSet(errs []model.Error) map[string]bool {
	out := make(map[string]bool, len(errs))
	for _, e := range errs {
		out[string(e.Code)] = true
	}
	return out
}

func isMalformedNonBlankUUID(v any) bool {
	s, ok := v.(string)
	if !ok {
		return true
	}
	trimmed := strings.TrimSpace(s)
	return trimmed != "" && !wholeUUIDRe.MatchString(trimmed)
}

func policySetHasStructuralFormatCause(obj map[string]any) bool {
	if raw, present := obj["policySetId"]; present && raw != nil && isMalformedNonBlankUUID(raw) {
		return true
	}
	if raw, present := obj["policies"]; present && raw != nil {
		arr, ok := raw.([]any)
		if !ok {
			return true
		}
		for _, p := range arr {
			pm, ok := p.(map[string]any)
			if !ok {
				return true
			}
			if pid, has := pm["policyId"]; has && pid != nil && isMalformedNonBlankUUID(pid) {
				return true
			}
			if rraw, has := pm["rules"]; has && rraw != nil {
				rarr, ok := rraw.([]any)
				if !ok {
					return true
				}
				for _, r := range rarr {
					rm, ok := r.(map[string]any)
					if !ok {
						return true
					}
					if rid, has := rm["ruleId"]; has && rid != nil && isMalformedNonBlankUUID(rid) {
						return true
					}
				}
			}
		}
	}
	if raw, present := obj["policySets"]; present && raw != nil {
		arr, ok := raw.([]any)
		if !ok {
			return true
		}
		for _, nested := range arr {
			nm, ok := nested.(map[string]any)
			if !ok {
				return true
			}
			if policySetHasStructuralFormatCause(nm) {
				return true
			}
		}
	}
	return false
}

// writeHasR7StructuralFormatCause reports whether a valid-JSON write body has
// one of the structural format defects covered by ADR-0112 R7's non-widening
// 500->400 departure (wrong root container/null, null/non-object array element,
// or missing/null required request field), excluding optional enum errors such
// as assign-permissions.level: "bogus".
func writeHasR7StructuralFormatCause(exp ExpectedObservation) bool {
	val, raw := stepBodyValue(exp)
	if raw == nil {
		return false
	}
	switch exp.Op {
	case "write-domain-pips", "import-pips":
		arr, ok := val.([]any)
		if !ok {
			return true
		}
		for _, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				return true
			}
			if v, present := obj["name"]; !present || v == nil {
				return true
			}
		}
	case "write-domain-policies":
		arr, ok := val.([]any)
		if !ok {
			return true
		}
		for _, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				return true
			}
			for _, f := range []string{"component", "resourceType", "operation"} {
				if v, present := obj[f]; !present || v == nil {
					return true
				}
			}
		}
	case "import-sets":
		arr, ok := val.([]any)
		if !ok {
			return true
		}
		for _, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				return true
			}
			if policySetHasStructuralFormatCause(obj) {
				return true
			}
		}
	case "assign-permissions":
		obj, ok := val.(map[string]any)
		if !ok {
			return true
		}
		if v, present := obj["role"]; !present || v == nil {
			return true
		}
		rawMapping, present := obj["mapping"]
		if !present || rawMapping == nil {
			return true
		}
		mapping, ok := rawMapping.([]any)
		if !ok {
			return true
		}
		for _, item := range mapping {
			entry, ok := item.(map[string]any)
			if !ok {
				return true
			}
			if v, has := entry["permission"]; !has || v == nil {
				return true
			}
		}
	}
	return false
}

func writeHas500To4xxFormatInput(exp ExpectedObservation, gotStatus int) bool {
	// handleDeletePolicySet answers 404 (never 400 or 415) for non-UUID path IDs.
	if exp.Op == "delete-set" {
		return false
	}
	preStatus, _, stopped := writePreDecodeRefusal(exp)
	if stopped {
		return gotStatus == http.StatusUnsupportedMediaType && preStatus == http.StatusUnsupportedMediaType
	}
	if gotStatus != http.StatusBadRequest {
		return false
	}
	raw := []byte(exp.Step.PrimaryCall.Body)
	storableErrs, readerErrs := deriveWriteDecodeParts(exp)
	if !json.Valid(raw) {
		errs := append(slices.Clone(storableErrs), readerErrs...)
		codes := errorCodeSet(errs)
		return len(codes) == 1 && codes[string(model.FormatInvalid)]
	}
	// On valid JSON, reject pure ADR-0112 R18 CheckStorable refusals (such as
	// NUL or oversized numbers in unknown members) and non-structural reader
	// errors (such as optional enum assign-permissions.level: "bogus").
	if len(storableErrs) > 0 || len(readerErrs) == 0 {
		return false
	}
	codes := errorCodeSet(readerErrs)
	if len(codes) != 1 || !codes[string(model.FormatInvalid)] {
		return false
	}
	return writeHasR7StructuralFormatCause(exp)
}

func validateDuplicatePIPInput(exp ExpectedObservation, lf LoadedFile, refusedSteps map[stepRef]bool, gotCodes []string) error {
	ref := derivePIPWriteRefusal(exp, lf, refusedSteps)
	if (ref.stage != pipWriteStageDecode && ref.stage != pipWriteStageStore) || !ref.codes[string(model.DuplicateElement)] {
		return fmt.Errorf("PIP write has neither request-local duplicate names nor a cross-domain collision in tenant %q (stage=%s, codes=%v)",
			exp.EffectiveTenant, ref.stage, slices.Sorted(maps.Keys(ref.codes)))
	}
	return checkExactRequiredCodes(gotCodes, ref.codes)
}

type simulatedPIP struct {
	pip       model.PIP
	domain    string
	hasDomain bool
	canonical []byte
}

func effectivePIPType(p *model.PIP) string {
	if p.PipType == nil {
		return "GENERAL"
	}
	return *p.PipType
}

func pipDomainPair(p *model.PIP) (domain string, hasDomain bool) {
	if p.Domain == nil || *p.Domain == "" {
		return "", false
	}
	return *p.Domain, true
}

func syncSimulatedPIP(p model.PIP, domain string, hasDomain bool) simulatedPIP {
	if hasDomain {
		domCopy := domain
		p.Domain = &domCopy
	} else {
		p.Domain = nil
	}
	canon, err := canonicalPIPDocument(p)
	if err != nil {
		canon = nil
	}
	return simulatedPIP{
		pip:       p,
		domain:    domain,
		hasDomain: hasDomain,
		canonical: canon,
	}
}

func canonicalPIPDocument(p model.PIP) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	return model.Canonical(raw)
}

func stepGoldenAccepted(lf LoadedFile, sc SelectedCase, st ResolvedStep) bool {
	caseGolden, ok := lf.Golden[sc.Spec.ID]
	if !ok {
		return false
	}
	for _, obs := range st.Observations {
		if obs.Kind == "status" || obs.Kind == "error-class" {
			raw, ok := caseGolden[obs.GoldenKey]
			if !ok {
				continue
			}
			status, err := goldenStatusOf(raw)
			if err != nil {
				return false
			}
			return is2xx(status)
		}
	}
	// Steps without status/error-class observations (e.g. read-only steps) are not writes.
	return false
}

func simulateCommittedTenantPIPs(lf LoadedFile, target ExpectedObservation, refusedSteps map[stepRef]bool) map[string]simulatedPIP {
	return simulateCommittedTenantPIPsAt(lf, target.CaseIndex, target.StepIndex, target.EffectiveTenant, refusedSteps)
}

func simulateCommittedTenantPIPsAt(lf LoadedFile, targetCase, targetStep int, tenant string, refusedSteps map[stepRef]bool) map[string]simulatedPIP {
	state := make(map[string]simulatedPIP)
	for ci, sc := range lf.Cases {
		if ci > targetCase {
			break
		}
		stoppedCase := false
		for si, st := range sc.Steps {
			if ci == targetCase && si >= targetStep {
				break
			}
			if stoppedCase {
				break
			}
			isRefused := refusedSteps[stepRef{fileRel: lf.Rel, caseIndex: ci, stepIndex: si}] || !stepGoldenAccepted(lf, sc, st)
			if isRefused {
				if st.PrimaryCall != nil && st.Spec.OnRefusal != "continue" {
					stoppedCase = true
				}
				continue
			}
			if st.EffectiveTenant != tenant {
				continue
			}
			if st.PrimaryCall == nil {
				continue
			}
			switch st.Spec.Op {
			case "write-domain-pips":
				if st.PrimaryCall.Body == nil {
					continue
				}
				pathDomain := argString(st.Spec.Args, "domain", sc.ResourceType)
				raw := []byte(st.PrimaryCall.Body)
				if errs := model.CheckStorable(raw, model.PIPBody, maxStoredNumber); len(errs) > 0 {
					continue
				}
				next, ferrs := model.ReadPIPs(raw, pathDomain)
				if len(ferrs) > 0 {
					continue
				}
				if st.ResolvedBinding == "post" {
					domainHasAny := false
					for _, existing := range state {
						if existing.hasDomain && existing.domain == pathDomain {
							domainHasAny = true
							break
						}
					}
					if domainHasAny {
						continue
					}
					for _, p := range next {
						if _, taken := state[p.Name]; taken {
							continue
						}
						state[p.Name] = syncSimulatedPIP(p, pathDomain, true)
					}
				} else {
					var removedPIPs []model.PIP
					for k, existing := range state {
						if existing.hasDomain && existing.domain == pathDomain {
							removedPIPs = append(removedPIPs, existing.pip)
							delete(state, k)
						}
					}
					model.CarryUnknownPIPs(removedPIPs, next)
					for _, p := range next {
						if _, taken := state[p.Name]; taken {
							continue
						}
						state[p.Name] = syncSimulatedPIP(p, pathDomain, true)
					}
				}
			case "import-pips":
				if st.PrimaryCall.Body == nil {
					continue
				}
				raw := []byte(st.PrimaryCall.Body)
				if errs := model.CheckStorable(raw, model.PIPBody, maxStoredNumber); len(errs) > 0 {
					continue
				}
				incoming, ferrs := model.ReadImportedPIPs(raw)
				if len(ferrs) > 0 {
					continue
				}
				replacedPIPs := make([]model.PIP, 0, len(incoming))
				for i := range incoming {
					if old, existed := state[incoming[i].Name]; existed {
						replacedPIPs = append(replacedPIPs, old.pip)
						if effectivePIPType(&incoming[i]) == "MAPPING" && len(incoming[i].ProductMapping) == 0 &&
							effectivePIPType(&old.pip) == "MAPPING" && len(old.pip.ProductMapping) > 0 {
							incoming[i].ProductMapping = bytes.Clone(old.pip.ProductMapping)
						}
					}
				}
				model.CarryUnknownPIPs(replacedPIPs, incoming)
				for _, p := range incoming {
					dom, hasDom := pipDomainPair(&p)
					state[p.Name] = syncSimulatedPIP(p, dom, hasDom)
				}
			case "replace-all-pips":
				if st.PrimaryCall.Body == nil {
					continue
				}
				raw := []byte(st.PrimaryCall.Body)
				if errs := model.CheckStorable(raw, model.PIPBody, maxStoredNumber); len(errs) > 0 {
					continue
				}
				incoming, ferrs := model.ReadImportedPIPs(raw)
				if len(ferrs) > 0 {
					continue
				}
				oldList := make([]model.PIP, 0, len(state))
				for _, existing := range state {
					oldList = append(oldList, existing.pip)
				}
				model.CarryUnknownPIPs(oldList, incoming)
				clear(state)
				for _, p := range incoming {
					dom, hasDom := pipDomainPair(&p)
					state[p.Name] = syncSimulatedPIP(p, dom, hasDom)
				}
			case "delete-domain-pips":
				pathDomain := argString(st.Spec.Args, "domain", sc.ResourceType)
				for k, existing := range state {
					if existing.hasDomain && existing.domain == pathDomain {
						delete(state, k)
					}
				}
			case "delete-pip":
				name := argString(st.Spec.Args, "name", sc.ResourceType)
				delete(state, name)
			case "assign-permissions":
				if st.PrimaryCall.Body == nil {
					continue
				}
				raw := []byte(st.PrimaryCall.Body)
				errs := model.CheckStorable(raw, model.ObjectBody, maxStoredNumber)
				req, ferrs := model.ReadAssignPermissionsWithBudget(raw, model.MaxAssignDiagnostics-len(errs))
				if len(errs)+len(ferrs) > 0 {
					continue
				}
				storedNames := slices.Sorted(maps.Keys(state))
				decodedPIPs := make([]model.PIP, 0, len(storedNames))
				for _, name := range storedNames {
					decodedPIPs = append(decodedPIPs, state[name].pip)
				}
				var level string
				if req.Level != nil {
					level = *req.Level
				} else {
					var err error
					level, err = model.EffectivePermissionsLevel(decodedPIPs)
					if err != nil {
						continue
					}
				}
				res, aerrs, internalErr := model.ApplyAssignPermissions(
					st.EffectiveTenant, decodedPIPs, nil, req.Role, level, req.Mapping, 0,
				)
				if internalErr != nil || len(aerrs) > 0 {
					continue
				}
				for _, p := range res.Changed {
					dom, hasDom := pipDomainPair(&p)
					state[p.Name] = syncSimulatedPIP(p, dom, hasDom)
				}
			}
		}
	}
	return state
}

type pipWriteStage string

const (
	pipWriteStagePreDecode   pipWriteStage = "pre-decode"
	pipWriteStageDecode      pipWriteStage = "decode"
	pipWriteStageConflict409 pipWriteStage = "conflict-409"
	pipWriteStageStore       pipWriteStage = "store"
	pipWriteStageOK          pipWriteStage = "ok"
)

type pipWriteRefusal struct {
	stage  pipWriteStage
	errs   []model.Error
	codes  map[string]bool
	hasR8  bool
	hasR20 bool
}

type pipDiagKind int

const (
	pipDiagOther pipDiagKind = iota
	pipDiagR8
	pipDiagR20
)

// classifyPIPDiagnostic partitions validate.PIPs errors by fixed, prefix-anchored
// diagnostic templates outside quoted caller values (avoiding substring matches
// against echoed user input and keeping ELEMENT_UNREADABLE / tree.Unsupported
// out of R8 structural causes).
func classifyPIPDiagnostic(e model.Error) pipDiagKind {
	switch e.Code {
	case model.PIPNotDeclared:
		return pipDiagR20
	case model.ElementUnreadable:
		return pipDiagOther
	case model.FormNotExecutable:
		if strings.HasPrefix(e.Text, "jsonPath ") {
			return pipDiagR20
		}
		return pipDiagOther
	case model.FormatInvalid:
		switch {
		case e.Text == "pipType must not be blank",
			strings.HasPrefix(e.Text, "name "),
			strings.HasPrefix(e.Text, "MAPPING PIP name "),
			strings.HasPrefix(e.Text, "PERMISSION_SCOPE PIP name "),
			strings.HasPrefix(e.Text, "type "),
			strings.HasPrefix(e.Text, "JSON return type is not allowed for "),
			e.Text == "jsonPath is required when type is JSON",
			e.Text == "HEADER PIP requires a non-blank header",
			e.Text == "TOKEN PIP requires a non-blank claim",
			e.Text == "PERMISSION_SCOPE PIP requires a non-blank url",
			e.Text == "GENERAL PIP requires either url or beanName",
			e.Text == "FILTERED PIP requires either url or beanName",
			e.Text == "FILTERED PIP requires a non-blank resourceType",
			strings.HasPrefix(e.Text, "httpMethod "):
			return pipDiagR8
		case strings.HasPrefix(e.Text, "jsonPath "),
			strings.HasPrefix(e.Text, "url "),
			e.Text == "empty placeholder ${} is not allowed in url",
			strings.HasPrefix(e.Text, "placeholder ${"),
			e.Text == "headers must not contain a blank header name",
			strings.HasPrefix(e.Text, "header "),
			e.Text == "bare ${subject} placeholder is invalid in requestAttributes",
			strings.HasPrefix(e.Text, "placeholder key "),
			strings.HasPrefix(e.Text, "resource attribute "),
			strings.HasPrefix(e.Text, "subject attribute "),
			strings.HasPrefix(e.Text, "attribute "),
			strings.HasPrefix(e.Text, "PIP "):
			return pipDiagR20
		default:
			return pipDiagOther
		}
	default:
		return pipDiagOther
	}
}

func derivePIPWriteRefusal(exp ExpectedObservation, lf LoadedFile, refusedSteps map[stepRef]bool) pipWriteRefusal {
	if _, _, stopped := writePreDecodeRefusal(exp); stopped {
		return pipWriteRefusal{stage: pipWriteStagePreDecode}
	}
	if exp.Op != "write-domain-pips" && exp.Op != "import-pips" {
		return pipWriteRefusal{stage: pipWriteStageOK}
	}
	raw := []byte(exp.Step.PrimaryCall.Body)
	curDomain := argString(exp.Step.Spec.Args, "domain", exp.Case.ResourceType)

	// Stage 1: decode using the exact model decoders.
	errs := model.CheckStorable(raw, model.PIPBody, maxStoredNumber)
	var next []model.PIP
	var ferrs []model.Error
	if exp.Op == "write-domain-pips" {
		next, ferrs = model.ReadPIPs(raw, curDomain)
	} else {
		next, ferrs = model.ReadImportedPIPs(raw)
	}
	if errs = append(errs, ferrs...); len(errs) > 0 {
		return pipWriteRefusal{
			stage: pipWriteStageDecode,
			errs:  errs,
			codes: errorCodeSet(errs),
		}
	}

	// Stage 2: store validation mirroring server/model_store.go (putPIPs, createDomainPIPs, importPIPs).
	prior := simulateCommittedTenantPIPs(lf, exp, refusedSteps)
	priorNames := slices.Sorted(maps.Keys(prior))
	beforePIPs := make([]model.PIP, 0, len(priorNames))
	for _, name := range priorNames {
		beforePIPs = append(beforePIPs, prior[name].pip)
	}

	var refused []model.Error
	var validatePIPsErrs []model.Error
	var depErrs []model.Error

	switch {
	case exp.Op == "write-domain-pips" && exp.Binding == "post":
		for _, name := range priorNames {
			if prior[name].hasDomain && prior[name].domain == curDomain {
				return pipWriteRefusal{stage: pipWriteStageConflict409}
			}
		}
		otherDomain := make(map[string]simulatedPIP, len(prior))
		for _, name := range priorNames {
			otherDomain[name] = prior[name]
		}
		for _, p := range next {
			if _, taken := otherDomain[p.Name]; taken {
				refused = append(refused, model.Error{
					Code:    model.DuplicateElement,
					Element: p.Name,
					Record:  -1,
					Text:    "a PIP declaration with this name is stored in another domain",
				})
			}
		}
		allPIPs := make(map[string]string, len(prior)+len(next))
		for _, name := range priorNames {
			p := prior[name].pip
			allPIPs[name] = effectivePIPType(&p)
		}
		afterPIPs := make([]model.PIP, 0, len(beforePIPs)+len(next))
		afterPIPs = append(afterPIPs, beforePIPs...)
		checkedWritten := make(map[string]struct{}, len(next))
		for i := range next {
			if _, taken := otherDomain[next[i].Name]; !taken {
				allPIPs[next[i].Name] = effectivePIPType(&next[i])
				afterPIPs = append(afterPIPs, next[i])
				checkedWritten[next[i].Name] = struct{}{}
			}
		}
		validatePIPsErrs = validate.PIPs(exp.EffectiveTenant, next, allPIPs)
		depErrs = validate.PIPDependencies(beforePIPs, afterPIPs, checkedWritten)

	case exp.Op == "write-domain-pips":
		var kept []simulatedPIP
		var removedPIPs []model.PIP
		removedCanonical := make(map[string]string)
		otherDomain := make(map[string]simulatedPIP)
		for _, name := range priorNames {
			info := prior[name]
			if info.hasDomain && info.domain == curDomain {
				removedPIPs = append(removedPIPs, info.pip)
				removedCanonical[name] = string(info.canonical)
			} else {
				kept = append(kept, info)
				otherDomain[name] = info
			}
		}
		model.CarryUnknownPIPs(removedPIPs, next)
		docs := make([][]byte, len(next))
		var written []model.PIP
		for i := range next {
			canon, err := canonicalPIPDocument(next[i])
			if err == nil {
				docs[i] = canon
			}
			if removedCanonical[next[i].Name] != string(docs[i]) {
				written = append(written, next[i])
			}
		}
		removalOnly := model.RemovalOnlyPIPs(removedCanonical, next, docs)
		checkedWritten := make(map[string]struct{}, len(written))
		if !removalOnly {
			for _, p := range next {
				if _, taken := otherDomain[p.Name]; taken {
					refused = append(refused, model.Error{
						Code:    model.DuplicateElement,
						Element: p.Name,
						Record:  -1,
						Text:    "a PIP declaration with this name is stored in another domain",
					})
				}
			}
			allPIPs := make(map[string]string, len(kept)+len(next))
			for i := range kept {
				allPIPs[kept[i].pip.Name] = effectivePIPType(&kept[i].pip)
			}
			for i := range next {
				if _, taken := otherDomain[next[i].Name]; !taken {
					allPIPs[next[i].Name] = effectivePIPType(&next[i])
				}
			}
			for i := range written {
				if _, taken := otherDomain[written[i].Name]; !taken {
					checkedWritten[written[i].Name] = struct{}{}
				}
			}
			validatePIPsErrs = validate.PIPs(exp.EffectiveTenant, written, allPIPs)
		}
		afterPIPs := make([]model.PIP, 0, len(kept)+len(next))
		for i := range kept {
			afterPIPs = append(afterPIPs, kept[i].pip)
		}
		for i := range next {
			if _, taken := otherDomain[next[i].Name]; !taken {
				afterPIPs = append(afterPIPs, next[i])
			}
		}
		depErrs = validate.PIPDependencies(beforePIPs, afterPIPs, checkedWritten)

	case exp.Op == "import-pips":
		incomingNames := make(map[string]bool, len(next))
		for i := range next {
			incomingNames[next[i].Name] = true
		}
		var kept []simulatedPIP
		var replacedPIPs []model.PIP
		replacedByName := make(map[string]simulatedPIP, len(next))
		for _, name := range priorNames {
			info := prior[name]
			if incomingNames[name] {
				replacedPIPs = append(replacedPIPs, info.pip)
				replacedByName[name] = info
			} else {
				kept = append(kept, info)
			}
		}
		for i := range next {
			if effectivePIPType(&next[i]) != "MAPPING" || len(next[i].ProductMapping) > 0 {
				continue
			}
			if old, ok := replacedByName[next[i].Name]; ok &&
				effectivePIPType(&old.pip) == "MAPPING" && len(old.pip.ProductMapping) > 0 {
				next[i].ProductMapping = bytes.Clone(old.pip.ProductMapping)
			}
		}
		model.CarryUnknownPIPs(replacedPIPs, next)
		var written []model.PIP
		for i := range next {
			canon, _ := canonicalPIPDocument(next[i])
			dom, hasDom := pipDomainPair(&next[i])
			oldRow, existed := replacedByName[next[i].Name]
			if !existed || oldRow.hasDomain != hasDom || oldRow.domain != dom || !bytes.Equal(oldRow.canonical, canon) {
				written = append(written, next[i])
			}
		}
		allPIPs := make(map[string]string, len(kept)+len(next))
		for i := range kept {
			allPIPs[kept[i].pip.Name] = effectivePIPType(&kept[i].pip)
		}
		for i := range next {
			allPIPs[next[i].Name] = effectivePIPType(&next[i])
		}
		checkedWritten := make(map[string]struct{}, len(written))
		for i := range written {
			checkedWritten[written[i].Name] = struct{}{}
		}
		validatePIPsErrs = validate.PIPs(exp.EffectiveTenant, written, allPIPs)
		afterPIPs := make([]model.PIP, 0, len(kept)+len(next))
		for i := range kept {
			afterPIPs = append(afterPIPs, kept[i].pip)
		}
		afterPIPs = append(afterPIPs, next...)
		depErrs = validate.PIPDependencies(beforePIPs, afterPIPs, checkedWritten)
	}

	refused = append(refused, validatePIPsErrs...)
	refused = append(refused, depErrs...)
	if len(refused) == 0 {
		return pipWriteRefusal{stage: pipWriteStageOK}
	}

	hasR8 := false
	hasR20 := len(depErrs) > 0
	for _, e := range validatePIPsErrs {
		switch classifyPIPDiagnostic(e) {
		case pipDiagR8:
			hasR8 = true
		case pipDiagR20:
			hasR20 = true
		}
	}
	return pipWriteRefusal{
		stage:  pipWriteStageStore,
		errs:   refused,
		codes:  errorCodeSet(refused),
		hasR8:  hasR8,
		hasR20: hasR20,
	}
}

type simulatedPolicySet struct {
	set         model.PolicySet
	id          string
	status      string
	typ         string
	domain      string
	hasDomain   bool
	generatedID bool
	canonical   []byte
}

func canonicalPolicySetDocument(ps model.PolicySet) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ps); err != nil {
		return nil, err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	return model.Canonical(raw)
}

func policySetDomainPair(ps *model.PolicySet) (string, bool) {
	if ps.Domain == nil || *ps.Domain == "" {
		return "", false
	}
	return *ps.Domain, true
}

func syncSimulatedPolicySet(ps model.PolicySet, generatedID bool) simulatedPolicySet {
	dom, hasDom := policySetDomainPair(&ps)
	canon, _ := canonicalPolicySetDocument(ps)
	return simulatedPolicySet{
		set:         ps,
		id:          strings.ToLower(ps.PolicySetID),
		status:      ps.Status,
		typ:         ps.Type,
		domain:      dom,
		hasDomain:   hasDom,
		generatedID: generatedID,
		canonical:   canon,
	}
}

func transitionStatus(transition string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(transition)) {
	case "activate":
		return "ACTIVE", true
	case "deactivate":
		return "INACTIVE", true
	case "draft":
		return "DRAFT", true
	case "archive":
		return "ARCHIVED", true
	default:
		return "", false
	}
}

func simulateCommittedTenantPolicySets(lf LoadedFile, targetCase, targetStep int, tenant string, refusedSteps map[stepRef]bool) map[string]simulatedPolicySet {
	state := make(map[string]simulatedPolicySet)
	for ci, sc := range lf.Cases {
		if ci > targetCase {
			break
		}
		stoppedCase := false
		for si, st := range sc.Steps {
			if ci == targetCase && si >= targetStep {
				break
			}
			if stoppedCase {
				break
			}
			isRefused := refusedSteps[stepRef{fileRel: lf.Rel, caseIndex: ci, stepIndex: si}] || !stepGoldenAccepted(lf, sc, st)
			if isRefused {
				if st.PrimaryCall != nil && st.Spec.OnRefusal != "continue" {
					stoppedCase = true
				}
				continue
			}
			if st.EffectiveTenant != tenant || st.PrimaryCall == nil {
				continue
			}
			switch st.Spec.Op {
			case "write-domain-policies":
				if st.PrimaryCall.Body == nil {
					continue
				}
				dom := argString(st.Spec.Args, "domain", sc.ResourceType)
				raw := []byte(st.PrimaryCall.Body)
				if len(model.CheckStorable(raw, model.PolicyBody, maxStoredNumber)) > 0 {
					continue
				}
				recs, ferrs := model.ReadPolicies(raw)
				if len(ferrs) > 0 {
					continue
				}
				next, berrs := model.Build(dom, recs)
				if len(berrs) > 0 {
					continue
				}
				var removed []model.PolicySet
				for id, existing := range state {
					if existing.status == "ACTIVE" && existing.typ == "SIMPLIFIED" && existing.hasDomain && existing.domain == dom {
						removed = append(removed, existing.set)
						delete(state, id)
					}
				}
				if model.RemovalOnly(removed, next) {
					model.CarryUnknownForRemoval(removed, next)
				} else {
					model.CarryUnknown(removed, next)
				}
				for _, ps := range next {
					s := syncSimulatedPolicySet(ps, false)
					state[s.id] = s
				}
			case "import-sets":
				if st.PrimaryCall.Body == nil {
					continue
				}
				raw := []byte(st.PrimaryCall.Body)
				if len(model.CheckStorable(raw, model.PolicySetBody, maxStoredNumber)) > 0 {
					continue
				}
				incoming, ferrs := model.ReadPolicySets(raw)
				if len(ferrs) > 0 {
					continue
				}
				var rawItems []map[string]any
				if arr, ok := decodeRawNumberPreserving(raw).([]any); ok && len(arr) == len(incoming) {
					rawItems = make([]map[string]any, len(arr))
					for i, item := range arr {
						rawItems[i], _ = item.(map[string]any)
					}
				}
				storedSets := make([]model.PolicySet, 0, len(state))
				for _, id := range slices.Sorted(maps.Keys(state)) {
					storedSets = append(storedSets, state[id].set)
				}
				model.ResolveImportStatuses(incoming, model.CollectSetStatuses(storedSets))
				incomingIDs := make(map[string]bool, len(incoming))
				for i := range incoming {
					incomingIDs[strings.ToLower(incoming[i].PolicySetID)] = true
				}
				var replaced []model.PolicySet
				var allExcised []model.ExcisedPolicySet
				for _, id := range slices.Sorted(maps.Keys(state)) {
					existing := state[id]
					if incomingIDs[id] {
						replaced = append(replaced, existing.set)
						delete(state, id)
						continue
					}
					updated, excised := model.ExcisePolicySetsLowerWithAncestors(&existing.set, incomingIDs)
					if len(excised) > 0 {
						allExcised = append(allExcised, excised...)
						state[id] = syncSimulatedPolicySet(updated, existing.generatedID)
					}
				}
				if len(allExcised) == 0 && model.RemovalOnly(replaced, incoming) {
					model.CarryUnknownForRemoval(replaced, incoming)
				} else {
					model.CarryUnknownWithExcised(replaced, allExcised, incoming)
				}
				for i, ps := range incoming {
					genID := false
					if i < len(rawItems) && rawItems[i] != nil {
						rawID, _ := rawItems[i]["policySetId"].(string)
						genID = strings.TrimSpace(rawID) == ""
					}
					s := syncSimulatedPolicySet(ps, genID)
					state[s.id] = s
				}
			case "delete-set":
				id := strings.ToLower(strings.TrimSpace(argString(st.Spec.Args, "id", sc.ResourceType)))
				if id == "" {
					continue
				}
				if _, ok := state[id]; ok {
					delete(state, id)
					continue
				}
				targetIDs := map[string]bool{id: true}
				for _, rootID := range slices.Sorted(maps.Keys(state)) {
					existing := state[rootID]
					updated, excised := model.ExcisePolicySetsLower(&existing.set, targetIDs)
					if len(excised) > 0 {
						state[rootID] = syncSimulatedPolicySet(updated, existing.generatedID)
					}
				}
			case "change-set-status":
				id := strings.ToLower(strings.TrimSpace(argString(st.Spec.Args, "id", sc.ResourceType)))
				nextStatus, ok := transitionStatus(argString(st.Spec.Args, "transition", sc.ResourceType))
				if id == "" || !ok {
					continue
				}
				patch := model.PolicySetPatch{Status: nextStatus}
				for _, rootID := range slices.Sorted(maps.Keys(state)) {
					existing := state[rootID]
					updatedRoot, _, changed, isSimp, transErr, found := model.ApplyPolicySetPatch(&existing.set, id, patch)
					if found && !isSimp && transErr == nil && changed {
						state[rootID] = syncSimulatedPolicySet(updatedRoot, existing.generatedID)
						break
					}
				}
			}
		}
	}
	return state
}

type policyWriteStage string

const (
	policyWriteStagePreDecode policyWriteStage = "pre-decode"
	policyWriteStageDecode    policyWriteStage = "decode"
	policyWriteStageStore     policyWriteStage = "store"
	policyWriteStageOK        policyWriteStage = "ok"
)

type policyWriteRefusal struct {
	stage       policyWriteStage
	errs        []model.Error
	codes       map[string]bool
	hasR8Policy bool
}

const r8RoleFormSuffix = ": expression referencing subject.isM2M or subject.serviceAccount has no role form"

func derivePolicyWriteRefusal(exp ExpectedObservation, lf LoadedFile, refusedSteps map[stepRef]bool) policyWriteRefusal {
	if _, _, stopped := writePreDecodeRefusal(exp); stopped {
		return policyWriteRefusal{stage: policyWriteStagePreDecode}
	}
	raw := []byte(exp.Step.PrimaryCall.Body)
	priorPIPs := simulateCommittedTenantPIPs(lf, exp, refusedSteps)
	declaredPIPs := make(map[string]struct{}, len(priorPIPs))
	for name, info := range priorPIPs {
		if effectivePIPType(&info.pip) != "MAPPING" {
			declaredPIPs[name] = struct{}{}
		}
	}
	priorSets := simulateCommittedTenantPolicySets(lf, exp.CaseIndex, exp.StepIndex, exp.EffectiveTenant, refusedSteps)
	priorIDs := slices.Sorted(maps.Keys(priorSets))

	var refused []model.Error
	switch exp.Op {
	case "write-domain-policies":
		dom := argString(exp.Step.Spec.Args, "domain", exp.Case.ResourceType)
		errs := model.CheckStorable(raw, model.PolicyBody, maxStoredNumber)
		recs, ferrs := model.ReadPolicies(raw)
		if errs = append(errs, ferrs...); len(errs) > 0 {
			return policyWriteRefusal{stage: policyWriteStageDecode, errs: errs, codes: errorCodeSet(errs)}
		}
		next, berrs := model.Build(dom, recs)
		if len(berrs) > 0 {
			return policyWriteRefusal{stage: policyWriteStageDecode, errs: berrs, codes: errorCodeSet(berrs)}
		}
		var removed, kept []model.PolicySet
		removedByID := make(map[string][]byte)
		for _, id := range priorIDs {
			existing := priorSets[id]
			if existing.status == "ACTIVE" && existing.typ == "SIMPLIFIED" && existing.hasDomain && existing.domain == dom {
				removed = append(removed, existing.set)
				removedByID[existing.set.PolicySetID] = existing.canonical
			} else {
				kept = append(kept, existing.set)
			}
		}
		removalOnly := model.RemovalOnly(removed, next)
		if removalOnly {
			model.CarryUnknownForRemoval(removed, next)
		} else {
			model.CarryUnknown(removed, next)
		}
		var written []model.PolicySet
		for i := range next {
			doc, _ := canonicalPolicySetDocument(next[i])
			if !bytes.Equal(removedByID[next[i].PolicySetID], doc) {
				written = append(written, next[i])
			}
		}
		if !removalOnly {
			refused = append(refused, model.StoredDuplicates(written, kept)...)
			refused = append(refused, validate.PolicySets(exp.EffectiveTenant, written, declaredPIPs, validate.DefaultLimits)...)
		}

	case "import-sets":
		errs := model.CheckStorable(raw, model.PolicySetBody, maxStoredNumber)
		incoming, ferrs := model.ReadPolicySets(raw)
		if errs = append(errs, ferrs...); len(errs) > 0 {
			return policyWriteRefusal{stage: policyWriteStageDecode, errs: errs, codes: errorCodeSet(errs)}
		}
		if len(incoming) == 0 {
			return policyWriteRefusal{stage: policyWriteStageOK}
		}
		storedSets := make([]model.PolicySet, 0, len(priorIDs))
		for _, id := range priorIDs {
			storedSets = append(storedSets, priorSets[id].set)
		}
		refused = append(refused, model.FindStoredSimplifiedSetIDs(incoming, storedSets)...)
		model.ResolveImportStatuses(incoming, model.CollectSetStatuses(storedSets))

		incomingRootIDs := make(map[string]bool, len(incoming))
		rootCount := make(map[string]int, len(incoming))
		for i := range incoming {
			id := strings.ToLower(incoming[i].PolicySetID)
			incomingRootIDs[id] = true
			rootCount[id]++
		}
		var replaced, keptUnchanged []simulatedPolicySet
		var modifiedParents []model.PolicySet
		var allExcised []model.ExcisedPolicySet
		for _, id := range priorIDs {
			existing := priorSets[id]
			if incomingRootIDs[id] {
				replaced = append(replaced, existing)
				continue
			}
			updated, excised := model.ExcisePolicySetsLowerWithAncestors(&existing.set, incomingRootIDs)
			if len(excised) > 0 {
				modifiedParents = append(modifiedParents, updated)
				allExcised = append(allExcised, excised...)
				continue
			}
			keptUnchanged = append(keptUnchanged, existing)
		}
		replacedSets := make([]model.PolicySet, len(replaced))
		replacedByID := make(map[string]simulatedPolicySet, len(replaced))
		for i, r := range replaced {
			replacedSets[i] = r.set
			replacedByID[r.id] = r
		}
		removalOnly := len(modifiedParents) == 0 && model.RemovalOnly(replacedSets, incoming)
		if removalOnly {
			model.CarryUnknownForRemoval(replacedSets, incoming)
		} else {
			model.CarryUnknownWithExcised(replacedSets, allExcised, incoming)
		}
		var writtenIncoming, unchangedIncoming []model.PolicySet
		for i := range incoming {
			doc, _ := canonicalPolicySetDocument(incoming[i])
			id := strings.ToLower(incoming[i].PolicySetID)
			oldRow, existed := replacedByID[id]
			dom, hasDom := policySetDomainPair(&incoming[i])
			if rootCount[id] == 1 && existed &&
				oldRow.status == incoming[i].Status && oldRow.typ == incoming[i].Type &&
				oldRow.hasDomain == hasDom && oldRow.domain == dom &&
				bytes.Equal(oldRow.canonical, doc) {
				unchangedIncoming = append(unchangedIncoming, incoming[i])
			} else {
				writtenIncoming = append(writtenIncoming, incoming[i])
			}
		}
		writtenSets := make([]model.PolicySet, 0, len(writtenIncoming)+len(modifiedParents))
		writtenSets = append(writtenSets, writtenIncoming...)
		writtenSets = append(writtenSets, modifiedParents...)
		unchangedSets := make([]model.PolicySet, 0, len(keptUnchanged)+len(unchangedIncoming))
		for _, k := range keptUnchanged {
			unchangedSets = append(unchangedSets, k.set)
		}
		unchangedSets = append(unchangedSets, unchangedIncoming...)

		if removalOnly {
			refused = append(refused, model.CheckBodyDuplicates(incoming)...)
		} else {
			refused = append(refused, model.CheckImportDuplicates(incoming, writtenSets, unchangedSets)...)
			refused = append(refused, validate.PolicySets(exp.EffectiveTenant, writtenSets, declaredPIPs, validate.DefaultLimits)...)
		}

	default:
		return policyWriteRefusal{stage: policyWriteStageOK}
	}

	if len(refused) == 0 {
		return policyWriteRefusal{stage: policyWriteStageOK}
	}
	hasR8Policy := false
	for _, e := range refused {
		if e.Code == model.FormNotExecutable && strings.HasSuffix(e.Text, r8RoleFormSuffix) {
			hasR8Policy = true
			break
		}
	}
	return policyWriteRefusal{
		stage:       policyWriteStageStore,
		errs:        refused,
		codes:       errorCodeSet(refused),
		hasR8Policy: hasR8Policy,
	}
}

func checkExactRequiredCodes(got []string, want map[string]bool) error {
	expected := slices.Sorted(maps.Keys(want))
	if !slices.Equal(got, expected) {
		return fmt.Errorf("got_error_codes %v does not equal exact required codes %v", got, expected)
	}
	return nil
}

func extractPIPObjects(val any) []map[string]any {
	arr, ok := val.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if obj, ok := item.(map[string]any); ok {
			out = append(out, obj)
		}
	}
	return out
}
