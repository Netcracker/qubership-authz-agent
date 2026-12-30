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
	"context"
	"fmt"
	"net/http"
)

// HTTPResponse captures the status, Content-Type header, and body bytes
// returned by a [Doer].
type HTTPResponse struct {
	Status      int
	ContentType string
	Body        []byte
}

// Doer dispatches one HTTP request during parity replay.
type Doer func(ctx context.Context, req *http.Request) (HTTPResponse, error)

// ObservationOutcome records how one expected PAP observation resolved during
// replay.
type ObservationOutcome string

const (
	OutcomeExecuted                ObservationOutcome = "executed"
	OutcomeShortCircuitedByRefusal ObservationOutcome = "short_circuited_by_refusal"
)

// ObservationResult holds the outcome and metadata for one replayed
// observation.
type ObservationResult struct {
	Key                  string
	Outcome              ObservationOutcome
	JustifiedByStep      string // step key of the refusing write when OutcomeShortCircuitedByRefusal
	AllowlistMatched     bool
	ExpectedCodeConsumed bool
	RefusedStopPrimary   bool
}

// FileRunResult aggregates all observation outcomes, mismatches, and failures
// produced by [RunFile].
type FileRunResult struct {
	FileRel      string
	Results      map[string]ObservationResult
	Unmatched    []Mismatch
	Failures     []string
	MatchedAllow map[string]bool
	MatchedCodes map[string]bool
}

// RunFile replays every selected case of lf sequentially in exact slice order
// against doer without resetting server state between cases. It runs
// [CheckResponseContentType] unconditionally on every live HTTP response before
// [CompareObservation] and allowlist matching, enforces onRefusal stop
// short-circuiting on write and delete steps, and records every observation
// outcome for [ValidateCoverage].
func RunFile(
	ctx context.Context,
	lf LoadedFile,
	byKey map[string]ExpectedObservation,
	bearerToken string,
	doer Doer,
	allowlist *ValidatedAllowlist,
	expectedErrCodes map[string][]string,
) FileRunResult {
	res := FileRunResult{
		FileRel:      lf.Rel,
		Results:      make(map[string]ObservationResult),
		MatchedAllow: make(map[string]bool),
		MatchedCodes: make(map[string]bool),
	}

	for _, sc := range lf.Cases {
		shortCircuitCase := false
		var stopRefusalKey string
		idTracker := NewGeneratedIDTracker(sc.GeneratedIDs)

		for _, st := range sc.Steps {
			if shortCircuitCase {
				for _, obs := range st.Observations {
					res.Results[obs.Key] = ObservationResult{
						Key:             obs.Key,
						Outcome:         OutcomeShortCircuitedByRefusal,
						JustifiedByStep: stopRefusalKey,
					}
				}
				continue
			}

			var primaryResp HTTPResponse
			refused := false
			stopAfterStatus := false

			if st.PrimaryCall != nil {
				req, err := BuildRequest(*st.PrimaryCall, st.EffectiveTenant, bearerToken)
				if err != nil {
					res.Failures = append(res.Failures, fmt.Sprintf("%s/%s/%s: build primary request: %v", lf.Rel, sc.Spec.ID, st.Spec.Name, err))
					return res
				}
				resp, err := doer(ctx, req)
				if err != nil {
					res.Failures = append(res.Failures, fmt.Sprintf("%s/%s/%s: dispatch primary request: %v", lf.Rel, sc.Spec.ID, st.Spec.Name, err))
					return res
				}
				if err := CheckResponseContentType(st.PrimaryCall.Op, st.PrimaryCall.Binding, resp.Status, resp.ContentType, resp.Body); err != nil {
					res.Failures = append(res.Failures, fmt.Sprintf("%s/%s/%s: primary %v", lf.Rel, sc.Spec.ID, st.Spec.Name, err))
				}
				primaryResp = resp
				refused = resp.Status < 200 || resp.Status >= 300
				stopAfterStatus = refused && st.Spec.OnRefusal != "continue"
				if !refused {
					stepKey := fmt.Sprintf("%s/%s/%s", lf.Rel, sc.Spec.ID, st.Spec.Name)
					if err := idTracker.RecordPrimaryWrite(stepKey, st.PrimaryCall.Op, st.EffectiveTenant, st.PrimaryCall.Body, resp.Body); err != nil {
						res.Failures = append(res.Failures, err.Error())
					}
				}
			}

			shortCircuitStep := false
			for _, obs := range st.Observations {
				exp := byKey[obs.Key]

				if shortCircuitStep {
					res.Results[obs.Key] = ObservationResult{
						Key:             obs.Key,
						Outcome:         OutcomeShortCircuitedByRefusal,
						JustifiedByStep: stopRefusalKey,
					}
					continue
				}

				if obs.Kind == "status" || obs.Kind == "error-class" {
					evalObservation(&res, exp, primaryResp, sc, allowlist, expectedErrCodes, stopAfterStatus)
					if stopAfterStatus && (obs.Kind == "status" || stopRefusalKey == "") {
						stopRefusalKey = obs.Key
					}
					continue
				}

				// Observation is read or read-raw. When a primary refusal with
				// onRefusal != "continue" occurred on this step, stop without
				// dispatching this or any subsequent observation of the case.
				if stopAfterStatus {
					shortCircuitStep = true
					shortCircuitCase = true
					res.Results[obs.Key] = ObservationResult{
						Key:             obs.Key,
						Outcome:         OutcomeShortCircuitedByRefusal,
						JustifiedByStep: stopRefusalKey,
					}
					continue
				}

				req, err := BuildRequest(*obs.ReadCall, st.EffectiveTenant, bearerToken)
				if err != nil {
					res.Failures = append(res.Failures, fmt.Sprintf("%s: build read request: %v", obs.Key, err))
					return res
				}
				resp, err := doer(ctx, req)
				if err != nil {
					res.Failures = append(res.Failures, fmt.Sprintf("%s: dispatch read request: %v", obs.Key, err))
					return res
				}
				if err := CheckResponseContentType(obs.ReadCall.Op, obs.ReadCall.Binding, resp.Status, resp.ContentType, resp.Body); err != nil {
					res.Failures = append(res.Failures, fmt.Sprintf("%s: %v", obs.Key, err))
				}
				if resp.Status >= 200 && resp.Status <= 299 {
					if err := idTracker.VerifyRead(obs.Key, st.EffectiveTenant, resp.Body); err != nil {
						res.Failures = append(res.Failures, err.Error())
					}
				}
				evalObservation(&res, exp, resp, sc, allowlist, expectedErrCodes, false)
			}

			if stopAfterStatus {
				shortCircuitCase = true
			}
		}
	}

	return res
}

func evalObservation(
	res *FileRunResult,
	exp ExpectedObservation,
	resp HTTPResponse,
	sc SelectedCase,
	allowlist *ValidatedAllowlist,
	expectedErrCodes map[string][]string,
	stopAfterStatus bool,
) {
	obsRes := ObservationResult{
		Key:     exp.Key,
		Outcome: OutcomeExecuted,
	}
	mismatch, consumedCode, err := CompareObservation(exp, resp.Status, resp.Body, sc.GeneratedIDs, expectedErrCodes)
	if consumedCode {
		obsRes.ExpectedCodeConsumed = true
		res.MatchedCodes[exp.Key] = true
	}
	if err != nil {
		res.Failures = append(res.Failures, err.Error())
		res.Results[exp.Key] = obsRes
		return
	}
	if mismatch == nil {
		if stopAfterStatus && (exp.ObsKind == "status" || exp.ObsKind == "error-class") {
			obsRes.RefusedStopPrimary = true
		}
		res.Results[exp.Key] = obsRes
		return
	}
	matched, matchErr := allowlist.Match(*mismatch, sc.Markers)
	if matchErr != nil {
		res.Failures = append(res.Failures, matchErr.Error())
		res.Results[exp.Key] = obsRes
		return
	}
	if matched {
		obsRes.AllowlistMatched = true
		res.MatchedAllow[exp.Key] = true
		if stopAfterStatus && (exp.ObsKind == "status" || exp.ObsKind == "error-class") {
			obsRes.RefusedStopPrimary = true
		}
		res.Results[exp.Key] = obsRes
		return
	}
	res.Unmatched = append(res.Unmatched, *mismatch)
	res.Results[exp.Key] = obsRes
}

// ValidateCoverage checks that every expected observation across all files was
// either executed or justified as short_circuited_by_refusal by a matched
// primary refusal on an earlier step or earlier on the same step, and that
// every entry in allowlist and expectedErrCodes was exercised (zero stale
// entries).
func ValidateCoverage(
	ordered []ExpectedObservation,
	byKey map[string]ExpectedObservation,
	fileResults []FileRunResult,
	allowlist *ValidatedAllowlist,
	expectedErrCodes map[string][]string,
) []string {
	var problems []string
	allResults := make(map[string]ObservationResult, len(ordered))
	allMatchedAllow := make(map[string]bool)
	allMatchedCodes := make(map[string]bool)

	for _, fr := range fileResults {
		problems = append(problems, fr.Failures...)
		for _, m := range fr.Unmatched {
			problems = append(problems, fmt.Sprintf("unlisted mismatch %s (%s): %s", m.Key, m.Kind, m.Detail))
		}
		for k, r := range fr.Results {
			allResults[k] = r
		}
		for k := range fr.MatchedAllow {
			allMatchedAllow[k] = true
		}
		for k := range fr.MatchedCodes {
			allMatchedCodes[k] = true
		}
	}

	for _, exp := range ordered {
		r, ok := allResults[exp.Key]
		if !ok {
			problems = append(problems, fmt.Sprintf("missing observation outcome for %s", exp.Key))
			continue
		}
		switch r.Outcome {
		case OutcomeExecuted:
		case OutcomeShortCircuitedByRefusal:
			if r.JustifiedByStep == "" {
				problems = append(problems, fmt.Sprintf("short-circuited observation %s has no justifying refusal key", exp.Key))
				continue
			}
			justRes, hasJust := allResults[r.JustifiedByStep]
			justExp, hasJustExp := byKey[r.JustifiedByStep]
			if !hasJust || !hasJustExp || !justRes.RefusedStopPrimary {
				problems = append(problems, fmt.Sprintf("short-circuited observation %s cites %q, which is not a matched stop refusal", exp.Key, r.JustifiedByStep))
				continue
			}
			if justExp.FileRel != exp.FileRel || justExp.CaseIndex != exp.CaseIndex {
				problems = append(problems, fmt.Sprintf("short-circuited observation %s cites refusal %q from another case", exp.Key, r.JustifiedByStep))
				continue
			}
			if exp.StepIndex < justExp.StepIndex {
				problems = append(problems, fmt.Sprintf("short-circuited observation %s precedes refusal %q", exp.Key, r.JustifiedByStep))
				continue
			}
			if exp.StepIndex == justExp.StepIndex && (exp.ObsKind == "status" || exp.ObsKind == "error-class") {
				problems = append(problems, fmt.Sprintf("short-circuited observation %s cannot skip %s on the refusing step", exp.Key, exp.ObsKind))
				continue
			}
		default:
			problems = append(problems, fmt.Sprintf("unknown observation outcome %q for %s", r.Outcome, exp.Key))
		}
	}

	if allowlist != nil {
		for _, k := range allowlist.AllKeys() {
			if !allMatchedAllow[k] {
				problems = append(problems, fmt.Sprintf("stale allowed-differences.yaml entry %s was not triggered", k))
			}
		}
	}
	for k := range expectedErrCodes {
		if !allMatchedCodes[k] {
			problems = append(problems, fmt.Sprintf("stale expected-error-codes.yaml entry %s was not triggered", k))
		}
	}

	return problems
}
