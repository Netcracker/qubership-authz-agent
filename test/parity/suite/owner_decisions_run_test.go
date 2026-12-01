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

//go:build integration

package paritysuite

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestExportFedOwnerDecisions checks how the agent treats an export that
// holds a form legacy access-control accepts and then fails every decision
// on: an iterate block legacy never evaluates (formNeverEvaluated), or a
// target or condition that reads a PIP the export does not declare
// (formUndeclaredPIP).
// The agent accepts the export and answers each decision legacy failed
// because of the form as intendedAnswer states. A golden of such a decision
// allows nothing, and no check can tell from it whether an allow of the
// agent depends on the form, so the test wants 200 with nothing allowed, as
// the legacy-export check does.
//
// The exports come from the case files and the goldens: the regular cases
// whose upload legacy accepted (regularOwnerDecisionCases), and the points
// of the legacy-export check whose raw reads hold the form
// (legacyOwnerDecisionCases). The export source serves each export with the
// canary set of the legacy-export check (legacyCanarySet). Each check is a
// subtest of the case: "setup", which fails with
// setupBrokenPrefix when the agent does not load the export (the pull fails,
// or the canary is denied), and one per decision, named by its golden path.
// When the setup broke, the agent holds another export, and the decision
// subtests are skipped. The test does not ask /health for the set that holds
// the form: no field of /health names a policy set, and whether one should is
// https://github.com/Netcracker/qubership-authz-agent/issues/389.
// It runs only under PARITY_PROFILE=authz-agent-export
// (make parity-export-owner-decisions); PARITY_EXPORT_RUN selects the cases
// whose name it matches.
func TestExportFedOwnerDecisions(t *testing.T) {
	cfg := LoadConfig()
	if !isExportFedProfile(cfg.Profile) {
		t.Skipf("PARITY_PROFILE=%s; the export-fed agent runs under %s", cfg.Profile, exportFedProfile)
	}
	ecfg, err := LoadExportFedConfig()
	if err != nil {
		t.Fatal(err)
	}
	cases, err := allOwnerDecisionCases(NewGoldenComparator(cfg).goldenRoot, cfg.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	s := &ParitySuite{cfg: cfg, tokens: NewTokenFactory(cfg), comparator: NewGoldenComparator(cfg),
		pipMock: NewPipController(cfg.PipMockControlURL), eaMock: NewPipController(cfg.EAMockControlURL),
		umMock: NewPipController(cfg.UMMockControlURL)}
	source := &stubExportSource{stub: NewPipController(ecfg.SourceControlURL), timeout: ecfg.PullTimeout, poll: 200 * time.Millisecond}
	ctx := context.Background()
	stand := cfg.TenantID
	ran := 0
	var notCompared []string
	uncomparedDecisions := 0
	for i, oc := range cases {
		if ecfg.Run != nil && !ecfg.Run.MatchString(oc.name) {
			continue
		}
		ran++
		t.Run(oc.name, func(t *testing.T) {
			defer func() { s.cfg.TenantID = stand }()
			canary, tenant := legacyCanaryType(i+1), valueOr(oc.tenant, stand)
			broken := runSetup(t, func(t *testing.T) error {
				s.SetT(t)
				for _, c := range []*PipController{s.pipMock, s.eaMock, s.umMock} {
					if err := c.ResetPinnedRoutes(ctx); err != nil {
						return fmt.Errorf("reset the stubs: %w", err)
					}
				}
				s.pinRoutes(oc.pins)
				s.pinUserManagement(oc.userManagement)
				ps, pips, err := legacyExportDocuments(legacyExportPoint{policySets: oc.policySets, pips: oc.pips}, []legacyCanary{{canary, tenant}})
				if err != nil {
					return err
				}
				if err := source.Serve(ctx, ps, pips); err != nil {
					return fmt.Errorf("serve the export: %w; want the export accepted", err)
				}
				for _, f := range oc.forms {
					t.Logf("form %s: %s, in set %s", f.kind, f.what, strings.Join(f.sets, " / "))
				}
				s.cfg.TenantID = tenant
				if !s.legacyCanaryAllowed(canary) {
					return fmt.Errorf("the agent refused the export: the canary set %s is denied, so the agent kept its "+
						"previous snapshot; want the export accepted", canary)
				}
				return nil
			})
			if broken != "" {
				notCompared = append(notCompared, fmt.Sprintf("NOT COMPARED %d decisions of %s: %s", len(oc.decisions), oc.name, broken))
				uncomparedDecisions += len(oc.decisions)
			}
			for _, d := range oc.decisions {
				t.Run(d.path, func(t *testing.T) {
					skipIfBroken(t, broken)
					s.SetT(t)
					s.cfg.TenantID = valueOr(d.tenant, stand)
					_, outcome := s.sendRequest(oc.resourceType, d.request, s.requestTokens(d.request))
					if problem := refusalProblem(outcome); problem != "" {
						t.Errorf("%s: legacy answered %d, the agent answered %s; want 200 with nothing allowed. "+
							"The agent's intended answer: %s", d.path, d.status, problem, intendedAnswer(formKindFailing(d.status)))
					}
				})
			}
		})
	}
	s.SetT(t)
	t.Logf("%d cases, %d of them with a broken setup, %d decisions not compared", ran, len(notCompared), uncomparedDecisions)
	for _, line := range notCompared {
		t.Log(line)
	}
	if ran == 0 {
		t.Error("no case ran: PARITY_EXPORT_RUN matched no case whose export holds a form legacy fails decisions on")
	}
}
