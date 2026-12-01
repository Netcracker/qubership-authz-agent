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

package paritysuite

import (
	"fmt"
	"path/filepath"
	"strings"
)

// acceptedDivergenceRoot holds one file per accepted divergence, mirroring the
// layout under testdata/golden. It is deliberately a separate tree: the golden
// directory is immutable evidence recorded from live access-control, and mixing
// "what the agent does instead" into it would blur that line.
const acceptedDivergenceRoot = "testdata/accepted-divergences"

// AcceptedDivergence records a case where authz-agent knowingly answers
// differently from the legacy golden.
//
// This is NOT a way to silence a failing case. The case still runs, still calls
// the agent, and its response is still compared byte-for-byte — only against the
// recorded divergent answer instead of the golden. Three outcomes follow:
//
//   - the agent matches the golden        -> pass (the divergence is gone; the
//     entry here is now stale and should be deleted)
//   - the agent matches this record       -> pass, with a line in the test log
//   - the agent matches neither           -> fail
//
// So a regression that changes the answer a third way is still caught, which is
// the property a t.Skip would have thrown away.
type AcceptedDivergence struct {
	// Reason states why the answer differs, in one sentence.
	Reason string
	// Decision names the ADR and the rule that allow the agent to depart from
	// legacy, as "ADR-0097 R5" (ADR-0097 R8). It is empty for a stand gap.
	Decision string
	// StandGap is the URL of the issue that tracks a difference of the test
	// stand rather than of the agent, such as a fixture the stand cannot load.
	// It is empty for a departure of the agent.
	StandGap string
}

// acceptedDivergences is keyed by "<row id>|<subCase>".
//
// Every entry names either the ADR rule of the departure or the issue of the
// stand gap, never both (TestAnAcceptedDivergenceIsADepartureOrAStandGap).
// Adding one to make an unexplained failure go away defeats the purpose of
// the suite.
var acceptedDivergences = map[string]AcceptedDivergence{
	key(PSUITE_ROW_2_CHECK_RESOURCE_V1, "general-pip-dict/allow"): {
		Reason: "The agent resolves the dict aliases returned by a GENERAL PIP, which " +
			"legacy access-control could not, so it allows where legacy denied by inability " +
			"rather than by policy.",
		Decision: "docs/parity/general-pip-dict-divergences.md",
	},
	key(PSUITE_ROW_3_CHECK_RESOURCE_BULK_V1, "general-pip-dict"): {
		Reason: "Same dict-alias resolution as row 2, seen through the bulk endpoint: the " +
			"agent returns the ids legacy left out because it could not evaluate the condition.",
		Decision: "docs/parity/general-pip-dict-divergences.md",
	},
	key(PSUITE_ROW_7_CHECK_RESOURCE_V2, "general-pip-dict/allow"): {
		Reason:   "Same dict-alias resolution as row 2, on the v2 response shape.",
		Decision: "docs/parity/general-pip-dict-divergences.md",
	},
	key(PSUITE_ROW_6_CHECK_FILTER_V1, "full-use-filter"): {
		Reason: "The test stand differs, not the agent: legacy renders the four predicates of the " +
			"regular fixture beside the rsqlPredicate of the simplified one, while the authz-agent " +
			"seeder skips the regular fixtures, so only the simplified rsqlPredicate reaches the agent.",
		StandGap: "https://github.com/Netcracker/qubership-authz-agent/issues/408",
	},
	key(PSUITE_ROW_10_CHECK_FILTER_V2, "full-use-filter"): {
		Reason:   "Same missing regular fixture as row 6, on the v2 endpoint.",
		StandGap: "https://github.com/Netcracker/qubership-authz-agent/issues/408",
	},
}

func key(id ParityEndpointID, subCase string) string {
	return fmt.Sprintf("%d|%s", int(id), subCase)
}

// acceptedDivergenceFor returns the record for a case, if one exists.
func acceptedDivergenceFor(id ParityEndpointID, subCase string) (AcceptedDivergence, bool) {
	d, ok := acceptedDivergences[key(id, subCase)]
	return d, ok
}

// acceptedDivergencePath maps a golden path to its accepted-divergence
// counterpart, keeping the same relative layout under the separate root.
func acceptedDivergencePath(goldenRoot, goldenPath string) string {
	rel, err := filepath.Rel(goldenRoot, goldenPath)
	if err != nil {
		// Fall back to the base name rather than failing the case for a path quirk;
		// a missing file is reported clearly by the caller either way.
		rel = filepath.Base(goldenPath)
	}
	return filepath.Join(acceptedDivergenceRoot, rel)
}

// AcceptedDivergenceDriftError is returned when a case is registered as an
// accepted divergence but the agent now answers a third way — neither the golden
// nor the recorded divergence. That is a real finding: the behaviour moved after
// someone decided it was settled.
type AcceptedDivergenceDriftError struct {
	GoldenPath   string
	AcceptedPath string
	Reason       string
	Diff         string
}

func (e *AcceptedDivergenceDriftError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "accepted divergence drifted at %s\n", e.AcceptedPath)
	fmt.Fprintf(&b, "  the case diverges from the golden %s, which is expected: %s\n", e.GoldenPath, e.Reason)
	fmt.Fprintf(&b, "  but it no longer matches the recorded divergence either:\n%s", e.Diff)
	fmt.Fprintf(&b, "  Decide which is right before touching the recorded file: the agent may have\n")
	fmt.Fprintf(&b, "  regressed, or the divergence may have widened.\n")
	return b.String()
}
