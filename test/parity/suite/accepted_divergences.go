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
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"authz-agent/test/parity/suite/model"
	"github.com/google/go-cmp/cmp"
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
//   - the agent matches this record       -> pass, with a line in the test log
//   - the agent matches the golden        -> fail with a
//     [StaleAcceptedDivergenceError]: the divergence is gone, so the entry goes
//   - the agent matches neither           -> fail with an
//     [AcceptedDivergenceDriftError]
//
// So a regression that changes the answer a third way is still caught, which is
// the property a t.Skip would have thrown away.
type AcceptedDivergence struct {
	// Reason states why the answer differs, in one sentence.
	Reason string
	// Decision names the ADR and the rule that allow the agent to depart from
	// legacy, as "ADR-0097 R5"; ADR-0097 R8 asks for this form. It is empty for
	// a stand gap.
	Decision string
	// AllowsMore says whether the agent allows a resource or a row that the
	// golden denies (ADR-0097 R9). Every departure of the agent states it. It is
	// [unstated] for a stand gap, which may not allow more.
	AllowsMore allowsMore
	// StandGap is the URL of the issue that tracks a difference of the test
	// stand rather than of the agent, such as a fixture the stand cannot load.
	// It is empty for a departure of the agent.
	StandGap string
}

// allowsMore is the value of [AcceptedDivergence.AllowsMore]. The zero value is
// a value of its own, so an entry that omits the field differs from one that
// says no.
type allowsMore int

const (
	unstated allowsMore = iota
	no
	yes
)

func (a allowsMore) String() string {
	return [...]string{"unstated", "no", "yes"}[a]
}

// caseID names one case of the suite: the row and the sub-case, as
// [GoldenComparator.Compare] takes them.
type caseID struct {
	row     ParityEndpointID
	subCase string
}

// acceptedDivergences holds the entry of each case that the agent answers
// differently from its golden.
//
// TestEveryAcceptedDivergenceIsValid checks every entry against its golden and
// its recorded answer. Adding one to make an unexplained failure go away
// defeats the purpose of the suite.
var acceptedDivergences = map[caseID]AcceptedDivergence{
	{PSUITE_ROW_2_CHECK_RESOURCE_V1, "general-pip-dict/allow"}: {
		Reason: "The agent compares the number 1000 that a GENERAL PIP returns, so an amount of 500 " +
			"is within the limit, where legacy denies at an order comparison with such a number.",
		Decision:   "ADR-0083 R12",
		AllowsMore: yes,
	},
	{PSUITE_ROW_3_CHECK_RESOURCE_BULK_V1, "general-pip-dict"}: {
		Reason: "The same comparison as in row 2 on the bulk endpoint: the agent returns the ids of the " +
			"two resources within the limit.",
		Decision:   "ADR-0083 R12",
		AllowsMore: yes,
	},
	{PSUITE_ROW_7_CHECK_RESOURCE_V2, "general-pip-dict/allow"}: {
		Reason:     "The same comparison as in row 2, on the v2 response shape.",
		Decision:   "ADR-0083 R12",
		AllowsMore: yes,
	},
	{PSUITE_ROW_6_CHECK_FILTER_V1, "full-use-filter"}: {
		Reason: "The test stand differs, not the agent: legacy renders the four predicates of the " +
			"regular fixture beside the rsqlPredicate of the simplified one, while the authz-agent " +
			"seeder skips the regular fixtures, so only the simplified rsqlPredicate reaches the agent.",
		StandGap: "https://github.com/Netcracker/qubership-authz-agent/issues/408",
	},
	{PSUITE_ROW_10_CHECK_FILTER_V2, "full-use-filter"}: {
		Reason:   "Same missing regular fixture as row 6, on the v2 endpoint.",
		StandGap: "https://github.com/Netcracker/qubership-authz-agent/issues/408",
	},
}

// acceptedDivergenceFor returns the record for a case, if one exists.
func acceptedDivergenceFor(id ParityEndpointID, subCase string) (AcceptedDivergence, bool) {
	d, ok := acceptedDivergences[caseID{id, subCase}]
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

var (
	// adrRule matches the whole address of one rule of an ADR.
	adrRule = regexp.MustCompile(`^ADR-\d{4} R[1-9]\d*$`)
	// issueURL matches the URL of an issue of this repository.
	issueURL = regexp.MustCompile(`^https://github\.com/Netcracker/qubership-authz-agent/issues/\d+$`)
)

// check returns every reason why d may not stand for a case whose golden and
// recorded answer are the two arguments, joined into one error. Both are
// values of [NewGoldenTarget], compared with opts.
func (d AcceptedDivergence) check(golden, recorded any, opts []cmp.Option) error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if cmp.Equal(golden, recorded, opts...) {
		fail("the recorded answer equals the golden: delete the entry and the recorded file")
	}
	more := allowsMoreThan(golden, recorded)
	switch {
	case (d.Decision == "") == (d.StandGap == ""):
		fail("Decision is %q and StandGap is %q: set exactly one, Decision for a departure of the agent "+
			"and StandGap for a difference of the test stand", d.Decision, d.StandGap)
	case d.Decision != "":
		if !adrRule.MatchString(d.Decision) {
			fail("Decision is %q: name the one ADR rule that allows the departure, as \"ADR-0097 R5\" (ADR-0097 R8)",
				d.Decision)
		}
		if d.AllowsMore == unstated {
			fail("AllowsMore is unstated: set yes if the agent allows a resource or a row that the golden denies, " +
				"otherwise no (ADR-0097 R9)")
		} else if more != unstated && d.AllowsMore != more {
			fail("AllowsMore is %v, and the recorded answer compared with the golden gives %v (ADR-0097 R9)",
				d.AllowsMore, more)
		}
	default:
		if !issueURL.MatchString(d.StandGap) {
			fail("StandGap is %q: give the URL of an issue of this repository", d.StandGap)
		}
		if d.AllowsMore != unstated {
			fail("AllowsMore is %v on a stand gap: only a departure of the agent states it", d.AllowsMore)
		}
		if more == yes {
			fail("the recorded answer allows more than the golden, which a stand gap may not do: " +
				"name the ADR rule in Decision if the agent departs from legacy, or fix the agent")
		}
	}
	return errors.Join(errs...)
}

// allowsMoreThan reports whether actual allows a resource or a row that golden
// denies. It returns [unstated] where the two do not show it, as for two
// filters that both return a predicate.
func allowsMoreThan(golden, actual any) allowsMore {
	g, ok := allowed(golden)
	a, okActual := allowed(actual)
	if !ok || !okActual {
		return unstated
	}
	if g[predicate] && a[predicate] {
		return unstated
	}
	for one := range a {
		if !g[one] && !g[everyRow] {
			return yes
		}
	}
	return no
}

// predicate and everyRow are the members of [allowed] for a filter that
// returns a condition and for one that returns ALLOW.
const (
	predicate = "rows that match the predicate"
	everyRow  = "every row"
)

// allowed returns what a response allows, as a set, and false for a response
// whose meaning it does not know.
func allowed(response any) (map[string]bool, bool) {
	set := map[string]bool{}
	filter := func(result string) bool {
		switch result {
		case "ALLOW":
			set[everyRow] = true
		case "USE_FILTER_CONDITION":
			set[predicate] = true
		case "DENY":
		default:
			return false
		}
		return true
	}
	lists := func(m map[string][]string) {
		for k, values := range m {
			for _, v := range values {
				set[fmt.Sprintf("%q %q", k, v)] = true
			}
		}
	}
	switch r := response.(type) {
	case *bool:
		if *r {
			set["the resource"] = true
		}
	case *model.CheckResourceResponse:
		if r.Decision {
			set["the resource"] = true
		}
	case *[]string:
		lists(map[string][]string{"": *r})
	case *map[string][]string:
		lists(*r)
	case *model.CheckResourcesResponse:
		lists(r.Decision)
	case *model.OldFilterEvaluationResult:
		return set, filter(r.CalculationResult)
	case *model.FilterResponse:
		return set, filter(r.CalculationResult)
	default:
		return nil, false
	}
	return set, true
}

// StaleAcceptedDivergenceError is returned when a case is registered as an
// accepted divergence and the agent gives the answer of the golden.
type StaleAcceptedDivergenceError struct {
	GoldenPath   string
	AcceptedPath string
}

func (e *StaleAcceptedDivergenceError) Error() string {
	return fmt.Sprintf("the agent answers as the golden %s, so its entry in accepted_divergences.go is stale: "+
		"delete the entry and %s", e.GoldenPath, e.AcceptedPath)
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
