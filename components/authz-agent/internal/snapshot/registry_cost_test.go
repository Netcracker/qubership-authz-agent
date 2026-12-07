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

//go:build unix && complexity

package snapshot

import (
	"context"
	"testing"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen"
)

// A denial that rests on the parts of the snapshot that the agent cannot
// evaluate alone takes a reason built once per snapshot, so a request pays
// nothing to name them.
func TestTheReasonOfADenialOnThePartsUnderFailuresAloneIsBuiltOnce(t *testing.T) {
	s := &Snapshot{Module: &regogen.Module{Failures: []regogen.Failure{
		{Set: policyir.Textf("s"), Reason: policyir.Textf("isolated")},
		{Policy: policyir.Textf("p"), Reason: policyir.Textf("a list")}}}}
	unknownReason(context.Background(), s, nil)
	if n := testing.AllocsPerRun(100, func() { unknownReason(context.Background(), s, nil) }); n != 0 {
		t.Errorf("unknownReason allocates %v times per call, want 0", n)
	}
}
