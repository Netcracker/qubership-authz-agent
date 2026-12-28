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

package regogen

import (
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// EmptyListWarnings returns [policyir.Tree.EmptyListWarnings] of tree, with
// the algorithms and the effects read as [GenerateFilter] reads them from tab,
// and the PIPs that check/filter does not call taken from the plans of their
// calls ([callPlan].readsResource).
func EmptyListWarnings(tree *policyir.Tree, tab *spectables.Table) []policyir.Warning {
	g := &gen{nodes: tab.Nodes(), tree: tree}
	return tree.EmptyListWarnings(g.alg, func(e policyir.Effect) policyir.Effect {
		// an effect the table has no outcome for fails the generation
		name, _ := g.effect(e)
		return policyir.Effect(name)
	}, func(name string) bool {
		decl, ok := tree.PIP(name)
		return ok && decl.Isolated == "" && (typeOf(decl) == policyir.PIPGeneral || typeOf(decl) == policyir.PIPFiltered) &&
			g.plan(decl).readsResource
	})
}
