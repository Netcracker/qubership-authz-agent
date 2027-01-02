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
	"errors"
	"fmt"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// loadText is what a load of an export keeps as text: the records of
// policyir and regogen (warnings, dropped elements, findings, rejections, the
// error of a rejected tree, failures) and the generated modules.
type loadText struct {
	export, records, module int
}

// measureLoad loads sets and pips as the agent does, through FromRegular,
// Generate, and GenerateFilter, and sums the length of every text the load
// keeps.
func measureLoad(t *testing.T, sets, pips string) loadText {
	t.Helper()
	out := loadText{export: len(sets) + len(pips)}
	exp, err := policyir.FromRegular([]byte(sets), []byte(pips))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	for _, err := range exp.Failed {
		out.records += len(err.Error())
	}
	for _, ds := range exp.Dropped {
		for _, d := range ds {
			out.records += len(d.String())
		}
	}
	for _, tree := range exp.Trees {
		for _, w := range append(tree.Warnings(), EmptyListWarnings(tree, table(t))...) {
			out.records += len(w.String())
		}
		for _, f := range tree.Unsupported() {
			out.records += len(f.Where.String()) + len(f.Text.String())
		}
		for _, gen := range []func(*policyir.Tree) (*Module, error){
			func(tr *policyir.Tree) (*Module, error) { return Generate(tr, table(t), DefaultOptions()) },
			func(tr *policyir.Tree) (*Module, error) { return GenerateFilter(tr, table(t), DefaultOptions()) },
		} {
			m, err := gen(tree)
			if err != nil {
				out.records += len(err.Error())
				var rej *RejectedError
				if errors.As(err, &rej) {
					for _, r := range rej.Rejections {
						out.records += len(r.Where.String()) + len(r.Text.String())
					}
				}
				continue
			}
			out.module += len(m.Text) + len(m.DecisionText)
			for _, f := range m.Failures {
				out.records += len(f.Set.String()) + len(f.Policy.String()) + len(f.PIP.String()) + len(f.Reason.String())
			}
		}
	}
	return out
}

// A load keeps, for each node of the export, records of a bounded length and
// a few copies of the node's own text in the modules: the records of a load
// are no longer for an ID, a jsonPath, a url, a PIP name, or an operation of
// 20000 bytes than for one of 5000, and the check and the filter modules
// together grow by at most 8 times what the export grows by, the comments
// that quote a node included. Both grow at most linearly with the number of
// nodes, sets nested past the depth the agent refuses included. Each row
// builds an export of n nodes that all carry, or all sit under, one text of
// length l.
func TestLoadTextIsLinearInTheNodesAndBoundedInTheirText(t *testing.T) {
	pad := func(l int) string { return strings.Repeat("x", l) }
	set := func(id, body string) string {
		return fmt.Sprintf(`{"policySetId": %q, "tenantId": "t1", %s}`, id, body)
	}
	policies := func(n int, rule func(k int) string) string {
		var ps []string
		for k := range n {
			ps = append(ps, fmt.Sprintf(`{"policyId": "p%d", "rules": [{"ruleId": "r", %s}]}`, k, rule(k)))
		}
		return `"policies": [` + strings.Join(ps, ", ") + `]`
	}
	// chain nests n sets of 64-byte IDs, each with one rule of the fields
	// rule.
	chain := func(n int, rule string) string {
		id := strings.Repeat("a", 64)
		var b strings.Builder
		for range n {
			fmt.Fprintf(&b, `{"policySetId": %q, "tenantId": "t1", "policies": [{"policyId": "p",
				"rules": [{"ruleId": "r", %s}]}], "policySets": [`, id, rule)
		}
		b.WriteString(strings.Repeat("]}", n))
		return b.String()
	}
	topSets := func(n int, set func(k int) string) string {
		var ss []string
		for k := range n {
			ss = append(ss, set(k))
		}
		return `{"policySets": [` + strings.Join(ss, ", ") + `]}`
	}
	oneSet := func(s string) string { return `{"policySets": [` + s + `]}` }
	general := func(fields string) string {
		return `{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"` + fields + `}]}`
	}
	refusedJSONPath := func(l int) string {
		return general(`, "type": "JSON", "jsonPath": "groups[?(!@.off)].` + pad(l) + `"`)
	}
	const noPIPs = `{"pips": []}`
	const predicateG = `"effect": "ALLOW", "rsqlPredicate": "c==${subject.g}"`
	for _, tc := range []struct {
		name  string
		n     int
		build func(n, l int) (sets, pips string)
	}{
		{"a predicate over a PIP whose jsonPath is refused, in nested sets", 20, func(n, l int) (string, string) {
			return oneSet(chain(n, predicateG)), refusedJSONPath(l)
		}},
		{"a customPredicate over a PIP whose jsonPath is refused, in nested sets", 20, func(n, l int) (string, string) {
			return oneSet(chain(n, `"effect": "ALLOW", "customPredicate": {"predicate": "owner",
				"params": {"x": "subject.g"}}`)), refusedJSONPath(l)
		}},
		{"rules of a set with a long ID", 10, func(n, l int) (string, string) {
			return oneSet(set(strings.Repeat("-", l), policies(n, func(k int) string {
				return fmt.Sprintf(`"effect": "ALLOW", "condition": "resource.a == 'v%d'"`, k)
			}))), noPIPs
		}},
		{"policies of a simplified group with a long ID", 10, func(n, l int) (string, string) {
			var ps []string
			for k := range n {
				ps = append(ps, fmt.Sprintf(`{"policyId": "p%d", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
					"tenantId": "t1", "rules": [{"ruleId": "r", "target": "subject.roles CONTAINS ANY 'PARITY_R%d'",
					"effect": "ALLOW", "tenantId": "t1"}]}`, k, k))
			}
			return oneSet(fmt.Sprintf(`{"policySetId": %q, "status": "ACTIVE", "type": "SIMPLIFIED", "target": %q,
				"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [%s]}`,
				strings.Repeat("-", l), policyir.SimplifiedSetTarget("doc"), strings.Join(ps, ", "))), noPIPs
		}},
		{"rules beside one that reads the decision for a long operation", 10, func(n, l int) (string, string) {
			return oneSet(set("s", policies(n, func(k int) string {
				if k == 0 {
					return `"effect": "ALLOW", "condition": "subject allowed 'o` + pad(l) + `' on resource"`
				}
				return fmt.Sprintf(`"effect": "ALLOW", "condition": "resource.a == 'v%d'"`, k)
			}))), noPIPs
		}},
		{"predicates over a PIP whose jsonPath is refused", 10, func(n, l int) (string, string) {
			return oneSet(set("s", policies(n, func(int) string { return predicateG }))), refusedJSONPath(l)
		}},
		{"predicates over a TOKEN PIP whose claim is refused", 10, func(n, l int) (string, string) {
			return oneSet(set("s", policies(n, func(int) string {
					return `"effect": "ALLOW", "rsqlPredicate": "c==${subject.t}"`
				}))),
				`{"pips": [{"tenantId": "t1", "name": "subject.t", "pipType": "TOKEN", "claim": "groups[?(!@.off)].` + pad(l) + `"}]}`
		}},
		{"predicates over a PIP whose requestAttributes read TOKEN PIPs whose claims are refused", 10,
			func(n, l int) (string, string) {
				attrs := make([]string, n)
				tokens := make([]string, n)
				for k := range n {
					attrs[k] = fmt.Sprintf(`"a%d": "${subject.t%d}"`, k, k)
					tokens[k] = fmt.Sprintf(`{"tenantId": "t1", "name": "subject.t%d", "pipType": "TOKEN",
						"claim": "groups[?(!@.off)].%s"}`, k, pad(l))
				}
				return oneSet(set("s", policies(n, func(int) string { return predicateG }))),
					`{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g",
						"requestAttributes": {` + strings.Join(attrs, ", ") + `}}, ` + strings.Join(tokens, ", ") + `]}`
			}},
		{"isolated policies of a set with a long ID", 10, func(n, l int) (string, string) {
			return oneSet(set(strings.Repeat("s", l), policies(n, func(int) string {
				return `"effect": "ALLOW", "condition": "resource.uri MATCH a)|(b"`
			}))), noPIPs
		}},
		{"isolated sets with long IDs", 10, func(n, l int) (string, string) {
			return topSets(n, func(k int) string {
				return fmt.Sprintf(`{"policySetId": "s%d%s", "tenantId": "t1", "target": "resource.uri MATCH a)|(b",
					%s}`, k, pad(l), policies(1, func(int) string { return `"effect": "ALLOW"` }))
			}), noPIPs
		}},
		{"sets whose predicates read a PIP whose url a call refuses", 10, func(n, l int) (string, string) {
			return topSets(n, func(k int) string {
					return set(fmt.Sprintf("s%d", k), policies(1, func(int) string {
						return `"effect": "ALLOW", "rsqlPredicate": "c==${subject.u}"`
					}))
				}),
				`{"pips": [{"tenantId": "t1", "name": "subject.u", "pipType": "GENERAL", "url": "http://g/${` + pad(l) + `}"}]}`
		}},
		{"sets whose predicates read an undeclared PIP with a long name", 10, func(n, l int) (string, string) {
			return topSets(n, func(k int) string {
				return set(fmt.Sprintf("s%d", k), policies(1, func(int) string {
					return `"effect": "ALLOW", "rsqlPredicate": "c==${subject.` + pad(l) + `}"`
				}))
			}), noPIPs
		}},
		{"customPredicate parameters that deny every row, in a set with a long ID", 10, func(n, l int) (string, string) {
			return oneSet(set(strings.Repeat("s", l), policies(n, func(int) string {
				return `"effect": "ALLOW", "customPredicate": {"predicate": "owner", "params": {"x": [1]}}`
			}))), noPIPs
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			measure := func(n, l int) loadText {
				sets, pips := tc.build(n, l)
				return measureLoad(t, sets, pips)
			}
			short, long, wide := measure(tc.n, 5000), measure(tc.n, 20000), measure(4*tc.n, 5000)
			t.Logf("n=%d, l=5000: %+v; l=20000: %+v; n=%d: %+v", tc.n, short, long, 4*tc.n, wide)
			if short.records+short.module == 0 {
				t.Fatalf("n=%d, l=5000: the load keeps no text: %+v", tc.n, short)
			}
			if long.records > short.records {
				t.Errorf("records: %d bytes for texts of 20000 bytes, want at most the %d for texts of 5000; n=%d",
					long.records, short.records, tc.n)
			}
			if grown, export := long.module-short.module, long.export-short.export; grown > 8*export {
				t.Errorf("modules: grow by %d bytes from texts of 5000 to 20000 bytes, want at most 8 times the "+
					"%d the export grows by; n=%d", grown, export, tc.n)
			}
			if wide.records > 4*short.records+short.records/2 {
				t.Errorf("records: %d bytes for n=%d, want at most 4.5 times the %d for n=%d",
					wide.records, 4*tc.n, short.records, tc.n)
			}
			if wide.module > 4*short.module+short.module/2 {
				t.Errorf("modules: %d bytes for n=%d, want at most 4.5 times the %d for n=%d",
					wide.module, 4*tc.n, short.module, tc.n)
			}
		})
	}
}
