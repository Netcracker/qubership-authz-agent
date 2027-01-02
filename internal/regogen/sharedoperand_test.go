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
	"regexp"
	"strings"
	"testing"
)

// listOperandPIPs declares the PIPs list comparisons read: the TOKEN claims
// subject.t and subject.u, the GENERAL PIPs subject.g and subject.h, whose
// calls read no part of the item, and the GENERAL PIP subject.r, whose call
// reads the item's resource.
const listOperandPIPs = `{"name": "subject.t", "pipType": "TOKEN", "claim": "t"},
	{"name": "subject.u", "pipType": "TOKEN", "claim": "u"},
	{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
	{"name": "subject.h", "pipType": "GENERAL", "url": "http://h"},
	{"name": "subject.r", "pipType": "GENERAL", "url": "http://r", "requestAttributes": {"id": "${resource.id}"}}`

// sharedListSources are the sources of a list every item of a bulk request
// shares: the subject, a TOKEN claim, and a GENERAL PIP whose call reads no
// part of the item. second names another list of the same source, which
// holds one value.
var sharedListSources = []struct{ name, second string }{
	{"subject.roles", "subject.permissions"},
	{"subject.t", "subject.u"},
	{"subject.g", "subject.h"},
}

// otherOperands are what a shared list is compared with: a literal, another
// shared list, the item's operation and resource type, a resource attribute,
// and a GENERAL PIP whose call reads the item's resource. "" stands for the
// second list of the shared list's source.
var otherOperands = []string{"'zz'", "", "operation", "resourceType", "resource.a", "subject.r"}

// literalListOperators are the operators that take a list of literals on
// their right.
var literalListOperators = map[string]bool{"IS SUBSET": true, "IS NOT SUBSET": true, "CONTAINS ANY": true,
	"NOT CONTAINS ANY": true, "IN": true, "NOT IN": true}

// sharedListConditions returns the conditions that compare the shared list
// of src by op with each of otherOperands, in both orders, and with a list
// of two literals on the right where op takes one.
func sharedListConditions(op string, src struct{ name, second string }) []string {
	var conds []string
	for _, other := range otherOperands {
		if other == "" {
			other = src.second
		}
		conds = append(conds, src.name+" "+op+" "+other, other+" "+op+" "+src.name)
	}
	if literalListOperators[op] {
		conds = append(conds, src.name+" "+op+" 'zz', 'yy'")
	}
	return conds
}

// walkOfASharedList matches a Rego loop over a field of a list the items of a bulk
// share: a subject list, a TOKEN claim, or a GENERAL PIP whose call reads no
// part of the item, as listOperandPIPs declares them.
var walkOfASharedList = regexp.MustCompile(`(some|every) [\w, ]+ in (input\.\w+\["subject\.(roles|permissions|t|u)"\]|p_subject_[gh]\.\w+)`)

// No module walks a list the items of a bulk share, whatever the list is
// compared with and whichever operator compares it: the subject groups or
// nc.list.compare answer a comparison of two shared values once per request,
// and a comparison with a value that differs per item walks that value. Each
// condition of TestBulkCostOfAComparisonWithASharedListIsLinear is checked
// here by the text of its module, in the allow and in the decision module.
func TestNoModuleWalksAListTheItemsOfABulkShare(t *testing.T) {
	opt := agentOptions()
	for _, op := range []string{"==", "IS SUBSET", "CONTAINS", "CONTAINS ANY", "IN", "!=", "IS NOT SUBSET",
		"NOT CONTAINS", "NOT CONTAINS ANY", "NOT IN"} {
		for _, src := range sharedListSources {
			for _, cond := range sharedListConditions(op, src) {
				m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, listOperandPIPs),
					table(t), opt)
				if err != nil {
					t.Errorf("Generate(%s): %v", cond, err)
					continue
				}
				for _, text := range []string{m.Text, m.DecisionText} {
					for _, line := range strings.Split(text, "\n") {
						if w := walkOfASharedList.FindString(line); w != "" {
							t.Errorf("the module of %s walks a shared list per item: %q in\n%s", cond, w, line)
						}
					}
				}
			}
		}
	}
}
