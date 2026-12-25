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

package roleform

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/acconfig"
	"authz-agent/internal/policyir"
)

const (
	adminPair  = "subject.serviceAccount EQUALS 'admin' OR subject.roles CONTAINS 'ROLE_admin'"
	viewerTerm = "subject.roles CONTAINS ANY 'ROLE_Viewer'"
)

func TestToStored(t *testing.T) {
	tests := []struct {
		name, expr, want string
	}{
		{"empty expression", "", ""},
		{"M2M role alone", "subject.roles CONTAINS 'ROLE_M2M'", "subject.isM2M"},
		{"M2M role in a list with a user role",
			"subject.roles CONTAINS ANY 'ROLE_M2M','ROLE_Viewer'",
			"subject.isM2M OR " + viewerTerm},
		{"service account role alone", "subject.roles CONTAINS 'ROLE_admin'", adminPair},
		{"service account role before a user role",
			"subject.roles CONTAINS ANY 'ROLE_admin','ROLE_Viewer'", adminPair + " OR " + viewerTerm},
		{"service account role after a user role",
			"subject.roles CONTAINS ANY 'ROLE_Viewer','ROLE_admin'", adminPair + " OR " + viewerTerm},
		{"two service account roles",
			"subject.roles CONTAINS ANY 'ROLE_svc-a','ROLE_b_2'",
			"subject.serviceAccount IN 'svc-a','b_2' OR subject.roles CONTAINS ANY 'ROLE_svc-a','ROLE_b_2'"},
		{"repeated service account role",
			"subject.roles CONTAINS ANY 'ROLE_a','ROLE_a'",
			"subject.serviceAccount IN 'a','a' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_a'"},
		{"M2M, service account, and user roles",
			"subject.roles CONTAINS ANY 'ROLE_Viewer','ROLE_M2M','ROLE_svc'",
			"subject.isM2M OR subject.serviceAccount EQUALS 'svc' OR subject.roles CONTAINS 'ROLE_svc' OR " + viewerTerm},
		{"uppercase, dotted, and bare ROLE_ are user roles",
			"subject.roles CONTAINS ANY 'ROLE_Admin','ROLE_a.b','ROLE_'",
			"subject.roles CONTAINS ANY 'ROLE_Admin','ROLE_a.b','ROLE_'"},
		{"service account role characters",
			"subject.roles CONTAINS ANY 'ROLE_az09_-','ROLE_a`','ROLE_a{','ROLE_a/','ROLE_a:'",
			"subject.serviceAccount EQUALS 'az09_-' OR subject.roles CONTAINS 'ROLE_az09_-' OR " +
				"subject.roles CONTAINS ANY 'ROLE_a`','ROLE_a{','ROLE_a/','ROLE_a:'"},
		{"user roles keep the whitespace at a comma",
			"subject.roles CONTAINS ANY 'ROLE_A', 'ROLE_B'", "subject.roles CONTAINS ANY 'ROLE_A', 'ROLE_B'"},
		{"space around comma in rewritten list",
			"subject.roles CONTAINS ANY 'ROLE_admin' , 'ROLE_Viewer'", adminPair + " OR " + viewerTerm},
		{"bare ROLE_ alone", "subject.roles CONTAINS 'ROLE_'", "subject.roles CONTAINS 'ROLE_'"},
		{"empty value in a list",
			"subject.roles CONTAINS ANY '','ROLE_admin'", adminPair + " OR subject.roles CONTAINS ANY ''"},
		{"empty single value", "subject.roles CONTAINS ''", "subject.roles CONTAINS ''"},
		{"service account terms stay",
			"subject.serviceAccount EQUALS 'a' OR subject.serviceAccount IN 'a','b' OR subject.serviceAccount == 'c'",
			"subject.serviceAccount EQUALS 'a' OR subject.serviceAccount IN 'a','b' OR subject.serviceAccount == 'c'"},
		{"subject.isM2M stays", "subject.isM2M", "subject.isM2M"},
		{"M2M role after subject.isM2M is deduplicated",
			"subject.isM2M OR subject.roles CONTAINS 'ROLE_M2M'", "subject.isM2M"},
		{"role inside a conjunction stays",
			"subject.roles CONTAINS 'ROLE_admin' AND operation == 'READ'",
			"subject.roles CONTAINS 'ROLE_admin' AND operation == 'READ'"},
		{"repeated valid disjunct is deduplicated",
			"resource.a == 1 OR resource.a == 1", "resource.a == 1"},
		{"OR inside quoted values is not split",
			"resource.x == 'a OR b' OR resource.y == 'c OR b'",
			"resource.x == 'a OR b' OR resource.y == 'c OR b'"},
		{"OR inside quoted double spaces is preserved",
			"resource.name == 'x  OR  y'", "resource.name == 'x  OR  y'"},
		{"OR inside compound word operators is not split",
			"resource.x GREATER THAN OR EQUAL TO 5 OR resource.y LESS THAN OR EQUAL TO 5",
			"resource.x GREATER THAN OR EQUAL TO 5 OR resource.y LESS THAN OR EQUAL TO 5"},
		{"JSONPath brackets with OR inside quoted filter are not split",
			"resource.items[?(@.k == 'a OR b')] IS NOT EMPTY OR subject.roles CONTAINS 'ROLE_M2M'",
			"resource.items[?(@.k == 'a OR b')] IS NOT EMPTY OR subject.isM2M"},
		{"built roles and service accounts",
			"subject.roles CONTAINS ANY 'ROLE_Viewer','ROLE_admin' OR subject.serviceAccount IN 'admin'",
			adminPair + " OR " + viewerTerm + " OR subject.serviceAccount IN 'admin'"},
		{"stored form stays",
			"subject.isM2M OR " + adminPair + " OR " + viewerTerm + " OR subject.serviceAccount IN 'x','y'",
			"subject.isM2M OR " + adminPair + " OR " + viewerTerm + " OR subject.serviceAccount IN 'x','y'"},
		{"dynamic right operand on CONTAINS stays",
			"subject.roles CONTAINS resource.role", "subject.roles CONTAINS resource.role"},
		{"dynamic right operand on CONTAINS ANY stays",
			"subject.roles CONTAINS ANY resource.roles", "subject.roles CONTAINS ANY resource.roles"},
		{"non-subject CONTAINS ROLE_M2M stays",
			"resource.tags CONTAINS 'ROLE_M2M'", "resource.tags CONTAINS 'ROLE_M2M'"},
		{"other subject attribute CONTAINS ROLE_M2M stays",
			"subject.scopes CONTAINS 'ROLE_M2M'", "subject.scopes CONTAINS 'ROLE_M2M'"},
		{"non-string list on CONTAINS ANY stays",
			"subject.roles CONTAINS ANY 1,2", "subject.roles CONTAINS ANY 1,2"},
		{"subject.roles NOT CONTAINS ROLE_M2M stays",
			"subject.roles NOT CONTAINS 'ROLE_M2M'", "subject.roles NOT CONTAINS 'ROLE_M2M'"},
		{"boolean literal expression stays", "true", "true"},
		{"internal newline in untouched atom is preserved",
			"resource.x ==\n 'a' OR subject.roles CONTAINS 'ROLE_M2M'",
			"resource.x ==\n 'a' OR subject.isM2M"},
		{"deduplication keeps trailing barrier when first-occurrence dedup breaks ADR-0090 AST",
			"subject.roles CONTAINS ANY 'U%' OR subject.roles CONTAINS ANY'ROLE_a','U%' OR 'x]' == 'y'",
			"subject.serviceAccount EQUALS 'a' OR subject.roles CONTAINS 'ROLE_a' OR subject.roles CONTAINS ANY 'U%' OR 'x]' == 'y'"},
		{"interacting barrier duplicates stay idempotent",
			"1 == '%' OR 1 == ']' OR a IS NULL OR 1 == '%' OR 1 == ']' OR b IS NULL OR 1 == '%' OR 2 == ']'",
			"1 == '%' OR 1 == ']' OR a IS NULL OR 1 == '%' OR 1 == ']' OR b IS NULL OR 1 == '%' OR 2 == ']'"},
		{"non-barrier dedup followed by last-occurrence barrier dedup stays idempotent",
			"a IS NULL OR 1 == '%' OR b IS NULL OR 1 == '%' OR 1 == ']' OR a IS NULL OR 1 == '#' OR 1 == ']' OR 1 == '#'",
			"a IS NULL OR b IS NULL OR 1 == '%' OR 1 == ']' OR 1 == '#'"},
		{"existing trailing serviceAccount EQUALS keeps canonical account-first order and idempotency",
			"1 == '%' OR subject.roles CONTAINS 'ROLE_a' OR 1 == '%' OR 1 == ']' OR subject.serviceAccount EQUALS 'a'",
			"subject.serviceAccount EQUALS 'a' OR subject.roles CONTAINS 'ROLE_a' OR 1 == '%' OR 1 == ']'"},
		{"existing trailing serviceAccount IN keeps canonical account-first order",
			"subject.roles CONTAINS ANY 'ROLE_a','ROLE_b' OR subject.serviceAccount IN 'a','b'",
			"subject.serviceAccount IN 'a','b' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_b'"},
		{"existing trailing serviceAccount IN with barrier keeps canonical account-first order and idempotency",
			"1 == '%' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_b' OR 1 == '%' OR 1 == ']' OR subject.serviceAccount IN 'a','b'",
			"subject.serviceAccount IN 'a','b' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_b' OR 1 == '%' OR 1 == ']'"},
		{"parenthesized barrier disjuncts keep repeated ToStored bounded and idempotent",
			"x MATCH ( OR 1==1 OR y MATCH ) OR x MATCH ( OR 2==2 OR subject.roles CONTAINS 'ROLE_a' OR y MATCH )",
			"x MATCH ( OR 1==1 OR y MATCH ) OR x MATCH ( OR 2==2 OR subject.serviceAccount EQUALS 'a' OR subject.roles CONTAINS 'ROLE_a' OR y MATCH )"},
		{"final AST-preservation fallback returns original when rewrite breaks quote-masked comparison",
			"x MATCH O'Brien OR 1==1 OR subject.roles CONTAINS 'ROLE_M2M'",
			"x MATCH O'Brien OR 1==1 OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"conjunctions with distinct parsed literals are not deduplicated",
			"x MATCH O'Brien AND y == 'a \nb' OR x MATCH O'Brien AND\n y == 'a \nb'",
			"x MATCH O'Brien AND y == 'a \nb' OR x MATCH O'Brien AND y == 'a \nb'"},
		{"unparseable double spaces returns unchanged",
			"subject.roles  CONTAINS 'ROLE_admin'", "subject.roles  CONTAINS 'ROLE_admin'"},
		{"unparseable blank expression returns unchanged", " \t ", " \t "},
		{"unparseable empty disjunct returns unchanged",
			"subject.roles CONTAINS 'ROLE_M2M' OR  OR resource.a == 1",
			"subject.roles CONTAINS 'ROLE_M2M' OR  OR resource.a == 1"},
		{"unparseable trailing OR returns unchanged",
			"subject.roles CONTAINS 'ROLE_M2M' OR\t OR resource.b == 1",
			"subject.roles CONTAINS 'ROLE_M2M' OR\t OR resource.b == 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ToStored(tt.expr)
			if got != tt.want {
				t.Errorf("ToStored(%q) = %q, want %q", tt.expr, got, tt.want)
			}
			if again := ToStored(got); again != got {
				t.Errorf("ToStored(%q) = %q, want idempotent result %q", got, again, got)
			}
			if tt.expr != "" {
				if _, err := policyir.ParseCondition(tt.expr, policyir.PlaceRuleCondition, ""); err == nil {
					if _, err := policyir.ParseCondition(got, policyir.PlaceRuleCondition, ""); err != nil {
						t.Errorf("ToStored(%q) = %q is not valid ADR-0090: %v", tt.expr, got, err)
					}
				}
			}
		})
	}
}

func TestToRoleForm(t *testing.T) {
	tests := []struct {
		name, expr, want string
	}{
		// Empty and constants
		{"empty expression", "", ""},
		{"true literal", "true", "true"},
		{"false literal", "false", "false"},

		// subject.isM2M full boolean truth table (ADR-0110 R4, R13)
		{"standalone subject.isM2M", "subject.isM2M", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M == true", "subject.isM2M == true", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M = TRUE", "subject.isM2M = TRUE", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M EQUALS true", "subject.isM2M EQUALS true", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"true == subject.isM2M", "true == subject.isM2M", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"TRUE EQUALS subject.isM2M", "TRUE EQUALS subject.isM2M", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M != false", "subject.isM2M != false", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"false NOT EQUALS subject.isM2M", "false NOT EQUALS subject.isM2M", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M IN true", "subject.isM2M IN true", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M NOT IN false", "subject.isM2M NOT IN false", "subject.roles CONTAINS 'ROLE_M2M'"},

		{"subject.isM2M == false", "subject.isM2M == false", "subject.roles NOT CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M = FALSE", "subject.isM2M = FALSE", "subject.roles NOT CONTAINS 'ROLE_M2M'"},
		{"false EQUALS subject.isM2M", "false EQUALS subject.isM2M", "subject.roles NOT CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M != true", "subject.isM2M != true", "subject.roles NOT CONTAINS 'ROLE_M2M'"},
		{"TRUE != subject.isM2M", "TRUE != subject.isM2M", "subject.roles NOT CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M NOT EQUALS true", "subject.isM2M NOT EQUALS true", "subject.roles NOT CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M IN false", "subject.isM2M IN false", "subject.roles NOT CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M NOT IN true", "subject.isM2M NOT IN true", "subject.roles NOT CONTAINS 'ROLE_M2M'"},

		{"subject.isM2M IN true , false becomes true", "subject.isM2M IN true , false", "true"},
		{"subject.isM2M IN FALSE , TRUE becomes true", "subject.isM2M IN FALSE , TRUE", "true"},
		{"subject.isM2M NOT IN true , false becomes false", "subject.isM2M NOT IN true , false", "false"},
		{"subject.isM2M NOT IN false , true becomes false", "subject.isM2M NOT IN false , true", "false"},

		// subject.isM2M inside conjunctions
		{"subject.isM2M under AND is rewritten",
			"subject.isM2M AND subject.roles CONTAINS 'ROLE_x'",
			"subject.roles CONTAINS 'ROLE_M2M' AND subject.roles CONTAINS 'ROLE_x'"},
		{"subject.isM2M == false under AND is rewritten",
			"subject.isM2M == false AND resource.a == 1",
			"subject.roles NOT CONTAINS 'ROLE_M2M' AND resource.a == 1"},
		{"subject.isM2M IN true , false under AND becomes true",
			"subject.isM2M IN true , false AND resource.a == 1",
			"true AND resource.a == 1"},

		// Non-M2M predicates with boolean literals stay unchanged
		{"non-isM2M attribute IN boolean list stays",
			"resource.flag IN true , false", "resource.flag IN true , false"},
		{"non-isM2M attribute == true stays",
			"resource.flag == true", "resource.flag == true"},
		{"true == non-isM2M attribute stays",
			"true == resource.flag", "true == resource.flag"},
		{"non-isM2M attribute != false stays",
			"resource.flag != false", "resource.flag != false"},
		{"quoted direct M2M name is a string literal and stays unchanged",
			"resource.name == 'subject.isM2M' OR resource.other == 'subject.serviceAccount'",
			"resource.name == 'subject.isM2M' OR resource.other == 'subject.serviceAccount'"},

		// subject.serviceAccount positive rewrites (ADR-0110 R4, ADR-0110 R13)
		{"serviceAccount EQUALS",
			"subject.serviceAccount EQUALS 'svc'", "subject.roles CONTAINS 'ROLE_svc'"},
		{"serviceAccount ==",
			"subject.serviceAccount == 'svc'", "subject.roles CONTAINS 'ROLE_svc'"},
		{"serviceAccount =",
			"subject.serviceAccount = 'svc'", "subject.roles CONTAINS 'ROLE_svc'"},
		{"reversed string == serviceAccount",
			"'svc' == subject.serviceAccount", "subject.roles CONTAINS 'ROLE_svc'"},
		{"reversed string EQUALS serviceAccount",
			"'svc' EQUALS subject.serviceAccount", "subject.roles CONTAINS 'ROLE_svc'"},
		{"serviceAccount IN single value becomes CONTAINS",
			"subject.serviceAccount IN 'svc'", "subject.roles CONTAINS 'ROLE_svc'"},
		{"serviceAccount IN multiple values becomes CONTAINS ANY",
			"subject.serviceAccount IN 'a', 'b', 'c'", "subject.roles CONTAINS ANY 'ROLE_a','ROLE_b','ROLE_c'"},
		{"serviceAccount IN inside AND stays atomic CONTAINS ANY",
			"resource.confidential == true AND subject.serviceAccount IN 'svc-a', 'svc-b'",
			"resource.confidential == true AND subject.roles CONTAINS ANY 'ROLE_svc-a','ROLE_svc-b'"},

		// subject.serviceAccount negated rewrites (ADR-0110 R13)
		{"serviceAccount NOT EQUALS",
			"subject.serviceAccount NOT EQUALS 'svc'", "subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"serviceAccount !=",
			"subject.serviceAccount != 'svc'", "subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"reversed string NOT EQUALS serviceAccount",
			"'svc' NOT EQUALS subject.serviceAccount", "subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"reversed string != serviceAccount",
			"'svc' != subject.serviceAccount", "subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"serviceAccount NOT IN single value becomes NOT CONTAINS",
			"subject.serviceAccount NOT IN 'svc'", "subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"serviceAccount NOT IN multiple values becomes NOT CONTAINS ANY",
			"subject.serviceAccount NOT IN 'a', 'b'", "subject.roles NOT CONTAINS ANY 'ROLE_a','ROLE_b'"},
		{"negated serviceAccount inside AND conjunction",
			"resource.a == 1 AND subject.serviceAccount != 'svc' AND resource.b == 2",
			"resource.a == 1 AND subject.roles NOT CONTAINS 'ROLE_svc' AND resource.b == 2"},
		{"serviceAccount EQUALS without space before quote",
			"subject.serviceAccount EQUALS'svc'", "subject.roles CONTAINS 'ROLE_svc'"},

		// Disjunction deduplication of covered roles (ADR-0110 R4)
		{"subject.isM2M removes covered ROLE_M2M term",
			"subject.isM2M OR subject.roles CONTAINS 'ROLE_M2M'", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M == true removes earlier covered ROLE_M2M term",
			"subject.roles CONTAINS 'ROLE_M2M' OR subject.isM2M == true", "subject.roles CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M == true removes ROLE_M2M from CONTAINS ANY",
			"subject.isM2M == true OR subject.roles CONTAINS ANY 'ROLE_M2M','ROLE_Viewer'",
			"subject.roles CONTAINS 'ROLE_M2M' OR subject.roles CONTAINS 'ROLE_Viewer'"},
		{"serviceAccount IN single value removes role from CONTAINS ANY",
			"subject.serviceAccount IN 'admin' OR subject.roles CONTAINS ANY 'ROLE_admin','ROLE_Viewer'",
			"subject.roles CONTAINS 'ROLE_admin' OR subject.roles CONTAINS 'ROLE_Viewer'"},
		{"non-roles attribute CONTAINS covered role is not pruned",
			"subject.isM2M OR resource.tags CONTAINS 'ROLE_M2M'",
			"subject.roles CONTAINS 'ROLE_M2M' OR resource.tags CONTAINS 'ROLE_M2M'"},
		{"other subject attribute CONTAINS covered role is not pruned",
			"subject.isM2M OR subject.scopes CONTAINS 'ROLE_M2M'",
			"subject.roles CONTAINS 'ROLE_M2M' OR subject.scopes CONTAINS 'ROLE_M2M'"},
		{"subject.isM2M == false does not remove positive ROLE_M2M term",
			"subject.isM2M == false OR subject.roles CONTAINS 'ROLE_M2M'",
			"subject.roles NOT CONTAINS 'ROLE_M2M' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"negated serviceAccount != does not remove positive role term",
			"subject.serviceAccount != 'a' OR subject.roles CONTAINS 'ROLE_a'",
			"subject.roles NOT CONTAINS 'ROLE_a' OR subject.roles CONTAINS 'ROLE_a'"},
		{"negated serviceAccount NOT EQUALS does not remove positive role term",
			"subject.serviceAccount NOT EQUALS 'a' OR subject.roles CONTAINS 'ROLE_a'",
			"subject.roles NOT CONTAINS 'ROLE_a' OR subject.roles CONTAINS 'ROLE_a'"},
		{"negated serviceAccount NOT IN does not remove positive role terms",
			"subject.serviceAccount NOT IN 'a','b' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_b'",
			"subject.roles NOT CONTAINS ANY 'ROLE_a','ROLE_b' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_b'"},
		{"conjunction with subject.isM2M does not remove standalone ROLE_M2M term",
			"subject.isM2M AND resource.env == 'prod' OR subject.roles CONTAINS 'ROLE_M2M'",
			"subject.roles CONTAINS 'ROLE_M2M' AND resource.env == 'prod' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"standalone subject.isM2M does not remove ROLE_M2M inside a conjunction",
			"subject.isM2M OR resource.env == 'prod' AND subject.roles CONTAINS 'ROLE_M2M'",
			"subject.roles CONTAINS 'ROLE_M2M' OR resource.env == 'prod' AND subject.roles CONTAINS 'ROLE_M2M'"},
		{"removed role from CONTAINS ANY leaves one user role",
			"subject.serviceAccount EQUALS 'admin' OR subject.roles CONTAINS ANY 'ROLE_admin','ROLE_Viewer'",
			"subject.roles CONTAINS 'ROLE_admin' OR subject.roles CONTAINS 'ROLE_Viewer'"},
		{"removed M2M role from CONTAINS ANY leaves two user roles",
			"subject.isM2M OR subject.roles CONTAINS ANY 'ROLE_M2M','ROLE_a','ROLE_b'",
			"subject.roles CONTAINS 'ROLE_M2M' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_b'"},
		{"removed roles leave none in CONTAINS ANY",
			"subject.serviceAccount IN 'a','b' OR subject.roles CONTAINS ANY 'ROLE_b', 'ROLE_a'",
			"subject.roles CONTAINS ANY 'ROLE_a','ROLE_b'"},
		{"removed role omitted in place",
			"subject.roles CONTAINS 'ROLE_svc' OR resource.x == 1 OR subject.serviceAccount EQUALS 'svc'",
			"resource.x == 1 OR subject.roles CONTAINS 'ROLE_svc'"},
		{"user role stays alongside subject.isM2M",
			"subject.roles CONTAINS 'ROLE_Viewer' OR subject.isM2M",
			"subject.roles CONTAINS 'ROLE_Viewer' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"M2M role without subject.isM2M stays",
			"subject.roles CONTAINS ANY 'ROLE_M2M','ROLE_a' OR subject.roles CONTAINS 'ROLE_M2M'",
			"subject.roles CONTAINS ANY 'ROLE_M2M','ROLE_a' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"repeats in CONTAINS ANY are filtered",
			"subject.serviceAccount EQUALS 'a' OR subject.roles CONTAINS ANY 'ROLE_a','ROLE_x','ROLE_a','ROLE_x'",
			"subject.roles CONTAINS 'ROLE_a' OR subject.roles CONTAINS ANY 'ROLE_x','ROLE_x'"},
		{"uncovered CONTAINS ANY keeps its whitespace",
			"subject.roles CONTAINS ANY 'ROLE_x', 'ROLE_y'", "subject.roles CONTAINS ANY 'ROLE_x', 'ROLE_y'"},
		{"stored roles and service accounts deduplicate",
			adminPair + " OR " + viewerTerm + " OR subject.serviceAccount IN 'admin'",
			"subject.roles CONTAINS 'ROLE_admin' OR " + viewerTerm},
		{"dynamic CONTAINS ANY operand stays when roles are covered",
			"subject.isM2M OR subject.roles CONTAINS ANY resource.roles",
			"subject.roles CONTAINS 'ROLE_M2M' OR subject.roles CONTAINS ANY resource.roles"},

		// Grammar-aware preservation of quotes, brackets, and compound operators (ADR-0110 R4)
		{"OR inside quoted string is not split",
			"resource.x == 'a  OR  b' OR subject.isM2M",
			"resource.x == 'a  OR  b' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"OR inside quoted negated serviceAccount value is kept intact",
			"subject.serviceAccount != 'a OR b'", "subject.roles NOT CONTAINS 'ROLE_a OR b'"},
		{"AND inside quoted reversed serviceAccount value is kept intact",
			"'a AND b' != subject.serviceAccount", "subject.roles NOT CONTAINS 'ROLE_a AND b'"},
		{"unbalanced parenthesis inside quotes does not block rewrite",
			"resource.x == '(a' OR subject.isM2M",
			"resource.x == '(a' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"GREATER THAN OR EQUAL TO is not split at OR",
			"resource.n GREATER THAN OR EQUAL TO 1 OR resource.m LESS THAN OR EQUAL TO 2",
			"resource.n GREATER THAN OR EQUAL TO 1 OR resource.m LESS THAN OR EQUAL TO 2"},
		{"JSONPath square brackets with filter expression preserved alongside rewrite",
			"resource.items[?(@.k == 'a OR b')] IS NOT EMPTY AND subject.serviceAccount != 'svc'",
			"resource.items[?(@.k == 'a OR b')] IS NOT EMPTY AND subject.roles NOT CONTAINS 'ROLE_svc'"},
		{"internal newline in untouched atom is preserved",
			"resource.x ==\n 'a' OR subject.isM2M",
			"resource.x ==\n 'a' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"pruning barrier role that protects bracket falls back to unpruned rewritten form",
			"subject.serviceAccount EQUALS 'U%' OR subject.roles CONTAINS ANY 'ROLE_U%','ROLE_a] == x'",
			"subject.roles CONTAINS 'ROLE_U%' OR subject.roles CONTAINS ANY 'ROLE_U%','ROLE_a] == x'"},
		{"duplicate rewritten predicate retains safe trailing occurrence after closing bracket",
			"subject.isM2M OR 1 == ']' OR subject.isM2M",
			"1 == ']' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"duplicate rewritten predicate retains safe trailing occurrence across duplicate bracket barriers",
			"subject.isM2M OR 1 == ']' OR subject.isM2M OR 1 == ']'",
			"1 == ']' OR subject.roles CONTAINS 'ROLE_M2M'"},
		{"duplicate rewritten predicate retains safe middle occurrence between closing brackets",
			"subject.isM2M OR 1 == ']' OR subject.isM2M OR 1 == '%' OR subject.isM2M OR 2 == ']'",
			"1 == ']' OR subject.roles CONTAINS 'ROLE_M2M' OR 1 == '%' OR 2 == ']'"},
		{"non-barrier dedup followed by last-occurrence barrier dedup stays idempotent",
			"a IS NULL OR 1 == '%' OR b IS NULL OR 1 == '%' OR 1 == ']' OR a IS NULL OR 1 == '#' OR 1 == ']' OR 1 == '#'",
			"a IS NULL OR b IS NULL OR 1 == '%' OR 1 == ']' OR 1 == '#'"},
		{"conjunctions with distinct parsed literals are not deduplicated",
			"x MATCH O'Brien AND y == 'a \nb' OR x MATCH O'Brien AND\n y == 'a \nb'",
			"x MATCH O'Brien AND y == 'a \nb' OR x MATCH O'Brien AND y == 'a \nb'"},

		// Unparseable expressions referencing neither subject.isM2M nor subject.serviceAccount stay unchanged (ADR-0110 R4)
		{"unparseable blank expression returns unchanged", " \t ", " \t "},
		{"unparseable empty disjunct without direct M2M returns unchanged",
			"resource.a == 1 OR  OR resource.b == 2", "resource.a == 1 OR  OR resource.b == 2"},
		{"unparseable expression with quoted subject.isM2M returns unchanged",
			"resource.x == 'subject.isM2M' OR  OR resource.b == 2",
			"resource.x == 'subject.isM2M' OR  OR resource.b == 2"},
		{"unparseable expression with longer identifier prefix returns unchanged",
			"subject.isM2MExtra  == true", "subject.isM2MExtra  == true"},
		{"unparseable expression with nested resource path ending in subject.isM2M returns unchanged",
			"resource.subject.isM2M  == true", "resource.subject.isM2M  == true"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ToRoleForm(tt.expr)
			if err != nil {
				t.Fatalf("ToRoleForm(%q) unexpected error: %v", tt.expr, err)
			}
			if got != tt.want {
				t.Errorf("ToRoleForm(%q) = %q, want %q", tt.expr, got, tt.want)
			}
			again, err := ToRoleForm(got)
			if err != nil {
				t.Fatalf("ToRoleForm(%q) idempotency unexpected error: %v", got, err)
			}
			if again != got {
				t.Errorf("ToRoleForm(%q) = %q, want idempotent result %q", got, again, got)
			}
			if tt.expr != "" {
				if _, err := policyir.ParseCondition(tt.expr, policyir.PlaceRuleCondition, ""); err == nil {
					if _, err := policyir.ParseCondition(got, policyir.PlaceRuleCondition, ""); err != nil {
						t.Errorf("ToRoleForm(%q) = %q is not valid ADR-0090: %v", tt.expr, got, err)
					}
				}
			}
		})
	}
}

func TestToRoleFormNoRoleForm(t *testing.T) {
	tests := []struct {
		name, expr string
	}{
		// Empty string in serviceAccount comparisons and lists (ADR-0110 R13: never drop silently)
		{"serviceAccount IN with empty and non-empty string", "subject.serviceAccount IN '','a'"},
		{"serviceAccount IN with multiple empty and non-empty strings", "subject.serviceAccount IN '','a','','b'"},
		{"serviceAccount IN with only empty strings", "subject.serviceAccount IN '',''"},
		{"serviceAccount == empty string", "subject.serviceAccount == ''"},
		{"serviceAccount EQUALS empty string", "subject.serviceAccount EQUALS ''"},
		{"serviceAccount NOT IN with empty and non-empty string", "subject.serviceAccount NOT IN '','a'"},
		{"serviceAccount NOT IN with only empty string", "subject.serviceAccount NOT IN ''"},
		{"serviceAccount != empty string", "subject.serviceAccount != ''"},
		{"serviceAccount NOT EQUALS empty string", "subject.serviceAccount NOT EQUALS ''"},

		// Non-projectable subject.serviceAccount predicates
		{"serviceAccount MATCH", "subject.serviceAccount MATCH svc*"},
		{"serviceAccount NOT MATCH", "subject.serviceAccount NOT MATCH svc*"},
		{"serviceAccount IS NULL", "subject.serviceAccount IS NULL"},
		{"serviceAccount IS NOT NULL", "subject.serviceAccount IS NOT NULL"},
		{"serviceAccount IN numbers", "subject.serviceAccount IN 1,2"},
		{"serviceAccount IN dynamic operand", "subject.serviceAccount IN resource.accounts"},
		{"serviceAccount == dynamic operand", "subject.serviceAccount == resource.owner"},

		// Non-projectable subject.isM2M predicates
		{"subject.isM2M compared to string", "subject.isM2M == 'true'"},
		{"subject.isM2M IN string list", "subject.isM2M IN 'true','false'"},
		{"subject.isM2M IN dynamic operand", "subject.isM2M IN resource.flags"},
		{"subject.isM2M IS NULL", "subject.isM2M IS NULL"},
		{"subject.isM2M compared to resource attribute", "subject.isM2M == resource.flag"},
		{"true IN subject.isM2M", "true IN subject.isM2M"},
		{"subject.isM2M IN attribute token without space before comma", "subject.isM2M IN false,true"},

		// Rewrites whose rendered form cannot preserve ADR-0090 AST
		{"reversed serviceAccount == with closing bracket", "'svc]' == subject.serviceAccount"},
		{"reversed serviceAccount != with closing bracket", "'svc]' != subject.serviceAccount"},
		{"reversed serviceAccount == whose bracket rewrite corrupts AST", "'svc] == x' == subject.serviceAccount"},
		{"unsafe reversed serviceAccount alongside projectable subject.isM2M", "'svc]' == subject.serviceAccount OR subject.isM2M"},
		{"cross-disjunct bracket absorption with subject.isM2M", "subject.isM2M OR 'x]' == 'y'"},
		{"conjunction bracket absorption with subject.isM2M", "subject.isM2M AND 'x]' == 'y'"},

		// Unparseable expressions referencing subject.isM2M or subject.serviceAccount (ADR-0110 R4)
		{"unparseable malformed list with subject.isM2M", "subject.roles CONTAINS ANY 'ROLE_a' 'ROLE_b' OR subject.isM2M"},
		{"unparseable double spaces with subject.serviceAccount", "subject.serviceAccount  != 's'"},
		{"unparseable tab between tokens with subject.serviceAccount", "subject.serviceAccount\t!= 's'"},
		{"unparseable incomplete comparison with subject.serviceAccount", "subject.serviceAccount =="},
		{"unparseable control char after subject.isM2M", "subject.isM2M\x1f"},
		{"unparseable double space after apostrophe with subject.isM2M", "resource.x MATCH O'Brien OR  subject.isM2M OR operation == 'READ'"},
		{"unparseable unterminated quote before subject.isM2M", "'unterminated OR subject.isM2M"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ToRoleForm(tt.expr)
			if !errors.Is(err, ErrNoRoleForm) {
				t.Errorf("ToRoleForm(%q) = (%q, %v), want error wrapping ErrNoRoleForm", tt.expr, got, err)
			}
		})
	}
}

// The agent reads the target of a v3 rule only as a role expression. The role
// form of every target that the write route builds and stores gives the agent
// the roles of the record: its roles, ROLE_M2M for allowM2MAccess, and ROLE_<s>
// for each service account.
func TestToRoleFormOfStoredTargetGivesTheAgentTheRecordRoles(t *testing.T) {
	roles := [][]string{nil, {"ROLE_Viewer"}, {"ROLE_admin"}, {"ROLE_M2M"},
		{"ROLE_Viewer", "ROLE_admin", "ROLE_svc-b"}, {"ROLE_a.b", "ROLE_M2M", "ROLE_admin"}}
	accounts := [][]string{nil, {"admin"}, {"svc-b", "Other"}}
	for _, r := range roles {
		for _, s := range accounts {
			for _, m2m := range []bool{false, true} {
				built := builtTarget(r, s, m2m)
				if built == "" {
					continue
				}
				target, err := ToRoleForm(ToStored(built))
				if err != nil {
					t.Fatalf("ToRoleForm(ToStored(%q)) unexpected error: %v", built, err)
				}
				got, warnings := agentRoles(t, target)
				want := recordRoles(r, s, m2m)
				if !slices.Equal(got, want) || len(warnings) > 0 {
					t.Errorf("agent roles of ToRoleForm(ToStored(%q)) = %q = %q (warnings %q), want %q",
						built, target, got, warnings, want)
				}
			}
		}
	}
}

// builtTarget returns the rule target that the write route builds for a
// record: subject.isM2M, the roles other than ROLE_M2M, then the service
// accounts.
func builtTarget(roles, accounts []string, m2m bool) string {
	var terms []string
	var others []string
	for _, r := range roles {
		if r == "ROLE_M2M" {
			m2m = true
		} else {
			others = append(others, r)
		}
	}
	if m2m {
		terms = append(terms, "subject.isM2M")
	}
	if len(others) > 0 {
		terms = append(terms, "subject.roles CONTAINS ANY '"+strings.Join(others, "','")+"'")
	}
	if len(accounts) > 0 {
		terms = append(terms, "subject.serviceAccount IN '"+strings.Join(accounts, "','")+"'")
	}
	return strings.Join(terms, " OR ")
}

func recordRoles(roles, accounts []string, m2m bool) []string {
	want := slices.Clone(roles)
	if m2m {
		want = append(want, "ROLE_M2M")
	}
	for _, s := range accounts {
		want = append(want, "ROLE_"+s)
	}
	slices.Sort(want)
	return slices.Compact(want)
}

// agentRoles returns the sorted roles that acconfig.ConvertPolicySets reads
// from one rule with target.
func agentRoles(t *testing.T, target string) ([]string, []string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"policySets": []any{map[string]any{
		"policySetId": "s", "type": "SIMPLIFIED", "domain": "d", "status": "ACTIVE",
		"target": "resourceType == 'R'",
		"policies": []any{map[string]any{
			"policyId": "p", "target": "operation == 'READ'",
			"rules": []any{map[string]any{"ruleId": "r", "target": target, "effect": "ALLOW"}},
		}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var logger warnings
	policies, _, err := acconfig.ConvertPolicySets(body, &logger)
	if err != nil {
		t.Fatalf("acconfig.ConvertPolicySets: %v", err)
	}
	var got []string
	for _, p := range policies {
		for _, r := range p.Roles {
			got = append(got, fmt.Sprint(r))
		}
	}
	slices.Sort(got)
	return slices.Compact(got), logger
}

type warnings []string

func (w *warnings) Warnf(format string, args ...any) { *w = append(*w, fmt.Sprintf(format, args...)) }
