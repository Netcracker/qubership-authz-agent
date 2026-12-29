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

package policyir

import (
	"strings"
	"testing"
)

func TestHasUnquotedNonSpaceWS(t *testing.T) {
	accepted := []struct {
		name string
		cond string
	}{
		{"plain ASCII spaces only", "resource.x == 'ok' AND resource.y == 'yes'"},
		{"quoted tab and NBSP in string", "resource.x == 'a\tb\u00a0c'"},
		{"MATCH O'Brien before quoted NBSP", "resource.x MATCH O'Brien OR resource.y == 'a\u00a0b'"},
		{"MATCH O'Brien before quoted space-tab", "resource.x MATCH O'Brien OR resource.y == 'a \tb'"},
		{"MATCH O'Brien before quoted tab-space", "resource.x MATCH O'Brien OR resource.y == 'a\t b'"},
		{"MATCH O'Brien before quoted leading space-tab", "resource.x MATCH O'Brien OR resource.y == ' \tb'"},
		{"MATCH O'Brien before quoted trailing tab-space", "resource.x MATCH O'Brien OR resource.y == 'a\t '"},
		{"MATCH O'Brien before quoted space-LF", "resource.x MATCH O'Brien OR resource.y == 'a \nb'"},
		{"MATCH O'Brien before quoted space-CR", "resource.x MATCH O'Brien OR resource.y == 'a \rb'"},
		{"MATCH O'Brien before left String with space-tab", "resource.x MATCH O'Brien OR 'a \tb' == resource.y"},
		{"MATCH O'Brien before IN list with space-tab and LF", "resource.x MATCH O'Brien OR resource.y IN 'a \tb', 'c \nd'"},
		{"MATCH O'Brien before Access with space-tab", "resource.x MATCH O'Brien OR subject allowed 'READ \tX' on resource"},
		{"MATCH O'Brien before left Entitled with space-tab", "resource.x MATCH O'Brien OR subject.entitledResources.of('a \tb').as('c \nd', 'e \rf') CONTAINS resource.id"},
		{"MATCH O'Brien before right Entitled with space-tab", "resource.x MATCH O'Brien OR resource.id IN subject.entitledResources.of('a \tb').as('c \nd')"},
		{"MATCH O'Brien before PIPRef FILTERED with space-tab", "resource.x MATCH O'Brien OR resource.y IN subject.owners FILTERED 'READ \tX'"},
		{"MATCH O'Brien before left bracketed JSONPath key with space-tab", "resource.x MATCH O'Brien OR resource['a \tb'] == 'ok'"},
		{"MATCH O'Brien before right bracketed JSONPath key with space-tab", "resource.x MATCH O'Brien OR 'ok' == resource['a \tb']"},
		{"MATCH O'Brien before unary bracketed JSONPath filter with space-tab", "resource.x MATCH O'Brien OR resource[?(@.k == 'a \tb')] IS NOT NULL"},
		{"MATCH O'Brien before permissionScope bracketed key with space-tab", "resource.x MATCH O'Brien OR subject.permissionScope.a['x \ty'] == 'ok'"},
		{"tight JSONPath filter equality with quoted tab", "resource[?(@.k=='a\tb')] == 'ok'"},
		{"MATCH paren-apostrophe before quoted tab", "resource.x MATCH foo('bar OR resource.y == 'a\tb'"},
		{"MATCH wildcard slash-apostrophe before quoted tab", "resource.x MATCH /1/'b OR resource.y == 'a\tb'"},
		{"MATCH unclosed bracket before quoted tab", "resource.x MATCH foo[a OR resource.y == 'a\tb'"},
		{"MATCH nested bracket and apostrophe before quoted NBSP", "resource.x MATCH foo[a [b] 'c] OR resource.y == 'a\u00a0b'"},
		{"MATCH space-bracket and apostrophe before quoted NBSP", "'x' MATCH foo 'bar] OR resource.y == 'a\u00a0b'"},
		{"tight string before MATCH O'Brien and quoted NBSP", "'foo'MATCH O'Brien OR resource.y == 'a\u00a0b'"},
		{"attribute with hyphen and apostrophe before quoted NBSP", "resource.a-'b == 'a\u00a0b'"},
		{"bracketed JSONPath with quoted tab", "resource['a\tb'] == 'ok'"},
		{"tight number comparison with quoted tab", "111='a\tb'"},
		{"tight IN list with quoted tab", "resource.x IN 'a','b\tc'"},
		{"unparseable entitledResources with quoted NBSP and tab", "subject.entitledResources.of('a\u00a0b').as('c\td')"},
		{"space-bracket at index 1 before quoted tab", "a 'b] OR resource.y == 'x\ty'"},
		{"open-bracket at index 1 with quoted tab", "a['b\tc'] == 'ok'"},
		{"non-ASCII non-space outside quotes before quoted tab", "resource.a == \u00e9 OR resource.b == 'x\ty'"},
		{"invalid 0x80 byte outside quotes before quoted tab", "resource.a == \x80 OR resource.b == 'x\ty'"},
		{"MATCH non-ASCII pattern with apostrophe before quoted tab", "resource.a MATCH \u00e9'b OR resource.b == 'x\ty'"},
		{"MATCH 0x80 pattern with apostrophe before quoted tab", "resource.a MATCH \x80'b OR resource.b == 'x\ty'"},
		{"MATCH single-quoted pattern with tab", "resource.a MATCH 'a\tb'"},
		{"empty quoted string before quoted tab", "resource.a == '' OR resource.b == 'x\ty'"},
		{"entitledResources empty of string before quoted tab", "subject.entitledResources.of('').as('x\ty')"},
		{"entitledResources prefix at EOF after quoted tab", "resource.a == 'x\ty' AND subject.entitledResources.of("},
		{"entitledResources unclosed quote containing tab", "subject.entitledResources.of('a\tb"},
		{"bracketed empty quoted string before quoted tab", "resource[''=='x\ty'] == 'ok'"},
		{"non-MATCH attribute with space-bracket apostrophe before quoted tab", "resource.a b'c] OR resource.d == 'x\ty'"},
		{"non-MATCH attribute with nested bracket apostrophe before quoted tab", "resource.a[b[c'd] OR resource.e == 'x\ty'"},
		{"non-MATCH attribute with unmatched closing bracket and apostrophe before quoted tab", "resource.a]b'c OR resource.d == 'x\ty'"},
		{"non-MATCH attribute with non-ASCII inside brackets before quoted tab", "resource[\u00e9] == 'x\ty'"},
		{"non-MATCH attribute with 0x80 inside brackets before quoted tab", "resource[\x80] == 'x\ty'"},
		{"non-ASCII non-space before parenthesized quoted tab", "resource.a == \u00e9 ('a\tb')"},
		{"MATCH non-ASCII clears afterMatch before parenthesized quoted tab", "resource.a MATCH \u00e9 ('a\tb')"},
		{"MATCH ASCII-then-non-ASCII apostrophe pattern before quoted tab", "resource.a MATCH a\u00e9'b OR resource.b == 'x\ty'"},
		{"MATCH pattern at EOF after quoted tab", "resource.a == 'x\ty' OR resource.b MATCH O'Brien"},
		{"MATCH non-ASCII pattern at EOF after quoted tab", "resource.a == 'x\ty' OR resource.b MATCH \u00e9"},
		{"non-MATCH attribute space-bracket followed by paren-apostrophe", "resource.a b]('c OR resource.d == 'x\ty'"},
		{"non-MATCH attribute bracket followed by paren-apostrophe", "resource.a[b]('c OR resource.d == 'x\ty'"},
		{"non-MATCH attribute nested bracket followed by paren-apostrophe", "resource.a[b[c]('d OR resource.e == 'x\ty'"},
		{"non-MATCH attribute closing bracket followed by paren-apostrophe", "resource.a]('b OR resource.d == 'x\ty'"},
		{"single-char attribute does not absorb closing bracket before paren-quote", "a]('b\tc')"},
		{"space-bracket does not absorb open bracket before paren-quote", "resource.a [b]('c\td')"},
		{"MATCH space-bracket does not absorb open bracket before paren-quote", "resource.a MATCH foo [b]('c\td')"},
		{"MATCH bracket followed by paren-apostrophe", "resource.a MATCH foo[b]('c OR resource.d == 'x\ty'"},
		{"MATCH space-bracket followed by paren-apostrophe", "resource.a MATCH foo b]('c OR resource.d == 'x\ty'"},
		{"MATCH unclosed bracket before quoted JSONPath filter tab", "resource.x MATCH foo[a OR resource[?(@.k=='x\ty')] == 'ok'"},
		{"MATCH wildcard unclosed bracket before quoted JSONPath filter tab", "resource.x MATCH /1/['b OR resource[?(@.k=='x\ty')] == 'ok'"},
		{"JSONPath filter tight && before quoted tab", "resource.x MATCH O'Brien OR resource[?(@.a==1&&'b \tc' == @.b)] IS NOT NULL"},
		{"JSONPath filter tight && equality with quoted tab", "resource[?(@.a==1&&'b\tc'==@.b)] == 'ok'"},
		{"JSONPath filter tight || equality with quoted tab", "resource[?(@.a==1||'b\tc'==@.b)] == 'ok'"},
	}
	for _, tc := range accepted {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			if HasUnquotedNonSpaceWS(tc.cond) {
				t.Errorf("HasUnquotedNonSpaceWS(%q) = true, want false", tc.cond)
			}
		})
	}

	refused := []struct {
		name string
		cond string
	}{
		{"tab outside quotes", "resource.x ==\t'v'"},
		{"tab inside multi-word operator", "resource.x GREATER \tTHAN 5 OR resource.a == 'y'"},
		{"tab after MATCH apostrophe pattern with paren", "resource.x MATCH a'b('c \tOR resource.y == 'ok'"},
		{"tab after MATCH paren-apostrophe pattern", "resource.x MATCH foo('bar \tOR resource.y == 'ok'"},
		{"tab after double-space MATCH paren-apostrophe pattern", "resource.x MATCH  foo('bar \tOR resource.y == 'ok'"},
		{"tab after MATCH bracketed OR paren-apostrophe pattern", "resource.x MATCH foo[a OR ('b] \tOR resource.y == 'ok'"},
		{"tab after NOT MATCH paren-apostrophe pattern", "resource.x NOT MATCH foo('bar \tOR resource.y == 'ok'"},
		{"tab after non-MATCH paren-apostrophe attribute", "resource.foo('bar \tOR resource.y == 'ok'"},
		{"tab after non-MATCH comma-apostrophe attribute", "resource.foo,'bar \tOR resource.y == 'ok'"},
		{"tab after non-MATCH dot-of-paren-apostrophe attribute", "resource.foo.of('bar \tOR resource.y == 'ok'"},
		{"tab after tight string MATCH space-bracket pattern", "'foo'MATCH foo 'bar] \tOR resource.y == 'ok'"},
		{"tab after wildcard slash MATCH pattern with apostrophe", "resource.x MATCH /1/'b \tOR resource.y == 'ok'"},
		{"tab after wildcard slash-bracket MATCH pattern with apostrophe", "resource.x MATCH /1/['b \tOR resource.y == 'ok'"},
		{"tab after wildcard star MATCH pattern with apostrophe", "resource.x MATCH *'b \tOR resource.y == 'ok'"},
		{"tab after non-MATCH slash-apostrophe token", "resource.x == /1/'b \tOR resource.y == 'ok'"},
		{"tab after bracketed hyphen-apostrophe before equality", "resource.x MATCH O'Brien OR resource[a-'b] \t== resource['d']"},
		{"tab inside bracketed hyphen-apostrophe", "resource.x MATCH O'Brien OR 'ok' == resource[a-'b \tc]"},
		{"tab outside quotes inside bracketed JSONPath filter", "resource[?(@.k \t== 'a')] IS NOT NULL"},
		{"tab after bracketed JSONPath key before operator", "resource['a \tb'] \t== 'ok'"},
		{"tab after MATCH nested bracket pattern", "resource.x MATCH foo[a'b [c] 'd] \tOR resource.y == 'ok'"},
		{"tab inside bracketed MATCH pattern with apostrophe and nested bracket", "resource.x MATCH foo[a'b \t[c] 'd]"},
		{"tab after MATCH space-bracket pattern", "'x' MATCH foo'a 'bar] \tOR resource.y == 'ok'"},
		{"tab directly after MATCH O'Brien pattern", "resource.x MATCH O'Brien\tOR resource.y == 'ok'"},
		{"tab beside space after MATCH O'Brien in gap", "resource.x MATCH O'Brien \tOR resource.y == 'a \tb'"},
		{"tab beside space before operator after left string", "'a \tb' \tMATCH O'Brien"},
		{"tab beside space between operator and string", "resource.x == \t 'a'"},
		{"tab inside unquoted bracketed MATCH pattern", "resource.x MATCH foo[a \tb]"},
		{"tab between IN list elements", "resource.x IN 'a', \t'b'"},
		{"tab between entitledResources as arguments", "subject.entitledResources.of('a').as('b', \t'c') CONTAINS resource.id"},
		{"tab before FILTERED keyword", "resource.x IN subject.owners \tFILTERED 'READ\tX'"},
		{"tab outside quotes in subject allowed", "subject allowed \t'READ' on resource"},
		{"NBSP wrapping condition", "\u00a0resource.a == 'y'\u00a0"},
		{"line separator wrapping condition", "\u2028resource.a == 'y'\u2028"},
		{"non-ASCII non-space resets afterMatch before tab", "resource.a MATCH \u00e9 'a' \tOR resource.b == 'ok'"},
		{"non-ASCII non-space before unquoted tab", "resource.a == \u00e9\tOR resource.b == 'ok'"},
		{"MATCH double-quoted string with tab", "resource.a MATCH \"a\tb\""},
		{"MATCH pattern followed by NBSP", "resource.a MATCH foo\u00a0OR resource.b == 'ok'"},
		{"MATCH pattern followed by non-ASCII space after non-ASCII char", "resource.a MATCH \u00e9\u00a0OR resource.b == 'ok'"},
		{"entitledResources non-quote argument followed by tab", "subject.entitledResources.of(foo'bar)\tOR resource.b == 'ok'"},
		{"non-MATCH attribute space-bracket followed by tab", "resource.a b'c] \tOR resource.d == 'ok'"},
		{"non-MATCH attribute nested bracket followed by tab", "resource.a[b[c'd] \tOR resource.e == 'ok'"},
		{"non-MATCH attribute unmatched closing bracket followed by tab", "resource.a]b'c \tOR resource.d == 'ok'"},
		{"non-MATCH empty brackets followed by tab", "resource[] \t== 'ok'"},
		{"non-ASCII space inside brackets", "resource[a\u00a0b] == 'ok'"},
		{"space-bracket with open bracket cannot swallow tab", "resource.a [b] \tOR resource.d == 'ok'"},
		{"MATCH space-bracket with open bracket cannot swallow tab", "resource.a MATCH foo [b] \tOR resource.d == 'ok'"},
		{"empty quoted string followed by unquoted tab", "resource.a == '' \tOR resource.b == 'ok'"},
		{"entitledResources empty of string followed by unquoted tab", "subject.entitledResources.of('').as('a') \tOR resource.b == 'ok'"},
		{"MATCH bracketed quoted tab is unquoted in MATCH pattern", "resource.x MATCH foo['a\tb']"},
		{"bracketed empty string followed by unquoted tab", "resource['' \t'a'] == 'ok'"},
		{"bracketed unclosed quote after open bracket does not cross ] to swallow tab", "resource.x MATCH O'Brien OR resource['a] \t== resource['d']"},
		{"bracketed unclosed quote after paren does not cross ] to swallow tab", "resource.x MATCH O'Brien OR resource[a('b] \t== resource['d']"},
		{"bracketed unclosed quote after space does not cross ] to swallow tab", "resource.x MATCH O'Brien OR resource[a 'b] \t== resource['d']"},
		{"unparseable bracketed unclosed quote before unquoted tab and string", "resource['a] \t== 'ok'"},
		{"unclosed quote with tab inside brackets", "resource['unclosed \tb] == 1"},
		{"unclosed quote with tab inside and outside brackets", "resource['unclosed \tb] \t== 1"},
		{"unclosed quote and unclosed bracket with tab to EOF", "resource['unclosed \tb"},
		{"bracketed non-opener apostrophe does not swallow tab before later apostrophe", "resource[a-'b \tc'd] == 'ok'"},
	}
	for _, tc := range refused {
		t.Run("refuses_"+tc.name, func(t *testing.T) {
			if !HasUnquotedNonSpaceWS(tc.cond) {
				t.Errorf("HasUnquotedNonSpaceWS(%q) = false, want true", tc.cond)
			}
		})
	}

	// Linear-time stress check: repeated spaces and unclosed '[' must finish instantly without quadratic blowup.
	t.Run("linear time on repeated spaces and unclosed brackets", func(t *testing.T) {
		longSpaces := strings.Repeat("a ", 50000) + "resource.x == 'a\tb'"
		if HasUnquotedNonSpaceWS(longSpaces) {
			t.Errorf("HasUnquotedNonSpaceWS(longSpaces) = true, want false")
		}
		longBrackets := strings.Repeat("a[", 50000) + "resource.x == 'a\tb'"
		if HasUnquotedNonSpaceWS(longBrackets) {
			t.Errorf("HasUnquotedNonSpaceWS(longBrackets) = true, want false")
		}
		if !HasUnquotedNonSpaceWS(longBrackets + "\t") {
			t.Errorf("HasUnquotedNonSpaceWS(longBrackets+tab) = false, want true")
		}
	})
}
