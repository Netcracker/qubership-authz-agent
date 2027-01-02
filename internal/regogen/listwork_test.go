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

package regogen

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"authz-agent/internal/regobuiltins"
)

// workOfLists returns the steps and the bytes that countListWork counts while
// the items of one bulk request, each a resource, are decided under condition
// in an iterate over the passes, each the list of a domain, for a subject whose
// id is subject.
func workOfLists(t *testing.T, condition, subject string, passes, resources []string) (steps, bytes int64) {
	t.Helper()
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", condition), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate(%s): %v", condition, err)
	}
	b, err := NewBulk(m, Request{Scope: scopeOf(t, passes...), Values: map[string]Resolved{keySubjID: resolved(t, "VALUE", subject)}})
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	pq, ctx := allowQuery(t, m), regobuiltins.WithCalls(context.Background())
	listSteps.Store(0)
	listBytes.Store(0)
	for _, r := range resources {
		evalBulkItem(t, pq, b, ctx, `{"operation": "read", "type": "doc", "resource": `+r+`}`)
	}
	return listSteps.Load(), listBytes.Load()
}

func stringsOf(texts []string) string { return `["` + strings.Join(texts, `","`) + `"]` }

func TestTheWorkOfComparingListsGrowsNoFasterThanTheBytesOfTheRequest(t *testing.T) {
	// spellings are n texts of the number 1 with zeros before it and after its
	// point
	spellings := func(n, after int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = strings.Repeat("0", i) + "1." + strings.Repeat("0", after+1)
		}
		return out
	}
	// casing is a list of one text: the prefix and six letters whose case
	// spells i
	casing := func(prefix, i int) string {
		b := []byte("aaaaaa")
		for bit := range b {
			if i>>bit&1 == 1 {
				b[bit] = 'A'
			}
		}
		return fmt.Sprintf(`["%04d%s"]`, prefix, b)
	}
	longText := func(short int) func(n int) (string, []string) {
		return func(n int) (string, []string) {
			var passes []string
			for i := range n {
				passes = append(passes, stringsOf(append(spellings(15, 3), strings.Repeat("0", i)+"1."+strings.Repeat("0", 64-i))))
			}
			return stringsOf(append(spellings(short, 0), strings.Repeat("0", 1000*n)+"1")), passes
		}
	}
	// reversed is a list of 15 casings per prefix and a pass of the same
	// elements in the opposite order
	reversed := func(element func(list string) string) func(n int) (string, []string) {
		return func(n int) (string, []string) {
			var left, right []string
			for i := range 15 * n {
				left = append(left, element(casing(i/15, i%15)))
				right = append(right, element(casing(n-1-i/15, 14-i%15)))
			}
			return `[` + strings.Join(left, ",") + `]`, []string{`[` + strings.Join(right, ",") + `]`}
		}
	}
	itsText := func(list string) string { return strings.Trim(list, "[]") }
	casings := func(perPrefix func(n int) int) func(n int) (string, []string) {
		return func(n int) (string, []string) {
			var left, right, out []string
			for p := range n {
				for i := range perPrefix(n) {
					left = append(left, casing(p, i))
				}
				right = append(right, casing(p, 0), fmt.Sprintf(`"[%04daaaaaa]"`, p))
			}
			for i := range n {
				out = append(out, fmt.Sprintf(`[%s,"pass%d"]`, strings.Join(right, ","), i))
			}
			return `[` + strings.Join(append(left, `"missing"`), ",") + `]`, out
		}
	}
	itself := func(n int) int { return n }
	fifteen := func(int) int { return 15 }
	const subset, anyOf = "resource.a IS SUBSET subject.permissionScope.domain", "resource.a CONTAINS ANY subject.permissionScope.domain"
	const equal = "subject.id == resource.a"
	for _, tc := range []struct {
		name, condition string
		// of returns resource.a and the passes of size n, the first of which
		// is subject.id too
		of           func(n int) (string, []string)
		small, large int
	}{
		{"15 casings of a list per prefix", subset, casings(fifteen), 15, 60},
		{"as many casings of a list as prefixes", anyOf, casings(itself), 16, 64},
		{"two lists of the same casings under IS SUBSET", subset, reversed(asItIs), 75, 300},
		{"two lists of the same casings under CONTAINS ANY", anyOf, reversed(asItIs), 75, 300},
		{"two lists of the same casings of a text under ==", equal, reversed(itsText), 75, 300},
		{"a long spelling after 14 under IS SUBSET", subset, longText(14), 16, 64},
		{"a long spelling after 16 under CONTAINS ANY", anyOf, longText(16), 16, 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			perByte := func(n int) (steps, bytes float64) {
				left, passes := tc.of(n)
				s, b := workOfLists(t, tc.condition, passes[0], passes, []string{`{"a":` + left + `}`})
				if s == 0 {
					t.Fatalf("%s at n=%d compares no list", tc.condition, n)
				}
				size := float64(len(left) + len(strings.Join(passes, "")))
				return float64(s) / size, float64(b) / size
			}
			s1, b1 := perByte(tc.small)
			s2, b2 := perByte(tc.large)
			if s2 > 1.5*s1 {
				t.Errorf("steps per byte of the request at n=%d = %.2f, want at most 1.5 times the %.2f at n=%d", tc.large, s2, s1, tc.small)
			}
			if b2 > 1.5*b1 {
				t.Errorf("bytes read per byte of the request at n=%d = %.2f, want at most 1.5 times the %.2f at n=%d", tc.large, b2, b1, tc.small)
			}
		})
	}
}

func TestTheWorkOfComparingAListWithTheShortOnesOfTheItemsGrowsWithTheRequest(t *testing.T) {
	const element = `"s%d"`
	// perByte is the steps per byte of n items of one element and a list of
	// 20n that the items share
	perByte := func(t *testing.T, condition string, n int) float64 {
		var shared, resources []string
		for i := range 20 * n {
			shared = append(shared, fmt.Sprintf(element, i))
		}
		for i := range n {
			resources = append(resources, fmt.Sprintf(`{"a": [`+element+`]}`, 20*n+i))
		}
		list := "[" + strings.Join(shared, ",") + "]"
		steps, _ := workOfLists(t, condition, list, []string{`["p"]`}, resources)
		return float64(steps) / float64(len(list)+len(strings.Join(resources, "")))
	}
	for _, condition := range []string{"resource.a IS SUBSET subject.id", "subject.id IS SUBSET resource.a",
		"resource.a CONTAINS ANY subject.id", "subject.id CONTAINS ANY resource.a"} {
		t.Run(condition, func(t *testing.T) {
			small, large := perByte(t, condition, 10), perByte(t, condition, 40)
			if small == 0 || large > 1.5*small {
				t.Errorf("steps per byte of the request with 40 items = %.2f, want at most 1.5 times the %.2f with 10", large, small)
			}
		})
	}
}

func TestACrowdedAnswerThatItemsShareIsComparedWithNoneOfThem(t *testing.T) {
	const items = 50
	for _, condition := range []string{"subject.g IS SUBSET resource.a", "subject.g IS NOT SUBSET resource.a", "subject.g IS SUBSET subject.h"} {
		t.Run(condition, func(t *testing.T) {
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", condition,
				`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes": {"k": "${resource.k}"}},
				{"name": "subject.h", "pipType": "GENERAL", "url": "http://h", "requestAttributes": {"id": "${resource.id}"}}`),
				table(t), agentOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			pq := allowQuery(t, m)
			steps := func(spellings int) int64 {
				answers := &hostAnswers{answers: map[string]fixedAnswer{"g": {http.StatusOK, crowdedOf(spellings, asItIs)},
					"h": {http.StatusOK, `[0]`}}, hits: map[string]int{}}
				h := &regobuiltins.HTTP{Transport: answers, Token: own}
				b, err := NewBulk(m, Request{Values: ofUser(nil)})
				if err != nil {
					t.Fatalf("NewBulk: %v", err)
				}
				ctx := h.Context(regobuiltins.WithCalls(context.Background()))
				listSteps.Store(0)
				for i := range items {
					evalBulkItem(t, pq, b, ctx, fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"id": "%d", "k": "same", "a": [0]}}`, i))
				}
				if got := answers.hits["g"]; got != 1 {
					t.Errorf("calls of subject.g for %d items that send the same = %d, want 1", items, got)
				}
				return listSteps.Load()
			}
			if got := steps(maxLookup - 1); got == 0 {
				t.Errorf("steps of comparing %d spellings of one number with %d items = 0, want some", maxLookup-1, items)
			}
			if got := steps(1200); got != 0 {
				t.Errorf("steps of comparing 1200 spellings of one number with %d items = %d, want 0", items, got)
			}
		})
	}
}

func TestTheItemsOfABulkRequestReadALongTextOfTheListTheyShareOnce(t *testing.T) {
	const long = 8192
	exponents := func(from, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("0e%d", from+i)
		}
		return out
	}
	shared := stringsOf(append(exponents(0, 14), strings.Repeat("0", long)))
	for _, condition := range []string{"subject.id IS SUBSET resource.a", "subject.id CONTAINS ANY resource.a",
		"subject.id == resource.a", "resource.a IS SUBSET subject.id"} {
		t.Run(condition, func(t *testing.T) {
			var resources []string
			for i := range 50 {
				resources = append(resources, `{"a": `+stringsOf(append(exponents(0, 13), fmt.Sprintf("0e%d", 50+i)))+`}`)
			}
			if _, got := workOfLists(t, condition, shared, []string{`["p"]`}, resources); got < long || got > 8*long {
				t.Errorf("bytes that 50 items read = %d, want %d to %d, 1 to 8 times the longest text", got, long, 8*long)
			}
		})
	}
}

func TestTheCostOfAListIsNoLessThanItsHeap(t *testing.T) {
	list := func(n int, f func(i int) string) string {
		var elems []string
		for i := range n {
			elems = append(elems, f(i))
		}
		return "[" + strings.Join(elems, ",") + "]"
	}
	type row struct {
		name string
		f    func(i int) string
	}
	long := strings.Repeat("A", 3000)
	short := []row{
		{"short strings", func(i int) string { return fmt.Sprintf(`"s%d"`, i) }},
		{"long strings in upper case", func(i int) string { return fmt.Sprintf(`"%s%d"`, strings.Repeat("A", 200), i) }},
		{"long strings in lower case", func(i int) string { return fmt.Sprintf(`"%s%d"`, strings.Repeat("a", 200), i) }},
		{"strings whose folding is longer than they are", func(i int) string { return fmt.Sprintf(`"%s%d"`, strings.Repeat("Ⱥ", 60), i) }},
		{"strings that hold a number", func(i int) string { return fmt.Sprintf(`"%d"`, i) }},
		{"strings that hold a number of 40 digits", func(i int) string { return fmt.Sprintf(`"%s%d"`, strings.Repeat("9", 40), i) }},
		{"strings that begin as a list", func(i int) string { return fmt.Sprintf(`"[%d"`, i) }},
		{"strings that begin as an object", func(i int) string { return fmt.Sprintf(`"{%d"`, i) }},
		{"booleans", func(i int) string { return fmt.Sprint(i%2 == 0) }},
		{"nulls", func(int) string { return "null" }},
		{"spellings of one number", func(i int) string { return fmt.Sprintf(`"%s7"`, strings.Repeat("0", i%1000)) }},
		{"integers", func(i int) string { return fmt.Sprintf(`%d`, i) }},
		{"decimals with an exponent", func(i int) string { return fmt.Sprintf(`%d.5e3`, i) }},
		{"strings that hold a power of ten", func(i int) string { return fmt.Sprintf(`"1e%d"`, i) }},
		{"lists of one string", func(i int) string { return fmt.Sprintf(`["s%d"]`, i) }},
		{"lists of one number", func(i int) string { return fmt.Sprintf(`[%d]`, i) }},
		{"lists of ten strings", func(i int) string { return fmt.Sprintf(`["s%d"%s]`, i, strings.Repeat(`,"b"`, 9)) }},
		{"lists 20 levels deep", func(i int) string { return strings.Repeat("[", 20) + fmt.Sprint(i) + strings.Repeat("]", 20) }},
		{"objects of one number", func(i int) string { return fmt.Sprintf(`{"k":%d}`, i) }},
		{"objects of one key", func(i int) string { return fmt.Sprintf(`{"k":"s%d"}`, i) }},
		{"objects of control characters", func(i int) string {
			return fmt.Sprintf(`{"\u0001\u0002\u0003":"\u0001\u0001\u0001\u0001\u0001\u0001%d"}`, i)
		}},
		{"lists of a string of DEL characters", func(i int) string { return fmt.Sprintf(`["%s%d"]`, strings.Repeat("\x7f", 100), i) }},
		{"lists of a string of U+0080 characters", func(i int) string { return fmt.Sprintf(`["%s%d"]`, strings.Repeat("\u0080", 50), i) }},
		{"lists of a string of quotes", func(i int) string { return fmt.Sprintf(`["%s%d"]`, strings.Repeat(`\"`, 100), i) }},
		{"lists of a string of line separators", func(i int) string { return fmt.Sprintf(`["%s%d"]`, strings.Repeat("\u2028", 33), i) }},
		{"lists of a string of private use characters", func(i int) string { return fmt.Sprintf(`["%s%d"]`, strings.Repeat("\U000F0000", 25), i) }},
		{"objects of a key of DEL characters", func(i int) string { return fmt.Sprintf(`{"%s%d":0}`, strings.Repeat("\x7f", 100), i) }},
		{"lists of powers of ten", func(i int) string { return fmt.Sprintf(`[%d%s]`, i, strings.Repeat(",1e19", 50)) }},
		{"objects of one empty object", func(i int) string { return fmt.Sprintf(`{"%d":{}}`, i) }},
	}
	few := []row{
		{"strings of 3000 letters", func(i int) string { return fmt.Sprintf(`"%s%d"`, long, i) }},
		{"strings that hold a number of 3000 digits", func(i int) string { return fmt.Sprintf(`"%s%d"`, strings.Repeat("9", 3000), i) }},
		{"strings of 3000 letters that begin as a list", func(i int) string { return fmt.Sprintf(`"[%s%d"`, long, i) }},
		{"strings of 3000 letters that begin as an object", func(i int) string { return fmt.Sprintf(`"{%s%d"`, long, i) }},
		{"numbers of 3000 digits", func(i int) string { return fmt.Sprintf(`%s%d`, strings.Repeat("9", 3000), i) }},
		{"lists of a string of 3000 letters", func(i int) string { return fmt.Sprintf(`["%s%d"]`, long, i) }},
		{"objects of a string of 3000 letters", func(i int) string { return fmt.Sprintf(`{"k":"%s%d"}`, long, i) }},
	}
	check := func(n int, c row) {
		text := []byte(list(n, c.f))
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m0)
		l := newList(resolved(t, "VALUE", string(text)).Value)
		tb := &lists{}
		l.index(tb)
		l.exact(tb)
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m1)
		heap, est := int(m1.HeapAlloc-m0.HeapAlloc), l.cost()
		runtime.KeepAlive(l)
		runtime.KeepAlive(tb)
		if est < heap {
			t.Errorf("cost() of a list of %d %s = %d, want at least the %d bytes the list and its indexes hold", n, c.name, est, heap)
		}
	}
	for _, c := range short {
		// a map keeps the most heap for a key just after it has grown, near
		// 2700 and 7800 elements
		for _, n := range []int{2700, 7800, 10000} {
			check(n, c)
		}
	}
	for _, c := range few {
		check(8, c)
	}
}
