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

package costcheck

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// meters are the calls that read the memory, the allocations, or the time
// the whole process spends, by import path and function name. The check also
// reports time.Now().Sub, the written-out form of time.Since. It reads syntax
// without types, so the Sub of a time.Now value stored in a variable is not
// reported.
var meters = map[string][]string{
	"runtime":               {"ReadMemStats"},
	"runtime/metrics":       {"Read"},
	"syscall":               {"Getrusage"},
	"golang.org/x/sys/unix": {"Getrusage"},
	"testing":               {"AllocsPerRun", "Benchmark"},
	"time":                  {"Since", "Until"},
}

// untaggedCostTests is the list of exceptions: one line per function of a
// test file of the root module that reads a meter and builds without the
// complexity tag, as "<path> <function> <why>", where why says what the
// function bounds, for a violation not yet moved, or why it reads the clock,
// for a test that reads it for a deadline.
const untaggedCostTests = "testdata/untagged-cost-tests.txt"

// A test of the root module that reads the memory or the time of the process
// measures how a cost grows, and AGENTS.md has such a test build only under
// //go:build unix && complexity, so that go test ./... leaves it out. The
// check reads every _test.go file of the root module and reports each
// function, other than a benchmark, that calls one of [meters] in a file
// that builds without either tag. To fix a failure, move the function into a
// file with that build line. A function on the list in [untaggedCostTests] is
// a known violation, or a test that reads the clock for a deadline rather
// than to measure a cost; its line goes once the function no longer reads a
// meter outside the complexity build.
func TestCostMeasuringTestsBuildOnlyUnderComplexity(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("the root module is not at %s: %v", root, err)
	}
	var found []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (name == "testdata" || strings.HasPrefix(name, ".") || exists(filepath.Join(path, "go.mod"))) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		funcs, err := metering(path, nil)
		if err != nil {
			return err
		}
		for _, f := range funcs {
			found = append(found, filepath.ToSlash(rel)+" "+f)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(untaggedCostTests)
	if err != nil {
		t.Fatal(err)
	}
	known, err := parseKnown(string(text))
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range compare(found, known) {
		t.Error(msg)
	}
}

// compare returns a message for each function of found that is not in known
// and for each line of known whose function is not in found.
func compare(found []string, known map[string]string) []string {
	var msgs []string
	for _, f := range found {
		if _, ok := known[f]; !ok {
			msgs = append(msgs, fmt.Sprintf("%s reads the memory or the time of the process in a file that builds without "+
				"//go:build unix && complexity; move it into such a file, or, where it reads the clock for a deadline "+
				"rather than to measure a cost, add it to %s with the reason", f, untaggedCostTests))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(known)) {
		if !slices.Contains(found, k) {
			msgs = append(msgs, fmt.Sprintf("%s no longer reads a meter outside the complexity build: delete its line from %s (%s)",
				k, untaggedCostTests, known[k]))
		}
	}
	return msgs
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// metering returns the functions of the test file at path, other than
// benchmarks, that call one of [meters], or none where the file builds only
// under the unix and complexity tags. src is the text of the file, or nil to
// read it from path.
func metering(path string, src any) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	if buildsOnlyUnderComplexity(file) {
		return nil, nil
	}
	local := map[string]string{} // local name of an import -> import path
	for _, im := range file.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if _, ok := meters[p]; !ok {
			continue
		}
		name := p[strings.LastIndexByte(p, '/')+1:]
		if im.Name != nil {
			name = im.Name.Name
		}
		local[name] = p
	}
	var funcs []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || strings.HasPrefix(fn.Name.Name, "Benchmark") {
			continue
		}
		reads := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return !reads
			}
			if x, ok := sel.X.(*ast.Ident); ok && slices.Contains(meters[local[x.Name]], sel.Sel.Name) {
				reads = true
			}
			// time.Now().Sub(start) is time.Since(start) written out
			if call, ok := sel.X.(*ast.CallExpr); ok && sel.Sel.Name == "Sub" {
				if now, ok := call.Fun.(*ast.SelectorExpr); ok && now.Sel.Name == "Now" {
					if x, ok := now.X.(*ast.Ident); ok && local[x.Name] == "time" {
						reads = true
					}
				}
			}
			return !reads
		})
		if reads {
			funcs = append(funcs, fn.Name.Name)
		}
	}
	return funcs, nil
}

// buildsOnlyUnderComplexity reports whether the //go:build line of file
// requires both the unix and the complexity tags.
func buildsOnlyUnderComplexity(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() >= file.Package {
			break
		}
		for _, c := range group.List {
			if !constraint.IsGoBuild(c.Text) {
				continue
			}
			expr, err := constraint.Parse(c.Text)
			if err != nil {
				return false
			}
			without := func(tag string) bool {
				return !expr.Eval(func(t string) bool { return t != tag })
			}
			return without("complexity") && without("unix")
		}
	}
	return false
}

// parseKnown returns the lines of text, in the form of [untaggedCostTests],
// by "<path> <function>", each with its why. It skips blank lines and lines
// that start with #, and returns an error for a line with fewer than three
// fields.
func parseKnown(text string) (map[string]string, error) {
	known := map[string]string{}
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, " ", 3)
		if len(fields) < 3 {
			return nil, fmt.Errorf("%s: %q is not <path> <function> <why>", untaggedCostTests, line)
		}
		known[fields[0]+" "+fields[1]] = fields[2]
	}
	return known, nil
}

func TestMeteringReportsTheFunctionsThatReadAMeterOutsideTheComplexityBuild(t *testing.T) {
	const body = `
import (
	"runtime"
	"testing"
	clock "time"
)

func TestTime(t *testing.T) { _ = clock.Since(clock.Now()) }

func helper() { var m runtime.MemStats; runtime.ReadMemStats(&m) }

func TestAllocs(t *testing.T) { _ = testing.AllocsPerRun(1, func() {}) }

func TestClockOnly(t *testing.T) { _ = clock.Now() }

func TestNowSub(t *testing.T) { start := clock.Now(); _ = clock.Now().Sub(start) }

func BenchmarkTime(b *testing.B) { _ = clock.Since(clock.Now()) }
`
	all := []string{"TestTime", "helper", "TestAllocs", "TestNowSub"}
	for _, tc := range []struct {
		name, header string
		want         []string
	}{
		{"no build line", "", all},
		{"unix only", "//go:build unix\n\n", all},
		{"complexity without unix", "//go:build complexity\n\n", all},
		{"unix or complexity", "//go:build unix || complexity\n\n", all},
		{"unix and complexity", "//go:build unix && complexity\n\n", nil},
		{"linux and complexity", "//go:build linux && complexity\n\n", all},
		{"complexity and unix and integration", "//go:build complexity && unix && integration\n\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := metering("x_test.go", tc.header+"package x\n"+body)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("metering(a file with %q) = %q, want %q", tc.header, got, tc.want)
			}
		})
	}
}

func TestCompareReportsAnUnlistedMeterAndAStaleLine(t *testing.T) {
	known := map[string]string{"a_test.go TestListed": "bounds x", "a_test.go TestMoved": "bounds y"}
	msgs := compare([]string{"a_test.go TestListed", "a_test.go TestNew"}, known)
	if len(msgs) != 2 || !strings.HasPrefix(msgs[0], "a_test.go TestNew reads the memory or the time") ||
		!strings.HasPrefix(msgs[1], "a_test.go TestMoved no longer reads a meter") {
		t.Errorf("compare = %q, want one message for TestNew, which is not listed, and one for TestMoved, which no longer reads a meter", msgs)
	}
}

func TestParseKnownReadsThreeFieldsAndRefusesFewer(t *testing.T) {
	known, err := parseKnown("# header\n\na_test.go TestX bounds the bytes of x\n")
	if err != nil || len(known) != 1 || known["a_test.go TestX"] != "bounds the bytes of x" {
		t.Errorf("parseKnown = %q, %v; want TestX with its why", known, err)
	}
	if _, err := parseKnown("a_test.go TestX\n"); err == nil {
		t.Errorf("parseKnown of a line without a why: no error")
	}
}
