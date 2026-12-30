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

package authzagent

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// limitsDoc is the page whose Limits section lists every limit, and
// limitsMarker the sentence in the doc comment of each constant it lists.
const (
	limitsDoc    = "components/authz-agent/README.md"
	limitsMarker = "The Limits section of components/authz-agent/README.md lists this limit."
)

// limitRow is a constant a row of a Limits table names, as an import path
// relative to the module and the constant's name, and the value the row
// states for it.
type limitRow struct {
	constant string
	value    string
}

// limitRows reads the tables of the Limits section of [limitsDoc]. A row
// that names several constants, separated by commas, states their values
// in the same order, separated by semicolons.
func limitRows(t *testing.T) []limitRow {
	t.Helper()
	raw, err := os.ReadFile(limitsDoc)
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(raw), "\n## Limits\n")
	if !ok {
		t.Fatalf("%s has no section ## Limits", limitsDoc)
	}
	section, _, _ = strings.Cut(section, "\n## ")
	// the tables of the section come before its subsections
	section, _, _ = strings.Cut(section, "\n### ")
	var header []string
	var rows []limitRow
	tables := 0
	for line := range strings.SplitSeq(section, "\n") {
		if !strings.HasPrefix(line, "|") {
			header = nil
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		switch {
		case header == nil:
			header = cells
			tables++
			if !slices.Contains(header, "Constant") || !slices.Contains(header, "Value") {
				t.Fatalf("%s: the Limits table has no Value or Constant column: %q", limitsDoc, header)
			}
		case strings.HasPrefix(cells[0], "---"):
		default:
			if len(cells) != len(header) {
				t.Fatalf("%s: a row of the Limits table has %d cells, the header %d: %s", limitsDoc, len(cells), len(header), line)
			}
			constants := strings.Split(cells[slices.Index(header, "Constant")], ", ")
			values := strings.Split(cells[slices.Index(header, "Value")], "; ")
			if len(constants) != len(values) {
				t.Fatalf("%s: a row of the Limits tables names %d constants and states %d values: %s", limitsDoc,
					len(constants), len(values), line)
			}
			for i, c := range constants {
				rows = append(rows, limitRow{constant: strings.Trim(c, "`"), value: values[i]})
			}
		}
	}
	if tables == 0 {
		t.Fatalf("%s: the Limits section has no table", limitsDoc)
	}
	return rows
}

// splitConstant splits a constant as the table names it into the import
// path of its package and its name.
func splitConstant(c string) (pkgPath, name string) {
	dot := strings.LastIndex(c, ".")
	if dot < 0 {
		return "", c
	}
	return "authz-agent/" + c[:dot], c[dot+1:]
}

var limitValue = regexp.MustCompile(`^(\d+)(?: (MiB|bytes|s|each))?$`)

// TestLimitsTableStatesTheValueOfEachConstant fails when a row of the Limits
// table names a constant that does not exist or states a value other than
// the constant's. The row gives a size in MiB or bytes, a duration in
// seconds, or a count.
func TestLimitsTableStatesTheValueOfEachConstant(t *testing.T) {
	rows := limitRows(t)
	var paths []string
	for _, r := range rows {
		p, _ := splitConstant(r.constant)
		if !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo,
	}, paths...)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]*types.Package{}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			t.Fatalf("load %s: %v", p.PkgPath, p.Errors)
		}
		byPath[p.PkgPath] = p.Types
	}
	for _, r := range rows {
		t.Run(r.constant, func(t *testing.T) {
			p, name := splitConstant(r.constant)
			pkg := byPath[p]
			if pkg == nil {
				t.Fatalf("%s: no package %s", limitsDoc, p)
			}
			c, ok := pkg.Scope().Lookup(name).(*types.Const)
			if !ok {
				t.Fatalf("%s: package %s has no constant %s", limitsDoc, p, name)
			}
			got, exact := constant.Int64Val(c.Val())
			if !exact {
				t.Fatalf("%s = %s, not an integer", r.constant, c.Val())
			}
			m := limitValue.FindStringSubmatch(r.value)
			if m == nil {
				t.Fatalf("%s: the value %q of %s is not a count, a size in MiB or bytes, or seconds", limitsDoc, r.value, r.constant)
			}
			want, err := strconv.ParseInt(m[1], 10, 64)
			scale := map[string]int64{"MiB": 1 << 20, "s": 1e9}[m[2]]
			if scale == 0 {
				scale = 1
			}
			if err != nil || want > math.MaxInt64/scale {
				t.Fatalf("%s: the value %q of %s overflows an int64", limitsDoc, r.value, r.constant)
			}
			want *= scale
			duration := types.TypeString(c.Type(), nil) == "time.Duration"
			if duration != (m[2] == "s") {
				t.Errorf("%s: %s is %s and the table gives %q", limitsDoc, r.constant, c.Type(), r.value)
			}
			if got != want {
				t.Errorf("%s = %d, and the Limits table of %s gives %q", r.constant, got, limitsDoc, r.value)
			}
		})
	}
}

// hasMarker reports whether doc holds [limitsMarker], however its lines
// wrap.
func hasMarker(doc *ast.CommentGroup) bool {
	return doc != nil && strings.Contains(strings.Join(strings.Fields(doc.Text()), " "), limitsMarker)
}

// declared is a constant or a variable of the module's own code, named
// as the Limits table names it, and whether its doc comment holds
// [limitsMarker].
type declared struct {
	name   string
	tok    token.Token
	marked bool
}

// declarations lists the constants and variables declared outside test
// files, skipping test/ and tools/, which hold modules of their own.
func declarations(t *testing.T) []declared {
	t.Helper()
	var all []declared
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "test" || d.Name() == "tools") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || (g.Tok != token.CONST && g.Tok != token.VAR) {
				continue
			}
			for _, spec := range g.Specs {
				v := spec.(*ast.ValueSpec)
				for _, n := range v.Names {
					all = append(all, declared{
						name:   filepath.ToSlash(filepath.Dir(p)) + "." + n.Name,
						tok:    g.Tok,
						marked: hasMarker(v.Doc) || hasMarker(g.Doc),
					})
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// TestLimitsTableListsEveryMarkedConstant fails when a constant whose doc
// comment says the Limits section lists it is missing from the table, or
// when the table names a constant without that sentence.
func TestLimitsTableListsEveryMarkedConstant(t *testing.T) {
	var marked []string
	for _, d := range declarations(t) {
		if d.marked {
			marked = append(marked, d.name)
		}
	}
	var listed []string
	for _, r := range limitRows(t) {
		listed = append(listed, r.constant)
	}
	slices.Sort(marked)
	slices.Sort(listed)
	for _, c := range marked {
		if !slices.Contains(listed, c) {
			t.Errorf("%s says the Limits section lists it, and the table of %s has no row for it", c, limitsDoc)
		}
	}
	for _, c := range listed {
		if !slices.Contains(marked, c) {
			t.Errorf("the Limits table of %s lists %s, whose doc comment lacks %q", limitsDoc, c, limitsMarker)
		}
	}
}

// limitName is the name of a constant that reads as a limit.
var limitName = regexp.MustCompile(`^(?:[mM]ax[A-Z0-9_]|Default\w*Timeout$)`)

// notListed are the constants named as a limit that the Limits table
// leaves out, each with the reason.
var notListed = map[string]string{
	"components/authz-agent.maxRetries":                        "the largest value of a setting, which the error of the setting states",
	"components/authz-agent.maxSeconds":                        "the largest value of a setting in seconds, which the error of the setting states",
	"components/authz-policy-admin.maxBodyBytes":               "a limit of authz-policy-admin, not of the agent",
	"internal/costcheck.MaxStack":                              "the stack of a test subprocess",
	"internal/jsonvalue.maxExponent":                           "the exponent of a decimal, far past any value a client or a policy writes",
	"internal/regobuiltins.maxPaths":                           "a cache of compiled paths that empties when full; nothing fails",
	"internal/regogen.maxEscaped":                              "an ID in a comment of the generated module",
	"internal/regogen.maxPlainClauses":                         "a choice of how the generated module evaluates a factor; nothing fails",
	"internal/regogen.maxPlainGroups":                          "a choice of how Go finds the groups an input satisfies; nothing fails",
	"internal/regogen/spectables.maxProblems":                  "the problems one load of the embedded specification table reports",
	"internal/tenant.maxResponseBytes":                         "a package no binary imports",
	"internal/tenant.maxNameBytes":                             "a package no binary imports",
	"internal/tenant.maxRetryDelay":                            "a package no binary imports",
	"components/authz-agent/internal/authn.DefaultHTTPTimeout": "the trusted providers, documented with AUTHZ_JWKS_HTTP_TIMEOUT; token limits wait for the pull requests on tokens",
	"components/authz-agent/internal/m2m.maxBackoff":           "the M2M token; token limits wait for the pull requests on tokens",
	"internal/token/keys.maxResponseBytes":                     "token limits wait for the pull requests on tokens",
	"internal/token/keys.DefaultHTTPTimeout":                   "token limits wait for the pull requests on tokens",
	"internal/token/keys.maxListedSkippedKeys":                 "token limits wait for the pull requests on tokens",
	"internal/token/keys.maxParserErrorRunes":                  "token limits wait for the pull requests on tokens",
	"internal/token/keys.maxQuotedRunes":                       "token limits wait for the pull requests on tokens",
	"internal/token/keys.maxLoadsPerMinute":                    "token limits wait for the pull requests on tokens",
	"internal/token/keys.maxRealmNameBytes":                    "token limits wait for the pull requests on tokens",
	"internal/token/verify.maxIssuerBytes":                     "token limits wait for the pull requests on tokens",
	"internal/token/keys.maxRetryDelay":                        "token limits wait for the pull requests on tokens",
	"internal/token/outbound.DefaultHTTPTimeout":               "token limits wait for the pull requests on tokens",
	"internal/token/outbound.maxBackoff":                       "token limits wait for the pull requests on tokens",
	"internal/token/outbound.maxExpiresIn":                     "token limits wait for the pull requests on tokens",
	"internal/token/outbound.maxExp":                           "token limits wait for the pull requests on tokens",
	"internal/token/verify.maxNumericDate":                     "token limits wait for the pull requests on tokens",
}

// TestEveryConstantNamedAsALimitIsListedOrExcused fails when a constant
// whose name starts with max or Max, or reads Default...Timeout, neither
// carries [limitsMarker] nor appears in [notListed], so a new limit cannot
// stay out of the table by leaving out the marker.
func TestEveryConstantNamedAsALimitIsListedOrExcused(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range declarations(t) {
		_, name := splitConstant(d.name)
		if d.tok != token.CONST || !limitName.MatchString(name) {
			continue
		}
		seen[d.name] = true
		_, excused := notListed[d.name]
		switch {
		case d.marked && excused:
			t.Errorf("%s carries the marker of the Limits table and is in notListed too; keep one", d.name)
		case !d.marked && !excused:
			t.Errorf("%s is named as a limit: add a row for it to the Limits table of %s and %q to its doc comment, or add it to notListed with the reason", d.name, limitsDoc, limitsMarker)
		}
	}
	for c := range notListed {
		if !seen[c] {
			t.Errorf("notListed names %s, which is no constant named as a limit", c)
		}
	}
}
