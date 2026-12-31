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
	"go/types"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

const (
	agentPackage   = "authz-agent/components/authz-agent"
	loglinePackage = "authz-agent/internal/logline"
	loggingPackage = "github.com/netcracker/qubership-core-lib-go/v3/logging"
)

// writesItself names the functions that write a log line without logline, each
// with the reason. A method is no function here: it is always checked.
var writesItself = map[string]string{
	agentPackage + ".logStop": "writes the operator's own settings, whatever the log level",
}

// tagSets are the build tags of each load of the agent. Together the loads have
// to read every file of its packages.
var tagSets = []string{"", "paritytest,complexity"}

// A package that gets the platform logger, or prints, writes text of a server
// or of the policy export with its line breaks and at any length. Where this
// test fails, take the logger from the caller, or from logline.Get in main.
func TestTheAgentWritesToItsLogOnlyThroughLogline(t *testing.T) {
	excused, reported := map[string]bool{}, map[string]bool{}
	for _, pkg := range agentPackages(t) {
		if pkg.PkgPath == loglinePackage {
			continue
		}
		for _, file := range pkg.Syntax {
			for _, decl := range file.Decls {
				name := ""
				if f, ok := decl.(*ast.FuncDecl); ok && f.Recv == nil {
					name = pkg.PkgPath + "." + f.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					what := ""
					switch n := n.(type) {
					case *ast.Ident:
						what = bypassesLogline(pkg.TypesInfo.ObjectOf(n))
					case *ast.CallExpr:
						if isPlatformLogger(pkg.TypesInfo.TypeOf(n)) {
							what = "a call that returns the platform logger"
						}
					}
					if what == "" {
						return true
					}
					if _, ok := writesItself[name]; ok {
						excused[name] = true
						return true
					}
					// a file without a build tag is in every load
					if at := pkg.Fset.Position(n.Pos()).String(); !reported[at+what] {
						reported[at+what] = true
						t.Errorf("%s: %s is %s; write the line through a logger of %s",
							at, types.ExprString(n.(ast.Expr)), what, loglinePackage)
					}
					return true
				})
			}
		}
	}
	for name := range writesItself {
		if !excused[name] {
			t.Errorf("writesItself names %s, which writes no line without logline", name)
		}
	}
}

func isPlatformLogger(t types.Type) bool {
	return t != nil && types.TypeString(t, nil) == loggingPackage+".Logger"
}

// bypassesLogline says how the code that names obj can write to the log
// without logline, "" where it cannot.
func bypassesLogline(obj types.Object) string {
	if obj == nil {
		return ""
	}
	if v, ok := obj.(*types.Var); ok && isPlatformLogger(v.Type()) {
		return "a value of the platform logger"
	}
	if obj.Pkg() == nil {
		if _, ok := obj.(*types.Builtin); ok && (obj.Name() == "print" || obj.Name() == "println") {
			return "the builtin that prints to the standard error"
		}
		return ""
	}
	// a method, and a field, is reached through a value that is reported
	if obj.Parent() != obj.Pkg().Scope() {
		return ""
	}
	switch path := obj.Pkg().Path(); {
	case path == loggingPackage && obj.Name() != "TimeFormat":
		return "a part of the platform logging"
	case path == "log" || path == "log/slog":
		return "a part of the standard logging"
	case path == "os" && (obj.Name() == "Stdout" || obj.Name() == "Stderr"):
		return "a standard stream"
	case path == "fmt" && strings.HasPrefix(obj.Name(), "Print"):
		return "a function that prints to the standard output"
	}
	return ""
}

// agentPackages loads the packages of this repository that the agent is built
// from, once with each of [tagSets]. A file that no load reads fails the test.
func agentPackages(t *testing.T) []*packages.Package {
	t.Helper()
	var all []*packages.Package
	loads := map[string]int{}
	ignored := map[string]int{}
	for _, tags := range tagSets {
		flags := []string{"-tags=" + tags}
		roots, err := packages.Load(&packages.Config{
			Mode: packages.NeedName | packages.NeedImports | packages.NeedDeps, BuildFlags: flags,
		}, agentPackage)
		if err != nil {
			t.Fatal(err)
		}
		var paths []string
		packages.Visit(roots, nil, func(p *packages.Package) {
			if strings.HasPrefix(p.PkgPath, "authz-agent/") {
				paths = append(paths, p.PkgPath)
			}
		})
		if !slices.Contains(paths, agentPackage) || !slices.Contains(paths, loglinePackage) {
			t.Fatalf("the packages of the agent = %q, want %s and %s among them", paths, agentPackage, loglinePackage)
		}
		pkgs, err := packages.Load(&packages.Config{
			Mode: packages.NeedName | packages.NeedFiles | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo, BuildFlags: flags,
		}, paths...)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pkgs {
			if len(p.Errors) > 0 {
				t.Fatalf("load %s with the tags %q: %v", p.PkgPath, tags, p.Errors)
			}
			loads[p.PkgPath]++
			for _, file := range p.IgnoredFiles {
				if strings.HasSuffix(file, ".go") && !strings.HasSuffix(file, "_test.go") {
					ignored[file]++
				}
			}
		}
		all = append(all, pkgs...)
	}
	for _, p := range all {
		for _, file := range p.IgnoredFiles {
			if n := ignored[file]; n > 0 && n == loads[p.PkgPath] {
				t.Errorf("no load of the agent reads %s: add its build tag to tagSets", file)
				delete(ignored, file)
			}
		}
	}
	return all
}
