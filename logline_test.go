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
// with the reason.
var writesItself = map[string]string{
	agentPackage + ".logStop": "writes the operator's own settings, whatever the log level",
}

// A package that gets the platform logger, or prints, writes text of a server
// or of the policy export with its line breaks and at any length. Where this
// test fails, take the logger from the caller, or from logline.Get in main.
func TestTheAgentWritesToItsLogOnlyThroughLogline(t *testing.T) {
	excused := map[string]bool{}
	for _, pkg := range agentPackages(t) {
		if pkg.PkgPath == loglinePackage {
			continue
		}
		for _, file := range pkg.Syntax {
			for _, decl := range file.Decls {
				name := ""
				if f, ok := decl.(*ast.FuncDecl); ok {
					name = pkg.PkgPath + "." + f.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					id, ok := n.(*ast.Ident)
					if !ok {
						return true
					}
					what := bypassesLogline(pkg.TypesInfo.ObjectOf(id))
					if what == "" {
						return true
					}
					if _, ok := writesItself[name]; ok {
						excused[name] = true
						return true
					}
					t.Errorf("%s: %s is %s; write the line through a logger of %s",
						pkg.Fset.Position(id.Pos()), id.Name, what, loglinePackage)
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

// bypassesLogline says how the code that names obj can write to the log
// without logline, "" where it cannot.
func bypassesLogline(obj types.Object) string {
	if obj == nil {
		return ""
	}
	if v, ok := obj.(*types.Var); ok && types.TypeString(v.Type(), nil) == loggingPackage+".Logger" {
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
// from.
func agentPackages(t *testing.T) []*packages.Package {
	t.Helper()
	roots, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedImports | packages.NeedDeps,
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
		Mode: packages.NeedName | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo,
	}, paths...)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			t.Fatalf("load %s: %v", p.PkgPath, p.Errors)
		}
	}
	return pkgs
}
