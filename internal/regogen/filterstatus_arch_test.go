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
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The module answers a key in t and nf or, where its clauses read the pass, in
// tp and nfp, so only filterEval.inT and filterEval.inNF, which ask
// Module.filter.perPass which of the two holds it, read the sets of
// [Statuses] once ReadStatuses has filled them. A read elsewhere would look
// in the set the key is not in. A new reader calls inT or inNF.
func TestOnlyInTAndInNFReadTheSetsOfTheStatuses(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	readers := []string{"inT", "inNF", "ReadStatuses"}
	fset := gotoken.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || slices.Contains(readers, fn.Name.Name) {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || !slices.Contains([]string{"t", "nf", "tp", "nfp"}, sel.Sel.Name) || !isStatuses(sel.X) {
					return true
				}
				t.Errorf("%s: %s reads st.%s; read a status with filterEval.inT or filterEval.inNF",
					fset.Position(sel.Pos()), fn.Name.Name, sel.Sel.Name)
				return true
			})
		}
	}
}

// isStatuses reports whether x names the statuses of a filter: st, or a
// field st of another value.
func isStatuses(x ast.Expr) bool {
	switch x := x.(type) {
	case *ast.Ident:
		return x.Name == "st"
	case *ast.SelectorExpr:
		return x.Sel.Name == "st"
	}
	return false
}
