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
	"testing"
)

// noValueConsumers are the files that put the value of a placeholder or a
// subject operand somewhere: the text of a filter, a customPredicate
// parameter, the url or the requestAttributes of a PIP call, and the path of
// the permission scope and entitlements calls.
var noValueConsumers = []string{"filtersub.go", "filtertext.go", "pipcall.go", "scope.go", "entitlements.go"}

// valueStates are the states a consumer may still test for: each holds a
// value whose shape, not its absence, decides how it is written.
var valueStates = map[string]bool{"StateScalarOdd": true, "StateSingleOdd": true}

// A consumer of a placeholder asks [noValue] what a source without a value
// becomes and never tests the state itself: no file of noValueConsumers
// compares a state constant other than those of valueStates, switches on a
// State field, or lists a state in a case. A failure names the line; route
// that branch through noValue, and add the row to its table where none
// fits.
func TestAConsumerOfAPlaceholderDoesNotBranchOnItsState(t *testing.T) {
	fset := gotoken.NewFileSet()
	for _, name := range noValueConsumers {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BinaryExpr:
				if x.Op != gotoken.EQL && x.Op != gotoken.NEQ {
					return true
				}
				if c, ok := stateConst(x.X, x.Y); ok && !valueStates[c] {
					t.Errorf("%s: compares a state with %s; ask noValue instead", fset.Position(x.Pos()), c)
				} else if !ok && (isStateField(x.X) || isStateField(x.Y)) {
					t.Errorf("%s: compares a State field; ask noValue instead", fset.Position(x.Pos()))
				}
			case *ast.SwitchStmt:
				if isStateField(x.Tag) {
					t.Errorf("%s: switches on a State field; ask noValue instead", fset.Position(x.Pos()))
				}
			case *ast.CaseClause:
				for _, e := range x.List {
					if c, ok := stateConst(e); ok && !valueStates[c] {
						t.Errorf("%s: a case lists %s; ask noValue instead", fset.Position(e.Pos()), c)
					}
				}
			}
			return true
		})
	}
}

// stateConst returns the name of the first of exprs that is a constant
// spectables.State<Name>.
func stateConst(exprs ...ast.Expr) (string, bool) {
	for _, e := range exprs {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "spectables" && len(sel.Sel.Name) > len("State") &&
			sel.Sel.Name[:len("State")] == "State" {
			return sel.Sel.Name, true
		}
	}
	return "", false
}

// isStateField reports whether e is a selector of a field named State.
func isStateField(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "State"
}
