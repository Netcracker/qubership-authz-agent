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
	"fmt"
	"slices"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// The projection checks every selected value before evaluation. A clause
// that needs the value asks for its record by path. No query needs a second
// copy of the document just to identify the selection.

// JSONPathDecl declares nc.resource_path as generated modules call it.
var JSONPathDecl = &ast.Builtin{
	Name: "nc.resource_path",
	Decl: types.NewFunction(types.Args(types.Named("id", types.S)),
		types.Named("record", types.NewObject(nil, types.NewDynamicProperty(types.S, types.A)))),
}

// Builtins returns the built-in functions a generated module calls.
func Builtins() []func(*rego.Rego) {
	return append(regobuiltins.Options(), pipRecordFunction(), jsonPathFunction(), entRecordFunction(),
		listCompareFunction(), bulkPassFunction())
}

// pathText returns the rule that holds the record of the lazily read
// resource path of r.
func pathText(r *Ref) string {
	return fmt.Sprintf("path_%s := r if r := nc.resource_path(%s)\n\n", r.Var, lit(r.ID))
}

// jsonPathFunction builds each requested record once across the queries
// for one resource, including the operations that share a bulk view. The call
// is undefined for a path that the request does not read.
func jsonPathFunction() func(*rego.Rego) {
	return rego.Function1(&rego.Function{Name: JSONPathDecl.Name, Decl: JSONPathDecl.Decl},
		func(bctx rego.BuiltinContext, id *ast.Term) (*ast.Term, error) {
			in, r, err := operandOf(bctx, JSONPathDecl.Name, id)
			if err != nil || r.Ref == nil {
				return nil, err
			}
			b := in.view.record(&in.records.lists, r)
			return b.term, b.err
		})
}

// operandOf returns the projection of the evaluation and the operand of the
// module that id, an argument of the built-in fn, names, as the request reads
// it. The operand has no Ref where the request does not read it. A call outside
// the evaluation of a projection halts it.
func operandOf(bctx rego.BuiltinContext, fn string, id *ast.Term) (*Input, Read, error) {
	name, ok := id.Value.(ast.String)
	in, _ := bctx.Context.Value(inputKey{}).(*Input)
	if !ok || in == nil {
		return nil, Read{}, rego.NewHaltError(fmt.Errorf("%s(%v) outside the evaluation of a request", fn, id))
	}
	ref := in.module.network[string(name)]
	if ref == nil {
		return nil, Read{}, rego.NewHaltError(fmt.Errorf("%s(%v) names no operand of the module", fn, id))
	}
	i, found := slices.BinarySearchFunc(in.refs, ref.order, func(r Read, order int) int { return r.order - order })
	if !found {
		return in, Read{}, nil
	}
	return in, in.refs[i], nil
}

// Capabilities returns the capabilities of [regobuiltins] with
// nc.resource_path, nc.pip.record, nc.ent.record, nc.list.compare, and
// nc.bulk.pass added, for a compiler that checks generated modules.
func Capabilities() *ast.Capabilities {
	c := regobuiltins.Capabilities()
	c.Builtins = append(c.Builtins, JSONPathDecl, PIPRecordDecl, EntRecordDecl, ListCompareDecl, BulkPassDecl)
	return c
}

// JSONPathRecord returns the value record of path over the resource doc, in
// the state [selection] gives it. doc is nil for a request without a resource
// or with a null one, and the record is then ABSENT. A selection too large
// is ERROR, which the domain of every path that can stop that way keeps
// (pathDomain), so a comparison over it is unknown, as over a failed source.
// The record holds every field.
func JSONPathRecord(doc jsonvalue.Value, path string) (*ast.Term, error) {
	return jsonPathRecord(doc, path, 0)
}

// jsonPathRecord is [JSONPathRecord] with the fields read, every field for a
// read without fieldsKnown.
func jsonPathRecord(doc jsonvalue.Value, path string, read fieldSet) (*ast.Term, error) {
	p, err := regobuiltins.CompilePath(path)
	if err != nil {
		return nil, err
	}
	r := Read{Ref: &Ref{Kind: spectables.KindResJSONPath}, read: read}
	return pathRecord(nil, record(r, selection(doc, p)), "resource path "+path)
}
