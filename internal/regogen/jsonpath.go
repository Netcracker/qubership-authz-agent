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
	"sync"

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
	Decl: types.NewFunction(types.Args(types.Named("path", types.S),
		types.Named("read", types.N)),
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
	return fmt.Sprintf("path_%s := r if r := nc.resource_path(%s, %d)\n\n", r.Var,
		lit(r.Path), r.read)
}

// jsonPathFunction builds each requested record once across the queries
// for one resource, including the operations that share a bulk view.
func jsonPathFunction() func(*rego.Rego) {
	return rego.Function2(&rego.Function{Name: JSONPathDecl.Name, Decl: JSONPathDecl.Decl},
		func(bctx rego.BuiltinContext, path, read *ast.Term) (*ast.Term, error) {
			p, ok := path.Value.(ast.String)
			if !ok {
				return nil, errNotAPath
			}
			n, ok := read.Value.(ast.Number)
			if !ok {
				return nil, errNotAFieldSet
			}
			fs, ok := n.Int64()
			if !ok {
				return nil, errNotAFieldSet
			}
			in, ok := bctx.Context.Value(inputKey{}).(*Input)
			if !ok {
				return nil, rego.NewHaltError(pathError("nc.resource_path: missing projection"))
			}
			sel, selected := in.selections[string(p)]
			if !selected {
				return nil, nil
			}
			readFields := fieldSet(fs)
			if in.module != nil && in.module.narrowed != nil {
				if fields, ok := in.module.narrowed["resource"+string(p)]; ok {
					readFields = fields
				}
			}
			return in.path(sel, string(p), readFields)
		})
}

// pathRecords holds the records nc.resource_path built of the lazily read
// paths of one request; mu guards m. A copy of the [Input] shares it.
type pathRecords struct {
	mu sync.Mutex
	m  map[pathKey]*ast.Term
}

// path returns the record of the lazily read path p, whose value sel the
// projection selected, as read reads it, built at its first call.
func (in *Input) path(sel Resolved, p string, read fieldSet) (*ast.Term, error) {
	c := in.paths
	c.mu.Lock()
	defer c.mu.Unlock()
	k := pathKey{p, read}
	if r, ok := c.m[k]; ok {
		return r, nil
	}
	r, err := selectedPathRecord(sel, p, read)
	if err == nil {
		c.m[k] = r
	}
	return r, err
}

// Capabilities returns the capabilities of [regobuiltins] with
// nc.resource_path, nc.pip.record, nc.ent.record, nc.list.compare, and
// nc.bulk.pass added,
// for a compiler that checks generated modules.
func Capabilities() *ast.Capabilities {
	c := regobuiltins.Capabilities()
	c.Builtins = append(c.Builtins, JSONPathDecl, PIPRecordDecl, EntRecordDecl, ListCompareDecl, BulkPassDecl)
	return c
}

type pathError string

func (e pathError) Error() string { return string(e) }

const (
	errNotAPath     = pathError("nc.resource_path: the path is not a string")
	errNotAFieldSet = pathError("nc.resource_path: the fields read are not an integer")
)

// JSONPathRecord returns the value record of path over the resource doc, in
// the state [selection] gives it. doc is nil for a request without a resource
// or with a null one, and the record is then ABSENT. A selection too large
// is ERROR, which the domain of every path that can stop that way keeps
// (pathDomain), so a comparison over it is unknown, as over a failed source.
// The record holds every field; a resource path is a value per item, so its
// index is never refused as too big to look up.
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
	return selectedPathRecord(selection(doc, p), path, read)
}

// selectedPathRecord is [jsonPathRecord] of sel, the value selected at path.
func selectedPathRecord(sel Resolved, path string, read fieldSet) (*ast.Term, error) {
	return pathRecord(&Ref{Kind: spectables.KindResJSONPath, read: read}, "resource path "+path, sel)
}
