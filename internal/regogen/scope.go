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
	"context"
	"encoding/json"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// ScopePIP is the name a call of the permission scope service goes by in
// the reason of a denial.
const ScopePIP = "subject.permissionScope"

// ReadScope reads the permission scope the iterates of m run over for the
// subject of req: the [subjectCall] of the url of the tenant's first
// PERMISSION_SCOPE PIP followed by /api/v1/permission-scope/user/<id>/policies,
// sent by nc.http.send under the calls and the HTTP of ctx, so with the
// agent's token and once per decision request. Each policy of the answer
// is one pass, which reads the ids under each key of its scopeItems.
//
// The scope is read from an answer of status 200 alone. It fails without a
// PERMISSION_SCOPE PIP; without a subject.id value, for which the agent
// makes no call (ADR-0098 R18); on a failed call; on any other status, 204
// and 404 included; and on a body the specification cannot walk, such as no
// body or one without permissionScope. It is empty on the body null. Read
// as the specification's _scope_call reads it under the agent profile:
// scope_without_pip=http500, scope_error_empty=none,
// scope_blank_body=json_null, scope_empty_list=empty,
// scope_scalar_values=http500, scope_value_trim=false, scope_cache=request,
// scope_missing_key=ABSENT, scope_empty_key=EMPTY_COLL. The profile still
// reads a 404 as an empty scope (scope_404_is_empty=true), and the agent
// fails it: the scope service answers a subject without assignments with 200
// and an empty list, so a 404 comes from a url that does not reach it.
func (m *Module) ReadScope(ctx context.Context, req *Request) *Scope {
	failed := &Scope{Failed: true}
	if m.scopePIP == nil {
		return failed
	}
	q := subjectCall(req, ScopePIP, m.scopePIP.URL, "/api/v1/permission-scope/user/", "/policies")
	if _, noCall, _ := callState(q); noCall {
		return failed
	}
	resp, err := regobuiltins.Send(ctx, q)
	if err != nil {
		return failed
	}
	grants, ok := scopeAnswer(resp)
	if !ok {
		return failed
	}
	s := &Scope{Passes: make([]map[string]Resolved, 0, len(grants)), grants: grants}
	for _, g := range grants {
		pass := map[string]Resolved{}
		for _, r := range m.Refs {
			if !r.Pass {
				continue
			}
			vals, ok := g[scopeKey(r.Key)]
			switch {
			case !ok:
				pass[r.Key] = Resolved{State: spectables.StateAbsent}
			case len(vals) == 0:
				pass[r.Key] = Resolved{State: spectables.StateEmptyColl}
			default:
				pass[r.Key] = Resolved{State: spectables.StateValue, Value: vals}
			}
		}
		s.Passes = append(s.Passes, pass)
	}
	return s
}

// key returns the values of the permission scope key in pass of s, which a
// placeholder of a filter predicate reads: SCOPE_OUTSIDE outside an iterate
// (pass -1), whether or not the scope failed; inside one, ERROR where the
// scope failed or has no such pass, ABSENT where the grant of the pass lacks
// the key, and EMPTY_COLL where it lists no value for it.
func (s *Scope) key(pass int, key string) Resolved {
	switch {
	case pass < 0:
		return Resolved{State: spectables.StateScopeOutside}
	case s == nil || pass >= len(s.grants):
		return Resolved{State: spectables.StateError}
	}
	vals, ok := s.grants[pass][key]
	switch {
	case !ok:
		return Resolved{State: spectables.StateAbsent}
	case len(vals) == 0:
		return Resolved{State: spectables.StateEmptyColl}
	}
	return Resolved{State: spectables.StateValue, Value: vals}
}

// scopeKey returns the key of the permission scope a pass value with the
// operand key ["subj","permissionScope.<key>"] reads.
func scopeKey(key string) string {
	var parts []string
	if json.Unmarshal([]byte(key), &parts) != nil || len(parts) != 2 {
		return ""
	}
	return strings.TrimPrefix(parts[1], "permissionScope.")
}

// scopeAnswer returns the grants of the scope service's response resp, one
// per policy, each mapping a key to its values; false where the scope
// fails.
func scopeAnswer(resp *ast.Term) ([]map[string][]jsonvalue.Value, bool) {
	ans, err := regobuiltins.ReadAnswer(rego.BuiltinContext{}, resp)
	if err != nil || ans.Failed || ans.Empty {
		// a failed answer fails the scope, and so does no body: the
		// specification reads permissionScope of None
		return nil, false
	}
	body := ans.Body
	if body == nil {
		return nil, true
	}
	var out []map[string][]jsonvalue.Value
	scope, ok := pyIndex(body, "permissionScope")
	if !ok {
		return nil, false
	}
	pss, ok := pyIter(scope)
	if !ok {
		return nil, false
	}
	for _, ps := range pss {
		pols, ok := pyIndex(ps, "policies")
		if !ok {
			return nil, false
		}
		polList, ok := pyIter(pols)
		if !ok {
			return nil, false
		}
		for _, pol := range polList {
			items, ok := pyIndex(pol, "scopeItems")
			if !ok {
				return nil, false
			}
			itemList, ok := pyIter(items)
			if !ok {
				return nil, false
			}
			a := map[string][]jsonvalue.Value{}
			for _, it := range itemList {
				item, ok := it.(*jsonvalue.Object)
				if !ok {
					return nil, false
				}
				k := pyOr(item, "key", "name", "scopeKey")
				var vals []jsonvalue.Value
				if v := firstTruthy(item, "values", "value"); v != nil {
					if vals, ok = pyIter(v); !ok {
						return nil, false
					}
				}
				ids := make([]jsonvalue.Value, 0, len(vals))
				for _, x := range vals {
					obj, ok := x.(*jsonvalue.Object)
					if !ok {
						return nil, false
					}
					id, ok := obj.Get("id")
					if !ok {
						return nil, false
					}
					ids = append(ids, id)
				}
				switch k := k.(type) {
				case string:
					a[k] = ids
				case []jsonvalue.Value, *jsonvalue.Object:
					// Python cannot hash a list or a dict, empty or not, so
					// the grant cannot hold the key, and the scope fails
					return nil, false
				}
				// a key of another type is no key a condition names
			}
			out = append(out, a)
		}
	}
	return out, true
}

// firstTruthy returns the first member of o among keys that Python counts
// true, nil for none.
func firstTruthy(o *jsonvalue.Object, keys ...string) jsonvalue.Value {
	for _, k := range keys {
		if v, _ := o.Get(k); truthy(v) {
			return v
		}
	}
	return nil
}

// pyOr returns the value of o[keys[0]] or o[keys[1]] or ... under Python's
// or: the first member among keys that Python counts true, else the last
// one as it stands, nil where o has no such member.
func pyOr(o *jsonvalue.Object, keys ...string) jsonvalue.Value {
	if v := firstTruthy(o, keys...); v != nil {
		return v
	}
	v, _ := o.Get(keys[len(keys)-1])
	return v
}

// pyIndex returns v[key] as Python reads it on a JSON value: false for a
// value that is not an object or has no such member.
func pyIndex(v jsonvalue.Value, key string) (jsonvalue.Value, bool) {
	o, ok := v.(*jsonvalue.Object)
	if !ok {
		return nil, false
	}
	return o.Get(key)
}

// pyIter returns the elements a Python for loop takes from v: the elements
// of a list, the member names of an object, and the characters of a string;
// false for a value a loop cannot take, such as null or a number.
func pyIter(v jsonvalue.Value) ([]jsonvalue.Value, bool) {
	switch x := v.(type) {
	case []jsonvalue.Value:
		return x, true
	case *jsonvalue.Object:
		out := make([]jsonvalue.Value, 0, len(x.Keys()))
		for _, k := range x.Keys() {
			out = append(out, k)
		}
		return out, true
	case string:
		out := make([]jsonvalue.Value, 0, len(x))
		for _, r := range x {
			out = append(out, string(r))
		}
		return out, true
	}
	return nil, false
}
