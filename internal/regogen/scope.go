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
	"fmt"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// ScopePIP is the name a call of the permission scope service goes by in
// the reason of a denial.
const ScopePIP = regobuiltins.ScopePIP

// ReadScope reads the permission scope the iterates of m run over for the
// subject of req: the [subjectCall] of the url of the tenant's first
// PERMISSION_SCOPE PIP followed by /api/v1/permission-scope/user/<id>/policies,
// sent by nc.http.send under the calls and the [regobuiltins.HTTP] of ctx, so
// with the agent's token and once per decision request. Each policy of the
// answer is one pass, which reads the ids under each key of its scopeItems.
//
// The scope is read from an answer of status 200 alone, and it fails:
//   - where [scopeFault] gives a reason, the one the load names: without a
//     PERMISSION_SCOPE PIP, with an isolated one, without its url, or with a
//     url refused whatever the subject's id, which it records as nc.http.send
//     records a refused url where the request has a subject.id;
//   - without a subject.id value, for which the agent makes no call
//     (ADR-0098 R18);
//   - on a failed call, and on any status but 200, 204 and 404 included;
//   - on a body the specification cannot walk, such as no body or one without
//     permissionScope;
//   - on an answer of more than [maxScopePasses] policies.
//
// The maps ReadScope builds for the passes, and the records [Project] builds
// of their values, count against the memory of the answers of the decision
// request ([regobuiltins.Charge]). Where either does not fit, the scope fails
// and [regobuiltins.NoteTooBigRecord] counts the refusal; the call, which the
// service answered well, stays counted as ok.
//
// The call of an answer of status 200 that fails the scope counts under the
// outcome too_big where the answer is over a limit and under body where its
// shape is at fault, and it writes a warning ([scopeUnread.of]). The body
// null is an empty scope.
//
// ReadScope reads the answer as the specification's _scope_call reads it
// under the agent profile: scope_without_pip=http500, scope_error_empty=none,
// scope_blank_body=json_null, scope_empty_list=empty,
// scope_scalar_values=http500, scope_value_trim=false, scope_cache=request,
// scope_missing_key=ABSENT, scope_empty_key=EMPTY_COLL. The profile still
// reads a 404 as an empty scope (scope_404_is_empty=true), and the agent
// fails it: the scope service answers a subject without assignments with 200
// and an empty list, so a 404 comes from a url that does not reach it.
func (m *Module) ReadScope(ctx context.Context, req *Request) *Scope {
	failed := &Scope{Failed: true}
	why, urlErr := scopeFault(m.scopePIP)
	if why != "" && urlErr == nil {
		return failed
	}
	q := subjectCall(req, ScopePIP, m.scopePIP.URL, scopeBefore, scopeAfter)
	_, noCall, _ := callState(q)
	if noCall && q.Get(ast.StringTerm(queryWhy)) == nil {
		return failed
	}
	if urlErr != nil {
		// a call that would be made, noted as nc.http.send notes a url it
		// refuses
		q = refusedCall(ScopePIP, urlErr.Error(), regobuiltins.CallDigest(m.scopePIP.URL))
	}
	if noCall || urlErr != nil {
		noteFailedCall(ctx, q)
		return failed
	}
	type passRef struct{ key, scopeKey string }
	var refs []passRef
	for _, r := range m.Refs {
		if r.Pass {
			refs = append(refs, passRef{r.Key, scopeKey(r.Key)})
		}
	}
	// nc.http.send gives the answer to the check before it counts the call,
	// so an answer the scope cannot read counts under the outcome that says
	// why; read holds what the check found
	var read *scopeRead
	check := func(ans regobuiltins.Answer) *regobuiltins.Unread {
		r := readScopeAnswer(ans)
		read = &r
		return r.unread.of()
	}
	resp, err := regobuiltins.Send(regobuiltins.WithAnswerCheck(ctx, check), q)
	if err != nil {
		return failed
	}
	if read == nil {
		// a failed answer, or one the calls of ctx kept from an equal call
		ans, err := regobuiltins.ReadAnswer(rego.BuiltinContext{Context: ctx}, resp)
		if err != nil || ans.Failed {
			return failed
		}
		r := readScopeAnswer(ans)
		read = &r
	}
	if !read.ok {
		return failed
	}
	grants := read.grants
	// Besides the decoded body, each pass keeps a map with a resolved value
	// for each key the module reads, which Project gives back pass by pass.
	// The module of GenerateFilter also keeps the grant map of each pass,
	// with its slices of references to the IDs, to render the predicates.
	// A module of Generate keeps no grants: the slices live only in the pass
	// maps, and what they take, 16 bytes an ID, is small beside the estimate
	// of the decoded body. Reserve before expanding the passes.
	passCost := recordObject + len(refs)*(recordScalar+recordElement)
	grantCost := 0
	var kept []map[string][]jsonvalue.Value
	if m.filter != nil {
		kept = grants
		for _, g := range grants {
			grantCost += recordObject
			for _, ids := range g {
				grantCost += recordElement + recordScalar + 16*len(ids)
			}
		}
	}
	if !regobuiltins.Charge(ctx, len(grants)*passCost+grantCost) {
		regobuiltins.NoteTooBigRecord(ctx, ScopePIP)
		return failed
	}
	s := &Scope{Passes: make([]map[string]Resolved, 0, len(grants)), grants: kept,
		passCost: passCost, grantCost: grantCost,
		charge:  func(n int) bool { return regobuiltins.Charge(ctx, n) },
		release: func(n int) { regobuiltins.Uncharge(ctx, n) }}
	for _, g := range grants {
		pass := make(map[string]Resolved, len(refs))
		for _, r := range refs {
			pass[r.key] = grantValue(g, r.scopeKey)
		}
		s.Passes = append(s.Passes, pass)
	}
	return s
}

// scopeRead is what [readScopeAnswer] finds in an answer of status 200 of the
// scope service: its grants and ok, or why the scope cannot read it.
type scopeRead struct {
	grants []map[string][]jsonvalue.Value
	ok     bool
	unread scopeUnread
}

// readScopeAnswer reads ans, an answer of status 200 of the scope service:
// its grants ([scopeGrants]), or why the scope cannot read them.
func readScopeAnswer(ans regobuiltins.Answer) scopeRead {
	grants, ok, unread := scopeGrants(ans)
	return scopeRead{grants: grants, ok: ok, unread: unread}
}

// scopeUnread says why an answer of the scope service with status 200 fails
// the scope: way is the kind of reason, shape or passes, and what
// the part of the answer at fault. The zero value is no such answer.
type scopeUnread struct{ way, what string }

// of returns u as nc.http.send counts it ([regobuiltins.Unread]): passes
// under too_big, shape under body, with the warning that names what
// the operator can change; nil for the zero value.
func (u scopeUnread) of() *regobuiltins.Unread {
	var remedy string
	switch u.way {
	case "":
		return nil
	case "shape":
		remedy = `make the service answer {"permissionScope": [{"policies": [{"scopeItems": [...]}]}]}`
	default:
		remedy = fmt.Sprintf("the agent reads at most %d policies of one answer, so make the service answer "+
			"fewer policies for a subject", maxScopePasses)
	}
	return &regobuiltins.Unread{Way: "scope " + u.way, TooBig: u.way != "shape",
		Why: "the permission scope service answered 200 with " + u.what +
			", so the permission scope fails and so does every iterate over it; " + remedy}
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
	return grantValue(s.grants[pass], key)
}

// grantValue returns the values that the grant g gives key.
func grantValue(g map[string][]jsonvalue.Value, key string) Resolved {
	vals, ok := g[key]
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

// scopeBefore and scopeAfter are the parts of the path of the scope call
// before and after the subject's id.
const (
	scopeBefore = "/api/v1/permission-scope/user/"
	scopeAfter  = "/policies"
)

// maxScopePasses is how many policies of the answer of the permission scope
// service a request reads, each one pass of every iterate. An answer of more
// fails the scope, so the input of a request holds at most this many passes.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxScopePasses = 10000

// checkScopeCall fails where the call of [Module.ReadScope] would send a
// subject.id over a limit of recordLimits.
func (m *Module) checkScopeCall(req *Request) error {
	if why, _ := scopeFault(m.scopePIP); why != "" {
		return nil
	}
	return checkSubjectID(req, subjectCall(req, ScopePIP, m.scopePIP.URL, scopeBefore, scopeAfter))
}

// scopeFault says why every call of the permission scope service fails,
// whatever the request holds; "" where the request decides. decl is the
// PIP that decides the tenant's permission scope ([scopePIPOf]).
// [Module.ReadScope] fails the scope of a request for the reason, and the
// load names it for an iterate. The scope fails without such a PIP, where it
// is isolated, without its url, and where [subjectURL] refuses the url of the call,
// whose error is urlErr. A subject's id that [urlValueError] takes decides no
// part of the url that subjectURL checks, so a url refused for one id is
// refused for every id.
func scopeFault(decl *policyir.PIP) (why string, urlErr error) {
	switch {
	case decl == nil:
		return "the tenant declares no PERMISSION_SCOPE PIP", nil
	case decl.Isolated != "":
		return "the PERMISSION_SCOPE PIP " + decl.Name + " is isolated: " + decl.Isolated, nil
	case decl.URL == "":
		return "the PERMISSION_SCOPE PIP " + decl.Name + " has no url", nil
	}
	if _, err := subjectURL(decl.URL, scopeBefore, "v", scopeAfter); err != nil {
		return "the url of the PERMISSION_SCOPE PIP " + decl.Name + ": " + err.Error(), err
	}
	return "", nil
}

// scopePIPOf returns the PIP of pips that decides the permission scope: an
// isolated one that may be a PERMISSION_SCOPE PIP ([policyir.PIP.MayBe]),
// wherever it stands, and without one the first PERMISSION_SCOPE PIP, whose url
// [Module.ReadScope] calls; nil for none.
func scopePIPOf(pips []*policyir.PIP) *policyir.PIP {
	var first *policyir.PIP
	for _, p := range pips {
		switch {
		case !p.MayBe(policyir.PIPPermissionScope):
		case p.Isolated != "":
			return p
		case first == nil:
			first = p
		}
	}
	return first
}

// scopeGrants returns the grants of ans, an answer of status 200 of the scope
// service, one per policy, each mapping a key to its values; false where the
// scope fails, and then why in unread.
func scopeGrants(ans regobuiltins.Answer) (_ []map[string][]jsonvalue.Value, ok bool, unread scopeUnread) {
	bad := func(what string) ([]map[string][]jsonvalue.Value, bool, scopeUnread) {
		return nil, false, scopeUnread{way: "shape", what: what}
	}
	switch {
	case ans.Empty:
		// the specification reads permissionScope of None
		return bad("no body")
	}
	body := ans.Body
	if body == nil {
		return nil, true, scopeUnread{}
	}
	var out []map[string][]jsonvalue.Value
	scope, ok := pyIndex(body, "permissionScope")
	if !ok {
		return bad("a body with no member permissionScope")
	}
	pss, ok := pyIter(scope)
	if !ok {
		return bad("a permissionScope that is not a list")
	}
	for _, ps := range pss {
		pols, ok := pyIndex(ps, "policies")
		if !ok {
			return bad("an entry of permissionScope with no member policies")
		}
		polList, ok := pyIter(pols)
		switch {
		case !ok:
			return bad("policies that are not a list")
		case len(out)+len(polList) > maxScopePasses:
			return nil, false, scopeUnread{way: "passes", what: fmt.Sprintf("more than %d policies", maxScopePasses)}
		}
		for _, pol := range polList {
			items, ok := pyIndex(pol, "scopeItems")
			if !ok {
				return bad("a policy with no member scopeItems")
			}
			itemList, ok := pyIter(items)
			if !ok {
				return bad("scopeItems that are not a list")
			}
			a := map[string][]jsonvalue.Value{}
			for _, it := range itemList {
				item, ok := it.(*jsonvalue.Object)
				if !ok {
					return bad("a scope item that is not an object")
				}
				k := pyOr(item, "key", "name", "scopeKey")
				var vals []jsonvalue.Value
				if v := firstTruthy(item, "values", "value"); v != nil {
					if vals, ok = pyIter(v); !ok {
						return bad("values of a scope item that are not a list")
					}
				}
				ids := make([]jsonvalue.Value, 0, len(vals))
				for _, x := range vals {
					obj, ok := x.(*jsonvalue.Object)
					if !ok {
						return bad("a value of a scope item that is not an object")
					}
					id, ok := obj.Get("id")
					if !ok {
						return bad("a value of a scope item with no member id")
					}
					ids = append(ids, id)
				}
				switch k := k.(type) {
				case string:
					a[k] = ids
				case []jsonvalue.Value, *jsonvalue.Object:
					// Python cannot hash a list or a dict, empty or not, so
					// the grant cannot hold the key, and the scope fails
					return bad("a scope item whose key is a list or an object")
				}
				// a key of another type is no key a condition names
			}
			out = append(out, a)
		}
	}
	return out, true, scopeUnread{}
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

// pyIter returns the elements a Python for loop takes from v, for a walk
// that reads each element as an object: the elements of a list, and none of
// an empty string or object. It is false for a value a loop cannot take,
// such as null or a number, and for a string or an object that is not
// empty: the loop takes its characters or its member names, and the first
// of them, a string, fails the walk. So the walk fails such a value
// without a slice the size of its text.
func pyIter(v jsonvalue.Value) ([]jsonvalue.Value, bool) {
	switch x := v.(type) {
	case []jsonvalue.Value:
		return x, true
	case *jsonvalue.Object:
		return nil, len(x.Keys()) == 0
	case string:
		return nil, x == ""
	}
	return nil, false
}
