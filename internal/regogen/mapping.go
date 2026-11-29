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
	"slices"
	"strings"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// permissions is the value of subject.permissions on req: the permissions
// the tenant's MAPPING PIPs grant the subject, as the specification's
// permissions and resolve_subject compute them under the agent profile.
//
// Each key of a mapping table names a subject attribute, and each value of
// the attribute that equals a key of the table, as == compares a string,
// grants the permissions listed under it, in the order the tables list them,
// where a permission is left out when an earlier one has the same [pyKey].
// productMapping counts only when no MAPPING PIP has a customMapping that is
// an object, empty or not, or any other value Python counts true; such a
// value grants nothing itself. A tenant without a MAPPING
// PIP gives ABSENT, and one whose tables grant nothing EMPTY_COLL. A key
// whose attribute is ERROR, or a list or a scalar the PIP's type does not
// give, makes the whole value ERROR; a key without a value grants nothing.
//
// The knobs of the agent profile this follows: assigned_grants=mapping (the
// export lists assigned permissions as MAPPING), mapping_names=any,
// mapping_key_kinds=any, mapping_self_key=EMPTY, mapping_key_error=ERR,
// mapping_key_nonvalue=EMPTY, permissions_without_mapping=ABSENT,
// product_mapping_only_without_custom=true, custom_mapping_empty_counts=true,
// roles_empty=ABSENT, scope_outside_iterate=SCOPE_OUTSIDE.
//
// The tables are decoded and indexed once per module ([mappingIndex]), so a
// request costs time linear in the values of the subject's attributes and in
// the permissions granted, not in the product of a table and an attribute.
func (m *Module) permissions(req *Request) Resolved {
	if len(m.mappings) == 0 {
		return Resolved{State: spectables.StateAbsent}
	}
	m.mapOnce.Do(func() { m.mapIx = newMappingIndex(m.mappings) })
	failed := false
	var perms []jsonvalue.Value
	seen := map[string]bool{}
	for _, t := range m.mapIx.tables {
		for _, k := range t {
			vals, fail := m.mappingKeyValues(k.attr, req)
			failed = failed || fail
			for _, at := range k.match(vals) {
				for _, g := range k.grants[at] {
					if pk := pyKey(g); !seen[pk] {
						seen[pk] = true
						perms = append(perms, g)
					}
				}
			}
		}
	}
	switch {
	case failed:
		return Resolved{State: spectables.StateError}
	case len(perms) == 0:
		return Resolved{State: spectables.StateEmptyColl}
	}
	return Resolved{State: spectables.StateValue, Value: perms}
}

// mappingIndex holds the tables of the tenant's MAPPING PIPs that count, in
// the order [Module.permissions] reads them: each MAPPING PIP's
// customMapping, and its productMapping only where no PIP has a
// customMapping that counts.
type mappingIndex struct {
	tables [][]mappingKey
}

// mappingKey is one key of a mapping table: the subject attribute attr,
// and the values of its table in the order the table lists them, each with
// the permissions it grants, nil where the table gives no list.
type mappingKey struct {
	attr   string
	grants [][]jsonvalue.Value
	// byText and byNumber find the values a subject's value equals, as
	// [legacyvalue.EqualsString] compares: a number by its value, any other
	// value by its folded text.
	byText   map[string][]int
	byNumber map[jsonvalue.Decimal][]int
}

func newMappingIndex(decls []*policyir.PIP) *mappingIndex {
	hasCustom := false
	var sources [][]jsonvalue.Value
	for _, decl := range decls {
		custom := decodeMapping(decl.CustomMapping)
		if _, ok := custom.(*jsonvalue.Object); ok || truthy(custom) {
			hasCustom = true
		}
		sources = append(sources, []jsonvalue.Value{custom, decodeMapping(decl.ProductMapping)})
	}
	ix := &mappingIndex{}
	for _, s := range sources {
		tables := s[:1]
		if !hasCustom {
			tables = s
		}
		for _, src := range tables {
			obj, ok := src.(*jsonvalue.Object)
			if !ok {
				continue
			}
			var keys []mappingKey
			for _, attr := range obj.Keys() {
				k := mappingKey{attr: attr, byText: map[string][]int{}, byNumber: map[jsonvalue.Decimal][]int{}}
				t, _ := obj.Get(attr)
				if table, ok := t.(*jsonvalue.Object); ok {
					for i, val := range table.Keys() {
						granted, _ := table.Get(val)
						list, _ := granted.([]jsonvalue.Value)
						k.grants = append(k.grants, list)
						f := legacyvalue.Fold(val)
						k.byText[f] = append(k.byText[f], i)
						if d, ok := jsonvalue.ParseBigDecimal(val); ok {
							k.byNumber[d] = append(k.byNumber[d], i)
						}
					}
				}
				keys = append(keys, k)
			}
			ix.tables = append(ix.tables, keys)
		}
	}
	return ix
}

// match returns the positions of the values of k that equal one of vals,
// as [legacyvalue.EqualsString] compares a value with a string, in the order
// of the table.
func (k mappingKey) match(vals []jsonvalue.Value) []int {
	var at []int
	for _, v := range vals {
		switch x := v.(type) {
		case nil:
		case jsonvalue.Number:
			if d, ok := jsonvalue.ParseBigDecimal(legacyvalue.NumberText(x)); ok {
				at = append(at, k.byNumber[d]...)
			}
		case []jsonvalue.Value, *jsonvalue.Object:
			at = append(at, k.byText[legacyvalue.Fold(legacyvalue.StructureText(x))]...)
		default:
			at = append(at, k.byText[legacyvalue.Fold(legacyvalue.Text(x))]...)
		}
	}
	slices.Sort(at)
	return slices.Compact(at)
}

// decodeMapping reads a customMapping or productMapping as policyir keeps
// it, nil for an empty or unreadable one.
func decodeMapping(text string) jsonvalue.Value {
	if text == "" {
		return nil
	}
	v, err := jsonvalue.Decode([]byte(text))
	if err != nil {
		return nil
	}
	return v
}

// mappingErrorStates are the states of a key's attribute that make
// subject.permissions ERROR (mapping_key_error=ERR); any other state
// without a value grants nothing (mapping_key_nonvalue=EMPTY).
var mappingErrorStates = map[spectables.State]bool{
	spectables.StateError: true, spectables.StateScalarOdd: true, spectables.StateSingleOdd: true,
	spectables.StateScopeOutside: true,
}

// mappingKeyValues returns the values of the subject attribute a mapping
// key names, and whether its state makes subject.permissions fail. A key
// over subject.permissions itself grants nothing (mapping_self_key=EMPTY).
// Any other key reads the name an operand of a condition reads
// ([policyir.SubjectOperand]): a built-in attribute from the subject's token,
// subject.permissionScope.<key> as read outside an iterate's pass, and any
// other name from the PIP the tenant declares under it, ABSENT where it
// declares none.
func (m *Module) mappingKeyValues(key string, req *Request) ([]jsonvalue.Value, bool) {
	name, ok := strings.CutPrefix(key, "subject.")
	if !ok || name == "permissions" || strings.HasPrefix(name, "permissions.") {
		return nil, false
	}
	var v Resolved
	switch o := policyir.SubjectOperand(key).(type) {
	case policyir.Subject:
		switch {
		case o.Key != "":
			v = Resolved{State: spectables.StateScopeOutside}
		case o.Attr == policyir.SubjectIsM2M:
			v = Resolved{State: spectables.StateValue, Value: req.M2M}
		default:
			var ok bool
			if v, ok = req.Values[specKey("subj", name)]; !ok {
				v = Resolved{State: spectables.StateAbsent}
			}
		}
	default:
		decl, ok := m.pips(key)
		switch {
		case !ok || decl.Isolated != "":
			if ok {
				v = Resolved{State: spectables.StateError}
			} else {
				v = Resolved{State: spectables.StateAbsent}
			}
		case decl.Type == policyir.PIPMapping:
			return nil, false
		case decl.Type == policyir.PIPToken:
			v = tokenPIP(decl, req.Claims)
		case decl.Type == policyir.PIPHeader:
			v = headerPIP(decl, req.Headers)
		default:
			// a GENERAL or FILTERED PIP, which the export refuses as a key,
			// and a PERMISSION_SCOPE PIP, which a reference cannot read
			v = Resolved{State: spectables.StateError}
		}
	}
	if name == "roles" && v.State == spectables.StateValue {
		if l, ok := v.Value.([]jsonvalue.Value); ok && len(l) == 0 {
			v = Resolved{State: spectables.StateAbsent}
		}
	}
	switch v.State {
	case spectables.StateValue:
		if l, ok := v.Value.([]jsonvalue.Value); ok {
			return l, false
		}
		return []jsonvalue.Value{v.Value}, false
	case spectables.StateEmptyColl:
		return nil, false
	}
	return nil, mappingErrorStates[v.State]
}
