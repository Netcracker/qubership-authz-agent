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
	"cmp"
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
// the attribute whose text equals a key of the table ignoring case
// ([mappingIndex.match]) grants the permissions listed under it, in the order the tables list them,
// where a permission is left out when an earlier one has the same [pyKey].
// productMapping counts only when no MAPPING PIP has a customMapping that is
// an object, empty or not, or any other value Python counts true; such a
// value grants nothing itself. A tenant without a MAPPING
// PIP gives ABSENT, and one whose tables grant nothing EMPTY_COLL. A key
// whose attribute is ERROR, or a list or a scalar the PIP's type does not
// give, makes the whole value ERROR, and so does a key
// subject.permissionScope.<key>, which has no value outside an iterate
// (SCOPE_OUTSIDE). Any other key without a value grants nothing.
//
// The knobs of the agent profile this follows: assigned_grants=mapping (the
// export lists assigned permissions as MAPPING), mapping_names=any,
// mapping_key_kinds=any, mapping_self_key=EMPTY, mapping_key_error=ERR,
// mapping_key_nonvalue=EMPTY, permissions_without_mapping=ABSENT,
// product_mapping_only_without_custom=true, custom_mapping_empty_counts=true,
// roles_empty=ABSENT, scope_outside_iterate=SCOPE_OUTSIDE.
//
// The tables are decoded and indexed by attribute once per module
// ([mappingIndex]), and a request reads each attribute once, so it costs time
// linear in the values of the subject's attributes and in the permissions
// granted, not in the product of the tables and an attribute's values.
func (m *Module) permissions(req *Request) Resolved {
	if len(m.mappings) == 0 {
		return Resolved{State: spectables.StateAbsent}
	}
	m.mapOnce.Do(func() { m.mapIx = newMappingIndex(m.mappings) })
	failed := false
	var perms []jsonvalue.Value
	seen := map[string]bool{}
	var hits []mappingHit
	for _, attr := range m.mapIx.attrs {
		vals, fail := m.mappingKeyValues(attr, req)
		failed = failed || fail
		hits = append(hits, m.mapIx.match(attr, vals)...)
	}
	slices.SortFunc(hits, compareHits)
	for _, h := range hits {
		for _, g := range m.mapIx.tables[h.table][h.key][h.pos] {
			if pk := pyKey(g); !seen[pk] {
				seen[pk] = true
				perms = append(perms, g)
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
// customMapping that counts. Each table holds its keys in order, and each key
// the permissions each of its values grants, in the order the table lists
// the values, nil where the table gives no list.
type mappingIndex struct {
	tables [][][][]jsonvalue.Value
	// attrs lists each subject attribute a key names, once.
	attrs []string
	// byAttr finds, by attribute and folded text, the values with that text
	// of every key that names the attribute.
	byAttr map[string]map[string][]mappingHit
}

// mappingHit is one value of a mapping table: the position of the table,
// of the key in the table, and of the value under the key.
type mappingHit struct{ table, key, pos int }

// compareHits orders hits as [Module.permissions] reads the grants: by table,
// then by key, then by value.
func compareHits(a, b mappingHit) int {
	return cmp.Or(cmp.Compare(a.table, b.table), cmp.Compare(a.key, b.key), cmp.Compare(a.pos, b.pos))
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
	ix := &mappingIndex{byAttr: map[string]map[string][]mappingHit{}}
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
			var keys [][][]jsonvalue.Value
			for _, attr := range obj.Keys() {
				byText, ok := ix.byAttr[attr]
				if !ok {
					byText = map[string][]mappingHit{}
					ix.byAttr[attr] = byText
					ix.attrs = append(ix.attrs, attr)
				}
				var grants [][]jsonvalue.Value
				t, _ := obj.Get(attr)
				if table, ok := t.(*jsonvalue.Object); ok {
					for i, val := range table.Keys() {
						granted, _ := table.Get(val)
						list, _ := granted.([]jsonvalue.Value)
						grants = append(grants, list)
						f := legacyvalue.Fold(val)
						byText[f] = append(byText[f], mappingHit{len(ix.tables), len(keys), i})
					}
				}
				keys = append(keys, grants)
			}
			ix.tables = append(ix.tables, keys)
		}
	}
	return ix
}

// match returns the values of the keys that name attr whose text equals the text
// of one of vals ignoring case: a scalar by its [legacyvalue.Text], so the
// number 5.0 matches the value "5.0" and not "5", a list or an object by its
// [legacyvalue.StructureText], and null nothing. A text two values share
// adds its hits once.
func (ix *mappingIndex) match(attr string, vals []jsonvalue.Value) []mappingHit {
	byText := ix.byAttr[attr]
	var hits []mappingHit
	seen := map[string]bool{}
	for _, v := range vals {
		var f string
		switch x := v.(type) {
		case nil:
			continue
		case []jsonvalue.Value, *jsonvalue.Object:
			f = legacyvalue.Fold(legacyvalue.StructureText(x))
		default:
			f = legacyvalue.Fold(legacyvalue.Text(x))
		}
		if !seen[f] {
			seen[f] = true
			hits = append(hits, byText[f]...)
		}
	}
	return hits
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
