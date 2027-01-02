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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"authz-agent/internal/policyir"
)

// names gives the names of the modules of one tree, each to one node or one
// body: the IDs of the nodes ([names.node]), which start the names of their
// rules and the keys of their filter statuses, and the names of the rules and
// groups that any node may read ([names.hashed]).
//
// An ID joins its parts with _, and what follows a _ tells the parts apart. In
// a text of a policy it is a second _, x, or the h of a digest ([escapeID]). No
// other part starts with one of these: not the 4 hex digits of a short label
// ([setLabel]), not the depth of a copy of the tree, and not a step or a suffix
// of the generator. A new suffix that does would let the text of a policy read
// as it.
//
// Where two nodes or two bodies get one name nevertheless, a part of the
// generator breaks that grammar. The first such name stays in clash, which
// [Generate] and [GenerateFilter] return once the text of the module is
// written, since the writing adds names.
type names struct {
	nodes  map[string]nodePlace
	hashes map[string]string
	clash  error
}

func newNames() names {
	return names{nodes: map[string]nodePlace{}, hashes: map[string]string{}}
}

// node returns id, the ID of the node at where. It is called once for each
// node, so an ID it has given before is a clash.
func (n *names) node(id string, where nodePlace) string {
	if first, ok := n.nodes[id]; ok {
		n.report(id, policyir.Textf("%s and %s", first.text(), where.text()))
	} else {
		n.nodes[id] = where
	}
	return id
}

// hashed returns the name of a rule or a group that any node of the tenant
// may read: prefix, _, and the first 12 hex digits of the SHA-256 of key, the
// text of what it holds. The name depends on the content alone, so an edit
// elsewhere leaves it as it is. The exception is a key whose 12 digits
// another key has: it gets all 64 digits, and the generation fails where
// another key has these too ([names.report]).
func (n *names) hashed(prefix, key string) string {
	sum := sha256.Sum256([]byte(key))
	name := prefix + "_" + hex.EncodeToString(sum[:6])
	if other, ok := n.hashes[name]; ok && other != key {
		name = prefix + "_" + hex.EncodeToString(sum[:])
		if other, ok := n.hashes[name]; ok && other != key {
			n.report(name, policyir.Clip("two bodies with one SHA-256"))
			return name
		}
	}
	n.hashes[name] = key
	return name
}

// report records that holders share name, unless a clash is recorded already.
func (n *names) report(name string, holders policyir.Text) {
	if n.clash == nil {
		n.clash = errors.New(policyir.Textf("the generated module has one name, %s, for %s",
			policyir.Excerpt(name), holders).String())
	}
}

// sameBody reports whether a and b hold the same clauses in the same order.
func sameBody(a, b dnf) bool {
	return slices.EqualFunc(a, b, func(x, y clause) bool {
		return slices.EqualFunc(x, y, func(e, f expr) bool { return e.text == f.text })
	})
}

// maxEscaped is the most bytes of an escaped ID that [escapeID] keeps.
const maxEscaped = 64

// escapeID writes id as an identifier: letters and digits as they are, _ as
// __, and any other character as _x and its hex code and _, which reads back
// to the ID. Where that takes more than 64 bytes, escapeID keeps the
// characters whose escapes fit in 64 bytes and appends _h and the hex SHA-256
// of the whole ID, so the identifier stays under 140 bytes and two IDs still
// get two identifiers. After a whole escape, _h opens neither __ nor _x, so a
// cut identifier is no escape of another ID.
//
// The id must be valid UTF-8, as [policyir.Tree] holds it: two bytes outside
// UTF-8 have one escape.
func escapeID(id string) string {
	var b strings.Builder
	for _, r := range id {
		n := b.Len()
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '_':
			b.WriteString("__")
		default:
			fmt.Fprintf(&b, "_x%x_", r)
		}
		if b.Len() > maxEscaped {
			sum := sha256.Sum256([]byte(id))
			return b.String()[:n] + "_h" + hex.EncodeToString(sum[:])
		}
	}
	return b.String()
}
