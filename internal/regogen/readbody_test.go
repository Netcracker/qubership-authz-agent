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
	"errors"

	"authz-agent/internal/jsonvalue"
)

// The tests read a request body as a check/resource request carries it; the
// agent builds [Body] from the request it has parsed.

// ReadBody reads the body of a check/resource request, which must be a JSON
// object. The resource type is the member type, or the member resourceType
// where type is absent, null, false, or an empty string, list, or object.
// A number in type is the resource type whatever its value.
func ReadBody(data []byte) (Body, error) {
	v, err := jsonvalue.Decode(data)
	if err != nil {
		return Body{}, err
	}
	o, ok := v.(*jsonvalue.Object)
	if !ok {
		return Body{}, errors.New("the body of the request is not a JSON object")
	}
	return BodyOf(o), nil
}

// BodyOf returns the body that the object o of a request holds, as
// [ReadBody] reads it.
func BodyOf(o *jsonvalue.Object) Body {
	var b Body
	b.Operation, _ = o.Get("operation")
	b.ResourceType, _ = o.Get("type")
	if empty(b.ResourceType) {
		b.ResourceType, _ = o.Get("resourceType")
	}
	b.Resource, b.HasResource = o.Get("resource")
	return b
}

// empty reports whether the member type gives way to resourceType. The rule
// is the truth of a value in the specification's model, where a number is
// its text and so never empty.
func empty(v jsonvalue.Value) bool {
	switch v := v.(type) {
	case nil:
		return true
	case bool:
		return !v
	case string:
		return v == ""
	case []jsonvalue.Value:
		return len(v) == 0
	case *jsonvalue.Object:
		return v.Len() == 0
	}
	return false
}

// Placeholders returns the keys of the subject's operands that the request
// of a GENERAL or FILTERED PIP of m reads from [Request.Values], besides the
// operands m reads itself.
func (m *Module) Placeholders() []string { return m.placeholders }
