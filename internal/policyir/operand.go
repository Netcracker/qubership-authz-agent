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

package policyir

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Operand is one side of a comparison. Its dynamic type is one of [Operation],
// [ResourceType], [Resource], [Subject], [PIPRef], [Entitled], [PassValue],
// [String], [Number], [Bool], [List], [Pattern], [RefusedSubject],
// or [Unsupported].
type Operand interface {
	operand()
}

// Literal is an element of a [List]: a [String], a [Number], or a [Bool].
type Literal interface {
	Operand
	literal()
}

// Operation is the operation of the request.
type Operation struct{}

// ResourceType is the resource type of the request.
type ResourceType struct{}

// Resource reads the resource of the request. Path is the path as written after
// the word resource: empty for the whole resource, otherwise starting with a dot
// or a bracket, such as ".a.b", "['x']", "[0]", "..id", or
// ".items[?(@.k == 'v')].length()". A path written without the resource prefix
// is a resource path too, and a frontend writes it here with its leading dot:
// ".a.b". A path written with the subject prefix never is: it is a
// [Subject], a [PIPRef], a [PassValue] inside an iterate, or a
// [RefusedSubject].
//
// Path is one that package jsonpath compiles; [NewCompare] checks it.
// TrailingDot reports a path written with one dot at its end, such as
// resource.a. or resource.l[0].: Path leaves the dot out, and legacy reads such a
// path as a state of its own instead of the path without the dot.
//
// Null reports the bare word null, the null literal, whose Path is ".null":
// it reads the member null of the resource as resource.null does, but the
// specification gives it the kind of a literal, so an absent member ends the
// rule where resource.null is an ordinary path.
type Resource struct {
	Path        string
	TrailingDot bool
	Null        bool
}

// SubjectAttr names a built-in attribute of the subject.
type SubjectAttr string

// The built-in subject attributes an operand reads. subject.entitledResources is
// read through [Entitled] only.
const (
	SubjectID              SubjectAttr = "id"
	SubjectName            SubjectAttr = "name"
	SubjectType            SubjectAttr = "type"
	SubjectServiceAccount  SubjectAttr = "serviceAccount"
	SubjectRoles           SubjectAttr = "roles"
	SubjectScopes          SubjectAttr = "scopes"
	SubjectPermissions     SubjectAttr = "permissions"
	SubjectIsM2M           SubjectAttr = "isM2M"
	SubjectPermissionScope SubjectAttr = "permissionScope"
)

var subjectAttrs = []SubjectAttr{
	SubjectID, SubjectName, SubjectType, SubjectServiceAccount, SubjectRoles, SubjectScopes,
	SubjectPermissions, SubjectIsM2M, SubjectPermissionScope,
}

// Subject reads a built-in subject attribute. Key is set for permissionScope
// and only for it, and is the text after "subject.permissionScope." as written:
// subject.permissionScope.a.b reads the key "a.b", and
// subject.permissionScope.a[0] the key "a[0]". Inside a pass of
// iterate a frontend writes subject.permissionScope.<key> as a [PassValue]
// instead. subject.permissionScope without a key is a [RefusedSubject].
type Subject struct {
	Attr SubjectAttr
	Key  string
}

// PIPRef reads the value of the PIP declared under Name, such as
// "subject.region". The name is the whole operand: subject.region.code reads
// the PIP named "subject.region.code", not a path into "subject.region".
//
// Filtered marks the right operand "subject.X FILTERED 'OP'": Name is then the
// declared "subject.X.filtered", and FilteredOperation is OP as written,
// possibly empty. FilteredOperation is empty when Filtered is unset.
//
// Name need not be declared: a reference to a PIP the tenant does not declare
// is a valid tree, and [Tree.PIP] reports it as missing.
type PIPRef struct {
	Name              string
	Filtered          bool
	FilteredOperation string
}

// Entitled is subject.entitledResources.of('ResourceType').as('As[0]', ...).
// As holds at least one name.
type Entitled struct {
	ResourceType string
	As           []string
}

// RefusedSubject is an operand written subject.<name> whose name is neither
// a built-in subject attribute, subject.permissionScope.<key>, nor a PIP name
// ([SubjectOperand]), such as subject.roles[0], subject.x-y, or
// subject.permissionScope without a key, on either side of a comparison. Text
// is the operand as written, with the FILTERED 'OP' after a permission scope
// without a key. A MATCH pattern written so stays a [Pattern]: legacy matches
// its text and reads neither the subject nor the resource.
// Legacy reads such an operand from the resource at the path it spells, so
// subject.roles[0] is .subject.roles[0] of the resource, except that it answers
// 400 for a permission scope without a key. The agent reads every
// subject.<name> operand from the subject and never from the resource, so a
// frontend isolates the policy, the set, or the set of simplified policies that
// holds one instead of evaluating it.
//
// ScopePIP marks an operand that names a PERMISSION_SCOPE PIP the tenant
// declares, whose name Text then is. Such a PIP gives its grants to an iterate
// and no value under its name. [ParseCondition], which knows no declaration,
// reads the operand as a [PIPRef]; [FromRegular] refuses it.
type RefusedSubject struct {
	Text     string
	ScopePIP bool
}

// bareScope is the permission scope written without a key.
const bareScope = "subject." + string(SubjectPermissionScope)

// Reason is why a condition with r is refused, with the ways to write what
// its author may have meant.
func (r RefusedSubject) Reason() string {
	if r.ScopePIP {
		return fmt.Sprintf("operand %s names a PERMISSION_SCOPE PIP, which gives no value by its name; write "+
			"subject.permissionScope.<key> inside a set with iterate, such as subject.permissionScope.region CONTAINS "+
			"resource.region", clip(r.Text))
	}
	if name, _, _ := strings.Cut(r.Text, " "); name == bareScope {
		return fmt.Sprintf("operand %s names nothing of the subject without a key; write subject.permissionScope.<key>, "+
			"such as subject.permissionScope.region CONTAINS resource.region", clip(r.Text))
	}
	return fmt.Sprintf("operand %s names no subject attribute, subject.permissionScope.<key>, or PIP; "+
		"write resource.%s to read the resource, or test a subject attribute by its name, "+
		"such as subject.roles CONTAINS 'admin'", clip(r.Text), clip(r.Text))
}

// PassValue reads the value the current pass of an iterate binds:
// subject.permissionScope inside the set whose [Iterate.Var] is Var, or inside
// a set nested in it. Key is the key of the assignment, as [Subject.Key] holds
// it.
type PassValue struct {
	Var string
	Key string
}

// String is a quoted string literal, without its quotes.
type String struct {
	Value string
}

// Number is a number literal. Text is the literal as written, so a decimal keeps
// its digits: "005", "-0.5", "12.30". [NewNumber] checks the syntax.
type Number struct {
	Text string
}

// Bool is a boolean literal.
type Bool struct {
	Value bool
}

// List is the right operand of IN, NOT IN, CONTAINS ANY, NOT CONTAINS ANY,
// IS SUBSET, and IS NOT SUBSET when it is written as literals. A single
// literal there is a list of one. Items are all strings, all numbers, or all
// booleans, and Raw is the list token as written when it has two or more
// items, empty otherwise. [NewList] checks both.
type List struct {
	Items []Literal
	Raw   string
}

// Pattern is the right operand of MATCH and NOT MATCH, as written: "/api/*",
// or the text of an attribute, such as "resource.*" or "subject.l[0]", which is
// not read.
type Pattern struct {
	Text string
	// Path is set when Text starts with "resource.": legacy reads it as a
	// resource path. The attribute is still not read, and the path text is
	// matched as written.
	Path bool
}

func (Operation) operand()      {}
func (ResourceType) operand()   {}
func (Resource) operand()       {}
func (Subject) operand()        {}
func (PIPRef) operand()         {}
func (Entitled) operand()       {}
func (PassValue) operand()      {}
func (String) operand()         {}
func (Number) operand()         {}
func (Bool) operand()           {}
func (List) operand()           {}
func (Pattern) operand()        {}
func (RefusedSubject) operand() {}
func (Unsupported) operand()    {}

func (String) literal() {}
func (Number) literal() {}
func (Bool) literal()   {}

// numberSyntax is the number literal the PAP accepts: 005 and -0.5 are numbers,
// -05, -0.0, -0.50, .5, 5., and 5e0 are not.
var numberSyntax = regexp.MustCompile(`^(?:[0-9]+(?:\.[0-9]+)?|-[1-9][0-9]*(?:\.[0-9]+)?|-0\.[0-9]*[1-9])$`)

// NewNumber returns the number literal written as text, or an error when the
// PAP refuses text as a number.
func NewNumber(text string) (Number, error) {
	if !numberSyntax.MatchString(text) {
		return Number{}, fmt.Errorf("number literal %q: not a number the PAP accepts", text)
	}
	return Number{Text: text}, nil
}

// NewList returns the list of items with its token raw. It returns an error
// when items is empty, mixes kinds, or holds an invalid number, and when raw is
// empty for two or more items or set for one.
func NewList(raw string, items ...Literal) (List, error) {
	l := List{Items: append([]Literal(nil), items...), Raw: raw}
	if err := validateList(l); err != nil {
		return List{}, err
	}
	return l, nil
}

func validateList(l List) error {
	if len(l.Items) == 0 {
		return errors.New("list: no items")
	}
	if len(l.Items) == 1 && l.Raw != "" {
		return fmt.Errorf("list: raw token %q on a list of one", l.Raw)
	}
	if len(l.Items) > 1 && l.Raw == "" {
		return errors.New("list: no raw token on a list of several items")
	}
	kind := ""
	for i, it := range l.Items {
		var k string
		switch v := it.(type) {
		case String:
			k = "string"
		case Number:
			k = "number"
			if _, err := NewNumber(v.Text); err != nil {
				return fmt.Errorf("list item %d: %w", i, err)
			}
		case Bool:
			k = "bool"
		default:
			return fmt.Errorf("list item %d: %T is not a literal", i, it)
		}
		if kind != "" && k != kind {
			return fmt.Errorf("list item %d: a %s in a list of %ss", i, k, kind)
		}
		kind = k
	}
	return nil
}

func validatePath(what, path string) error {
	if path == "" || path[0] == '.' || path[0] == '[' {
		return nil
	}
	return fmt.Errorf("%s path %q: starts with neither a dot nor a bracket", what, path)
}

func validateOperand(o Operand) error {
	switch v := o.(type) {
	case nil:
		return errors.New("operand: nil")
	case Operation, ResourceType, String, Bool:
		return nil
	case Resource:
		return validatePath("resource", v.Path)
	case Subject:
		return validateSubject(v)
	case PIPRef:
		if v.Name == "" {
			return errors.New("PIP reference: no name")
		}
		if v.Filtered && !strings.HasSuffix(v.Name, ".filtered") {
			return fmt.Errorf("PIP reference %q FILTERED: the name does not end with .filtered", v.Name)
		}
		if !v.Filtered && v.FilteredOperation != "" {
			return fmt.Errorf("PIP reference %q: an operation without FILTERED", v.Name)
		}
		return nil
	case Entitled:
		if len(v.As) == 0 {
			return errors.New("entitledResources: no names in as()")
		}
		return nil
	case PassValue:
		if v.Var == "" {
			return errors.New("pass value: no variable")
		}
		if v.Key == "" {
			return errors.New("pass value: no key")
		}
		return nil
	case Number:
		_, err := NewNumber(v.Text)
		return err
	case List:
		return validateList(v)
	case Pattern:
		if v.Text == "" {
			return errors.New("pattern: empty")
		}
		return nil
	case RefusedSubject:
		if !strings.HasPrefix(v.Text, "subject.") {
			return fmt.Errorf("refused subject operand %q: does not start with the subject prefix", v.Text)
		}
		return nil
	case Unsupported:
		return validateUnsupported(v)
	default:
		return fmt.Errorf("operand: unknown type %T", o)
	}
}

func validateSubject(s Subject) error {
	if !slices.Contains(subjectAttrs, s.Attr) {
		return fmt.Errorf("subject attribute %q: not a built-in attribute", s.Attr)
	}
	if s.Key != "" && s.Attr != SubjectPermissionScope {
		return fmt.Errorf("subject.%s: takes no key, got %q", s.Attr, s.Key)
	}
	if s.Key == "" && s.Attr == SubjectPermissionScope {
		return errors.New("subject.permissionScope: no key")
	}
	return nil
}

// ResourcePath returns the path the profile reads for a resource operand written
// with path: one that opens with a bracket, such as resource['x'], is a path
// from the member resource of the resource, resource.resource['x']
// (root_bracket=NESTED).
func ResourcePath(path string) string {
	if strings.HasPrefix(path, "[") {
		return ".resource" + path
	}
	return path
}
