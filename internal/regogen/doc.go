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

// Package regogen translates the policy tree of one tenant into Rego: one
// module that answers check/resource ([Generate]) and one that answers
// check/filter ([GenerateFilter]).
//
// # Profile
//
// The modules answer as the profile agent of the executable specification
// does: the legacy service's answers, less the defects the agent does not
// repeat. Each comparison of a condition is generated from the cell of the
// profile's tables ([spectables.Table]) for its operator, its operand kinds,
// and its place; a cell the generator has no template for rejects the tenant
// ([RejectedError]).
//
// # Rails
//
// A comparison has two rails: the requests on which it is true and those on
// which it is false. A request on neither rail leaves it undefined, as
// resource.a == 'x' is on a request whose resource has no field a. A
// condition combines the rails of its comparisons, so it is true, false, or
// undefined on a request too. A node has a third rail, the failed rail: the
// requests on which a node at or below it fails as a source, as the section
// Failing as a source defines it, where its target lets it apply.
//
// # Bounds
//
// A rule, a policy, or a set evaluates to permit, deny, or not applicable.
// Where an undefined comparison decides the outcome, the module cannot pick
// one, so a node has two bounds: lo, the outcome where every undefined
// comparison counts against permit, and hi, where it counts for it. An
// undefined target over a failed source counts against permit in both
// bounds, except in the hi bound of a set or a policy the agent cannot
// evaluate, and of the nodes above it as far as their algorithms let its
// permit through. allow
// holds where the lo bound of the root is permit and no node is on the
// failed rail; the decision is unknown where only the hi bound is permit, or
// where a node is on the failed rail.
//
// # Passes
//
// An iterate set over subject.permissionScope evaluates its policies once per
// element of the scope; one such evaluation is a pass, and the iterate
// combines the passes by its algorithm, as a set combines its children.
//
// # Failing as a source
//
// A PIP whose call failed fails as a source: a rule that applies and whose
// condition the failed value leaves undefined denies the resource, whatever
// the other rules give. An undeclared PIP and an iterate whose permission
// scope failed fail in the same way where they are reached. A set or a
// policy the agent cannot evaluate, such as a set the legacy service never
// evaluates, does not fail as a source: its bounds are deny and permit, so
// it denies the resource only where the answer depends on it. [Failure]
// lists the parts of both kinds.
package regogen
