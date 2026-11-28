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

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"authz-agent/internal/policyir"
)

// ── Simplified input types ────────────────────────────────────────────────────

// simplifiedPolicy is an access-control simplified policy, with the fields
// the stub uses for v3 export conversion. Its filter predicates are the two
// access-control reads: rsqlPredicate, and the mongodbPredicate of
// predicates. A top-level sqlPredicate, mongodbPredicate, predicate, or
// querydslPredicate is accepted and ignored, as access-control ignores it.
type simplifiedPolicy struct {
	// Tenant is the tenant that uploaded the policy, from the request.
	Tenant string `json:"-"`
	// Domain is the domain the policy was uploaded to, from the request.
	Domain        string `json:"-"`
	Component     string `json:"component"`
	ResourceType  string `json:"resourceType"`
	Operation     string `json:"operation"`
	Condition     any    `json:"condition,omitempty"`
	RSQLPredicate string `json:"rsqlPredicate,omitempty"`
	// Predicates is the predicates object, whose mongodbPredicate is the
	// mongodb predicate of the policy, or a text read as that predicate.
	Predicates json.RawMessage `json:"predicates,omitempty"`
	Roles      []any           `json:"roles,omitempty"`
}

// mongodbPredicate is the mongodb predicate of p: the mongodbPredicate of its
// predicates object as the text the upload binds it to, or its predicates
// text; "" for none.
func (p simplifiedPolicy) mongodbPredicate() string {
	var text string
	if json.Unmarshal(p.Predicates, &text) == nil && text != "" {
		return text
	}
	var nested map[string]any
	d := json.NewDecoder(bytes.NewReader(p.Predicates))
	d.UseNumber()
	if d.Decode(&nested) == nil {
		return jsonText(nested["mongodbPredicate"])
	}
	return ""
}

// simplifiedPIP is an access-control simplified PIP, with the fields the
// stub uses for v3 export conversion.
type simplifiedPIP struct {
	// Tenant is the tenant that uploaded the PIP, from the request.
	Tenant            string                     `json:"-"`
	Name              string                     `json:"name"`
	PipType           string                     `json:"pipType,omitempty"`
	URL               string                     `json:"url,omitempty"`
	HTTPMethod        string                     `json:"httpMethod,omitempty"`
	Header            string                     `json:"header,omitempty"`
	Claim             string                     `json:"claim,omitempty"`
	BeanName          string                     `json:"beanName,omitempty"`
	DefaultValue      json.RawMessage            `json:"defaultValue,omitempty"`
	Domain            string                     `json:"domain,omitempty"`
	RequestAttributes map[string]json.RawMessage `json:"requestAttributes,omitempty"`
	Headers           json.RawMessage            `json:"headers,omitempty"`
	Type              string                     `json:"type,omitempty"`
	JsonPath          string                     `json:"jsonPath,omitempty"`
	ResourceType      string                     `json:"resourceType,omitempty"`
	ProductMapping    json.RawMessage            `json:"productMapping,omitempty"`
	CustomMapping     json.RawMessage            `json:"customMapping,omitempty"`
	Cacheable         json.RawMessage            `json:"cacheable,omitempty"`
	CachePeriod       json.RawMessage            `json:"cachePeriod,omitempty"`

	// ── PDP contract extension (authz-agent-ADR-0066..0069) ──────────────
	// These four fields do NOT exist in access-control: its authoritative
	// PolicyInformationPointJson has no query/body/timeoutSeconds/response, and
	// its thick client sends requestAttributes as the body, extracts with
	// jsonPath and applies one global timeout. They are authz-agent's
	// generalisation of PIP invocation.
	//
	// The stub carries them anyway, deliberately: it is the only policy source a
	// test can drive end to end, and without them the extension has no delivery
	// path to be tested over. That makes the stub a SUPERSET of access-control
	// here — an intentional divergence, and the one place in this repo where the
	// stub is knowingly not a faithful double. Anything asserted through these
	// fields proves the agent works, not that access-control would agree.
	//
	// Kept as raw JSON where the shape is polymorphic so the stub neither
	// validates nor reshapes them: it is a pipe, and the agent owns the contract.
	Query          map[string]string `json:"query,omitempty"`
	Body           json.RawMessage   `json:"body,omitempty"`
	TimeoutSeconds *int              `json:"timeoutSeconds,omitempty"`
	Response       json.RawMessage   `json:"response,omitempty"`
}

// ── V3 export shapes ──────────────────────────────────────────────────────────

type v3PolicySetsResponse struct {
	Hash                      string        `json:"hash"`
	LastModificationTimestamp string        `json:"lastModificationTimestamp"`
	PolicySets                []v3PolicySet `json:"policySets"`
}

type v3PolicySet struct {
	PolicySetID        string     `json:"policySetId"`
	Name               string     `json:"name"`
	Type               string     `json:"type"`
	Domain             string     `json:"domain"`
	Component          string     `json:"component"`
	Status             string     `json:"status"`
	Target             string     `json:"target"`
	CombiningAlgorithm string     `json:"combiningAlgorithm"`
	TenantID           string     `json:"tenantId"`
	Policies           []v3Policy `json:"policies"`
}

type v3Policy struct {
	PolicyID           string   `json:"policyId"`
	Target             string   `json:"target"`
	CombiningAlgorithm string   `json:"combiningAlgorithm"`
	Rules              []v3Rule `json:"rules"`
}

type v3Rule struct {
	RuleID           string  `json:"ruleId"`
	Name             string  `json:"name"`
	Target           string  `json:"target"`
	Condition        *string `json:"condition"`
	Effect           string  `json:"effect"`
	RSQLPredicate    string  `json:"rsqlPredicate,omitempty"`
	SQLPredicate     string  `json:"sqlPredicate,omitempty"`
	MongoDBPredicate string  `json:"mongodbPredicate,omitempty"`
	Predicate        string  `json:"predicate,omitempty"`
}

type v3PIPsResponse struct {
	Hash                      string  `json:"hash"`
	LastModificationTimestamp string  `json:"lastModificationTimestamp"`
	PIPs                      []v3PIP `json:"pips"`
}

type v3PIP struct {
	Name              string                     `json:"name"`
	PipType           string                     `json:"pipType"`
	URL               string                     `json:"url,omitempty"`
	HTTPMethod        string                     `json:"httpMethod,omitempty"`
	Header            string                     `json:"header,omitempty"`
	Claim             string                     `json:"claim,omitempty"`
	BeanName          string                     `json:"beanName,omitempty"`
	DefaultValue      json.RawMessage            `json:"defaultValue,omitempty"`
	Domain            string                     `json:"domain"`
	TenantID          string                     `json:"tenantId"`
	Type              string                     `json:"type,omitempty"`
	JsonPath          string                     `json:"jsonPath,omitempty"`
	RequestAttributes map[string]json.RawMessage `json:"requestAttributes,omitempty"`
	Headers           json.RawMessage            `json:"headers,omitempty"`
	ResourceType      string                     `json:"resourceType,omitempty"`
	ProductMapping    json.RawMessage            `json:"productMapping,omitempty"`
	CustomMapping     json.RawMessage            `json:"customMapping,omitempty"`
	Cacheable         json.RawMessage            `json:"cacheable,omitempty"`
	CachePeriod       json.RawMessage            `json:"cachePeriod,omitempty"`

	// Extension fields, mirrored from the northbound shape — see the note on
	// simplifiedPIP. Real access-control never emits these.
	Query          map[string]string `json:"query,omitempty"`
	Body           json.RawMessage   `json:"body,omitempty"`
	TimeoutSeconds *int              `json:"timeoutSeconds,omitempty"`
	Response       json.RawMessage   `json:"response,omitempty"`
}

// ── Conversion: simplified → v3 ──────────────────────────────────────────────

// toV3PolicySets converts simplified policies into v3 policy sets, in the
// shape the PAP exports them and [policyir.FromRegular] reads back as a
// [policyir.SimplifiedGroup]: a set per (upload domain, component,
// resourceType), a policy per operation in it, and an ALLOW rule per uploaded
// policy, in upload order.
func toV3PolicySets(items []simplifiedPolicy) []v3PolicySet {
	// legacy keeps the policies of two domains in two sets, and so in two
	// filter groups
	type psKey struct{ tenant, upload, domain, resourceType string }
	var psOrder []psKey
	// byOperation holds, per set, the operations in first-seen order and the
	// policies of each
	type byOperation struct {
		order    []string
		policies map[string][]simplifiedPolicy
	}
	sets := map[psKey]*byOperation{}
	for _, p := range items {
		pk := psKey{tenant: p.Tenant, upload: p.Domain, domain: p.Component, resourceType: p.ResourceType}
		ops := sets[pk]
		if ops == nil {
			ops = &byOperation{policies: map[string][]simplifiedPolicy{}}
			sets[pk] = ops
			psOrder = append(psOrder, pk)
		}
		if _, seen := ops.policies[p.Operation]; !seen {
			ops.order = append(ops.order, p.Operation)
		}
		ops.policies[p.Operation] = append(ops.policies[p.Operation], p)
	}

	result := make([]v3PolicySet, 0, len(psOrder))
	for _, pk := range psOrder {
		ops := sets[pk]
		v3Policies := make([]v3Policy, 0, len(ops.order))
		for pi, op := range ops.order {
			var v3Rules []v3Rule
			for ri, p := range ops.policies[op] {
				condition := conditionString(p.Condition)
				var condPtr *string
				if condition != "" {
					condPtr = &condition
				}
				v3Rules = append(v3Rules, v3Rule{
					RuleID:           fmt.Sprintf("rule-%d-%d", pi, ri),
					Name:             fmt.Sprintf("rule-%s-%s", op, condition),
					Target:           simplifiedRuleTarget(p.Roles),
					Condition:        condPtr,
					Effect:           "ALLOW",
					RSQLPredicate:    p.RSQLPredicate,
					MongoDBPredicate: p.mongodbPredicate(),
				})
			}
			v3Policies = append(v3Policies, v3Policy{
				PolicyID:           fmt.Sprintf("policy-%d", pi),
				Target:             policyir.SimplifiedPolicyTarget(op),
				CombiningAlgorithm: "DENY_UNLESS_PERMIT",
				Rules:              v3Rules,
			})
		}

		// each part escaped, so that no two keys of one tenant share an id:
		// the agent isolates every set whose id another set of the tenant
		// repeats
		id := "ps-" + url.PathEscape(pk.upload) + "/" + url.PathEscape(pk.domain) + "/" + url.PathEscape(pk.resourceType)
		result = append(result, v3PolicySet{
			PolicySetID:        id,
			Name:               fmt.Sprintf("%s-%s policy set", pk.domain, pk.resourceType),
			Type:               "SIMPLIFIED",
			Domain:             pk.domain,
			Component:          pk.domain,
			Status:             "ACTIVE",
			Target:             policyir.SimplifiedSetTarget(pk.resourceType),
			CombiningAlgorithm: "DENY_UNLESS_PERMIT",
			TenantID:           pk.tenant,
			Policies:           v3Policies,
		})
	}
	return result
}

// toV3PIPs converts simplified PIPs to v3 export shape.
func toV3PIPs(items []simplifiedPIP) []v3PIP {
	result := make([]v3PIP, 0, len(items))
	for _, p := range items {
		domain := p.Domain
		if domain == "" {
			domain = "default"
		}
		result = append(result, v3PIP{
			Name:              p.Name,
			PipType:           p.PipType,
			URL:               p.URL,
			HTTPMethod:        p.HTTPMethod,
			Header:            p.Header,
			Claim:             p.Claim,
			BeanName:          p.BeanName,
			DefaultValue:      p.DefaultValue,
			Domain:            domain,
			TenantID:          p.Tenant,
			Type:              p.Type,
			JsonPath:          p.JsonPath,
			RequestAttributes: p.RequestAttributes,
			Headers:           p.Headers,
			ResourceType:      p.ResourceType,
			ProductMapping:    p.ProductMapping,
			CustomMapping:     p.CustomMapping,
			Cacheable:         p.Cacheable,
			CachePeriod:       p.CachePeriod,
			Query:             p.Query,
			Body:              p.Body,
			TimeoutSeconds:    p.TimeoutSeconds,
			Response:          p.Response,
		})
	}
	return result
}

// simplifiedRuleTarget is the rule target the PAP writes for a simplified
// policy of roles: subject.roles CONTAINS ANY 'r1','r2', a list even for one
// role.
func simplifiedRuleTarget(roles []any) string {
	quoted := make([]string, len(roles))
	for i, r := range roles {
		quoted[i] = "'" + jsonText(r) + "'"
	}
	return "subject.roles CONTAINS ANY " + strings.Join(quoted, ",")
}

// conditionString converts a condition value (any) to a string.
// A nil/absent condition maps to "".
func conditionString(cond any) string {
	if cond == nil {
		return ""
	}
	switch v := cond.(type) {
	case string:
		return v
	case bool:
		if v {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprintf("%v", cond)
	}
}
