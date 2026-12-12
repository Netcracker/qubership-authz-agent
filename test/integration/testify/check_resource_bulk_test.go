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

//go:build integration

package runtimetest

import (
	"fmt"
)

func (s *RuntimeSuite) TestCheckResourceBulk() {
	s.Step("check_resource_bulk.owner_mismatch.denied", func() {
		h := incomingTokenHeader(s.validOrderReaderToken)
		body := []map[string]interface{}{
			{"id": "item-1", "type": "ORDER", "operation": "READ", "resource": map[string]interface{}{"ownerId": "no-match"}},
			{"id": "item-2", "type": "ORDER", "operation": "READ", "resource": map[string]interface{}{"ownerId": "also-no"}},
		}
		code, b := s.post("/access/v1/check/resource/bulk", h, body)
		s.Require().Equal(200, code)
		s.Assert().Equal("[]", bodyStr(b))
	})

	s.Step("check_resource_bulk.unknown_type.denied", func() {
		h := incomingTokenHeader(s.validAdminToken)
		body := []map[string]interface{}{
			{"id": "denied-invoice", "type": "INVOICE", "operation": "READ", "resource": map[string]interface{}{}},
		}
		code, b := s.post("/access/v1/check/resource/bulk", h, body)
		s.Require().Equal(200, code)
		s.Assert().Equal("[]", bodyStr(b))
	})

	s.Step("check_resource_bulk.empty_array", func() {
		h := incomingTokenHeader(s.validAdminToken)
		code, b := s.post("/access/v1/check/resource/bulk", h, []interface{}{})
		s.Require().Equal(200, code)
		s.Assert().Equal("[]", bodyStr(b))
	})

	s.Step("check_resource_bulk.null_body.400", func() {
		h := incomingTokenHeader(s.validAdminToken)
		code, b := s.postRaw("/access/v1/check/resource/bulk", h, nil)
		s.Require().Equal(400, code)
		s.Assert().Equal("bad request", jsonObj(b)["message"])
	})

	s.Step("check_resource_bulk.response_is_array", func() {
		h := incomingTokenHeader(s.validAdminToken)
		body := []map[string]interface{}{
			{"id": "item-1", "type": "ORDER", "operation": "READ", "resource": map[string]interface{}{}},
		}
		code, b := s.post("/access/v1/check/resource/bulk", h, body)
		s.Require().Equal(200, code)
		arr := jsonArr(b)
		s.Assert().NotNil(arr, "response must be a JSON array")
	})

	// bulkOpen is a bulk request of n items of a type every caller may read.
	bulkOpen := func(n int) []map[string]interface{} {
		items := make([]map[string]interface{}, n)
		for i := 1; i <= n; i++ {
			items[i-1] = map[string]interface{}{
				"id": fmt.Sprintf("bulk-%d", i), "type": "BULK_OPEN", "operation": "READ",
				"resource": map[string]interface{}{"id": fmt.Sprintf("bulk-open-%d", i)},
			}
		}
		return items
	}

	s.Step("check_resource_bulk.large_1000", func() {
		h := incomingTokenHeader(s.validAdminToken)
		code, b := s.post("/access/v1/check/resource/bulk", h, bulkOpen(1000))
		s.Require().Equal(200, code)
		result := jsonStrArr(b)
		s.Require().Len(result, 1000)
		s.Assert().Equal("bulk-1", result[0])
		s.Assert().Equal("bulk-1000", result[999])
	})

	// The agent refuses a check request of more than 1000 items, a limit
	// legacy does not have. The step checks that the message names the limit,
	// not its wording, which the unit tests of the agent pin.
	s.Step("check_resource_bulk.over_1000.400", func() {
		h := incomingTokenHeader(s.validAdminToken)
		code, b := s.postRaw("/access/v1/check/resource/bulk", h, bulkOpen(1001))
		s.Require().Equal(400, code)
		msg, _ := jsonObj(b)["message"].(string)
		s.Assert().Regexp(`(^|\D)1000(\D|$)`, msg, "the refusal of 1001 items names the limit; got: %s", msg)
	})

	s.Step("check_resource_bulk.no_token.401", func() {
		body := []map[string]interface{}{
			{"id": "item-1", "type": "ORDER", "operation": "READ", "resource": map[string]interface{}{}},
		}
		code, b := s.post("/access/v1/check/resource/bulk", jsonHeader(), body)
		s.Require().Equal(401, code)
		s.Assert().NotEmpty(jsonObj(b)["message"], "legacy 401 must include message")
	})

	s.Step("check_resource_bulk.no_id_empty", func() {
		h := incomingTokenHeader(s.validAdminToken)
		body := []map[string]interface{}{
			{"type": "ORDER", "operation": "READ", "resource": map[string]interface{}{}},
		}
		code, _ := s.post("/access/v1/check/resource/bulk", h, body)
		s.Require().Equal(200, code)
	})

	s.Step("check_resource_bulk.missing_type_op.400", func() {
		h := incomingTokenHeader(s.validAdminToken)
		body := []map[string]interface{}{
			{"id": "item-1", "resource": map[string]interface{}{}},
		}
		code, b := s.postRaw("/access/v1/check/resource/bulk", h, body)
		s.Require().Equal(400, code)
		s.Assert().Equal("The request 'type' cannot be empty", jsonObj(b)["message"])
	})

	s.Step("check_resource_bulk.duplicate_ids.400", func() {
		h := incomingTokenHeader(s.validAdminToken)
		body := []map[string]interface{}{
			{"id": "dup-1", "type": "ORDER", "operation": "READ", "resource": map[string]interface{}{}},
			{"id": "dup-1", "type": "ORDER", "operation": "DELETE", "resource": map[string]interface{}{}},
		}
		code, b := s.post("/access/v1/check/resource/bulk", h, body)
		s.Require().Equal(400, code)
		s.Assert().Contains(jsonObj(b)["message"], "Duplicate resource id")
		doc, _, err := LoadSpec()
		s.Require().NoError(err)
		resp := doc.Paths.Find("/access/v1/check/resource/bulk").Post.Responses.Value("400").Value
		example := resp.Content["application/json"].Examples["duplicate_id"]
		s.Require().NotNil(example, "duplicate_id example for a bulk request")
		s.Assert().Equal(example.Value.Value, jsonObj(b), "duplicate_id example for a bulk request")
	})

	s.Step("check_resource_bulk.unknown_tenant_id.403", func() {
		h := incomingTokenHeader(s.validOrderReaderToken)
		body := []map[string]interface{}{
			{"id": "item-1", "type": "ORDER", "operation": "READ", "resource": map[string]interface{}{"ownerId": "no-match"}},
		}
		code, b := s.post("/access/v1/check/resource/bulk?tenant_id=some-other-tenant", h, body)
		s.Require().Equal(403, code)
		s.Assert().Equal("", bodyStr(b))
	})

	s.Step("check_resource_bulk.wrong_address.404", func() {
		h := incomingTokenHeader(s.validAdminToken)
		body := []map[string]interface{}{
			{"id": "item-1", "type": "ORDER", "operation": "READ", "resource": map[string]interface{}{}},
		}
		code, b := s.post("/access/v1/check/resource/bul", h, body)
		s.Require().Equal(404, code)
		s.Assert().Equal("not found", jsonObj(b)["message"])
	})
}
