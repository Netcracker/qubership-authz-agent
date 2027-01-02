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
	"bytes"
	"compress/gzip"
	"net/http"
)

func (s *RuntimeSuite) TestRequestBodyLimit() {
	s.Step("check.body_over_4_mib.413", func() {
		// A small wire body lets the client finish writing before the
		// server sends 413 and closes the connection. check/filter reads no
		// body, so the agent does not decode one there.
		var body bytes.Buffer
		w := gzip.NewWriter(&body)
		_, err := w.Write(bytes.Repeat([]byte(" "), (4<<20)+1))
		s.Require().NoError(err)
		s.Require().NoError(w.Close())
		headers := incomingTokenHeader(s.validAdminToken)
		headers["Content-Encoding"] = "gzip"
		for _, path := range []string{
			"/access/v1/check/resource",
			"/access/v1/check/resource/bulk",
			"/access/v1/check/resource/bulk/operations",
			"/access/v2/check/resource",
			"/access/v2/check/resource/bulk/operations",
			"/preview/v1/check/resource/bulk/operations",
			"/preview/v2/check/resource/bulk/operations",
		} {
			s.Run(path, func() {
				code, response := s.postRaw(path, headers, body.Bytes())
				s.Assert().Equal(http.StatusRequestEntityTooLarge, code, "POST %s", path)
				s.Assert().Equal("Request Entity Too Large", string(response), "POST %s", path)
			})
		}
	})
}
