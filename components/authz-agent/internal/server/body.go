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

package server

import (
	"errors"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/valyala/fasthttp"

	"authz-agent/internal/badrequest"
)

// decodeBody applies the wire limit to each decoding step, in the order
// Fiber reads the encodings. Handlers read BodyRaw so the original headers
// remain available to policies without triggering another decompression.
func (s *Server) decodeBody(c *fiber.Ctx) error {
	encodings := c.Get(fiber.HeaderContentEncoding)
	if encodings == "" {
		return c.Next()
	}
	req, limit := c.Request(), c.App().Config().BodyLimit
	for coding := range strings.SplitSeq(encodings, ",") {
		var body []byte
		var err error
		switch strings.TrimSpace(coding) {
		case fiber.StrGzip:
			body, err = req.BodyGunzipWithLimit(limit)
		case fiber.StrDeflate:
			body, err = req.BodyInflateWithLimit(limit)
		case fiber.StrBr, fiber.StrBrotli:
			body, err = req.BodyUnbrotliWithLimit(limit)
		default:
			return c.Next()
		}
		if errors.Is(err, fasthttp.ErrBodyTooLarge) {
			return fiber.ErrRequestEntityTooLarge
		}
		if err != nil {
			return s.refuse(c, &badrequest.Error{
				Message: "The request body cannot be decoded. Check Content-Encoding and send the complete body.",
			})
		}
		req.SetBodyRaw(body)
	}
	return c.Next()
}
