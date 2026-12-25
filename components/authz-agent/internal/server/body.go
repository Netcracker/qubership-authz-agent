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
	"fmt"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/valyala/fasthttp"

	"authz-agent/internal/badrequest"
	"authz-agent/internal/token/verify"
)

// maxContentCodings is the most codings a Content-Encoding may name,
// identity aside. Each one is a pass over a body of up to the limit of the
// port, and a sender applies one coding, seldom two.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxContentCodings = 2

// errTooManyCodings refuses a Content-Encoding of more than
// [maxContentCodings] codings.
var errTooManyCodings = &badrequest.Error{Message: fmt.Sprintf("Content-Encoding lists more than %d codings. "+
	"Send the body with one of gzip, deflate, or br, or without compression.", maxContentCodings)}

// bodyHandler is a [checkHandler] that reads body, the body of the request.
type bodyHandler func(c *fiber.Ctx, caller *verify.Token, body []byte) error

// withBody is the handler of a check route that reads the body: it calls
// handle with the body as the sender wrote it, every coding of
// Content-Encoding undone. A route without it never decodes the body, so it
// answers whatever Content-Encoding says.
//
// It answers 400 for a coding the agent does not decode, more than
// [maxContentCodings] codings, or a body a coding cannot be undone from, and
// 413 where the body exceeds the limit of the port after any step. The
// request keeps its headers, which the policies read.
func (s *Server) withBody(handle bodyHandler) checkHandler {
	return func(c *fiber.Ctx, caller *verify.Token) error {
		if err := decodeBody(c); err != nil {
			if fe, ok := errors.AsType[*fiber.Error](err); ok {
				return fe
			}
			return s.refuse(c, err)
		}
		return handle(c, caller, c.BodyRaw())
	}
}

// decodeBody undoes the codings of Content-Encoding in the body of the
// request. RFC 9110 lists them in the order the sender applied them, so the
// last is undone first. All of them are read, and refused where the agent
// cannot undo them, before the first step runs.
func decodeBody(c *fiber.Ctx) error {
	codings, err := contentCodings(c.Request().Header.PeekAll(fiber.HeaderContentEncoding))
	if err != nil {
		return err
	}
	req, limit := c.Request(), c.App().Config().BodyLimit
	for i := len(codings) - 1; i >= 0; i-- {
		var body []byte
		switch codings[i] {
		case fiber.StrGzip:
			body, err = req.BodyGunzipWithLimit(limit)
		case fiber.StrDeflate:
			body, err = req.BodyInflateWithLimit(limit)
		case fiber.StrBr:
			body, err = req.BodyUnbrotliWithLimit(limit)
		}
		if errors.Is(err, fasthttp.ErrBodyTooLarge) {
			return fiber.ErrRequestEntityTooLarge
		}
		if err != nil {
			return fmt.Errorf("undo %s: %w: %w", codings[i], err, &badrequest.Error{
				Message: "The request body cannot be decoded as " + codings[i] + ". Check that Content-Encoding " +
					"lists the codings in the order they were applied, and send the complete body.",
			})
		}
		req.SetBodyRaw(body)
	}
	return nil
}

// contentCodings returns the codings the Content-Encoding header lines name,
// in order, each as gzip, deflate, or br. identity and empty list elements
// name no coding.
func contentCodings(lines [][]byte) ([]string, error) {
	var codings []string
	for _, line := range lines {
		for name := range strings.SplitSeq(string(line), ",") {
			name = strings.ToLower(strings.TrimSpace(name))
			switch name {
			case "", "identity":
				continue
			case fiber.StrGzip, "x-gzip":
				name = fiber.StrGzip
			case fiber.StrDeflate:
			case fiber.StrBr, fiber.StrBrotli:
				name = fiber.StrBr
			default:
				return nil, &badrequest.Error{Message: fmt.Sprintf("Content-Encoding names %.40q, a coding the "+
					"agent does not decode. Send the body with gzip, deflate, or br, or without compression.", name)}
			}
			if len(codings) == maxContentCodings {
				return nil, errTooManyCodings
			}
			codings = append(codings, name)
		}
	}
	return codings, nil
}
