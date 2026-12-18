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
	"bytes"
	"encoding/json"
	"mime"
	"net/http"

	"github.com/gofiber/fiber/v3"

	"authz-agent/components/authz-policy-admin/internal/model"
)

// encode returns the JSON encoding of v as json.Marshal does, except that it
// writes "<", ">", and "&" as they are, as the existing service writes them.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// sendJSON answers status with body, a JSON text, as application/json.
func sendJSON(c fiber.Ctx, status int, body []byte) error {
	c.Status(status)
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSONCharsetUTF8)
	return c.Send(body)
}

// answerEmpty answers status with no body and no Content-Type.
func answerEmpty(c fiber.Ctx, status int) error {
	c.Status(status)
	c.Response().Header.SetNoDefaultContentType(true)
	return nil
}

// answerJSON answers status with v written by [encode].
func answerJSON(c fiber.Ctx, status int, v any) error {
	body, err := encode(v)
	if err != nil {
		return err
	}
	return sendJSON(c, status, body)
}

// refused answers 400 with message and errs (ADR-0112 R15).
func refused(c fiber.Ctx, message string, errs []model.Error) error {
	return refusedStatus(c, http.StatusBadRequest, message, errs)
}

// refusedStatus answers status with message and errs formatted as [errorBody].
func refusedStatus(c fiber.Ctx, status int, message string, errs []model.Error) error {
	entries := make([]errorEntry, len(errs))
	for i, e := range errs {
		entries[i] = errorEntry{Code: string(e.Code), Text: e.Text, Element: e.Element}
	}
	return answerJSON(c, status, errorBody{Message: message, Errors: entries})
}

// bodyRefused is the message of the answer to a write whose body is refused.
const bodyRefused = "the body of the request is refused"

// jsonBody reports whether the request of c names application/json as its
// media type in Content-Type, parameters and case aside. A request without
// Content-Type does not.
func jsonBody(c fiber.Ctx) bool {
	mediaType, _, err := mime.ParseMediaType(c.Get(fiber.HeaderContentType))
	return err == nil && mediaType == fiber.MIMEApplicationJSON
}
