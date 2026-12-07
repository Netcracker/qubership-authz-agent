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

// Package causeclass names the cause of a failed request to a service the
// agent reads from, so that a loop that retries the request warns once per
// cause however the text of one steady cause varies.
package causeclass

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"syscall"

	"authz-agent/internal/httpclient"
)

// Of names the cause of err, an error of a request that got no answer or
// whose answer broke off. Two errors get one name when they have one cause:
// a refused redirect with its reason; the kind of a DNS failure; the reason
// a certificate is invalid, is for another host, or has an unknown issuer;
// an errno, such as ECONNREFUSED; EOF, and unexpected EOF apart from it; a
// timeout. Any other error is named by the type and the text of its
// innermost cause, with every quoted part and every run of digits cut, so
// that a malformed answer and a broken chunk of a chunked body get two
// names, while a stream ID or a port in the text changes nothing.
func Of(err error) string {
	if re, ok := errors.AsType[*httpclient.RedirectError](err); ok {
		return "redirect not followed: " + re.Why
	}
	if dns, ok := errors.AsType[*net.DNSError](err); ok {
		switch {
		case dns.IsNotFound:
			return "DNS: no such host"
		case dns.IsTimeout:
			return "DNS: timeout"
		default:
			return "DNS: lookup failed"
		}
	}
	if cert, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		return fmt.Sprintf("invalid certificate, reason %d", cert.Reason)
	}
	// the texts of these two name the names of the certificate the server
	// sent, so a server that alternates certificates would vary them
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return "certificate not valid for the host"
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return "certificate signed by an unknown authority"
	}
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		return errno.Error()
	}
	for _, sentinel := range []error{io.ErrUnexpectedEOF, io.EOF} {
		if errors.Is(err, sentinel) {
			return sentinel.Error()
		}
	}
	if t, ok := errors.AsType[interface {
		error
		Timeout() bool
	}](err); ok && t.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	for next := errors.Unwrap(err); next != nil; next = errors.Unwrap(err) {
		err = next
	}
	return fmt.Sprintf("%T: %s", err, varying.ReplaceAllString(err.Error(), "…"))
}

// varying matches the parts of an error text that differ between two
// failures of one cause: a quoted string, such as the first bytes of a
// malformed answer, and a run of digits, such as a port or a stream ID.
var varying = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|[0-9]+`)
