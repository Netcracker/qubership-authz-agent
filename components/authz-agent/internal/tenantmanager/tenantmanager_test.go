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

package tenantmanager

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"authz-agent/components/authz-agent/internal/urltext"
)

// A lookup that fails names the URL of tenant-manager as the log does,
// without a password.
func TestLookup_ATransportErrorHoldsNoPassword(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	client := &http.Client{Timeout: 2 * time.Second}
	for _, tc := range []struct{ name, base, want string }{
		{"a password is masked", "http://reader:s3cret@" + dead, "Get http://reader:xxxxx@" + dead + LookupPath},
		{"a password that starts with / is hidden", "http://reader:/s3cret@" + dead, "Get " + urltext.Hidden + ": "},
		{"a url that does not parse is hidden", "http://reader:s3cret@h:port", "parse " + urltext.Hidden + ": "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Lookup(context.Background(), client, tc.base, "acme")
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) || strings.Contains(err.Error(), "s3cret") {
				t.Errorf("Lookup(%s): %v, want an error that starts with %q and holds no password", tc.base, err, tc.want)
			}
		})
	}
}
