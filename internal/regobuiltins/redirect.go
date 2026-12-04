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

package regobuiltins

import (
	"net/url"

	"authz-agent/internal/httpclient"
)

// redirectFollowed is the outcome label of [PIPLog] for a redirect a call
// follows; a refused one is labeled with its [httpclient.Refusal.Outcome].
const redirectFollowed = "followed"

// shownURL returns the url s of a request for the text of an error:
// [httpclient.ShownURL] of s, or [hiddenURL] where s does not parse.
func shownURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return hiddenURL
	}
	return httpclient.ShownURL(u)
}

// hiddenURL stands for a url that does not parse, whose user information
// cannot be told from the rest of it.
const hiddenURL = "<hidden: may hold a password>"
