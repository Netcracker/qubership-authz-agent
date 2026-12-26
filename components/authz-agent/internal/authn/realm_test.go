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

package authn

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// realmLog records the lines of a realm resolver by level.
type realmLog struct{ infos, warns []string }

func (l *realmLog) Infof(format string, args ...any) {
	l.infos = append(l.infos, fmt.Sprintf(format, args...))
}
func (l *realmLog) Warnf(format string, args ...any) {
	l.warns = append(l.warns, fmt.Sprintf(format, args...))
}

// A realm resolves only to an ID that tenant-manager answers with status
// 200. A 200 whose body is not an ID is warned of, since tenant-manager
// answered and the answer is unusable; another status, a 2xx included, is
// logged at info. Either way the name is asked once, and an unresolved name
// stays the realm name.
func TestRealmResolverResolvesOnlyAnIDAnsweredWith200(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		want      string
		wantWarns int
		wantInfos int
	}{
		{"an ID", http.StatusOK, "a\n", "a", 0, 1},
		{"an empty body", http.StatusOK, "", "", 1, 0},
		{"a body that is not an ID", http.StatusOK, "no such tenant", "", 1, 0},
		{"dots only", http.StatusOK, "..", "", 1, 0},
		{"the name itself", http.StatusOK, "default", "", 0, 0},
		{"an empty 204", http.StatusNoContent, "", "", 0, 1},
		{"206 with an ID", http.StatusPartialContent, "a", "", 0, 1},
		{"404", http.StatusNotFound, "a", "", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			tm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer tm.Close()
			log := &realmLog{}
			r := newRealmResolver(tm.URL, 0, log)

			for range 2 {
				if got, ok := r.resolve("default"); got != tc.want || ok != (tc.want != "") {
					t.Errorf("resolve(default) = %q, %t; want %q, %t", got, ok, tc.want, tc.want != "")
				}
			}
			if calls != 1 || len(log.warns) != tc.wantWarns || len(log.infos) != tc.wantInfos {
				t.Errorf("after two resolves: %d lookups, warnings %q, infos %q; want 1 lookup, %d warnings, %d infos",
					calls, log.warns, log.infos, tc.wantWarns, tc.wantInfos)
			}
		})
	}
}
