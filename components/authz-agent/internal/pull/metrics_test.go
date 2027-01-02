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

package pull

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// The time of the last successful pull has no series until a pull loads,
// stays while pulls fail, and moves on a pull that loads, a partial load
// included.
func TestCollect_TheLastSuccessfulPullMovesOnlyWhenAPullLoads(t *testing.T) {
	healthy, _ := source(t, http.StatusOK)
	failing, _ := source(t, http.StatusInternalServerError)
	snaps := &loader{err: errors.New("the documents do not parse")}
	p := New(Config{SourceURL: healthy.URL, Interval: time.Hour, Snapshots: snaps}, nil, quiet{})
	seconds := func(at time.Time) float64 { return float64(at.UnixNano()) / 1e9 }

	p.pull(context.Background())
	if n := testutil.CollectAndCount(p); n != 0 {
		t.Fatalf("series after a pull that failed, none before it = %d, want 0", n)
	}

	snaps.err = nil
	before := time.Now()
	p.pull(context.Background())
	after := time.Now()
	first := testutil.ToFloat64(p)
	if first < seconds(before) || first > seconds(after) {
		t.Fatalf("gauge after a pull = %f, want a time from %f to %f", first, seconds(before), seconds(after))
	}

	snaps.err = errors.New("the documents do not parse")
	p.pull(context.Background())
	p.cfg.SourceURL = failing.URL
	p.pull(context.Background())
	p.pull(context.Background())
	if got := testutil.ToFloat64(p); got != first {
		t.Errorf("gauge after three failed pulls = %f, want %f, as the last successful one set it", got, first)
	}

	p.cfg.SourceURL, snaps.err = healthy.URL, kept("a")
	p.pull(context.Background())
	if got := testutil.ToFloat64(p); got <= first {
		t.Errorf("gauge after a partial load = %f, want one after %f", got, first)
	}
}
