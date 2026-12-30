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

package keys

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// errLoadRefused reports that the limit of on-demand loads refused a load that
// was due.
var errLoadRefused = errors.New("the limit of on-demand loads refused the load")

// onDemand runs the on-demand loads of one source for the callers that ask for
// one. A caller that asks while a load runs waits for that load instead of
// starting another. A load starts at most once per interval, and only when
// loads admits it. It is safe for concurrent use.
type onDemand struct {
	load func(context.Context)
	// current is where the loads of the source store their results.
	current  *atomic.Pointer[loadResult]
	interval time.Duration
	// loads is the limit this onDemand shares with the other sources of its
	// provider.
	loads *windowLimit
	// refused runs when loads refuses a load that interval allows.
	refused func(now time.Time)

	mu sync.Mutex
	// running is closed when the load in progress ends, and is nil while
	// none runs.
	running chan struct{}
	// started is when the last load started, zero before the first.
	started time.Time
	// from is what current held when the last load started.
	from *loadResult
}

// onDemandPlan holds the follow-up work of an on-demand lookup: a running load
// to wait for, a load-limit refusal to log, or zero when no load is due.
type onDemandPlan struct {
	running   <-chan struct{}
	from      *loadResult
	refusedAt time.Time
	refused   bool
}

// startOrJoin starts a load unless one runs already, the last one started less
// than interval ago, or loads refuses another. It neither blocks nor logs, so
// callers may hold [Set.realmsMu] across it and call [onDemand.await] after
// releasing that lock.
//
// The load runs with the values of ctx but not with its deadline or
// cancellation, so it goes on for the other callers after ctx ends.
func (o *onDemand) startOrJoin(ctx context.Context) onDemandPlan {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.running == nil {
		now := time.Now()
		if !o.spaced(now) {
			return onDemandPlan{}
		}
		if !o.loads.take(now) {
			return onDemandPlan{refused: true, refusedAt: now}
		}
		o.start(ctx, now)
	}
	// A later load may replace both fields once this one ends, so the plan
	// keeps those of the load it waits for.
	return onDemandPlan{running: o.running, from: o.from}
}

// await logs a load-limit refusal or waits until the load in plan ends or ctx
// ends. With no load running and none refused, it returns at once.
//
// The error is nil when the load it waited for ended, and when no load was due,
// so that the last result stands. It is errLoadRefused when loads refused a
// load that was due, with a nil from. It is the error of ctx when ctx ended
// first, which it may also be when the load ended at the same moment; in that
// case await also returns from, what current held when the load it waited for
// started. A value in current other than from was stored after that point, as
// every load that ends stores one. With no error, from is nil.
func (o *onDemand) await(ctx context.Context, plan onDemandPlan) (from *loadResult, err error) {
	if plan.refused {
		o.refused(plan.refusedAt)
		return nil, errLoadRefused
	}
	if plan.running == nil {
		return nil, nil
	}
	select {
	case <-plan.running:
		return nil, nil
	case <-ctx.Done():
		return plan.from, ctx.Err()
	}
}

// wait starts or joins an on-demand load and waits for it or ctx to end. The
// load runs with the values of ctx but not with its deadline or cancellation,
// so it goes on for the other callers after ctx ends.
func (o *onDemand) wait(ctx context.Context) (from *loadResult, err error) {
	return o.await(ctx, o.startOrJoin(ctx))
}

// begin starts a load that the caller has taken from loads and returns its
// wait plan. The load runs with the values of ctx but not with its deadline or
// cancellation, so it goes on for the other callers after ctx ends.
func (o *onDemand) begin(ctx context.Context, now time.Time) onDemandPlan {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.start(ctx, now)
	return onDemandPlan{running: o.running, from: o.from}
}

// start runs load in a new goroutine. The caller holds mu.
func (o *onDemand) start(ctx context.Context, now time.Time) {
	o.started = now
	o.from = o.current.Load()
	running := make(chan struct{})
	o.running = running
	go o.run(context.WithoutCancel(ctx), running)
}

// spaced reports whether interval has passed since the last start. The
// caller holds mu.
func (o *onDemand) spaced(now time.Time) bool {
	return o.started.IsZero() || now.Sub(o.started) >= o.interval
}

// idle reports whether no load runs and another may start at now as far as
// interval goes. When it reports false, due is when to ask again: the end of
// interval, or a second from now while a load runs past interval.
func (o *onDemand) idle(now time.Time) (idle bool, due time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.running == nil && o.spaced(now) {
		return true, time.Time{}
	}
	due = o.started.Add(o.interval)
	if !due.After(now) {
		due = now.Add(time.Second)
	}
	return false, due
}

// run calls load and then closes done, the running channel of this load.
func (o *onDemand) run(ctx context.Context, done chan struct{}) {
	defer func() {
		o.mu.Lock()
		o.running = nil
		o.mu.Unlock()
		close(done)
	}()
	o.load(ctx)
}

// windowLimit admits at most max events per [loadWindow], counted over the
// last loadWindow rather than per calendar minute. It is safe for concurrent
// use.
type windowLimit struct {
	max int

	mu sync.Mutex
	// starts holds the times of the events admitted in the last loadWindow,
	// oldest first.
	starts []time.Time
}

func newWindowLimit(limit int) *windowLimit {
	return &windowLimit{max: limit, starts: make([]time.Time, 0, limit)}
}

// take reports whether an event at now is admitted, and counts it if so.
func (l *windowLimit) take(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.starts = slices.DeleteFunc(l.starts, func(t time.Time) bool { return now.Sub(t) >= loadWindow })
	if len(l.starts) >= l.max {
		return false
	}
	l.starts = append(l.starts, now)
	return true
}

// refund uncounts an event that take admitted at now and that did not happen
// after all.
func (l *windowLimit) refund(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := slices.Index(l.starts, now); i >= 0 {
		l.starts = slices.Delete(l.starts, i, i+1)
	}
}
