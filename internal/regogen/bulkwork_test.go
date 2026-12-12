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

package regogen

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestEachReaderCanCancelASharedPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &Bulk{}
		owner, cancelOwner := context.WithCancel(t.Context())
		defer cancelOwner()
		go func() {
			_, err := b.pass(owner, "pass", func() (bool, error) { <-owner.Done(); return false, owner.Err() })
			if !errors.Is(err, context.Canceled) {
				t.Errorf("owner got %v", err)
			}
		}()
		synctest.Wait()
		waiter, cancelWaiter := context.WithCancel(t.Context())
		defer cancelWaiter()
		released := false
		go func() {
			_, err := b.pass(waiter, "pass", func() (bool, error) { t.Error("waiter evaluated the rule"); return true, nil })
			if !errors.Is(err, context.Canceled) {
				t.Errorf("waiter got %v", err)
			}
			released = true
		}()
		synctest.Wait()
		cancelWaiter()
		synctest.Wait()
		if !released {
			t.Error("waiter still blocked")
		}
		live := false
		go func() {
			var err error
			live, err = b.pass(t.Context(), "pass", func() (bool, error) { return true, nil })
			if err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		cancelOwner()
		synctest.Wait()
		if !live {
			t.Error("live reader did not evaluate after the owner left")
		}
	})
}
func TestAPanicDoesNotDecideASharedPass(t *testing.T) {
	b := &Bulk{}
	func() {
		defer func() {
			if recover() != "failed" {
				t.Error("lost evaluation panic")
			}
		}()
		_, _ = b.pass(t.Context(), "pass", func() (bool, error) { panic("failed") })
	}()
	if ok, err := b.pass(t.Context(), "pass", func() (bool, error) { return true, nil }); !ok || err != nil {
		t.Errorf("next evaluation returned %t, %v", ok, err)
	}
}
func TestWorkersCompareAPairOfSharedFieldsOnce(t *testing.T) {
	b := &Bulk{}
	var calls atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			term, err := b.compare(compareKey{}, func() (bool, error) { calls.Add(1); return true, nil })
			if err != nil || term.String() != "true" {
				t.Errorf("compare returned %v, %v", term, err)
			}
		})
	}
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Errorf("made %d comparisons, want 1", n)
	}
}
