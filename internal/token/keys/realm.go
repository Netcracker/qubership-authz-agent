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
	"fmt"
	"time"
)

// realmIDPrefix starts the [Source.ID] of a realm. Its slash keeps that id
// apart from the id of a provider.
const realmIDPrefix = "realm/"

// noDrop is the nextDrop that a search of [Set.dropFailedRealms] sets when the
// Set holds no realm that a later search could drop.
var noDrop = time.Date(9999, time.December, 31, 0, 0, 0, 0, time.UTC)

// realmKey identifies a realm: its realms provider and its name.
type realmKey struct {
	provider *trusted
	name     string
}

// knownRealmOrStart checks whether the realm name of the realms provider t is
// already held. When held, it checks its keys and, on a miss, starts or joins
// its on-demand load under [Set.realmsMu] RLock so [Set.dropFailedRealms]
// cannot drop an idle realm before a load starts, while a lookup that starts
// no load keeps nothing.
func (s *Set) knownRealmOrStart(ctx context.Context, t *trusted, name, kid string) ([]Key, *source, onDemandPlan, bool) {
	key := realmKey{t, name}
	s.realmsMu.RLock()
	defer s.realmsMu.RUnlock()
	src, ok := s.realms[key]
	if !ok {
		return nil, nil, onDemandPlan{}, false
	}
	if keys, ok := src.find(kid); ok {
		return keys, src, onDemandPlan{}, true
	}
	return nil, src, src.onDemand.startOrJoin(ctx), false
}

// lookupRealmOrStart returns the loaded keys of the realm name of the realms
// provider t for kid when already present, or else the realm's source and its
// [onDemandPlan] to await, adding the realm when it is not yet held.
func (s *Set) lookupRealmOrStart(ctx context.Context, t *trusted, name, kid string) ([]Key, *source, onDemandPlan, bool, error) {
	keys, src, plan, hit := s.knownRealmOrStart(ctx, t, name, kid)
	if src != nil {
		return keys, src, plan, hit, nil
	}
	return s.realmSource(ctx, t, name, kid)
}

// realmSource returns the source of the realm name of the realms provider t
// together with its [onDemandPlan], adding it and starting its first load when
// no token named that realm before. When another goroutine added the realm
// before realmsMu was acquired and kid is already loaded, it returns the cached
// keys and true without starting or joining a load. It returns an
// [*UnavailableError] when the limit of [maxLoadsPerMinute] on-demand loads of
// t refuses another, and when the Set already holds [Options.maxRealms] realms.
// A realm that is not required and never loaded a usable key stays for a minute
// after its last load started, so its tokens send no request, and the Set then
// drops it at the next new realm or the next [Set.Refresh]. Names that exist on
// no server therefore cannot fill it; a realm that loaded keys keeps its place.
//
// The iss is read before the signature verifies, so a stream of such names can
// reach this code on every request. The limit of loads comes first, and a realm
// the realm limit refuses gives its load back, because no load starts for it.
// The search for realms to drop runs only once one is due, so at the realm
// limit a token refused before then costs no search over the held realms.
func (s *Set) realmSource(ctx context.Context, t *trusted, name, kid string) ([]Key, *source, onDemandPlan, bool, error) {
	key := realmKey{t, name}
	s.realmsMu.Lock()
	defer s.realmsMu.Unlock()
	if src, ok := s.realms[key]; ok {
		if keys, ok := src.find(kid); ok {
			return keys, src, onDemandPlan{}, true, nil
		}
		return nil, src, src.onDemand.startOrJoin(ctx), false, nil
	}
	now := time.Now()
	if !t.loads.take(now) {
		s.warnOnce(now, "trusted providers: realm %q of provider %q is not loaded, and its tokens are refused for now: %s", name, t.provider.ID, t.loadLimitReason())
		return nil, nil, onDemandPlan{}, false, &UnavailableError{Reason: reasonLoadLimit}
	}
	s.dropFailedRealms(now)
	if len(s.realms) >= s.opts.maxRealms {
		t.loads.refund(now)
		s.warnOnce(now, "trusted providers: realm %q of provider %q is not loaded, and its tokens are refused: the agent holds %d realms, the most it keeps", name, t.provider.ID, s.opts.maxRealms)
		return nil, nil, onDemandPlan{}, false, &UnavailableError{Reason: fmt.Sprintf("the agent holds %d realms, the most it keeps", s.opts.maxRealms)}
	}
	src := s.newSource(t, Source{Provider: t.provider, Realm: name}, t.jwks.with(name), key, false)
	s.realms[key] = src
	plan := src.onDemand.begin(ctx, now)
	if due := now.Add(reloadInterval); due.Before(s.nextDrop) {
		s.nextDrop = due
	}
	return nil, src, plan, false, nil
}

func (s *Set) knownRealm(key realmKey) (*source, bool) {
	s.realmsMu.RLock()
	defer s.realmsMu.RUnlock()
	src, ok := s.realms[key]
	return src, ok
}

// beginRealmRefresh reports whether the Set still holds src and, if so,
// increments src.refreshing so [Set.dropFailedRealms] keeps it until
// [Set.endRealmRefresh] runs.
func (s *Set) beginRealmRefresh(src *source) bool {
	s.realmsMu.Lock()
	ok := s.realms[src.key] == src
	if ok {
		src.refreshing++
	}
	s.realmsMu.Unlock()
	return ok
}

// endRealmRefresh releases a refresh mark acquired by [Set.beginRealmRefresh].
func (s *Set) endRealmRefresh(src *source) {
	s.realmsMu.Lock()
	src.refreshing--
	s.realmsMu.Unlock()
}

// dropFailedRealms searches the realms and drops those that are not required,
// never loaded a usable key, are not being reloaded by an in-flight
// [Set.Refresh], have no running on-demand load, and started no on-demand load
// in the last minute. It sets nextDrop to the earliest time at which one of the
// remaining such realms becomes due, or to noDrop when none remains. Before
// nextDrop it returns at once, without a search. The caller holds realmsMu for
// writing.
func (s *Set) dropFailedRealms(now time.Time) {
	if now.Before(s.nextDrop) {
		return
	}
	next := noDrop
	for key, src := range s.realms {
		if src.required {
			continue
		}
		// Read loaded after onDemand.idle: onDemand.run sets loaded before
		// clearing running under onDemand.mu, so a load that ended with keys
		// before idle observed running == nil is visible here (ADR-0091 R36).
		idle, due := src.onDemand.idle(now)
		if src.loaded.Load() {
			continue
		}
		if src.refreshing > 0 {
			if due := now.Add(time.Second); due.Before(next) {
				next = due
			}
			continue
		}
		if idle {
			delete(s.realms, key)
			continue
		}
		if due.Before(next) {
			next = due
		}
	}
	s.nextDrop = next
}

// realmSources returns the sources of the realms.
func (s *Set) realmSources() []*source {
	s.realmsMu.RLock()
	defer s.realmsMu.RUnlock()
	out := make([]*source, 0, len(s.realms))
	for _, src := range s.realms {
		out = append(out, src)
	}
	return out
}
