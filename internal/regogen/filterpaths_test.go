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
	"fmt"
	"math/rand/v2"
	"testing"
)

// scanPath is the path of body under key by its definition: the first of
// key, key#2, key#3, and so on that holds body or is free.
func scanPath(paths map[string]string, key, body string) string {
	path := key
	for n := 2; paths[path] != "" && paths[path] != body; n++ {
		path = fmt.Sprintf("%s#%d", key, n)
	}
	paths[path] = body
	return path
}

// A customPredicate gets the path its definition gives, whatever paths the
// predicates before it took: under its own key, and under a key such as r#2
// that is itself a path of another key.
func TestAPathOfACustomPredicateIsTheFirstThatHoldsItOrIsFree(t *testing.T) {
	keys := []string{"r", "r#2", "r#3", "s", "r#2#2"}
	bodies := []string{"a", "b", "c", "d", "e", "f"}
	for seed := range uint64(500) {
		rng := rand.New(rand.NewPCG(seed, 0))
		want := map[string]string{}
		got := &pathNames{paths: map[string]string{}}
		var steps []string
		for range 40 {
			key, body := keys[rng.IntN(len(keys))], bodies[rng.IntN(len(bodies))]
			steps = append(steps, key+"="+body)
			w, g := scanPath(want, key, body), got.name(key, body)
			if g != w {
				t.Fatalf("seed %d: after %v the path is %s, want %s", seed, steps, g, w)
			}
		}
	}
}
