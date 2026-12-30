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

package main

import "testing"

func TestDetectFilter(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		testPackages string
		testArgs     string
		wantFiltered bool
		wantNote     string
	}{
		{"default unfiltered run", "./...", "", false, ""},
		{"empty packages and args", "", "", false, ""},
		{"unfiltered with non-filter flags", "./...", "-v -race -timeout 30s", false, ""},
		{"bare dashes and positional words are not filter flags", "./...", "- -- run skip short", false, ""},
		{"short=false is not filtered", "./...", "-short=false -test.short=0", false, ""},
		{"single package", "./internal/pips", "", true, "./internal/pips"},
		{"-run with quoted alternation", "./...", `-run "TestA|TestB"`, true, `-run "TestA|TestB"`},
		{"single-quoted and escaped filter args", "./...", `'-run' Test\ A`, true, `'-run' Test\ A`},
		{"tab-separated filter args", "./...", "-v\t-skip\tTestSlow", true, "-v\t-skip\tTestSlow"},
		{"--run form", "./...", "--run=TestFoo", true, "--run=TestFoo"},
		{"-skip form", "./...", "-skip TestSlow", true, "-skip TestSlow"},
		{"--skip= form", "./...", "--skip=TestSlow", true, "--skip=TestSlow"},
		{"-short flag", "./...", "-short", true, "-short"},
		{"--short=true flag", "./...", "--short=true", true, "--short=true"},
		{"-short=1 flag", "./...", "-short=1", true, "-short=1"},
		{"-test.run flag", "./...", "-test.run=^TestBar$", true, "-test.run=^TestBar$"},
		{"--test.skip flag", "./...", "--test.skip TestFlaky", true, "--test.skip TestFlaky"},
		{"-test.short flag", "./...", "-test.short", true, "-test.short"},
		{"package and filter args combined", "./internal/pips", "-run TestValidate", true, "./internal/pips -run TestValidate"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotFiltered, gotNote := detectFilter(tt.testPackages, tt.testArgs)
			if gotFiltered != tt.wantFiltered || gotNote != tt.wantNote {
				t.Errorf("detectFilter(%q, %q) = (%t, %q), want (%t, %q)",
					tt.testPackages, tt.testArgs, gotFiltered, gotNote, tt.wantFiltered, tt.wantNote)
			}
		})
	}
}
