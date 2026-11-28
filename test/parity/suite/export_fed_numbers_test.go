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

//go:build integration

package paritysuite

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// marshaled returns v encoded as JSON, the form the suite sends a PIP body
// or an export element in.
func marshaled(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestReadExportBundle_KeepsTheTextOfEveryNumberInAPIPBody(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "index.json"), `{"version": 1, "functions": [{"test": "TestX", "events": [
		{"ev": "pin", "path": "/p", "responses": [{"statusCode": 200, "body": {"a": 5.0, "b": 9007199254740993, "c": 1e400}}]},
		{"ev": "configure", "routes": [{"path": "/q", "responses": [{"statusCode": 200, "body": [[5.0, 9007199254740993, 1e400]]}]}]}]}]}`)
	b, err := readExportBundle(dir)
	if err != nil {
		t.Fatalf("readExportBundle: %v", err)
	}
	events := b.Functions[0].Events
	if got, want := marshaled(t, events[0].Responses[0].Body), `{"a":5.0,"b":9007199254740993,"c":1e400}`; got != want {
		t.Errorf("the body of the pin event = %s, want %s", got, want)
	}
	if got, want := marshaled(t, events[1].Routes[0].Responses[0].Body), `[[5.0,9007199254740993,1e400]]`; got != want {
		t.Errorf("the body of the configure event's route = %s, want %s", got, want)
	}
}

func TestReadExportBundle_RefusesDataAfterTheIndex(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "index.json"), `{"version": 1, "functions": []} {}`)
	if _, err := readExportBundle(dir); err == nil {
		t.Errorf("readExportBundle(two JSON values) succeeded, want an error")
	}
}

func TestRawExportRead_KeepsTheTextOfEveryNumberInAnElement(t *testing.T) {
	root := t.TempDir()
	writeGolden(t, root, GoldenKey(PSUITE_PAP_READ_RAW, "sequence/c/read"),
		`{"status": 200, "body": {"policySets": [{"name": "s", "priority": 5.0, "limit": 9007199254740993, "huge": 1e400}]}}`)
	elements, recorded, failed, err := rawExportRead(root, "sequence/c/read", "policySets")
	if err != nil || !recorded || failed != 0 {
		t.Fatalf("rawExportRead = recorded %v, failed %d, error %v; want the elements of a recorded read", recorded, failed, err)
	}
	if got, want := marshaled(t, elements), `[{"huge":1e400,"limit":9007199254740993,"name":"s","priority":5.0}]`; got != want {
		t.Errorf("the elements of the raw read = %s, want %s", got, want)
	}
}

func TestDecodedJSON_KeepsTheTextOfANumberTheCaseFileWrites(t *testing.T) {
	sets, err := decodedJSON([]any{map[string]any{"priority": json.Number("5.0"), "limit": json.Number("9007199254740993")}})
	if err != nil {
		t.Fatalf("decodedJSON: %v", err)
	}
	if got, want := marshaled(t, sets), `[{"limit":9007199254740993,"priority":5.0}]`; got != want {
		t.Errorf("decodedJSON = %s, want %s", got, want)
	}
}
