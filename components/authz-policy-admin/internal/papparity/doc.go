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

// Package papparity replays frozen access-control 6.1.6 PAP sequence recordings
// against authz-policy-admin and enforces ADR-0114 R1 and R2 compatibility
// rules.
//
// Callers load the operation table, case files, and golden bundles with
// [LoadCorpus], validate the allowlist and expected error-code manifests with
// [ValidateAllowlist] and [ValidateExpectedErrorCodes], replay each file in
// order through [RunFile], and verify complete observation coverage and zero
// stale manifest entries with [ValidateCoverage].
//
// Because the frozen JSON golden bundles do not record HTTP response headers,
// [CheckResponseContentType] enforces the operation response contract for
// ADR-0114 Terms #7 (application/json with valid JSON for JSON-body responses,
// and an empty Content-Type header for empty-body responses) rather than
// comparing recorded header bytes.
package papparity
