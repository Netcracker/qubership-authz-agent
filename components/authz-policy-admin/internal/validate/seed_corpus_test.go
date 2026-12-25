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

package validate

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"authz-agent/components/authz-policy-admin/internal/model"
)

// Every SVT seed PIP and policy file under test/svt/common/compose/seed passes
// write validation when PIPs are uploaded before policies.
func TestSeedCorpus_SVTSeedsPassValidation(t *testing.T) {
	seedDir := filepath.Join("..", "..", "..", "..", "test", "svt", "common", "compose", "seed")
	pipPaths, err := filepath.Glob(filepath.Join(seedDir, "*-pips.json"))
	if err != nil {
		t.Fatalf("glob pip seeds: %v", err)
	}
	policyPaths, err := filepath.Glob(filepath.Join(seedDir, "*-policies.json"))
	if err != nil {
		t.Fatalf("glob policy seeds: %v", err)
	}
	if len(pipPaths) == 0 || len(policyPaths) == 0 {
		t.Fatalf("discovered %d pip seed files and %d policy seed files in %s, want non-empty", len(pipPaths), len(policyPaths), seedDir)
	}
	slices.Sort(pipPaths)
	slices.Sort(policyPaths)

	var allPIPs []model.PIP
	seen := map[string]bool{}
	pipTypes := map[string]string{}
	declared := map[string]struct{}{}
	for _, pth := range pipPaths {
		f := filepath.Base(pth)
		raw, err := os.ReadFile(pth)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if errs := model.CheckStorable(raw, model.PIPBody, 64); len(errs) > 0 {
			t.Fatalf("%s CheckStorable = %+v, want none", f, errs)
		}
		items, errs := model.ReadPIPs(raw, "SVT")
		if len(errs) > 0 {
			t.Fatalf("%s ReadPIPs = %+v, want none", f, errs)
		}
		for _, p := range items {
			if seen[p.Name] {
				continue
			}
			seen[p.Name] = true
			allPIPs = append(allPIPs, p)
			pt := "GENERAL"
			if p.PipType != nil {
				pt = *p.PipType
			}
			pipTypes[p.Name] = pt
			declared[p.Name] = struct{}{}
		}
	}
	if errs := PIPs("default", allPIPs, pipTypes); len(errs) > 0 {
		t.Fatalf("PIPs(SVT) = %+v, want none", errs)
	}

	var allRecords []model.Record
	for _, pth := range policyPaths {
		f := filepath.Base(pth)
		raw, err := os.ReadFile(pth)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if errs := model.CheckStorable(raw, model.PolicyBody, 64); len(errs) > 0 {
			t.Fatalf("%s CheckStorable = %+v, want none", f, errs)
		}
		recs, errs := model.ReadPolicies(raw)
		if len(errs) > 0 {
			t.Fatalf("%s ReadPolicies = %+v, want none", f, errs)
		}
		allRecords = append(allRecords, recs...)
	}
	sets, errs := model.Build("SVT", allRecords)
	if len(errs) > 0 {
		t.Fatalf("Build(SVT) = %+v, want none", errs)
	}
	if errs := PolicySets("default", sets, declared, DefaultLimits); len(errs) > 0 {
		t.Fatalf("PolicySets(SVT) = %+v, want none", errs)
	}
}

// Both runtime e2e testify policy fixtures pass write validation against the
// four default e2e PIP declarations.
func TestSeedCorpus_RuntimeE2EFixturesPassValidation(t *testing.T) {
	defaultPIPsRaw := []byte(`[
		{"name":"subject.allowedCustomers","url":"http://pip-stub:8090/api/v1/pip/allowed","requestAttributes":{"resourceType":"Customer"}},
		{"name":"subject.brokenPip","url":"http://pip-stub:8090/nonexistent/path","requestAttributes":{"resourceType":"PIP_FAIL_TEST"}},
		{"name":"subject.emailFromToken","pipType":"TOKEN","claim":"email"},
		{"name":"subject.deptFromToken","pipType":"TOKEN","claim":"department","defaultValue":"unknown"}
	]`)
	pips, errs := model.ReadPIPs(defaultPIPsRaw, "RUNTIME")
	if len(errs) > 0 {
		t.Fatalf("ReadPIPs(default e2e) = %+v, want none", errs)
	}
	pipTypes := map[string]string{}
	declared := map[string]struct{}{}
	for _, p := range pips {
		pt := "GENERAL"
		if p.PipType != nil {
			pt = *p.PipType
		}
		pipTypes[p.Name] = pt
		declared[p.Name] = struct{}{}
	}
	if errs := PIPs("default", pips, pipTypes); len(errs) > 0 {
		t.Fatalf("PIPs(default e2e) = %+v, want none", errs)
	}

	testifyDir := filepath.Join("..", "..", "..", "..", "test", "integration", "testify", "testdata")
	for _, name := range []string{"runtime-simplified-policies.json", "runtime-simplified-policies-wildcard.json"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(testifyDir, name))
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			if errs := model.CheckStorable(raw, model.PolicyBody, 64); len(errs) > 0 {
				t.Fatalf("%s CheckStorable = %+v, want none", name, errs)
			}
			recs, errs := model.ReadPolicies(raw)
			if len(errs) > 0 {
				t.Fatalf("%s ReadPolicies = %+v, want none", name, errs)
			}
			sets, errs := model.Build("RUNTIME", recs)
			if len(errs) > 0 {
				t.Fatalf("%s Build = %+v, want none", name, errs)
			}
			if errs := PolicySets("default", sets, declared, DefaultLimits); len(errs) > 0 {
				t.Fatalf("%s PolicySets = %+v, want none", name, errs)
			}
		})
	}
}

// Parity PIP, simplified-policy, and imported policy-set fixtures pass write
// validation when smoke and suite PIPs are declared first.
func TestSeedCorpus_ParityFixturesPassValidation(t *testing.T) {
	fixturesDir := filepath.Join("..", "..", "..", "..", "test", "parity", "suite", "testdata", "fixtures")
	pipFiles := []string{
		filepath.Join(fixturesDir, "smoke", "general-pip-pips.json"),
		filepath.Join(fixturesDir, "policies", "suite", "suite-pips.json"),
	}

	var allPIPs []model.PIP
	seen := map[string]bool{}
	pipTypes := map[string]string{}
	declared := map[string]struct{}{}
	for _, pth := range pipFiles {
		raw, err := os.ReadFile(pth)
		if err != nil {
			t.Fatalf("read %s: %v", pth, err)
		}
		if errs := model.CheckStorable(raw, model.PIPBody, 64); len(errs) > 0 {
			t.Fatalf("%s CheckStorable = %+v, want none", pth, errs)
		}
		items, errs := model.ReadPIPs(raw, "PARITY_DOMAIN")
		if len(errs) > 0 {
			t.Fatalf("%s ReadPIPs = %+v, want none", pth, errs)
		}
		for _, p := range items {
			if seen[p.Name] {
				continue
			}
			seen[p.Name] = true
			allPIPs = append(allPIPs, p)
			pt := "GENERAL"
			if p.PipType != nil {
				pt = *p.PipType
			}
			pipTypes[p.Name] = pt
			declared[p.Name] = struct{}{}
		}
	}
	if errs := PIPs("default", allPIPs, pipTypes); len(errs) > 0 {
		t.Fatalf("PIPs(parity) = %+v, want none", errs)
	}

	importPaths, err := filepath.Glob(filepath.Join(fixturesDir, "policies", "import", "*.json"))
	if err != nil {
		t.Fatalf("glob import fixtures: %v", err)
	}
	if len(importPaths) < 4 {
		t.Fatalf("discovered %d import fixtures, want at least 4", len(importPaths))
	}
	slices.Sort(importPaths)
	for _, pth := range importPaths {
		name := filepath.Base(pth)
		t.Run("import/"+name, func(t *testing.T) {
			raw, err := os.ReadFile(pth)
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			if errs := model.CheckStorable(raw, model.PolicySetBody, 64); len(errs) > 0 {
				t.Fatalf("%s CheckStorable = %+v, want none", name, errs)
			}
			sets, errs := model.ReadPolicySets(raw)
			if len(errs) > 0 {
				t.Fatalf("%s ReadPolicySets = %+v, want none", name, errs)
			}
			if errs := PolicySets("default", sets, declared, DefaultLimits); len(errs) > 0 {
				t.Fatalf("%s PolicySets = %+v, want none", name, errs)
			}
		})
	}

	var simplifiedPaths []string
	for _, dir := range []string{
		filepath.Join(fixturesDir, "smoke"),
		filepath.Join(fixturesDir, "policies", "suite"),
	} {
		matches, err := filepath.Glob(filepath.Join(dir, "*.json"))
		if err != nil {
			t.Fatalf("glob %s: %v", dir, err)
		}
		for _, m := range matches {
			if strings.HasSuffix(m, "-pips.json") {
				continue
			}
			simplifiedPaths = append(simplifiedPaths, m)
		}
	}
	if len(simplifiedPaths) == 0 {
		t.Fatal("discovered no simplified parity policy fixtures")
	}
	slices.Sort(simplifiedPaths)
	var allRecords []model.Record
	for _, pth := range simplifiedPaths {
		name := filepath.Base(pth)
		raw, err := os.ReadFile(pth)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if errs := model.CheckStorable(raw, model.PolicyBody, 64); len(errs) > 0 {
			t.Fatalf("%s CheckStorable = %+v, want none", name, errs)
		}
		recs, errs := model.ReadPolicies(raw)
		if len(errs) > 0 {
			t.Fatalf("%s ReadPolicies = %+v, want none", name, errs)
		}
		allRecords = append(allRecords, recs...)
	}
	sets, errs := model.Build("PARITY_DOMAIN", allRecords)
	if len(errs) > 0 {
		t.Fatalf("Build(parity) = %+v, want none", errs)
	}
	if errs := PolicySets("default", sets, declared, DefaultLimits); len(errs) > 0 {
		t.Fatalf("PolicySets(parity simplified) = %+v, want none", errs)
	}
}
