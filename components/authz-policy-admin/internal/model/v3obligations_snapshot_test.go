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

package model

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"
)

func bruteForceFieldSetFP(fields []string) V3FieldSetFingerprint {
	sorted := slices.Clone(fields)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	var fp V3FieldSetFingerprint
	for _, f := range sorted {
		fp.Add(v3FieldFPWithSlot(f, jsonEncodedLen(f)+1))
	}
	return fp
}

func readAllWithChunkSize(t *testing.T, r io.Reader, chunkSize int) []byte {
	t.Helper()
	var out bytes.Buffer
	buf := make([]byte, chunkSize)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err == io.EOF {
			return out.Bytes()
		}
		if err != nil {
			t.Fatalf("Read(chunk=%d) error: %v", chunkSize, err)
		}
	}
}

func TestBuildTenantV3ObligationsSnapshot_MergeSpellingAndWildcardRules(t *testing.T) {
	dom1 := []byte(`[
		{"component":"c","resourceType":"order","roles":["ROLE_A"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["z","a"]},
		{"component":"c","resourceType":"all","roles":["ROLE_W"],"fieldPolicyOperation":"ALL","fieldPolicyType":"WHITELIST","fields":["common"]},
		{"component":"c","resourceType":"Order","roles":["ROLE_W"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}
	]`)
	dom2 := []byte(`[
		{"component":"c","resourceType":"ORDER","roles":["ROLE_A"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"WHITELIST","fields":["w"]},
		{"component":"c","resourceType":"ORDER","roles":["ROLE_A"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["b","a"]}
	]`)

	rec := newSnapshotFPRecorder()
	snap, _, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{dom1, dom2}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
	if err != nil {
		t.Fatalf("buildTenantV3ObligationsSnapshotWithStats = %v", err)
	}
	if !slices.Equal(snap.ConcreteRTs, []string{"ORDER"}) {
		t.Fatalf("ConcreteRTs = %v, want [ORDER]", snap.ConcreteRTs)
	}
	if snap.WildRoleCount != 1 {
		t.Fatalf("WildRoleCount = %d, want 1", snap.WildRoleCount)
	}
	if len(snap.Roles) != 2 {
		t.Fatalf("len(Roles) = %d, want 2", len(snap.Roles))
	}

	roleA := snap.Roles[0]
	if roleA.Role != "ROLE_A" || roleA.HasWild || len(roleA.Overrides) != 1 {
		t.Fatalf("roleA = %+v, want ROLE_A without wildcard and 1 override", roleA)
	}
	ovA := roleA.Overrides[0]
	wantReadA := bruteForceFieldSetFP([]string{"a", "b", "z"})
	wantWriteA := bruteForceFieldSetFP([]string{"w"})
	ovAKey := roleA.Role + "\x00" + snap.ConcreteRTs[ovA.RTRank]
	if rec.ovRead[ovAKey] != wantReadA || rec.ovWrite[ovAKey] != wantWriteA {
		t.Errorf("ROLE_A FPs mismatch: read=%+v want=%+v; write=%+v want=%+v", rec.ovRead[ovAKey], wantReadA, rec.ovWrite[ovAKey], wantWriteA)
	}
	rReadA := NewV3FieldPolicyReader(snap, ovA.ReadFull, -1, nil, ovA.ConcReadSourceIDs)
	gotReadA := readAllWithChunkSize(t, &rReadA, 7)
	if want := `{"whitelist":{"fullAccess":false,"fields":["a","b","z"]}}`; string(gotReadA) != want {
		t.Errorf("ROLE_A read policy = %s, want %s", gotReadA, want)
	}
	if int64(len(gotReadA)) != ovA.ReadJSONLen {
		t.Errorf("ROLE_A ReadJSONLen = %d, want %d", ovA.ReadJSONLen, len(gotReadA))
	}

	roleW := snap.Roles[1]
	if roleW.Role != "ROLE_W" || !roleW.HasWild {
		t.Fatalf("roleW = %+v, want ROLE_W with wildcard", roleW)
	}
	// Wildcard is resolved even though every concrete RT of ROLE_W has READ FULL_ACCESS.
	wantWildFP := bruteForceFieldSetFP([]string{"common"})
	if rec.wildRead[roleW.Role] != wantWildFP || rec.wildWrite[roleW.Role] != wantWildFP {
		t.Errorf("ROLE_W wild FPs = (%+v, %+v), want %+v", rec.wildRead[roleW.Role], rec.wildWrite[roleW.Role], wantWildFP)
	}
	if len(roleW.Overrides) != 1 || !roleW.Overrides[0].ReadFull || roleW.Overrides[0].ReadJSONLen != 45 {
		t.Errorf("ROLE_W override = %+v, want ReadFull with JSONLen 45", roleW.Overrides)
	}
}

func TestBuildTenantV3ObligationsSnapshot_AllInsertPosBoundaries(t *testing.T) {
	cases := []struct {
		name         string
		doc          string
		wantRTs      []string
		wantAllPos   int
		wantItemCnt  int64
	}{
		{
			name: "all_at_start_with_wildcard_only_and_rank0_override",
			doc: `[
				{"component":"c","resourceType":"all","roles":["R_OVR","R_WILD"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["common"]},
				{"component":"c","resourceType":"billing","roles":["R_OVR"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["bill"]},
				{"component":"c","resourceType":"zebra","roles":["R_ZEBRA"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"WHITELIST","fields":["z"]}
			]`,
			wantRTs:     []string{"billing", "zebra"},
			wantAllPos:  0,
			wantItemCnt: 7,
		},
		{
			name: "all_in_middle_between_uppercase_and_lowercase_concrete_RTs",
			doc: `[
				{"component":"c","resourceType":"all","roles":["R_OVR","R_WILD"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["common"]},
				{"component":"c","resourceType":"Invoice","roles":["R_OVR"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["inv"]},
				{"component":"c","resourceType":"zebra","roles":["R_OVR"],"fieldPolicyOperation":"WRITE","fieldPolicyType":"WHITELIST","fields":["z"]}
			]`,
			wantRTs:     []string{"Invoice", "zebra"},
			wantAllPos:  1,
			wantItemCnt: 6,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := [][]byte{[]byte(tc.doc)}
			snap, err := BuildTenantV3ObligationsSnapshot("t1", raw, false, 24<<20)
			if err != nil {
				t.Fatalf("BuildTenantV3ObligationsSnapshot = %v", err)
			}
			if !slices.Equal(snap.ConcreteRTs, tc.wantRTs) {
				t.Errorf("ConcreteRTs = %v, want %v", snap.ConcreteRTs, tc.wantRTs)
			}
			if snap.AllInsertPos != tc.wantAllPos {
				t.Errorf("AllInsertPos = %d, want %d", snap.AllInsertPos, tc.wantAllPos)
			}
			if snap.UnfilteredItemCount != tc.wantItemCnt {
				t.Errorf("UnfilteredItemCount = %d, want %d", snap.UnfilteredItemCount, tc.wantItemCnt)
			}
			items, itemBytes, itemCount, _, err := BuildTenantV3Obligations("t1", raw, false, 0)
			if err != nil {
				t.Fatalf("BuildTenantV3Obligations = %v", err)
			}
			if itemCount != snap.UnfilteredItemCount || itemBytes != snap.UnfilteredItemBytes {
				t.Errorf("snapshot (items=%d, bytes=%d) != Build (items=%d, bytes=%d)",
					snap.UnfilteredItemCount, snap.UnfilteredItemBytes, itemCount, itemBytes)
			}
			if int64(len(items)) != tc.wantItemCnt {
				t.Errorf("len(items) = %d, want %d", len(items), tc.wantItemCnt)
			}
		})
	}
}

func TestBuildTenantV3ObligationsSnapshot_CachedWildcardPlusConcreteOverrideAndZeroCap(t *testing.T) {
	doc := []byte(`[
		{"component":"c","resourceType":"all","roles":["ROLE_X"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["w1","w2"]},
		{"component":"c","resourceType":"Order","roles":["ROLE_X"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["c1","w2"]}
	]`)

	snap, err := BuildTenantV3ObligationsSnapshot("t1", [][]byte{doc}, false, 24<<20)
	if err != nil {
		t.Fatalf("BuildTenantV3ObligationsSnapshot(24MiB) = %v", err)
	}
	role := snap.Roles[0]
	if role.WildRead.CachedID < 0 {
		t.Fatalf("WildRead.CachedID = %d, want >= 0", role.WildRead.CachedID)
	}
	if len(role.WildRead.SourceIDs) == 0 {
		t.Fatalf("WildRead.SourceIDs cleared while CachedID >= 0")
	}
	ov := role.Overrides[0]
	if len(ov.ConcReadSourceIDs) == 0 {
		t.Fatalf("ConcReadSourceIDs empty")
	}
	reader := NewV3FieldPolicyReader(snap, ov.ReadFull, role.WildRead.CachedID, role.WildRead.SourceIDs, ov.ConcReadSourceIDs)
	got := readAllWithChunkSize(t, &reader, 5)
	const want = `{"whitelist":{"fullAccess":false,"fields":["c1","w1","w2"]}}`
	if string(got) != want {
		t.Errorf("wild+conc stream = %s, want %s", got, want)
	}
	if int64(len(got)) != ov.ReadJSONLen {
		t.Errorf("ov.ReadJSONLen = %d, want %d", ov.ReadJSONLen, len(got))
	}
	if int64(len(emptyFieldPolicyJSON)) != 46 || int64(len(fullAccessFieldPolicyJSON)) != 45 {
		t.Errorf("constant policy lengths = (%d, %d), want (46, 45)", len(emptyFieldPolicyJSON), len(fullAccessFieldPolicyJSON))
	}

	// Zero-cap disables CachedPolicies and CollapsedSlices while keeping
	// fullAccess (45 bytes) and empty whitelist (46 bytes) fast paths active.
	zeroDoc := []byte(`[
		{"component":"c","resourceType":"all","roles":["ROLE_Z"],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}
	]`)
	zeroSnap, err := BuildTenantV3ObligationsSnapshot("t1", [][]byte{zeroDoc}, false, 0)
	if err != nil {
		t.Fatalf("BuildTenantV3ObligationsSnapshot(0) = %v", err)
	}
	if len(zeroSnap.CachedPolicies) != 0 || len(zeroSnap.CollapsedSlices) != 0 {
		t.Errorf("zero cap cached=(%d, %d), want (0, 0)", len(zeroSnap.CachedPolicies), len(zeroSnap.CollapsedSlices))
	}
	rz := zeroSnap.Roles[0]
	rFull := NewV3FieldPolicyReader(zeroSnap, rz.WildRead.FullAccess, rz.WildRead.CachedID, rz.WildRead.SourceIDs, nil)
	rEmpty := NewV3FieldPolicyReader(zeroSnap, rz.WildWrite.FullAccess, rz.WildWrite.CachedID, rz.WildWrite.SourceIDs, nil)
	if gotFull := readAllWithChunkSize(t, &rFull, 1); string(gotFull) != string(fullAccessFieldPolicyJSON) || len(gotFull) != 45 {
		t.Errorf("zero-cap fullAccess = %q (%d), want %q (45)", gotFull, len(gotFull), fullAccessFieldPolicyJSON)
	}
	if gotEmpty := readAllWithChunkSize(t, &rEmpty, 1); string(gotEmpty) != string(emptyFieldPolicyJSON) || len(gotEmpty) != 46 {
		t.Errorf("zero-cap empty = %q (%d), want %q (46)", gotEmpty, len(gotEmpty), emptyFieldPolicyJSON)
	}
}

func TestBuildTenantV3ObligationsSnapshot_MaskedHeavyPromotionAndMaskedProllyHits(t *testing.T) {
	t.Run("masked wildcard heavy sets promoted to heavy bitsets", func(t *testing.T) {
		const nRoles = 5000
		w1 := make([]string, 32)
		w2 := make([]string, 32)
		for i := range 32 {
			w1[i] = fmt.Sprintf("w1_%03d", i)
			w2[i] = fmt.Sprintf("w2_%03d", i)
		}
		var b strings.Builder
		b.WriteByte('[')
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("ROLE_%04d", i)
		}
		rolesJSON, _ := json.Marshal(roles)
		w1JSON, _ := json.Marshal(w1)
		w2JSON, _ := json.Marshal(w2)
		fmt.Fprintf(&b, `{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s},`, rolesJSON, w1JSON)
		fmt.Fprintf(&b, `{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s},`, rolesJSON, w2JSON)
		fmt.Fprintf(&b, `{"component":"c","resourceType":"Order","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`, rolesJSON)
		for i := range nRoles {
			fmt.Fprintf(&b, `,{"component":"c","resourceType":"all","roles":["%s"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["s_%04d"]}`, roles[i], i)
		}
		b.WriteByte(']')

		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{[]byte(b.String())}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("buildTenantV3ObligationsSnapshotWithStats = %v", err)
		}
		if len(plan.heavySetIDs) < 2 {
			t.Errorf("len(plan.heavySetIDs) = %d, want >= 2 (W1 and W2 promoted despite concrete FULL_ACCESS)", len(plan.heavySetIDs))
		}
		if len(snap.Roles) != nRoles {
			t.Fatalf("len(snap.Roles) = %d, want %d", len(snap.Roles), nRoles)
		}
		wantRole0 := bruteForceFieldSetFP(append(append(slices.Clone(w1), w2...), "s_0000"))
		if got := rec.wildRead[snap.Roles[0].Role]; got != wantRole0 {
			t.Errorf("role 0 WildRead FP mismatch: got=%+v want=%+v", got, wantRole0)
		}
	})

	t.Run("masked wildcard varying interned light subsets trigger prollyCacheHits", func(t *testing.T) {
		const (
			nShared = 40
			nExtra  = 6
			nRoles  = 128
		)
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("ROLE_%03d", i)
		}
		rolesJSON, _ := json.Marshal(roles)

		var b strings.Builder
		b.WriteByte('[')
		// Mask every role on the only concrete RT with FULL_ACCESS.
		fmt.Fprintf(&b, `{"component":"c","resourceType":"Order","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`, rolesJSON)
		// 40 small shared light sets (each 2 fields -> weight 2*128 = 256 << 65536).
		for s := range nShared {
			fmt.Fprintf(&b, `,{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["sh_%02d_a","sh_%02d_b"]}`,
				rolesJSON, s, s)
		}
		// 6 extra shared light sets assigned to distinct subsets of roles (each shared by 64 roles -> multiSetRefs >= 2 -> interned).
		for e := range nExtra {
			var subset []string
			for r := range nRoles {
				if (r>>uint(e))&1 == 1 {
					subset = append(subset, roles[r])
				}
			}
			subJSON, _ := json.Marshal(subset)
			fmt.Fprintf(&b, `,{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["ex_%02d_a","ex_%02d_b"]}`,
				subJSON, e, e)
		}
		b.WriteByte(']')

		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{[]byte(b.String())}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("buildTenantV3ObligationsSnapshotWithStats = %v", err)
		}
		if len(plan.heavySetIDs) != 0 {
			t.Errorf("len(plan.heavySetIDs) = %d, want 0 (all sets must remain light)", len(plan.heavySetIDs))
		}
		if plan.prollyCacheHits == 0 {
			t.Errorf("plan.prollyCacheHits = 0, want > 0 on varying masked interned light subsets")
		}
		// Spot-check role 3 (bits 0 and 1 set) fingerprint against brute force.
		var wantFields []string
		for s := range nShared {
			wantFields = append(wantFields, fmt.Sprintf("sh_%02d_a", s), fmt.Sprintf("sh_%02d_b", s))
		}
		wantFields = append(wantFields, "ex_00_a", "ex_00_b", "ex_01_a", "ex_01_b")
		if got, want := rec.wildRead[snap.Roles[3].Role], bruteForceFieldSetFP(wantFields); got != want {
			t.Errorf("role 3 WildRead FP = %+v, want %+v", got, want)
		}
	})
}

func TestBuildTenantV3ObligationsSnapshot_HeavyConcreteOverrideAndFanoutBound(t *testing.T) {
	t.Run("heavy wild plus wildLight plus thousands of heavy concrete overrides match brute force", func(t *testing.T) {
		const nRTs = 1200
		wildHeavy := make([]string, 80)
		concHeavy := make([]string, 80)
		wildLight := make([]string, 10)
		for i := range 80 {
			wildHeavy[i] = fmt.Sprintf("h_%03d", i)
			concHeavy[i] = fmt.Sprintf("h_%03d", i+40) // 40 shared + 40 new
		}
		for i := range 10 {
			wildLight[i] = fmt.Sprintf("h_%03d", i+60) // overlaps concHeavy & wildHeavy
		}
		wildLight = append(wildLight, "disjoint_wl")

		whJSON, _ := json.Marshal(wildHeavy)
		chJSON, _ := json.Marshal(concHeavy)
		wlJSON, _ := json.Marshal(wildLight)

		var b strings.Builder
		b.WriteByte('[')
		fmt.Fprintf(&b, `{"component":"c","resourceType":"all","roles":["ROLE_H"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s},`, whJSON)
		fmt.Fprintf(&b, `{"component":"c","resourceType":"all","roles":["ROLE_H"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, wlJSON)
		for i := range nRTs {
			fmt.Fprintf(&b, `,{"component":"c","resourceType":"RT_%04d","roles":["ROLE_H"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, i, chJSON)
			fmt.Fprintf(&b, `,{"component":"c","resourceType":"RT_%04d","roles":["ROLE_H"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["rt_extra_%04d"]}`, i, i)
		}
		b.WriteByte(']')

		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{[]byte(b.String())}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("buildTenantV3ObligationsSnapshotWithStats = %v", err)
		}
		if len(plan.heavySetIDs) < 2 {
			t.Fatalf("len(plan.heavySetIDs) = %d, want >= 2", len(plan.heavySetIDs))
		}
		role := snap.Roles[0]
		for _, idx := range []int{0, 500, nRTs - 1} {
			ov := role.Overrides[idx]
			all := append(append(append(slices.Clone(wildHeavy), concHeavy...), wildLight...), fmt.Sprintf("rt_extra_%04d", idx))
			wantFP := bruteForceFieldSetFP(all)
			ovKey := role.Role + "\x00" + snap.ConcreteRTs[ov.RTRank]
			if got := rec.ovRead[ovKey]; got != wantFP {
				t.Errorf("override %d ReadFP = %+v, want %+v", idx, got, wantFP)
			}
			if ov.ReadJSONLen != wantFP.JSONLen() {
				t.Errorf("override %d ReadJSONLen = %d, want %d", idx, ov.ReadJSONLen, wantFP.JSONLen())
			}
		}
	})

	t.Run("wildcard x concrete fan-out stores only concrete deltas bounded by 2*events", func(t *testing.T) {
		const (
			nWild = 400
			nConc = 400
		)
		var b strings.Builder
		b.WriteByte('[')
		for i := range nWild {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"component":"c","resourceType":"all","roles":["ROLE_F"],"fieldPolicyOperation":"ALL","fieldPolicyType":"WHITELIST","fields":["w_%04d"]}`, i)
		}
		for i := range nConc {
			fmt.Fprintf(&b, `,{"component":"c","resourceType":"RT_%04d","roles":["ROLE_F"],"fieldPolicyOperation":"ALL","fieldPolicyType":"WHITELIST","fields":["c_%04d"]}`, i, i)
		}
		b.WriteByte(']')

		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{[]byte(b.String())}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, nil)
		if err != nil {
			t.Fatalf("buildTenantV3ObligationsSnapshotWithStats = %v", err)
		}
		var totalStoredIDs int
		for _, r := range snap.Roles {
			totalStoredIDs += len(r.WildRead.SourceIDs) + len(r.WildWrite.SourceIDs)
			for _, ov := range r.Overrides {
				totalStoredIDs += len(ov.ConcReadSourceIDs) + len(ov.ConcWriteSourceIDs)
			}
		}
		if limit := 2 * len(plan.events); totalStoredIDs > limit {
			t.Errorf("stored SourceIDs = %d, exceeds 2*len(events) = %d", totalStoredIDs, limit)
		}
	})
}

func TestV3FieldPolicyReader_TinyChunksEscapesLongPrefixAndOverlappingCollapsedUnions(t *testing.T) {
	t.Run("tiny buffer reads with >32 KiB escaped field match encode byte-for-byte", func(t *testing.T) {
		huge := strings.Repeat("a\"b\\c\x01\n\t\u2028\u2029", 3000) + "z\u00e9"
		fields1 := []string{"alpha", huge}
		fields2 := []string{"alpha", "beta\"quoted\\slash\x00\x1f", "gamma"}
		docJSON, err := json.Marshal([]map[string]any{
			{
				"component": "c", "resourceType": "Order", "roles": []string{"R"},
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": fields1,
			},
			{
				"component": "c", "resourceType": "Order", "roles": []string{"R"},
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": fields2,
			},
		})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		snap, err := BuildTenantV3ObligationsSnapshot("t1", [][]byte{docJSON}, false, 0)
		if err != nil {
			t.Fatalf("BuildTenantV3ObligationsSnapshot = %v", err)
		}
		merged := []string{"alpha", "beta\"quoted\\slash\x00\x1f", "gamma", huge}
		slices.Sort(merged)
		want, err := encode(V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: merged}})
		if err != nil {
			t.Fatalf("encode want: %v", err)
		}
		ov := snap.Roles[0].Overrides[0]
		if ov.ReadJSONLen != int64(len(want)) {
			t.Fatalf("ov.ReadJSONLen = %d, want %d", ov.ReadJSONLen, len(want))
		}
		for _, chunkSize := range []int{1, 7, 64, 4096} {
			r := NewV3FieldPolicyReader(snap, ov.ReadFull, -1, nil, ov.ConcReadSourceIDs)
			got := readAllWithChunkSize(t, &r, chunkSize)
			if !bytes.Equal(got, want) {
				t.Fatalf("chunk=%d mismatch: len(got)=%d len(want)=%d", chunkSize, len(got), len(want))
			}
		}
	})

	t.Run("long-prefix loser tree avoids quadratic comparisons", func(t *testing.T) {
		longPrefix := strings.Repeat("z", 256<<10)
		longA := longPrefix + "1"
		longB := longPrefix + "2"
		shortFields := make([]string, 20000)
		for i := range shortFields {
			shortFields[i] = fmt.Sprintf("a_%06d", i)
		}
		docJSON, err := json.Marshal([]map[string]any{
			{"component": "c", "resourceType": "Order", "roles": []string{"R"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": shortFields},
			{"component": "c", "resourceType": "Order", "roles": []string{"R"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{longA}},
			{"component": "c", "resourceType": "Order", "roles": []string{"R"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{longB}},
		})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		snap, err := BuildTenantV3ObligationsSnapshot("t1", [][]byte{docJSON}, false, 0)
		if err != nil {
			t.Fatalf("BuildTenantV3ObligationsSnapshot = %v", err)
		}
		ov := snap.Roles[0].Overrides[0]
		var longCmps int64
		r := NewV3FieldPolicyReader(snap, ov.ReadFull, -1, nil, ov.ConcReadSourceIDs)
		r.LongCmps = &longCmps
		got := readAllWithChunkSize(t, &r, 4096)
		if int64(len(got)) != ov.ReadJSONLen {
			t.Errorf("len(got) = %d, want %d", len(got), ov.ReadJSONLen)
		}
		if longCmps > 16 {
			t.Errorf("long-prefix comparisons = %d, want <= 16 (loser tree must not re-compare longA/longB on short advances)", longCmps)
		}
	})

	t.Run("overlapping multi-set unions collapse in both light and heavy variants", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			nRoles    int
			op        string
			wantHeavy bool
			wild      bool
		}{
			{name: "light_255_roles_READ", nRoles: 255, op: "READ", wantHeavy: false},
			{name: "heavy_260_roles_READ", nRoles: 260, op: "READ", wantHeavy: true},
			{name: "heavy_255_roles_ALL", nRoles: 255, op: "ALL", wantHeavy: true},
			{name: "caseA_wildcard_shortcut", nRoles: 64, op: "READ", wantHeavy: false, wild: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				const (
					nSharedSets = 120
					setSize     = 255
				)
				roles := make([]string, tc.nRoles)
				for i := range tc.nRoles {
					roles[i] = fmt.Sprintf("ROLE_%03d", i)
				}
				rolesJSON, _ := json.Marshal(roles)

				rt := "Order"
				if tc.wild {
					rt = "all"
				}
				var b strings.Builder
				b.WriteByte('[')
				for s := range nSharedSets {
					if s > 0 {
						b.WriteByte(',')
					}
					fields := make([]string, setSize)
					for f := range setSize {
						fields[f] = fmt.Sprintf("f_%03d", (s+f)%300)
					}
					fJSON, _ := json.Marshal(fields)
					fmt.Fprintf(&b, `{"component":"c","resourceType":%q,"roles":%s,"fieldPolicyOperation":%q,"fieldPolicyType":"WHITELIST","fields":%s}`,
						rt, rolesJSON, tc.op, fJSON)
				}
				for r := range tc.nRoles {
					fmt.Fprintf(&b, `,{"component":"c","resourceType":%q,"roles":[%q],"fieldPolicyOperation":%q,"fieldPolicyType":"WHITELIST","fields":["uniq_%03d"]}`,
						rt, roles[r], tc.op, r)
				}
				b.WriteByte(']')

				snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{[]byte(b.String())}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, nil)
				if err != nil {
					t.Fatalf("buildTenantV3ObligationsSnapshotWithStats = %v", err)
				}
				if tc.wantHeavy && len(plan.heavySetIDs) == 0 {
					t.Fatalf("expected heavy set promotion in %s, got 0 heavy sets", tc.name)
				}
				if !tc.wantHeavy && len(plan.heavySetIDs) != 0 {
					t.Fatalf("expected light sets in %s, got %d heavy sets", tc.name, len(plan.heavySetIDs))
				}
				if len(snap.CollapsedSlices) == 0 {
					t.Fatalf("CollapsedSlices is empty in %s", tc.name)
				}

				var totalAdvances int64
				for ri := range snap.Roles {
					role := &snap.Roles[ri]
					var wildSrc, concSrc []int32
					if tc.wild {
						wildSrc = role.WildRead.SourceIDs
					} else {
						concSrc = role.Overrides[0].ConcReadSourceIDs
					}
					if totalSrc := len(wildSrc) + len(concSrc); totalSrc > 2 {
						t.Fatalf("role %d has %d sources, want <= 2 (collapsed shared union + 1 singleton)", ri, totalSrc)
					}
					r := NewV3FieldPolicyReader(snap, false, -1, wildSrc, concSrc)
					r.CursorAdvances = &totalAdvances
					_ = readAllWithChunkSize(t, &r, 4096)
				}
				// Each role emits 301 unique fields from 2 sources -> ~301 advances/role (vs >30,000 uncollapsed).
				if maxWant := int64(tc.nRoles) * 400; totalAdvances > maxWant {
					t.Errorf("total cursor advances = %d, want <= %d", totalAdvances, maxWant)
				}
			})
		}
	})

	t.Run("strict mode rejects corrupt obligations and empty array yields zero roles", func(t *testing.T) {
		if _, err := BuildTenantV3ObligationsSnapshot("t1", [][]byte{[]byte(`{"bad":1}`)}, false, 24<<20); err == nil {
			t.Errorf("expected error for non-array obligation document in strict mode")
		}
		snap, err := BuildTenantV3ObligationsSnapshot("t1", [][]byte{[]byte(`[]`)}, false, 24<<20)
		if err != nil {
			t.Fatalf("empty [] = %v", err)
		}
		if len(snap.Roles) != 0 {
			t.Errorf("len(snap.Roles) = %d, want 0", len(snap.Roles))
		}
	})
}

func TestExportPolicySetV4Bytes_PreservesStoredExpressionsAtEveryDepth(t *testing.T) {
	raw := []byte(`{
		"policySetId":"11111111-1111-4111-8111-111111111111",
		"name":"Root",
		"type":"DEFAULT",
		"domain":"billing",
		"status":"ACTIVE",
		"target":"subject.isM2M == true",
		"combiningAlgorithm":"DENY_UNLESS_PERMIT",
		"policies":[{
			"policyId":"22222222-2222-4222-8222-222222222222",
			"name":"P1",
			"target":"subject.serviceAccount == 'svc-1'",
			"combiningAlgorithm":"DENY_UNLESS_PERMIT",
			"rules":[{
				"ruleId":"33333333-3333-4333-8333-333333333333",
				"ruleType":"DEFAULT",
				"effect":"ALLOW",
				"condition":"subject.isM2M IN true , false"
			}]
		}],
		"policySets":[{
			"policySetId":"44444444-4444-4444-8444-444444444444",
			"name":"Child",
			"type":"DEFAULT",
			"domain":"",
			"status":"DRAFT",
			"combiningAlgorithm":"DENY_UNLESS_PERMIT"
		}]
	}`)
	canon, err := Canonical(raw)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	tid, err := TenantJSON("acme")
	if err != nil {
		t.Fatalf("TenantJSON: %v", err)
	}
	v4Bytes, err := ExportPolicySetV4Bytes(canon, tid)
	if err != nil {
		t.Fatalf("ExportPolicySetV4Bytes: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(v4Bytes, &got); err != nil {
		t.Fatalf("unmarshal v4: %v", err)
	}
	if got["target"] != "subject.isM2M == true" || got["tenantId"] != "acme" {
		t.Errorf("root target/tenantId = (%v, %v)", got["target"], got["tenantId"])
	}
	policies := got["policies"].([]any)
	p0 := policies[0].(map[string]any)
	if p0["target"] != "subject.serviceAccount == 'svc-1'" || p0["tenantId"] != "acme" {
		t.Errorf("policy target/tenantId = (%v, %v)", p0["target"], p0["tenantId"])
	}
	r0 := p0["rules"].([]any)[0].(map[string]any)
	if _, hasTarget := r0["target"]; hasTarget {
		t.Errorf("absent rule target was unexpectedly added: %v", r0["target"])
	}
	if r0["condition"] != "subject.isM2M IN true , false" || r0["tenantId"] != "acme" {
		t.Errorf("rule condition/tenantId = (%v, %v)", r0["condition"], r0["tenantId"])
	}
	child := got["policySets"].([]any)[0].(map[string]any)
	if _, hasTarget := child["target"]; hasTarget {
		t.Errorf("absent child target was unexpectedly added: %v", child["target"])
	}
	if child["tenantId"] != "acme" {
		t.Errorf("child tenantId = %v, want acme", child["tenantId"])
	}
	if nested, ok := child["policySets"].([]any); !ok || len(nested) != 0 {
		t.Errorf("child policySets = %T %v, want empty []", child["policySets"], child["policySets"])
	}
}

func TestBuildTenantV3ObligationsSnapshot_CollapseSourceIDsWorkBudgetAndHeavyLightSeparation(t *testing.T) {
	t.Run("10000 roles sharing 100000-field heavy wildcard plus per-pair singleton do zero collapse materialization", func(t *testing.T) {
		const nRoles = 10000
		const nBigFields = 100000

		allRoles := make([]string, nRoles)
		for i := range nRoles {
			allRoles[i] = fmt.Sprintf("R_%05d", i)
		}
		bigFields := make([]string, nBigFields)
		for i := range nBigFields {
			bigFields[i] = fmt.Sprintf("bf%05d", i)
		}

		// Build JSON directly for speed: 1 shared heavy wildcard (100k fields x 10k roles),
		// 5000 per-pair singleton wildcards, and concrete FULL_ACCESS masking all roles.
		var sb strings.Builder
		sb.Grow(4 << 20)
		sb.WriteString(`[{"component":"c","resourceType":"all","roles":`)
		rolesRaw, _ := json.Marshal(allRoles)
		sb.Write(rolesRaw)
		sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":`)
		fieldsRaw, _ := json.Marshal(bigFields)
		sb.Write(fieldsRaw)
		sb.WriteString(`},{"component":"c","resourceType":"Order","roles":`)
		sb.Write(rolesRaw)
		sb.WriteString(`,"fieldPolicyOperation":"ALL","fieldPolicyType":"FULL_ACCESS"}`)
		for p := 0; p < nRoles; p += 2 {
			fmt.Fprintf(&sb, `,{"component":"c","resourceType":"all","roles":["R_%05d","R_%05d"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["s_%05d"]}`, p, p+1, p)
		}
		sb.WriteByte(']')

		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{[]byte(sb.String())}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, nil)
		if err != nil {
			t.Fatalf("buildTenantV3ObligationsSnapshotWithStats: %v", err)
		}
		if len(snap.Roles) != nRoles {
			t.Fatalf("len(snap.Roles) = %d, want %d", len(snap.Roles), nRoles)
		}
		if plan.collapsedMaterializedFields != 0 {
			t.Errorf("collapsedMaterializedFields = %d, want 0 (heavy wildcard must stay separate from varying singletons)", plan.collapsedMaterializedFields)
		}
	})

	t.Run("heavy wildcard plus 3 distinct light singletons per pair collapses only tiny light triplets", func(t *testing.T) {
		const nRoles = 200
		const nHeavyFields = 1000 // 200 * 1000 = 200,000 >= 65536 -> heavy

		allRoles := make([]string, nRoles)
		for i := range nRoles {
			allRoles[i] = fmt.Sprintf("R_%03d", i)
		}
		heavyFields := make([]string, nHeavyFields)
		for i := range nHeavyFields {
			heavyFields[i] = fmt.Sprintf("hf_%04d", i)
		}
		obs := []any{
			map[string]any{
				"component":            "c",
				"resourceType":         "all",
				"roles":                allRoles,
				"fieldPolicyOperation": "READ",
				"fieldPolicyType":      "WHITELIST",
				"fields":               heavyFields,
			},
		}
		for p := 0; p < nRoles; p += 2 {
			pair := []string{allRoles[p], allRoles[p+1]}
			for k := range 3 {
				obs = append(obs, map[string]any{
					"component":            "c",
					"resourceType":         "all",
					"roles":                pair,
					"fieldPolicyOperation": "READ",
					"fieldPolicyType":      "WHITELIST",
					"fields":               []string{fmt.Sprintf("lit_%03d_%d", p, k)},
				})
			}
		}
		raw, _ := json.Marshal(obs)
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, nil)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		// 100 distinct pairs x 3 light fields = at most 300 work steps (never merging the 1000-field heavy set!).
		if plan.collapsedMaterializedFields > 300 {
			t.Errorf("collapsedMaterializedFields = %d, want <= 300 (heavy set must not be re-merged)", plan.collapsedMaterializedFields)
		}
		// Verify streamed output of pair 0 matches brute-force union of heavyFields + 3 light fields.
		r0 := snap.Roles[0]
		wantFields := append(slices.Clone(heavyFields), "lit_000_0", "lit_000_1", "lit_000_2")
		slices.Sort(wantFields)
		wantJSON, _ := encode(V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: wantFields}})
		rdr := NewV3FieldPolicyReader(snap, false, -1, r0.WildRead.SourceIDs, nil)
		gotJSON, err := io.ReadAll(&rdr)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Errorf("streamed bytes mismatch for pair 0: len=%d, want len=%d", len(gotJSON), len(wantJSON))
		}
	})

	t.Run("repeated over-budget 3-set merges charge work budget and stay O(policyCacheCapBytes)", func(t *testing.T) {
		const nGroups = 60
		const perSetFields = 60 // each individual set = 960 bytes (< cap), 3 disjoint sets = 180 fields = 2880 bytes (> cap)
		const capBytes int64 = 2000

		var obs []any
		for g := range nGroups {
			pair := []string{fmt.Sprintf("G_%03d_A", g), fmt.Sprintf("G_%03d_B", g)}
			for s := range 3 {
				fields := make([]string, perSetFields)
				for i := range perSetFields {
					fields[i] = fmt.Sprintf("g%03d_s%d_f%03d", g, s, i)
				}
				obs = append(obs, map[string]any{
					"component":            "c",
					"resourceType":         "all",
					"roles":                pair,
					"fieldPolicyOperation": "READ",
					"fieldPolicyType":      "WHITELIST",
					"fields":               fields,
				})
			}
		}
		raw, _ := json.Marshal(obs)
		// Pass unionCacheCap=1 (positive, smaller than any cache entry) so
		// collapsedLightCache does not pre-populate keys during fingerprinting,
		// ensuring every over-budget group reaches mergeInternedFieldIDsBounded.
		_, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, capBytes, 1, nil, nil)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if plan.collapsedMaterializedFields == 0 {
			t.Fatalf("expected at least one bounded merge attempt to execute and charge work budget, got 0")
		}
		// Work budget is capBytes (2000 bytes => 125 steps); at most one over-budget merge aborts at <= 126 steps,
		// and all remaining 59 groups skip immediately in O(1) (without charging aborted merges this exceeds 7,000).
		if maxAllowed := capBytes/16 + 10; plan.collapsedMaterializedFields > maxAllowed {
			t.Errorf("collapsedMaterializedFields = %d, want <= %d (work budget must charge aborted merges)", plan.collapsedMaterializedFields, maxAllowed)
		}
	})
}

func TestBuildTenantV3ObligationsSnapshot_BoundedPerFieldFingerprintMemoryAndEviction(t *testing.T) {
	t.Run("direct-mapped cache handles slot collisions with exact fingerprints", func(t *testing.T) {
		// Create v3FieldFPCacheSize + 5 distinct interned fields shared by 2 roles so
		// fid 0 and fid 4096 map to the exact same slot and evict each other cleanly.
		const nFields = v3FieldFPCacheSize + 5
		fields := make([]string, nFields)
		for i := range nFields {
			fields[i] = fmt.Sprintf("f%05d", i)
		}
		raw, _ := json.Marshal([]any{
			map[string]any{
				"component":            "c",
				"resourceType":         "Order",
				"roles":                []string{"R1", "R2"},
				"fieldPolicyOperation": "READ",
				"fieldPolicyType":      "WHITELIST",
				"fields":               fields,
			},
			map[string]any{
				"component":            "c",
				"resourceType":         "Order",
				"roles":                []string{"R1", "R2"},
				"fieldPolicyOperation": "READ",
				"fieldPolicyType":      "WHITELIST",
				"fields":               []string{fields[0], fields[v3FieldFPCacheSize]},
			},
		})
		rec := newSnapshotFPRecorder()
		snap, _, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		wantFP := bruteForceFieldSetFP(fields)
		ov := snap.Roles[0].Overrides[0]
		gotFP := rec.ovRead[snap.Roles[0].Role+"\x00"+snap.ConcreteRTs[ov.RTRank]]
		if gotFP != wantFP {
			t.Errorf("eviction FP = %+v, want %+v", gotFP, wantFP)
		}
	})

	t.Run("500k distinct 6-char interned fields stay well under 128 MiB without per-field FP array", func(t *testing.T) {
		const nFields = 500000
		var sb strings.Builder
		sb.Grow(nFields * 9)
		sb.WriteString(`[{"component":"c","resourceType":"Order","roles":["R1","R2"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[`)
		for i := range nFields {
			if i > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, `"f%05x"`, i)
		}
		sb.WriteString(`]},{"component":"c","resourceType":"Order","roles":["R1","R2"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["extra1"]}]`)
		doc := []byte(sb.String())
		sb.Reset()

		plan, _, err := buildV3ObligationsPlanWithOptions("t1", [][]byte{doc}, false, nil, 0, v3MaxUnionBitsCacheBytes, true)
		if err != nil {
			t.Fatalf("build plan 500k fields: %v", err)
		}
		if len(plan.fieldTable) != nFields+1 {
			t.Fatalf("len(fieldTable) = %d, want %d", len(plan.fieldTable), nFields+1)
		}

		// With the fixed 4096-slot direct-mapped cache instead of a per-field slice
		// (500k * 144 B = 72 MiB), initFingerprints allocates under 2 MiB across 500k interned fields.
		runtime.GC()
		var beforeInit, afterInit runtime.MemStats
		runtime.ReadMemStats(&beforeInit)
		plan.initFingerprints()
		runtime.ReadMemStats(&afterInit)

		if len(plan.fieldFPCache) != v3FieldFPCacheSize {
			t.Errorf("len(plan.fieldFPCache) = %d, want %d", len(plan.fieldFPCache), v3FieldFPCacheSize)
		}
		if initAlloc := afterInit.TotalAlloc - beforeInit.TotalAlloc; initAlloc > 4<<20 {
			t.Errorf("initFingerprints TotalAlloc for 500k interned fields = %d bytes (> 4 MiB)", initAlloc)
		}

		rec := newSnapshotFPRecorder()
		snap, err := plan.buildSnapshot("t1", 0, nil, rec)
		if err != nil {
			t.Fatalf("buildSnapshot 500k fields: %v", err)
		}
		if plan.fieldFPCache != nil {
			t.Errorf("expected fieldFPCache cleared after buildSnapshot, got len=%d", len(plan.fieldFPCache))
		}
		ov := snap.Roles[0].Overrides[0]
		ovFP := rec.ovRead[snap.Roles[0].Role+"\x00"+snap.ConcreteRTs[ov.RTRank]]
		if ovFP.Count != nFields+1 {
			t.Errorf("ReadFP.Count = %d, want %d", ovFP.Count, nFields+1)
		}
		// Every field is 6 ASCII chars -> JSON encoded len = 8, slot = 9 bytes.
		const wantSlotLen = int64(nFields+1) * 9
		if ovFP.SlotLen != wantSlotLen {
			t.Errorf("ReadFP.SlotLen = %d, want %d", ovFP.SlotLen, wantSlotLen)
		}
		// Exercise both sides of the v3FieldFPWithSlot stack fast-path boundary (241 vs 242 bytes)
		// and verify exact parity against independent sha512.New() hashing.
		for _, fieldLen := range []int{241, 242, 300} {
			f := strings.Repeat("a", fieldLen)
			got := v3FieldFPWithSlot(f, jsonEncodedLen(f)+1)
			var want V3FieldSetFingerprint
			h0 := sha512.New()
			_, _ = h0.Write(v3FPPrefix0)
			_, _ = io.WriteString(h0, f)
			d0 := h0.Sum(nil)
			h1 := sha512.New()
			_, _ = h1.Write(v3FPPrefix1)
			_, _ = io.WriteString(h1, f)
			d1 := h1.Sum(nil)
			for i := range 8 {
				want.Sum[i] = binary.BigEndian.Uint64(d0[i*8 : (i+1)*8])
				want.Sum[i+8] = binary.BigEndian.Uint64(d1[i*8 : (i+1)*8])
			}
			want.Count = 1
			want.SlotLen = int64(fieldLen) + 3
			if got != want {
				t.Errorf("v3FieldFPWithSlot(len=%d) = %+v, want %+v", fieldLen, got, want)
			}
		}
	})
}

func TestBuildTenantV3ObligationsSnapshot_CollapseProllyChunkBudgetFallback(t *testing.T) {
	// 40 shared light interned sets (> v3ProllyMaxChunk = 32), each with 25 distinct fields
	// (1000 distinct fields total => full union entry > 16,000 bytes). A cap of 10,000 bytes
	// allocates nonChunkCap=5,000 and chunkCap=5,000: the full union is rejected, a prefix
	// of level-0 Prolly chunks is cached in CollapsedSlices (reused across roles), and the
	// remaining chunks fall back to raw IDs once chunkCap is exhausted.
	const nSets = 40
	const fieldsPerSet = 25
	const capBytes int64 = 10000

	var obs []any
	allFields := make([]string, 0, nSets*fieldsPerSet)
	for s := range nSets {
		fs := make([]string, fieldsPerSet)
		for i := range fieldsPerSet {
			f := fmt.Sprintf("pc_%02d_%02d", s, i)
			fs[i] = f
			allFields = append(allFields, f)
		}
		obs = append(obs, map[string]any{
			"component":            "c",
			"resourceType":         "all",
			"roles":                []string{"R1", "R2"},
			"fieldPolicyOperation": "READ",
			"fieldPolicyType":      "WHITELIST",
			"fields":               fs,
		})
	}
	raw, _ := json.Marshal(obs)
	snap, _, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, capBytes, v3MaxUnionBitsCacheBytes, nil, nil)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(snap.CollapsedSlices) == 0 {
		t.Fatalf("expected at least one level-0 Prolly chunk cached in CollapsedSlices")
	}

	// Verify both roles share negative CollapsedSlices IDs AND still have raw positive IDs
	// from the budget-exhaustion fallback.
	var negCount, posCount int
	for _, id := range snap.Roles[0].WildRead.SourceIDs {
		if id < 0 {
			negCount++
		} else {
			posCount++
		}
	}
	if negCount == 0 || posCount == 0 {
		t.Errorf("R1 SourceIDs neg=%d pos=%d, want both >0 (partial Prolly-chunk caching + raw fallback)", negCount, posCount)
	}
	if !slices.Equal(snap.Roles[0].WildRead.SourceIDs, snap.Roles[1].WildRead.SourceIDs) {
		t.Errorf("R2 did not reuse the same CollapsedSlices IDs as R1: %v vs %v",
			snap.Roles[1].WildRead.SourceIDs, snap.Roles[0].WildRead.SourceIDs)
	}

	// Verify byte-exact streaming output equals brute-force encode and ReadJSONLen.
	slices.Sort(allFields)
	wantJSON, _ := encode(V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: allFields}})
	for _, role := range snap.Roles {
		if role.WildRead.JSONLen != int64(len(wantJSON)) {
			t.Errorf("role %s JSONLen = %d, want %d", role.Role, role.WildRead.JSONLen, len(wantJSON))
		}
		rdr := NewV3FieldPolicyReader(snap, false, role.WildRead.CachedID, role.WildRead.SourceIDs, nil)
		gotJSON, err := io.ReadAll(&rdr)
		if err != nil {
			t.Fatalf("ReadAll %s: %v", role.Role, err)
		}
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Errorf("role %s streamed JSON mismatch (got len %d, want len %d)", role.Role, len(gotJSON), len(wantJSON))
		}
	}
}

func TestBuildTenantV3ObligationsSnapshot_FingerprintBranchCoverage(t *testing.T) {
	t.Run("over 256 shared heavy wildcard sets plus concrete shared heavy override exercises computeCompSharedFPFromBase", func(t *testing.T) {
		// 260 shared heavy sets in one connected Venn component (all share "bridge", plus 256
		// unique fields each = 257 fields; shared across 260 roles -> weight 260*257 = 66820 >= 65536).
		const nHeavy = 260
		const nWildHeavy = 257 // > v3SmallWildSharedHeavyLimit (256)
		const nRoles = 260

		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("H_%03d", i)
		}
		obs := make([]any, 0, nHeavy+4)
		setFields := make([][]string, nHeavy)
		for h := range nHeavy {
			fs := make([]string, 0, 258)
			fs = append(fs, "bridge")
			if h == nWildHeavy || h == nWildHeavy+1 {
				// Distinct shared Venn atom owned by {H_257, H_258} and absent from all
				// wildcard sets H_0..H_256 so computeCompSharedFPFromBase must include
				// extra's newly added shared atoms (not only heavyUniqueFP).
				fs = append(fs, "conc_shared_atom")
			}
			for k := range 256 {
				fs = append(fs, fmt.Sprintf("h%03d_%03d", h, k))
			}
			setFields[h] = fs
			if h < nWildHeavy {
				obs = append(obs, map[string]any{
					"component":            "c",
					"resourceType":         "all",
					"roles":                roles,
					"fieldPolicyOperation": "READ",
					"fieldPolicyType":      "WHITELIST",
					"fields":               fs,
				})
			} else {
				// Share H_257..H_259 across all 260 roles on concrete RTs so they are heavy
				// in the same connected Venn component and act as concrete overrides.
				obs = append(obs, map[string]any{
					"component":            "c",
					"resourceType":         fmt.Sprintf("RT_%d", h-nWildHeavy),
					"roles":                roles,
					"fieldPolicyOperation": "READ",
					"fieldPolicyType":      "WHITELIST",
					"fields":               fs,
				})
			}
		}
		raw, _ := json.Marshal(obs)
		rec := newSnapshotFPRecorder()
		snap, _, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}

		// Check role 0 override on RT_0 (wild H_0..H_256 + concrete H_257).
		var wantFields []string
		for h := range nWildHeavy {
			wantFields = append(wantFields, setFields[h]...)
		}
		wantFields = append(wantFields, setFields[nWildHeavy]...)
		wantFP := bruteForceFieldSetFP(wantFields)

		r0 := snap.Roles[0]
		if len(r0.Overrides) != nHeavy-nWildHeavy {
			t.Fatalf("len(r0.Overrides) = %d, want %d", len(r0.Overrides), nHeavy-nWildHeavy)
		}
		ov := r0.Overrides[0]
		gotFP := rec.ovRead[r0.Role+"\x00"+snap.ConcreteRTs[ov.RTRank]]
		if gotFP != wantFP {
			t.Errorf("computeCompSharedFPFromBase ReadFP = %+v, want %+v", gotFP, wantFP)
		}
		rdr := NewV3FieldPolicyReader(snap, false, r0.WildRead.CachedID, r0.WildRead.SourceIDs, ov.ConcReadSourceIDs)
		gotJSON, err := io.ReadAll(&rdr)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if int64(len(gotJSON)) != ov.ReadJSONLen {
			t.Errorf("streamed len = %d, want ReadJSONLen %d", len(gotJSON), ov.ReadJSONLen)
		}
	})

	t.Run("dense-shared wildLight with 2 shared Venn atoms and unmasked rem exercises unmaskedWildLightSharedFP", func(t *testing.T) {
		// 3 heavy sets H_0, H_1, H_2 (each 257 fields across 260 roles -> heavy) forming
		// 2 distinct shared Venn atoms: atom_01 (in H_0 & H_1) and atom_12 (in H_1 & H_2).
		// p.words == 1; R_DENSE has light wildcard {atom_01, atom_12, light_only} -> len(touchedAtoms)==2 >= p.words -> hasDenseShared==true.
		// Concrete override adds ONLY H_0, masking atom_01 while leaving atom_12 unmasked (rem != 0).
		const nRoles = 260
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("D_%03d", i)
		}
		makeHeavy := func(prefix string, shared ...string) []string {
			fs := make([]string, 0, 257)
			fs = append(fs, shared...)
			for len(fs) < 257 {
				fs = append(fs, fmt.Sprintf("%s_%03d", prefix, len(fs)))
			}
			return fs
		}
		h0 := makeHeavy("h0", "atom_01")
		h1 := makeHeavy("h1", "atom_01", "atom_12")
		h2 := makeHeavy("h2", "atom_12")

		obs := []any{
			map[string]any{"component": "c", "resourceType": "all", "roles": roles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"}},
			map[string]any{"component": "c", "resourceType": "Base0", "roles": roles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0},
			map[string]any{"component": "c", "resourceType": "Base1", "roles": roles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h1},
			map[string]any{"component": "c", "resourceType": "Base2", "roles": roles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h2},
			map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R_DENSE"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"atom_01", "atom_12", "light_only"}},
			map[string]any{"component": "c", "resourceType": "TargetRT", "roles": []string{"R_DENSE"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0},
		}
		raw, _ := json.Marshal(obs)
		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) != 3 || plan.numAtomSlots < 2 {
			t.Fatalf("fixture did not reach dense-shared heavy atom setup: heavySets=%d atomSlots=%d", len(plan.heavySetIDs), plan.numAtomSlots)
		}
		var rDense *V3RoleObligationSummary
		for i := range snap.Roles {
			if snap.Roles[i].Role == "R_DENSE" {
				rDense = &snap.Roles[i]
				break
			}
		}
		if rDense == nil || len(rDense.Overrides) != 1 {
			t.Fatalf("R_DENSE missing or wrong overrides: %+v", rDense)
		}
		wantFields := append(slices.Clone(h0), "atom_01", "atom_12", "light_only")
		wantFP := bruteForceFieldSetFP(wantFields)
		ov := rDense.Overrides[0]
		gotFP := rec.ovRead[rDense.Role+"\x00"+snap.ConcreteRTs[ov.RTRank]]
		if gotFP != wantFP {
			t.Errorf("dense-shared unmaskedWildLightSharedFP ReadFP = %+v, want %+v", gotFP, wantFP)
		}
		rdr := NewV3FieldPolicyReader(snap, false, rDense.WildRead.CachedID, rDense.WildRead.SourceIDs, ov.ConcReadSourceIDs)
		gotJSON, err := io.ReadAll(&rdr)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		slices.Sort(wantFields)
		wantFields = slices.Compact(wantFields)
		wantJSON, _ := encode(V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: wantFields}})
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Errorf("R_DENSE streamed JSON mismatch: got len %d (%q...), want len %d (%q...)",
				len(gotJSON), gotJSON[:min(len(gotJSON), 64)], len(wantJSON), wantJSON[:min(len(wantJSON), 64)])
		}
	})

	t.Run("non-empty wildLight plus 2 interned concLight sets across roles and RTs exercises cacheExcLightFP and wildOnlyFPCache", func(t *testing.T) {
		obs := []any{
			map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R_A", "R_B"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"w1", "shared_wc1", "shared_all"}},
			map[string]any{"component": "c", "resourceType": "RT_0", "roles": []string{"R_A", "R_B"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"c1", "shared_wc1", "shared_c12"}},
			map[string]any{"component": "c", "resourceType": "RT_0", "roles": []string{"R_A", "R_B"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"c2", "shared_c12", "shared_all"}},
			map[string]any{"component": "c", "resourceType": "RT_1", "roles": []string{"R_A", "R_B"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"c1", "shared_wc1", "shared_c12"}},
			map[string]any{"component": "c", "resourceType": "RT_1", "roles": []string{"R_A", "R_B"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"c2", "shared_c12", "shared_all"}},
		}
		raw, _ := json.Marshal(obs)
		rec := newSnapshotFPRecorder()
		snap, _, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		wantFields := []string{"c1", "c2", "shared_all", "shared_c12", "shared_wc1", "w1"}
		wantFP := bruteForceFieldSetFP(wantFields)
		wantJSON, _ := encode(V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: wantFields}})
		for _, role := range snap.Roles {
			if len(role.Overrides) != 2 {
				t.Fatalf("role %s overrides = %d, want 2", role.Role, len(role.Overrides))
			}
			for _, ov := range role.Overrides {
				gotFP := rec.ovRead[role.Role+"\x00"+snap.ConcreteRTs[ov.RTRank]]
				if gotFP != wantFP {
					t.Errorf("role %s ov ReadFP = %+v, want %+v", role.Role, gotFP, wantFP)
				}
				rdr := NewV3FieldPolicyReader(snap, false, role.WildRead.CachedID, role.WildRead.SourceIDs, ov.ConcReadSourceIDs)
				gotJSON, err := io.ReadAll(&rdr)
				if err != nil {
					t.Fatalf("ReadAll: %v", err)
				}
				if !bytes.Equal(gotJSON, wantJSON) {
					t.Errorf("role %s streamed JSON = %s, want %s", role.Role, gotJSON, wantJSON)
				}
			}
		}
	})
}

func TestBuildTenantV3ObligationsSnapshot_HeavyVennCollapseAndBudgetIsolation(t *testing.T) {
	t.Run("400 overlapping 4000-field heavy sets collapse into 1 entry with exact distinct work", func(t *testing.T) {
		const (
			nHeavySets  = 400
			fieldsPer   = 4000
			nRoles      = 800
			exactUnique = fieldsPer + nHeavySets - 1
		)
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("RH_%04d", i)
		}
		rolesJSON, _ := json.Marshal(roles)

		var sb strings.Builder
		sb.Grow(16 << 20)
		sb.WriteByte('[')
		// Precede heavy sets with non-heavy sets so sid != heavyIDBySet[sid].
		for p := range 5 {
			if p > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, `{"component":"c","resourceType":"PreRT","roles":["PRE_%d"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["pre_%d"]}`, p, p)
		}
		for s := range nHeavySets {
			sb.WriteString(`,{"component":"c","resourceType":"all","roles":`)
			sb.Write(rolesJSON)
			sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[`)
			for k := range fieldsPer {
				if k > 0 {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, `"hf_%04d"`, s+k)
			}
			sb.WriteString(`]}`)
		}
		sb.WriteByte(']')

		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{[]byte(sb.String())}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, nil)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) != nHeavySets {
			t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nHeavySets)
		}
		if len(snap.CollapsedSlices) != 1 {
			t.Fatalf("len(snap.CollapsedSlices) = %d, want 1", len(snap.CollapsedSlices))
		}
		if plan.collapsedMaterializedFields != exactUnique {
			t.Errorf("collapsedMaterializedFields = %d, want exact distinct count %d (not %d cursor pops)",
				plan.collapsedMaterializedFields, exactUnique, nHeavySets*fieldsPer)
		}
		var checked int
		for i := range snap.Roles {
			r := &snap.Roles[i]
			if !strings.HasPrefix(r.Role, "RH_") {
				continue
			}
			if len(r.WildRead.SourceIDs) != 1 || r.WildRead.SourceIDs[0] >= 0 {
				t.Fatalf("role %s WildRead.SourceIDs = %v, want single collapsed negative ID", r.Role, r.WildRead.SourceIDs)
			}
			if checked == 0 {
				var advances int64
				rdr := NewV3FieldPolicyReader(snap, false, -1, r.WildRead.SourceIDs, nil)
				rdr.CursorAdvances = &advances
				got, err := io.ReadAll(&rdr)
				if err != nil {
					t.Fatalf("ReadAll: %v", err)
				}
				if int64(len(got)) != r.WildRead.JSONLen {
					t.Errorf("streamed len = %d, want %d", len(got), r.WildRead.JSONLen)
				}
				if advances != exactUnique {
					t.Errorf("CursorAdvances = %d, want %d", advances, exactUnique)
				}
			}
			checked++
		}
		if checked != nRoles {
			t.Fatalf("checked %d RH roles, want %d", checked, nRoles)
		}
	})

	t.Run("nonChunkCap starvation from full unions or wild policy cache preserves chunkCap for heavyChunkFallback", func(t *testing.T) {
		const (
			nHeavySets  = 40 // > v3ProllyMaxChunk (32)
			nSharedBase = 50
			nRoles      = 1200  // 1200 * 60 = 72,000 >= 65536 -> heavy
			capBytes    = 40000 // nonChunkCap=20000, chunkCap=20000
		)
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("SB_%04d", i)
		}
		// Build 40 overlapping heavy sets (each 50 shared base + 10 unique fields = 60 fields).
		heavySets := make([][]string, nHeavySets)
		allTargetFields := make([]string, 0, nSharedBase+nHeavySets*10)
		for i := range nSharedBase {
			allTargetFields = append(allTargetFields, fmt.Sprintf("hb_%03d", i))
		}
		for s := range nHeavySets {
			fs := make([]string, 0, nSharedBase+10)
			for i := range nSharedBase {
				fs = append(fs, fmt.Sprintf("hb_%03d", i))
			}
			for k := range 10 {
				f := fmt.Sprintf("hu_%02d_%02d", s, k)
				fs = append(fs, f)
				allTargetFields = append(allTargetFields, f)
			}
			heavySets[s] = fs
		}
		slices.Sort(allTargetFields)
		wantTargetJSON, _ := encode(V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: allTargetFields}})

		for _, tc := range []struct {
			name           string
			exhaustViaWild bool
		}{
			{name: "exhaust_via_varying_heavy_full_unions", exhaustViaWild: false},
			{name: "exhaust_via_maybeCacheWildPolicy", exhaustViaWild: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var obs []any
				// Precede with a non-heavy set so sid != heavyIDBySet[sid].
				obs = append(obs, map[string]any{
					"component": "c", "resourceType": "Pre", "roles": []string{"AA_PRE"},
					"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"pre0"},
				})
				if tc.exhaustViaWild {
					// 20 wildcard roles sorted before SB_* each consuming ~1000 B in CachedPolicies
					// (20 * ~1000 B >= nonChunkCap = 20,000 B) via single uninterned sets.
					for w := range 20 {
						wf := make([]string, 80)
						for i := range wf {
							wf[i] = fmt.Sprintf("wp_%02d_%03d", w, i)
						}
						obs = append(obs, map[string]any{
							"component": "c", "resourceType": "all", "roles": []string{fmt.Sprintf("AA_W_%02d", w)},
							"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": wf,
						})
					}
				} else {
					// 3 distinct varying 33-heavy-set groups sorted before SB_* each consuming
					// 380*16 + 132 = 6,212 B in nonChunkCap (3 * 6,212 = 18,636 B, leaving only
					// 1,364 B so SB_*'s 40-set full union of 450*16 = 7,200 B cannot fit).
					for g := range 3 {
						roleName := fmt.Sprintf("AA_V_%02d", g)
						for s := g; s < g+33; s++ {
							obs = append(obs, map[string]any{
								"component": "c", "resourceType": "ExhaustRT", "roles": []string{roleName},
								"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavySets[s],
							})
						}
					}
				}
				// All 1200 SB_* roles share all 40 heavy sets on TargetRT.
				for s := range nHeavySets {
					obs = append(obs, map[string]any{
						"component": "c", "resourceType": "TargetRT", "roles": roles,
						"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavySets[s],
					})
				}

				raw, _ := json.Marshal(obs)
				snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, capBytes, v3MaxUnionBitsCacheBytes, nil, nil)
				if err != nil {
					t.Fatalf("build: %v", err)
				}
				if len(plan.heavySetIDs) != nHeavySets {
					t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nHeavySets)
				}
				if tc.exhaustViaWild && len(snap.CachedPolicies) == 0 {
					t.Fatalf("expected maybeCacheWildPolicy to populate CachedPolicies before SB_*")
				}
				if len(snap.CollapsedSlices) == 0 {
					t.Fatalf("expected heavyChunkFallback to cache chunks in CollapsedSlices despite nonChunkCap exhaustion")
				}

				// Verify total pool payload bytes stay <= capBytes.
				var poolBytes int64
				for _, b := range snap.CachedPolicies {
					poolBytes += int64(len(b))
				}
				for _, sl := range snap.CollapsedSlices {
					poolBytes += int64(len(sl)) * 16
				}
				if poolBytes > capBytes {
					t.Errorf("pool payload bytes = %d, exceeds policyCacheCapBytes %d", poolBytes, capBytes)
				}

				// Locate SB_0000 and SB_0001 and verify chunk caching + reuse + exact byte parity.
				var sb0, sb1 *V3RoleObligationSummary
				for i := range snap.Roles {
					switch snap.Roles[i].Role {
					case "SB_0000":
						sb0 = &snap.Roles[i]
					case "SB_0001":
						sb1 = &snap.Roles[i]
					}
				}
				if sb0 == nil || sb1 == nil {
					t.Fatalf("missing SB_0000 or SB_0001")
				}
				ov0 := sb0.Overrides[0]
				ov1 := sb1.Overrides[0]
				if len(ov0.ConcReadSourceIDs) >= nHeavySets/2 {
					t.Errorf("SB_0000 ConcReadSourceIDs len = %d, want < %d (heavyChunkFallback must collapse chunks)", len(ov0.ConcReadSourceIDs), nHeavySets/2)
				}
				var hasNeg bool
				for _, id := range ov0.ConcReadSourceIDs {
					if id < 0 {
						hasNeg = true
						break
					}
				}
				if !hasNeg {
					t.Errorf("SB_0000 ConcReadSourceIDs = %v, want at least one cached negative chunk ID", ov0.ConcReadSourceIDs)
				}
				if !slices.Equal(ov0.ConcReadSourceIDs, ov1.ConcReadSourceIDs) {
					t.Errorf("SB_0001 did not reuse SB_0000 heavy chunks: %v vs %v", ov1.ConcReadSourceIDs, ov0.ConcReadSourceIDs)
				}
				if ov0.ReadJSONLen != int64(len(wantTargetJSON)) {
					t.Errorf("SB_0000 ReadJSONLen = %d, want %d", ov0.ReadJSONLen, len(wantTargetJSON))
				}
				rdr := NewV3FieldPolicyReader(snap, false, -1, nil, ov0.ConcReadSourceIDs)
				gotJSON, err := io.ReadAll(&rdr)
				if err != nil {
					t.Fatalf("ReadAll SB_0000: %v", err)
				}
				if !bytes.Equal(gotJSON, wantTargetJSON) {
					t.Errorf("SB_0000 streamed JSON mismatch: got len %d, want %d", len(gotJSON), len(wantTargetJSON))
				}
			})
		}
	})
}

func TestBuildTenantV3ObligationsSnapshot_DisjointInternedUninternedLightMergeAndParity(t *testing.T) {
	t.Run("250 roles x 100k shared light wildcard fields plus private singleton avoids quadratic FP rescans", func(t *testing.T) {
		const (
			nRoles       = 250
			nSharedSets  = 400
			fieldsPerSet = 250 // 400 * 250 = 100,000 shared fields; weight = 250*250 = 62,500 < 65,536 -> light
		)
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("RL_%03d", i)
		}
		rolesJSON, _ := json.Marshal(roles)

		var sb strings.Builder
		sb.Grow(3 << 20)
		sb.WriteString(`[{"component":"c","resourceType":"Order","roles":`)
		sb.Write(rolesJSON)
		sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`)
		for s := range nSharedSets {
			sb.WriteString(`,{"component":"c","resourceType":"all","roles":`)
			sb.Write(rolesJSON)
			sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[`)
			for k := range fieldsPerSet {
				if k > 0 {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, `"s%03d_%03d"`, s, k)
			}
			sb.WriteString(`]}`)
		}
		// Each role gets 1 genuinely new private field PLUS 1 duplicate field ("s000_000")
		// already present in the shared interned union to exercise deduplication.
		for r := range nRoles {
			fmt.Fprintf(&sb, `,{"component":"c","resourceType":"all","roles":[%q],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["priv_%03d","s000_000"]}`, roles[r], r)
		}
		sb.WriteByte(']')
		raw := []byte(sb.String())
		sb.Reset()

		plan, _, err := buildV3ObligationsPlanWithOptions("t1", [][]byte{raw}, false, nil, 0, v3MaxUnionBitsCacheBytes, true)
		if err != nil {
			t.Fatalf("buildV3ObligationsPlanWithOptions: %v", err)
		}
		if len(plan.heavySetIDs) != 0 {
			t.Fatalf("len(plan.heavySetIDs) = %d, want 0 (all sets must stay light)", len(plan.heavySetIDs))
		}

		// Measure TotalAlloc directly across initFingerprints + buildSnapshot (isolating
		// mergeInternedAndUninterned from JSON decoding overhead under -race): without the
		// disjoint light union fix, 250 roles x 100k fields allocates >400 MiB of []string
		// copies; with it, the entire fingerprint + snapshot build stays well under 64 MiB.
		runtime.GC()
		var beforeMem, afterMem runtime.MemStats
		runtime.ReadMemStats(&beforeMem)
		plan.initFingerprints()
		rec := newSnapshotFPRecorder()
		snap, err := plan.buildSnapshot("t1", 24<<20, nil, rec)
		runtime.ReadMemStats(&afterMem)
		if err != nil {
			t.Fatalf("buildSnapshot: %v", err)
		}
		// Each of the 100k shared fields is hashed once for setFP and at most once per
		// Prolly tree level (2 levels for 400 sets -> 300k), plus 1 per role for the
		// private uninterned field (250) = 300,250 total (vs >25M if mergeInternedAndUninterned
		// re-scanned uInt.fieldIDs for each role).
		const maxFPComputes = 3*nSharedSets*fieldsPerSet + nRoles + 100
		if plan.fieldFPComputes > maxFPComputes {
			t.Errorf("fieldFPComputes = %d, want <= %d (mergeInternedAndUninterned must not rescan uInt.fieldIDs)", plan.fieldFPComputes, maxFPComputes)
		}
		if alloc := afterMem.TotalAlloc - beforeMem.TotalAlloc; alloc >= 64<<20 {
			t.Errorf("initFingerprints+buildSnapshot TotalAlloc = %d bytes (>= 64 MiB)", alloc)
		}

		// Verify exact FP and streamed JSON parity for role 0 and role 249.
		sharedFields := make([]string, 0, nSharedSets*fieldsPerSet+1)
		for s := range nSharedSets {
			for k := range fieldsPerSet {
				sharedFields = append(sharedFields, fmt.Sprintf("s%03d_%03d", s, k))
			}
		}
		for _, idx := range []int{0, nRoles - 1} {
			r := &snap.Roles[idx]
			wantFields := append(slices.Clone(sharedFields), fmt.Sprintf("priv_%03d", idx))
			wantFP := bruteForceFieldSetFP(wantFields)
			if got := rec.wildRead[r.Role]; got != wantFP {
				t.Errorf("role %s WildRead FP = %+v, want %+v", r.Role, got, wantFP)
			}
			if r.WildRead.JSONLen != wantFP.JSONLen() {
				t.Errorf("role %s WildRead.JSONLen = %d, want %d", r.Role, r.WildRead.JSONLen, wantFP.JSONLen())
			}
			rdr := NewV3FieldPolicyReader(snap, false, r.WildRead.CachedID, r.WildRead.SourceIDs, nil)
			nStreamed, err := io.Copy(io.Discard, &rdr)
			if err != nil {
				t.Fatalf("Copy role %s: %v", r.Role, err)
			}
			if nStreamed != r.WildRead.JSONLen {
				t.Errorf("role %s streamed %d != WildRead.JSONLen %d", r.Role, nStreamed, r.WildRead.JSONLen)
			}
		}
	})

	t.Run("mixed interned plus uninterned wildcards and concrete overrides match brute force with and without heavy sets", func(t *testing.T) {
		t.Run("no_heavy_sets", func(t *testing.T) {
			obs := []any{
				// Shared interned light sets (referenced by both R1 and R2).
				map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R1", "R2"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"w_int_1", "w_shared"}},
				map[string]any{"component": "c", "resourceType": "Order", "roles": []string{"R1", "R2"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"c_int_1", "w_int_1"}},
				map[string]any{"component": "c", "resourceType": "Invoice", "roles": []string{"R1", "R2"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"c_int_1"}},
				// Uninterned single-role sets mixed with the shared R1/R2 interned sets for R1.
				map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R1"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"w_unint_1", "w_shared"}},
				map[string]any{"component": "c", "resourceType": "Order", "roles": []string{"R1"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"c_unint_1", "c_int_1", "w_unint_1"}},
				map[string]any{"component": "c", "resourceType": "Invoice", "roles": []string{"R1"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"inv_unint_1"}},
			}
			raw, _ := json.Marshal(obs)
			sizeBytes, sizeCount, _, err := MeasureTenantV3Obligations("t1", [][]byte{raw}, false, nil)
			if err != nil {
				t.Fatalf("MeasureTenantV3Obligations: %v", err)
			}
			rec := newSnapshotFPRecorder()
			snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
			if err != nil {
				t.Fatalf("build snapshot: %v", err)
			}
			if len(plan.heavySetIDs) != 0 {
				t.Fatalf("len(plan.heavySetIDs) = %d, want 0", len(plan.heavySetIDs))
			}
			if snap.UnfilteredItemBytes != sizeBytes || snap.UnfilteredItemCount != sizeCount {
				t.Errorf("Unfiltered (bytes=%d, count=%d) != Size (%d, %d)",
					snap.UnfilteredItemBytes, snap.UnfilteredItemCount, sizeBytes, sizeCount)
			}
			r1 := snap.Roles[0]
			wantByRT := map[string][]string{
				"Invoice": {"c_int_1", "inv_unint_1", "w_int_1", "w_shared", "w_unint_1"},
				"Order":   {"c_int_1", "c_unint_1", "w_int_1", "w_shared", "w_unint_1"},
			}
			for _, ov := range r1.Overrides {
				rt := snap.ConcreteRTs[ov.RTRank]
				wantFields := wantByRT[rt]
				wantFP := bruteForceFieldSetFP(wantFields)
				if got := rec.ovRead[r1.Role+"\x00"+rt]; got != wantFP {
					t.Errorf("no_heavy_sets %s ReadFP = %+v, want %+v", rt, got, wantFP)
				}
				wantJSON, _ := encode(V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: wantFields}})
				if ov.ReadJSONLen != int64(len(wantJSON)) {
					t.Errorf("no_heavy_sets %s ReadJSONLen = %d, want %d", rt, ov.ReadJSONLen, len(wantJSON))
				}
				rdr := NewV3FieldPolicyReader(snap, false, r1.WildRead.CachedID, r1.WildRead.SourceIDs, ov.ConcReadSourceIDs)
				gotJSON, err := io.ReadAll(&rdr)
				if err != nil {
					t.Fatalf("ReadAll %s: %v", rt, err)
				}
				if !bytes.Equal(gotJSON, wantJSON) {
					t.Errorf("no_heavy_sets %s JSON = %s, want %s", rt, gotJSON, wantJSON)
				}
			}
		})

		t.Run("with_heavy_sets_and_heavy_owned_uninterned_extra", func(t *testing.T) {
			const nBaseRoles = 260
			baseRoles := make([]string, nBaseRoles)
			for i := range nBaseRoles {
				baseRoles[i] = fmt.Sprintf("B_%03d", i)
			}
			h0 := make([]string, 0, 257)
			h0 = append(h0, "h_shared", "h_extra_in_unint")
			for len(h0) < 257 {
				h0 = append(h0, fmt.Sprintf("h0_%03d", len(h0)))
			}
			h1 := make([]string, 0, 257)
			h1 = append(h1, "h_shared", "h1_only_overlap")
			for len(h1) < 257 {
				h1 = append(h1, fmt.Sprintf("h1_%03d", len(h1)))
			}

			obs := []any{
				map[string]any{"component": "c", "resourceType": "all", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"}},
				map[string]any{"component": "c", "resourceType": "Base0", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0},
				map[string]any{"component": "c", "resourceType": "Base1", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h1},
				// Interned light sets shared between R_MIX and R_MIX2.
				map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R_MIX", "R_MIX2"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"wl_int_1", "h_shared"}},
				map[string]any{"component": "c", "resourceType": "Order", "roles": []string{"R_MIX", "R_MIX2"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"cl_int_1", "h1_only_overlap"}},
				// R_MIX mixes heavy H_0 + interned light + uninterned light (including heavy-owned "h_extra_in_unint").
				map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R_MIX"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0},
				map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R_MIX"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"wl_unint_1", "h_extra_in_unint", "wl_int_1"}},
				map[string]any{"component": "c", "resourceType": "Order", "roles": []string{"R_MIX"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h1},
				map[string]any{"component": "c", "resourceType": "Order", "roles": []string{"R_MIX"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"cl_unint_1", "h_extra_in_unint", "wl_unint_1", "cl_int_1"}},
			}
			raw, _ := json.Marshal(obs)
			sizeBytes, sizeCount, _, err := MeasureTenantV3Obligations("t1", [][]byte{raw}, false, nil)
			if err != nil {
				t.Fatalf("MeasureTenantV3Obligations: %v", err)
			}
			rec := newSnapshotFPRecorder()
			snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
			if err != nil {
				t.Fatalf("build snapshot: %v", err)
			}
			if len(plan.heavySetIDs) != 2 {
				t.Fatalf("len(plan.heavySetIDs) = %d, want 2", len(plan.heavySetIDs))
			}
			if snap.UnfilteredItemBytes != sizeBytes || snap.UnfilteredItemCount != sizeCount {
				t.Errorf("with_heavy_sets Unfiltered (bytes=%d, count=%d) != Size (%d, %d)",
					snap.UnfilteredItemBytes, snap.UnfilteredItemCount, sizeBytes, sizeCount)
			}
			var rMix *V3RoleObligationSummary
			for i := range snap.Roles {
				if snap.Roles[i].Role == "R_MIX" {
					rMix = &snap.Roles[i]
					break
				}
			}
			if rMix == nil || len(rMix.Overrides) != 1 {
				t.Fatalf("R_MIX missing or unexpected overrides: %+v", rMix)
			}
			ov := rMix.Overrides[0]
			wantFields := append(append(slices.Clone(h0), h1...), "wl_int_1", "wl_unint_1", "cl_int_1", "cl_unint_1")
			slices.Sort(wantFields)
			wantFields = slices.Compact(wantFields)
			wantFP := bruteForceFieldSetFP(wantFields)
			wantJSON, _ := encode(V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: false, Fields: wantFields}})
			if got := rec.ovRead[rMix.Role+"\x00"+snap.ConcreteRTs[ov.RTRank]]; got != wantFP {
				t.Errorf("with_heavy_sets R_MIX ReadFP = %+v, want %+v", got, wantFP)
			}
			if ov.ReadJSONLen != int64(len(wantJSON)) {
				t.Errorf("with_heavy_sets R_MIX ReadJSONLen = %d, want %d", ov.ReadJSONLen, len(wantJSON))
			}
			rdr := NewV3FieldPolicyReader(snap, false, rMix.WildRead.CachedID, rMix.WildRead.SourceIDs, ov.ConcReadSourceIDs)
			gotJSON, err := io.ReadAll(&rdr)
			if err != nil {
				t.Fatalf("ReadAll R_MIX: %v", err)
			}
			if !bytes.Equal(gotJSON, wantJSON) {
				t.Errorf("with_heavy_sets R_MIX streamed JSON mismatch: got len %d, want %d", len(gotJSON), len(wantJSON))
			}
		})
	})
}

func TestBuildTenantV3ObligationsSnapshot_CompactStructsAndDualLive90kRoleHeap(t *testing.T) {
	if sz := unsafe.Sizeof(V3OpPolicyRef{}); sz > 48 {
		t.Errorf("unsafe.Sizeof(V3OpPolicyRef{}) = %d, want <= 48 (no embedded V3FieldSetFingerprint)", sz)
	}
	if sz := unsafe.Sizeof(V3ConcreteOverride{}); sz > 80 {
		t.Errorf("unsafe.Sizeof(V3ConcreteOverride{}) = %d, want <= 80 (no embedded V3FieldSetFingerprint)", sz)
	}

	const nRoles = 90000
	var sb strings.Builder
	sb.Grow(nRoles * 10)
	sb.WriteString(`[{"component":"c","resourceType":"Order","roles":[`)
	for i := range nRoles {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `"R%05d"`, i)
	}
	sb.WriteString(`],"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}]`)
	doc := []byte(sb.String())
	sb.Reset()

	runtime.GC()
	var beforeMem, afterMem runtime.MemStats
	runtime.ReadMemStats(&beforeMem)

	var snaps [2]*TenantV3ObligationsSnapshot
	var hashes [2]string
	for k := range 2 {
		h := sha256.New()
		snap, err := BuildTenantV3ObligationsSnapshotWithHashWriter("t1", [][]byte{doc}, false, 24<<20, h)
		if err != nil {
			t.Fatalf("build snapshot %d: %v", k, err)
		}
		if len(snap.Roles) != nRoles {
			t.Fatalf("snapshot %d len(Roles) = %d, want %d", k, len(snap.Roles), nRoles)
		}
		snaps[k] = snap
		hashes[k] = hex.EncodeToString(h.Sum(nil))
	}

	runtime.GC()
	runtime.ReadMemStats(&afterMem)
	runtime.KeepAlive(snaps)

	if hashes[0] == "" || hashes[0] != hashes[1] {
		t.Errorf("streamed canonical hashes mismatch: %q vs %q", hashes[0], hashes[1])
	}
	if afterMem.HeapAlloc > beforeMem.HeapAlloc {
		retained := afterMem.HeapAlloc - beforeMem.HeapAlloc
		if retained >= 64<<20 {
			t.Errorf("2 live 90k-role snapshots retained %d bytes (>= 64 MiB)", retained)
		}
	}
}

func TestBuildTenantV3ObligationsSnapshot_MixedHeavyLightOverlapAndProllyFPReuse(t *testing.T) {
	t.Run("250 roles x 100k disjoint light wildcards plus 1 heavy wildcard set avoids overlap rescan", func(t *testing.T) {
		const (
			nRoles       = 250
			nSharedSets  = 400
			fieldsPerSet = 250 // 100,000 light fields; weight = 62,500 < 65,536
			nHeavyFields = 263 // weight = 250*263 = 65,750 >= 65,536 -> heavy
		)
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("MH_%03d", i)
		}
		rolesJSON, _ := json.Marshal(roles)
		heavyFields := make([]string, nHeavyFields)
		for i := range nHeavyFields {
			heavyFields[i] = fmt.Sprintf("hv_%04d", i)
		}
		heavyJSON, _ := json.Marshal(heavyFields)

		var sb strings.Builder
		sb.Grow(3 << 20)
		sb.WriteString(`[{"component":"c","resourceType":"Order","roles":`)
		sb.Write(rolesJSON)
		sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"},{"component":"c","resourceType":"all","roles":`)
		sb.Write(rolesJSON)
		sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":`)
		sb.Write(heavyJSON)
		sb.WriteByte('}')
		for s := range nSharedSets {
			sb.WriteString(`,{"component":"c","resourceType":"all","roles":`)
			sb.Write(rolesJSON)
			sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[`)
			for k := range fieldsPerSet {
				if k > 0 {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, `"s%03d_%03d"`, s, k)
			}
			sb.WriteString(`]}`)
		}
		for r := range nRoles {
			fmt.Fprintf(&sb, `,{"component":"c","resourceType":"all","roles":[%q],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["priv_%03d","s000_000"]}`, roles[r], r)
		}
		sb.WriteByte(']')
		raw := []byte(sb.String())
		sb.Reset()

		plan, _, err := buildV3ObligationsPlanWithOptions("t1", [][]byte{raw}, false, nil, 0, v3MaxUnionBitsCacheBytes, true)
		if err != nil {
			t.Fatalf("buildV3ObligationsPlanWithOptions: %v", err)
		}
		if len(plan.heavySetIDs) != 1 {
			t.Fatalf("len(plan.heavySetIDs) = %d, want 1", len(plan.heavySetIDs))
		}

		runtime.GC()
		var beforeMem, afterMem runtime.MemStats
		runtime.ReadMemStats(&beforeMem)
		plan.initFingerprints()
		rec := newSnapshotFPRecorder()
		snap, err := plan.buildSnapshot("t1", 24<<20, nil, rec)
		runtime.ReadMemStats(&afterMem)
		if err != nil {
			t.Fatalf("buildSnapshot: %v", err)
		}
		const maxComputes = nSharedSets*fieldsPerSet + nHeavyFields + nRoles + 200
		if plan.fieldFPComputes > maxComputes {
			t.Errorf("fieldFPComputes = %d, want <= %d (precomputeWildLightFPOverlap must not rescan 100k disjoint light fields)", plan.fieldFPComputes, maxComputes)
		}
		if alloc := afterMem.TotalAlloc - beforeMem.TotalAlloc; alloc >= 64<<20 {
			t.Errorf("TotalAlloc = %d (>= 64 MiB)", alloc)
		}

		sharedFields := make([]string, 0, nSharedSets*fieldsPerSet+nHeavyFields+1)
		sharedFields = append(sharedFields, heavyFields...)
		for s := range nSharedSets {
			for k := range fieldsPerSet {
				sharedFields = append(sharedFields, fmt.Sprintf("s%03d_%03d", s, k))
			}
		}
		for _, idx := range []int{0, nRoles - 1} {
			r := &snap.Roles[idx]
			wantFields := append(slices.Clone(sharedFields), fmt.Sprintf("priv_%03d", idx))
			wantFP := bruteForceFieldSetFP(wantFields)
			if got := rec.wildRead[r.Role]; got != wantFP {
				t.Errorf("role %s WildRead FP mismatch", r.Role)
			}
			rdr := NewV3FieldPolicyReader(snap, false, r.WildRead.CachedID, r.WildRead.SourceIDs, nil)
			if n, err := io.Copy(io.Discard, &rdr); err != nil || n != r.WildRead.JSONLen {
				t.Errorf("role %s streamed = (%d, %v), want %d", r.Role, n, err, r.WildRead.JSONLen)
			}
		}
	})

	t.Run("single interned light set plus private uninterned singleton plus overlapping heavy wildcard reuses setOverlapFP", func(t *testing.T) {
		// Use > v3FieldFPCacheSize (4096) overlapping fields so reverting setOverlapFP
		// reuse in len(internedIDs) == 1 misses fieldFPCache on every role and explodes
		// fieldFPComputes from ~10.5k to >60k.
		const (
			nRoles       = 12
			nHeavyFields = 5500 // weight = 12*5500 = 66,000 >= 65,536 -> heavy
			nLightFields = 5000 // weight = 12*5000 = 60,000 < 65,536 -> light
		)
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("SL_%03d", i)
		}
		heavyFields := make([]string, nHeavyFields)
		for i := range nHeavyFields {
			heavyFields[i] = fmt.Sprintf("shv_%04d", i)
		}
		// Overlap all 5,000 light fields with the heavy set (> v3FieldFPCacheSize).
		lightFields := slices.Clone(heavyFields[:nLightFields])
		obs := []any{
			map[string]any{"component": "c", "resourceType": "Order", "roles": roles, "fieldPolicyOperation": "READ", "fieldPolicyType": "FULL_ACCESS"},
			map[string]any{"component": "c", "resourceType": "all", "roles": roles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavyFields},
			map[string]any{"component": "c", "resourceType": "all", "roles": roles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": lightFields},
		}
		for r := range nRoles {
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": "all", "roles": []string{roles[r]},
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST",
				"fields": []string{fmt.Sprintf("spriv_%03d", r), heavyFields[0]},
			})
		}
		raw, _ := json.Marshal(obs)
		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) != 1 {
			t.Fatalf("len(plan.heavySetIDs) = %d, want 1", len(plan.heavySetIDs))
		}
		const maxComputes = nHeavyFields + nLightFields + nRoles + 200
		if plan.fieldFPComputes > maxComputes {
			t.Errorf("single-interned-set fieldFPComputes = %d, want <= %d", plan.fieldFPComputes, maxComputes)
		}
		wantBase := append(slices.Clone(heavyFields), lightFields...)
		for _, idx := range []int{0, nRoles - 1} {
			r := &snap.Roles[idx]
			wantFP := bruteForceFieldSetFP(append(slices.Clone(wantBase), fmt.Sprintf("spriv_%03d", idx)))
			if got := rec.wildRead[r.Role]; got != wantFP {
				t.Errorf("role %s WildRead FP = %+v, want %+v", r.Role, got, wantFP)
			}
		}
	})

	t.Run("250 roles x 100k light wildcards overlapping heavy wildcard set reuses internedOverlap", func(t *testing.T) {
		const (
			nRoles       = 250
			nSharedSets  = 400
			fieldsPerSet = 250
			nHeavyFields = 263 // overlaps 1 field from each of the first 263 light sets
		)
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("OH_%03d", i)
		}
		rolesJSON, _ := json.Marshal(roles)
		heavyFields := make([]string, nHeavyFields)
		for i := range nHeavyFields {
			heavyFields[i] = fmt.Sprintf("s%03d_000", i)
		}
		heavyJSON, _ := json.Marshal(heavyFields)

		var sb strings.Builder
		sb.Grow(3 << 20)
		sb.WriteString(`[{"component":"c","resourceType":"Order","roles":`)
		sb.Write(rolesJSON)
		sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"},{"component":"c","resourceType":"all","roles":`)
		sb.Write(rolesJSON)
		sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":`)
		sb.Write(heavyJSON)
		sb.WriteByte('}')
		for s := range nSharedSets {
			sb.WriteString(`,{"component":"c","resourceType":"all","roles":`)
			sb.Write(rolesJSON)
			sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[`)
			for k := range fieldsPerSet {
				if k > 0 {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, `"s%03d_%03d"`, s, k)
			}
			sb.WriteString(`]}`)
		}
		for r := range nRoles {
			fmt.Fprintf(&sb, `,{"component":"c","resourceType":"all","roles":[%q],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["opriv_%03d","s000_000"]}`, roles[r], r)
		}
		sb.WriteByte(']')
		raw := []byte(sb.String())
		sb.Reset()

		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) != 1 {
			t.Fatalf("len(plan.heavySetIDs) = %d, want 1", len(plan.heavySetIDs))
		}
		// 100k light fields + 263 heavy overlap fields + 250 private fields << 25M rescan.
		const maxComputes = 2*nSharedSets*fieldsPerSet + nRoles + 500
		if plan.fieldFPComputes > maxComputes {
			t.Errorf("overlapping heavy+light fieldFPComputes = %d, want <= %d", plan.fieldFPComputes, maxComputes)
		}
		sharedFields := make([]string, 0, nSharedSets*fieldsPerSet)
		for s := range nSharedSets {
			for k := range fieldsPerSet {
				sharedFields = append(sharedFields, fmt.Sprintf("s%03d_%03d", s, k))
			}
		}
		for _, idx := range []int{0, nRoles - 1} {
			r := &snap.Roles[idx]
			wantFP := bruteForceFieldSetFP(append(slices.Clone(sharedFields), fmt.Sprintf("opriv_%03d", idx)))
			if got := rec.wildRead[r.Role]; got != wantFP {
				t.Errorf("role %s WildRead FP mismatch", r.Role)
			}
			rdr := NewV3FieldPolicyReader(snap, false, r.WildRead.CachedID, r.WildRead.SourceIDs, nil)
			if n, err := io.Copy(io.Discard, &rdr); err != nil || n != r.WildRead.JSONLen {
				t.Errorf("role %s streamed = (%d, %v), want %d", r.Role, n, err, r.WildRead.JSONLen)
			}
		}
	})

	t.Run("250 roles x 100k light wildcards plus 125 pair-shared interned singletons avoids Prolly rehashing", func(t *testing.T) {
		for _, withHeavy := range []bool{false, true} {
			name := "light_only"
			if withHeavy {
				name = "with_overlapping_heavy_set"
			}
			t.Run(name, func(t *testing.T) {
				const (
					nRoles       = 250
					nSharedSets  = 400
					fieldsPerSet = 250
					nHeavyFields = 263
				)
				roles := make([]string, nRoles)
				for i := range nRoles {
					roles[i] = fmt.Sprintf("PS_%03d", i)
				}
				rolesJSON, _ := json.Marshal(roles)

				var sb strings.Builder
				sb.Grow(3 << 20)
				sb.WriteString(`[{"component":"c","resourceType":"Order","roles":`)
				sb.Write(rolesJSON)
				sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`)
				if withHeavy {
					heavyFields := make([]string, nHeavyFields)
					for i := range nHeavyFields {
						if i < 100 {
							heavyFields[i] = fmt.Sprintf("s%03d_000", i)
						} else {
							heavyFields[i] = fmt.Sprintf("phv_%04d", i)
						}
					}
					hJSON, _ := json.Marshal(heavyFields)
					sb.WriteString(`,{"component":"c","resourceType":"all","roles":`)
					sb.Write(rolesJSON)
					sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":`)
					sb.Write(hJSON)
					sb.WriteByte('}')
				}
				for s := range nSharedSets {
					sb.WriteString(`,{"component":"c","resourceType":"all","roles":`)
					sb.Write(rolesJSON)
					sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[`)
					for k := range fieldsPerSet {
						if k > 0 {
							sb.WriteByte(',')
						}
						fmt.Fprintf(&sb, `"s%03d_%03d"`, s, k)
					}
					sb.WriteString(`]}`)
				}
				// Each pair of roles shares an interned singleton (multiSetRefs == 2) so all
				// 125 combinations pass through resolveProllyInterned + mergeProllyItems.
				for p := 0; p < nRoles; p += 2 {
					fmt.Fprintf(&sb, `,{"component":"c","resourceType":"all","roles":[%q,%q],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["pair_%03d"]}`,
						roles[p], roles[p+1], p)
				}
				sb.WriteByte(']')
				raw := []byte(sb.String())
				sb.Reset()

				plan, _, err := buildV3ObligationsPlanWithOptions("t1", [][]byte{raw}, false, nil, 0, v3MaxUnionBitsCacheBytes, true)
				if err != nil {
					t.Fatalf("build plan: %v", err)
				}
				wantHeavy := 0
				if withHeavy {
					wantHeavy = 1
				}
				if len(plan.heavySetIDs) != wantHeavy {
					t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), wantHeavy)
				}

				runtime.GC()
				var beforeMem, afterMem runtime.MemStats
				runtime.ReadMemStats(&beforeMem)
				plan.initFingerprints()
				rec := newSnapshotFPRecorder()
				snap, err := plan.buildSnapshot("t1", 24<<20, nil, rec)
				runtime.ReadMemStats(&afterMem)
				if err != nil {
					t.Fatalf("buildSnapshot: %v", err)
				}
				// Without add-subtract FP reuse in mergeProllyItems, 125 pairs x 100k fields > 12.5M.
				const maxComputes = 200600
				if plan.fieldFPComputes > maxComputes {
					t.Errorf("pair-shared fieldFPComputes = %d, want <= %d", plan.fieldFPComputes, maxComputes)
				}
				if alloc := afterMem.TotalAlloc - beforeMem.TotalAlloc; alloc >= 128<<20 {
					t.Errorf("pair-shared TotalAlloc = %d (>= 128 MiB)", alloc)
				}

				sharedFields := make([]string, 0, nSharedSets*fieldsPerSet+nHeavyFields)
				for s := range nSharedSets {
					for k := range fieldsPerSet {
						sharedFields = append(sharedFields, fmt.Sprintf("s%03d_%03d", s, k))
					}
				}
				if withHeavy {
					for i := 100; i < nHeavyFields; i++ {
						sharedFields = append(sharedFields, fmt.Sprintf("phv_%04d", i))
					}
				}
				for _, idx := range []int{0, 1, 124, nRoles - 1} {
					r := &snap.Roles[idx]
					pairField := fmt.Sprintf("pair_%03d", idx-(idx%2))
					wantFP := bruteForceFieldSetFP(append(slices.Clone(sharedFields), pairField))
					if got := rec.wildRead[r.Role]; got != wantFP {
						t.Errorf("role %s WildRead FP mismatch", r.Role)
					}
					rdr := NewV3FieldPolicyReader(snap, false, r.WildRead.CachedID, r.WildRead.SourceIDs, nil)
					if n, err := io.Copy(io.Discard, &rdr); err != nil || n != r.WildRead.JSONLen {
						t.Errorf("role %s streamed = (%d, %v), want %d", r.Role, n, err, r.WildRead.JSONLen)
					}
				}
			})
		}
	})

	t.Run("overlapping Prolly unions exercise SubMul mult>=2 and notInBase<dup with exact 1024-bit FP parity", func(t *testing.T) {
		for _, withHeavy := range []bool{false, true} {
			name := "no_heavy"
			if withHeavy {
				name = "with_heavy"
			}
			t.Run(name, func(t *testing.T) {
				var obs []any
				var heavyFields []string
				if withHeavy {
					baseRoles := make([]string, 260)
					for i := range baseRoles {
						baseRoles[i] = fmt.Sprintf("HB_%03d", i)
					}
					heavyFields = make([]string, 257)
					for i := range heavyFields {
						heavyFields[i] = fmt.Sprintf("ov_shared_%02d", i%30)
						if i >= 30 {
							heavyFields[i] = fmt.Sprintf("honly_%03d", i)
						}
					}
					obs = append(obs,
						map[string]any{"component": "c", "resourceType": "all", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"}},
						map[string]any{"component": "c", "resourceType": "BaseRT", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavyFields},
						map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R_OV1", "R_OV2", "R_NB1", "R_NB2"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavyFields},
					)
				}

				// SubMul path (cnt>=3 -> mult>=2): 4 sets sharing 10 common fields + 50 distinct each
				// (len(dup)=10 <= len(notInBase)=150, each common field appears in all 4 sets -> mult=3).
				var wantSubMul []string
				for s := range 4 {
					fs := make([]string, 0, 60)
					for k := range 10 {
						fs = append(fs, fmt.Sprintf("ov_shared_%02d", k))
					}
					for k := range 50 {
						fs = append(fs, fmt.Sprintf("sm_%d_%03d", s, k))
					}
					wantSubMul = append(wantSubMul, fs...)
					obs = append(obs, map[string]any{
						"component": "c", "resourceType": "all", "roles": []string{"R_OV1", "R_OV2"},
						"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": fs,
					})
				}

				// Base-plus-delta path (notInBase < dup): 3 wildcard sets on dedicated roles R_NB1/R_NB2 so
				// prepareWildOpFP directly consumes both u.fp and u.overlap (mergeLightFPOverlapBaseAdd).
				// Base has 120 fields and the other 2 sets share 100 of base's fields + add 3 new
				// fields each (including heavy-overlapping ov_shared_00/ov_shared_01) -> len(notInBase)=6 < len(dup)=100.
				baseSet := make([]string, 120)
				for k := range 120 {
					baseSet[k] = fmt.Sprintf("nb_base_%03d", k)
				}
				sub1 := append(slices.Clone(baseSet[:100]), "nb_add_1a", "nb_add_1b", "ov_shared_00")
				sub2 := append(slices.Clone(baseSet[:100]), "nb_add_2a", "nb_add_2b", "ov_shared_01")
				wantNotBase := append(append(slices.Clone(baseSet), sub1...), sub2...)
				for _, fs := range [][]string{baseSet, sub1, sub2} {
					obs = append(obs, map[string]any{
						"component": "c", "resourceType": "all", "roles": []string{"R_NB1", "R_NB2"},
						"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": fs,
					})
				}

				raw, _ := json.Marshal(obs)
				sizeBytes, sizeCount, _, err := MeasureTenantV3Obligations("t1", [][]byte{raw}, false, nil)
				if err != nil {
					t.Fatalf("MeasureTenantV3Obligations: %v", err)
				}
				rec := newSnapshotFPRecorder()
				snap, _, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
				if err != nil {
					t.Fatalf("build: %v", err)
				}
				if snap.UnfilteredItemBytes != sizeBytes || snap.UnfilteredItemCount != sizeCount {
					t.Errorf("Unfiltered (%d, %d) != Size (%d, %d)",
						snap.UnfilteredItemBytes, snap.UnfilteredItemCount, sizeBytes, sizeCount)
				}
				wantWild := append(slices.Clone(wantSubMul), heavyFields...)
				if got, want := rec.wildRead["R_OV1"], bruteForceFieldSetFP(wantWild); got != want {
					t.Errorf("R_OV1 WildRead FP (SubMul) = %+v, want %+v", got, want)
				}
				wantNBWild := append(slices.Clone(wantNotBase), heavyFields...)
				wantNBFP := bruteForceFieldSetFP(wantNBWild)
				if got := rec.wildRead["R_NB1"]; got != wantNBFP {
					t.Errorf("R_NB1 WildRead FP (notInBase<dup) = %+v, want %+v", got, wantNBFP)
				}
				for i := range snap.Roles {
					if snap.Roles[i].Role == "R_NB1" {
						rnb := &snap.Roles[i]
						if rnb.WildRead.JSONLen != wantNBFP.JSONLen() {
							t.Errorf("R_NB1 WildRead.JSONLen = %d, want %d", rnb.WildRead.JSONLen, wantNBFP.JSONLen())
						}
						rdr := NewV3FieldPolicyReader(snap, false, rnb.WildRead.CachedID, rnb.WildRead.SourceIDs, nil)
						if n, err := io.Copy(io.Discard, &rdr); err != nil || n != rnb.WildRead.JSONLen {
							t.Errorf("R_NB1 streamed = (%d, %v), want %d", n, err, rnb.WildRead.JSONLen)
						}
						break
					}
				}
			})
		}
	})
}

func TestBuildTenantV3ObligationsSnapshot_HeavyCountWorkBudgetAndNegativeCache(t *testing.T) {
	t.Run("repeated identical rejected <=32 heavy group hits negative cache after 1 countHeavyUnion scan", func(t *testing.T) {
		const (
			nHeavySets = 20 // <= v3ProllyMaxChunk (32) -> heavyChunkFallback returns raw IDs
			nRoles     = 500
			// Each heavy set has 200 fields (weight = 500*200 = 100,000 >= 65536 -> heavy):
			// 2 shared atoms + 198 unique -> maxSetFields*16 = 3,200 B.
			// Union of 20 sets has 20*198 + 20 = 3,980 distinct fields -> exactCount*16 = 63,680 B.
			// With capBytes=20000 (nonChunkCap=10000): maxSetFields*16 (3200) < 10000 < exactCount*16 (63680).
			capBytes = 20000
		)
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("HR_%04d", i)
		}
		rolesJSON, _ := json.Marshal(roles)

		var sb strings.Builder
		sb.Grow(1 << 20)
		sb.WriteString(`[{"component":"c","resourceType":"Order","roles":`)
		sb.Write(rolesJSON)
		sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`)
		for s := range nHeavySets {
			sb.WriteString(`,{"component":"c","resourceType":"all","roles":`)
			sb.Write(rolesJSON)
			sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[`)
			first := true
			// Pairwise shared atoms so p.heavyComp[h] >= 0 and multiple Venn atoms exist.
			for a := range 20 {
				if a == s || a == (s+1)%nHeavySets {
					if !first {
						sb.WriteByte(',')
					}
					first = false
					fmt.Fprintf(&sb, `"ha_%02d"`, a)
				}
			}
			for u := range 198 {
				if !first {
					sb.WriteByte(',')
				}
				first = false
				fmt.Fprintf(&sb, `"hu_%02d_%03d"`, s, u)
			}
			sb.WriteString(`]}`)
		}
		sb.WriteByte(']')

		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{[]byte(sb.String())}, false, capBytes, v3MaxUnionBitsCacheBytes, nil, nil)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) != nHeavySets {
			t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nHeavySets)
		}
		// One countHeavyUnion scan visits ~20 (sids) + 1 (clear) + 20 (OR words) + 21 (scan words+atoms) ~= 62 units.
		// Without negative caching, 500 roles would repeat this scan 500 times (> 30,000 units).
		if plan.heavyCountWorkUnits == 0 || plan.heavyCountWorkUnits > 200 {
			t.Errorf("heavyCountWorkUnits = %d, want in (0, 200] (negative cache must prevent 500x repeated scans)", plan.heavyCountWorkUnits)
		}
		if len(snap.Roles) != nRoles {
			t.Fatalf("len(snap.Roles) = %d, want %d", len(snap.Roles), nRoles)
		}
	})

	t.Run("varying rejected heavy groups and >32 heavy chunks stay strictly within policyCacheCapBytes work budget", func(t *testing.T) {
		const (
			nHeavySets = 50 // > v3ProllyMaxChunk (32) -> exercises both collapseHeavyGroup and heavyChunkFallback
			nBaseRoles = 400
			nVarRoles  = 60
			// Each heavy set has 180 fields (weight = 400*180 = 72,000 >= 65536 -> heavy):
			// maxSetFields*16 = 2,880 B; union of 38 sets > 5,000 fields -> > 80,000 B.
			// capBytes = 12000 -> nonChunkCap=6000, chunkCap=6000 (maxSetFields*16 fits, union/chunks reject).
			capBytes = 12000
		)
		baseRoles := make([]string, nBaseRoles)
		for i := range nBaseRoles {
			baseRoles[i] = fmt.Sprintf("VB_%03d", i)
		}
		heavySets := make([][]string, nHeavySets)
		for s := range nHeavySets {
			fs := make([]string, 0, 180)
			// Shared atoms across pairs of sets so p.heavyComp[h] >= 0.
			fs = append(fs, fmt.Sprintf("va_%02d", s), fmt.Sprintf("va_%02d", (s+1)%nHeavySets))
			for u := range 178 {
				fs = append(fs, fmt.Sprintf("vu_%02d_%03d", s, u))
			}
			heavySets[s] = fs
		}

		var obs []any
		obs = append(obs, map[string]any{
			"component": "c", "resourceType": "all", "roles": baseRoles,
			"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"},
		})
		for s := range nHeavySets {
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": fmt.Sprintf("Base_%02d", s), "roles": baseRoles,
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavySets[s],
			})
		}
		// 60 distinct varying >32-set heavy combinations so negative key cache misses every time.
		for v := range nVarRoles {
			roleName := fmt.Sprintf("VV_%03d", v)
			// Pick 38 distinct sets out of 50 (shift + drop index).
			start := v % 10
			drop := (v / 10) % 38
			for k := range 39 {
				if k == drop {
					continue
				}
				s := (start + k) % nHeavySets
				obs = append(obs, map[string]any{
					"component": "c", "resourceType": "TargetRT", "roles": []string{roleName},
					"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavySets[s],
				})
			}
		}

		raw, _ := json.Marshal(obs)
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, capBytes, v3MaxUnionBitsCacheBytes, nil, nil)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) != nHeavySets {
			t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nHeavySets)
		}
		if plan.heavyCountWorkUnits == 0 {
			t.Fatalf("expected heavyCountWorkUnits > 0")
		}
		if gotWorkBytes := plan.heavyCountWorkUnits * 8; gotWorkBytes > capBytes {
			t.Errorf("heavyCountWorkUnits*8 = %d bytes, exceeds policyCacheCapBytes %d (no O(p.words) overshoot allowed)", gotWorkBytes, capBytes)
		}

		// Spot-check streamed JSON parity for VV_000.
		for i := range snap.Roles {
			if snap.Roles[i].Role == "VV_000" {
				ov := snap.Roles[i].Overrides[0]
				rdr := NewV3FieldPolicyReader(snap, false, -1, nil, ov.ConcReadSourceIDs)
				got, err := io.ReadAll(&rdr)
				if err != nil {
					t.Fatalf("ReadAll VV_000: %v", err)
				}
				if int64(len(got)) != ov.ReadJSONLen {
					t.Errorf("VV_000 streamed len = %d, want %d", len(got), ov.ReadJSONLen)
				}
				break
			}
		}
	})

	t.Run("mid-OR-loop abort on 36 heavy sets with ~1800 3-set atoms stays strictly within capBytes", func(t *testing.T) {
		const (
			nHeavySets = 36 // > v3ProllyMaxChunk (32)
			nBaseRoles = 360
			capBytes   = 12000 // nonChunkCap=6000, chunkCap=6000 -> remWorkUnits=750
		)
		baseRoles := make([]string, nBaseRoles)
		for i := range nBaseRoles {
			baseRoles[i] = fmt.Sprintf("OR_%03d", i)
		}
		// Build 1,800 distinct 3-set Venn atoms using 50 distinct cyclic gap triples (g1 < g2 < g3, sum=36),
		// rotated over all 36 sets so every set gets exact 150 shared + 50 unique = 200 fields.
		// weight = 360 * 200 = 72,000 >= 65,536 -> all 36 heavy; p.words = ceil(1800/64) = 29.
		// Full 36-set OR needs 36 + 29 + 36*29 = 1,109 > 750 -> deterministic mid-OR-loop abort.
		heavySets := make([][]string, nHeavySets)
		for s := range nHeavySets {
			for u := range 50 {
				heavySets[s] = append(heavySets[s], fmt.Sprintf("oru_%02d_%02d", s, u))
			}
		}
		atomCount := 0
		for g1 := 1; g1 < nHeavySets && atomCount < 1800; g1++ {
			for g2 := g1 + 1; g2 < nHeavySets && atomCount < 1800; g2++ {
				g3 := nHeavySets - g1 - g2
				if g3 <= g2 {
					break
				}
				for a := range nHeavySets {
					b := (a + g1) % nHeavySets
					c := (b + g2) % nHeavySets
					f := fmt.Sprintf("ora_%04d", atomCount)
					heavySets[a] = append(heavySets[a], f)
					heavySets[b] = append(heavySets[b], f)
					heavySets[c] = append(heavySets[c], f)
					atomCount++
				}
			}
		}
		var obs []any
		obs = append(obs, map[string]any{
			"component": "c", "resourceType": "all", "roles": baseRoles,
			"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"},
		})
		for s := range nHeavySets {
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": fmt.Sprintf("Base_%02d", s), "roles": baseRoles,
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavySets[s],
			})
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": "TargetRT", "roles": []string{"R_OR_ABORT"},
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavySets[s],
			})
		}
		raw, _ := json.Marshal(obs)
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, capBytes, v3MaxUnionBitsCacheBytes, nil, nil)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) != nHeavySets {
			t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nHeavySets)
		}
		if plan.heavyCountORAborts < 1 {
			t.Errorf("heavyCountORAborts = %d, want >= 1 (36-set OR loop must abort mid-scan)", plan.heavyCountORAborts)
		}
		if gotWorkBytes := plan.heavyCountWorkUnits * 8; gotWorkBytes > capBytes {
			t.Errorf("heavyCountWorkUnits*8 = %d, exceeds capBytes %d", gotWorkBytes, capBytes)
		}
		for i := range snap.Roles {
			if snap.Roles[i].Role == "R_OR_ABORT" {
				ov := snap.Roles[i].Overrides[0]
				rdr := NewV3FieldPolicyReader(snap, false, -1, nil, ov.ConcReadSourceIDs)
				got, err := io.ReadAll(&rdr)
				if err != nil {
					t.Fatalf("ReadAll R_OR_ABORT: %v", err)
				}
				if int64(len(got)) != ov.ReadJSONLen {
					t.Errorf("R_OR_ABORT streamed len = %d, want %d", len(got), ov.ReadJSONLen)
				}
				break
			}
		}
	})

	t.Run("mid-atom-scan abort on 20 heavy sets with C(20,3)+C(20,2)=1330 Venn atoms stays strictly within capBytes", func(t *testing.T) {
		const (
			nHeavySets = 20 // <= v3ProllyMaxChunk (32): deterministic, no splitmix64 variance
			nBaseRoles = 350
			capBytes   = 12000 // nonChunkCap=6000 -> remWorkUnits=750; OR=20+21+420=461 < 750, scan=1330 > 289
		)
		baseRoles := make([]string, nBaseRoles)
		for i := range nBaseRoles {
			baseRoles[i] = fmt.Sprintf("SC_%03d", i)
		}
		heavySets := make([][]string, nHeavySets)
		atomID := 0
		for a := range nHeavySets {
			for b := a + 1; b < nHeavySets; b++ {
				f := fmt.Sprintf("sc2_%04d", atomID)
				atomID++
				heavySets[a] = append(heavySets[a], f)
				heavySets[b] = append(heavySets[b], f)
				for c := b + 1; c < nHeavySets; c++ {
					f3 := fmt.Sprintf("sc3_%04d", atomID)
					atomID++
					heavySets[a] = append(heavySets[a], f3)
					heavySets[b] = append(heavySets[b], f3)
					heavySets[c] = append(heavySets[c], f3)
				}
			}
		}
		var obs []any
		obs = append(obs, map[string]any{
			"component": "c", "resourceType": "all", "roles": baseRoles,
			"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"},
		})
		for s := range nHeavySets {
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": fmt.Sprintf("Base_%02d", s), "roles": baseRoles,
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavySets[s],
			})
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": "TargetRT", "roles": []string{"R_SCAN_ABORT"},
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavySets[s],
			})
		}
		raw, _ := json.Marshal(obs)
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, capBytes, v3MaxUnionBitsCacheBytes, nil, nil)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) != nHeavySets {
			t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nHeavySets)
		}
		if plan.heavyCountScanAborts < 1 {
			t.Errorf("heavyCountScanAborts = %d, want >= 1 (1,330-atom scan must abort mid-scan)", plan.heavyCountScanAborts)
		}
		if gotWorkBytes := plan.heavyCountWorkUnits * 8; gotWorkBytes > capBytes {
			t.Errorf("heavyCountWorkUnits*8 = %d, exceeds capBytes %d", gotWorkBytes, capBytes)
		}
		for i := range snap.Roles {
			if snap.Roles[i].Role == "R_SCAN_ABORT" {
				ov := snap.Roles[i].Overrides[0]
				rdr := NewV3FieldPolicyReader(snap, false, -1, nil, ov.ConcReadSourceIDs)
				got, err := io.ReadAll(&rdr)
				if err != nil {
					t.Fatalf("ReadAll R_SCAN_ABORT: %v", err)
				}
				if int64(len(got)) != ov.ReadJSONLen {
					t.Errorf("R_SCAN_ABORT streamed len = %d, want %d", len(got), ov.ReadJSONLen)
				}
				break
			}
		}
	})
}

func TestBuildTenantV3ObligationsSnapshot_MaskedConcreteHeavyExclusions(t *testing.T) {
	t.Run("2000 roles with uninterned 5000-field wildcard and FULL_ACCESS-masked heavy concrete set skip overlap scan", func(t *testing.T) {
		const (
			nRoles      = 2000
			nExtraRoles = 20 // 5,000 * 20 = 100,000 >= 65,536 -> concrete set promoted to heavy
			nFields     = 5000
		)
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("MC_%04d", i)
		}
		extraRoles := make([]string, nExtraRoles)
		for i := range nExtraRoles {
			extraRoles[i] = fmt.Sprintf("EX_%02d", i)
		}
		wildFields := make([]string, nFields)
		concFields := make([]string, nFields)
		for i := range nFields {
			f := fmt.Sprintf("cf_%04d", i)
			wildFields[i] = f
			concFields[i] = f
		}
		// Differ by 1 field so wildcard and concrete are distinct fieldSets.
		wildFields[nFields-1] = "wild_only_last"
		concFields[nFields-1] = "conc_only_last"

		obs := []any{
			// Wildcard whitelist for the 2,000 roles (has no unmasked multi-set use -> stays uninterned).
			map[string]any{"component": "c", "resourceType": "all", "roles": roles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": wildFields},
			// Concrete whitelist + concrete FULL_ACCESS on the same RT for the 2,000 roles (masked).
			map[string]any{"component": "c", "resourceType": "Order", "roles": roles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": concFields},
			map[string]any{"component": "c", "resourceType": "Order", "roles": roles, "fieldPolicyOperation": "READ", "fieldPolicyType": "FULL_ACCESS"},
			// 20 extra roles combine concFields with a wildcard seed so concFields becomes heavy (weight 100,000 >= 65,536).
			map[string]any{"component": "c", "resourceType": "all", "roles": extraRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"ex_seed"}},
			map[string]any{"component": "c", "resourceType": "Order", "roles": extraRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": concFields},
		}
		raw, _ := json.Marshal(obs)
		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) < 1 {
			t.Fatalf("len(plan.heavySetIDs) = %d, want >= 1", len(plan.heavySetIDs))
		}
		// Confirm the wildcard set stayed uninterned (len(fieldIDs) == 0).
		var foundUninternedWild bool
		for i := range plan.fieldSets {
			if len(plan.fieldSets[i].fields) == nFields && len(plan.fieldSets[i].fieldIDs) == 0 {
				foundUninternedWild = true
				break
			}
		}
		if !foundUninternedWild {
			t.Fatalf("expected 5,000-field wildcard set to remain uninterned")
		}
		// Without per-RT FULL_ACCESS masking, 2,000 roles x 4,999 overlapping fields > 5M fieldFPComputes.
		if plan.fieldFPComputes > 12000 {
			t.Errorf("fieldFPComputes = %d, want <= 12000 (masked concrete heavy set must not trigger wildcard overlap scan)", plan.fieldFPComputes)
		}
		wantWildFP := bruteForceFieldSetFP(wildFields)
		if got := rec.wildRead["MC_0000"]; got != wantWildFP {
			t.Errorf("MC_0000 WildRead FP = (Count=%d, SlotLen=%d, Hex=%s), want (Count=%d, SlotLen=%d, Hex=%s)",
				got.Count, got.SlotLen, got.HexSum(), wantWildFP.Count, wantWildFP.SlotLen, wantWildFP.HexSum())
		}
		for i := range snap.Roles {
			if snap.Roles[i].Role == "MC_0000" {
				rdr := NewV3FieldPolicyReader(snap, false, snap.Roles[i].WildRead.CachedID, snap.Roles[i].WildRead.SourceIDs, nil)
				if n, err := io.Copy(io.Discard, &rdr); err != nil || n != snap.Roles[i].WildRead.JSONLen {
					t.Errorf("MC_0000 streamed = (%d, %v), want %d", n, err, snap.Roles[i].WildRead.JSONLen)
				}
				break
			}
		}
	})

	t.Run("mixed masked RT plus unmasked heavy RT and concrete repeating wild heavy set match brute force", func(t *testing.T) {
		const nBase = 260
		baseRoles := make([]string, nBase)
		for i := range nBase {
			baseRoles[i] = fmt.Sprintf("MB_%03d", i)
		}
		h0 := make([]string, 257)
		h1 := make([]string, 257)
		for i := range 257 {
			h0[i] = fmt.Sprintf("mh0_%03d", i)
			h1[i] = fmt.Sprintf("mh1_%03d", i)
		}
		obs := []any{
			map[string]any{"component": "c", "resourceType": "all", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"}},
			map[string]any{"component": "c", "resourceType": "Base0", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0},
			map[string]any{"component": "c", "resourceType": "Base1", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h1},
			// Role R_MIXED has wildcard light overlapping h0/h1, masked h0 on RT_MASKED, and unmasked h1 on RT_OPEN.
			map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R_MIXED"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{h0[0], h1[0], "w_extra"}},
			map[string]any{"component": "c", "resourceType": "RT_MASKED", "roles": []string{"R_MIXED"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0},
			map[string]any{"component": "c", "resourceType": "RT_MASKED", "roles": []string{"R_MIXED"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "FULL_ACCESS"},
			map[string]any{"component": "c", "resourceType": "RT_OPEN", "roles": []string{"R_MIXED"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h1},
			// Role R_INHERITED repeats wild heavy h0 on RT_DUP (already in wildRead -> !inWild excludes it).
			map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R_INHERITED"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0},
			map[string]any{"component": "c", "resourceType": "all", "roles": []string{"R_INHERITED"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"inh_light"}},
			map[string]any{"component": "c", "resourceType": "RT_DUP", "roles": []string{"R_INHERITED"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0},
		}
		raw, _ := json.Marshal(obs)
		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 24<<20, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) != 2 {
			t.Fatalf("len(plan.heavySetIDs) = %d, want 2", len(plan.heavySetIDs))
		}
		wantOpen := bruteForceFieldSetFP(append(slices.Clone(h1), h0[0], "w_extra"))
		if got := rec.ovRead["R_MIXED\x00RT_OPEN"]; got != wantOpen {
			t.Errorf("R_MIXED RT_OPEN ReadFP = %+v, want %+v", got, wantOpen)
		}
		wantInh := bruteForceFieldSetFP(append(slices.Clone(h0), "inh_light"))
		if got := rec.wildRead["R_INHERITED"]; got != wantInh {
			t.Errorf("R_INHERITED WildRead FP = %+v, want %+v", got, wantInh)
		}
		// R_INHERITED's RT_DUP matches its wildcard exactly so it produces 0 overrides.
		for i := range snap.Roles {
			if snap.Roles[i].Role == "R_INHERITED" && len(snap.Roles[i].Overrides) != 0 {
				t.Errorf("R_INHERITED overrides = %d, want 0", len(snap.Roles[i].Overrides))
			}
		}
	})
}

func TestBuildTenantV3ObligationsSnapshot_HeavyUnionAtomFPComplementAndHalfSplit(t *testing.T) {
	t.Run("16 heavy sets x 65535 fields x 1500 distinct 8-of-16 roles uses complement with <=400 atomFPAdds/role", func(t *testing.T) {
		const (
			nSets  = 16
			nRoles = 1500
		)
		// Sample 1,500 distinct 8-of-16 masks evenly across all C(16,8)=12,870 masks so every set gets ~750 roles.
		allMasks := make([]uint16, 0, 12870)
		for m := uint32(1); m < (1 << nSets); m++ {
			if bits.OnesCount32(m) == 8 {
				allMasks = append(allMasks, uint16(m))
			}
		}
		roleMasks := make([]uint16, nRoles)
		for i := range nRoles {
			roleMasks[i] = allMasks[i*len(allMasks)/nRoles]
		}
		roles := make([]string, nRoles)
		for i := range nRoles {
			roles[i] = fmt.Sprintf("H8_%04d", i)
		}
		// For each set s, collect all roles whose mask has bit s set and all 16-bit masks
		// (1..65535) that have bit s set (32,768 fields per set -> 65,519 shared Venn atoms!).
		setRoles := make([][]string, nSets)
		for r, mask := range roleMasks {
			for s := range nSets {
				if (mask>>uint(s))&1 != 0 {
					setRoles[s] = append(setRoles[s], roles[r])
				}
			}
		}
		var sb strings.Builder
		sb.Grow(6 << 20)
		sb.WriteString(`[{"component":"c","resourceType":"Order","roles":`)
		allRolesJSON, _ := json.Marshal(roles)
		sb.Write(allRolesJSON)
		sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`)
		for s := range nSets {
			sb.WriteString(`,{"component":"c","resourceType":"all","roles":`)
			srJSON, _ := json.Marshal(setRoles[s])
			sb.Write(srJSON)
			sb.WriteString(`,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":[`)
			first := true
			for m := 1; m < (1 << nSets); m++ {
				if (m>>uint(s))&1 == 0 {
					continue
				}
				if !first {
					sb.WriteByte(',')
				}
				first = false
				fmt.Fprintf(&sb, `"m%04x"`, m)
			}
			sb.WriteString(`]}`)
		}
		sb.WriteByte(']')
		raw := []byte(sb.String())
		sb.Reset()

		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.heavySetIDs) != nSets {
			t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nSets)
		}
		// Without compAllAtomFP complement + run.lastWordMask, 1,500 roles x 65,279 atoms > 97M adds.
		if maxAdds := int64(nRoles) * 400; plan.atomFPAdds > maxAdds {
			t.Errorf("atomFPAdds = %d, want <= %d (complement must avoid scanning ~65k atoms/role)", plan.atomFPAdds, maxAdds)
		}
		// Spot-check exact brute-force FP and WildRead.JSONLen on role 0 and role 1499.
		for _, idx := range []int{0, nRoles - 1} {
			mask := roleMasks[idx]
			var wantFields []string
			for m := 1; m < (1 << nSets); m++ {
				if uint16(m)&mask != 0 {
					wantFields = append(wantFields, fmt.Sprintf("m%04x", m))
				}
			}
			wantFP := bruteForceFieldSetFP(wantFields)
			r := &snap.Roles[idx]
			if got := rec.wildRead[r.Role]; got != wantFP {
				t.Errorf("role %s WildRead FP mismatch: got Count=%d SlotLen=%d, want Count=%d SlotLen=%d",
					r.Role, got.Count, got.SlotLen, wantFP.Count, wantFP.SlotLen)
			}
			if r.WildRead.JSONLen != wantFP.JSONLen() {
				t.Errorf("role %s WildRead.JSONLen = %d, want %d", r.Role, r.WildRead.JSONLen, wantFP.JSONLen())
			}
		}
	})

	t.Run("mid-density 4-of-16 half-split and shared mixed-tail boundary masks match brute force", func(t *testing.T) {
		// Component 0: 16 heavy sets with 3-set atoms (C(16,3)=560 atoms -> ~55% union density for 4 sets,
		// while 2-set halves have ~33% density -> intersection ~11% < min(ones, zeros), triggering half-split!).
		// Component 1 & 2: two small disjoint components sharing one mixed-tail word (ws == we - 1,
		// compFirstWordMask/compLastWordMask != ^uint64(0)) with mixed field lengths so they stay in mixed tail.
		const (
			nC0Sets = 16
			nBase   = 600
		)
		baseRoles := make([]string, nBase)
		for i := range nBase {
			baseRoles[i] = fmt.Sprintf("MD_%03d", i)
		}
		c0Fields := make([][]string, nC0Sets)
		for s := range nC0Sets {
			for u := range 15 {
				c0Fields[s] = append(c0Fields[s], fmt.Sprintf("c0u_%02d_%02d", s, u))
			}
		}
		atomIdx := 0
		for a := range nC0Sets {
			for b := a + 1; b < nC0Sets; b++ {
				for c := b + 1; c < nC0Sets; c++ {
					f := fmt.Sprintf("c0a_%04d", atomIdx)
					atomIdx++
					c0Fields[a] = append(c0Fields[a], f)
					c0Fields[b] = append(c0Fields[b], f)
					c0Fields[c] = append(c0Fields[c], f)
				}
			}
		}
		// Two small components with 5 heavy sets and 6 mixed-length shared atoms each (12 atoms total,
		// sharing mixed-tail word 0 with strict partial compFirstWordMask / compLastWordMask != ^uint64(0)).
		// Atom membership: a0:{0,1}, a1:{1,2}, a2:{2,3}, a3:{3,4}, a4:{4,0}, a5:{2,3,4}.
		// Unions on one component cover:
		//   {0,1} -> 3/6 atoms (ones=3 <= zeros=3 -> sumCompDirectFP)
		//   {0,2} -> 5/6 atoms (0 < zeros=1 < ones=5 -> sumCompRangeComplementFP)
		//   {0..4} -> 6/6 atoms (zeros=0 -> compAllAtomFP)
		makeSmallComp := func(prefix string) [][]string {
			sets := make([][]string, 5)
			shared := []string{
				prefix + "_0",
				prefix + "_111",
				prefix + "_222222",
				prefix + "_333333333",
				prefix + "_444444444444",
				prefix + "_555555555555555",
			}
			sets[0] = append(sets[0], shared[0], shared[4])
			sets[1] = append(sets[1], shared[0], shared[1])
			sets[2] = append(sets[2], shared[1], shared[2], shared[5])
			sets[3] = append(sets[3], shared[2], shared[3], shared[5])
			sets[4] = append(sets[4], shared[3], shared[4], shared[5])
			for s := range 5 {
				for u := range 120 {
					sets[s] = append(sets[s], fmt.Sprintf("%s_%d_%03d", prefix, s, u))
				}
			}
			return sets
		}
		c1Fields := makeSmallComp("c1")
		c2Fields := makeSmallComp("c2")

		var obs []any
		obs = append(obs, map[string]any{
			"component": "c", "resourceType": "all", "roles": baseRoles,
			"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"},
		})
		for s := range nC0Sets {
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": fmt.Sprintf("C0_%02d", s), "roles": baseRoles,
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": c0Fields[s],
			})
		}
		for s := range 5 {
			obs = append(obs,
				map[string]any{"component": "c", "resourceType": fmt.Sprintf("C1_%d", s), "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": c1Fields[s]},
				map[string]any{"component": "c", "resourceType": fmt.Sprintf("C2_%d", s), "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": c2Fields[s]},
			)
		}
		// 28 distinct 4-of-16 roles formed by all C(8,2) pairs of disjoint 2-set halves {2i, 2i+1}.
		// Each 2-set half covers 196 shared atoms (105 from one member -> 91 member-delta adds);
		// without half-split: 28 * 220 = 6,160 atomFPAdds (each 4-of-16 union has zeros = C(12,3) = 220).
		// With member-delta half-split + compHalfSeen: role 0 pays 220 direct, then 8 halves * 91 + 27 * 52 = 2,352 (< 3,500).
		var c0Combos [][4]int
		for i := range 8 {
			for j := i + 1; j < 8; j++ {
				c0Combos = append(c0Combos, [4]int{2 * i, 2*i + 1, 2 * j, 2*j + 1})
			}
		}
		for idx, combo := range c0Combos {
			rn := fmt.Sprintf("HS_%03d", idx)
			for _, s := range combo {
				obs = append(obs, map[string]any{
					"component": "c", "resourceType": "all", "roles": []string{rn},
					"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": c0Fields[s],
				})
			}
		}
		// Mixed-tail boundary roles covering all three branches on a shared mixed-tail word:
		// MT_FULL (zeros == 0), MT_COMP (0 < zeros == 1 < ones == 5), MT_DIRECT (0 < ones == 3 <= zeros == 3).
		for s := range 5 {
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": "all", "roles": []string{"MT_FULL"},
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": c1Fields[s],
			})
		}
		for _, s := range []int{0, 2} {
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": "all", "roles": []string{"MT_COMP"},
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": c2Fields[s],
			})
		}
		for _, s := range []int{0, 1} {
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": "all", "roles": []string{"MT_DIRECT"},
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": c2Fields[s],
			})
		}

		raw, _ := json.Marshal(obs)
		sizeBytes, sizeCount, _, err := MeasureTenantV3Obligations("t1", [][]byte{raw}, false, nil)
		if err != nil {
			t.Fatalf("MeasureTenantV3Obligations: %v", err)
		}
		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if snap.UnfilteredItemBytes != sizeBytes || snap.UnfilteredItemCount != sizeCount {
			t.Errorf("Unfiltered (%d, %d) != Size (%d, %d)", snap.UnfilteredItemBytes, snap.UnfilteredItemCount, sizeBytes, sizeCount)
		}
		if plan.numComps < 3 {
			t.Fatalf("plan.numComps = %d, want >= 3", plan.numComps)
		}
		// Verify that c1 and c2 share the same single mixed-tail word (ws == we - 1), and that
		// the second component (c2, exercised by MT_COMP and MT_DIRECT) has strict partial masks
		// on BOTH boundaries (compFirstWordMask != ^uint64(0) && compLastWordMask != ^uint64(0)).
		var smallWordIdx []int
		bothBoundaryPartial := 0
		for c := range plan.numComps {
			if plan.compAtomCount[c] == 6 && plan.compMixedWordEnd[c]-plan.compMixedWordStart[c] == 1 {
				smallWordIdx = append(smallWordIdx, plan.compMixedWordStart[c])
				if plan.compFirstWordMask[c] != ^uint64(0) && plan.compLastWordMask[c] != ^uint64(0) {
					bothBoundaryPartial++
				}
			}
		}
		if len(smallWordIdx) < 2 || smallWordIdx[0] != smallWordIdx[1] || bothBoundaryPartial < 1 {
			t.Fatalf("smallWordIdx=%v bothBoundaryPartial=%d: c1 and c2 must share one mixed-tail word with partial first and last masks", smallWordIdx, bothBoundaryPartial)
		}
		// Enforce the half-split work bound: without half-split, 28 * 220 = 6,160 > 3,500.
		if plan.atomFPAdds > 3500 {
			t.Errorf("atomFPAdds = %d, want <= 3500 (half-split must beat 28*220=6160 direct/complement adds)", plan.atomFPAdds)
		}
		// Check half-split roles against brute force.
		for _, idx := range []int{0, 14, 27} {
			var wf []string
			for _, s := range c0Combos[idx] {
				wf = append(wf, c0Fields[s]...)
			}
			rn := fmt.Sprintf("HS_%03d", idx)
			if got, want := rec.wildRead[rn], bruteForceFieldSetFP(wf); got != want {
				t.Errorf("role %s WildRead FP = (Count=%d, SlotLen=%d, Hex=%s), want (Count=%d, SlotLen=%d, Hex=%s)",
					rn, got.Count, got.SlotLen, got.HexSum(), want.Count, want.SlotLen, want.HexSum())
			}
		}
		var mtFullWant []string
		for s := range 5 {
			mtFullWant = append(mtFullWant, c1Fields[s]...)
		}
		if got, want := rec.wildRead["MT_FULL"], bruteForceFieldSetFP(mtFullWant); got != want {
			t.Errorf("MT_FULL WildRead FP = (Count=%d, SlotLen=%d, Hex=%s), want (Count=%d, SlotLen=%d, Hex=%s)",
				got.Count, got.SlotLen, got.HexSum(), want.Count, want.SlotLen, want.HexSum())
		}
		if got, want := rec.wildRead["MT_COMP"], bruteForceFieldSetFP(append(slices.Clone(c2Fields[0]), c2Fields[2]...)); got != want {
			t.Errorf("MT_COMP WildRead FP = (Count=%d, SlotLen=%d, Hex=%s), want (Count=%d, SlotLen=%d, Hex=%s)",
				got.Count, got.SlotLen, got.HexSum(), want.Count, want.SlotLen, want.HexSum())
		}
		if got, want := rec.wildRead["MT_DIRECT"], bruteForceFieldSetFP(append(slices.Clone(c2Fields[0]), c2Fields[1]...)); got != want {
			t.Errorf("MT_DIRECT WildRead FP = (Count=%d, SlotLen=%d, Hex=%s), want (Count=%d, SlotLen=%d, Hex=%s)",
				got.Count, got.SlotLen, got.HexSum(), want.Count, want.SlotLen, want.HexSum())
		}
	})

	t.Run("subset-member delta==0 and delta==1 across 400 distinct 3-member roles reuse heavySharedFP and compMaskFPCache", func(t *testing.T) {
		for _, deltaOne := range []bool{false, true} {
			name := "delta_0"
			if deltaOne {
				name = "delta_1"
			}
			t.Run(name, func(t *testing.T) {
				const (
					nVenn     = 14 // 16,383 atoms, 8,192 fields per Venn heavy set
					nAuxRoles = 10 // 10 * 8,192 = 81,920 >= 65,536 -> all 14 Venn sets heavy
					nBase     = 260
					nGroup    = 20 // 20 x 20 = 400 distinct (A_i, B_j) pairs
				)
				auxRoles := make([]string, nAuxRoles)
				for i := range nAuxRoles {
					auxRoles[i] = fmt.Sprintf("VA_%02d", i)
				}
				baseRoles := make([]string, nBase)
				for i := range nBase {
					baseRoles[i] = fmt.Sprintf("VB_%03d", i)
				}
				vennFields := make([][]string, nVenn)
				for s := range nVenn {
					vennFields[s] = make([]string, 0, 1<<(nVenn-1))
					for m := 1; m < (1 << nVenn); m++ {
						if (m>>uint(s))&1 != 0 {
							vennFields[s] = append(vennFields[s], fmt.Sprintf("v%04x", m))
						}
					}
				}
				aFields := make([][]string, nGroup)
				bFields := make([][]string, nGroup)
				for i := range nGroup {
					aFields[i] = make([]string, 0, 261)
					bFields[i] = make([]string, 0, 261)
					if deltaOne {
						// Even masks 2*(i+1) have bit 0 == 0 -> outside H_0, exact 1 new atom per A_i.
						aFields[i] = append(aFields[i], fmt.Sprintf("v%04x", 2*(i+1)))
					} else {
						aFields[i] = append(aFields[i], "v0001")
					}
					bFields[i] = append(bFields[i], "v0001")
					for u := range 260 {
						aFields[i] = append(aFields[i], fmt.Sprintf("ap_%02d_%03d", i, u))
						bFields[i] = append(bFields[i], fmt.Sprintf("bp_%02d_%03d", i, u))
					}
				}

				var obs []any
				obs = append(obs,
					map[string]any{"component": "c", "resourceType": "all", "roles": auxRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"aseed"}},
					map[string]any{"component": "c", "resourceType": "all", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"bseed"}},
				)
				for s := range nVenn {
					obs = append(obs, map[string]any{
						"component": "c", "resourceType": fmt.Sprintf("AuxRT_%02d", s), "roles": auxRoles,
						"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": vennFields[s],
					})
				}
				for i := range nGroup {
					obs = append(obs,
						map[string]any{"component": "c", "resourceType": fmt.Sprintf("BaseA_%02d", i), "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": aFields[i]},
						map[string]any{"component": "c", "resourceType": fmt.Sprintf("BaseB_%02d", i), "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": bFields[i]},
					)
				}
				pairRoles := make([]string, 0, nGroup*nGroup)
				for i := range nGroup {
					for j := range nGroup {
						pairRoles = append(pairRoles, fmt.Sprintf("PR_%02d_%02d", i, j))
					}
				}
				obs = append(obs,
					map[string]any{"component": "c", "resourceType": "Order", "roles": pairRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "FULL_ACCESS"},
					map[string]any{"component": "c", "resourceType": "all", "roles": pairRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": vennFields[0]},
				)
				for i := range nGroup {
					aRowRoles := make([]string, nGroup)
					bColRoles := make([]string, nGroup)
					for j := range nGroup {
						aRowRoles[j] = fmt.Sprintf("PR_%02d_%02d", i, j)
						bColRoles[j] = fmt.Sprintf("PR_%02d_%02d", j, i)
					}
					obs = append(obs,
						map[string]any{"component": "c", "resourceType": "all", "roles": aRowRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": aFields[i]},
						map[string]any{"component": "c", "resourceType": "all", "roles": bColRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": bFields[i]},
					)
				}

				raw, _ := json.Marshal(obs)
				rec := newSnapshotFPRecorder()
				snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
				if err != nil {
					t.Fatalf("build: %v", err)
				}
				if want := nVenn + 2*nGroup; len(plan.heavySetIDs) != want {
					t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), want)
				}
				if !deltaOne {
					if plan.atomFPAdds != 0 {
						t.Errorf("delta==0 atomFPAdds = %d, want 0", plan.atomFPAdds)
					}
				} else {
					if plan.atomFPAdds > 100 {
						t.Errorf("delta==1 atomFPAdds = %d, want <= 100", plan.atomFPAdds)
					}
					if plan.compMaskFPCacheHits < 380 {
						t.Errorf("delta==1 compMaskFPCacheHits = %d, want >= 380", plan.compMaskFPCacheHits)
					}
				}
				for _, pair := range [][2]int{{0, 0}, {nGroup - 1, nGroup - 1}} {
					rn := fmt.Sprintf("PR_%02d_%02d", pair[0], pair[1])
					wantFields := append(append(slices.Clone(vennFields[0]), aFields[pair[0]]...), bFields[pair[1]]...)
					wantFP := bruteForceFieldSetFP(wantFields)
					if got := rec.wildRead[rn]; got != wantFP {
						t.Errorf("role %s WildRead FP mismatch: got Count=%d, want Count=%d", rn, got.Count, wantFP.Count)
					}
					for i := range snap.Roles {
						if snap.Roles[i].Role == rn {
							if snap.Roles[i].WildRead.JSONLen != wantFP.JSONLen() {
								t.Errorf("role %s WildRead.JSONLen = %d, want %d", rn, snap.Roles[i].WildRead.JSONLen, wantFP.JSONLen())
							}
							break
						}
					}
				}
			})
		}
	})

	t.Run("identical multi-member bitmask across 400 distinct 4-member tuples hits compMaskFPCache with delta > 0", func(t *testing.T) {
		const (
			nVenn     = 14 // 16,383 atoms; H_0 split into H_0a (4,096) and H_0b (4,096)
			nAuxRoles = 20 // 20 * 4,096 = 81,920 >= 65,536 -> H_0a, H_0b, H_1..H_13 all heavy
			nBase     = 260
			nGroup    = 20 // 20 x 20 = 400 distinct [H_0a, H_0b, A_i, B_j] tuples
		)
		auxRoles := make([]string, nAuxRoles)
		for i := range nAuxRoles {
			auxRoles[i] = fmt.Sprintf("MA_%02d", i)
		}
		baseRoles := make([]string, nBase)
		for i := range nBase {
			baseRoles[i] = fmt.Sprintf("MB_%03d", i)
		}
		var h0a, h0b []string
		otherVenn := make([][]string, nVenn-1)
		for m := 1; m < (1 << nVenn); m++ {
			f := fmt.Sprintf("m%04x", m)
			if m&1 != 0 {
				if m < (1 << (nVenn - 1)) {
					h0a = append(h0a, f)
				} else {
					h0b = append(h0b, f)
				}
			}
			for s := 1; s < nVenn; s++ {
				if (m>>uint(s))&1 != 0 {
					otherVenn[s-1] = append(otherVenn[s-1], f)
				}
			}
		}
		aFields := make([][]string, nGroup)
		bFields := make([][]string, nGroup)
		for i := range nGroup {
			aFields[i] = append(aFields[i], "m0001") // inside h0a
			bFields[i] = append(bFields[i], "m2001") // inside h0b (0x2001 = (1<<13)|1)
			for u := range 260 {
				aFields[i] = append(aFields[i], fmt.Sprintf("ma_%02d_%03d", i, u))
				bFields[i] = append(bFields[i], fmt.Sprintf("mb_%02d_%03d", i, u))
			}
		}
		var obs []any
		obs = append(obs,
			map[string]any{"component": "c", "resourceType": "all", "roles": auxRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"mseed"}},
			map[string]any{"component": "c", "resourceType": "all", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"bseed"}},
			map[string]any{"component": "c", "resourceType": "Aux_H0a", "roles": auxRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0a},
			map[string]any{"component": "c", "resourceType": "Aux_H0b", "roles": auxRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0b},
		)
		for s := range nVenn - 1 {
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": fmt.Sprintf("Aux_H%02d", s+1), "roles": auxRoles,
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": otherVenn[s],
			})
		}
		for i := range nGroup {
			obs = append(obs,
				map[string]any{"component": "c", "resourceType": fmt.Sprintf("BaseA_%02d", i), "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": aFields[i]},
				map[string]any{"component": "c", "resourceType": fmt.Sprintf("BaseB_%02d", i), "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": bFields[i]},
			)
		}
		pairRoles := make([]string, 0, nGroup*nGroup)
		for i := range nGroup {
			for j := range nGroup {
				pairRoles = append(pairRoles, fmt.Sprintf("MM_%02d_%02d", i, j))
			}
		}
		obs = append(obs,
			map[string]any{"component": "c", "resourceType": "Order", "roles": pairRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "FULL_ACCESS"},
			map[string]any{"component": "c", "resourceType": "all", "roles": pairRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0a},
			map[string]any{"component": "c", "resourceType": "all", "roles": pairRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": h0b},
		)
		for i := range nGroup {
			aRowRoles := make([]string, nGroup)
			bColRoles := make([]string, nGroup)
			for j := range nGroup {
				aRowRoles[j] = fmt.Sprintf("MM_%02d_%02d", i, j)
				bColRoles[j] = fmt.Sprintf("MM_%02d_%02d", j, i)
			}
			obs = append(obs,
				map[string]any{"component": "c", "resourceType": "all", "roles": aRowRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": aFields[i]},
				map[string]any{"component": "c", "resourceType": "all", "roles": bColRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": bFields[i]},
			)
		}
		raw, _ := json.Marshal(obs)
		rec := newSnapshotFPRecorder()
		snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if want := (nVenn + 1) + 2*nGroup; len(plan.heavySetIDs) != want {
			t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), want)
		}
		if plan.compMaskFPCacheHits < 390 {
			t.Errorf("compMaskFPCacheHits = %d, want >= 390", plan.compMaskFPCacheHits)
		}
		if plan.atomFPAdds > 10000 {
			t.Errorf("atomFPAdds = %d, want <= 10000 (mask must be computed once and reused via compMaskFPCache)", plan.atomFPAdds)
		}
		for _, pair := range [][2]int{{0, 0}, {nGroup - 1, nGroup - 1}} {
			rn := fmt.Sprintf("MM_%02d_%02d", pair[0], pair[1])
			wantFields := append(append(append(slices.Clone(h0a), h0b...), aFields[pair[0]]...), bFields[pair[1]]...)
			wantFP := bruteForceFieldSetFP(wantFields)
			if got := rec.wildRead[rn]; got != wantFP {
				t.Errorf("role %s WildRead FP mismatch: got Count=%d, want Count=%d", rn, got.Count, wantFP.Count)
			}
			for i := range snap.Roles {
				if snap.Roles[i].Role == rn {
					if snap.Roles[i].WildRead.JSONLen != wantFP.JSONLen() {
						t.Errorf("role %s WildRead.JSONLen = %d, want %d", rn, snap.Roles[i].WildRead.JSONLen, wantFP.JSONLen())
					}
					break
				}
			}
		}
	})

	t.Run("dense zeros<ones and high-overlap unshared subsets skip unprofitable half-split recursion", func(t *testing.T) {
		t.Run("dense_5_of_16_zeros_lt_ones_skips_recursion_when_halves_exceed_bestDirect", func(t *testing.T) {
			// 16 heavy sets with C(16,3) = 560 3-set atoms (105 atoms per single set). For any 5-of-16 union:
			// ones = 395, zeros = 165 -> bestDirect = 165 (> 560/8 = 70), interOnes = 75 <= 165/2 = 82.
			// Direct half atom counts are left(2 sets) = 196 and right(3 sets) = 274; with member-delta reuse,
			// half fingerprint work is leftEst = 196 - 105 = 91 and rightEst = 274 - 105 = 169 >= 165.
			// Unguarded splitting across 30 unshared roles pays up to 30 * (91 + 169 + 75) = 10,050 adds;
			// with the guard, they scan zeros directly in exact 30 * 165 = 4,950 adds.
			const (
				nSets = 16
				nBase = 600
			)
			baseRoles := make([]string, nBase)
			for i := range nBase {
				baseRoles[i] = fmt.Sprintf("D5B_%03d", i)
			}
			sets := make([][]string, nSets)
			for s := range nSets {
				for u := range 15 {
					sets[s] = append(sets[s], fmt.Sprintf("d5u_%02d_%02d", s, u))
				}
			}
			atomIdx := 0
			for a := range nSets {
				for b := a + 1; b < nSets; b++ {
					for c := b + 1; c < nSets; c++ {
						f := fmt.Sprintf("d5a_%04d", atomIdx)
						atomIdx++
						sets[a] = append(sets[a], f)
						sets[b] = append(sets[b], f)
						sets[c] = append(sets[c], f)
					}
				}
			}
			var obs []any
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": "all", "roles": baseRoles,
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"},
			})
			for s := range nSets {
				obs = append(obs, map[string]any{
					"component": "c", "resourceType": fmt.Sprintf("D5_%02d", s), "roles": baseRoles,
					"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": sets[s],
				})
			}
			// Pick 30 distinct 5-of-16 combos with distinct left(2) and right(3) halves so nothing is shared.
			var combos [][5]int
			usedLeft := make(map[[2]int]bool)
			usedRight := make(map[[3]int]bool)
			for a := 0; a < nSets && len(combos) < 30; a++ {
				for b := a + 1; b < nSets && len(combos) < 30; b++ {
					if usedLeft[[2]int{a, b}] {
						continue
					}
					for c := b + 1; c < nSets && len(combos) < 30; c++ {
						for d := c + 1; d < nSets && len(combos) < 30; d++ {
							for e := d + 1; e < nSets && len(combos) < 30; e++ {
								rk := [3]int{c, d, e}
								if usedRight[rk] {
									continue
								}
								usedLeft[[2]int{a, b}] = true
								usedRight[rk] = true
								combos = append(combos, [5]int{a, b, c, d, e})
								goto nextPair
							}
						}
					}
				nextPair:
				}
			}
			if len(combos) != 30 {
				t.Fatalf("generated %d combos, want 30", len(combos))
			}
			for idx, combo := range combos {
				rn := fmt.Sprintf("D5R_%02d", idx)
				for _, s := range combo {
					obs = append(obs, map[string]any{
						"component": "c", "resourceType": "all", "roles": []string{rn},
						"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": sets[s],
					})
				}
			}
			raw, _ := json.Marshal(obs)
			rec := newSnapshotFPRecorder()
			_, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if len(plan.heavySetIDs) != nSets {
				t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nSets)
			}
			// Exact direct complement cost = 30 * 165 = 4,950 (unguarded member-delta split pays up to 10,050).
			if plan.atomFPAdds > 5200 {
				t.Errorf("atomFPAdds = %d, want <= 5200 (dense zeros<ones must not recurse into larger halves)", plan.atomFPAdds)
			}
			for _, idx := range []int{0, 14, 29} {
				var wf []string
				for _, s := range combos[idx] {
					wf = append(wf, sets[s]...)
				}
				rn := fmt.Sprintf("D5R_%02d", idx)
				if got, want := rec.wildRead[rn], bruteForceFieldSetFP(wf); got != want {
					t.Errorf("role %s WildRead FP mismatch", rn)
				}
			}
		})

		t.Run("high_overlap_8_of_33_skips_recursion_when_interOnes_gt_bestDirect_div_2", func(t *testing.T) {
			// 33 heavy sets: L = 0..15, R = 16..31, plus 1 tag set T = 32.
			// For each pair {x, y} in 0..15 (C(16,2) = 120 pairs), emit 4 distinct-membership Venn atoms:
			//   M1(x,y) in {x, y, x+16, y+16}
			//   M2(x,y) in {x, y, x+16, y+16, T}
			//   L(x,y)  in {x, y}
			//   R(x,y)  in {x+16, y+16}
			// Total distinct Venn atoms = 4 * 120 = 480 (never collapsed); per set in L/R, 45 shared atoms.
			// For any 8-member subset A U (A+16) with |A| = 4 (left = A, right = A+16):
			//   ones = 216, zeros = 264, delta = 171 -> bestDirect = 171 (> 480/8 = 60);
			//   direct half counts leftOnes = rightOnes = 162, member-delta leftEst = rightEst = 162 - 45 = 117 (< 171);
			//   interOnes = 108 (> bestDirect/2 = 85).
			// All 30 roles pay exact 30 * 171 = 5,130 adds; pre-seeding compHalfSeen with every left = A
			// on a direct plan confirms interOnes <= bestDirect/2 alone blocks recursion (30 * 342 = 10,260 unguarded).
			const (
				nHalf = 16
				nSets = 2*nHalf + 1 // 33 heavy sets (0..15 = L, 16..31 = R, 32 = T)
				nBase = 600         // 600 * 120 = 72,000 >= 65,536 -> all 33 sets heavy
			)
			baseRoles := make([]string, nBase)
			for i := range nBase {
				baseRoles[i] = fmt.Sprintf("HOB_%03d", i)
			}
			sets := make([][]string, nSets)
			for s := range nSets {
				// Give L (0..15) strictly higher weight (100 unique -> >= 87,000) than R (16..31)
				// (80 unique -> <= 78,750) so descending-weight heavyIdx assignment keeps all L sets
				// before all R sets, ensuring sorted members always split into left = A and right = A+16.
				nUnique := 80
				if s < nHalf {
					nUnique = 100
				}
				for u := range nUnique {
					sets[s] = append(sets[s], fmt.Sprintf("hou_%02d_%02d", s, u))
				}
			}
			for x := range nHalf {
				for y := x + 1; y < nHalf; y++ {
					m1 := fmt.Sprintf("hm1_%02d_%02d", x, y)
					m2 := fmt.Sprintf("hm2_%02d_%02d", x, y)
					lo := fmt.Sprintf("hlo_%02d_%02d", x, y)
					ro := fmt.Sprintf("hro_%02d_%02d", x, y)
					sets[x] = append(sets[x], m1, m2, lo)
					sets[y] = append(sets[y], m1, m2, lo)
					sets[x+nHalf] = append(sets[x+nHalf], m1, m2, ro)
					sets[y+nHalf] = append(sets[y+nHalf], m1, m2, ro)
					sets[2*nHalf] = append(sets[2*nHalf], m2)
				}
			}
			var obs []any
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": "all", "roles": baseRoles,
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"},
			})
			for s := range nSets {
				obs = append(obs, map[string]any{
					"component": "c", "resourceType": fmt.Sprintf("HO_%02d", s), "roles": baseRoles,
					"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": sets[s],
				})
			}
			// 30 distinct 4-of-16 subsets A paired with A+16 -> 30 8-member roles.
			var combos [][8]int
			for a := 0; a < nHalf && len(combos) < 30; a++ {
				for b := a + 1; b < nHalf && len(combos) < 30; b++ {
					for c := b + 1; c < nHalf && len(combos) < 30; c++ {
						for d := c + 1; d < nHalf && len(combos) < 30; d++ {
							combos = append(combos, [8]int{a, b, c, d, a + nHalf, b + nHalf, c + nHalf, d + nHalf})
						}
					}
				}
			}
			for idx, combo := range combos {
				rn := fmt.Sprintf("HOR_%02d", idx)
				for _, s := range combo {
					obs = append(obs, map[string]any{
						"component": "c", "resourceType": "all", "roles": []string{rn},
						"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": sets[s],
					})
				}
			}
			raw, _ := json.Marshal(obs)
			rec := newSnapshotFPRecorder()
			_, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if len(plan.heavySetIDs) != nSets {
				t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nSets)
			}
			if len(plan.compAtomCount) != 1 || plan.compAtomCount[0] != 480 {
				t.Fatalf("compAtomCount = %v, want [480] (no atom collapse)", plan.compAtomCount)
			}
			// Exact non-recursive delta cost = 30 * 171 = 5,130. Lower bound proves L/R did not
			// interleave into a smaller-interOnes split; upper bound proves no unguarded split ran.
			if plan.atomFPAdds != 30*171 {
				t.Errorf("atomFPAdds = %d, want exact %d (30*171 non-recursive delta)", plan.atomFPAdds, 30*171)
			}
			for _, idx := range []int{0, 14, 29} {
				var wf []string
				for _, s := range combos[idx] {
					wf = append(wf, sets[s]...)
				}
				rn := fmt.Sprintf("HOR_%02d", idx)
				if got, want := rec.wildRead[rn], bruteForceFieldSetFP(wf); got != want {
					t.Errorf("role %s WildRead FP mismatch", rn)
				}
			}

			// Isolate interOnes <= bestDirect/2 independently of compHalfSeen: build the same plan,
			// pre-seed compHalfSeen with every left half A (so leftSeen == true on all 30 combos),
			// and verify atomFPAdds is still exact 30 * 171 = 5,130 (removing interOnes <= bestDirect/2
			// causes all 30 combos to recurse for 30 * (117+117+108) = 10,260 adds).
			pHO, exceeded, err := buildV3ObligationsPlanWithOptions("t1", [][]byte{raw}, false, nil, 0, v3MaxUnionBitsCacheBytes, true)
			if err != nil || exceeded {
				t.Fatalf("buildV3ObligationsPlanWithOptions: (%v, %v)", exceeded, err)
			}
			pHO.initFingerprints()
			heavyBySet := make([]int32, nSets)
			for s := range nSets {
				wantUnique := fmt.Sprintf("hou_%02d_00", s)
				found := int32(-1)
				for h, sid := range pHO.heavySetIDs {
					if slices.Contains(pHO.fieldSets[sid].fields, wantUnique) {
						found = int32(h)
						break
					}
				}
				if found < 0 {
					t.Fatalf("heavy set %d not found", s)
				}
				heavyBySet[s] = found
			}
			for _, combo := range combos {
				members := make([]int32, 8)
				for k, s := range combo {
					members[k] = heavyBySet[s]
				}
				slices.Sort(members)
				pHO.compHalfSeen[fnv64aString(encodeInt32Key(members[:4]))] = struct{}{}
			}
			pHO.atomFPAdds = 0
			for _, combo := range combos {
				members := make([]int32, 8)
				for k, s := range combo {
					members[k] = heavyBySet[s]
				}
				slices.Sort(members)
				_ = pHO.computeCompSharedFP(0, members)
			}
			if pHO.atomFPAdds != 30*171 {
				t.Errorf("pre-seeded leftSeen atomFPAdds = %d, want exact %d (interOnes=108 > bestDirect/2=85 must block recursion)", pHO.atomFPAdds, 30*171)
			}
		})

		t.Run("unshared_8_of_32_combined_cost_and_cached_L0_unseen_Rk_skip_amplifying_splits", func(t *testing.T) {
			// Part A: 32 heavy sets with C(32,3) = 4,960 distinct 3-set atoms (C(31,2) = 465 atoms/set).
			// For any 8-of-32 union: zeros = 2,024, leftOnes = rightOnes = 1,684,
			// leftDelta = rightDelta = 1,684 - 465 = 1,219 (< 2,024), interOnes = 432 (<= 1,012),
			// combined uncached cost = 1,219 + 1,219 + 432 = 2,870 (> 2,024).
			// 15 unshared 8-of-32 roles pay exact 15 * 2,024 = 30,360 adds (vs 43,050 if combined cost is ignored).
			const (
				nSets = 32
				nBase = 150 // 150 * 465 = 69,750 >= 65,536 -> all 32 sets heavy
			)
			baseRoles := make([]string, nBase)
			for i := range nBase {
				baseRoles[i] = fmt.Sprintf("U32B_%03d", i)
			}
			sets := make([][]string, nSets)
			for s := range nSets {
				// Give decreasing unique-field counts so descending-weight heavyIdx assignment
				// preserves exact 0..31 ordering and prevents combo halves from colliding.
				for u := range (nSets - s) * 6 {
					sets[s] = append(sets[s], fmt.Sprintf("u32u_%02d_%03d", s, u))
				}
			}
			atomIdx := 0
			for a := range nSets {
				for b := a + 1; b < nSets; b++ {
					for c := b + 1; c < nSets; c++ {
						f := fmt.Sprintf("u32a_%04d", atomIdx)
						atomIdx++
						sets[a] = append(sets[a], f)
						sets[b] = append(sets[b], f)
						sets[c] = append(sets[c], f)
					}
				}
			}
			var obs []any
			obs = append(obs, map[string]any{
				"component": "c", "resourceType": "all", "roles": baseRoles,
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"},
			})
			for s := range nSets {
				obs = append(obs, map[string]any{
					"component": "c", "resourceType": fmt.Sprintf("U32_%02d", s), "roles": baseRoles,
					"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": sets[s],
				})
			}
			// 15 unshared 8-of-32 combos with distinct left(4) and right(4) halves.
			var combos [][8]int
			usedL := make(map[[4]int]bool)
			usedR := make(map[[4]int]bool)
			for s := 0; s+7 < nSets && len(combos) < 15; s++ {
				for shift := 0; s+7+shift < nSets && len(combos) < 15; shift++ {
					lk := [4]int{s, s + 1, s + 2, s + 3}
					rk := [4]int{s + 4 + shift, s + 5 + shift, s + 6 + shift, s + 7 + shift}
					if usedL[lk] || usedR[rk] {
						continue
					}
					usedL[lk] = true
					usedR[rk] = true
					combos = append(combos, [8]int{lk[0], lk[1], lk[2], lk[3], rk[0], rk[1], rk[2], rk[3]})
				}
			}
			if len(combos) != 15 {
				t.Fatalf("generated %d combos, want 15", len(combos))
			}
			for idx, combo := range combos {
				rn := fmt.Sprintf("U32R_%02d", idx)
				for _, s := range combo {
					obs = append(obs, map[string]any{
						"component": "c", "resourceType": "all", "roles": []string{rn},
						"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": sets[s],
					})
				}
			}
			raw, _ := json.Marshal(obs)
			rec := newSnapshotFPRecorder()
			_, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if len(plan.heavySetIDs) != nSets {
				t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nSets)
			}
			if len(plan.compAtomCount) != 1 || plan.compAtomCount[0] != 4960 {
				t.Fatalf("compAtomCount = %v, want [4960]", plan.compAtomCount)
			}
			// Exact non-recursive complement cost = 15 * 2,024 = 30,360 (vs 15 * 2,870 = 43,050 unguarded).
			if plan.atomFPAdds > 15*2024+500 {
				t.Errorf("atomFPAdds = %d, want <= %d (unshared combined cost 2870 > 2024 must not split)", plan.atomFPAdds, 15*2024+500)
			}
			for _, idx := range []int{0, 7, 14} {
				var wf []string
				for _, s := range combos[idx] {
					wf = append(wf, sets[s]...)
				}
				rn := fmt.Sprintf("U32R_%02d", idx)
				if got, want := rec.wildRead[rn], bruteForceFieldSetFP(wf); got != want {
					t.Errorf("role %s WildRead FP mismatch", rn)
				}
			}

			// Part B: (cached L_0, distinct unseen R_k) with rightEst + interOnes >= bestDirect.
			// 19 heavy sets with C(19,3) = 969 3-set atoms. For 6-of-19 (left=3, right=3):
			// bestDirect = zeros = 286, rightEst = 256 (< 286), interOnes = 135 (<= 143),
			// rightEst + interOnes = 391 (>= 286). Even when L_0 is both cached and present in
			// compHalfSeen, Tier 2 checks only *uncached* halves so 15 unseen R_k pay exact
			// 15 * 286 = 4,290 adds with 0 dead R_k entries inserted into compSharedFPCache.
			const (
				n19     = 19
				n19Base = 450
			)
			b19 := make([]string, n19Base)
			for i := range n19Base {
				b19[i] = fmt.Sprintf("C19B_%03d", i)
			}
			s19 := make([][]string, n19)
			idx19 := 0
			for a := range n19 {
				for b := a + 1; b < n19; b++ {
					for c := b + 1; c < n19; c++ {
						f := fmt.Sprintf("c19a_%04d", idx19)
						idx19++
						s19[a] = append(s19[a], f)
						s19[b] = append(s19[b], f)
						s19[c] = append(s19[c], f)
					}
				}
			}
			var obs19 []any
			obs19 = append(obs19, map[string]any{
				"component": "c", "resourceType": "all", "roles": b19,
				"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"},
			})
			for s := range n19 {
				obs19 = append(obs19, map[string]any{
					"component": "c", "resourceType": fmt.Sprintf("C19_%02d", s), "roles": b19,
					"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": s19[s],
				})
			}
			raw19, _ := json.Marshal(obs19)
			p19, exceeded, err := buildV3ObligationsPlanWithOptions("t1", [][]byte{raw19}, false, nil, 0, v3MaxUnionBitsCacheBytes, true)
			if err != nil || exceeded {
				t.Fatalf("buildV3ObligationsPlanWithOptions: (%v, %v)", exceeded, err)
			}
			p19.initFingerprints()
			if len(p19.heavySetIDs) != n19 || len(p19.compAtomCount) != 1 || p19.compAtomCount[0] != 969 {
				t.Fatalf("unexpected 19-set plan: heavy=%d compAtomCount=%v", len(p19.heavySetIDs), p19.compAtomCount)
			}
			// Pre-cache L_0 = [0,1,2] and also place its hash in compHalfSeen.
			l0 := []int32{0, 1, 2}
			_ = p19.computeCompSharedFP(0, l0)
			p19.compHalfSeen[fnv64aString(encodeInt32Key(l0))] = struct{}{}
			p19.atomFPAdds = 0
			cacheBefore := len(p19.compSharedFPCache)
			var rHalves [][3]int32
			for a := int32(3); a < n19 && len(rHalves) < 15; a++ {
				for b := a + 1; b < n19 && len(rHalves) < 15; b++ {
					for c := b + 1; c < n19 && len(rHalves) < 15; c++ {
						rHalves = append(rHalves, [3]int32{a, b, c})
					}
				}
			}
			for _, rh := range rHalves {
				members := []int32{0, 1, 2, rh[0], rh[1], rh[2]}
				_ = p19.computeCompSharedFP(0, members)
				if _, leaked := p19.compSharedFPCache[encodeInt32Key(rh[:])]; leaked {
					t.Errorf("unseen right half %v was spuriously cached via cached L_0", rh)
				}
			}
			// Exact direct complement cost = 15 * 286 = 4,290 (vs 15 * 391 = 5,865 if L_0 triggered Tier 2).
			if p19.atomFPAdds != 15*286 {
				t.Errorf("cached-L0 unseen-Rk atomFPAdds = %d, want exact %d", p19.atomFPAdds, 15*286)
			}
			if gotNew := len(p19.compSharedFPCache) - cacheBefore; gotNew != 15 {
				t.Errorf("new compSharedFPCache entries = %d, want 15 (only the 15 6-member unions, 0 dead R_k halves)", gotNew)
			}
		})

		t.Run("half_delta_and_one_half_cached_past_cache_cap_take_strictly_cheaper_tier1_split", func(t *testing.T) {
			// 14-bit Venn component (16,383 atoms): split V_0 into V_0a (4,096) and V_0b (4,096),
			// keep V_1..V_13 (8,192 each), plus 20 single-atom heavy sets S_0..S_19 outside V_0.
			const (
				nVenn   = 14
				nAux    = 30 // V_0a: (30+20) * 4,996 = 249,800; V_0b: (18+20) * 4,096 = 155,648
				nSmall  = 20
				nBase   = 650 // S_i: 650 * 251 = 163,150 -> strict ordering V_0a > S_i > V_0b
				nUniqS  = 250
				nUniqVa = 900
				nUniqVb = 0
			)
			auxRoles := make([]string, nAux)
			for i := range nAux {
				auxRoles[i] = fmt.Sprintf("HD_A_%02d", i)
			}
			baseRoles := make([]string, nBase)
			for i := range nBase {
				baseRoles[i] = fmt.Sprintf("HD_B_%03d", i)
			}
			var v0a, v0b []string
			otherVenn := make([][]string, nVenn-1)
			for m := 1; m < (1 << nVenn); m++ {
				f := fmt.Sprintf("hd_%04x", m)
				if m&1 != 0 {
					if m < (1 << (nVenn - 1)) {
						v0a = append(v0a, f)
					} else {
						v0b = append(v0b, f)
					}
				}
				for s := 1; s < nVenn; s++ {
					if (m>>uint(s))&1 != 0 {
						otherVenn[s-1] = append(otherVenn[s-1], f)
					}
				}
			}
			for u := range nUniqVa {
				v0a = append(v0a, fmt.Sprintf("v0au_%04d", u))
			}
			_ = nUniqVb
			sFields := make([][]string, nSmall)
			for i := range nSmall {
				// Even masks 2*(i+1) have bit 0 == 0 -> outside V_0a and V_0b (1 distinct non-V_0 atom each).
				sFields[i] = append(sFields[i], fmt.Sprintf("hd_%04x", 2*(i+1)))
				for u := range nUniqS {
					sFields[i] = append(sFields[i], fmt.Sprintf("hds_%02d_%03d", i, u))
				}
			}

			// Case A: [V_0a, S_i, S_j, V_0b] via weight ordering V_0a > S_i > S_j > V_0b.
			// left = [V_0a, S_i] (leftDelta = 1), right = [S_j, V_0b] (rightDelta = 1), interOnes = 0;
			// bestDirect = 4,098, yet leftEst + rightEst + interOnes = 2 < 4,098 -> Tier 1 splits in 2 adds/role!
			var obsA []any
			obsA = append(obsA,
				map[string]any{"component": "c", "resourceType": "all", "roles": auxRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"aseed"}},
				map[string]any{"component": "c", "resourceType": "all", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"bseed"}},
				map[string]any{"component": "c", "resourceType": "Aux_V0a", "roles": auxRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": v0a},
				map[string]any{"component": "c", "resourceType": "Aux_V0b", "roles": auxRoles[:18], "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": v0b},
			)
			for s := range nVenn - 1 {
				obsA = append(obsA, map[string]any{
					"component": "c", "resourceType": fmt.Sprintf("Aux_V%02d", s+1), "roles": auxRoles,
					"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": otherVenn[s],
				})
			}
			for i := range nSmall {
				obsA = append(obsA, map[string]any{
					"component": "c", "resourceType": fmt.Sprintf("BaseS_%02d", i), "roles": baseRoles,
					"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": sFields[i],
				})
			}
			var pairIdx [][2]int
			for i := 0; i < nSmall && len(pairIdx) < 20; i += 2 {
				for j := i + 1; j < nSmall && len(pairIdx) < 20; j += 2 {
					pairIdx = append(pairIdx, [2]int{i, j})
				}
			}
			pairRoles := make([]string, len(pairIdx))
			for idx, pr := range pairIdx {
				rn := fmt.Sprintf("HDA_%02d", idx)
				pairRoles[idx] = rn
				for _, fs := range [][]string{v0a, v0b, sFields[pr[0]], sFields[pr[1]]} {
					obsA = append(obsA, map[string]any{
						"component": "c", "resourceType": "all", "roles": []string{rn},
						"fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": fs,
					})
				}
			}
			obsA = append(obsA, map[string]any{
				"component": "c", "resourceType": "Order", "roles": pairRoles,
				"fieldPolicyOperation": "READ", "fieldPolicyType": "FULL_ACCESS",
			})
			rawA, _ := json.Marshal(obsA)
			recA := newSnapshotFPRecorder()
			_, planA, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{rawA}, false, 0, v3MaxUnionBitsCacheBytes, nil, recA)
			if err != nil {
				t.Fatalf("Case A build: %v", err)
			}
			if want := (nVenn + 1) + nSmall; len(planA.heavySetIDs) != want {
				t.Fatalf("Case A len(heavySetIDs) = %d, want %d", len(planA.heavySetIDs), want)
			}
			// Without half-delta leftEst/rightEst, 20 roles x 4,098 = 81,960 adds; with half-delta, <= 40 adds!
			if planA.atomFPAdds > 100 {
				t.Errorf("Case A atomFPAdds = %d, want <= 100 (leftDelta=1, rightDelta=1, interOnes=0 must trigger Tier 1)", planA.atomFPAdds)
			}
			for _, idx := range []int{0, 10, len(pairIdx) - 1} {
				pr := pairIdx[idx]
				wf := append(append(append(slices.Clone(v0a), v0b...), sFields[pr[0]]...), sFields[pr[1]]...)
				rn := pairRoles[idx]
				if got, want := recA.wildRead[rn], bruteForceFieldSetFP(wf); got != want {
					t.Errorf("Case A role %s WildRead FP mismatch", rn)
				}
			}

			// Case B: [V_0a, V_0b, S_i, S_j] past v3MaxHeavyLenCacheEntries via direct plan + initFingerprints.
			// Warm [V_0a, V_0b] into compSharedFPCache, fill compSharedFPCache to v3MaxHeavyLenCacheEntries,
			// then call computeCompSharedFP on 20 distinct [V_0a, V_0b, S_i, S_j] tuples:
			// leftCached == true, rightDelta == 1, interOnes == 0 -> Tier 1 takes 1 add/tuple with 0 cache headroom!
			pB, exceeded, err := buildV3ObligationsPlanWithOptions("t1", [][]byte{rawA}, false, nil, 0, v3MaxUnionBitsCacheBytes, true)
			if err != nil || exceeded {
				t.Fatalf("Case B plan: (%v, %v)", exceeded, err)
			}
			pB.initFingerprints()
			// Locate heavy indices for V_0a, V_0b, and S_0..S_19 by field count / prefix.
			var hVa, hVb int32 = -1, -1
			var hSmalls []int32
			for h, sid := range pB.heavySetIDs {
				fs := pB.fieldSets[sid].fields
				switch {
				case len(fs) == 4096+nUniqVa:
					hVa = int32(h)
				case len(fs) == 4096:
					hVb = int32(h)
				case len(fs) == 1+nUniqS:
					hSmalls = append(hSmalls, int32(h))
				}
			}
			if hVa < 0 || hVb < 0 || len(hSmalls) != nSmall {
				t.Fatalf("Case B heavy lookup failed: hVa=%d hVb=%d len(hSmalls)=%d", hVa, hVb, len(hSmalls))
			}
			// Arrange [hVa, hVb] as left half and [hSmalls[i], hSmalls[j]] as right half.
			leftPair := []int32{hVa, hVb}
			slices.Sort(leftPair)
			compID := pB.heavyComp[hVa]
			_ = pB.computeCompSharedFP(compID, leftPair)
			for k := 0; len(pB.compSharedFPCache) < v3MaxHeavyLenCacheEntries; k++ {
				pB.compSharedFPCache[fmt.Sprintf("pad_%06d", k)] = V3FieldSetFingerprint{}
			}
			pB.atomFPAdds = 0
			for idx, pr := range pairIdx {
				members := []int32{leftPair[0], leftPair[1], hSmalls[pr[0]], hSmalls[pr[1]]}
				got := pB.computeCompSharedFP(compID, members)
				// Verify exact FP against direct bitset OR of the 4 members.
				pB.orCompMembers(compID, members, pB.compScratchBits)
				want := pB.sumCompDirectFP(compID, pB.compScratchBits)
				// Subtract the verification scan from atomFPAdds so only computeCompSharedFP work is measured.
				pB.atomFPAdds -= pB.sumCompBits(compID, pB.compScratchBits)
				if got != want {
					t.Errorf("Case B tuple %d FP mismatch", idx)
				}
			}
			if pB.atomFPAdds > 100 {
				t.Errorf("Case B atomFPAdds = %d, want <= 100 (one-half-cached Tier 1 must run even when compSharedFPCache is full)", pB.atomFPAdds)
			}
		})
	})
}

func TestBuildTenantV3ObligationsSnapshot_OverlapCapFallbackAndRetainedCapAccounting(t *testing.T) {
	t.Run("13 heavy sets creating >4096 atoms reuse mask cache (!concHasHeavy) and wildOverlapFPCache (concHasHeavy)", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			concHasHeavy    bool
			coverLimit      int  // how many of the 20,000 light fields are covered by the 13 heavy sets
			zeroMasked      bool // 13 heavy sets stay on auxiliary roles; test roles hold disjoint H_disjoint
			withLightConcOv bool
		}{
			{name: "no_conc_heavy_minority_masked_and_light_override", concHasHeavy: false, coverLimit: 8192, withLightConcOv: true},
			{name: "no_conc_heavy_majority_masked", concHasHeavy: false, coverLimit: 18000},
			{name: "no_conc_heavy_zero_masked", concHasHeavy: false, coverLimit: 8192, zeroMasked: true},
			{name: "no_conc_heavy_full_mask", concHasHeavy: false, coverLimit: 20000},
			{name: "with_conc_heavy_reuses_wildOverlapFPCache_alternating", concHasHeavy: true, coverLimit: 8192},
		} {
			t.Run(tc.name, func(t *testing.T) {
				const (
					nRoles      = 250
					nHeavy      = 13  // 2^13 = 8,192 > v3MaxOverlapEntries (4,096)
					nLightSets  = 160 // 160 * 125 = 20,000 light fields; even with 2 multiSetRefs/role: 500*125 = 62,500 < 65,536 -> stays light
					lightPerSet = 125
				)
				roles := make([]string, nRoles)
				for i := range nRoles {
					roles[i] = fmt.Sprintf("OC_%03d", i)
				}
				rolesJSON, _ := json.Marshal(roles)
				evenRoles := make([]string, 0, nRoles/2)
				oddRoles := make([]string, 0, nRoles/2)
				for i, rn := range roles {
					if i%2 == 0 {
						evenRoles = append(evenRoles, rn)
					} else {
						oddRoles = append(oddRoles, rn)
					}
				}
				evenRolesJSON, _ := json.Marshal(evenRoles)
				oddRolesJSON, _ := json.Marshal(oddRoles)

				heavyFields := make([][]string, nHeavy)
				totalLight := nLightSets * lightPerSet
				for idx := range tc.coverLimit {
					mask := (idx % 8191) + 1 // non-zero 13-bit mask
					f := fmt.Sprintf("lf_%05d", idx)
					for h := range nHeavy {
						if (mask>>uint(h))&1 != 0 {
							heavyFields[h] = append(heavyFields[h], f)
						}
					}
				}
				var disjointH []string
				if tc.zeroMasked {
					disjointH = make([]string, 263) // 250 * 263 = 65,750 >= 65,536 -> heavy
					for i := range 263 {
						disjointH[i] = fmt.Sprintf("dh_%04d", i)
					}
				}
				var sb strings.Builder
				sb.Grow(4 << 20)
				sb.WriteByte('[')
				first := true
				addRaw := func(raw string) {
					if !first {
						sb.WriteByte(',')
					}
					first = false
					sb.WriteString(raw)
				}
				if tc.concHasHeavy {
					extraH := make([]string, 263)
					for i := range 263 {
						extraH[i] = fmt.Sprintf("exh_%04d", i)
					}
					exJSON, _ := json.Marshal(extraH)
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"Order","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, rolesJSON, exJSON))
				} else if tc.withLightConcOv {
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"Order","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["conc_light_only","lf_00001"]}`, rolesJSON))
				} else {
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"Order","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`, rolesJSON))
				}
				if tc.zeroMasked {
					// 20 auxiliary roles promote all 13 heavy sets (20 * 4,096 = 81,920 >= 65,536)
					// so the 20,000-field light union still overflows v3MaxOverlapEntries, while
					// the 250 test roles only carry disjointH on wildcard (maskedCount == 0).
					auxRoles := make([]string, 20)
					for i := range 20 {
						auxRoles[i] = fmt.Sprintf("AUX_%02d", i)
					}
					auxJSON, _ := json.Marshal(auxRoles)
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["aux_seed"]}`, auxJSON))
					for h := range nHeavy {
						hJSON, _ := json.Marshal(heavyFields[h])
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"AuxH_%02d","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, h, auxJSON, hJSON))
					}
					dhJSON, _ := json.Marshal(disjointH)
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, rolesJSON, dhJSON))
				} else {
					for h := range nHeavy {
						hJSON, _ := json.Marshal(heavyFields[h])
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, rolesJSON, hJSON))
					}
				}
				for s := range nLightSets {
					fs := make([]string, lightPerSet)
					for k := range lightPerSet {
						fs[k] = fmt.Sprintf("lf_%05d", s*lightPerSet+k)
					}
					fJSON, _ := json.Marshal(fs)
					if tc.concHasHeavy {
						// Alternate two distinct oversized interned light unions (L_even = sets 0..158,
						// L_odd = sets 1..159) in role order so MRU misses and wildOverlapFPCache hits.
						switch s {
						case 0:
							addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, evenRolesJSON, fJSON))
						case nLightSets - 1:
							addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, oddRolesJSON, fJSON))
						default:
							addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, rolesJSON, fJSON))
						}
					} else {
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, rolesJSON, fJSON))
					}
				}
				for r := range nRoles {
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":[%q],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["ocp_%03d","lf_00000"]}`, roles[r], r))
				}
				sb.WriteByte(']')
				raw := []byte(sb.String())
				sb.Reset()

				rec := newSnapshotFPRecorder()
				snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
				if err != nil {
					t.Fatalf("build: %v", err)
				}
				wantHeavy := nHeavy
				if tc.zeroMasked || tc.concHasHeavy {
					wantHeavy = nHeavy + 1
				}
				if len(plan.heavySetIDs) != wantHeavy {
					t.Fatalf("len(plan.heavySetIDs) = %d, want %d (light sets must not promote to heavy)", len(plan.heavySetIDs), wantHeavy)
				}
				if plan.numAtomSlots <= v3MaxOverlapEntries {
					t.Fatalf("plan.numAtomSlots = %d, want > %d", plan.numAtomSlots, v3MaxOverlapEntries)
				}
				if tc.concHasHeavy && plan.wildOverlapFPCacheHits < nRoles-2 {
					t.Errorf("wildOverlapFPCacheHits = %d, want >= %d (alternating oversized unions must hit map cache, not MRU)", plan.wildOverlapFPCacheHits, nRoles-2)
				}
				// Without mask cache / wildOverlapFPCache, 250 roles x 20k fields > 4M computes.
				if plan.fieldFPComputes > 100000 {
					t.Errorf("fieldFPComputes = %d, want <= 100000 (must not rescan 20k fields per role when atoms > 4096)", plan.fieldFPComputes)
				}
				baseAll := make([]string, totalLight)
				for i := range totalLight {
					baseAll[i] = fmt.Sprintf("lf_%05d", i)
				}
				roleIdxByName := make(map[string]int, len(snap.Roles))
				for i := range snap.Roles {
					roleIdxByName[snap.Roles[i].Role] = i
				}
				for _, idx := range []int{0, 1, 2, nRoles - 1} {
					rn := roles[idx]
					r := &snap.Roles[roleIdxByName[rn]]
					var wantWild []string
					if tc.concHasHeavy {
						if idx%2 == 0 {
							// Even roles hold sets 0..158 plus heavyFields (which cover lf_00000..lf_08191) and private singleton.
							wantWild = append(slices.Clone(baseAll[:(nLightSets-1)*lightPerSet]), fmt.Sprintf("ocp_%03d", idx))
						} else {
							// Odd roles hold sets 1..159 plus heavyFields (covering lf_00000..lf_08191 -> includes set 0 too!) and private singleton.
							wantWild = append(slices.Clone(baseAll), fmt.Sprintf("ocp_%03d", idx))
						}
					} else {
						wantWild = append(slices.Clone(baseAll), fmt.Sprintf("ocp_%03d", idx))
						if tc.zeroMasked {
							wantWild = append(wantWild, disjointH...)
						}
					}
					wantWildFP := bruteForceFieldSetFP(wantWild)
					if got := rec.wildRead[rn]; got != wantWildFP {
						t.Errorf("role %s WildRead FP mismatch: got Count=%d, want Count=%d", rn, got.Count, wantWildFP.Count)
					}
					rdr := NewV3FieldPolicyReader(snap, false, r.WildRead.CachedID, r.WildRead.SourceIDs, nil)
					if n, err := io.Copy(io.Discard, &rdr); err != nil || n != r.WildRead.JSONLen || n != wantWildFP.JSONLen() {
						t.Errorf("role %s streamed WildRead = (%d, %v), snap=%d want=%d", rn, n, err, r.WildRead.JSONLen, wantWildFP.JSONLen())
					}
					if tc.withLightConcOv {
						wantOrderFP := bruteForceFieldSetFP(append(slices.Clone(wantWild), "conc_light_only"))
						if got := rec.ovRead[rn+"\x00Order"]; got != wantOrderFP {
							t.Errorf("role %s Order ReadFP mismatch (st.wildTotalFP must be set on fast path)", rn)
						}
					}
					if tc.concHasHeavy {
						extraH := make([]string, 263)
						for i := range 263 {
							extraH[i] = fmt.Sprintf("exh_%04d", i)
						}
						wantOrderFP := bruteForceFieldSetFP(append(slices.Clone(wantWild), extraH...))
						if got := rec.ovRead[rn+"\x00Order"]; got != wantOrderFP {
							t.Errorf("role %s Order ReadFP mismatch under concHasHeavy", rn)
						}
					}
				}
			})
		}
	})

	t.Run("sub-cap 12 heavy sets (4095 atoms <= 4096) with 128 light sets and low-reuse additions reuse wildMaskFPCache", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			withLightConcOv bool
			pairShared      bool
			additionFields  int // fields per low-reuse addition (2 or 150)
		}{
			{name: "concrete_full_access_alternating_cores", withLightConcOv: false, pairShared: false, additionFields: 2},
			{name: "concrete_light_override_alternating_cores", withLightConcOv: true, pairShared: false, additionFields: 2},
			{name: "pair_shared_2_field_additions_alternating_cores", withLightConcOv: false, pairShared: true, additionFields: 2},
			{name: "pair_shared_150_field_additions_alternating_cores", withLightConcOv: false, pairShared: true, additionFields: 150},
		} {
			t.Run(tc.name, func(t *testing.T) {
				const (
					nRoles      = 1000
					nHeavy      = 12 // 2^12 - 1 = 4,095 distinct patterns <= v3MaxOverlapEntries (4,096)
					nLightSets  = 128
					lightPerSet = 32 // 128 * 32 = 4,096; 1,000 * 32 = 32,000 < 65,536 -> stays light
				)
				roles := make([]string, nRoles)
				evenRoles := make([]string, 0, nRoles/2)
				oddRoles := make([]string, 0, nRoles/2)
				for i := range nRoles {
					roles[i] = fmt.Sprintf("SC_%04d", i)
					if i%2 == 0 {
						evenRoles = append(evenRoles, roles[i])
					} else {
						oddRoles = append(oddRoles, roles[i])
					}
				}
				rolesJSON, _ := json.Marshal(roles)
				evenRolesJSON, _ := json.Marshal(evenRoles)
				oddRolesJSON, _ := json.Marshal(oddRoles)

				heavyFields := make([][]string, nHeavy)
				for m := 1; m < (1 << nHeavy); m++ {
					f := fmt.Sprintf("sf_%04d", m)
					for h := range nHeavy {
						if (m>>uint(h))&1 != 0 {
							heavyFields[h] = append(heavyFields[h], f)
						}
					}
				}
				var sb strings.Builder
				sb.Grow(6 << 20)
				sb.WriteByte('[')
				first := true
				addRaw := func(raw string) {
					if !first {
						sb.WriteByte(',')
					}
					first = false
					sb.WriteString(raw)
				}
				if tc.withLightConcOv {
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"Order","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["sc_conc_extra","sf_0001"]}`, rolesJSON))
				} else {
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"Order","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"FULL_ACCESS"}`, rolesJSON))
				}
				for h := range nHeavy {
					hJSON, _ := json.Marshal(heavyFields[h])
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, rolesJSON, hJSON))
				}
				for s := range nLightSets {
					fs := make([]string, 0, lightPerSet)
					for k := range lightPerSet {
						idx := s*lightPerSet + k
						if idx == 0 {
							fs = append(fs, "sf_disjoint_0")
						} else {
							fs = append(fs, fmt.Sprintf("sf_%04d", idx))
						}
					}
					fJSON, _ := json.Marshal(fs)
					// Alternate two shared cores (L_even = sets 0..126, L_odd = sets 1..127) in role order
					// so MRU misses and dedicated wildMaskFPCache map lookups are exercised.
					switch s {
					case 0:
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, evenRolesJSON, fJSON))
					case nLightSets - 1:
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, oddRolesJSON, fJSON))
					default:
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, rolesJSON, fJSON))
					}
				}
				makeAddFields := func(groupIdx int) []string {
					fs := make([]string, 0, tc.additionFields)
					fs = append(fs, "sf_0001")
					for k := 1; k < tc.additionFields; k++ {
						fs = append(fs, fmt.Sprintf("scp_%04d_%03d", groupIdx, k))
					}
					return fs
				}
				if tc.pairShared {
					for g := 0; g < nRoles; g += 2 {
						aJSON, _ := json.Marshal(makeAddFields(g / 2))
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":[%q,%q],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, roles[g], roles[g+1], aJSON))
					}
				} else {
					for r := range nRoles {
						aJSON, _ := json.Marshal(makeAddFields(r))
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":[%q],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, roles[r], aJSON))
					}
				}
				sb.WriteByte(']')
				raw := []byte(sb.String())
				sb.Reset()

				rec := newSnapshotFPRecorder()
				snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
				if err != nil {
					t.Fatalf("build: %v", err)
				}
				if len(plan.heavySetIDs) != nHeavy {
					t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nHeavy)
				}
				if plan.numAtomSlots > v3MaxOverlapEntries {
					t.Fatalf("plan.numAtomSlots = %d, want <= %d (sub-cap internedOverlap must be present)", plan.numAtomSlots, v3MaxOverlapEntries)
				}
				// Alternating L_even and L_odd forces MRU misses and exercises wildMaskFPCache map hits.
				if plan.wildMaskFPCacheHits < nRoles-2 {
					t.Errorf("wildMaskFPCacheHits = %d, want >= %d", plan.wildMaskFPCacheHits, nRoles-2)
				}
				// Two alternating cores (~4,063 atoms each) visit ~8,126 entries once; remaining 998 roles hit cache.
				if plan.wildOverlapEntryVisits < 7800 || plan.wildOverlapEntryVisits > 9000 {
					t.Errorf("wildOverlapEntryVisits = %d, want in [7800, 9000]", plan.wildOverlapEntryVisits)
				}
				baseAll := make([]string, 0, 1<<nHeavy)
				for m := 1; m < (1 << nHeavy); m++ {
					baseAll = append(baseAll, fmt.Sprintf("sf_%04d", m))
				}
				for _, idx := range []int{0, 1, 2, nRoles - 1} {
					r := &snap.Roles[idx]
					wantWild := slices.Clone(baseAll)
					if idx%2 == 0 {
						wantWild = append(wantWild, "sf_disjoint_0")
					}
					groupIdx := idx
					if tc.pairShared {
						groupIdx = idx / 2
					}
					wantWild = append(wantWild, makeAddFields(groupIdx)...)
					wantWildFP := bruteForceFieldSetFP(wantWild)
					if got := rec.wildRead[r.Role]; got != wantWildFP {
						t.Errorf("role %s WildRead FP mismatch: got Count=%d, want Count=%d", r.Role, got.Count, wantWildFP.Count)
					}
					rdr := NewV3FieldPolicyReader(snap, false, r.WildRead.CachedID, r.WildRead.SourceIDs, nil)
					if n, err := io.Copy(io.Discard, &rdr); err != nil || n != r.WildRead.JSONLen || n != wantWildFP.JSONLen() {
						t.Errorf("role %s streamed WildRead = (%d, %v), snap=%d want=%d", r.Role, n, err, r.WildRead.JSONLen, wantWildFP.JSONLen())
					}
					if tc.withLightConcOv {
						wantOrderFP := bruteForceFieldSetFP(append(slices.Clone(wantWild), "sc_conc_extra"))
						if got := rec.ovRead[r.Role+"\x00Order"]; got != wantOrderFP {
							t.Errorf("role %s Order ReadFP mismatch", r.Role)
						}
					}
				}
			})
		}
	})

	t.Run("conc_heavy_disjoint_and_shared_reuse_immutable_overlap_without_per_role_map_copies", func(t *testing.T) {
		for _, sharedConcHeavy := range []bool{false, true} {
			name := "disjoint_conc_heavy"
			if sharedConcHeavy {
				name = "shared_conc_heavy"
			}
			t.Run(name, func(t *testing.T) {
				const (
					nRoles      = 950 // 33 * 2 * 950 = 62,700 < 65,536 -> all 128 light sets stay light
					nHeavy      = 12  // 4,095 atoms <= v3MaxOverlapEntries
					nLightSets  = 128
					lightPerSet = 32
				)
				roles := make([]string, nRoles)
				evenRoles := make([]string, 0, nRoles/2)
				oddRoles := make([]string, 0, nRoles/2)
				for i := range nRoles {
					roles[i] = fmt.Sprintf("CH_%04d", i)
					if i%2 == 0 {
						evenRoles = append(evenRoles, roles[i])
					} else {
						oddRoles = append(oddRoles, roles[i])
					}
				}
				rolesJSON, _ := json.Marshal(roles)
				evenRolesJSON, _ := json.Marshal(evenRoles)
				oddRolesJSON, _ := json.Marshal(oddRoles)

				heavyFields := make([][]string, nHeavy)
				for m := 1; m < (1 << nHeavy); m++ {
					f := fmt.Sprintf("ch_%04d", m)
					for h := range nHeavy {
						if (m>>uint(h))&1 != 0 {
							heavyFields[h] = append(heavyFields[h], f)
						}
					}
				}
				// Concrete heavy set on Order (70 fields * 950 roles = 66,500 >= 65,536 -> heavy).
				// Include "ch_conc_u_core" (also placed in interned wildLight core -> exercises ov.unique
				// lookupOwnerFP subtraction) and "ch_conc_u_tail" (also placed in peeled tail -> exercises
				// tail uniqueOverlapFP subtraction). In sharedConcHeavy mode, also share "ch_0001" with
				// wild heavy set 0 so len(concSharedHeavy) > 0 and wildConcAtomCache is exercised.
				concHeavyFields := make([]string, 0, 72)
				concHeavyFields = append(concHeavyFields, "ch_conc_u_core", "ch_conc_u_tail")
				if sharedConcHeavy {
					concHeavyFields = append(concHeavyFields, "ch_0001")
				}
				for i := range 68 {
					concHeavyFields = append(concHeavyFields, fmt.Sprintf("chc_%02d", i))
				}
				concHeavyJSON, _ := json.Marshal(concHeavyFields)

				var sb strings.Builder
				sb.Grow(4 << 20)
				sb.WriteByte('[')
				first := true
				addRaw := func(raw string) {
					if !first {
						sb.WriteByte(',')
					}
					first = false
					sb.WriteString(raw)
				}
				addRaw(fmt.Sprintf(`{"component":"c","resourceType":"Order","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, rolesJSON, concHeavyJSON))
				for h := range nHeavy {
					hJSON, _ := json.Marshal(heavyFields[h])
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, rolesJSON, hJSON))
				}
				for s := range nLightSets {
					fs := make([]string, 0, lightPerSet)
					for k := range lightPerSet {
						idx := s*lightPerSet + k
						if idx == 0 {
							fs = append(fs, "ch_conc_u_core")
						} else {
							fs = append(fs, fmt.Sprintf("ch_%04d", idx))
						}
					}
					// Also include ch_conc_u_core in set 1 so both L_even and L_odd exercise ov.unique subtraction.
					if s == 1 {
						fs = append(fs, "ch_conc_u_core")
					}
					fJSON, _ := json.Marshal(fs)
					switch s {
					case 0:
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, evenRolesJSON, fJSON))
					case nLightSets - 1:
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, oddRolesJSON, fJSON))
					default:
						addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":%s,"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":%s}`, rolesJSON, fJSON))
					}
				}
				for r := range nRoles {
					addRaw(fmt.Sprintf(`{"component":"c","resourceType":"all","roles":[%q],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["chp_%04d","ch_conc_u_tail","ch_0001"]}`, roles[r], r))
				}
				sb.WriteByte(']')
				raw := []byte(sb.String())
				sb.Reset()

				rec := newSnapshotFPRecorder()
				snap, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, v3MaxUnionBitsCacheBytes, nil, rec)
				if err != nil {
					t.Fatalf("build: %v", err)
				}
				if len(plan.heavySetIDs) != nHeavy+1 {
					t.Fatalf("len(plan.heavySetIDs) = %d, want %d", len(plan.heavySetIDs), nHeavy+1)
				}
				if plan.wildOverlapMaskCacheHits < nRoles-2 {
					t.Errorf("wildOverlapMaskCacheHits = %d, want >= %d", plan.wildOverlapMaskCacheHits, nRoles-2)
				}
				if sharedConcHeavy && plan.wildConcAtomCacheHits < nRoles-2 {
					t.Errorf("wildConcAtomCacheHits = %d, want >= %d", plan.wildConcAtomCacheHits, nRoles-2)
				}
				// Before immutable overlap reuse, 1,000 roles x 4,095 atoms > 4,095,000 visits.
				// With immutable overlap + caching: 2 alternating cores (~8,128) + 1,000 tail visits (~9,128)
				// for disjoint, plus 2 cached concrete-atom scans (~17,256) for shared.
				maxVisits := int64(10500)
				if sharedConcHeavy {
					maxVisits = 20000
				}
				if plan.wildOverlapEntryVisits < 8000 || plan.wildOverlapEntryVisits > maxVisits {
					t.Errorf("wildOverlapEntryVisits = %d, want in [8000, %d]", plan.wildOverlapEntryVisits, maxVisits)
				}
				if plan.fieldFPComputes > 20000 {
					t.Errorf("fieldFPComputes = %d, want <= 20000", plan.fieldFPComputes)
				}
				baseAll := make([]string, 0, (1<<nHeavy)+1)
				baseAll = append(baseAll, "ch_conc_u_core")
				for m := 1; m < (1 << nHeavy); m++ {
					baseAll = append(baseAll, fmt.Sprintf("ch_%04d", m))
				}
				for _, idx := range []int{0, 1, 2, nRoles - 1} {
					r := &snap.Roles[idx]
					wantWild := append(slices.Clone(baseAll), fmt.Sprintf("chp_%04d", idx), "ch_conc_u_tail")
					wantWildFP := bruteForceFieldSetFP(wantWild)
					if got := rec.wildRead[r.Role]; got != wantWildFP {
						t.Errorf("role %s WildRead FP mismatch: got Count=%d, want Count=%d", r.Role, got.Count, wantWildFP.Count)
					}
					wantOrderFP := bruteForceFieldSetFP(append(slices.Clone(wantWild), concHeavyFields...))
					if got := rec.ovRead[r.Role+"\x00Order"]; got != wantOrderFP {
						t.Errorf("role %s Order ReadFP mismatch: got Count=%d, want Count=%d", r.Role, got.Count, wantOrderFP.Count)
					}
					ov := r.Overrides[0]
					rdr := NewV3FieldPolicyReader(snap, false, -1, r.WildRead.SourceIDs, ov.ConcReadSourceIDs)
					if n, err := io.Copy(io.Discard, &rdr); err != nil || n != ov.ReadJSONLen || n != wantOrderFP.JSONLen() {
						t.Errorf("role %s streamed Order = (%d, %v), snap=%d want=%d", r.Role, n, err, ov.ReadJSONLen, wantOrderFP.JSONLen())
					}
				}
			})
		}
	})

	t.Run("overallocated 32-set and 40-set overlapping light unions compact backing arrays within unionCacheCap", func(t *testing.T) {
		const (
			nLightSets    = 120
			nCommon       = 99
			nRoles32      = 40 // 32-set combinations -> collapsedLightCache
			nRoles40      = 40 // 40-set combinations (> v3ProllyMaxChunk) -> prollyNodes + collapsedLightCache
			unionCacheCap = 64 << 10
		)
		// Seed 3,500+ interned fields (via 2-role shared sets + 1 overlapping heavy set) so
		// mergeProllyItems's initial capacity can be 3,200..4,000 while deduplicated len is ~131..139.
		baseRoles := make([]string, 260)
		for i := range 260 {
			baseRoles[i] = fmt.Sprintf("CA_B_%03d", i)
		}
		heavyFields := make([]string, 260)
		for i := range 260 {
			if i < nCommon {
				heavyFields[i] = fmt.Sprintf("cm_%03d", i)
			} else {
				heavyFields[i] = fmt.Sprintf("ch_%03d", i)
			}
		}
		var obs []any
		obs = append(obs,
			map[string]any{"component": "c", "resourceType": "all", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"seed"}},
			map[string]any{"component": "c", "resourceType": "HeavyRT", "roles": baseRoles, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavyFields},
		)
		// Extra 3,500 interned fields shared by 2 filler roles so len(p.fieldTable) >= 3,500.
		fillerFields := make([]string, 3500)
		for i := range fillerFields {
			fillerFields[i] = fmt.Sprintf("pad_%04d", i)
		}
		obs = append(obs,
			map[string]any{"component": "c", "resourceType": "all", "roles": []string{"PAD_A", "PAD_B"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": []string{"pseed"}},
			map[string]any{"component": "c", "resourceType": "PadRT", "roles": []string{"PAD_A", "PAD_B"}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": fillerFields},
		)

		lightSets := make([][]string, nLightSets)
		for s := range nLightSets {
			fs := make([]string, nCommon+1)
			for k := range nCommon {
				fs[k] = fmt.Sprintf("cm_%03d", k)
			}
			fs[nCommon] = fmt.Sprintf("lp_%03d", s)
			lightSets[s] = fs
		}
		for r := range nRoles32 {
			rn := fmt.Sprintf("C32_%03d", r)
			obs = append(obs, map[string]any{"component": "c", "resourceType": "all", "roles": []string{rn}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavyFields})
			for k := range 32 {
				s := (r + k) % nLightSets
				obs = append(obs, map[string]any{"component": "c", "resourceType": "all", "roles": []string{rn}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": lightSets[s]})
			}
		}
		for r := range nRoles40 {
			rn := fmt.Sprintf("C40_%03d", r)
			obs = append(obs, map[string]any{"component": "c", "resourceType": "all", "roles": []string{rn}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": heavyFields})
			for k := range 40 {
				s := (r*2 + k) % nLightSets
				obs = append(obs, map[string]any{"component": "c", "resourceType": "all", "roles": []string{rn}, "fieldPolicyOperation": "READ", "fieldPolicyType": "WHITELIST", "fields": lightSets[s]})
			}
		}

		raw, _ := json.Marshal(obs)
		_, plan, err := buildTenantV3ObligationsSnapshotWithStats("t1", [][]byte{raw}, false, 0, unionCacheCap, nil, nil)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(plan.prollyNodes) == 0 {
			t.Fatalf("expected prollyNodes > 0 for 40-set combinations")
		}
		var retainedCapBytes int64
		checkUnion := func(where string, u collapsedLightUnion) {
			t.Helper()
			retainedCapBytes += int64(cap(u.fieldIDs)) * 4
			if maxCap := len(u.fieldIDs) + len(u.fieldIDs)/4; cap(u.fieldIDs) > maxCap {
				t.Errorf("%s cached fieldIDs cap=%d exceeds len+len/4=%d (len=%d)", where, cap(u.fieldIDs), maxCap, len(u.fieldIDs))
			}
			if u.overlap != nil && u.overlap != emptyLightFPOverlap {
				if cap(u.overlap.unique) != len(u.overlap.unique) {
					t.Errorf("%s overlap.unique cap=%d != len=%d", where, cap(u.overlap.unique), len(u.overlap.unique))
				}
				if cap(u.overlap.atoms) != len(u.overlap.atoms) {
					t.Errorf("%s overlap.atoms cap=%d != len=%d", where, cap(u.overlap.atoms), len(u.overlap.atoms))
				}
			}
		}
		for _, u := range plan.collapsedLightCache {
			checkUnion("collapsedLightCache", u)
		}
		for _, u := range plan.prollyNodes {
			checkUnion("prollyNodes", u)
		}
		if retainedCapBytes > unionCacheCap {
			t.Errorf("retained backing-array cap bytes = %d, exceeds unionCacheCap %d", retainedCapBytes, unionCacheCap)
		}
	})
}

type failAfterNWriter struct {
	limit   int
	written int
	err     error
}

func (f *failAfterNWriter) Write(p []byte) (int, error) {
	if f.written+len(p) > f.limit {
		return 0, f.err
	}
	f.written += len(p)
	return len(p), nil
}

func TestBuildTenantV3ObligationsSnapshotWithHashWriter_PropagatesWriteError(t *testing.T) {
	doc := []byte(`[
		{"component":"c","resourceType":"Order","roles":["R1"],"fieldPolicyOperation":"READ","fieldPolicyType":"WHITELIST","fields":["f1","f2"]}
	]`)
	sentinel := errors.New("simulated hash writer failure")
	fw := &failAfterNWriter{limit: 32, err: sentinel}
	snap, err := BuildTenantV3ObligationsSnapshotWithHashWriter("t1", [][]byte{doc}, false, 24<<20, fw)
	if !errors.Is(err, sentinel) {
		t.Fatalf("BuildTenantV3ObligationsSnapshotWithHashWriter(failing writer) = (%v, %v), want sentinel error %v", snap, err, sentinel)
	}
	if snap != nil {
		t.Errorf("expected nil snapshot on hash writer error, got non-nil")
	}
	if okSnap, okErr := BuildTenantV3ObligationsSnapshotWithHashWriter("t1", [][]byte{doc}, false, 24<<20, nil); okErr != nil || okSnap == nil {
		t.Errorf("nil hashW = (%v, %v), want (non-nil, nil)", okSnap, okErr)
	}
}
