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
	"crypto/sha512"
	"encoding/binary"
	"io"
	"math"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"authz-agent/internal/legacyvalue"
)

// V3ObligationItemWrapperBytes is the byte length of the constant JSON framing
// around resourceType, read, write, tenantId, and role in [V3RoleObligation]:
// {"resourceType":,"read":,"write":,"tenantId":,"role":}
const V3ObligationItemWrapperBytes int64 = 54

// v3FPSizeBytes is the approximate memory footprint of one
// [V3FieldSetFingerprint] value, used when charging bounded internal caches.
const v3FPSizeBytes int64 = 144

// Package-level constant field-policy encodings kept outside any cache budget.
var (
	emptyFieldPolicyJSON      = []byte(`{"whitelist":{"fullAccess":false,"fields":[]}}`)
	fullAccessFieldPolicyJSON = []byte(`{"whitelist":{"fullAccess":true,"fields":[]}}`)
	fieldPolicyPrefix         = []byte(`{"whitelist":{"fullAccess":false,"fields":[`)
	fieldPolicySuffix         = []byte(`]}}`)

	ctrlJSONEsc        [32][]byte
	lineSepJSONEsc     []byte
	paraSepJSONEsc     []byte
	invalidUTF8JSONEsc []byte
)

func init() {
	encodedInner := func(s string) []byte {
		raw, err := encode(s)
		if err != nil {
			panic(err)
		}
		return raw[1 : len(raw)-1]
	}
	for b := range 0x20 {
		ctrlJSONEsc[b] = encodedInner(string([]byte{byte(b)}))
	}
	lineSepJSONEsc = encodedInner("\u2028")
	paraSepJSONEsc = encodedInner("\u2029")
	invalidUTF8JSONEsc = encodedInner(string([]byte{0xff}))
}

// V3FieldSetFingerprint is an order-independent additive 1024-bit multiset
// fingerprint of a deduplicated set of field names together with its element
// count and total JSON slot length. Two field sets with identical members
// always produce equal fingerprints regardless of how their contributing
// obligations were partitioned.
type V3FieldSetFingerprint struct {
	Sum     [16]uint64
	Count   int64
	SlotLen int64
}

// Add adds b into a in place modulo 2^1024 on Sum and by exact addition on
// Count and SlotLen.
func (a *V3FieldSetFingerprint) Add(b V3FieldSetFingerprint) {
	var carry uint64
	for i := 15; i >= 0; i-- {
		a.Sum[i], carry = bits.Add64(a.Sum[i], b.Sum[i], carry)
	}
	a.Count += b.Count
	a.SlotLen += b.SlotLen
}

// Sub subtracts b from a in place modulo 2^1024 on Sum and by exact
// subtraction on Count and SlotLen.
func (a *V3FieldSetFingerprint) Sub(b V3FieldSetFingerprint) {
	var borrow uint64
	for i := 15; i >= 0; i-- {
		a.Sum[i], borrow = bits.Sub64(a.Sum[i], b.Sum[i], borrow)
	}
	a.Count -= b.Count
	a.SlotLen -= b.SlotLen
}

// SubMul subtracts mult copies of b from a in place modulo 2^1024 on Sum and
// by exact subtraction on Count and SlotLen.
func (a *V3FieldSetFingerprint) SubMul(b V3FieldSetFingerprint, mult int64) {
	if mult == 1 {
		a.Sub(b)
		return
	}
	for range mult {
		a.Sub(b)
	}
}

// HexSum returns the 256-character lowercase hexadecimal encoding of Sum.
func (a V3FieldSetFingerprint) HexSum() string {
	var buf [256]byte
	const hexDigits = "0123456789abcdef"
	for i, limb := range a.Sum {
		base := i * 16
		for shift := 60; shift >= 0; shift -= 4 {
			buf[base+(60-shift)/4] = hexDigits[(limb>>uint(shift))&0xf]
		}
	}
	return string(buf[:])
}

// JSONLen returns the exact byte length of the encoded whitelist [V3FieldPolicy]
// represented by a.
func (a V3FieldSetFingerprint) JSONLen() int64 {
	return int64(len(emptyFieldPolicyJSON)) + slotToFieldsBytes(a.SlotLen)
}

var (
	v3FPPrefix0 = []byte("v1:obl:field:0:")
	v3FPPrefix1 = []byte("v1:obl:field:1:")
)

func v3FieldFPWithSlot(field string, slot int64) V3FieldSetFingerprint {
	var d0, d1 [sha512.Size]byte
	// Stack fast path avoids 2 heap-allocated sha512.digest structs per field
	// (~480 B/field) for field names up to 256-len(v3FPPrefix0) (241 bytes).
	if len(field) <= 256-len(v3FPPrefix0) {
		var buf [256]byte
		n := copy(buf[:], v3FPPrefix0)
		n += copy(buf[n:], field)
		d0 = sha512.Sum512(buf[:n])
		copy(buf[:len(v3FPPrefix1)], v3FPPrefix1)
		d1 = sha512.Sum512(buf[:n])
	} else {
		h0 := sha512.New()
		_, _ = h0.Write(v3FPPrefix0)
		_, _ = io.WriteString(h0, field)
		h0.Sum(d0[:0])

		h1 := sha512.New()
		_, _ = h1.Write(v3FPPrefix1)
		_, _ = io.WriteString(h1, field)
		h1.Sum(d1[:0])
	}

	var fp V3FieldSetFingerprint
	for i := range 8 {
		fp.Sum[i] = binary.BigEndian.Uint64(d0[i*8 : (i+1)*8])
		fp.Sum[i+8] = binary.BigEndian.Uint64(d1[i*8 : (i+1)*8])
	}
	fp.Count = 1
	fp.SlotLen = slot
	return fp
}

// V3OpPolicyRef describes one role's merged wildcard policy for a single
// operation (READ or WRITE). SourceIDs uses non-negative IDs for
// [TenantV3ObligationsSnapshot.FieldSets] and negative IDs (-1-idx) for
// [TenantV3ObligationsSnapshot.CollapsedSlices]. SourceIDs remains populated
// whenever FullAccess is false and the field set is non-empty, even when
// CachedID >= 0, so concrete overrides can stream the union with concrete
// sources without re-decoding cached JSON.
type V3OpPolicyRef struct {
	FullAccess bool
	CachedID   int32
	SourceIDs  []int32
	JSONLen    int64
}

// V3ConcreteOverride stores one role's effective obligation override on a
// single concrete resource type (indexed by RTRank into
// [TenantV3ObligationsSnapshot.ConcreteRTs]). ConcReadSourceIDs and
// ConcWriteSourceIDs hold only the concrete source IDs added on this resource
// type, never copies of the role's wildcard sources.
type V3ConcreteOverride struct {
	RTRank             int32
	ReadFull           bool
	WriteFull          bool
	ConcReadSourceIDs  []int32
	ConcWriteSourceIDs []int32
	ReadJSONLen        int64
	WriteJSONLen       int64
}

// V3RTOverrideRef locates one [V3ConcreteOverride] inside
// [TenantV3ObligationsSnapshot.Roles].
type V3RTOverrideRef struct {
	RoleIdx     int32
	OverrideIdx int32
}

// V3RoleObligationSummary holds one role's merged wildcard obligations and
// sorted concrete overrides within a [TenantV3ObligationsSnapshot].
type V3RoleObligationSummary struct {
	Role      string
	RoleJSON  []byte
	HasWild   bool
	WildRead  V3OpPolicyRef
	WildWrite V3OpPolicyRef
	Overrides []V3ConcreteOverride
}

const (
	// v3FieldFPCacheSize is the power-of-two slot count for the fixed-size
	// direct-mapped per-field fingerprint cache (~622 KiB), bounding fingerprint
	// scratch memory independently of total interned field count.
	v3FieldFPCacheSize = 4096

	// v3KeepHeavyRawLimit is the maximum count of heavy interned sets kept raw
	// alongside light sets in collapseSourceIDs so large shared heavy sets are
	// never re-merged with varying small light additions.
	v3KeepHeavyRawLimit = 4
)

type fieldFPCacheEntry struct {
	fid int32
	fp  V3FieldSetFingerprint
}

// TenantV3ObligationsSnapshot is a compact, immutable distribution snapshot of
// one tenant's obligations supporting O(tenants) unfiltered and
// O(requested + matched_overrides) filtered length computation and streaming
// JSON export. Canonical collection hashing streams during
// [BuildTenantV3ObligationsSnapshotWithHashWriter] rather than from retained
// per-role fingerprints on this struct.
type TenantV3ObligationsSnapshot struct {
	Tenant     string
	TenantJSON []byte

	ConcreteRTs          []string
	ConcreteRTJSON       [][]byte
	SumConcreteRTJSONLen int64
	ConcreteRankByFolded map[string]int32
	AllInsertPos         int

	FieldSets       [][]string
	CollapsedSlices [][]string
	CachedPolicies  [][]byte

	WildRoleCount         int64
	WildRoleIdxs          []int32
	SumWildFixedItemBytes int64
	UnfilteredItemBytes   int64
	UnfilteredItemCount   int64
	OverridesByRTRank     [][]V3RTOverrideRef

	Roles []V3RoleObligationSummary
}

// snapshotFPRecorder optionally captures per-role/override fingerprints during
// model unit tests without retaining 144-byte fingerprints on production snapshots.
type snapshotFPRecorder struct {
	wildRead  map[string]V3FieldSetFingerprint
	wildWrite map[string]V3FieldSetFingerprint
	ovRead    map[string]V3FieldSetFingerprint
	ovWrite   map[string]V3FieldSetFingerprint
}

func newSnapshotFPRecorder() *snapshotFPRecorder {
	return &snapshotFPRecorder{
		wildRead:  make(map[string]V3FieldSetFingerprint),
		wildWrite: make(map[string]V3FieldSetFingerprint),
		ovRead:    make(map[string]V3FieldSetFingerprint),
		ovWrite:   make(map[string]V3FieldSetFingerprint),
	}
}

// BuildTenantV3ObligationsSnapshot compiles domainDocs for tenant into an
// immutable [TenantV3ObligationsSnapshot]. When tolerant is true, malformed
// documents and elements are skipped; when false, any decode or validation
// error is returned. policyCacheCapBytes bounds the combined byte size of
// CachedPolicies and CollapsedSlices (payloads and lookup keys); 0 disables
// both caches while keeping package-level empty and full-access constants
// active.
func BuildTenantV3ObligationsSnapshot(
	tenant string,
	domainDocs [][]byte,
	tolerant bool,
	policyCacheCapBytes int64,
) (*TenantV3ObligationsSnapshot, error) {
	return BuildTenantV3ObligationsSnapshotWithHashWriter(tenant, domainDocs, tolerant, policyCacheCapBytes, nil)
}

// BuildTenantV3ObligationsSnapshotWithHashWriter compiles domainDocs for tenant
// into an immutable [TenantV3ObligationsSnapshot] and, when hashW is non-nil
// and the tenant has at least one role, streams the tenant's canonical framed
// hash representation directly into hashW so hash-only fingerprints are never
// retained in memory past snapshot construction. Any write error returned by
// hashW is returned to the caller.
func BuildTenantV3ObligationsSnapshotWithHashWriter(
	tenant string,
	domainDocs [][]byte,
	tolerant bool,
	policyCacheCapBytes int64,
	hashW io.Writer,
) (*TenantV3ObligationsSnapshot, error) {
	snap, _, err := buildTenantV3ObligationsSnapshotWithStats(tenant, domainDocs, tolerant, policyCacheCapBytes, v3MaxUnionBitsCacheBytes, hashW, nil)
	return snap, err
}

func buildTenantV3ObligationsSnapshotWithStats(
	tenant string,
	domainDocs [][]byte,
	tolerant bool,
	policyCacheCapBytes int64,
	unionCacheCap int64,
	hashW io.Writer,
	rec *snapshotFPRecorder,
) (*TenantV3ObligationsSnapshot, *v3ObligationsPlan, error) {
	p, _, err := buildV3ObligationsPlanWithOptions(tenant, domainDocs, tolerant, nil, 0, unionCacheCap, true)
	if err != nil {
		return nil, nil, err
	}
	if p == nil || len(p.events) == 0 {
		tenantJSON, err := encode(tenant)
		if err != nil {
			return nil, nil, err
		}
		return &TenantV3ObligationsSnapshot{
			Tenant:     tenant,
			TenantJSON: tenantJSON,
		}, p, nil
	}
	p.initFingerprints()
	snap, err := p.buildSnapshot(tenant, policyCacheCapBytes, hashW, rec)
	if err != nil {
		return nil, nil, err
	}
	return snap, p, nil
}

func (p *v3ObligationsPlan) initFingerprints() {
	p.computeFP = true
	if len(p.fieldTable) > 0 {
		p.fieldFPCache = make([]fieldFPCacheEntry, v3FieldFPCacheSize)
		for i := range p.fieldFPCache {
			p.fieldFPCache[i].fid = -1
		}
	}
	p.setFP = make([]V3FieldSetFingerprint, len(p.fieldSets))
	p.setFPReady = make([]bool, len(p.fieldSets))
	p.heavyFPCache = make(map[string]V3FieldSetFingerprint)
	p.compSharedFPCache = make(map[string]V3FieldSetFingerprint)
	p.wildOnlyFPCache = make(map[string]V3FieldSetFingerprint)

	numHeavy := len(p.heavySetIDs)
	if numHeavy == 0 {
		return
	}
	p.setOverlapFP = make([]*lightFPOverlap, len(p.fieldSets))
	p.setOverlapFPReady = make([]bool, len(p.fieldSets))
	p.wildOverlapFPCache = make(map[string]*lightFPOverlap)
	p.wildMaskFPCache = make(map[string]V3FieldSetFingerprint)
	p.wildOverlapMaskCache = make(map[string]wildOverlapMaskEntry)
	p.wildConcAtomCache = make(map[string]V3FieldSetFingerprint)
	p.compMaskFPCache = make(map[string]V3FieldSetFingerprint)
	p.compHalfSeen = make(map[uint64]struct{})
	p.heavyUniqueFP = make([]V3FieldSetFingerprint, numHeavy)
	p.heavySharedFP = make([]V3FieldSetFingerprint, numHeavy)
	p.heavySharedAtomCount = make([]int64, numHeavy)
	if p.numAtomSlots > 0 {
		p.atomFP = make([]V3FieldSetFingerprint, p.numAtomSlots)
	}
	for fid := range p.fieldTable {
		owner := p.heavyFieldOwner[fid]
		if owner == math.MinInt32 {
			continue
		}
		fp := p.fieldFPForID(int32(fid))
		if owner >= 0 {
			p.heavyUniqueFP[owner].Add(fp)
		} else {
			p.atomFP[-1-owner].Add(fp)
		}
	}
	if p.words > 0 {
		p.wordAtomFP = make([]V3FieldSetFingerprint, p.words)
		for wi := range p.words {
			base := wi << 6
			var ws V3FieldSetFingerprint
			for b := range 64 {
				ws.Add(p.atomFP[base+b])
			}
			p.wordAtomFP[wi] = ws
		}
		p.compSplitLeftBits = make([]uint64, p.words)
		p.compSplitRightBits = make([]uint64, p.words)
	}
	if p.numComps > 0 {
		p.compAllAtomFP = make([]V3FieldSetFingerprint, p.numComps)
		p.compAtomCount = make([]int64, p.numComps)
		for c := range p.numComps {
			var compFP V3FieldSetFingerprint
			var compCnt int64
			for _, run := range p.compUniformRuns[c] {
				for wi := run.wordStart; wi < run.wordEnd; wi++ {
					mask := ^uint64(0)
					if wi == run.wordEnd-1 {
						mask = run.lastWordMask
					}
					compCnt += int64(bits.OnesCount64(mask))
					if mask == ^uint64(0) {
						compFP.Add(p.wordAtomFP[wi])
					} else {
						for m := mask; m != 0; m &= m - 1 {
							compFP.Add(p.atomFP[(wi<<6)+bits.TrailingZeros64(m)])
						}
					}
				}
			}
			if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
				for wi := ws; wi < we; wi++ {
					mask := ^uint64(0)
					if wi == ws {
						mask &= p.compFirstWordMask[c]
					}
					if wi == we-1 {
						mask &= p.compLastWordMask[c]
					}
					compCnt += int64(bits.OnesCount64(mask))
					if mask == ^uint64(0) {
						compFP.Add(p.wordAtomFP[wi])
					} else {
						for m := mask; m != 0; m &= m - 1 {
							compFP.Add(p.atomFP[(wi<<6)+bits.TrailingZeros64(m)])
						}
					}
				}
			}
			p.compAllAtomFP[c] = compFP
			p.compAtomCount[c] = compCnt
		}
	}
	for h := range numHeavy {
		if p.heavyComp[h] < 0 {
			continue
		}
		bs := p.heavyBitset[h]
		var sum V3FieldSetFingerprint
		var cnt int64
		for wi, w := range bs {
			cnt += int64(bits.OnesCount64(w))
			for w != 0 {
				tz := bits.TrailingZeros64(w)
				sum.Add(p.atomFP[(wi<<6)+tz])
				w &= w - 1
			}
		}
		p.heavySharedFP[h] = sum
		p.heavySharedAtomCount[h] = cnt
	}
}

func (p *v3ObligationsPlan) fieldFPForID(fid int32) V3FieldSetFingerprint {
	slot := uint32(fid) & (v3FieldFPCacheSize - 1)
	if entry := &p.fieldFPCache[slot]; entry.fid == fid {
		return entry.fp
	}
	p.fieldFPComputes++
	fp := v3FieldFPWithSlot(p.fieldTable[fid], p.fieldSlotLen[fid])
	p.fieldFPCache[slot] = fieldFPCacheEntry{fid: fid, fp: fp}
	return fp
}

func (p *v3ObligationsPlan) fieldSetFP(sid int32) V3FieldSetFingerprint {
	if p.setFPReady[sid] {
		return p.setFP[sid]
	}
	fs := &p.fieldSets[sid]
	var fp V3FieldSetFingerprint
	if len(fs.fieldIDs) > 0 {
		for _, fid := range fs.fieldIDs {
			fp.Add(p.fieldFPForID(fid))
		}
	} else {
		for _, f := range fs.fields {
			fp.Add(v3FieldFPWithSlot(f, jsonEncodedLen(f)+1))
		}
	}
	p.setFP[sid] = fp
	p.setFPReady[sid] = true
	return fp
}

func (p *v3ObligationsPlan) cacheHeavyFP(key string, fp V3FieldSetFingerprint) {
	if len(p.heavyFPCache) >= v3MaxHeavyLenCacheEntries ||
		p.heavyFPKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	p.heavyFPCache[key] = fp
	p.heavyFPKeyBytes += int64(len(key))
}

func (p *v3ObligationsPlan) cacheCompSharedFP(key string, fp V3FieldSetFingerprint) {
	if len(p.compSharedFPCache) >= v3MaxHeavyLenCacheEntries ||
		p.compSharedFPKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	p.compSharedFPCache[key] = fp
	p.compSharedFPKeyBytes += int64(len(key))
}

func (p *v3ObligationsPlan) cacheWildOnlyFP(key string, fp V3FieldSetFingerprint) {
	if len(p.wildOnlyFPCache) >= v3MaxHeavyLenCacheEntries ||
		p.wildOnlyFPKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	p.wildOnlyFPCache[key] = fp
	p.wildOnlyFPKeyBytes += int64(len(key))
}

func (p *v3ObligationsPlan) cacheWildMaskFP(key string, fp V3FieldSetFingerprint) {
	if len(p.wildMaskFPCache) >= v3MaxHeavyLenCacheEntries ||
		p.wildMaskFPKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	p.wildMaskFPCache[key] = fp
	p.wildMaskFPKeyBytes += int64(len(key))
}

func (p *v3ObligationsPlan) cacheWildOverlapMask(key string, e wildOverlapMaskEntry) {
	if len(p.wildOverlapMaskCache) >= v3MaxHeavyLenCacheEntries ||
		p.wildOverlapMaskKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	p.wildOverlapMaskCache[key] = e
	p.wildOverlapMaskKeyBytes += int64(len(key))
}

func (p *v3ObligationsPlan) cacheWildConcAtom(key string, fp V3FieldSetFingerprint) {
	if len(p.wildConcAtomCache) >= v3MaxHeavyLenCacheEntries ||
		p.wildConcAtomKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	p.wildConcAtomCache[key] = fp
	p.wildConcAtomKeyBytes += int64(len(key))
}

func encodePairKey(tag byte, a, b string) string {
	buf := make([]byte, 5+len(a)+len(b))
	buf[0] = tag
	binary.LittleEndian.PutUint32(buf[1:5], uint32(len(a)))
	copy(buf[5:], a)
	copy(buf[5+len(a):], b)
	return string(buf)
}

func fnv64aString(s string) uint64 {
	var h uint64 = 14695981039346656037
	for i := range len(s) {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

func lookupOwnerFP(entries []ownerFP, id int32) (V3FieldSetFingerprint, bool) {
	lo, hi := 0, len(entries)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if entries[mid].id < id {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < len(entries) && entries[lo].id == id {
		return entries[lo].fp, true
	}
	return V3FieldSetFingerprint{}, false
}

func (p *v3ObligationsPlan) encodeCompMaskKey(c int32, bitsBuf []uint64) []byte {
	buf := binary.LittleEndian.AppendUint32(p.compMaskKeyBuf[:0], uint32(c))
	for _, run := range p.compUniformRuns[c] {
		for wi := run.wordStart; wi < run.wordEnd; wi++ {
			w := bitsBuf[wi]
			if wi == run.wordEnd-1 {
				w &= run.lastWordMask
			}
			buf = binary.LittleEndian.AppendUint64(buf, w)
		}
	}
	if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
		for wi := ws; wi < we; wi++ {
			w := bitsBuf[wi]
			if wi == ws {
				w &= p.compFirstWordMask[c]
			}
			if wi == we-1 {
				w &= p.compLastWordMask[c]
			}
			buf = binary.LittleEndian.AppendUint64(buf, w)
		}
	}
	p.compMaskKeyBuf = buf
	return buf
}

func (p *v3ObligationsPlan) lookupCompMaskFP(c int32, bitsBuf []uint64) (V3FieldSetFingerprint, bool) {
	if len(p.compMaskFPCache) == 0 {
		return V3FieldSetFingerprint{}, false
	}
	keyBuf := p.encodeCompMaskKey(c, bitsBuf)
	fp, ok := p.compMaskFPCache[string(keyBuf)]
	return fp, ok
}

func (p *v3ObligationsPlan) storeCompMaskFP(c int32, bitsBuf []uint64, fp V3FieldSetFingerprint) {
	keyBuf := p.encodeCompMaskKey(c, bitsBuf)
	if _, exists := p.compMaskFPCache[string(keyBuf)]; exists {
		return
	}
	maskCap := p.maxUnionBitsCacheBytes
	if maskCap <= 0 {
		maskCap = v3MaxUnionBitsCacheBytes
	}
	entryBytes := int64(len(keyBuf)) + 144
	if len(p.compMaskFPCache) >= v3MaxHeavyLenCacheEntries || p.compMaskFPBytes+entryBytes > maskCap {
		return
	}
	p.compMaskFPCache[string(keyBuf)] = fp
	p.compMaskFPBytes += entryBytes
}

func (p *v3ObligationsPlan) sumAtomWordRangeFP(bitsBuf []uint64, ws, we int, firstMask, lastMask uint64) V3FieldSetFingerprint {
	var sum V3FieldSetFingerprint
	for wi := ws; wi < we; wi++ {
		mask := ^uint64(0)
		if wi == ws {
			mask &= firstMask
		}
		if wi == we-1 {
			mask &= lastMask
		}
		w := bitsBuf[wi] & mask
		if w == 0 {
			continue
		}
		if mask == ^uint64(0) {
			if w == ^uint64(0) {
				sum.Add(p.wordAtomFP[wi])
				p.atomFPAdds++
				continue
			}
			if bits.OnesCount64(w) > 32 {
				sum.Add(p.wordAtomFP[wi])
				p.atomFPAdds++
				for inv := ^w; inv != 0; inv &= inv - 1 {
					sum.Sub(p.atomFP[(wi<<6)+bits.TrailingZeros64(inv)])
					p.atomFPAdds++
				}
				continue
			}
		}
		for w != 0 {
			tz := bits.TrailingZeros64(w)
			sum.Add(p.atomFP[(wi<<6)+tz])
			p.atomFPAdds++
			w &= w - 1
		}
	}
	return sum
}

func (p *v3ObligationsPlan) sumCompBits(c int32, bitsBuf []uint64) int64 {
	var ones int64
	for _, run := range p.compUniformRuns[c] {
		for wi := run.wordStart; wi < run.wordEnd; wi++ {
			w := bitsBuf[wi]
			if wi == run.wordEnd-1 {
				w &= run.lastWordMask
			}
			ones += int64(bits.OnesCount64(w))
		}
	}
	if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
		for wi := ws; wi < we; wi++ {
			w := bitsBuf[wi]
			if wi == ws {
				w &= p.compFirstWordMask[c]
			}
			if wi == we-1 {
				w &= p.compLastWordMask[c]
			}
			ones += int64(bits.OnesCount64(w))
		}
	}
	return ones
}

func (p *v3ObligationsPlan) sumCompDirectFP(c int32, bitsBuf []uint64) V3FieldSetFingerprint {
	var sum V3FieldSetFingerprint
	for _, run := range p.compUniformRuns[c] {
		sum.Add(p.sumAtomWordRangeFP(bitsBuf, run.wordStart, run.wordEnd, ^uint64(0), run.lastWordMask))
	}
	if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
		sum.Add(p.sumAtomWordRangeFP(bitsBuf, ws, we, p.compFirstWordMask[c], p.compLastWordMask[c]))
	}
	return sum
}

func (p *v3ObligationsPlan) sumCompRangeComplementFP(c int32, bitsBuf []uint64) V3FieldSetFingerprint {
	sum := p.compAllAtomFP[c]
	for _, run := range p.compUniformRuns[c] {
		for wi := run.wordStart; wi < run.wordEnd; wi++ {
			mask := ^uint64(0)
			if wi == run.wordEnd-1 {
				mask = run.lastWordMask
			}
			for inv := (^bitsBuf[wi]) & mask; inv != 0; inv &= inv - 1 {
				sum.Sub(p.atomFP[(wi<<6)+bits.TrailingZeros64(inv)])
				p.atomFPAdds++
			}
		}
	}
	if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
		for wi := ws; wi < we; wi++ {
			mask := ^uint64(0)
			if wi == ws {
				mask &= p.compFirstWordMask[c]
			}
			if wi == we-1 {
				mask &= p.compLastWordMask[c]
			}
			for inv := (^bitsBuf[wi]) & mask; inv != 0; inv &= inv - 1 {
				sum.Sub(p.atomFP[(wi<<6)+bits.TrailingZeros64(inv)])
				p.atomFPAdds++
			}
		}
	}
	return sum
}

func (p *v3ObligationsPlan) orCompMembers(c int32, members []int32, dest []uint64) {
	for _, run := range p.compUniformRuns[c] {
		clear(dest[run.wordStart:run.wordEnd])
		for _, h := range members {
			src := p.heavyBitset[h]
			for w := run.wordStart; w < run.wordEnd; w++ {
				dest[w] |= src[w]
			}
		}
	}
	if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
		clear(dest[ws:we])
		for _, h := range members {
			src := p.heavyBitset[h]
			for w := ws; w < we; w++ {
				dest[w] |= src[w]
			}
		}
	}
}

func (p *v3ObligationsPlan) sumCompDiffFP(c int32, bitsBuf, baseBits []uint64) V3FieldSetFingerprint {
	var sum V3FieldSetFingerprint
	for _, run := range p.compUniformRuns[c] {
		for wi := run.wordStart; wi < run.wordEnd; wi++ {
			mask := ^uint64(0)
			if wi == run.wordEnd-1 {
				mask = run.lastWordMask
			}
			for w := (bitsBuf[wi] &^ baseBits[wi]) & mask; w != 0; w &= w - 1 {
				sum.Add(p.atomFP[(wi<<6)+bits.TrailingZeros64(w)])
				p.atomFPAdds++
			}
		}
	}
	if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
		for wi := ws; wi < we; wi++ {
			mask := ^uint64(0)
			if wi == ws {
				mask &= p.compFirstWordMask[c]
			}
			if wi == we-1 {
				mask &= p.compLastWordMask[c]
			}
			for w := (bitsBuf[wi] &^ baseBits[wi]) & mask; w != 0; w &= w - 1 {
				sum.Add(p.atomFP[(wi<<6)+bits.TrailingZeros64(w)])
				p.atomFPAdds++
			}
		}
	}
	return sum
}

func (p *v3ObligationsPlan) sumCompSplitCounts(c int32, a, b []uint64) (aOnes, bOnes, interOnes int64) {
	for _, run := range p.compUniformRuns[c] {
		for wi := run.wordStart; wi < run.wordEnd; wi++ {
			wa, wb := a[wi], b[wi]
			if wi == run.wordEnd-1 {
				wa &= run.lastWordMask
				wb &= run.lastWordMask
			}
			aOnes += int64(bits.OnesCount64(wa))
			bOnes += int64(bits.OnesCount64(wb))
			interOnes += int64(bits.OnesCount64(wa & wb))
		}
	}
	if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
		for wi := ws; wi < we; wi++ {
			mask := ^uint64(0)
			if wi == ws {
				mask &= p.compFirstWordMask[c]
			}
			if wi == we-1 {
				mask &= p.compLastWordMask[c]
			}
			wa, wb := a[wi]&mask, b[wi]&mask
			aOnes += int64(bits.OnesCount64(wa))
			bOnes += int64(bits.OnesCount64(wb))
			interOnes += int64(bits.OnesCount64(wa & wb))
		}
	}
	return aOnes, bOnes, interOnes
}

func (p *v3ObligationsPlan) computeCompSharedFP(c int32, members []int32) V3FieldSetFingerprint {
	return p.computeCompSharedFPDepth(c, members, 0)
}

func (p *v3ObligationsPlan) computeCompSharedFPDepth(c int32, members []int32, depth int) V3FieldSetFingerprint {
	if len(members) == 0 {
		return V3FieldSetFingerprint{}
	}
	if len(members) == 1 {
		return p.heavySharedFP[members[0]]
	}
	compKey := encodeInt32Key(members)
	if cached, ok := p.compSharedFPCache[compKey]; ok {
		return cached
	}
	p.orCompMembers(c, members, p.compScratchBits)
	ones := p.sumCompBits(c, p.compScratchBits)
	zeros := p.compAtomCount[c] - ones
	if ones == 0 {
		var zero V3FieldSetFingerprint
		p.cacheCompSharedFP(compKey, zero)
		return zero
	}
	if zeros == 0 {
		all := p.compAllAtomFP[c]
		p.cacheCompSharedFP(compKey, all)
		return all
	}
	bestM := members[0]
	bestMCnt := p.heavySharedAtomCount[bestM]
	for _, m := range members[1:] {
		if cnt := p.heavySharedAtomCount[m]; cnt > bestMCnt {
			bestM = m
			bestMCnt = cnt
		}
	}
	delta := ones - bestMCnt
	if delta == 0 {
		fp := p.heavySharedFP[bestM]
		p.cacheCompSharedFP(compKey, fp)
		return fp
	}
	if fp, ok := p.lookupCompMaskFP(c, p.compScratchBits); ok {
		p.compMaskFPCacheHits++
		p.cacheCompSharedFP(compKey, fp)
		return fp
	}
	bestDirect := min(ones, zeros, delta)
	if len(members) >= 4 && bestDirect > p.compAtomCount[c]/8 {
		mid := len(members) / 2
		left := members[:mid]
		right := members[mid:]
		leftKey := encodeInt32Key(left)
		rightKey := encodeInt32Key(right)
		fpLeft, leftCached := p.compSharedFPCache[leftKey]
		fpRight, rightCached := p.compSharedFPCache[rightKey]

		// Keep p.compScratchBits intact as the union bitset while inspecting
		// both halves so declining the split incurs zero union reconstruction.
		p.orCompMembers(c, left, p.compSplitLeftBits)
		p.orCompMembers(c, right, p.compSplitRightBits)
		leftOnes, rightOnes, interOnes := p.sumCompSplitCounts(c, p.compSplitLeftBits, p.compSplitRightBits)

		var leftEst, rightEst int64
		if !leftCached {
			leftMaxCnt := p.heavySharedAtomCount[left[0]]
			for _, m := range left[1:] {
				if cnt := p.heavySharedAtomCount[m]; cnt > leftMaxCnt {
					leftMaxCnt = cnt
				}
			}
			leftEst = min(leftOnes, p.compAtomCount[c]-leftOnes, leftOnes-leftMaxCnt)
		}
		if !rightCached {
			rightMaxCnt := p.heavySharedAtomCount[right[0]]
			for _, m := range right[1:] {
				if cnt := p.heavySharedAtomCount[m]; cnt > rightMaxCnt {
					rightMaxCnt = cnt
				}
			}
			rightEst = min(rightOnes, p.compAtomCount[c]-rightOnes, rightOnes-rightMaxCnt)
		}

		// Tier 1: immediately profitable on this call alone (both cached, one-half
		// cached past cache capacity, or strictly cheaper uncached half deltas).
		canUseImmediateSplit := leftEst+rightEst+interOnes < bestDirect &&
			((leftCached && rightCached) || depth < v3MaxCompSplitDepth)

		// Tier 2: when combined uncached cost >= bestDirect, recurse only when at
		// least one *uncached* half already has reuse evidence in compHalfSeen.
		canRecurseSplit := false
		if !canUseImmediateSplit &&
			depth < v3MaxCompSplitDepth &&
			interOnes <= bestDirect/2 &&
			leftEst < bestDirect &&
			rightEst < bestDirect &&
			len(p.compSharedFPCache) < v3MaxHeavyLenCacheEntries &&
			p.compSharedFPKeyBytes < v3MaxHeavyLenCacheKeyBytes {
			var leftHash, rightHash uint64
			leftSeen, rightSeen := false, false
			if !leftCached {
				leftHash = fnv64aString(leftKey)
				_, leftSeen = p.compHalfSeen[leftHash]
			}
			if !rightCached {
				rightHash = fnv64aString(rightKey)
				_, rightSeen = p.compHalfSeen[rightHash]
			}
			if leftSeen || rightSeen {
				canRecurseSplit = true
			} else {
				if !leftCached && len(p.compHalfSeen) < v3MaxHeavyLenCacheEntries {
					p.compHalfSeen[leftHash] = struct{}{}
				}
				if !rightCached && len(p.compHalfSeen) < v3MaxHeavyLenCacheEntries {
					p.compHalfSeen[rightHash] = struct{}{}
				}
			}
		}

		if canUseImmediateSplit || canRecurseSplit {
			recursed := false
			if !leftCached {
				fpLeft = p.computeCompSharedFPDepth(c, left, depth+1)
				recursed = true
			}
			if !rightCached {
				fpRight = p.computeCompSharedFPDepth(c, right, depth+1)
				recursed = true
			}
			if recursed {
				p.orCompMembers(c, left, p.compSplitLeftBits)
				p.orCompMembers(c, right, p.compSplitRightBits)
			}
			for _, run := range p.compUniformRuns[c] {
				for w := run.wordStart; w < run.wordEnd; w++ {
					p.compScratchBits[w] = p.compSplitLeftBits[w] & p.compSplitRightBits[w]
				}
			}
			if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
				for w := ws; w < we; w++ {
					p.compScratchBits[w] = p.compSplitLeftBits[w] & p.compSplitRightBits[w]
				}
			}
			interFP := p.sumCompDirectFP(c, p.compScratchBits)
			sum := fpLeft
			sum.Add(fpRight)
			sum.Sub(interFP)
			for _, run := range p.compUniformRuns[c] {
				for w := run.wordStart; w < run.wordEnd; w++ {
					p.compScratchBits[w] = p.compSplitLeftBits[w] | p.compSplitRightBits[w]
				}
			}
			if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
				for w := ws; w < we; w++ {
					p.compScratchBits[w] = p.compSplitLeftBits[w] | p.compSplitRightBits[w]
				}
			}
			p.storeCompMaskFP(c, p.compScratchBits, sum)
			p.cacheCompSharedFP(compKey, sum)
			return sum
		}
	}
	var sum V3FieldSetFingerprint
	switch {
	case delta <= zeros && delta <= ones:
		sum = p.heavySharedFP[bestM]
		sum.Add(p.sumCompDiffFP(c, p.compScratchBits, p.heavyBitset[bestM]))
	case zeros < ones:
		sum = p.sumCompRangeComplementFP(c, p.compScratchBits)
	default:
		sum = p.sumCompDirectFP(c, p.compScratchBits)
	}
	p.storeCompMaskFP(c, p.compScratchBits, sum)
	p.cacheCompSharedFP(compKey, sum)
	return sum
}

func (p *v3ObligationsPlan) computeCompSharedFPFromBase(c int32, baseBits []uint64, extra []int32) V3FieldSetFingerprint {
	for _, run := range p.compUniformRuns[c] {
		if len(baseBits) > 0 {
			copy(p.compScratchBits[run.wordStart:run.wordEnd], baseBits[run.wordStart:run.wordEnd])
		} else {
			clear(p.compScratchBits[run.wordStart:run.wordEnd])
		}
		for _, h := range extra {
			src := p.heavyBitset[h]
			for w := run.wordStart; w < run.wordEnd; w++ {
				p.compScratchBits[w] |= src[w]
			}
		}
	}
	if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
		if len(baseBits) > 0 {
			copy(p.compScratchBits[ws:we], baseBits[ws:we])
		} else {
			clear(p.compScratchBits[ws:we])
		}
		for _, h := range extra {
			src := p.heavyBitset[h]
			for w := ws; w < we; w++ {
				p.compScratchBits[w] |= src[w]
			}
		}
	}
	ones := p.sumCompBits(c, p.compScratchBits)
	zeros := p.compAtomCount[c] - ones
	if ones == 0 {
		return V3FieldSetFingerprint{}
	}
	if zeros == 0 {
		return p.compAllAtomFP[c]
	}
	if fp, ok := p.lookupCompMaskFP(c, p.compScratchBits); ok {
		p.compMaskFPCacheHits++
		return fp
	}
	var sum V3FieldSetFingerprint
	if zeros < ones {
		sum = p.sumCompRangeComplementFP(c, p.compScratchBits)
	} else {
		sum = p.sumCompDirectFP(c, p.compScratchBits)
	}
	p.storeCompMaskFP(c, p.compScratchBits, sum)
	return sum
}

func (p *v3ObligationsPlan) computeHeavyFP(heavyIDs []int32) V3FieldSetFingerprint {
	var total V3FieldSetFingerprint
	for _, h := range heavyIDs {
		total.Add(p.heavyUniqueFP[h])
	}
	if p.numComps == 0 {
		return total
	}
	p.compActive = p.compActive[:0]
	for i := len(heavyIDs) - 1; i >= 0; i-- {
		h := heavyIDs[i]
		c := p.heavyComp[h]
		if c < 0 {
			continue
		}
		if p.compGroupHead[c] == -1 {
			p.compActive = append(p.compActive, c)
		}
		p.compGroupNext[h] = p.compGroupHead[c]
		p.compGroupHead[c] = h
	}
	for _, c := range p.compActive {
		p.compMembersBuf = p.compMembersBuf[:0]
		for h := p.compGroupHead[c]; h != -1; h = p.compGroupNext[h] {
			p.compMembersBuf = append(p.compMembersBuf, h)
		}
		p.compGroupHead[c] = -1
		total.Add(p.computeCompSharedFP(c, p.compMembersBuf))
	}
	return total
}

type wildLightFPState struct {
	fieldIDs        []int32
	fields          []string
	fp              V3FieldSetFingerprint
	internedOverlap *lightFPOverlap
	disjointFP      V3FieldSetFingerprint
	uniqueOverlapFP map[int32]V3FieldSetFingerprint
	touchedUniqueH  []int32
	atomOverlapFP   map[int32]V3FieldSetFingerprint
	touchedAtoms    []int32
	hasDenseShared  bool
	denseSharedBits []uint64
}

func (w *wildLightFPState) empty() bool {
	return len(w.fieldIDs) == 0 && len(w.fields) == 0
}

func (w *wildLightFPState) reset() {
	w.fieldIDs = nil
	w.fields = nil
	w.fp = V3FieldSetFingerprint{}
	w.internedOverlap = nil
	w.disjointFP = V3FieldSetFingerprint{}
	if len(w.uniqueOverlapFP) > 0 {
		clear(w.uniqueOverlapFP)
	}
	w.touchedUniqueH = w.touchedUniqueH[:0]
	if len(w.atomOverlapFP) > 0 {
		clear(w.atomOverlapFP)
	}
	w.touchedAtoms = w.touchedAtoms[:0]
	w.hasDenseShared = false
}

func (w *wildLightFPState) containsFieldID(fid int32, fieldTable []string) bool {
	if len(w.fieldIDs) > 0 {
		if _, ok := slices.BinarySearch(w.fieldIDs, fid); ok {
			return true
		}
	}
	if len(w.fields) > 0 {
		_, ok := slices.BinarySearch(w.fields, fieldTable[fid])
		return ok
	}
	return false
}

func (w *wildLightFPState) containsString(s string, fieldTable []string) bool {
	if len(w.fields) > 0 {
		if _, ok := slices.BinarySearch(w.fields, s); ok {
			return true
		}
	}
	if len(w.fieldIDs) > 0 {
		_, ok := slices.BinarySearchFunc(w.fieldIDs, s, func(fid int32, target string) int {
			return strings.Compare(fieldTable[fid], target)
		})
		return ok
	}
	return false
}

type roleWildFPOpState struct {
	wildFull             bool
	roleOpUsesHvy        bool
	wildHeavy            []int32
	wildSharedHeavy      []int32
	wildLightIDs         []int32
	wildHeavyKey         string
	wildSharedHeavyKey   string
	wildLightKey         string
	wildLightInternedKey string
	wildLightComboTag    string

	wildHeavyFP   V3FieldSetFingerprint
	wildTotalFP   V3FieldSetFingerprint
	wildHeavyBits []uint64
	wildBitsReady bool

	wildLight          wildLightFPState
	wildUnmaskedUnique V3FieldSetFingerprint
	wildUnmaskedShared V3FieldSetFingerprint

	wildScratch        []uint64
	itemScratchBits    []uint64
	itemScratchConcKey string

	excHeavyDeltaCache map[string]V3FieldSetFingerprint
	excHeavyDeltaKeyB  int64
	excLightFPCache    map[string]V3FieldSetFingerprint
	excLightFPKeyB     int64
	wildCompReady      bool
	wildCompMembers    map[int32][]int32
	wildCompFP         map[int32]V3FieldSetFingerprint
}

func resetWildFPOp(st *roleWildFPOpState, wildFull, concHasHeavy bool) {
	st.wildFull = wildFull
	st.roleOpUsesHvy = concHasHeavy
	st.wildHeavy = st.wildHeavy[:0]
	st.wildSharedHeavy = st.wildSharedHeavy[:0]
	st.wildLightIDs = st.wildLightIDs[:0]
	st.wildHeavyKey = ""
	st.wildSharedHeavyKey = ""
	st.wildLightKey = ""
	st.wildLightInternedKey = ""
	st.wildLightComboTag = ""
	st.wildHeavyFP = V3FieldSetFingerprint{}
	st.wildTotalFP = V3FieldSetFingerprint{}
	st.wildHeavyBits = nil
	st.wildBitsReady = false
	st.wildLight.reset()
	st.wildUnmaskedUnique = V3FieldSetFingerprint{}
	st.wildUnmaskedShared = V3FieldSetFingerprint{}
	st.itemScratchConcKey = ""
	if len(st.excHeavyDeltaCache) > 0 {
		clear(st.excHeavyDeltaCache)
	}
	st.excHeavyDeltaKeyB = 0
	if len(st.excLightFPCache) > 0 {
		clear(st.excLightFPCache)
	}
	st.excLightFPKeyB = 0
	if len(st.wildCompFP) > 0 {
		clear(st.wildCompFP)
	}
	if len(st.wildCompMembers) > 0 {
		clear(st.wildCompMembers)
	}
	st.wildCompReady = false
}

func cacheExcLightFP(st *roleWildFPOpState, key string, fp V3FieldSetFingerprint) {
	if len(st.excLightFPCache) >= v3MaxHeavyLenCacheEntries ||
		st.excLightFPKeyB+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	if st.excLightFPCache == nil {
		st.excLightFPCache = make(map[string]V3FieldSetFingerprint)
	}
	st.excLightFPCache[key] = fp
	st.excLightFPKeyB += int64(len(key))
}

func cacheExcHeavyDeltaFP(st *roleWildFPOpState, key string, fp V3FieldSetFingerprint) {
	if len(st.excHeavyDeltaCache) >= v3MaxHeavyLenCacheEntries ||
		st.excHeavyDeltaKeyB+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	if st.excHeavyDeltaCache == nil {
		st.excHeavyDeltaCache = make(map[string]V3FieldSetFingerprint)
	}
	st.excHeavyDeltaCache[key] = fp
	st.excHeavyDeltaKeyB += int64(len(key))
}

func (p *v3ObligationsPlan) ensureWildFPCompMembers(st *roleWildFPOpState) {
	if st.wildCompReady {
		return
	}
	st.wildCompReady = true
	if len(st.wildSharedHeavy) == 0 {
		return
	}
	if st.wildCompMembers == nil {
		st.wildCompMembers = make(map[int32][]int32)
	}
	for _, h := range st.wildSharedHeavy {
		c := p.heavyComp[h]
		st.wildCompMembers[c] = append(st.wildCompMembers[c], h)
	}
}

func (p *v3ObligationsPlan) ensureWildFPHeavyBits(st *roleWildFPOpState) []uint64 {
	if st.wildBitsReady {
		return st.wildHeavyBits
	}
	st.wildBitsReady = true
	if p.words == 0 || len(st.wildSharedHeavy) == 0 {
		st.wildHeavyBits = nil
		return nil
	}
	if st.wildSharedHeavyKey == "" {
		st.wildSharedHeavyKey = encodeInt32Key(st.wildSharedHeavy)
	}
	st.wildHeavyBits = p.resolveWildUnionBits(st.wildSharedHeavyKey, st.wildSharedHeavy, st.wildScratch)
	return st.wildHeavyBits
}

func (p *v3ObligationsPlan) ensureItemFPUnionBits(
	st *roleWildFPOpState,
	concSharedKey, fullSharedKey string,
	concSharedHeavy []int32,
) []uint64 {
	if p.words == 0 {
		return nil
	}
	if len(concSharedHeavy) == 0 {
		return p.ensureWildFPHeavyBits(st)
	}
	if st.itemScratchConcKey == concSharedKey {
		return st.itemScratchBits[:p.words]
	}
	if fullSharedKey != "" {
		if cached, ok := p.unionBitsCache[fullSharedKey]; ok {
			return cached
		}
	}
	if len(st.wildSharedHeavy) == 0 {
		if cached, ok := p.unionBitsCache[concSharedKey]; ok {
			return cached
		}
	}
	out := st.itemScratchBits[:p.words]
	wildBits := p.ensureWildFPHeavyBits(st)
	if len(wildBits) > 0 {
		copy(out, wildBits)
	} else {
		clear(out)
	}
	for _, h := range concSharedHeavy {
		src := p.heavyBitset[h]
		for wi := range p.words {
			out[wi] |= src[wi]
		}
	}
	st.itemScratchConcKey = concSharedKey

	cacheKey := fullSharedKey
	if len(st.wildSharedHeavy) == 0 {
		cacheKey = concSharedKey
	}
	if cacheKey != "" {
		capBytes := p.maxUnionBitsCacheBytes
		if capBytes <= 0 {
			capBytes = v3MaxUnionBitsCacheBytes
		}
		entryBytes := int64(len(cacheKey)) + int64(p.words)*8
		if len(p.unionBitsCache) < v3MaxHeavyLenCacheEntries &&
			p.unionBitsCacheBytes+entryBytes <= capBytes {
			stored := make([]uint64, p.words)
			copy(stored, out)
			p.unionBitsCache[cacheKey] = stored
			p.unionBitsCacheBytes += entryBytes
			return stored
		}
	}
	return out
}

func buildLightFPOverlapFromMaps(
	total V3FieldSetFingerprint,
	uMap, aMap map[int32]V3FieldSetFingerprint,
) *lightFPOverlap {
	nUnique := 0
	for _, fp := range uMap {
		if fp.Count > 0 {
			nUnique++
		}
	}
	nAtoms := 0
	for _, fp := range aMap {
		if fp.Count > 0 {
			nAtoms++
		}
	}
	if nUnique == 0 && nAtoms == 0 {
		return emptyLightFPOverlap
	}
	var unique []ownerFP
	if nUnique > 0 {
		unique = make([]ownerFP, 0, nUnique)
		for id, fp := range uMap {
			if fp.Count > 0 {
				unique = append(unique, ownerFP{id: id, fp: fp})
			}
		}
		slices.SortFunc(unique, func(a, b ownerFP) int {
			if a.id < b.id {
				return -1
			}
			if a.id > b.id {
				return 1
			}
			return 0
		})
	}
	var atoms []ownerFP
	if nAtoms > 0 {
		atoms = make([]ownerFP, 0, nAtoms)
		for id, fp := range aMap {
			if fp.Count > 0 {
				atoms = append(atoms, ownerFP{id: id, fp: fp})
			}
		}
		slices.SortFunc(atoms, func(a, b ownerFP) int {
			if a.id < b.id {
				return -1
			}
			if a.id > b.id {
				return 1
			}
			return 0
		})
	}
	return &lightFPOverlap{
		overlapTotal: total,
		unique:       unique,
		atoms:        atoms,
	}
}

func (p *v3ObligationsPlan) computeFieldIDsOverlapFP(fieldIDs []int32) *lightFPOverlap {
	var total V3FieldSetFingerprint
	var uMap, aMap map[int32]V3FieldSetFingerprint
	for _, fid := range fieldIDs {
		owner := p.heavyFieldOwner[fid]
		if owner == math.MinInt32 {
			continue
		}
		fp := p.fieldFPForID(fid)
		total.Add(fp)
		if owner >= 0 {
			if uMap == nil {
				uMap = make(map[int32]V3FieldSetFingerprint)
			}
			cur := uMap[owner]
			cur.Add(fp)
			uMap[owner] = cur
		} else {
			a := -1 - owner
			if aMap == nil {
				aMap = make(map[int32]V3FieldSetFingerprint)
			}
			cur := aMap[a]
			cur.Add(fp)
			aMap[a] = cur
		}
	}
	return buildLightFPOverlapFromMaps(total, uMap, aMap)
}

func (p *v3ObligationsPlan) fieldSetOverlapFP(sid int32) *lightFPOverlap {
	if len(p.heavySetIDs) == 0 || len(p.fieldSets[sid].fieldIDs) == 0 {
		return nil
	}
	if p.setOverlapFPReady[sid] {
		return p.setOverlapFP[sid]
	}
	p.setOverlapFPReady[sid] = true

	var total V3FieldSetFingerprint
	var uMap, aMap map[int32]V3FieldSetFingerprint
	for _, fid := range p.fieldSets[sid].fieldIDs {
		owner := p.heavyFieldOwner[fid]
		if owner == math.MinInt32 {
			continue
		}
		fp := p.fieldFPForID(fid)
		total.Add(fp)
		if owner >= 0 {
			if uMap == nil {
				uMap = make(map[int32]V3FieldSetFingerprint)
			}
			cur := uMap[owner]
			cur.Add(fp)
			uMap[owner] = cur
		} else {
			a := -1 - owner
			if aMap == nil {
				aMap = make(map[int32]V3FieldSetFingerprint)
			}
			cur := aMap[a]
			cur.Add(fp)
			aMap[a] = cur
		}
		if len(uMap)+len(aMap) > v3MaxOverlapEntries {
			return nil
		}
	}
	ov := buildLightFPOverlapFromMaps(total, uMap, aMap)
	if ov == emptyLightFPOverlap {
		p.setOverlapFP[sid] = emptyLightFPOverlap
		return emptyLightFPOverlap
	}
	overlapCap := p.maxUnionBitsCacheBytes
	if overlapCap <= 0 {
		overlapCap = v3MaxUnionBitsCacheBytes
	}
	ovBytes := ov.memBytes()
	if p.setOverlapFPBytes+ovBytes > overlapCap {
		return nil
	}
	p.setOverlapFPBytes += ovBytes
	p.setOverlapFP[sid] = ov
	return ov
}

func (p *v3ObligationsPlan) mergeLightFPOverlapSumSub(items []prollyItem, dupFIDs []fidMult) *lightFPOverlap {
	nonEmptyCount := 0
	onlyIdx := -1
	for i := range items {
		ov := items[i].union.overlap
		if ov == nil {
			return nil
		}
		if len(ov.unique) > 0 || len(ov.atoms) > 0 {
			nonEmptyCount++
			onlyIdx = i
		}
	}
	if nonEmptyCount == 0 {
		return emptyLightFPOverlap
	}
	if nonEmptyCount == 1 {
		hasHeavyDup := false
		for _, d := range dupFIDs {
			if p.heavyFieldOwner[d.fid] != math.MinInt32 {
				hasHeavyDup = true
				break
			}
		}
		if !hasHeavyDup {
			return items[onlyIdx].union.overlap
		}
	}

	var total V3FieldSetFingerprint
	var uMap, aMap map[int32]V3FieldSetFingerprint
	for i := range items {
		ov := items[i].union.overlap
		if ov == emptyLightFPOverlap {
			continue
		}
		total.Add(ov.overlapTotal)
		for _, e := range ov.unique {
			if uMap == nil {
				uMap = make(map[int32]V3FieldSetFingerprint)
			}
			cur := uMap[e.id]
			cur.Add(e.fp)
			uMap[e.id] = cur
		}
		for _, e := range ov.atoms {
			if aMap == nil {
				aMap = make(map[int32]V3FieldSetFingerprint)
			}
			cur := aMap[e.id]
			cur.Add(e.fp)
			aMap[e.id] = cur
		}
		if len(uMap)+len(aMap) > v3MaxOverlapEntries {
			return nil
		}
	}
	for _, d := range dupFIDs {
		owner := p.heavyFieldOwner[d.fid]
		if owner == math.MinInt32 {
			continue
		}
		fp := p.fieldFPForID(d.fid)
		total.SubMul(fp, d.mult)
		if owner >= 0 {
			cur := uMap[owner]
			cur.SubMul(fp, d.mult)
			uMap[owner] = cur
		} else {
			a := -1 - owner
			cur := aMap[a]
			cur.SubMul(fp, d.mult)
			aMap[a] = cur
		}
	}
	return buildLightFPOverlapFromMaps(total, uMap, aMap)
}

func (p *v3ObligationsPlan) mergeLightFPOverlapBaseAdd(base *lightFPOverlap, notInBaseFIDs []int32) *lightFPOverlap {
	if base == nil {
		return nil
	}
	hasHeavyAdd := false
	for _, fid := range notInBaseFIDs {
		if p.heavyFieldOwner[fid] != math.MinInt32 {
			hasHeavyAdd = true
			break
		}
	}
	if !hasHeavyAdd {
		return base
	}
	total := base.overlapTotal
	var uMap, aMap map[int32]V3FieldSetFingerprint
	if len(base.unique) > 0 {
		uMap = make(map[int32]V3FieldSetFingerprint, len(base.unique))
		for _, e := range base.unique {
			uMap[e.id] = e.fp
		}
	}
	if len(base.atoms) > 0 {
		aMap = make(map[int32]V3FieldSetFingerprint, len(base.atoms))
		for _, e := range base.atoms {
			aMap[e.id] = e.fp
		}
	}
	for _, fid := range notInBaseFIDs {
		owner := p.heavyFieldOwner[fid]
		if owner == math.MinInt32 {
			continue
		}
		fp := p.fieldFPForID(fid)
		total.Add(fp)
		if owner >= 0 {
			if uMap == nil {
				uMap = make(map[int32]V3FieldSetFingerprint)
			}
			cur := uMap[owner]
			cur.Add(fp)
			uMap[owner] = cur
		} else {
			a := -1 - owner
			if aMap == nil {
				aMap = make(map[int32]V3FieldSetFingerprint)
			}
			cur := aMap[a]
			cur.Add(fp)
			aMap[a] = cur
		}
		if len(uMap)+len(aMap) > v3MaxOverlapEntries {
			return nil
		}
	}
	return buildLightFPOverlapFromMaps(total, uMap, aMap)
}

func (p *v3ObligationsPlan) precomputeWildLightFPOverlap(w *wildLightFPState) {
	if p.words > 0 && len(w.denseSharedBits) < p.words {
		w.denseSharedBits = make([]uint64, p.words)
	}
	addShared := func(atomIdx int32, fp V3FieldSetFingerprint) {
		if w.atomOverlapFP == nil {
			w.atomOverlapFP = make(map[int32]V3FieldSetFingerprint)
		}
		cur, exists := w.atomOverlapFP[atomIdx]
		if !exists {
			w.touchedAtoms = append(w.touchedAtoms, atomIdx)
			if !w.hasDenseShared {
				if p.words > 0 && len(w.touchedAtoms) >= p.words {
					clear(w.denseSharedBits[:p.words])
					for _, a := range w.touchedAtoms {
						w.denseSharedBits[a>>6] |= 1 << (uint(a) & 63)
					}
					w.hasDenseShared = true
				}
			} else {
				w.denseSharedBits[atomIdx>>6] |= 1 << (uint(atomIdx) & 63)
			}
		}
		cur.Add(fp)
		w.atomOverlapFP[atomIdx] = cur
	}
	addUnique := func(owner int32, fp V3FieldSetFingerprint) {
		if w.uniqueOverlapFP == nil {
			w.uniqueOverlapFP = make(map[int32]V3FieldSetFingerprint)
		}
		cur, exists := w.uniqueOverlapFP[owner]
		if !exists {
			w.touchedUniqueH = append(w.touchedUniqueH, owner)
		}
		cur.Add(fp)
		w.uniqueOverlapFP[owner] = cur
	}
	classifyHeavyFID := func(fid int32) {
		owner := p.heavyFieldOwner[fid]
		if owner == math.MinInt32 {
			return
		}
		p.wildOverlapEntryVisits++
		fp := p.fieldFPForID(fid)
		w.disjointFP.Sub(fp)
		if owner >= 0 {
			addUnique(owner, fp)
		} else {
			addShared(-1-owner, fp)
		}
	}

	// Start from the already-computed full wildcard light fingerprint so
	// heavy-disjoint fields (owner == math.MinInt32) never need rehashing.
	w.disjointFP = w.fp

	if len(w.fieldIDs) > 0 {
		if w.internedOverlap != nil {
			// Keep immutable w.internedOverlap read-only instead of copying its
			// sorted unique/atoms slices into per-role maps.
			if w.internedOverlap != emptyLightFPOverlap {
				w.disjointFP.Sub(w.internedOverlap.overlapTotal)
			}
		} else {
			for _, fid := range w.fieldIDs {
				classifyHeavyFID(fid)
			}
		}
	}
	if len(w.fields) > 0 && len(p.fieldTable) > 0 {
		if len(w.fields)*8 < len(p.fieldTable) {
			for _, f := range w.fields {
				if fid, ok := slices.BinarySearch(p.fieldTable, f); ok {
					classifyHeavyFID(int32(fid))
				}
			}
		} else {
			ti := 0
			for _, f := range w.fields {
				for ti < len(p.fieldTable) && p.fieldTable[ti] < f {
					ti++
				}
				if ti < len(p.fieldTable) && p.fieldTable[ti] == f {
					classifyHeavyFID(int32(ti))
					ti++
				}
			}
		}
	}
}

func (p *v3ObligationsPlan) unmaskedWildLightSharedFP(
	w *wildLightFPState,
	baseBits []uint64,
	extraHeavy []int32,
) V3FieldSetFingerprint {
	var total V3FieldSetFingerprint
	if !w.hasDenseShared {
		for _, atomIdx := range w.touchedAtoms {
			wordIdx := int(atomIdx >> 6)
			mask := uint64(1) << (uint(atomIdx) & 63)
			if len(baseBits) > wordIdx && baseBits[wordIdx]&mask != 0 {
				continue
			}
			inExtra := false
			for _, h := range extraHeavy {
				if p.heavyBitset[h][wordIdx]&mask != 0 {
					inExtra = true
					break
				}
			}
			if !inExtra {
				total.Add(w.atomOverlapFP[atomIdx])
			}
		}
		return total
	}
	for wi := range p.words {
		rem := w.denseSharedBits[wi]
		if len(baseBits) > wi {
			rem &^= baseBits[wi]
		}
		for rem != 0 {
			tz := bits.TrailingZeros64(rem)
			total.Add(w.atomOverlapFP[int32((wi<<6)+tz)])
			rem &= rem - 1
		}
	}
	return total
}

func (p *v3ObligationsPlan) prepareWildOpFP(
	st *roleWildFPOpState,
	wildSets []int32,
	wildFull bool,
	concHasHeavy bool,
	needBitsForExc bool,
) V3FieldSetFingerprint {
	resetWildFPOp(st, wildFull, concHasHeavy)

	if wildFull || len(wildSets) == 0 {
		return V3FieldSetFingerprint{}
	}

	for _, sid := range wildSets {
		if h := p.heavyIDBySet[sid]; h >= 0 {
			st.wildHeavy = append(st.wildHeavy, h)
		} else {
			st.wildLightIDs = append(st.wildLightIDs, sid)
		}
	}
	slices.Sort(st.wildHeavy)
	for _, h := range st.wildHeavy {
		if p.heavyComp[h] >= 0 {
			st.wildSharedHeavy = append(st.wildSharedHeavy, h)
		}
	}
	st.roleOpUsesHvy = len(st.wildHeavy) > 0 || concHasHeavy

	if len(st.wildHeavy) > 0 {
		st.wildHeavyKey = encodeInt32Key(st.wildHeavy)
	}
	if len(st.wildLightIDs) > 0 {
		st.wildLightKey = encodeInt32Key(st.wildLightIDs)
	}

	if !needBitsForExc {
		if len(st.wildHeavy) > 0 {
			if len(st.wildLightIDs) == 0 {
				if cached, ok := p.heavyFPCache[st.wildHeavyKey]; ok {
					st.wildHeavyFP = cached
					st.wildTotalFP = cached
					return cached
				}
			} else {
				comboKey := "H" + st.wildHeavyKey + "|" + st.wildLightKey
				if cached, ok := p.wildOnlyFPCache[comboKey]; ok {
					st.wildTotalFP = cached
					return cached
				}
			}
		} else if len(st.wildLightIDs) >= 2 {
			if cached, ok := p.wildOnlyFPCache["W"+st.wildLightKey]; ok {
				st.wildTotalFP = cached
				return cached
			}
		}
	}

	if len(st.wildHeavy) > 0 {
		if cached, ok := p.heavyFPCache[st.wildHeavyKey]; ok {
			st.wildHeavyFP = cached
		} else {
			st.wildHeavyFP = p.computeHeavyFP(st.wildHeavy)
			p.cacheHeavyFP(st.wildHeavyKey, st.wildHeavyFP)
		}
	}

	var internedKey string
	var internedFP V3FieldSetFingerprint
	if len(st.wildLightIDs) == 1 {
		sid := st.wildLightIDs[0]
		fs := &p.fieldSets[sid]
		if len(fs.fieldIDs) > 0 {
			st.wildLight.fieldIDs = fs.fieldIDs
			st.wildLight.fields = nil
			if len(p.heavySetIDs) > 0 {
				st.wildLight.internedOverlap = p.fieldSetOverlapFP(sid)
			}
			internedKey = encodeInt32Key(st.wildLightIDs)
		} else {
			st.wildLight.fieldIDs = nil
			st.wildLight.fields = fs.fields
		}
		st.wildLight.fp = p.fieldSetFP(sid)
		if internedKey != "" {
			internedFP = st.wildLight.fp
		}
	} else if len(st.wildLightIDs) >= 2 {
		u, ik, ifp := p.resolveCollapsedLightUnionWithMeta(st.wildLightIDs)
		st.wildLight.fieldIDs = u.fieldIDs
		st.wildLight.fields = u.fields
		st.wildLight.fp = u.fp
		st.wildLight.internedOverlap = u.overlap
		internedKey = ik
		internedFP = ifp
	}
	if needBitsForExc && len(st.wildLightIDs) > 0 {
		st.wildLightComboTag = p.internWildLightComboTag(st.wildLightKey)
	}

	// Fast path when !concHasHeavy and wildHeavy is non-empty: computeOpFP only
	// reads st.wildTotalFP (never uniqueOverlapFP/atomOverlapFP), so cache the
	// 144-byte unmasked contribution of (interned wildLight \ wildHeavy) keyed by
	// (wildHeavy, internedKey) regardless of whether internedOverlap is present.
	if !concHasHeavy && len(st.wildHeavy) > 0 && !st.wildLight.empty() &&
		len(st.wildLight.fieldIDs) > 0 && internedKey != "" {
		var wildBits []uint64
		getWildBits := func() []uint64 {
			if wildBits == nil && len(st.wildSharedHeavy) > 0 {
				wildBits = p.ensureWildFPHeavyBits(st)
			}
			return wildBits
		}
		isCoveredByWildHeavy := func(fid int32) bool {
			owner := p.heavyFieldOwner[fid]
			if owner == math.MinInt32 {
				return false
			}
			if owner >= 0 {
				_, ok := slices.BinarySearch(st.wildHeavy, owner)
				return ok
			}
			wb := getWildBits()
			atomIdx := -1 - owner
			wordIdx := int(atomIdx >> 6)
			return len(wb) > wordIdx && wb[wordIdx]&(uint64(1)<<(uint(atomIdx)&63)) != 0
		}

		maskKey := "M" + st.wildHeavyKey + "|" + internedKey
		var unmaskedIntFP V3FieldSetFingerprint
		var cached bool
		if p.lastWildMaskKey == maskKey {
			unmaskedIntFP = p.lastWildMaskFP
			cached = true
		} else if fp, ok := p.wildMaskFPCache[maskKey]; ok {
			p.wildMaskFPCacheHits++
			unmaskedIntFP = fp
			p.lastWildMaskKey = maskKey
			p.lastWildMaskFP = fp
			cached = true
		}
		if !cached {
			if ov := st.wildLight.internedOverlap; ov != nil {
				unmaskedIntFP = internedFP
				if ov != emptyLightFPOverlap {
					for _, e := range ov.unique {
						p.wildOverlapEntryVisits++
						if _, active := slices.BinarySearch(st.wildHeavy, e.id); active {
							unmaskedIntFP.Sub(e.fp)
						}
					}
					if len(st.wildSharedHeavy) > 0 && len(ov.atoms) > 0 {
						wb := getWildBits()
						for _, e := range ov.atoms {
							p.wildOverlapEntryVisits++
							wordIdx := int(e.id >> 6)
							if len(wb) > wordIdx && wb[wordIdx]&(uint64(1)<<(uint(e.id)&63)) != 0 {
								unmaskedIntFP.Sub(e.fp)
							}
						}
					}
				}
			} else {
				var maskedCount, unmaskedCount int
				for _, fid := range st.wildLight.fieldIDs {
					if isCoveredByWildHeavy(fid) {
						maskedCount++
					} else {
						unmaskedCount++
					}
				}
				switch {
				case maskedCount == 0:
					unmaskedIntFP = internedFP
				case unmaskedCount == 0:
					unmaskedIntFP = V3FieldSetFingerprint{}
				case unmaskedCount <= maskedCount:
					for _, fid := range st.wildLight.fieldIDs {
						if !isCoveredByWildHeavy(fid) {
							unmaskedIntFP.Add(p.fieldFPForID(fid))
						}
					}
				default:
					unmaskedIntFP = internedFP
					for _, fid := range st.wildLight.fieldIDs {
						if isCoveredByWildHeavy(fid) {
							unmaskedIntFP.Sub(p.fieldFPForID(fid))
						}
					}
				}
			}
			p.lastWildMaskKey = maskKey
			p.lastWildMaskFP = unmaskedIntFP
			p.cacheWildMaskFP(maskKey, unmaskedIntFP)
		}

		totalFP := st.wildHeavyFP
		totalFP.Add(unmaskedIntFP)
		// st.wildLight.fp equals internedFP plus the fingerprint of every field in
		// st.wildLight.fields; add that precomputed tail delta and subtract only
		// tail fields covered by wildHeavy so uninterned tail strings are not rehashed.
		if len(st.wildLight.fields) > 0 {
			totalFP.Add(st.wildLight.fp)
			totalFP.Sub(internedFP)
			if len(p.fieldTable) > 0 {
				for _, f := range st.wildLight.fields {
					if fid, ok := slices.BinarySearch(p.fieldTable, f); ok && isCoveredByWildHeavy(int32(fid)) {
						totalFP.Sub(p.fieldFPForID(int32(fid)))
					}
				}
			}
		}
		comboKey := "H" + st.wildHeavyKey + "|" + st.wildLightKey
		p.cacheWildOnlyFP(comboKey, totalFP)
		st.wildTotalFP = totalFP
		return totalFP
	}

	if !st.wildLight.empty() && st.roleOpUsesHvy {
		st.wildLightInternedKey = internedKey
		if st.wildLight.internedOverlap == nil && len(st.wildLight.fieldIDs) > 0 && internedKey != "" {
			if p.lastWildOverlapKey == internedKey && p.lastWildOverlap != nil {
				st.wildLight.internedOverlap = p.lastWildOverlap
			} else if cachedOv, ok := p.wildOverlapFPCache[internedKey]; ok {
				p.wildOverlapFPCacheHits++
				p.lastWildOverlapKey = internedKey
				p.lastWildOverlap = cachedOv
				st.wildLight.internedOverlap = cachedOv
			} else {
				ov := p.computeFieldIDsOverlapFP(st.wildLight.fieldIDs)
				p.lastWildOverlapKey = internedKey
				p.lastWildOverlap = ov
				overlapCap := p.maxUnionBitsCacheBytes
				if overlapCap <= 0 {
					overlapCap = v3MaxUnionBitsCacheBytes
				}
				entryBytes := int64(len(internedKey)) + ov.memBytes()
				if len(p.wildOverlapFPCache) < v3MaxHeavyLenCacheEntries &&
					p.wildOverlapFPCacheBytes+entryBytes <= overlapCap {
					p.wildOverlapFPCache[internedKey] = ov
					p.wildOverlapFPCacheBytes += entryBytes
				}
				st.wildLight.internedOverlap = ov
			}
		}
		p.precomputeWildLightFPOverlap(&st.wildLight)
		var unmaskedUnique V3FieldSetFingerprint
		if len(st.wildHeavy) == 0 {
			for _, h := range st.wildLight.touchedUniqueH {
				unmaskedUnique.Add(st.wildLight.uniqueOverlapFP[h])
			}
		} else {
			for _, h := range st.wildLight.touchedUniqueH {
				if _, active := slices.BinarySearch(st.wildHeavy, h); !active {
					unmaskedUnique.Add(st.wildLight.uniqueOverlapFP[h])
				}
			}
		}

		var unmaskedShared V3FieldSetFingerprint
		if len(st.wildLight.touchedAtoms) > 0 {
			if len(st.wildSharedHeavy) == 0 {
				for _, a := range st.wildLight.touchedAtoms {
					unmaskedShared.Add(st.wildLight.atomOverlapFP[a])
				}
			} else {
				wildBits := p.ensureWildFPHeavyBits(st)
				unmaskedShared = p.unmaskedWildLightSharedFP(&st.wildLight, wildBits, nil)
			}
		}

		if ov := st.wildLight.internedOverlap; ov != nil && ov != emptyLightFPOverlap {
			var ovEntry wildOverlapMaskEntry
			var ovCached bool
			var ovKey string
			if internedKey != "" {
				ovKey = encodePairKey('O', st.wildHeavyKey, internedKey)
				if p.lastWildOverlapMaskKey == ovKey {
					ovEntry = p.lastWildOverlapMask
					ovCached = true
				} else if cached, ok := p.wildOverlapMaskCache[ovKey]; ok {
					p.wildOverlapMaskCacheHits++
					ovEntry = cached
					p.lastWildOverlapMaskKey = ovKey
					p.lastWildOverlapMask = cached
					ovCached = true
				}
			}
			if !ovCached {
				if len(st.wildHeavy) == 0 {
					for _, e := range ov.unique {
						p.wildOverlapEntryVisits++
						ovEntry.unmaskedUnique.Add(e.fp)
					}
				} else {
					for _, e := range ov.unique {
						p.wildOverlapEntryVisits++
						if _, active := slices.BinarySearch(st.wildHeavy, e.id); !active {
							ovEntry.unmaskedUnique.Add(e.fp)
						}
					}
				}
				if len(ov.atoms) > 0 {
					if len(st.wildSharedHeavy) == 0 {
						for _, e := range ov.atoms {
							p.wildOverlapEntryVisits++
							ovEntry.unmaskedShared.Add(e.fp)
						}
					} else {
						wildBits := p.ensureWildFPHeavyBits(st)
						for _, e := range ov.atoms {
							p.wildOverlapEntryVisits++
							wordIdx := int(e.id >> 6)
							if len(wildBits) <= wordIdx || wildBits[wordIdx]&(uint64(1)<<(uint(e.id)&63)) == 0 {
								ovEntry.unmaskedShared.Add(e.fp)
							}
						}
					}
				}
				if ovKey != "" {
					p.lastWildOverlapMaskKey = ovKey
					p.lastWildOverlapMask = ovEntry
					p.cacheWildOverlapMask(ovKey, ovEntry)
				}
			}
			unmaskedUnique.Add(ovEntry.unmaskedUnique)
			unmaskedShared.Add(ovEntry.unmaskedShared)
		}

		st.wildUnmaskedUnique = unmaskedUnique
		st.wildUnmaskedShared = unmaskedShared
	}

	var totalFP V3FieldSetFingerprint
	if len(st.wildHeavy) == 0 {
		totalFP = st.wildLight.fp
		if len(st.wildLightIDs) >= 2 {
			p.cacheWildOnlyFP("W"+st.wildLightKey, totalFP)
		}
	} else {
		totalFP = st.wildHeavyFP
		if !st.wildLight.empty() {
			totalFP.Add(st.wildLight.disjointFP)
			totalFP.Add(st.wildUnmaskedUnique)
			totalFP.Add(st.wildUnmaskedShared)
		}
		if len(st.wildLightIDs) > 0 {
			comboKey := "H" + st.wildHeavyKey + "|" + st.wildLightKey
			p.cacheWildOnlyFP(comboKey, totalFP)
		}
	}
	st.wildTotalFP = totalFP
	return totalFP
}

func (p *v3ObligationsPlan) computeOpFP(
	fullAccess bool,
	wild *roleWildFPOpState,
	concSets []int32,
	concHeavyMinusWildBuf *[]int32,
	concLightBuf *[]int32,
) V3FieldSetFingerprint {
	if fullAccess {
		return V3FieldSetFingerprint{}
	}
	concHeavyMinusWild := (*concHeavyMinusWildBuf)[:0]
	concLight := (*concLightBuf)[:0]
	for _, sid := range concSets {
		if h := p.heavyIDBySet[sid]; h >= 0 {
			if _, inWild := slices.BinarySearch(wild.wildHeavy, h); !inWild {
				concHeavyMinusWild = append(concHeavyMinusWild, h)
			}
		} else {
			if _, inWild := slices.BinarySearch(wild.wildLightIDs, sid); !inWild {
				concLight = append(concLight, sid)
			}
		}
	}
	*concHeavyMinusWildBuf = concHeavyMinusWild
	*concLightBuf = concLight

	if len(concHeavyMinusWild) == 0 && len(concLight) == 0 {
		return wild.wildTotalFP
	}
	if len(concHeavyMinusWild) > 1 {
		slices.Sort(concHeavyMinusWild)
	}

	hasActiveHeavy := len(wild.wildHeavy) > 0 || len(concHeavyMinusWild) > 0
	if !hasActiveHeavy && wild.wildLight.empty() && len(concLight) == 0 {
		return V3FieldSetFingerprint{}
	}

	// No heavy sets active.
	if !hasActiveHeavy {
		if !wild.wildLight.empty() {
			if len(concLight) == 0 {
				return wild.wildLight.fp
			}
			var concKey, comboKey string
			if len(concLight) >= 2 {
				concKey = encodeInt32Key(concLight)
				if cached, ok := wild.excLightFPCache[concKey]; ok {
					return cached
				}
				if wild.wildLightComboTag != "" {
					comboKey = "C" + wild.wildLightComboTag + concKey
					if cached, ok := p.wildOnlyFPCache[comboKey]; ok {
						cacheExcLightFP(wild, concKey, cached)
						return cached
					}
				}
			}
			totalFP := wild.wildLight.fp
			p.forEachUniqueConcLight(concLight, func(fid int32, s string, slot int64) {
				if fid >= 0 {
					if !wild.wildLight.containsFieldID(fid, p.fieldTable) {
						totalFP.Add(p.fieldFPForID(fid))
					}
				} else {
					if !wild.wildLight.containsString(s, p.fieldTable) {
						totalFP.Add(v3FieldFPWithSlot(s, slot))
					}
				}
			})
			if concKey != "" {
				cacheExcLightFP(wild, concKey, totalFP)
			}
			if comboKey != "" {
				p.cacheWildOnlyFP(comboKey, totalFP)
			}
			return totalFP
		}
		if len(concLight) == 1 {
			return p.fieldSetFP(concLight[0])
		}
		allInterned := true
		largestIdx := 0
		var sumOther int64
		for i, sid := range concLight {
			fs := &p.fieldSets[sid]
			if len(fs.fieldIDs) == 0 {
				allInterned = false
				break
			}
			if len(fs.fieldIDs) > len(p.fieldSets[concLight[largestIdx]].fieldIDs) {
				largestIdx = i
			}
		}
		var concKey string
		if allInterned {
			concKey = "W" + encodeInt32Key(concLight)
			if cached, ok := p.wildOnlyFPCache[concKey]; ok {
				return cached
			}
			baseIDs := p.fieldSets[concLight[largestIdx]].fieldIDs
			for i, sid := range concLight {
				if i != largestIdx {
					sumOther += int64(len(p.fieldSets[sid].fieldIDs))
				}
			}
			if sumOther*20 < int64(len(baseIDs)) {
				others := make([]int32, 0, len(concLight)-1)
				for i, sid := range concLight {
					if i != largestIdx {
						others = append(others, sid)
					}
				}
				totalFP := p.fieldSetFP(concLight[largestIdx])
				p.forEachUniqueFieldID(others, func(fid int32) {
					if _, ok := slices.BinarySearch(baseIDs, fid); !ok {
						totalFP.Add(p.fieldFPForID(fid))
					}
				})
				p.cacheWildOnlyFP(concKey, totalFP)
				return totalFP
			}
		}
		u := p.resolveCollapsedLightUnion(concLight)
		if concKey != "" {
			p.cacheWildOnlyFP(concKey, u.fp)
		}
		return u.fp
	}

	// At least one active heavy set.
	inActiveHeavy := func(h int32) bool {
		if _, ok := slices.BinarySearch(wild.wildHeavy, h); ok {
			return true
		}
		if len(concHeavyMinusWild) > 0 {
			_, ok := slices.BinarySearch(concHeavyMinusWild, h)
			return ok
		}
		return false
	}

	var concSharedHeavy []int32
	for _, h := range concHeavyMinusWild {
		if p.heavyComp[h] >= 0 {
			concSharedHeavy = append(concSharedHeavy, h)
		}
	}

	var concSharedKey, fullSharedKey string
	var fullSharedKeyReady bool
	var unionBits []uint64
	resolveConcSharedKey := func() string {
		if concSharedKey == "" && len(concSharedHeavy) > 0 {
			concSharedKey = encodeInt32Key(concSharedHeavy)
		}
		return concSharedKey
	}
	resolveFullSharedKey := func() string {
		if !fullSharedKeyReady {
			fullSharedKeyReady = true
			if len(concSharedHeavy) > 0 && len(wild.wildSharedHeavy) <= v3SmallWildSharedHeavyLimit {
				fullSharedKey = encodeInt32Key(unionSortedInt32(nil, wild.wildSharedHeavy, concSharedHeavy))
			}
		}
		return fullSharedKey
	}
	getUnionBits := func() []uint64 {
		if unionBits != nil || p.words == 0 {
			return unionBits
		}
		if len(concSharedHeavy) == 0 {
			unionBits = p.ensureWildFPHeavyBits(wild)
			return unionBits
		}
		unionBits = p.ensureItemFPUnionBits(wild, resolveConcSharedKey(), resolveFullSharedKey(), concSharedHeavy)
		return unionBits
	}

	var totalFP V3FieldSetFingerprint
	if len(concHeavyMinusWild) == 0 {
		totalFP = wild.wildTotalFP
	} else {
		concKey := encodeInt32Key(concHeavyMinusWild)
		if cached, ok := wild.excHeavyDeltaCache[concKey]; ok {
			totalFP = cached
		} else {
			var heavyFP V3FieldSetFingerprint
			switch {
			case len(wild.wildHeavy) == 0:
				if cached, ok := p.heavyFPCache[concKey]; ok {
					heavyFP = cached
				} else {
					heavyFP = p.computeHeavyFP(concHeavyMinusWild)
					p.cacheHeavyFP(concKey, heavyFP)
				}
			case len(wild.wildSharedHeavy) == 0:
				var concFP V3FieldSetFingerprint
				if cached, ok := p.heavyFPCache[concKey]; ok {
					concFP = cached
				} else {
					concFP = p.computeHeavyFP(concHeavyMinusWild)
					p.cacheHeavyFP(concKey, concFP)
				}
				heavyFP = wild.wildHeavyFP
				heavyFP.Add(concFP)
			case len(wild.wildSharedHeavy) <= v3SmallWildSharedHeavyLimit:
				heavyFP = wild.wildHeavyFP
				for _, h := range concHeavyMinusWild {
					heavyFP.Add(p.heavyUniqueFP[h])
				}
				if len(concSharedHeavy) > 0 {
					p.ensureWildFPCompMembers(wild)
					if wild.wildCompFP == nil {
						wild.wildCompFP = make(map[int32]V3FieldSetFingerprint)
					}
					p.compActive = p.compActive[:0]
					for i := len(concSharedHeavy) - 1; i >= 0; i-- {
						h := concSharedHeavy[i]
						c := p.heavyComp[h]
						if p.compGroupHead[c] == -1 {
							p.compActive = append(p.compActive, c)
						}
						p.compGroupNext[h] = p.compGroupHead[c]
						p.compGroupHead[c] = h
					}
					for _, c := range p.compActive {
						p.compMembersBuf = p.compMembersBuf[:0]
						for h := p.compGroupHead[c]; h != -1; h = p.compGroupNext[h] {
							p.compMembersBuf = append(p.compMembersBuf, h)
						}
						p.compGroupHead[c] = -1
						wildC := wild.wildCompMembers[c]
						wildBase, ok := wild.wildCompFP[c]
						if !ok {
							wildBase = p.computeCompSharedFP(c, wildC)
							wild.wildCompFP[c] = wildBase
						}
						merged := unionSortedInt32(p.concCompMergedBuf[:0], wildC, p.compMembersBuf)
						p.concCompMergedBuf = merged
						heavyFP.Add(p.computeCompSharedFP(c, merged))
						heavyFP.Sub(wildBase)
					}
				}
			default:
				heavyFP = wild.wildHeavyFP
				for _, h := range concHeavyMinusWild {
					heavyFP.Add(p.heavyUniqueFP[h])
				}
				if len(concSharedHeavy) > 0 {
					wildBits := p.ensureWildFPHeavyBits(wild)
					if wild.wildCompFP == nil {
						wild.wildCompFP = make(map[int32]V3FieldSetFingerprint)
					}
					p.compActive = p.compActive[:0]
					for i := len(concSharedHeavy) - 1; i >= 0; i-- {
						h := concSharedHeavy[i]
						c := p.heavyComp[h]
						if p.compGroupHead[c] == -1 {
							p.compActive = append(p.compActive, c)
						}
						p.compGroupNext[h] = p.compGroupHead[c]
						p.compGroupHead[c] = h
					}
					for _, c := range p.compActive {
						p.compMembersBuf = p.compMembersBuf[:0]
						for h := p.compGroupHead[c]; h != -1; h = p.compGroupNext[h] {
							p.compMembersBuf = append(p.compMembersBuf, h)
						}
						p.compGroupHead[c] = -1
						wildBase, ok := wild.wildCompFP[c]
						if !ok {
							wildBase = p.computeCompSharedFPFromBase(c, wildBits, nil)
							wild.wildCompFP[c] = wildBase
						}
						heavyFP.Add(p.computeCompSharedFPFromBase(c, wildBits, p.compMembersBuf))
						heavyFP.Sub(wildBase)
					}
				}
			}

			totalFP = heavyFP
			if !wild.wildLight.empty() {
				wildLightContrib := wild.wildLight.disjointFP
				wildLightContrib.Add(wild.wildUnmaskedUnique)
				ov := wild.wildLight.internedOverlap
				for _, h := range concHeavyMinusWild {
					if tailFP, ok := wild.wildLight.uniqueOverlapFP[h]; ok {
						wildLightContrib.Sub(tailFP)
					}
					if ov != nil && len(ov.unique) > 0 {
						if fp, ok := lookupOwnerFP(ov.unique, h); ok {
							wildLightContrib.Sub(fp)
						}
					}
				}
				if len(concSharedHeavy) == 0 {
					wildLightContrib.Add(wild.wildUnmaskedShared)
				} else {
					if ov != nil && len(ov.atoms) > 0 {
						var ovSharedFP V3FieldSetFingerprint
						var ovSharedCached bool
						var ckey string
						if fsk := resolveFullSharedKey(); fsk != "" && wild.wildLightInternedKey != "" {
							ckey = encodePairKey('A', fsk, wild.wildLightInternedKey)
							if cached, ok := p.wildConcAtomCache[ckey]; ok {
								p.wildConcAtomCacheHits++
								ovSharedFP = cached
								ovSharedCached = true
							}
						}
						if !ovSharedCached {
							ub := getUnionBits()
							for _, e := range ov.atoms {
								p.wildOverlapEntryVisits++
								wordIdx := int(e.id >> 6)
								if len(ub) <= wordIdx || ub[wordIdx]&(uint64(1)<<(uint(e.id)&63)) == 0 {
									ovSharedFP.Add(e.fp)
								}
							}
							if ckey != "" {
								p.cacheWildConcAtom(ckey, ovSharedFP)
							}
						}
						wildLightContrib.Add(ovSharedFP)
					}
					if wild.wildLight.hasDenseShared {
						ub := getUnionBits()
						wildLightContrib.Add(p.unmaskedWildLightSharedFP(&wild.wildLight, ub, nil))
					} else if len(wild.wildLight.touchedAtoms) > 0 {
						if unionBits != nil {
							wildLightContrib.Add(p.unmaskedWildLightSharedFP(&wild.wildLight, unionBits, nil))
						} else {
							csk := resolveConcSharedKey()
							if wild.itemScratchConcKey == csk {
								wildLightContrib.Add(p.unmaskedWildLightSharedFP(&wild.wildLight, wild.itemScratchBits[:p.words], nil))
							} else if fsk := resolveFullSharedKey(); fsk != "" {
								if cached, ok := p.unionBitsCache[fsk]; ok {
									wildLightContrib.Add(p.unmaskedWildLightSharedFP(&wild.wildLight, cached, nil))
								} else {
									wildLightContrib.Add(p.unmaskedWildLightSharedFP(&wild.wildLight, p.ensureWildFPHeavyBits(wild), concSharedHeavy))
								}
							} else {
								wildLightContrib.Add(p.unmaskedWildLightSharedFP(&wild.wildLight, p.ensureWildFPHeavyBits(wild), concSharedHeavy))
							}
						}
					}
				}
				totalFP.Add(wildLightContrib)
			}
			cacheExcHeavyDeltaFP(wild, concKey, totalFP)
		}
	}

	if len(concLight) == 0 {
		return totalFP
	}

	var concFieldIDs []int32
	var concFields []string
	if len(concLight) == 1 {
		fs := &p.fieldSets[concLight[0]]
		if len(fs.fieldIDs) > 0 {
			concFieldIDs = fs.fieldIDs
		} else {
			concFields = fs.fields
		}
	} else {
		u := p.resolveCollapsedLightUnion(concLight)
		concFieldIDs = u.fieldIDs
		concFields = u.fields
	}

	checkFID := func(fid int32) {
		owner := p.heavyFieldOwner[fid]
		if owner >= 0 {
			if inActiveHeavy(owner) {
				return
			}
		} else if owner != math.MinInt32 {
			atomIdx := -1 - owner
			wordIdx := int(atomIdx >> 6)
			mask := uint64(1) << (uint(atomIdx) & 63)
			ub := getUnionBits()
			if len(ub) > wordIdx && ub[wordIdx]&mask != 0 {
				return
			}
		}
		if !wild.wildLight.empty() && wild.wildLight.containsFieldID(fid, p.fieldTable) {
			return
		}
		totalFP.Add(p.fieldFPForID(fid))
	}

	for _, fid := range concFieldIDs {
		checkFID(fid)
	}
	for _, f := range concFields {
		if len(p.fieldTable) > 0 {
			if fid, ok := slices.BinarySearch(p.fieldTable, f); ok {
				checkFID(int32(fid))
				continue
			}
		}
		if !wild.wildLight.empty() && wild.wildLight.containsString(f, p.fieldTable) {
			continue
		}
		totalFP.Add(v3FieldFPWithSlot(f, jsonEncodedLen(f)+1))
	}
	return totalFP
}

type errHashWriter struct {
	w   io.Writer
	err error
}

func (hw *errHashWriter) write(p []byte) {
	if hw.err != nil {
		return
	}
	_, hw.err = hw.w.Write(p)
}

func (hw *errHashWriter) writeString(s string) {
	if hw.err != nil {
		return
	}
	_, hw.err = io.WriteString(hw.w, s)
}

func writeFramedFP(hw *errHashWriter, numBuf []byte, full bool, fp V3FieldSetFingerprint) {
	if full {
		hw.write([]byte(`"F"`))
		return
	}
	hw.write([]byte(`["W",`))
	hw.write(strconv.AppendInt(numBuf[:0], fp.Count, 10))
	hw.write([]byte{','})
	hw.write(strconv.AppendInt(numBuf[:0], fp.SlotLen, 10))
	hw.write([]byte(`,"`))
	hw.writeString(fp.HexSum())
	hw.write([]byte(`"]`))
}

func (p *v3ObligationsPlan) buildSnapshot(
	tenant string,
	policyCacheCapBytes int64,
	hashW io.Writer,
	rec *snapshotFPRecorder,
) (*TenantV3ObligationsSnapshot, error) {
	defer func() {
		p.fieldFPCache = nil
		p.setOverlapFP = nil
		p.setOverlapFPReady = nil
		p.wildOverlapFPCache = nil
		p.lastWildOverlapKey = ""
		p.lastWildOverlap = nil
		p.wildMaskFPCache = nil
		p.wildMaskFPKeyBytes = 0
		p.lastWildMaskKey = ""
		p.lastWildMaskFP = V3FieldSetFingerprint{}
		p.wildOverlapMaskCache = nil
		p.wildOverlapMaskKeyBytes = 0
		p.lastWildOverlapMaskKey = ""
		p.lastWildOverlapMask = wildOverlapMaskEntry{}
		p.wildConcAtomCache = nil
		p.wildConcAtomKeyBytes = 0
		p.heavySharedAtomCount = nil
		p.compMaskFPCache = nil
		p.compMaskFPBytes = 0
		p.compMaskKeyBuf = nil
		p.compHalfSeen = nil
		p.fieldSetRoleUses = nil
		p.wordAtomFP = nil
		p.compSplitLeftBits = nil
		p.compSplitRightBits = nil
		p.prollyDupScratch = nil
		p.prollyNotBaseScratch = nil
	}()
	if policyCacheCapBytes < 0 {
		policyCacheCapBytes = 0
	}
	snap := &TenantV3ObligationsSnapshot{
		Tenant:               tenant,
		TenantJSON:           p.tenantJSON,
		ConcreteRTs:          make([]string, len(p.allConcreteRTs)),
		ConcreteRTJSON:       make([][]byte, len(p.allConcreteRTs)),
		SumConcreteRTJSONLen: p.sumConcreteRTLen,
		ConcreteRankByFolded: make(map[string]int32, len(p.allConcreteRTs)),
		FieldSets:            make([][]string, len(p.fieldSets)),
		OverridesByRTRank:    make([][]V3RTOverrideRef, len(p.allConcreteRTs)),
	}
	for rank, rtID := range p.allConcreteRTs {
		rt := p.rtTable[rtID]
		rtJSON, err := encode(rt)
		if err != nil {
			return nil, err
		}
		snap.ConcreteRTs[rank] = rt
		snap.ConcreteRTJSON[rank] = rtJSON
		snap.ConcreteRankByFolded[legacyvalue.Fold(rt)] = int32(rank)
	}
	for sid := range p.fieldSets {
		snap.FieldSets[sid] = p.fieldSets[sid].fields
	}

	// Partition policyCacheCapBytes into two disjoint halves (nonChunkCap for
	// full-union collapses and maybeCacheWildPolicy; chunkCap strictly reserved
	// for heavy/light chunk fallbacks) so full unions and wildcard policy caching
	// can never starve reusable chunk fallbacks.
	nonChunkCap := policyCacheCapBytes / 2
	chunkCap := policyCacheCapBytes - nonChunkCap
	var usedNonChunkBytes, usedChunkBytes int64
	var nonChunkWorkBytes, chunkWorkBytes int64
	negKeyCap := max(int64(4096), policyCacheCapBytes/8)
	var negKeyBytes int64

	collapsedIDByKey := make(map[string]int32)
	collapsedByProllyNode := make(map[int32]int32)
	collapsedHeavyChunkByKey := make(map[string]int32)
	cachedPolicyIDByKey := make(map[string]int32)

	// Temporary inverted heavy field buckets (total <= len(p.fieldTable) int32s)
	// so heavy unions visit each distinct output field at most once instead of
	// repeating duplicate input cursor pops across overlapping heavy sets.
	var heavyUniqueFIDs [][]int32
	var atomFIDs [][]int32
	var heavyScratchBits []uint64
	if len(p.heavySetIDs) > 0 && policyCacheCapBytes > 0 {
		heavyUniqueFIDs = make([][]int32, len(p.heavySetIDs))
		if p.numAtomSlots > 0 {
			atomFIDs = make([][]int32, p.numAtomSlots)
		}
		if p.words > 0 {
			heavyScratchBits = make([]uint64, p.words)
		}
		for fid := range p.fieldTable {
			owner := p.heavyFieldOwner[fid]
			if owner == math.MinInt32 {
				continue
			}
			if owner >= 0 {
				heavyUniqueFIDs[owner] = append(heavyUniqueFIDs[owner], int32(fid))
			} else {
				atomFIDs[-1-owner] = append(atomFIDs[-1-owner], int32(fid))
			}
		}
	}

	addCollapsedSlice := func(used *int64, capLimit, keyLen int64, fids []int32) (int32, bool) {
		entryBytes := keyLen + int64(len(fids))*16
		if *used+entryBytes > capLimit {
			return 0, false
		}
		fields := make([]string, len(fids))
		for i, fid := range fids {
			fields[i] = p.fieldTable[fid]
		}
		idx := int32(len(snap.CollapsedSlices))
		snap.CollapsedSlices = append(snap.CollapsedSlices, fields)
		*used += entryBytes
		return -1 - idx, true
	}

	countHeavyUnion := func(sids []int32, maxWorkUnits int64) (exactCount int64, workUnits int64, anyShared bool, ok bool) {
		workUnits = int64(len(sids))
		if workUnits > maxWorkUnits {
			p.heavyCountWorkUnits += workUnits
			p.heavyCountORAborts++
			return 0, workUnits, false, false
		}
		var total int64
		for _, sid := range sids {
			h := p.heavyIDBySet[sid]
			total += int64(len(heavyUniqueFIDs[h]))
			if p.heavyComp[h] >= 0 {
				anyShared = true
			}
		}
		if !anyShared {
			p.heavyCountWorkUnits += workUnits
			return total, workUnits, false, true
		}
		if workUnits+int64(len(heavyScratchBits)) > maxWorkUnits {
			p.heavyCountWorkUnits += workUnits
			p.heavyCountORAborts++
			return 0, workUnits, true, false
		}
		clear(heavyScratchBits)
		workUnits += int64(len(heavyScratchBits))
		for _, sid := range sids {
			h := p.heavyIDBySet[sid]
			if p.heavyComp[h] < 0 {
				continue
			}
			bs := p.heavyBitset[h]
			if workUnits+int64(len(bs)) > maxWorkUnits {
				p.heavyCountWorkUnits += workUnits
				p.heavyCountORAborts++
				return 0, workUnits, true, false
			}
			for wi, w := range bs {
				heavyScratchBits[wi] |= w
			}
			workUnits += int64(len(bs))
		}
		for wi, w := range heavyScratchBits {
			if workUnits >= maxWorkUnits {
				p.heavyCountWorkUnits += workUnits
				p.heavyCountScanAborts++
				return 0, workUnits, true, false
			}
			workUnits++
			for w != 0 {
				if workUnits >= maxWorkUnits {
					p.heavyCountWorkUnits += workUnits
					p.heavyCountScanAborts++
					return 0, workUnits, true, false
				}
				workUnits++
				tz := bits.TrailingZeros64(w)
				total += int64(len(atomFIDs[(wi<<6)+tz]))
				w &= w - 1
			}
		}
		p.heavyCountWorkUnits += workUnits
		return total, workUnits, true, true
	}

	collectHeavyUnion := func(sids []int32, exactCount int64, anyShared bool) []int32 {
		out := make([]int32, 0, exactCount)
		for _, sid := range sids {
			h := p.heavyIDBySet[sid]
			out = append(out, heavyUniqueFIDs[h]...)
		}
		if anyShared {
			for wi, w := range heavyScratchBits {
				for w != 0 {
					tz := bits.TrailingZeros64(w)
					out = append(out, atomFIDs[(wi<<6)+tz]...)
					w &= w - 1
				}
			}
		}
		slices.Sort(out)
		return out
	}

	heavyChunkFallback := func(heavyIDs []int32) []int32 {
		if len(heavyIDs) <= v3ProllyMaxChunk {
			return slices.Clone(heavyIDs)
		}
		out := make([]int32, 0, len(heavyIDs)/4+1)
		for start := 0; start < len(heavyIDs); {
			end := start
			for end < len(heavyIDs) {
				sid := heavyIDs[end]
				end++
				if end-start >= v3ProllyMaxChunk || splitmix64(uint64(sid))&v3ProllyTargetMask == 0 {
					break
				}
			}
			if end-start == 1 {
				out = append(out, heavyIDs[start])
			} else {
				chunk := heavyIDs[start:end]
				ckey := encodeInt32Key(chunk)
				if negID, cached := collapsedHeavyChunkByKey[ckey]; cached {
					if negID < 0 {
						out = append(out, negID)
					} else {
						out = append(out, chunk...)
					}
				} else {
					var maxSetFields int64
					for _, sid := range chunk {
						if n := int64(len(p.fieldSets[sid].fieldIDs)); n > maxSetFields {
							maxSetFields = n
						}
					}
					ckeyLen := int64(len(ckey))
					remWorkUnits := (chunkCap - chunkWorkBytes) / 8
					if remWorkUnits > 0 &&
						usedChunkBytes+ckeyLen+maxSetFields*16 <= chunkCap &&
						chunkWorkBytes+maxSetFields*16 <= chunkCap {
						exactCount, workUnits, anyShared, ok := countHeavyUnion(chunk, remWorkUnits)
						chunkWorkBytes += workUnits * 8
						if ok &&
							usedChunkBytes+ckeyLen+exactCount*16 <= chunkCap &&
							chunkWorkBytes+exactCount*16 <= chunkCap {
							merged := collectHeavyUnion(chunk, exactCount, anyShared)
							chunkWorkBytes += exactCount * 16
							p.collapsedMaterializedFields += exactCount
							if negID, added := addCollapsedSlice(&usedChunkBytes, chunkCap, ckeyLen, merged); added {
								collapsedHeavyChunkByKey[ckey] = negID
								out = append(out, negID)
							} else {
								out = append(out, chunk...)
							}
						} else {
							if len(collapsedHeavyChunkByKey) < v3MaxHeavyLenCacheEntries && negKeyBytes+ckeyLen <= negKeyCap {
								collapsedHeavyChunkByKey[ckey] = 0
								negKeyBytes += ckeyLen
							}
							out = append(out, chunk...)
						}
					} else {
						out = append(out, chunk...)
					}
				}
			}
			start = end
		}
		return out
	}

	collapseHeavyGroup := func(heavyIDs []int32) []int32 {
		key := encodeInt32Key(heavyIDs)
		if negID, ok := collapsedIDByKey[key]; ok {
			if negID < 0 {
				return []int32{negID}
			}
			return heavyChunkFallback(heavyIDs)
		}
		var maxSetFields int64
		for _, sid := range heavyIDs {
			if n := int64(len(p.fieldSets[sid].fieldIDs)); n > maxSetFields {
				maxSetFields = n
			}
		}
		keyLen := int64(len(key))
		remWorkUnits := (nonChunkCap - nonChunkWorkBytes) / 8
		if remWorkUnits <= 0 ||
			usedNonChunkBytes+keyLen+maxSetFields*16 > nonChunkCap ||
			nonChunkWorkBytes+maxSetFields*16 > nonChunkCap {
			return heavyChunkFallback(heavyIDs)
		}
		exactCount, workUnits, anyShared, ok := countHeavyUnion(heavyIDs, remWorkUnits)
		nonChunkWorkBytes += workUnits * 8
		if ok &&
			usedNonChunkBytes+keyLen+exactCount*16 <= nonChunkCap &&
			nonChunkWorkBytes+exactCount*16 <= nonChunkCap {
			merged := collectHeavyUnion(heavyIDs, exactCount, anyShared)
			nonChunkWorkBytes += exactCount * 16
			p.collapsedMaterializedFields += exactCount
			if negID, added := addCollapsedSlice(&usedNonChunkBytes, nonChunkCap, keyLen, merged); added {
				collapsedIDByKey[key] = negID
				return []int32{negID}
			}
		}
		if len(collapsedIDByKey) < v3MaxHeavyLenCacheEntries && negKeyBytes+keyLen <= negKeyCap {
			collapsedIDByKey[key] = 0
			negKeyBytes += keyLen
		}
		return heavyChunkFallback(heavyIDs)
	}

	prollyChunkFallback := func(group []int32) []int32 {
		if len(group) <= v3ProllyMaxChunk {
			return slices.Clone(group)
		}
		out := make([]int32, 0, len(group)/4+1)
		for start := 0; start < len(group); {
			end := start
			for end < len(group) {
				sid := group[end]
				end++
				if end-start >= v3ProllyMaxChunk || splitmix64(uint64(sid))&v3ProllyTargetMask == 0 {
					break
				}
			}
			if end-start == 1 {
				out = append(out, group[start])
			} else {
				chunk := group[start:end]
				ckey := encodeInt32Key(chunk)
				if nid, ok := p.prollyLeafCache[ckey]; ok && nid > 0 {
					if negID, cached := collapsedByProllyNode[nid]; cached {
						out = append(out, negID)
					} else if negID, added := addCollapsedSlice(&usedChunkBytes, chunkCap, 8, p.prollyNodes[nid].fieldIDs); added {
						collapsedByProllyNode[nid] = negID
						out = append(out, negID)
					} else {
						out = append(out, chunk...)
					}
				} else {
					out = append(out, chunk...)
				}
			}
			start = end
		}
		return out
	}

	collapseInternedGroup := func(group []int32) []int32 {
		if len(group) <= 2 {
			return group
		}
		key := encodeInt32Key(group)
		if negID, ok := collapsedIDByKey[key]; ok {
			return []int32{negID}
		}
		// Reuse an already-built collapsedLightCache entry at zero new merge cost.
		if cached, ok := p.collapsedLightCache[key]; ok {
			if negID, added := addCollapsedSlice(&usedNonChunkBytes, nonChunkCap, int64(len(key)), cached.fieldIDs); added {
				collapsedIDByKey[key] = negID
				return []int32{negID}
			}
			return prollyChunkFallback(group)
		}

		var maxSetFields int64
		for _, sid := range group {
			if n := int64(len(p.fieldSets[sid].fieldIDs)); n > maxSetFields {
				maxSetFields = n
			}
		}
		keyLen := int64(len(key))
		minEntryBytes := keyLen + maxSetFields*16
		if usedNonChunkBytes+minEntryBytes > nonChunkCap ||
			nonChunkWorkBytes+maxSetFields*16 > nonChunkCap {
			return prollyChunkFallback(group)
		}

		maxFieldsPool := (nonChunkCap - usedNonChunkBytes - keyLen) / 16
		maxFieldsWork := (nonChunkCap - nonChunkWorkBytes) / 16
		maxFields := min(maxFieldsPool, maxFieldsWork)
		if maxFields < maxSetFields {
			return prollyChunkFallback(group)
		}

		merged, workSteps, ok := p.mergeInternedFieldIDsBounded(group, maxFields, maxFieldsWork)
		nonChunkWorkBytes += workSteps * 16
		p.collapsedMaterializedFields += workSteps
		if ok {
			if negID, added := addCollapsedSlice(&usedNonChunkBytes, nonChunkCap, keyLen, merged); added {
				collapsedIDByKey[key] = negID
				return []int32{negID}
			}
		}
		return prollyChunkFallback(group)
	}

	// collapseSourceIDs replaces large multi-set interned subsets with shared
	// CollapsedSlices negative IDs within policyCacheCapBytes, keeping heavy
	// and light sets separate (and small heavy counts raw) so large shared
	// heavy sources are never re-merged with varying light additions.
	collapseSourceIDs := func(setIDs []int32) []int32 {
		if len(setIDs) == 0 {
			return nil
		}
		if len(setIDs) <= 2 || policyCacheCapBytes == 0 {
			return slices.Clone(setIDs)
		}
		var heavyIDs, lightIDs, uninternedIDs []int32
		for _, sid := range setIDs {
			if len(p.fieldSets[sid].fieldIDs) == 0 {
				uninternedIDs = append(uninternedIDs, sid)
			} else if p.heavyIDBySet[sid] >= 0 {
				heavyIDs = append(heavyIDs, sid)
			} else {
				lightIDs = append(lightIDs, sid)
			}
		}
		if len(heavyIDs) <= v3KeepHeavyRawLimit && len(lightIDs) <= 2 {
			return slices.Clone(setIDs)
		}
		out := make([]int32, 0, len(heavyIDs)+len(lightIDs)+len(uninternedIDs))
		if len(heavyIDs) <= v3KeepHeavyRawLimit {
			out = append(out, heavyIDs...)
		} else {
			out = append(out, collapseHeavyGroup(heavyIDs)...)
		}
		if len(lightIDs) > 0 {
			out = append(out, collapseInternedGroup(lightIDs)...)
		}
		return append(out, uninternedIDs...)
	}

	maybeCacheWildPolicy := func(sources []int32, jsonLen int64) int32 {
		if len(sources) == 0 || nonChunkCap <= 0 {
			return -1
		}
		key := encodeInt32Key(sources)
		if cid, ok := cachedPolicyIDByKey[key]; ok {
			return cid
		}
		entryBytes := int64(len(key)) + jsonLen
		if usedNonChunkBytes+entryBytes > nonChunkCap {
			return -1
		}
		r := NewV3FieldPolicyReader(snap, false, -1, sources, nil)
		buf := make([]byte, int(jsonLen))
		n, err := io.ReadFull(&r, buf)
		if err != nil || int64(n) != jsonLen {
			return -1
		}
		cid := int32(len(snap.CachedPolicies))
		snap.CachedPolicies = append(snap.CachedPolicies, buf)
		cachedPolicyIDByKey[key] = cid
		usedNonChunkBytes += entryBytes
		return cid
	}

	var hashNumBuf [32]byte
	var hw *errHashWriter
	if hashW != nil {
		hw = &errHashWriter{w: hashW}
		hw.write([]byte{'['})
		hw.write(snap.TenantJSON)
		hw.write([]byte(",["))
		for ri, rtJSON := range snap.ConcreteRTJSON {
			if ri > 0 {
				hw.write([]byte{','})
			}
			hw.write(rtJSON)
		}
		hw.write([]byte("],["))
		if hw.err != nil {
			return nil, hw.err
		}
	}

	var wildReadState, wildWriteState roleWildFPOpState
	wildReadState.wildScratch = p.roleWildReadScratch
	wildReadState.itemScratchBits = p.roleItemReadScratch
	wildWriteState.wildScratch = p.roleWildWriteScratch
	wildWriteState.itemScratchBits = p.roleItemWriteScratch

	var wildRead, wildWrite, concRead, concWrite, concReadDelta, concWriteDelta []int32
	var concHeavyBuf, concLightBuf []int32

	for i := 0; i < len(p.events); {
		roleRank := p.events[i].roleID
		end := i + 1
		for end < len(p.events) && p.events[end].roleID == roleRank {
			end++
		}
		roleEvents := p.events[i:end]
		i = end

		roleID := p.roleOrder[roleRank]
		roleName := p.roleTable[roleID]
		roleJSON, err := encode(roleName)
		if err != nil {
			return nil, err
		}

		wildRead = wildRead[:0]
		wildWrite = wildWrite[:0]
		wildReadFull, wildWriteFull := false, false
		hasWild := false
		cStart := 0
		for cStart < len(roleEvents) && roleEvents[cStart].rtID == -1 {
			hasWild = true
			ev := roleEvents[cStart]
			if ev.opFlags&v3OblOpRead != 0 {
				if ev.opFlags&v3OblOpFull != 0 {
					wildReadFull = true
				} else if ev.setID >= 0 {
					wildRead = append(wildRead, ev.setID)
				}
			}
			if ev.opFlags&v3OblOpWrt != 0 {
				if ev.opFlags&v3OblOpFull != 0 {
					wildWriteFull = true
				} else if ev.setID >= 0 {
					wildWrite = append(wildWrite, ev.setID)
				}
			}
			cStart++
		}
		wildRead = dedupSortedInt32(wildRead)
		wildWrite = dedupSortedInt32(wildWrite)
		if wildReadFull {
			wildRead = wildRead[:0]
		}
		if wildWriteFull {
			wildWrite = wildWrite[:0]
		}

		concReadHasHeavy, concWriteHasHeavy := false, false
		needReadBitsForExc, needWriteBitsForExc := false, false
		for j := cStart; j < len(roleEvents); {
			rtRank := roleEvents[j].rtID
			jEnd := j + 1
			for jEnd < len(roleEvents) && roleEvents[jEnd].rtID == rtRank {
				jEnd++
			}
			rtReadFull, rtWriteFull := wildReadFull, wildWriteFull
			rtReadHasSet, rtWriteHasSet := false, false
			rtReadHasHeavy, rtWriteHasHeavy := false, false
			for _, ev := range roleEvents[j:jEnd] {
				if ev.opFlags&v3OblOpRead != 0 && !rtReadFull {
					if ev.opFlags&v3OblOpFull != 0 {
						rtReadFull = true
					} else if ev.setID >= 0 {
						if _, inWild := slices.BinarySearch(wildRead, ev.setID); !inWild {
							rtReadHasSet = true
							if p.heavyIDBySet[ev.setID] >= 0 {
								rtReadHasHeavy = true
							}
						}
					}
				}
				if ev.opFlags&v3OblOpWrt != 0 && !rtWriteFull {
					if ev.opFlags&v3OblOpFull != 0 {
						rtWriteFull = true
					} else if ev.setID >= 0 {
						if _, inWild := slices.BinarySearch(wildWrite, ev.setID); !inWild {
							rtWriteHasSet = true
							if p.heavyIDBySet[ev.setID] >= 0 {
								rtWriteHasHeavy = true
							}
						}
					}
				}
			}
			if !rtReadFull && rtReadHasSet {
				needReadBitsForExc = true
				if rtReadHasHeavy {
					concReadHasHeavy = true
				}
			}
			if !rtWriteFull && rtWriteHasSet {
				needWriteBitsForExc = true
				if rtWriteHasHeavy {
					concWriteHasHeavy = true
				}
			}
			j = jEnd
		}

		wildReadFP := p.prepareWildOpFP(&wildReadState, wildRead, wildReadFull, concReadHasHeavy, needReadBitsForExc)
		wildWriteFP := p.prepareWildOpFP(&wildWriteState, wildWrite, wildWriteFull, concWriteHasHeavy, needWriteBitsForExc)

		roleSummary := V3RoleObligationSummary{
			Role:     roleName,
			RoleJSON: roleJSON,
			HasWild:  hasWild,
		}
		roleIdx := int32(len(snap.Roles))
		if hasWild {
			if wildReadFull {
				roleSummary.WildRead = V3OpPolicyRef{
					FullAccess: true,
					CachedID:   -1,
					JSONLen:    int64(len(fullAccessFieldPolicyJSON)),
				}
			} else {
				sources := collapseSourceIDs(wildRead)
				jLen := wildReadFP.JSONLen()
				roleSummary.WildRead = V3OpPolicyRef{
					FullAccess: false,
					CachedID:   maybeCacheWildPolicy(sources, jLen),
					SourceIDs:  sources,
					JSONLen:    jLen,
				}
			}
			if wildWriteFull {
				roleSummary.WildWrite = V3OpPolicyRef{
					FullAccess: true,
					CachedID:   -1,
					JSONLen:    int64(len(fullAccessFieldPolicyJSON)),
				}
			} else {
				sources := collapseSourceIDs(wildWrite)
				jLen := wildWriteFP.JSONLen()
				roleSummary.WildWrite = V3OpPolicyRef{
					FullAccess: false,
					CachedID:   maybeCacheWildPolicy(sources, jLen),
					SourceIDs:  sources,
					JSONLen:    jLen,
				}
			}
			if rec != nil {
				rec.wildRead[roleName] = wildReadFP
				rec.wildWrite[roleName] = wildWriteFP
			}
			snap.WildRoleCount++
			snap.WildRoleIdxs = append(snap.WildRoleIdxs, roleIdx)
			snap.SumWildFixedItemBytes += V3ObligationItemWrapperBytes +
				int64(len(snap.TenantJSON)) + int64(len(roleJSON)) +
				roleSummary.WildRead.JSONLen + roleSummary.WildWrite.JSONLen
		}

		if hw != nil {
			if roleIdx > 0 {
				hw.write([]byte{','})
			}
			hw.write([]byte{'['})
			hw.write(roleJSON)
			if hasWild {
				hw.write([]byte(`,1,`))
				writeFramedFP(hw, hashNumBuf[:], wildReadFull, wildReadFP)
				hw.write([]byte{','})
				writeFramedFP(hw, hashNumBuf[:], wildWriteFull, wildWriteFP)
			} else {
				hw.write([]byte(`,0,null,null`))
			}
			hw.write([]byte(`,[`))
		}
		ovWritten := 0
		for j := cStart; j < len(roleEvents); {
			rtRank := roleEvents[j].rtID
			jEnd := j + 1
			for jEnd < len(roleEvents) && roleEvents[jEnd].rtID == rtRank {
				jEnd++
			}
			concRead = concRead[:0]
			concWrite = concWrite[:0]
			concReadFull, concWriteFull := wildReadFull, wildWriteFull
			for _, ev := range roleEvents[j:jEnd] {
				if ev.opFlags&v3OblOpRead != 0 {
					if ev.opFlags&v3OblOpFull != 0 {
						concReadFull = true
					} else if ev.setID >= 0 {
						concRead = append(concRead, ev.setID)
					}
				}
				if ev.opFlags&v3OblOpWrt != 0 {
					if ev.opFlags&v3OblOpFull != 0 {
						concWriteFull = true
					} else if ev.setID >= 0 {
						concWrite = append(concWrite, ev.setID)
					}
				}
			}
			j = jEnd

			concRead = dedupSortedInt32(concRead)
			concWrite = dedupSortedInt32(concWrite)
			if concReadFull {
				concRead = concRead[:0]
			}
			if concWriteFull {
				concWrite = concWrite[:0]
			}

			readFP := p.computeOpFP(concReadFull, &wildReadState, concRead, &concHeavyBuf, &concLightBuf)
			writeFP := p.computeOpFP(concWriteFull, &wildWriteState, concWrite, &concHeavyBuf, &concLightBuf)

			if hasWild &&
				concReadFull == wildReadFull &&
				concWriteFull == wildWriteFull &&
				(concReadFull || readFP == wildReadFP) &&
				(concWriteFull || writeFP == wildWriteFP) {
				continue
			}

			concReadDelta = concReadDelta[:0]
			if !concReadFull {
				for _, sid := range concRead {
					if _, inWild := slices.BinarySearch(wildRead, sid); !inWild {
						concReadDelta = append(concReadDelta, sid)
					}
				}
			}
			concWriteDelta = concWriteDelta[:0]
			if !concWriteFull {
				for _, sid := range concWrite {
					if _, inWild := slices.BinarySearch(wildWrite, sid); !inWild {
						concWriteDelta = append(concWriteDelta, sid)
					}
				}
			}

			readJSONLen := int64(len(fullAccessFieldPolicyJSON))
			if !concReadFull {
				readJSONLen = readFP.JSONLen()
			}
			writeJSONLen := int64(len(fullAccessFieldPolicyJSON))
			if !concWriteFull {
				writeJSONLen = writeFP.JSONLen()
			}

			ov := V3ConcreteOverride{
				RTRank:             rtRank,
				ReadFull:           concReadFull,
				WriteFull:          concWriteFull,
				ConcReadSourceIDs:  collapseSourceIDs(concReadDelta),
				ConcWriteSourceIDs: collapseSourceIDs(concWriteDelta),
				ReadJSONLen:        readJSONLen,
				WriteJSONLen:       writeJSONLen,
			}
			if rec != nil {
				ovKey := roleName + "\x00" + snap.ConcreteRTs[rtRank]
				rec.ovRead[ovKey] = readFP
				rec.ovWrite[ovKey] = writeFP
			}
			if hw != nil {
				if ovWritten > 0 {
					hw.write([]byte{','})
				}
				ovWritten++
				hw.write([]byte{'['})
				hw.write(snap.ConcreteRTJSON[rtRank])
				hw.write([]byte{','})
				writeFramedFP(hw, hashNumBuf[:], concReadFull, readFP)
				hw.write([]byte{','})
				writeFramedFP(hw, hashNumBuf[:], concWriteFull, writeFP)
				hw.write([]byte{']'})
			}
			ovIdx := int32(len(roleSummary.Overrides))
			roleSummary.Overrides = append(roleSummary.Overrides, ov)
			snap.OverridesByRTRank[rtRank] = append(snap.OverridesByRTRank[rtRank], V3RTOverrideRef{
				RoleIdx:     roleIdx,
				OverrideIdx: ovIdx,
			})
		}
		if hw != nil {
			hw.write([]byte(`]]`))
			if hw.err != nil {
				return nil, hw.err
			}
		}

		snap.Roles = append(snap.Roles, roleSummary)
	}
	if hw != nil {
		hw.write([]byte(`]]`))
		if hw.err != nil {
			return nil, hw.err
		}
	}

	// Precompute UTF-8 insertion position for "all" among ConcreteRTs, and
	// exact unfiltered item byte/count totals once per tenant so unfiltered
	// responseSize runs in O(tenants) without scanning wildcard roles. Every
	// role with wildcard obligations always retains its "all" entry alongside
	// concrete resource types (ADR-0110 R3).
	allPos := 0
	for allPos < len(snap.ConcreteRTs) && snap.ConcreteRTs[allPos] < "all" {
		allPos++
	}
	snap.AllInsertPos = allPos

	numConcrete := int64(len(snap.ConcreteRTs))
	snap.UnfilteredItemCount = snap.WildRoleCount
	snap.UnfilteredItemBytes = snap.SumWildFixedItemBytes + snap.WildRoleCount*int64(len(`"all"`))
	if numConcrete > 0 {
		snap.UnfilteredItemCount += snap.WildRoleCount * numConcrete
		snap.UnfilteredItemBytes += numConcrete*snap.SumWildFixedItemBytes + snap.WildRoleCount*snap.SumConcreteRTJSONLen
		tenantBase := V3ObligationItemWrapperBytes + int64(len(snap.TenantJSON))
		for rtRank, refs := range snap.OverridesByRTRank {
			rtJSONLen := int64(len(snap.ConcreteRTJSON[rtRank]))
			for _, ref := range refs {
				role := &snap.Roles[ref.RoleIdx]
				ov := &role.Overrides[ref.OverrideIdx]
				if role.HasWild {
					snap.UnfilteredItemBytes += (ov.ReadJSONLen - role.WildRead.JSONLen) + (ov.WriteJSONLen - role.WildWrite.JSONLen)
				} else {
					snap.UnfilteredItemCount++
					snap.UnfilteredItemBytes += tenantBase + int64(len(role.RoleJSON)) + rtJSONLen + ov.ReadJSONLen + ov.WriteJSONLen
				}
			}
		}
	}

	return snap, nil
}

type boundedMergeCursor struct {
	ids []int32
	pos int
	val int32
}

// mergeInternedFieldIDsBounded merges the sorted fieldIDs slices of group using
// a binary min-heap, aborting as soon as distinct output exceeds maxFields or
// total cursor advancements exceed maxWorkSteps.
func (p *v3ObligationsPlan) mergeInternedFieldIDsBounded(group []int32, maxFields, maxWorkSteps int64) ([]int32, int64, bool) {
	heap := make([]boundedMergeCursor, 0, len(group))
	for _, sid := range group {
		ids := p.fieldSets[sid].fieldIDs
		if len(ids) > 0 {
			heap = append(heap, boundedMergeCursor{ids: ids, pos: 0, val: ids[0]})
		}
	}
	if len(heap) == 0 {
		return nil, 0, true
	}
	siftDown := func(i int) {
		n := len(heap)
		for {
			l := 2*i + 1
			if l >= n {
				break
			}
			smallest := l
			if r := l + 1; r < n && heap[r].val < heap[l].val {
				smallest = r
			}
			if heap[i].val <= heap[smallest].val {
				break
			}
			heap[i], heap[smallest] = heap[smallest], heap[i]
			i = smallest
		}
	}
	for i := len(heap)/2 - 1; i >= 0; i-- {
		siftDown(i)
	}

	var out []int32
	var workSteps int64
	lastVal := int32(-1)
	for len(heap) > 0 {
		cur := heap[0].val
		workSteps++
		if workSteps > maxWorkSteps {
			return nil, workSteps, false
		}
		if cur != lastVal {
			if int64(len(out)) >= maxFields {
				return nil, workSteps, false
			}
			out = append(out, cur)
			lastVal = cur
		}
		heap[0].pos++
		if heap[0].pos < len(heap[0].ids) {
			heap[0].val = heap[0].ids[heap[0].pos]
			siftDown(0)
		} else {
			last := len(heap) - 1
			heap[0] = heap[last]
			heap = heap[:last]
			if len(heap) > 0 {
				siftDown(0)
			}
		}
	}
	return out, workSteps, true
}

const (
	fpReaderModeRaw    uint8 = 0
	fpReaderModeStream uint8 = 1

	fpStagePrefix uint8 = 0
	fpStageFields uint8 = 1
	fpStageSuffix uint8 = 2
	fpStageDone   uint8 = 3

	fpLoserExhausted = -1
	fpLoserEmpty     = -2
)

type fpLoserCursor struct {
	fields []string
	pos    int
	val    string
}

// V3FieldPolicyReader streams one encoded [V3FieldPolicy] JSON value with
// bounded O(k) cursor state and zero background goroutines. Its
// [V3FieldPolicyReader.Read] method can suspend at any byte boundary, including
// inside a multi-megabyte field string or multi-byte JSON escape sequence.
type V3FieldPolicyReader struct {
	mode uint8
	raw  []byte
	pos  int

	stage uint8

	// Single-source fast path when k == 1.
	singleFields []string
	singlePos    int

	// Resumable Knuth loser tree when k >= 2.
	m       int
	tree    []int
	cursors []fpLoserCursor

	// Active JSON-string encoding state.
	emittedAny     bool
	needComma      bool
	needOpenQuote  bool
	needCloseQuote bool
	curStr         string
	curPos         int
	escBuf         []byte
	escPos         int
	utf8Scratch    [utf8.UTFMax]byte

	// Optional instrumentation pointers for regression tests.
	LongCmps       *int64
	CursorAdvances *int64
}

// NewV3FieldPolicyReader returns a [V3FieldPolicyReader] for one operation of
// a role obligation inside ts. Fast paths stream package-level constants for
// fullAccess or empty whitelists and ts.CachedPolicies[cachedID] when
// concSources is empty and cachedID >= 0.
func NewV3FieldPolicyReader(
	ts *TenantV3ObligationsSnapshot,
	fullAccess bool,
	cachedID int32,
	wildSources, concSources []int32,
) V3FieldPolicyReader {
	var r V3FieldPolicyReader
	r.Reset(ts, fullAccess, cachedID, wildSources, concSources)
	return r
}

// Reset reinitializes r to stream another [V3FieldPolicy], preserving any
// configured instrumentation pointers (LongCmps, CursorAdvances).
func (r *V3FieldPolicyReader) Reset(
	ts *TenantV3ObligationsSnapshot,
	fullAccess bool,
	cachedID int32,
	wildSources, concSources []int32,
) {
	longCmps := r.LongCmps
	cursorAdvances := r.CursorAdvances
	*r = V3FieldPolicyReader{
		LongCmps:       longCmps,
		CursorAdvances: cursorAdvances,
	}

	if fullAccess {
		r.mode = fpReaderModeRaw
		r.raw = fullAccessFieldPolicyJSON
		return
	}
	if len(wildSources) == 0 && len(concSources) == 0 {
		r.mode = fpReaderModeRaw
		r.raw = emptyFieldPolicyJSON
		return
	}
	if len(concSources) == 0 && cachedID >= 0 && int(cachedID) < len(ts.CachedPolicies) {
		r.mode = fpReaderModeRaw
		r.raw = ts.CachedPolicies[cachedID]
		return
	}

	resolveSlice := func(id int32) []string {
		if id >= 0 {
			return ts.FieldSets[id]
		}
		return ts.CollapsedSlices[-1-id]
	}

	totalIDs := len(wildSources) + len(concSources)
	var seen map[int32]struct{}
	if totalIDs > 8 {
		seen = make(map[int32]struct{}, totalIDs)
	}
	var seenSmall [8]int32
	seenSmallLen := 0
	addID := func(id int32) bool {
		if seen != nil {
			if _, dup := seen[id]; dup {
				return false
			}
			seen[id] = struct{}{}
			return true
		}
		for i := range seenSmallLen {
			if seenSmall[i] == id {
				return false
			}
		}
		seenSmall[seenSmallLen] = id
		seenSmallLen++
		return true
	}

	cursors := make([]fpLoserCursor, 0, totalIDs)
	for _, id := range wildSources {
		if !addID(id) {
			continue
		}
		fs := resolveSlice(id)
		if len(fs) > 0 {
			cursors = append(cursors, fpLoserCursor{fields: fs, pos: 0, val: fs[0]})
		}
	}
	for _, id := range concSources {
		if !addID(id) {
			continue
		}
		fs := resolveSlice(id)
		if len(fs) > 0 {
			cursors = append(cursors, fpLoserCursor{fields: fs, pos: 0, val: fs[0]})
		}
	}

	if len(cursors) == 0 {
		r.mode = fpReaderModeRaw
		r.raw = emptyFieldPolicyJSON
		return
	}

	r.mode = fpReaderModeStream
	r.stage = fpStagePrefix
	r.raw = fieldPolicyPrefix
	r.pos = 0

	if len(cursors) == 1 {
		r.singleFields = cursors[0].fields
		r.singlePos = 0
		return
	}

	r.cursors = cursors
	k := len(cursors)
	m := 1 << bits.Len(uint(k-1))
	r.m = m
	r.tree = make([]int, m)
	for i := range r.tree {
		r.tree[i] = fpLoserEmpty
	}
	for c := range m {
		w := fpLoserExhausted
		if c < k {
			w = c
		}
		for node := (m + c) >> 1; node >= 1; node >>= 1 {
			opp := r.tree[node]
			if opp == fpLoserEmpty {
				r.tree[node] = w
				w = fpLoserEmpty
				break
			}
			if r.loserLess(opp, w) {
				r.tree[node] = w
				w = opp
			}
		}
		if w != fpLoserEmpty {
			r.tree[0] = w
		}
	}
}

func (r *V3FieldPolicyReader) loserLess(a, b int) bool {
	if a == fpLoserExhausted {
		return false
	}
	if b == fpLoserExhausted {
		return true
	}
	va, vb := r.cursors[a].val, r.cursors[b].val
	if r.LongCmps != nil && len(va) >= 1<<16 && len(vb) >= 1<<16 {
		*r.LongCmps++
	}
	if cmp := strings.Compare(va, vb); cmp != 0 {
		return cmp < 0
	}
	return a < b
}

func (r *V3FieldPolicyReader) replay(leaf int, exhausted bool) {
	w := leaf
	if exhausted {
		w = fpLoserExhausted
	}
	for node := (r.m + leaf) >> 1; node >= 1; node >>= 1 {
		opp := r.tree[node]
		if r.loserLess(opp, w) {
			r.tree[node] = w
			w = opp
		}
	}
	r.tree[0] = w
}

func (r *V3FieldPolicyReader) nextField() (string, bool) {
	if r.singleFields != nil {
		if r.singlePos >= len(r.singleFields) {
			return "", false
		}
		s := r.singleFields[r.singlePos]
		r.singlePos++
		if r.CursorAdvances != nil {
			*r.CursorAdvances++
		}
		return s, true
	}
	if len(r.tree) == 0 || r.tree[0] == fpLoserExhausted {
		return "", false
	}
	curVal := r.cursors[r.tree[0]].val
	for r.tree[0] != fpLoserExhausted && r.cursors[r.tree[0]].val == curVal {
		c := r.tree[0]
		if r.CursorAdvances != nil {
			*r.CursorAdvances++
		}
		nextPos := r.cursors[c].pos + 1
		if nextPos < len(r.cursors[c].fields) {
			r.cursors[c].pos = nextPos
			r.cursors[c].val = r.cursors[c].fields[nextPos]
			r.replay(c, false)
		} else {
			r.replay(c, true)
		}
	}
	return curVal, true
}

// Read implements [io.Reader], writing up to len(dst) bytes of the encoded
// [V3FieldPolicy] into dst.
func (r *V3FieldPolicyReader) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if r.mode == fpReaderModeRaw {
		if r.pos >= len(r.raw) {
			return 0, io.EOF
		}
		n := copy(dst, r.raw[r.pos:])
		r.pos += n
		return n, nil
	}

	written := 0
	for written < len(dst) {
		switch r.stage {
		case fpStagePrefix:
			n := copy(dst[written:], r.raw[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.raw) {
				r.stage = fpStageFields
			}

		case fpStageFields:
			if r.escPos < len(r.escBuf) {
				n := copy(dst[written:], r.escBuf[r.escPos:])
				r.escPos += n
				written += n
				continue
			}
			if r.needComma {
				dst[written] = ','
				written++
				r.needComma = false
				continue
			}
			if r.needOpenQuote {
				dst[written] = '"'
				written++
				r.needOpenQuote = false
				continue
			}
			if r.curPos < len(r.curStr) {
				written += r.writeCurStringBytes(dst[written:])
				continue
			}
			if r.needCloseQuote {
				dst[written] = '"'
				written++
				r.needCloseQuote = false
				continue
			}
			next, ok := r.nextField()
			if !ok {
				r.stage = fpStageSuffix
				r.raw = fieldPolicySuffix
				r.pos = 0
				continue
			}
			r.needComma = r.emittedAny
			r.emittedAny = true
			r.needOpenQuote = true
			r.needCloseQuote = true
			r.curStr = next
			r.curPos = 0

		case fpStageSuffix:
			n := copy(dst[written:], r.raw[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.raw) {
				r.stage = fpStageDone
			}

		case fpStageDone:
			if written == 0 {
				return 0, io.EOF
			}
			return written, nil
		}
	}
	return written, nil
}

var (
	escQuote     = []byte(`\"`)
	escBackslash = []byte(`\\`)
)

func (r *V3FieldPolicyReader) writeCurStringBytes(dst []byte) int {
	written := 0
	s := r.curStr
	for written < len(dst) && r.curPos < len(s) {
		b := s[r.curPos]
		if b < utf8.RuneSelf {
			switch {
			case b == '"':
				r.curPos++
				written += r.emitEsc(dst[written:], escQuote)
			case b == '\\':
				r.curPos++
				written += r.emitEsc(dst[written:], escBackslash)
			case b < 0x20:
				r.curPos++
				written += r.emitEsc(dst[written:], ctrlJSONEsc[b])
			default:
				// Fast copy of safe ASCII span.
				start := r.curPos
				limit := start + (len(dst) - written)
				if limit > len(s) {
					limit = len(s)
				}
				i := start + 1
				for i < limit {
					c := s[i]
					if c >= utf8.RuneSelf || c == '"' || c == '\\' || c < 0x20 {
						break
					}
					i++
				}
				n := copy(dst[written:], s[start:i])
				r.curPos += n
				written += n
			}
			continue
		}
		rn, size := utf8.DecodeRuneInString(s[r.curPos:])
		switch {
		case rn == utf8.RuneError && size == 1:
			r.curPos++
			written += r.emitEsc(dst[written:], invalidUTF8JSONEsc)
		case rn == '\u2028':
			r.curPos += size
			written += r.emitEsc(dst[written:], lineSepJSONEsc)
		case rn == '\u2029':
			r.curPos += size
			written += r.emitEsc(dst[written:], paraSepJSONEsc)
		default:
			if len(dst)-written >= size {
				copy(dst[written:], s[r.curPos:r.curPos+size])
				r.curPos += size
				written += size
			} else {
				copy(r.utf8Scratch[:size], s[r.curPos:r.curPos+size])
				r.curPos += size
				written += r.emitEsc(dst[written:], r.utf8Scratch[:size])
			}
		}
	}
	return written
}

func (r *V3FieldPolicyReader) emitEsc(dst, esc []byte) int {
	n := copy(dst, esc)
	if n < len(esc) {
		r.escBuf = esc
		r.escPos = n
	} else {
		r.escBuf = nil
		r.escPos = 0
	}
	return n
}
