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
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"math/bits"
	"slices"
	"strings"

	"authz-agent/internal/legacyvalue"
)

// V3Whitelist is the whitelist block of a [V3FieldPolicy] in the v3
// obligations export (ADR-0110 R3).
type V3Whitelist struct {
	FullAccess bool     `json:"fullAccess"`
	Fields     []string `json:"fields"`
}

// V3FieldPolicy is the read or write policy of a [V3RoleObligation].
type V3FieldPolicy struct {
	Whitelist V3Whitelist `json:"whitelist"`
}

// V3RoleObligation is one item of the v3 obligations export (ADR-0110 R3).
type V3RoleObligation struct {
	ResourceType string        `json:"resourceType"`
	Read         V3FieldPolicy `json:"read"`
	Write        V3FieldPolicy `json:"write"`
	TenantID     string        `json:"tenantId"`
	Role         string        `json:"role"`
}

const (
	// v3OblFixedTemplateBytes is the exact byte length of the constant JSON
	// wrapper in encode(V3RoleObligation):
	// {"resourceType":,"read":{"whitelist":{"fullAccess":,"fields":[]}},"write":{"whitelist":{"fullAccess":,"fields":[]}},"tenantId":,"role":}
	v3OblFixedTemplateBytes int64 = 136

	v3OblOpRead uint8 = 1 << 0
	v3OblOpWrt  uint8 = 1 << 1
	v3OblOpFull uint8 = 1 << 2

	v3HeavyWeightThreshold      int64 = 65536
	v3MaxBitsetBytes            int64 = 8 << 20
	v3MaxAtomLUTBytes           int64 = 8 << 20
	v3MaxHeavyLenCacheEntries         = 65536
	v3MaxHeavyLenCacheKeyBytes  int64 = 2 << 20
	v3MaxUnionBitsCacheBytes    int64 = 8 << 20
	v3UniformRunMinAtoms              = 64
	v3SmallWildSharedHeavyLimit       = 256
	v3ProllyTargetMask                = 7
	v3ProllyMaxChunk                  = 32
	v3MaxOverlapEntries               = 4096
	v3MaxCompSplitDepth               = 1
)

type v3UniformAtomRun struct {
	wordStart    int
	wordEnd      int
	slotLen      int64
	lastWordMask uint64
}

type ownerFP struct {
	id int32
	fp V3FieldSetFingerprint
}

type wildOverlapMaskEntry struct {
	unmaskedUnique V3FieldSetFingerprint
	unmaskedShared V3FieldSetFingerprint
}

type lightFPOverlap struct {
	overlapTotal V3FieldSetFingerprint
	unique       []ownerFP
	atoms        []ownerFP
}

var emptyLightFPOverlap = &lightFPOverlap{}

func (o *lightFPOverlap) memBytes() int64 {
	if o == nil || o == emptyLightFPOverlap {
		return 0
	}
	return v3FPSizeBytes + 48 + int64(cap(o.unique)+cap(o.atoms))*(v3FPSizeBytes+8)
}

type fidMult struct {
	fid  int32
	mult int64
}

type collapsedLightUnion struct {
	fieldIDs []int32
	fields   []string
	slotLen  int64
	fp       V3FieldSetFingerprint
	overlap  *lightFPOverlap
}

type v3FieldSet struct {
	fields   []string
	slotLen  int64
	fieldIDs []int32
}

type v3OblEvent struct {
	roleID  int32
	rtID    int32 // -1 for wildcard "all", >= 0 for concrete RT
	setID   int32 // -1 when empty or FULL_ACCESS
	opFlags uint8
}

type v3ObligationsPlan struct {
	tenantJSON []byte

	roleTable    []string
	roleJSONLen  []int64
	roleOrder    []int32
	roleRankByID []int32

	rtTable          []string // canonical spelling per concrete folded RT
	rtJSONLen        []int64
	allConcreteRTs   []int32 // sorted by UTF-8 byte order of rtTable[id]
	rtRankByID       []int32
	sumConcreteRTLen int64

	fieldSets        []v3FieldSet
	fieldSetIndex    map[uint64][]int32
	fieldSetRoleUses []int32 // distinct roles referencing each fieldSet (populated by prepareFieldSetsAndHeavyBitsets)

	events []v3OblEvent

	// Lazy map-free interned fields (populated only for multiSetRefs >= 2).
	fieldTable   []string
	fieldSlotLen []int64

	// Heavy-set bitset state (shared fields compressed into Venn atoms,
	// partitioned into connected components with mixed-length tail atoms packed
	// in words 0..mixedWords-1 and >=64-atom uniform-length runs word-aligned).
	heavyIDBySet       []int32 // setID -> heavyIdx, or -1
	heavySetIDs        []int32 // heavyIdx -> setID
	heavyUniqueSlotLen []int64
	heavySharedSlotLen []int64    // precomputed exact shared-atom slot sum per single heavy set
	heavyBitset        [][]uint64 // nil for zero-atom heavy sets (heavyComp[h] == -1)
	heavyComp          []int32    // heavyIdx -> compID (>=0) or -1 if zero shared atoms
	numComps           int
	compMixedWordStart []int
	compMixedWordEnd   []int
	compFirstWordMask  []uint64
	compLastWordMask   []uint64
	compUniformRuns    [][]v3UniformAtomRun
	numAtoms           int
	numAtomSlots       int         // words * 64 (sizes wildLightState.atomOverlap)
	mixedAtomSlotLen   []int64     // length numMixedAtoms (only for mixed-tail LUT / fallback)
	atomNibbleSum      [][16]int64 // 4-bit nibble LUT over mixed-tail atoms when <= v3MaxAtomLUTBytes
	heavyFieldOwner    []int32     // fieldID -> heavyIdx (>=0), -1-atomIdx (<0), or math.MinInt32
	words              int

	// Bounded caches (maxUnionBitsCacheBytes overrideable in tests).
	maxUnionBitsCacheBytes   int64
	heavySlotLenCache        map[string]int64
	heavySlotLenKeyBytes     int64
	compSharedSlotLenCache   map[string]int64
	compSharedKeyBytes       int64
	wildOnlySlotLenCache     map[string]int64
	wildOnlyKeyBytes         int64
	wildLightComboIDByKey    map[string]int32
	wildLightComboKeyBytes   int64
	collapsedLightCache      map[string]collapsedLightUnion
	collapsedLightCacheBytes int64
	prollyLeafCache          map[string]int32
	prollyInnerCache         map[string]int32
	prollyNodes              []collapsedLightUnion
	prollyCacheBytes         int64
	unionBitsCache           map[string][]uint64
	unionBitsCacheBytes      int64
	wildMaterializations     int64
	concMaterializations     int64
	wildOnlyCacheHits        int64
	excLightCacheHits        int64
	collapsedLightCacheHits  int64
	prollyCacheHits          int64
	stringMergeLongCmps      int64
	wildLightUniqueChecks    int64

	// Snapshot fingerprint tables (populated only when computeFP is true).
	computeFP                   bool
	fieldFPCache                []fieldFPCacheEntry
	fieldFPComputes             int64
	collapsedMaterializedFields int64
	heavyCountWorkUnits         int64
	heavyCountORAborts          int64
	heavyCountScanAborts        int64
	atomFPAdds                  int64
	compMaskFPCacheHits         int64
	wildOverlapFPCacheHits      int64
	wildMaskFPCacheHits         int64
	wildOverlapMaskCacheHits    int64
	wildConcAtomCacheHits       int64
	wildOverlapEntryVisits      int64
	setFP                       []V3FieldSetFingerprint
	setFPReady                  []bool
	setOverlapFP                []*lightFPOverlap
	setOverlapFPReady           []bool
	setOverlapFPBytes           int64
	wildOverlapFPCache          map[string]*lightFPOverlap
	wildOverlapFPCacheBytes     int64
	lastWildOverlapKey          string
	lastWildOverlap             *lightFPOverlap
	wildMaskFPCache             map[string]V3FieldSetFingerprint
	wildMaskFPKeyBytes          int64
	lastWildMaskKey             string
	lastWildMaskFP              V3FieldSetFingerprint
	wildOverlapMaskCache        map[string]wildOverlapMaskEntry
	wildOverlapMaskKeyBytes     int64
	lastWildOverlapMaskKey      string
	lastWildOverlapMask         wildOverlapMaskEntry
	wildConcAtomCache           map[string]V3FieldSetFingerprint
	wildConcAtomKeyBytes        int64
	prollyDupScratch            []fidMult
	prollyNotBaseScratch        []int32
	heavyUniqueFP               []V3FieldSetFingerprint
	heavySharedFP               []V3FieldSetFingerprint
	heavySharedAtomCount        []int64
	atomFP                      []V3FieldSetFingerprint
	wordAtomFP                  []V3FieldSetFingerprint
	compAllAtomFP               []V3FieldSetFingerprint
	compAtomCount               []int64
	compSplitLeftBits           []uint64
	compSplitRightBits          []uint64
	compMaskFPCache             map[string]V3FieldSetFingerprint
	compMaskFPBytes             int64
	compMaskKeyBuf              []byte
	compHalfSeen                map[uint64]struct{}
	heavyFPCache                map[string]V3FieldSetFingerprint
	heavyFPKeyBytes             int64
	compSharedFPCache           map[string]V3FieldSetFingerprint
	compSharedFPKeyBytes        int64
	wildOnlyFPCache             map[string]V3FieldSetFingerprint
	wildOnlyFPKeyBytes          int64

	// Strictly separate scratch buffers (never aliased).
	roleWildReadScratch  []uint64
	roleWildWriteScratch []uint64
	roleItemReadScratch  []uint64
	roleItemWriteScratch []uint64
	compScratchBits      []uint64
	compGroupHead        []int32
	compGroupNext        []int32
	compActive           []int32
	compMembersBuf       []int32
	concCompMergedBuf    []int32
}

// MeasureTenantV3Obligations computes the exact v3 obligations response item
// byte count and item count for tenant across domainDocs without buffering
// encoded items. When tolerant is true, non-array documents and malformed
// elements are skipped while valid sibling elements are kept. When shouldStop
// is non-nil and returns true for an intermediate or final lower bound,
// measurement stops early and returns exceeded = true.
func MeasureTenantV3Obligations(
	tenant string,
	domainDocs [][]byte,
	tolerant bool,
	shouldStop func(itemBytes, itemCount int64) bool,
) (itemBytes, itemCount int64, exceeded bool, err error) {
	return measureTenantV3ObligationsWithCacheCap(tenant, domainDocs, tolerant, shouldStop, v3MaxUnionBitsCacheBytes)
}

func measureTenantV3ObligationsWithCacheCap(
	tenant string,
	domainDocs [][]byte,
	tolerant bool,
	shouldStop func(itemBytes, itemCount int64) bool,
	unionCacheCap int64,
) (itemBytes, itemCount int64, exceeded bool, err error) {
	p, exceeded, err := buildV3ObligationsPlan(tenant, domainDocs, tolerant, shouldStop, 0, unionCacheCap)
	if err != nil || exceeded || p == nil || len(p.events) == 0 {
		return 0, 0, exceeded, err
	}
	return p.measure(shouldStop)
}

// BuildTenantV3Obligations builds the v3 encoded obligation items for tenant
// across domainDocs in deterministic (role, resourceType) UTF-8 byte order.
// When maxBytes > 0 and the encoded items would exceed maxBytes, it stops
// before materializing the exceeding item and returns (nil, itemBytes,
// itemCount, true, nil), where itemBytes and itemCount are the partial totals
// accumulated prior to stopping (or 0, 0 when stopped during planning).
func BuildTenantV3Obligations(
	tenant string,
	domainDocs [][]byte,
	tolerant bool,
	maxBytes int64,
) (items [][]byte, itemBytes, itemCount int64, exceeded bool, err error) {
	return buildTenantV3ObligationsWithCacheCap(tenant, domainDocs, tolerant, maxBytes, v3MaxUnionBitsCacheBytes)
}

func buildTenantV3ObligationsWithCacheCap(
	tenant string,
	domainDocs [][]byte,
	tolerant bool,
	maxBytes int64,
	unionCacheCap int64,
) (items [][]byte, itemBytes, itemCount int64, exceeded bool, err error) {
	p, exceeded, err := buildV3ObligationsPlan(tenant, domainDocs, tolerant, nil, maxBytes, unionCacheCap)
	if err != nil {
		return nil, 0, 0, false, err
	}
	if exceeded {
		return nil, 0, 0, true, nil
	}
	if p == nil || len(p.events) == 0 {
		return [][]byte{}, 0, 0, false, nil
	}
	return p.build(maxBytes)
}

type decodedV3Obl struct {
	rt         string
	rawRoles   json.RawMessage
	opFlags    uint8
	fullAccess bool
	fields     []string
}

// decodeV3ObligationElement decodes a single stored obligation JSON object for
// v3 obligation sizing and export. Both MeasureTenantV3Obligations and
// BuildTenantV3Obligations share this decoder so tolerant and strict behavior
// agree byte-for-byte.
func decodeV3ObligationElement(elem []byte) (decodedV3Obl, error) {
	members, ok := scanJSONObjectMap(elem)
	if !ok {
		return decodedV3Obl{}, errors.New("obligation element is not a JSON object")
	}
	rawRT, present := members["resourceType"]
	if !present || isNull(rawRT) {
		return decodedV3Obl{}, errors.New("obligation resourceType is required")
	}
	var rt string
	if err := json.Unmarshal(rawRT, &rt); err != nil {
		return decodedV3Obl{}, errors.New("obligation resourceType must be a string")
	}
	if strings.TrimFunc(rt, blankOrSpace) == "" {
		return decodedV3Obl{}, errors.New("obligation resourceType is blank")
	}

	rawOp, present := members["fieldPolicyOperation"]
	if !present || isNull(rawOp) {
		return decodedV3Obl{}, errors.New("obligation fieldPolicyOperation is required")
	}
	var opStr string
	if err := json.Unmarshal(rawOp, &opStr); err != nil {
		return decodedV3Obl{}, errors.New("obligation fieldPolicyOperation must be a string")
	}
	var opFlags uint8
	switch opStr {
	case fieldPolicyOpRead:
		opFlags = v3OblOpRead
	case fieldPolicyOpWrite:
		opFlags = v3OblOpWrt
	case fieldPolicyOpAll:
		opFlags = v3OblOpRead | v3OblOpWrt
	default:
		return decodedV3Obl{}, fmt.Errorf("invalid fieldPolicyOperation %q", opStr)
	}

	rawType, present := members["fieldPolicyType"]
	if !present || isNull(rawType) {
		return decodedV3Obl{}, errors.New("obligation fieldPolicyType is required")
	}
	var typeStr string
	if err := json.Unmarshal(rawType, &typeStr); err != nil {
		return decodedV3Obl{}, errors.New("obligation fieldPolicyType must be a string")
	}
	fullAccess := false
	switch typeStr {
	case fieldPolicyTypeWhitelist:
	case fieldPolicyTypeFullAccess:
		fullAccess = true
		opFlags |= v3OblOpFull
	default:
		return decodedV3Obl{}, fmt.Errorf("invalid fieldPolicyType %q", typeStr)
	}

	rawRoles, present := members["roles"]
	if !present || isNull(rawRoles) {
		return decodedV3Obl{}, errors.New("obligation roles is required")
	}
	if err := validateNonEmptyStringArray(rawRoles, "roles"); err != nil {
		return decodedV3Obl{}, err
	}

	var fields []string
	if rawFields, present := members["fields"]; present && !isNull(rawFields) {
		var err error
		fields, err = decodeStrictStringArray(rawFields, "fields")
		if err != nil {
			return decodedV3Obl{}, err
		}
		if fullAccess {
			fields = nil
		} else if len(fields) > 0 {
			slices.Sort(fields)
			fields = slices.Compact(fields)
		}
	}

	return decodedV3Obl{
		rt:         rt,
		rawRoles:   rawRoles,
		opFlags:    opFlags,
		fullAccess: fullAccess,
		fields:     fields,
	}, nil
}

// validateNonEmptyStringArray checks that raw is a non-empty JSON array of
// non-null strings without allocating a []string slice or calling
// json.Unmarshal. Caller must have already verified json.Valid on the
// enclosing document.
func validateNonEmptyStringArray(raw json.RawMessage, name string) error {
	count := 0
	var elemErr error
	isArray, _ := scanJSONArrayElements(raw, func(elem []byte) bool {
		trimmed := bytes.TrimSpace(elem)
		if len(trimmed) < 2 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
			elemErr = fmt.Errorf("obligation %s element must be a string", name)
			return false
		}
		count++
		return true
	})
	if !isArray {
		return fmt.Errorf("obligation %s must be a JSON array", name)
	}
	if elemErr != nil {
		return elemErr
	}
	if count == 0 {
		return fmt.Errorf("obligation %s must not be empty", name)
	}
	return nil
}

func decodeStrictStringArray(raw json.RawMessage, name string) ([]string, error) {
	var out []string
	var elemErr error
	isArray, _ := scanJSONArrayElements(raw, func(elem []byte) bool {
		trimmed := bytes.TrimSpace(elem)
		var s string
		if isNull(trimmed) || json.Unmarshal(trimmed, &s) != nil {
			elemErr = fmt.Errorf("obligation %s element must be a string", name)
			return false
		}
		out = append(out, s)
		return true
	})
	if !isArray {
		return nil, fmt.Errorf("obligation %s must be a JSON array", name)
	}
	if elemErr != nil {
		return nil, elemErr
	}
	return out, nil
}

func buildV3ObligationsPlan(
	tenant string,
	domainDocs [][]byte,
	tolerant bool,
	shouldStop func(itemBytes, itemCount int64) bool,
	maxBytes int64,
	unionCacheCap int64,
) (*v3ObligationsPlan, bool, error) {
	return buildV3ObligationsPlanWithOptions(tenant, domainDocs, tolerant, shouldStop, maxBytes, unionCacheCap, false)
}

func buildV3ObligationsPlanWithOptions(
	tenant string,
	domainDocs [][]byte,
	tolerant bool,
	shouldStop func(itemBytes, itemCount int64) bool,
	maxBytes int64,
	unionCacheCap int64,
	includeMaskedWildcards bool,
) (*v3ObligationsPlan, bool, error) {
	tenantJSON, err := encode(tenant)
	if err != nil {
		return nil, false, err
	}
	// Guaranteed lower bound per emitted V3RoleObligation item:
	// fixedTemplateBytes + len(tenantJSON) + 2 (rt "") + 2 (role "") + 4 (true) + 4 (true).
	minItemBytes := v3OblFixedTemplateBytes + int64(len(tenantJSON)) + 12

	p := &v3ObligationsPlan{
		tenantJSON:             tenantJSON,
		fieldSetIndex:          make(map[uint64][]int32),
		maxUnionBitsCacheBytes: unionCacheCap,
		heavySlotLenCache:      make(map[string]int64),
		compSharedSlotLenCache: make(map[string]int64),
		wildOnlySlotLenCache:   make(map[string]int64),
		wildLightComboIDByKey:  make(map[string]int32),
		collapsedLightCache:    make(map[string]collapsedLightUnion),
		prollyLeafCache:        make(map[string]int32),
		prollyInnerCache:       make(map[string]int32),
		prollyNodes:            []collapsedLightUnion{{}},
		unionBitsCache:         make(map[string][]uint64),
	}

	roleIndex := make(map[string]int32)
	rtIndex := make(map[string]int32) // folded concrete RT -> rtID
	var elemRoleSeenGen []int32
	var elemGen int32

	for _, doc := range domainDocs {
		if len(bytes.TrimSpace(doc)) == 0 {
			if tolerant {
				continue
			}
			return nil, false, errors.New("obligation document is empty")
		}
		if !json.Valid(doc) {
			if tolerant {
				continue
			}
			return nil, false, errors.New("obligation document is not valid JSON")
		}
		var docErr error
		earlyExceeded := false
		isArray, _ := scanJSONArrayElements(doc, func(elem []byte) bool {
			d, err := decodeV3ObligationElement(elem)
			if err != nil {
				if tolerant {
					return true
				}
				docErr = err
				return false
			}

			var rtID int32 = -1
			folded := legacyvalue.Fold(d.rt)
			if folded != "all" {
				if id, ok := rtIndex[folded]; ok {
					rtID = id
					if d.rt < p.rtTable[id] {
						p.rtTable[id] = d.rt
					}
				} else {
					rtID = int32(len(p.rtTable))
					rtIndex[folded] = rtID
					p.rtTable = append(p.rtTable, d.rt)
				}
			}

			var setID int32 = -1
			if !d.fullAccess && len(d.fields) > 0 {
				setID = p.internFieldSet(d.fields)
			}

			elemGen++
			scanJSONArrayElements(d.rawRoles, func(re []byte) bool {
				var role string
				_ = json.Unmarshal(bytes.TrimSpace(re), &role)
				roleID, ok := roleIndex[role]
				if !ok {
					roleID = int32(len(p.roleTable))
					roleIndex[role] = roleID
					p.roleTable = append(p.roleTable, role)
					elemRoleSeenGen = append(elemRoleSeenGen, 0)
					nRoles := int64(len(p.roleTable))
					lbBytes := nRoles * minItemBytes
					if shouldStop != nil && shouldStop(lbBytes, nRoles) {
						earlyExceeded = true
						return false
					}
					if maxBytes > 0 && lbBytes > maxBytes {
						earlyExceeded = true
						return false
					}
				}
				if elemRoleSeenGen[roleID] == elemGen {
					return true
				}
				elemRoleSeenGen[roleID] = elemGen
				p.events = append(p.events, v3OblEvent{
					roleID:  roleID,
					rtID:    rtID,
					setID:   setID,
					opFlags: d.opFlags,
				})
				return true
			})
			return !earlyExceeded
		})
		if docErr != nil {
			return nil, false, docErr
		}
		if earlyExceeded {
			return nil, true, nil
		}
		if !isArray {
			if tolerant {
				continue
			}
			return nil, false, errors.New("obligation document is not a JSON array")
		}
	}

	if len(p.events) == 0 {
		return p, false, nil
	}

	// Sort roles and concrete resource types in UTF-8 byte order.
	p.roleOrder = make([]int32, len(p.roleTable))
	p.roleJSONLen = make([]int64, len(p.roleTable))
	for i, r := range p.roleTable {
		p.roleOrder[i] = int32(i)
		p.roleJSONLen[i] = jsonEncodedLen(r)
	}
	slices.SortFunc(p.roleOrder, func(a, b int32) int {
		return strings.Compare(p.roleTable[a], p.roleTable[b])
	})
	p.roleRankByID = make([]int32, len(p.roleTable))
	for rank, id := range p.roleOrder {
		p.roleRankByID[id] = int32(rank)
	}

	p.allConcreteRTs = make([]int32, len(p.rtTable))
	p.rtJSONLen = make([]int64, len(p.rtTable))
	for i, rt := range p.rtTable {
		p.allConcreteRTs[i] = int32(i)
		l := jsonEncodedLen(rt)
		p.rtJSONLen[i] = l
		p.sumConcreteRTLen += l
	}
	slices.SortFunc(p.allConcreteRTs, func(a, b int32) int {
		return strings.Compare(p.rtTable[a], p.rtTable[b])
	})
	p.rtRankByID = make([]int32, len(p.rtTable))
	for rank, id := range p.allConcreteRTs {
		p.rtRankByID[id] = int32(rank)
	}

	// Remap events to (roleRank, rtRank) with wildcard rtRank == -1, then sort in place.
	for i := range p.events {
		ev := &p.events[i]
		ev.roleID = p.roleRankByID[ev.roleID]
		if ev.rtID >= 0 {
			ev.rtID = p.rtRankByID[ev.rtID]
		}
	}
	slices.SortFunc(p.events, func(a, b v3OblEvent) int {
		if a.roleID != b.roleID {
			if a.roleID < b.roleID {
				return -1
			}
			return 1
		}
		if a.rtID != b.rtID {
			if a.rtID < b.rtID {
				return -1
			}
			return 1
		}
		if a.setID < b.setID {
			return -1
		}
		if a.setID > b.setID {
			return 1
		}
		return 0
	})

	// Count refCount and multiSetRefs, lazily intern fields for multiSetRefs >= 2,
	// and build dynamic weight-based heavy-set bitsets.
	p.prepareFieldSetsAndHeavyBitsets(includeMaskedWildcards)

	return p, false, nil
}

func (p *v3ObligationsPlan) internFieldSet(fields []string) int32 {
	h := fnv.New64a()
	var lenBuf [8]byte
	for _, f := range fields {
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(f)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(f))
	}
	key := h.Sum64()
	for _, id := range p.fieldSetIndex[key] {
		if slices.Equal(p.fieldSets[id].fields, fields) {
			return id
		}
	}
	var slotLen int64
	for _, f := range fields {
		slotLen += jsonEncodedLen(f) + 1
	}
	id := int32(len(p.fieldSets))
	p.fieldSets = append(p.fieldSets, v3FieldSet{
		fields:  fields,
		slotLen: slotLen,
	})
	p.fieldSetIndex[key] = append(p.fieldSetIndex[key], id)
	return id
}

func (p *v3ObligationsPlan) prepareFieldSetsAndHeavyBitsets(includeMaskedWildcards bool) {
	nSets := len(p.fieldSets)
	p.heavyIDBySet = make([]int32, nSets)
	for i := range p.heavyIDBySet {
		p.heavyIDBySet[i] = -1
	}
	if nSets == 0 {
		return
	}

	refCount := make([]int32, nSets)
	multiSetRefs := make([]int32, nSets)
	p.fieldSetRoleUses = make([]int32, nSets)
	lastRoleSeen := make([]int32, nSets)
	for i := range lastRoleSeen {
		lastRoleSeen[i] = -1
	}
	var curRoleRank int32
	markRoleUse := func(sid int32) {
		if lastRoleSeen[sid] != curRoleRank {
			lastRoleSeen[sid] = curRoleRank
			p.fieldSetRoleUses[sid]++
		}
	}

	var wildRead, wildWrite, concRead, concWrite, extraConc []int32
	accountConcreteOp := func(wildOp, concOp []int32, wildSolo, wildCombined *int32) {
		concOp = dedupSortedInt32(concOp)
		if len(concOp) == 0 {
			if len(wildOp) > 0 {
				*wildSolo++
			}
			return
		}
		extraConc = extraConc[:0]
		for _, sid := range concOp {
			if _, inWild := slices.BinarySearch(wildOp, sid); !inWild {
				extraConc = append(extraConc, sid)
			}
		}
		combinedLen := len(wildOp) + len(extraConc)
		for _, sid := range extraConc {
			refCount[sid]++
			markRoleUse(sid)
			if combinedLen >= 2 {
				multiSetRefs[sid]++
			}
		}
		if len(extraConc) > 0 {
			if len(wildOp) > 0 {
				*wildCombined++
			}
		} else if len(wildOp) > 0 {
			*wildSolo++
		}
	}

	for i := 0; i < len(p.events); {
		roleRank := p.events[i].roleID
		curRoleRank = roleRank
		end := i + 1
		for end < len(p.events) && p.events[end].roleID == roleRank {
			end++
		}
		roleEvents := p.events[i:end]
		i = end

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

		// Count concrete exception RTs and their set combinations without
		// scanning wildRead/wildWrite per concrete RT.
		var wildReadSolo, wildReadCombined, wildWriteSolo, wildWriteCombined int32
		excCount := 0
		for j := cStart; j < len(roleEvents); {
			rtRank := roleEvents[j].rtID
			jEnd := j + 1
			for jEnd < len(roleEvents) && roleEvents[jEnd].rtID == rtRank {
				jEnd++
			}
			excCount++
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
			if !concReadFull {
				accountConcreteOp(wildRead, concRead, &wildReadSolo, &wildReadCombined)
			}
			if !concWriteFull {
				accountConcreteOp(wildWrite, concWrite, &wildWriteSolo, &wildWriteCombined)
			}
			j = jEnd
		}

		if hasWild {
			if !wildReadFull && len(wildRead) > 0 && wildReadSolo == 0 && wildReadCombined == 0 {
				wildReadSolo = 1
			}
			if !wildWriteFull && len(wildWrite) > 0 && wildWriteSolo == 0 && wildWriteCombined == 0 {
				wildWriteSolo = 1
			}
		}

		if total := wildReadSolo + wildReadCombined; total > 0 {
			multi := wildReadCombined
			if len(wildRead) >= 2 {
				multi += wildReadSolo
			}
			for _, sid := range wildRead {
				refCount[sid] += total
				markRoleUse(sid)
				multiSetRefs[sid] += multi
			}
		}
		if total := wildWriteSolo + wildWriteCombined; total > 0 {
			multi := wildWriteCombined
			if len(wildWrite) >= 2 {
				multi += wildWriteSolo
			}
			for _, sid := range wildWrite {
				refCount[sid] += total
				markRoleUse(sid)
				multiSetRefs[sid] += multi
			}
		}
	}

	// Lazy map-free k-way interning ONLY for sets with multiSetRefs[id] >= 2.
	var internSetIDs []int32
	for id := range nSets {
		if multiSetRefs[id] >= 2 {
			internSetIDs = append(internSetIDs, int32(id))
		}
	}
	if len(internSetIDs) == 0 {
		return
	}
	p.internFieldsKWay(internSetIDs)

	// Select heavy sets by descending work weight within v3MaxBitsetBytes.
	type heavyCand struct {
		setID  int32
		weight int64
	}
	var cands []heavyCand
	for _, sid := range internSetIDs {
		if refCount[sid] < 2 {
			continue
		}
		fs := &p.fieldSets[sid]
		sizeMetric := max(int64(len(fs.fieldIDs)), fs.slotLen/64)
		w := sizeMetric * int64(refCount[sid])
		if w >= v3HeavyWeightThreshold {
			cands = append(cands, heavyCand{setID: sid, weight: w})
		}
	}
	if len(cands) == 0 {
		return
	}
	slices.SortFunc(cands, func(a, b heavyCand) int {
		if a.weight != b.weight {
			if a.weight > b.weight {
				return -1
			}
			return 1
		}
		if a.setID < b.setID {
			return -1
		}
		return 1
	})

	heavyFieldCount := make([]int32, len(p.fieldTable))
	curShared := int64(0)
	for _, cand := range cands {
		fids := p.fieldSets[cand.setID].fieldIDs
		var newShared int64
		for _, fid := range fids {
			if heavyFieldCount[fid] == 1 {
				newShared++
			}
		}
		nextNumHeavy := int64(len(p.heavySetIDs) + 1)
		nextWords := (curShared + newShared + 63) / 64
		if nextNumHeavy*nextWords*8 > v3MaxBitsetBytes {
			continue
		}
		hIdx := int32(len(p.heavySetIDs))
		p.heavyIDBySet[cand.setID] = hIdx
		p.heavySetIDs = append(p.heavySetIDs, cand.setID)
		for _, fid := range fids {
			heavyFieldCount[fid]++
		}
		curShared += newShared
	}
	if len(p.heavySetIDs) == 0 {
		return
	}

	numHeavy := len(p.heavySetIDs)
	p.heavyFieldOwner = make([]int32, len(p.fieldTable))
	for i := range p.heavyFieldOwner {
		p.heavyFieldOwner[i] = math.MinInt32
	}
	p.heavyUniqueSlotLen = make([]int64, numHeavy)
	p.heavyBitset = make([][]uint64, numHeavy)
	p.heavyComp = make([]int32, numHeavy)
	for i := range p.heavyComp {
		p.heavyComp[i] = -1
	}

	// Build CSR membership lists for shared fields (heavyFieldCount[fid] >= 2)
	// in ascending heavyIdx order.
	sharedStart := make([]int32, len(p.fieldTable))
	var totalSharedOcc int32
	for fid, cnt := range heavyFieldCount {
		if cnt >= 2 {
			sharedStart[fid] = totalSharedOcc
			totalSharedOcc += cnt
		}
	}
	sharedCursor := make([]int32, len(p.fieldTable))
	copy(sharedCursor, sharedStart)
	sharedMembers := make([]int32, totalSharedOcc)
	for hIdx, sid := range p.heavySetIDs {
		var uniqueSlots int64
		for _, fid := range p.fieldSets[sid].fieldIDs {
			if heavyFieldCount[fid] == 1 {
				p.heavyFieldOwner[fid] = int32(hIdx)
				uniqueSlots += p.fieldSlotLen[fid]
			} else {
				pos := sharedCursor[fid]
				sharedMembers[pos] = int32(hIdx)
				sharedCursor[fid] = pos + 1
			}
		}
		p.heavyUniqueSlotLen[hIdx] = uniqueSlots
	}

	if totalSharedOcc == 0 {
		return
	}

	// Step 1: compress shared fields into Venn equivalence classes (atoms of
	// identical heavy-set membership).
	type rawAtom struct {
		members []int32
		slotLen int64
	}
	var rawAtoms []rawAtom
	atomIndex := make(map[uint64][]int32)
	rawAtomByFID := make([]int32, len(p.fieldTable))
	var lenBuf [4]byte
	for fid, cnt := range heavyFieldCount {
		if cnt < 2 {
			continue
		}
		members := sharedMembers[sharedStart[fid]:sharedCursor[fid]]
		h := fnv.New64a()
		for _, m := range members {
			binary.LittleEndian.PutUint32(lenBuf[:], uint32(m))
			_, _ = h.Write(lenBuf[:])
		}
		key := h.Sum64()
		foundID := int32(-1)
		for _, aid := range atomIndex[key] {
			if slices.Equal(rawAtoms[aid].members, members) {
				foundID = aid
				break
			}
		}
		if foundID < 0 {
			foundID = int32(len(rawAtoms))
			rawAtoms = append(rawAtoms, rawAtom{members: members, slotLen: p.fieldSlotLen[fid]})
			atomIndex[key] = append(atomIndex[key], foundID)
		} else {
			rawAtoms[foundID].slotLen += p.fieldSlotLen[fid]
		}
		rawAtomByFID[fid] = foundID
	}

	// Step 2: union-find connected components over heavy sets sharing an atom.
	ufParent := make([]int32, numHeavy)
	for i := range ufParent {
		ufParent[i] = int32(i)
	}
	ufFind := func(x int32) int32 {
		for ufParent[x] != x {
			ufParent[x] = ufParent[ufParent[x]]
			x = ufParent[x]
		}
		return x
	}
	heavyHasAtom := make([]bool, numHeavy)
	for _, a := range rawAtoms {
		r0 := ufFind(a.members[0])
		heavyHasAtom[a.members[0]] = true
		for _, m := range a.members[1:] {
			heavyHasAtom[m] = true
			rm := ufFind(m)
			if rm != r0 {
				ufParent[rm] = r0
			}
		}
	}
	rootToComp := make([]int32, numHeavy)
	for i := range rootToComp {
		rootToComp[i] = -1
	}
	for h := range numHeavy {
		if !heavyHasAtom[h] {
			continue
		}
		r := ufFind(int32(h))
		if rootToComp[r] < 0 {
			rootToComp[r] = int32(p.numComps)
			p.numComps++
		}
		p.heavyComp[h] = rootToComp[r]
	}

	// Step 3: partition each component's atoms into tightly packed mixed-length
	// tail atoms (placed in bits 0..numMixedAtoms-1) and word-aligned uniform-
	// length runs (placed starting at word mixedWords so each run sums via
	// zero-write POPCNT with zero LUT memory). Uniform runs are promoted
	// greedily by descending atom count ONLY while the exact padded bitset
	// allocation numSharedHeavy * totalWords * 8 stays <= v3MaxBitsetBytes.
	numSharedHeavy := 0
	for h := range numHeavy {
		if p.heavyComp[h] >= 0 {
			numSharedHeavy++
		}
	}
	compLenCounts := make([]map[int64]int, p.numComps)
	for c := range p.numComps {
		compLenCounts[c] = make(map[int64]int)
	}
	for _, a := range rawAtoms {
		c := p.heavyComp[a.members[0]]
		compLenCounts[c][a.slotLen]++
	}

	type uniformRunCand struct {
		compID  int32
		slotLen int64
		count   int
	}
	var runCands []uniformRunCand
	for c := range p.numComps {
		for sl, cnt := range compLenCounts[c] {
			if cnt >= v3UniformRunMinAtoms {
				runCands = append(runCands, uniformRunCand{
					compID:  int32(c),
					slotLen: sl,
					count:   cnt,
				})
			}
		}
	}
	slices.SortFunc(runCands, func(a, b uniformRunCand) int {
		if a.count != b.count {
			if a.count > b.count {
				return -1
			}
			return 1
		}
		if a.compID != b.compID {
			if a.compID < b.compID {
				return -1
			}
			return 1
		}
		if a.slotLen < b.slotLen {
			return -1
		}
		if a.slotLen > b.slotLen {
			return 1
		}
		return 0
	})

	promotedRuns := make([]map[int64]bool, p.numComps)
	remainingMixedAtoms := len(rawAtoms)
	promotedRunWords := 0
	for _, cand := range runCands {
		nextMixed := remainingMixedAtoms - cand.count
		nextRunWords := promotedRunWords + (cand.count+63)/64
		nextTotalWords := (nextMixed+63)/64 + nextRunWords
		if int64(numSharedHeavy)*int64(nextTotalWords)*8 > v3MaxBitsetBytes {
			continue
		}
		if promotedRuns[cand.compID] == nil {
			promotedRuns[cand.compID] = make(map[int64]bool)
		}
		promotedRuns[cand.compID][cand.slotLen] = true
		remainingMixedAtoms = nextMixed
		promotedRunWords = nextRunWords
	}

	mixedStart := make([]int32, p.numComps)
	mixedCursor := make([]int32, p.numComps)
	var curMixedAtom int32
	for c := range p.numComps {
		mixedStart[c] = curMixedAtom
		mixedCursor[c] = curMixedAtom
		for sl, cnt := range compLenCounts[c] {
			if !promotedRuns[c][sl] {
				curMixedAtom += int32(cnt)
			}
		}
	}
	numMixedAtoms := int(curMixedAtom)
	p.mixedAtomSlotLen = make([]int64, numMixedAtoms)

	curWord := (numMixedAtoms + 63) / 64
	p.compUniformRuns = make([][]v3UniformAtomRun, p.numComps)
	runCursors := make([]map[int64]int32, p.numComps)
	var uniformLens []int64
	for c := range p.numComps {
		if len(promotedRuns[c]) == 0 {
			continue
		}
		uniformLens = uniformLens[:0]
		for sl := range promotedRuns[c] {
			uniformLens = append(uniformLens, sl)
		}
		slices.Sort(uniformLens)
		rc := make(map[int64]int32, len(uniformLens))
		runs := make([]v3UniformAtomRun, 0, len(uniformLens))
		for _, sl := range uniformLens {
			cnt := compLenCounts[c][sl]
			runWords := (cnt + 63) / 64
			runStartWord := curWord
			curWord += runWords
			lastMask := ^uint64(0)
			if rem := cnt & 63; rem != 0 {
				lastMask = (uint64(1) << uint(rem)) - 1
			}
			runs = append(runs, v3UniformAtomRun{
				wordStart:    runStartWord,
				wordEnd:      curWord,
				slotLen:      sl,
				lastWordMask: lastMask,
			})
			rc[sl] = int32(runStartWord * 64)
		}
		p.compUniformRuns[c] = runs
		runCursors[c] = rc
	}

	p.numAtoms = len(rawAtoms)
	p.words = curWord
	p.numAtomSlots = curWord * 64

	rawToFinal := make([]int32, len(rawAtoms))
	for rawID, a := range rawAtoms {
		c := p.heavyComp[a.members[0]]
		if !promotedRuns[c][a.slotLen] {
			finalID := mixedCursor[c]
			mixedCursor[c]++
			rawToFinal[rawID] = finalID
			p.mixedAtomSlotLen[finalID] = a.slotLen
		} else {
			finalID := runCursors[c][a.slotLen]
			runCursors[c][a.slotLen] = finalID + 1
			rawToFinal[rawID] = finalID
		}
	}

	p.compMixedWordStart = make([]int, p.numComps)
	p.compMixedWordEnd = make([]int, p.numComps)
	p.compFirstWordMask = make([]uint64, p.numComps)
	p.compLastWordMask = make([]uint64, p.numComps)
	for c := range p.numComps {
		start := int(mixedStart[c])
		end := int(mixedCursor[c])
		if start == end {
			continue
		}
		p.compMixedWordStart[c] = start >> 6
		p.compMixedWordEnd[c] = (end + 63) >> 6
		p.compFirstWordMask[c] = ^uint64(0) << uint(start&63)
		if rem := uint(end & 63); rem == 0 {
			p.compLastWordMask[c] = ^uint64(0)
		} else {
			p.compLastWordMask[c] = (uint64(1) << rem) - 1
		}
	}

	// Record final atom owners on fieldTable, build heavyBitsets for shared
	// heavy sets only (zero-atom sets stay nil), and precompute single-set
	// shared slot sums for O(1) k == 1 component lookups.
	for fid, cnt := range heavyFieldCount {
		if cnt >= 2 {
			p.heavyFieldOwner[fid] = -1 - rawToFinal[rawAtomByFID[fid]]
		}
	}
	p.heavySharedSlotLen = make([]int64, numHeavy)
	for h := range numHeavy {
		if p.heavyComp[h] >= 0 {
			p.heavyBitset[h] = make([]uint64, p.words)
		}
	}
	for rawID, a := range rawAtoms {
		finalID := rawToFinal[rawID]
		w := finalID >> 6
		bit := uint64(1) << (uint(finalID) & 63)
		for _, h := range a.members {
			p.heavyBitset[h][w] |= bit
			p.heavySharedSlotLen[h] += a.slotLen
		}
	}

	// Step 4: build byte-budgeted 4-bit nibble LUT over mixed-tail atoms only
	// (uniform runs sum directly via POPCNT) and allocate strictly separate
	// per-op scratch and O(k) grouper buffers.
	if numMixedAtoms > 0 {
		numNibbles := (numMixedAtoms + 3) / 4
		if int64(numNibbles)*16*8 <= v3MaxAtomLUTBytes {
			lut := make([][16]int64, numNibbles)
			for ni := range numNibbles {
				base := ni * 4
				for mask := 1; mask < 16; mask++ {
					lsb := bits.TrailingZeros(uint(mask))
					prev := lut[ni][mask&(mask-1)]
					if base+lsb < numMixedAtoms {
						lut[ni][mask] = prev + p.mixedAtomSlotLen[base+lsb]
					} else {
						lut[ni][mask] = prev
					}
				}
			}
			p.atomNibbleSum = lut
		}
	}

	p.roleWildReadScratch = make([]uint64, p.words)
	p.roleWildWriteScratch = make([]uint64, p.words)
	p.roleItemReadScratch = make([]uint64, p.words)
	p.roleItemWriteScratch = make([]uint64, p.words)
	p.compScratchBits = make([]uint64, p.words)
	p.compGroupHead = make([]int32, p.numComps)
	for i := range p.compGroupHead {
		p.compGroupHead[i] = -1
	}
	p.compGroupNext = make([]int32, numHeavy)
}

// mergeSortedStringSlices merges sorted string slices using a Knuth loser tree
// so advancing the minimum cursor never compares unchanged sibling cursors.
// onUnique is called once per distinct string in ascending UTF-8 order; if
// onCursor is non-nil, it is called for every input slice index holding that
// string.
func mergeSortedStringSlices(sets [][]string, longCmps *int64, onUnique func(val string), onCursor func(idx int)) {
	type cursor struct {
		origIdx int
		fields  []string
		pos     int
		val     string
	}
	cursors := make([]cursor, 0, len(sets))
	for i, fs := range sets {
		if len(fs) == 0 {
			continue
		}
		cursors = append(cursors, cursor{origIdx: i, fields: fs, pos: 0, val: fs[0]})
	}
	k := len(cursors)
	if k == 0 {
		return
	}
	if k == 1 {
		origIdx := cursors[0].origIdx
		for _, s := range cursors[0].fields {
			onUnique(s)
			if onCursor != nil {
				onCursor(origIdx)
			}
		}
		return
	}

	const (
		loserExhausted = -1
		loserEmpty     = -2
	)
	m := 1 << bits.Len(uint(k-1))
	tree := make([]int, m)
	for i := range tree {
		tree[i] = loserEmpty
	}
	less := func(a, b int) bool {
		if a == loserExhausted {
			return false
		}
		if b == loserExhausted {
			return true
		}
		va, vb := cursors[a].val, cursors[b].val
		if longCmps != nil && len(va) >= 1<<16 && len(vb) >= 1<<16 {
			*longCmps++
		}
		if cmp := strings.Compare(va, vb); cmp != 0 {
			return cmp < 0
		}
		return a < b
	}
	for c := range m {
		w := loserExhausted
		if c < k {
			w = c
		}
		for node := (m + c) >> 1; node >= 1; node >>= 1 {
			opp := tree[node]
			if opp == loserEmpty {
				tree[node] = w
				w = loserEmpty
				break
			}
			if less(opp, w) {
				tree[node] = w
				w = opp
			}
		}
		if w != loserEmpty {
			tree[0] = w
		}
	}
	replay := func(leaf int, exhausted bool) {
		w := leaf
		if exhausted {
			w = loserExhausted
		}
		for node := (m + leaf) >> 1; node >= 1; node >>= 1 {
			opp := tree[node]
			if less(opp, w) {
				tree[node] = w
				w = opp
			}
		}
		tree[0] = w
	}

	for tree[0] != loserExhausted {
		curVal := cursors[tree[0]].val
		onUnique(curVal)
		for tree[0] != loserExhausted && cursors[tree[0]].val == curVal {
			c := tree[0]
			if onCursor != nil {
				onCursor(cursors[c].origIdx)
			}
			nextPos := cursors[c].pos + 1
			if nextPos < len(cursors[c].fields) {
				cursors[c].pos = nextPos
				cursors[c].val = cursors[c].fields[nextPos]
				replay(c, false)
			} else {
				replay(c, true)
			}
		}
	}
}

// internFieldsKWay builds fieldTable, fieldSlotLen, and per-set sorted
// fieldIDs via a zero-map k-way loser-tree merge over already-sorted []string
// slices.
func (p *v3ObligationsPlan) internFieldsKWay(setIDs []int32) {
	sets := make([][]string, 0, len(setIDs))
	nonEmptyIDs := make([]int32, 0, len(setIDs))
	for _, sid := range setIDs {
		fs := &p.fieldSets[sid]
		if len(fs.fields) == 0 {
			continue
		}
		fs.fieldIDs = make([]int32, 0, len(fs.fields))
		sets = append(sets, fs.fields)
		nonEmptyIDs = append(nonEmptyIDs, sid)
	}
	var curFID int32
	mergeSortedStringSlices(sets, &p.stringMergeLongCmps, func(curVal string) {
		curFID = int32(len(p.fieldTable))
		p.fieldTable = append(p.fieldTable, curVal)
		p.fieldSlotLen = append(p.fieldSlotLen, jsonEncodedLen(curVal)+1)
	}, func(idx int) {
		sid := nonEmptyIDs[idx]
		p.fieldSets[sid].fieldIDs = append(p.fieldSets[sid].fieldIDs, curFID)
	})
}

// wildLightState holds one op's wildcard-light collapsed set and its optional
// heavy-overlap summary for the current role.
type wildLightState struct {
	fieldIDs []int32  // non-empty when interned
	fields   []string // non-empty when uninterned
	slotLen  int64

	// Heavy-overlap summary (populated ONLY when roleOpUsesHeavy && len > 0).
	overlapReady      bool
	disjointSlotBytes int64
	uniqueOverlap     []int64 // indexed by heavyIdx
	touchedUniqueH    []int32
	atomOverlap       []int64 // indexed by atomIdx
	touchedAtoms      []int32
	denseSharedBits   []uint64
	hasDenseShared    bool
}

func (w *wildLightState) empty() bool {
	return len(w.fieldIDs) == 0 && len(w.fields) == 0
}

func (w *wildLightState) resetOverlap() {
	w.overlapReady = false
	w.disjointSlotBytes = 0
	for _, h := range w.touchedUniqueH {
		w.uniqueOverlap[h] = 0
	}
	w.touchedUniqueH = w.touchedUniqueH[:0]
	for _, a := range w.touchedAtoms {
		w.atomOverlap[a] = 0
	}
	w.touchedAtoms = w.touchedAtoms[:0]
	w.hasDenseShared = false
}

func (w *wildLightState) containsFieldID(fid int32, fieldTable []string) bool {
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

func (w *wildLightState) containsString(s string, fieldTable []string) bool {
	if len(w.fields) > 0 {
		if _, ok := slices.BinarySearch(w.fields, s); ok {
			return true
		}
	}
	if len(w.fieldIDs) > 0 {
		fid, ok := slices.BinarySearch(fieldTable, s)
		if !ok {
			return false
		}
		_, found := slices.BinarySearch(w.fieldIDs, int32(fid))
		return found
	}
	return false
}

type roleWildOpState struct {
	fullAccess              bool
	wildHeavy               []int32 // heavy indices (sorted, unique)
	wildSharedHeavy         []int32 // subset of wildHeavy with p.heavyComp[h] >= 0
	wildHeavyKey            string
	wildSharedHeavyKey      string
	wildHeavySlots          int64
	wildHeavyBits           []uint64
	wildHeavyBitsReady      bool
	wildTotalSlots          int64
	wildLightUnmaskedUnique int64
	wildLightUnmaskedShared int64
	wildFieldsBytes         int64
	wildLightIDs            []int32 // light setIDs (sorted, unique)
	wildLightKey            string
	wildLightComboTag       string // 4-byte interned combo ID for wildLightKey (or "")
	wildLight               wildLightState
	roleOpUsesHvy           bool
	wildScratch             []uint64
	itemScratchBits         []uint64
	itemScratchConcKey      string
	excHeavyDeltaCache      map[string]int64
	excHeavyDeltaKeyBytes   int64
	excLightSlotCache       map[string]int64
	excLightSlotKeyBytes    int64
	wildCompSlots           map[int32]int64
	wildCompMembers         map[int32][]int32
	wildCompReady           bool
}

func resetWildOp(st *roleWildOpState, wildFull bool, concHasHeavy bool) {
	st.fullAccess = wildFull
	st.wildHeavy = st.wildHeavy[:0]
	st.wildSharedHeavy = st.wildSharedHeavy[:0]
	st.wildLightIDs = st.wildLightIDs[:0]
	st.wildHeavyKey = ""
	st.wildSharedHeavyKey = ""
	st.wildHeavySlots = 0
	st.wildHeavyBits = nil
	st.wildHeavyBitsReady = false
	st.wildTotalSlots = 0
	st.wildLightUnmaskedUnique = 0
	st.wildLightUnmaskedShared = 0
	st.wildFieldsBytes = 0
	st.wildLightKey = ""
	st.wildLightComboTag = ""
	st.wildLight.fieldIDs = nil
	st.wildLight.fields = nil
	st.wildLight.slotLen = 0
	st.wildLight.resetOverlap()
	st.roleOpUsesHvy = !wildFull && concHasHeavy
	st.itemScratchConcKey = ""
	if len(st.excHeavyDeltaCache) > 0 {
		clear(st.excHeavyDeltaCache)
	}
	st.excHeavyDeltaKeyBytes = 0
	if len(st.excLightSlotCache) > 0 {
		clear(st.excLightSlotCache)
	}
	st.excLightSlotKeyBytes = 0
	if len(st.wildCompSlots) > 0 {
		clear(st.wildCompSlots)
	}
	if len(st.wildCompMembers) > 0 {
		clear(st.wildCompMembers)
	}
	st.wildCompReady = false
}

func cacheExcLightSlot(st *roleWildOpState, key string, slots int64) {
	if len(st.excLightSlotCache) >= v3MaxHeavyLenCacheEntries ||
		st.excLightSlotKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	if st.excLightSlotCache == nil {
		st.excLightSlotCache = make(map[string]int64)
	}
	st.excLightSlotCache[key] = slots
	st.excLightSlotKeyBytes += int64(len(key))
}

func (p *v3ObligationsPlan) internWildLightComboTag(wildLightKey string) string {
	if wildLightKey == "" {
		return ""
	}
	id, ok := p.wildLightComboIDByKey[wildLightKey]
	if !ok {
		if len(p.wildLightComboIDByKey) >= v3MaxHeavyLenCacheEntries ||
			p.wildLightComboKeyBytes+int64(len(wildLightKey)) > v3MaxHeavyLenCacheKeyBytes {
			return ""
		}
		id = int32(len(p.wildLightComboIDByKey))
		p.wildLightComboIDByKey[wildLightKey] = id
		p.wildLightComboKeyBytes += int64(len(wildLightKey))
	}
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], uint32(id))
	return string(buf[:])
}

func cacheExcHeavyDelta(st *roleWildOpState, key string, slots int64) {
	if len(st.excHeavyDeltaCache) >= v3MaxHeavyLenCacheEntries ||
		st.excHeavyDeltaKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	if st.excHeavyDeltaCache == nil {
		st.excHeavyDeltaCache = make(map[string]int64)
	}
	st.excHeavyDeltaCache[key] = slots
	st.excHeavyDeltaKeyBytes += int64(len(key))
}

func (p *v3ObligationsPlan) ensureWildCompMembers(st *roleWildOpState) {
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

func (p *v3ObligationsPlan) ensureWildHeavyBits(st *roleWildOpState) []uint64 {
	if st.wildHeavyBitsReady {
		return st.wildHeavyBits
	}
	st.wildHeavyBitsReady = true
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

func (p *v3ObligationsPlan) prepareWildOp(
	st *roleWildOpState,
	wildSets []int32,
	wildFull bool,
	concHasHeavy bool,
	needBitsForExc bool,
) (wildFieldsBytes int64) {
	resetWildOp(st, wildFull, concHasHeavy)

	if wildFull || len(wildSets) == 0 {
		return 0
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

	// Fast O(1) path for wildcard-only bytes when no unmasked concrete
	// exception adds sets for this operation.
	if !needBitsForExc {
		if len(st.wildHeavy) > 0 {
			if len(st.wildLightIDs) == 0 {
				if cached, ok := p.heavySlotLenCache[st.wildHeavyKey]; ok {
					st.wildHeavySlots = cached
					st.wildTotalSlots = cached
					st.wildFieldsBytes = slotToFieldsBytes(cached)
					return st.wildFieldsBytes
				}
			} else {
				comboKey := "H" + st.wildHeavyKey + "|" + st.wildLightKey
				if cached, ok := p.wildOnlySlotLenCache[comboKey]; ok {
					p.wildOnlyCacheHits++
					st.wildTotalSlots = cached
					st.wildFieldsBytes = slotToFieldsBytes(cached)
					return st.wildFieldsBytes
				}
			}
		} else if len(st.wildLightIDs) >= 2 {
			if cached, ok := p.wildOnlySlotLenCache["W"+st.wildLightKey]; ok {
				p.wildOnlyCacheHits++
				st.wildTotalSlots = cached
				st.wildFieldsBytes = slotToFieldsBytes(cached)
				return st.wildFieldsBytes
			}
		}
	}

	// Resolve wildcard heavy slots lazily without constructing full-width
	// unionBits until wildLight or concLight actually queries shared atoms.
	if len(st.wildHeavy) > 0 {
		if cached, ok := p.heavySlotLenCache[st.wildHeavyKey]; ok {
			st.wildHeavySlots = cached
		} else {
			st.wildHeavySlots = p.computeHeavySlotLen(st.wildHeavy)
			p.cacheHeavySlotLen(st.wildHeavyKey, st.wildHeavySlots)
		}
	}

	// Build wildLightBase for every non-empty wildLight.
	if len(st.wildLightIDs) == 1 {
		fs := &p.fieldSets[st.wildLightIDs[0]]
		if len(fs.fieldIDs) > 0 {
			st.wildLight.fieldIDs = fs.fieldIDs
			st.wildLight.fields = nil
		} else {
			st.wildLight.fieldIDs = nil
			st.wildLight.fields = fs.fields
		}
		st.wildLight.slotLen = fs.slotLen
	} else if len(st.wildLightIDs) >= 2 {
		p.collapseLightSets(&st.wildLight, st.wildLightIDs)
	}
	if needBitsForExc && len(st.wildLightIDs) > 0 {
		st.wildLightComboTag = p.internWildLightComboTag(st.wildLightKey)
	}

	// Precompute heavy-overlap summary ONLY when wildLightBase is non-empty AND
	// this (role, op) touches at least one heavy set.
	if !st.wildLight.empty() && st.roleOpUsesHvy {
		p.precomputeWildLightOverlap(&st.wildLight)
		var unmaskedUnique int64
		if len(st.wildHeavy) == 0 {
			for _, h := range st.wildLight.touchedUniqueH {
				p.wildLightUniqueChecks++
				unmaskedUnique += st.wildLight.uniqueOverlap[h]
			}
		} else {
			for _, h := range st.wildLight.touchedUniqueH {
				p.wildLightUniqueChecks++
				if _, active := slices.BinarySearch(st.wildHeavy, h); !active {
					unmaskedUnique += st.wildLight.uniqueOverlap[h]
				}
			}
		}
		st.wildLightUnmaskedUnique = unmaskedUnique

		var unmaskedShared int64
		if len(st.wildLight.touchedAtoms) > 0 {
			if len(st.wildSharedHeavy) == 0 {
				for _, a := range st.wildLight.touchedAtoms {
					unmaskedShared += st.wildLight.atomOverlap[a]
				}
			} else {
				wildBits := p.ensureWildHeavyBits(st)
				unmaskedShared = p.unmaskedWildLightSharedSlots(&st.wildLight, wildBits, nil)
			}
		}
		st.wildLightUnmaskedShared = unmaskedShared
	}

	// Compute wildcard-only total slot bytes.
	var totalSlots int64
	if len(st.wildHeavy) == 0 {
		totalSlots = st.wildLight.slotLen
		if len(st.wildLightIDs) >= 2 {
			p.cacheWildOnlySlotLen("W"+st.wildLightKey, totalSlots)
		}
	} else {
		totalSlots = st.wildHeavySlots
		if !st.wildLight.empty() {
			totalSlots += st.wildLight.disjointSlotBytes + st.wildLightUnmaskedUnique + st.wildLightUnmaskedShared
		}
		if len(st.wildLightIDs) > 0 {
			comboKey := "H" + st.wildHeavyKey + "|" + st.wildLightKey
			p.cacheWildOnlySlotLen(comboKey, totalSlots)
		}
	}
	st.wildTotalSlots = totalSlots
	st.wildFieldsBytes = slotToFieldsBytes(totalSlots)
	return st.wildFieldsBytes
}

type prollyItem struct {
	nodeID int32 // < 0: single set (-1-sid), > 0: cached prollyNodes[nodeID], 0: uncached
	union  collapsedLightUnion
}

func splitmix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func (p *v3ObligationsPlan) resolveCollapsedLightUnion(setIDs []int32) collapsedLightUnion {
	u, _, _ := p.resolveCollapsedLightUnionWithMeta(setIDs)
	return u
}

func (p *v3ObligationsPlan) resolveCollapsedLightUnionWithMeta(setIDs []int32) (collapsedLightUnion, string, V3FieldSetFingerprint) {
	internedCount := 0
	var maxRoleUses int32
	for _, sid := range setIDs {
		if len(p.fieldSets[sid].fieldIDs) > 0 {
			internedCount++
			if int(sid) < len(p.fieldSetRoleUses) && p.fieldSetRoleUses[sid] > maxRoleUses {
				maxRoleUses = p.fieldSetRoleUses[sid]
			}
		}
	}
	isLowReuse := func(sid int32) bool {
		if int(sid) >= len(p.fieldSetRoleUses) {
			return false
		}
		ru := p.fieldSetRoleUses[sid]
		return ru <= 1 || ru*4 <= maxRoleUses
	}
	coreInternedCount := 0
	lowReuseCount := 0
	var coreFields, lowReuseFields, lowReuseWork int64
	for _, sid := range setIDs {
		if n := int64(len(p.fieldSets[sid].fieldIDs)); n > 0 {
			if isLowReuse(sid) {
				lowReuseCount++
				lowReuseFields += n
				ru := int64(p.fieldSetRoleUses[sid])
				if ru < 1 {
					ru = 1
				}
				lowReuseWork += ru * n
			} else {
				coreInternedCount++
				coreFields += n
			}
		}
	}
	// Peel small low-reuse interned additions (single-role or low-reuse pair/group
	// sets) into the tail when their reuse-weighted tail work stays within the
	// shared core size, preserving identical cache keys across roles without
	// peeling high-absolute-reuse groups.
	peelLowReuse := coreInternedCount > 0 && lowReuseCount > 0 &&
		lowReuseFields*4 <= coreFields && lowReuseWork <= coreFields
	if !peelLowReuse && internedCount == len(setIDs) {
		u, key := p.resolveCollapsedInternedWithKey(setIDs)
		return u, key, u.fp
	}
	if internedCount == 0 {
		var u collapsedLightUnion
		p.forEachUniqueFieldString(setIDs, func(s string) {
			u.fields = append(u.fields, s)
			slot := jsonEncodedLen(s) + 1
			u.slotLen += slot
			if p.computeFP {
				u.fp.Add(v3FieldFPWithSlot(s, slot))
			}
		})
		return u, "", V3FieldSetFingerprint{}
	}

	coreCount := internedCount
	if peelLowReuse {
		coreCount = coreInternedCount
	}
	internedIDs := make([]int32, 0, coreCount)
	uninternedIDs := make([]int32, 0, len(setIDs)-coreCount)
	for _, sid := range setIDs {
		isCore := len(p.fieldSets[sid].fieldIDs) > 0 && (!peelLowReuse || !isLowReuse(sid))
		if isCore {
			internedIDs = append(internedIDs, sid)
		} else {
			uninternedIDs = append(uninternedIDs, sid)
		}
	}

	var uInt collapsedLightUnion
	var internedKey string
	if len(internedIDs) == 1 {
		sid := internedIDs[0]
		fs := &p.fieldSets[sid]
		uInt = collapsedLightUnion{fieldIDs: fs.fieldIDs, slotLen: fs.slotLen}
		if p.computeFP {
			uInt.fp = p.fieldSetFP(sid)
			if len(p.heavySetIDs) > 0 {
				uInt.overlap = p.fieldSetOverlapFP(sid)
			}
		}
		internedKey = encodeInt32Key(internedIDs)
	} else {
		uInt, internedKey = p.resolveCollapsedInternedWithKey(internedIDs)
	}

	var unFields []string
	if len(uninternedIDs) == 1 {
		unFields = p.fieldSets[uninternedIDs[0]].fields
	} else {
		p.forEachUniqueFieldString(uninternedIDs, func(s string) {
			unFields = append(unFields, s)
		})
	}
	return p.mergeInternedAndUninterned(uInt, unFields), internedKey, uInt.fp
}

// mergeInternedAndUninterned carries forward uInt.slotLen, uInt.fp, and
// uInt.overlap without re-scanning or copying uInt.fieldIDs, storing only
// genuinely new uninterned strings in fields so fieldIDs and fields remain
// strictly disjoint.
func (p *v3ObligationsPlan) mergeInternedAndUninterned(uInt collapsedLightUnion, unFields []string) collapsedLightUnion {
	totalSlot := uInt.slotLen
	totalFP := uInt.fp
	var extra []string
	for _, us := range unFields {
		if _, found := slices.BinarySearchFunc(uInt.fieldIDs, us, func(fid int32, target string) int {
			return strings.Compare(p.fieldTable[fid], target)
		}); found {
			continue
		}
		extra = append(extra, us)
		slot := jsonEncodedLen(us) + 1
		totalSlot += slot
		if p.computeFP {
			p.fieldFPComputes++
			totalFP.Add(v3FieldFPWithSlot(us, slot))
		}
	}
	return collapsedLightUnion{
		fieldIDs: uInt.fieldIDs,
		fields:   extra,
		slotLen:  totalSlot,
		fp:       totalFP,
		overlap:  uInt.overlap,
	}
}

func (p *v3ObligationsPlan) makeLeafProllyItem(sid int32) prollyItem {
	fs := &p.fieldSets[sid]
	u := collapsedLightUnion{fieldIDs: fs.fieldIDs, slotLen: fs.slotLen}
	if p.computeFP {
		u.fp = p.fieldSetFP(sid)
		if len(p.heavySetIDs) > 0 {
			u.overlap = p.fieldSetOverlapFP(sid)
		}
	}
	return prollyItem{nodeID: -1 - sid, union: u}
}

func (p *v3ObligationsPlan) mergeInternedLeafChunk(sids []int32) collapsedLightUnion {
	if !p.computeFP {
		var u collapsedLightUnion
		p.forEachUniqueFieldID(sids, func(fid int32) {
			u.fieldIDs = append(u.fieldIDs, fid)
			u.slotLen += p.fieldSlotLen[fid]
		})
		return u
	}
	items := make([]prollyItem, len(sids))
	for i, sid := range sids {
		items[i] = p.makeLeafProllyItem(sid)
	}
	return p.mergeProllyItems(items)
}

func shrinkForCache(u collapsedLightUnion) collapsedLightUnion {
	if cap(u.fieldIDs) > len(u.fieldIDs)+len(u.fieldIDs)/4 {
		cp := make([]int32, len(u.fieldIDs))
		copy(cp, u.fieldIDs)
		u.fieldIDs = cp
	}
	return u
}

func (p *v3ObligationsPlan) resolveCollapsedInterned(internedIDs []int32) collapsedLightUnion {
	u, _ := p.resolveCollapsedInternedWithKey(internedIDs)
	return u
}

func (p *v3ObligationsPlan) resolveCollapsedInternedWithKey(internedIDs []int32) (collapsedLightUnion, string) {
	if len(internedIDs) == 1 {
		return p.makeLeafProllyItem(internedIDs[0]).union, encodeInt32Key(internedIDs)
	}
	capBytes := p.maxUnionBitsCacheBytes
	if capBytes <= 0 {
		capBytes = v3MaxUnionBitsCacheBytes
	}
	topCap := capBytes / 2
	prollyCap := capBytes - topCap

	key := encodeInt32Key(internedIDs)
	if cached, ok := p.collapsedLightCache[key]; ok {
		p.collapsedLightCacheHits++
		return cached, key
	}

	var u collapsedLightUnion
	if len(internedIDs) <= v3ProllyMaxChunk {
		u = p.mergeInternedLeafChunk(internedIDs)
	} else {
		u = p.resolveProllyInterned(internedIDs, prollyCap)
	}

	minBaseBytes := int64(len(key)) + int64(len(u.fieldIDs))*4
	if p.computeFP {
		minBaseBytes += v3FPSizeBytes
	}
	if len(p.collapsedLightCache) < v3MaxHeavyLenCacheEntries &&
		p.collapsedLightCacheBytes+minBaseBytes <= topCap {
		stored := shrinkForCache(u)
		baseBytes := int64(len(key)) + int64(cap(stored.fieldIDs))*4
		if p.computeFP {
			baseBytes += v3FPSizeBytes
		}
		ovBytes := stored.overlap.memBytes()
		if p.collapsedLightCacheBytes+baseBytes+ovBytes <= topCap {
			p.collapsedLightCache[key] = stored
			p.collapsedLightCacheBytes += baseBytes + ovBytes
			return stored, key
		} else if ovBytes > 0 && p.collapsedLightCacheBytes+baseBytes <= topCap {
			storedNoOv := stored
			storedNoOv.overlap = nil
			p.collapsedLightCache[key] = storedNoOv
			p.collapsedLightCacheBytes += baseBytes
		}
	}
	return u, key
}

func (p *v3ObligationsPlan) resolveProllyInterned(internedIDs []int32, prollyCap int64) collapsedLightUnion {
	storeNode := func(cache map[string]int32, key string, u collapsedLightUnion) int32 {
		if len(p.prollyNodes) >= v3MaxHeavyLenCacheEntries {
			return 0
		}
		minBaseBytes := int64(len(key)) + int64(len(u.fieldIDs))*4 + 32
		if p.computeFP {
			minBaseBytes += v3FPSizeBytes
		}
		if p.prollyCacheBytes+minBaseBytes > prollyCap {
			return 0
		}
		stored := shrinkForCache(u)
		baseBytes := int64(len(key)) + int64(cap(stored.fieldIDs))*4 + 32
		if p.computeFP {
			baseBytes += v3FPSizeBytes
		}
		ovBytes := stored.overlap.memBytes()
		entryBytes := baseBytes + ovBytes
		if p.prollyCacheBytes+entryBytes > prollyCap {
			if ovBytes == 0 || p.prollyCacheBytes+baseBytes > prollyCap {
				return 0
			}
			stored.overlap = nil
			entryBytes = baseBytes
		}
		nid := int32(len(p.prollyNodes))
		p.prollyNodes = append(p.prollyNodes, stored)
		cache[key] = nid
		p.prollyCacheBytes += entryBytes
		return nid
	}

	// Level 0: content-defined chunking over sorted interned setIDs.
	items := make([]prollyItem, 0, len(internedIDs)/4+1)
	for start := 0; start < len(internedIDs); {
		end := start
		for end < len(internedIDs) {
			sid := internedIDs[end]
			end++
			if end-start >= v3ProllyMaxChunk || splitmix64(uint64(sid))&v3ProllyTargetMask == 0 {
				break
			}
		}
		if end-start == 1 {
			items = append(items, p.makeLeafProllyItem(internedIDs[start]))
		} else {
			chunk := internedIDs[start:end]
			ckey := encodeInt32Key(chunk)
			if nid, ok := p.prollyLeafCache[ckey]; ok {
				p.prollyCacheHits++
				items = append(items, prollyItem{nodeID: nid, union: p.prollyNodes[nid]})
			} else {
				u := p.mergeInternedLeafChunk(chunk)
				nid := storeNode(p.prollyLeafCache, ckey, u)
				items = append(items, prollyItem{nodeID: nid, union: u})
			}
		}
		start = end
	}

	resolveInnerChunk := func(chunk []prollyItem) prollyItem {
		if len(chunk) == 1 {
			return chunk[0]
		}
		allCached := true
		for _, it := range chunk {
			if it.nodeID == 0 {
				allCached = false
				break
			}
		}
		var ckey string
		if allCached {
			buf := make([]byte, len(chunk)*4)
			for i, it := range chunk {
				binary.LittleEndian.PutUint32(buf[i*4:], uint32(it.nodeID))
			}
			ckey = string(buf)
			if nid, ok := p.prollyInnerCache[ckey]; ok {
				p.prollyCacheHits++
				return prollyItem{nodeID: nid, union: p.prollyNodes[nid]}
			}
		}
		u := p.mergeProllyItems(chunk)
		var nid int32
		if allCached {
			nid = storeNode(p.prollyInnerCache, ckey, u)
		}
		return prollyItem{nodeID: nid, union: u}
	}

	// Level d >= 1: content-defined chunking over nodeIDs until <= v3ProllyMaxChunk.
	for len(items) > v3ProllyMaxChunk {
		next := make([]prollyItem, 0, len(items)/4+1)
		for start := 0; start < len(items); {
			end := start
			for end < len(items) {
				nid := items[end].nodeID
				end++
				if end-start >= v3ProllyMaxChunk ||
					(nid != 0 && splitmix64(uint64(nid))&v3ProllyTargetMask == 0) {
					break
				}
			}
			next = append(next, resolveInnerChunk(items[start:end]))
			start = end
		}
		if len(next) == len(items) {
			// Guaranteed geometric shrinkage when every item cut at length 1.
			paired := make([]prollyItem, 0, (len(items)+1)/2)
			for start := 0; start < len(items); start += 2 {
				end := min(start+2, len(items))
				paired = append(paired, resolveInnerChunk(items[start:end]))
			}
			next = paired
		}
		items = next
	}

	if len(items) == 1 {
		return items[0].union
	}
	return p.mergeProllyItems(items)
}

func (p *v3ObligationsPlan) mergeProllyItems(items []prollyItem) collapsedLightUnion {
	if len(items) == 1 {
		return items[0].union
	}

	baseIdx := 0
	totalInputLen := 0
	for i := range items {
		n := len(items[i].union.fieldIDs)
		totalInputLen += n
		if n > len(items[baseIdx].union.fieldIDs) {
			baseIdx = i
		}
	}
	initCap := min(totalInputLen, len(p.fieldTable))

	if !p.computeFP {
		if len(items) == 2 {
			a := items[0].union.fieldIDs
			b := items[1].union.fieldIDs
			out := make([]int32, 0, initCap)
			var totalSlot int64
			i, j := 0, 0
			for i < len(a) && j < len(b) {
				switch {
				case a[i] < b[j]:
					out = append(out, a[i])
					totalSlot += p.fieldSlotLen[a[i]]
					i++
				case b[j] < a[i]:
					out = append(out, b[j])
					totalSlot += p.fieldSlotLen[b[j]]
					j++
				default:
					out = append(out, a[i])
					totalSlot += p.fieldSlotLen[a[i]]
					i++
					j++
				}
			}
			for ; i < len(a); i++ {
				out = append(out, a[i])
				totalSlot += p.fieldSlotLen[a[i]]
			}
			for ; j < len(b); j++ {
				out = append(out, b[j])
				totalSlot += p.fieldSlotLen[b[j]]
			}
			return collapsedLightUnion{fieldIDs: out, slotLen: totalSlot}
		}

		type cursor struct {
			ids []int32
			pos int
			val int32
		}
		heap := make([]cursor, 0, len(items))
		for _, it := range items {
			ids := it.union.fieldIDs
			if len(ids) > 0 {
				heap = append(heap, cursor{ids: ids, pos: 0, val: ids[0]})
			}
		}
		siftDown := func(i, n int) {
			for {
				l := 2*i + 1
				if l >= n {
					break
				}
				s := l
				if r := l + 1; r < n && heap[r].val < heap[l].val {
					s = r
				}
				if heap[i].val <= heap[s].val {
					break
				}
				heap[i], heap[s] = heap[s], heap[i]
				i = s
			}
		}
		for i := len(heap)/2 - 1; i >= 0; i-- {
			siftDown(i, len(heap))
		}
		u := collapsedLightUnion{fieldIDs: make([]int32, 0, initCap)}
		for len(heap) > 0 {
			cur := heap[0].val
			u.fieldIDs = append(u.fieldIDs, cur)
			u.slotLen += p.fieldSlotLen[cur]
			for len(heap) > 0 && heap[0].val == cur {
				next := heap[0].pos + 1
				if next < len(heap[0].ids) {
					heap[0].pos = next
					heap[0].val = heap[0].ids[next]
					siftDown(0, len(heap))
				} else {
					last := len(heap) - 1
					heap[0] = heap[last]
					heap = heap[:last]
					if len(heap) > 0 {
						siftDown(0, len(heap))
					}
				}
			}
		}
		return u
	}

	// Fingerprint-preserving merge: reuse child fingerprints via exact 1024-bit
	// add-subtract algebra so unique fields are never rehashed (only min(|dups|,
	// |notInBase|) fields call fieldFPForID).
	dupFIDs := p.prollyDupScratch[:0]
	notInBaseFIDs := p.prollyNotBaseScratch[:0]
	out := make([]int32, 0, initCap)

	if len(items) == 2 {
		a := items[baseIdx].union.fieldIDs
		b := items[1-baseIdx].union.fieldIDs
		i, j := 0, 0
		for i < len(a) && j < len(b) {
			switch {
			case a[i] < b[j]:
				out = append(out, a[i])
				i++
			case b[j] < a[i]:
				out = append(out, b[j])
				notInBaseFIDs = append(notInBaseFIDs, b[j])
				j++
			default:
				out = append(out, a[i])
				dupFIDs = append(dupFIDs, fidMult{fid: a[i], mult: 1})
				i++
				j++
			}
		}
		out = append(out, a[i:]...)
		if j < len(b) {
			out = append(out, b[j:]...)
			notInBaseFIDs = append(notInBaseFIDs, b[j:]...)
		}
	} else {
		type cursor struct {
			ids    []int32
			pos    int
			val    int32
			isBase bool
		}
		heap := make([]cursor, 0, len(items))
		for idx, it := range items {
			ids := it.union.fieldIDs
			if len(ids) > 0 {
				heap = append(heap, cursor{ids: ids, pos: 0, val: ids[0], isBase: idx == baseIdx})
			}
		}
		siftDown := func(i, n int) {
			for {
				l := 2*i + 1
				if l >= n {
					break
				}
				s := l
				if r := l + 1; r < n && heap[r].val < heap[l].val {
					s = r
				}
				if heap[i].val <= heap[s].val {
					break
				}
				heap[i], heap[s] = heap[s], heap[i]
				i = s
			}
		}
		for i := len(heap)/2 - 1; i >= 0; i-- {
			siftDown(i, len(heap))
		}
		for len(heap) > 0 {
			cur := heap[0].val
			out = append(out, cur)
			var cnt int64
			inBase := false
			for len(heap) > 0 && heap[0].val == cur {
				cnt++
				if heap[0].isBase {
					inBase = true
				}
				next := heap[0].pos + 1
				if next < len(heap[0].ids) {
					heap[0].pos = next
					heap[0].val = heap[0].ids[next]
					siftDown(0, len(heap))
				} else {
					last := len(heap) - 1
					heap[0] = heap[last]
					heap = heap[:last]
					if len(heap) > 0 {
						siftDown(0, len(heap))
					}
				}
			}
			if cnt >= 2 {
				dupFIDs = append(dupFIDs, fidMult{fid: cur, mult: cnt - 1})
			}
			if !inBase {
				notInBaseFIDs = append(notInBaseFIDs, cur)
			}
		}
	}

	var totalFP V3FieldSetFingerprint
	var overlap *lightFPOverlap
	if len(dupFIDs) <= len(notInBaseFIDs) {
		for i := range items {
			totalFP.Add(items[i].union.fp)
		}
		for _, d := range dupFIDs {
			totalFP.SubMul(p.fieldFPForID(d.fid), d.mult)
		}
		if len(p.heavySetIDs) > 0 {
			overlap = p.mergeLightFPOverlapSumSub(items, dupFIDs)
		}
	} else {
		totalFP = items[baseIdx].union.fp
		for _, fid := range notInBaseFIDs {
			totalFP.Add(p.fieldFPForID(fid))
		}
		if len(p.heavySetIDs) > 0 {
			overlap = p.mergeLightFPOverlapBaseAdd(items[baseIdx].union.overlap, notInBaseFIDs)
		}
	}

	p.prollyDupScratch = dupFIDs[:0]
	p.prollyNotBaseScratch = notInBaseFIDs[:0]

	return collapsedLightUnion{
		fieldIDs: out,
		slotLen:  totalFP.SlotLen,
		fp:       totalFP,
		overlap:  overlap,
	}
}

func (p *v3ObligationsPlan) collapseLightSets(w *wildLightState, setIDs []int32) {
	u := p.resolveCollapsedLightUnion(setIDs)
	w.fieldIDs = u.fieldIDs
	w.fields = u.fields
	w.slotLen = u.slotLen
}

func (p *v3ObligationsPlan) precomputeWildLightOverlap(w *wildLightState) {
	if len(w.uniqueOverlap) < len(p.heavySetIDs) {
		w.uniqueOverlap = make([]int64, len(p.heavySetIDs))
	}
	if p.numAtomSlots > 0 && len(w.atomOverlap) < p.numAtomSlots {
		w.atomOverlap = make([]int64, p.numAtomSlots)
	}
	if p.words > 0 && len(w.denseSharedBits) < p.words {
		w.denseSharedBits = make([]uint64, p.words)
	}
	addShared := func(atomIdx int32, slot int64) {
		if w.atomOverlap[atomIdx] == 0 {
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
		w.atomOverlap[atomIdx] += slot
	}
	classifyFID := func(fid int32) {
		owner := p.heavyFieldOwner[fid]
		switch {
		case owner == math.MinInt32:
			w.disjointSlotBytes += p.fieldSlotLen[fid]
		case owner >= 0:
			if w.uniqueOverlap[owner] == 0 {
				w.touchedUniqueH = append(w.touchedUniqueH, owner)
			}
			w.uniqueOverlap[owner] += p.fieldSlotLen[fid]
		default:
			addShared(-1-owner, p.fieldSlotLen[fid])
		}
	}

	if len(w.fieldIDs) > 0 {
		for _, fid := range w.fieldIDs {
			classifyFID(fid)
		}
	}
	if len(w.fields) > 0 {
		if len(p.fieldTable) == 0 {
			w.disjointSlotBytes += w.slotLen
		} else if len(w.fields)*8 < len(p.fieldTable) {
			for _, f := range w.fields {
				if fid, ok := slices.BinarySearch(p.fieldTable, f); ok {
					classifyFID(int32(fid))
				} else {
					w.disjointSlotBytes += jsonEncodedLen(f) + 1
				}
			}
		} else {
			ti := 0
			for _, f := range w.fields {
				for ti < len(p.fieldTable) && p.fieldTable[ti] < f {
					ti++
				}
				if ti < len(p.fieldTable) && p.fieldTable[ti] == f {
					classifyFID(int32(ti))
					ti++
				} else {
					w.disjointSlotBytes += jsonEncodedLen(f) + 1
				}
			}
		}
	}
	w.overlapReady = true
}

func (p *v3ObligationsPlan) resolveWildUnionBits(key string, heavyIDs []int32, dest []uint64) []uint64 {
	if p.words == 0 {
		return nil
	}
	if cached, ok := p.unionBitsCache[key]; ok {
		return cached
	}
	clear(dest[:p.words])
	for _, h := range heavyIDs {
		src := p.heavyBitset[h]
		for w := range p.words {
			dest[w] |= src[w]
		}
	}
	if cached := p.maybeCacheUnionBits(key, dest[:p.words]); cached != nil {
		return cached
	}
	return dest[:p.words]
}

func (p *v3ObligationsPlan) ensureItemUnionBits(
	wild *roleWildOpState,
	concSharedKey string,
	fullSharedKey string,
	concSharedHeavy []int32,
) []uint64 {
	if p.words == 0 {
		return nil
	}
	if wild.itemScratchConcKey == concSharedKey {
		return wild.itemScratchBits[:p.words]
	}
	if fullSharedKey != "" {
		if cached, ok := p.unionBitsCache[fullSharedKey]; ok {
			return cached
		}
	}
	baseBits := p.ensureWildHeavyBits(wild)
	dst := wild.itemScratchBits[:p.words]
	if len(baseBits) == p.words {
		copy(dst, baseBits)
	} else {
		clear(dst)
	}
	for _, h := range concSharedHeavy {
		src := p.heavyBitset[h]
		for w := range p.words {
			dst[w] |= src[w]
		}
	}
	wild.itemScratchConcKey = concSharedKey
	if fullSharedKey != "" {
		if cached := p.maybeCacheUnionBits(fullSharedKey, dst); cached != nil {
			return cached
		}
	}
	return dst
}

func (p *v3ObligationsPlan) maybeCacheUnionBits(key string, src []uint64) []uint64 {
	entryBytes := int64(len(key)) + int64(len(src))*8
	if p.unionBitsCacheBytes+entryBytes > p.maxUnionBitsCacheBytes {
		return nil
	}
	cp := make([]uint64, len(src))
	copy(cp, src)
	p.unionBitsCache[key] = cp
	p.unionBitsCacheBytes += entryBytes
	return cp
}

func (p *v3ObligationsPlan) cacheHeavySlotLen(key string, slots int64) {
	if len(p.heavySlotLenCache) >= v3MaxHeavyLenCacheEntries ||
		p.heavySlotLenKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	p.heavySlotLenCache[key] = slots
	p.heavySlotLenKeyBytes += int64(len(key))
}

func (p *v3ObligationsPlan) cacheWildOnlySlotLen(key string, slots int64) {
	if len(p.wildOnlySlotLenCache) >= v3MaxHeavyLenCacheEntries ||
		p.wildOnlyKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	p.wildOnlySlotLenCache[key] = slots
	p.wildOnlyKeyBytes += int64(len(key))
}

func (p *v3ObligationsPlan) cacheCompSharedSlotLen(key string, slots int64) {
	if len(p.compSharedSlotLenCache) >= v3MaxHeavyLenCacheEntries ||
		p.compSharedKeyBytes+int64(len(key)) > v3MaxHeavyLenCacheKeyBytes {
		return
	}
	p.compSharedSlotLenCache[key] = slots
	p.compSharedKeyBytes += int64(len(key))
}

func (p *v3ObligationsPlan) sumMixedTailScratch(c int32) int64 {
	ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]
	if ws >= we {
		return 0
	}
	var compSlots int64
	hasLUT := len(p.atomNibbleSum) > 0
	for w := ws; w < we; w++ {
		word := p.compScratchBits[w]
		if w == ws {
			word &= p.compFirstWordMask[c]
		}
		if w == we-1 {
			word &= p.compLastWordMask[c]
		}
		if word == 0 {
			continue
		}
		if hasLUT {
			baseNib := w << 4
			for nib := 0; word != 0; nib++ {
				if m := word & 0xf; m != 0 {
					compSlots += p.atomNibbleSum[baseNib+nib][m]
				}
				word >>= 4
			}
		} else {
			for word != 0 {
				tz := bits.TrailingZeros64(word)
				compSlots += p.mixedAtomSlotLen[(w<<6)+tz]
				word &= word - 1
			}
		}
	}
	return compSlots
}

func (p *v3ObligationsPlan) sumUniformRunBitsets(run v3UniformAtomRun, bitsets [][]uint64) int64 {
	ws, we := run.wordStart, run.wordEnd
	var ones int64
	switch len(bitsets) {
	case 0:
		return 0
	case 1:
		b0 := bitsets[0]
		for w := ws; w < we; w++ {
			ones += int64(bits.OnesCount64(b0[w]))
		}
	case 2:
		b0, b1 := bitsets[0], bitsets[1]
		for w := ws; w < we; w++ {
			ones += int64(bits.OnesCount64(b0[w] | b1[w]))
		}
	case 3:
		b0, b1, b2 := bitsets[0], bitsets[1], bitsets[2]
		for w := ws; w < we; w++ {
			ones += int64(bits.OnesCount64(b0[w] | b1[w] | b2[w]))
		}
	case 4:
		b0, b1, b2, b3 := bitsets[0], bitsets[1], bitsets[2], bitsets[3]
		for w := ws; w < we; w++ {
			ones += int64(bits.OnesCount64(b0[w] | b1[w] | b2[w] | b3[w]))
		}
	case 5:
		b0, b1, b2, b3, b4 := bitsets[0], bitsets[1], bitsets[2], bitsets[3], bitsets[4]
		for w := ws; w < we; w++ {
			ones += int64(bits.OnesCount64(b0[w] | b1[w] | b2[w] | b3[w] | b4[w]))
		}
	case 6:
		b0, b1, b2, b3, b4, b5 := bitsets[0], bitsets[1], bitsets[2], bitsets[3], bitsets[4], bitsets[5]
		for w := ws; w < we; w++ {
			ones += int64(bits.OnesCount64(b0[w] | b1[w] | b2[w] | b3[w] | b4[w] | b5[w]))
		}
	case 7:
		b0, b1, b2, b3, b4, b5, b6 := bitsets[0], bitsets[1], bitsets[2], bitsets[3], bitsets[4], bitsets[5], bitsets[6]
		for w := ws; w < we; w++ {
			ones += int64(bits.OnesCount64(b0[w] | b1[w] | b2[w] | b3[w] | b4[w] | b5[w] | b6[w]))
		}
	case 8:
		b0, b1, b2, b3, b4, b5, b6, b7 := bitsets[0], bitsets[1], bitsets[2], bitsets[3], bitsets[4], bitsets[5], bitsets[6], bitsets[7]
		for w := ws; w < we; w++ {
			ones += int64(bits.OnesCount64(b0[w] | b1[w] | b2[w] | b3[w] | b4[w] | b5[w] | b6[w] | b7[w]))
		}
	default:
		copy(p.compScratchBits[ws:we], bitsets[0][ws:we])
		last := len(bitsets) - 1
		for i := 1; i < last; i++ {
			src := bitsets[i]
			for w := ws; w < we; w++ {
				p.compScratchBits[w] |= src[w]
			}
		}
		lastSrc := bitsets[last]
		for w := ws; w < we; w++ {
			ones += int64(bits.OnesCount64(p.compScratchBits[w] | lastSrc[w]))
		}
	}
	return ones * run.slotLen
}

func (p *v3ObligationsPlan) computeCompSharedSlots(c int32, members []int32) int64 {
	if len(members) == 0 {
		return 0
	}
	if len(members) == 1 {
		return p.heavySharedSlotLen[members[0]]
	}
	compKey := encodeInt32Key(members)
	if cached, ok := p.compSharedSlotLenCache[compKey]; ok {
		return cached
	}

	var compSlots int64
	if runs := p.compUniformRuns[c]; len(runs) > 0 {
		var stackBuf [8][]uint64
		var bitsets [][]uint64
		if len(members) <= len(stackBuf) {
			bitsets = stackBuf[:len(members)]
		} else {
			bitsets = make([][]uint64, len(members))
		}
		for i, h := range members {
			bitsets[i] = p.heavyBitset[h]
		}
		for _, run := range runs {
			compSlots += p.sumUniformRunBitsets(run, bitsets)
		}
	}

	if ws, we := p.compMixedWordStart[c], p.compMixedWordEnd[c]; ws < we {
		clear(p.compScratchBits[ws:we])
		for _, h := range members {
			src := p.heavyBitset[h]
			for w := ws; w < we; w++ {
				p.compScratchBits[w] |= src[w]
			}
		}
		compSlots += p.sumMixedTailScratch(c)
	}

	p.cacheCompSharedSlotLen(compKey, compSlots)
	return compSlots
}

func (p *v3ObligationsPlan) computeCompSharedSlotsFromBase(c int32, baseBits []uint64, extra []int32) int64 {
	var compSlots int64
	if runs := p.compUniformRuns[c]; len(runs) > 0 {
		n := len(extra)
		if len(baseBits) > 0 {
			n++
		}
		var stackBuf [8][]uint64
		var bitsets [][]uint64
		if n <= len(stackBuf) {
			bitsets = stackBuf[:0]
		} else {
			bitsets = make([][]uint64, 0, n)
		}
		if len(baseBits) > 0 {
			bitsets = append(bitsets, baseBits)
		}
		for _, h := range extra {
			bitsets = append(bitsets, p.heavyBitset[h])
		}
		for _, run := range runs {
			compSlots += p.sumUniformRunBitsets(run, bitsets)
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
		compSlots += p.sumMixedTailScratch(c)
	}
	return compSlots
}

func (p *v3ObligationsPlan) computeHeavySlotLen(heavyIDs []int32) int64 {
	var total int64
	for _, h := range heavyIDs {
		total += p.heavyUniqueSlotLen[h]
	}
	if p.numComps == 0 {
		return total
	}

	// Group shared heavy sets by connected component in reverse index order so
	// each component's linked list is strictly ascending in h without sorting.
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
		total += p.computeCompSharedSlots(c, p.compMembersBuf)
	}
	return total
}

func (p *v3ObligationsPlan) unmaskedWildLightSharedSlots(
	w *wildLightState,
	baseBits []uint64,
	extraHeavy []int32,
) int64 {
	if !w.hasDenseShared {
		var total int64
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
				total += w.atomOverlap[atomIdx]
			}
		}
		return total
	}
	// Dense path: baseBits is already the full unionBits when called here.
	var total int64
	for wi := range p.words {
		rem := w.denseSharedBits[wi]
		if len(baseBits) > wi {
			rem &^= baseBits[wi]
		}
		for rem != 0 {
			tz := bits.TrailingZeros64(rem)
			total += w.atomOverlap[(wi<<6)+tz]
			rem &= rem - 1
		}
	}
	return total
}

func (p *v3ObligationsPlan) computeOpFieldsBytes(
	fullAccess bool,
	wild *roleWildOpState,
	concSets []int32,
	concHeavyMinusWildBuf *[]int32,
	concLightBuf *[]int32,
) int64 {
	if fullAccess {
		return 0
	}
	// Partition concSets into concHeavyMinusWild and concLight (excluding wild sets).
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

	// Fast O(1) path: concrete RT adds nothing beyond wild.
	if len(concHeavyMinusWild) == 0 && len(concLight) == 0 {
		return wild.wildFieldsBytes
	}

	if len(concHeavyMinusWild) > 1 {
		slices.Sort(concHeavyMinusWild)
	}

	hasActiveHeavy := len(wild.wildHeavy) > 0 || len(concHeavyMinusWild) > 0
	if !hasActiveHeavy && wild.wildLight.empty() && len(concLight) == 0 {
		return 0
	}

	// Case A: no heavy sets active.
	if !hasActiveHeavy {
		if !wild.wildLight.empty() {
			if len(concLight) == 0 {
				return slotToFieldsBytes(wild.wildLight.slotLen)
			}
			var concKey, comboKey string
			if len(concLight) >= 2 {
				concKey = encodeInt32Key(concLight)
				if cached, ok := wild.excLightSlotCache[concKey]; ok {
					p.excLightCacheHits++
					return slotToFieldsBytes(cached)
				}
				if wild.wildLightComboTag != "" {
					comboKey = "C" + wild.wildLightComboTag + concKey
					if cached, ok := p.wildOnlySlotLenCache[comboKey]; ok {
						p.wildOnlyCacheHits++
						cacheExcLightSlot(wild, concKey, cached)
						return slotToFieldsBytes(cached)
					}
				}
			}
			totalSlots := wild.wildLight.slotLen
			p.forEachUniqueConcLight(concLight, func(fid int32, s string, slot int64) {
				if fid >= 0 {
					if !wild.wildLight.containsFieldID(fid, p.fieldTable) {
						totalSlots += slot
					}
				} else {
					if !wild.wildLight.containsString(s, p.fieldTable) {
						totalSlots += slot
					}
				}
			})
			if concKey != "" {
				cacheExcLightSlot(wild, concKey, totalSlots)
			}
			if comboKey != "" {
				p.cacheWildOnlySlotLen(comboKey, totalSlots)
			}
			return slotToFieldsBytes(totalSlots)
		}
		if len(concLight) == 1 {
			return slotToFieldsBytes(p.fieldSets[concLight[0]].slotLen)
		}
		// Largest-set-base binary search when all interned and one set dominates.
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
			if cached, ok := p.wildOnlySlotLenCache[concKey]; ok {
				p.wildOnlyCacheHits++
				return slotToFieldsBytes(cached)
			}
			baseIDs := p.fieldSets[concLight[largestIdx]].fieldIDs
			for i, sid := range concLight {
				if i != largestIdx {
					sumOther += int64(len(p.fieldSets[sid].fieldIDs))
				}
			}
			if sumOther*20 < int64(len(baseIDs)) {
				// Collect remaining sets excluding largestIdx into a small local slice.
				others := make([]int32, 0, len(concLight)-1)
				for i, sid := range concLight {
					if i != largestIdx {
						others = append(others, sid)
					}
				}
				totalSlots := p.fieldSets[concLight[largestIdx]].slotLen
				p.forEachUniqueFieldID(others, func(fid int32) {
					if _, ok := slices.BinarySearch(baseIDs, fid); !ok {
						totalSlots += p.fieldSlotLen[fid]
					}
				})
				p.cacheWildOnlySlotLen(concKey, totalSlots)
				return slotToFieldsBytes(totalSlots)
			}
		}
		u := p.resolveCollapsedLightUnion(concLight)
		if concKey != "" {
			p.cacheWildOnlySlotLen(concKey, u.slotLen)
		}
		return slotToFieldsBytes(u.slotLen)
	}

	// Case B: at least one active heavy set. Never construct activeHeavy,
	// rebuild wildcard heavy-ID keys, or rescan wildcard overlaps on concrete
	// exceptions.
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

	var concSharedKey string
	var fullSharedKey string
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
			unionBits = p.ensureWildHeavyBits(wild)
			return unionBits
		}
		unionBits = p.ensureItemUnionBits(wild, resolveConcSharedKey(), resolveFullSharedKey(), concSharedHeavy)
		return unionBits
	}

	var totalSlots int64
	if len(concHeavyMinusWild) == 0 {
		// Active heavy union is identical to wildHeavy; reuse precomputed
		// wildHeavy + wildLight total directly in O(1).
		totalSlots = wild.wildTotalSlots
	} else {
		concKey := encodeInt32Key(concHeavyMinusWild)
		if cached, ok := wild.excHeavyDeltaCache[concKey]; ok {
			totalSlots = cached
		} else {
			var heavySlots int64
			switch {
			case len(wild.wildHeavy) == 0:
				if cached, ok := p.heavySlotLenCache[concKey]; ok {
					heavySlots = cached
				} else {
					heavySlots = p.computeHeavySlotLen(concHeavyMinusWild)
					p.cacheHeavySlotLen(concKey, heavySlots)
				}
			case len(wild.wildSharedHeavy) == 0:
				var concSlots int64
				if cached, ok := p.heavySlotLenCache[concKey]; ok {
					concSlots = cached
				} else {
					concSlots = p.computeHeavySlotLen(concHeavyMinusWild)
					p.cacheHeavySlotLen(concKey, concSlots)
				}
				heavySlots = wild.wildHeavySlots + concSlots
			case len(wild.wildSharedHeavy) <= v3SmallWildSharedHeavyLimit:
				var delta int64
				for _, h := range concHeavyMinusWild {
					delta += p.heavyUniqueSlotLen[h]
				}
				if len(concSharedHeavy) > 0 {
					p.ensureWildCompMembers(wild)
					if wild.wildCompSlots == nil {
						wild.wildCompSlots = make(map[int32]int64)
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
						wildBase, ok := wild.wildCompSlots[c]
						if !ok {
							wildBase = p.computeCompSharedSlots(c, wildC)
							wild.wildCompSlots[c] = wildBase
						}
						merged := unionSortedInt32(p.concCompMergedBuf[:0], wildC, p.compMembersBuf)
						p.concCompMergedBuf = merged
						delta += p.computeCompSharedSlots(c, merged) - wildBase
					}
				}
				heavySlots = wild.wildHeavySlots + delta
			default:
				var delta int64
				for _, h := range concHeavyMinusWild {
					delta += p.heavyUniqueSlotLen[h]
				}
				if len(concSharedHeavy) > 0 {
					wildBits := p.ensureWildHeavyBits(wild)
					if wild.wildCompSlots == nil {
						wild.wildCompSlots = make(map[int32]int64)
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
						wildBase, ok := wild.wildCompSlots[c]
						if !ok {
							wildBase = p.computeCompSharedSlotsFromBase(c, wildBits, nil)
							wild.wildCompSlots[c] = wildBase
						}
						delta += p.computeCompSharedSlotsFromBase(c, wildBits, p.compMembersBuf) - wildBase
					}
				}
				heavySlots = wild.wildHeavySlots + delta
			}

			totalSlots = heavySlots
			if !wild.wildLight.empty() {
				wildLightContrib := wild.wildLight.disjointSlotBytes + wild.wildLightUnmaskedUnique
				for _, h := range concHeavyMinusWild {
					p.wildLightUniqueChecks++
					wildLightContrib -= wild.wildLight.uniqueOverlap[h]
				}
				if len(concSharedHeavy) == 0 {
					wildLightContrib += wild.wildLightUnmaskedShared
				} else if wild.wildLight.hasDenseShared {
					ub := getUnionBits()
					wildLightContrib += p.unmaskedWildLightSharedSlots(&wild.wildLight, ub, nil)
				} else if len(wild.wildLight.touchedAtoms) > 0 {
					if unionBits != nil {
						wildLightContrib += p.unmaskedWildLightSharedSlots(&wild.wildLight, unionBits, nil)
					} else {
						csk := resolveConcSharedKey()
						if wild.itemScratchConcKey == csk {
							wildLightContrib += p.unmaskedWildLightSharedSlots(&wild.wildLight, wild.itemScratchBits[:p.words], nil)
						} else if fsk := resolveFullSharedKey(); fsk != "" {
							if cached, ok := p.unionBitsCache[fsk]; ok {
								wildLightContrib += p.unmaskedWildLightSharedSlots(&wild.wildLight, cached, nil)
							} else {
								wildLightContrib += p.unmaskedWildLightSharedSlots(&wild.wildLight, p.ensureWildHeavyBits(wild), concSharedHeavy)
							}
						} else {
							wildLightContrib += p.unmaskedWildLightSharedSlots(&wild.wildLight, p.ensureWildHeavyBits(wild), concSharedHeavy)
						}
					}
				}
				totalSlots += wildLightContrib
			}
			cacheExcHeavyDelta(wild, concKey, totalSlots)
		}
	}

	if len(concLight) == 0 {
		return slotToFieldsBytes(totalSlots)
	}

	// Resolve concLight once via collapsedLightCache so Case B gets both
	// cached k-way deduplication and an exact remainingLight count.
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
	remainingLight := len(concFieldIDs) + len(concFields)
	if unionBits == nil && p.words > 0 && len(concSharedHeavy) > 0 {
		csk := resolveConcSharedKey()
		if wild.itemScratchConcKey == csk {
			unionBits = wild.itemScratchBits[:p.words]
		} else if fsk := resolveFullSharedKey(); fsk != "" {
			if cached, ok := p.unionBitsCache[fsk]; ok {
				unionBits = cached
			}
		}
	}

	visitConcField := func(fid int32, s string, slot int64) {
		remainingLight--
		// Resolve fieldID if uninterned.
		resolvedFID := fid
		if resolvedFID < 0 && len(p.fieldTable) > 0 {
			if idx, ok := slices.BinarySearch(p.fieldTable, s); ok {
				resolvedFID = int32(idx)
			}
		}
		if resolvedFID >= 0 {
			owner := p.heavyFieldOwner[resolvedFID]
			if owner >= 0 {
				if inActiveHeavy(owner) {
					return
				}
			} else if owner != math.MinInt32 {
				atomIdx := -1 - owner
				wordIdx := int(atomIdx >> 6)
				mask := uint64(1) << (uint(atomIdx) & 63)
				if unionBits != nil {
					if unionBits[wordIdx]&mask != 0 {
						return
					}
				} else if len(concSharedHeavy) == 0 {
					if ub := getUnionBits(); len(ub) > wordIdx && ub[wordIdx]&mask != 0 {
						return
					}
				} else if (remainingLight+1)*(1+len(concSharedHeavy)) < p.words {
					if wb := p.ensureWildHeavyBits(wild); len(wb) > wordIdx && wb[wordIdx]&mask != 0 {
						return
					}
					for _, h := range concSharedHeavy {
						if p.heavyBitset[h][wordIdx]&mask != 0 {
							return
						}
					}
				} else {
					if ub := getUnionBits(); len(ub) > wordIdx && ub[wordIdx]&mask != 0 {
						return
					}
				}
			}
		}
		if !wild.wildLight.empty() {
			if fid >= 0 {
				if wild.wildLight.containsFieldID(fid, p.fieldTable) {
					return
				}
			} else {
				if wild.wildLight.containsString(s, p.fieldTable) {
					return
				}
			}
		}
		totalSlots += slot
	}
	for _, fid := range concFieldIDs {
		visitConcField(fid, "", p.fieldSlotLen[fid])
	}
	for _, s := range concFields {
		visitConcField(-1, s, jsonEncodedLen(s)+1)
	}

	return slotToFieldsBytes(totalSlots)
}

func (p *v3ObligationsPlan) forEachUniqueConcLight(setIDs []int32, visit func(fid int32, s string, slot int64)) {
	if len(setIDs) == 1 {
		fs := &p.fieldSets[setIDs[0]]
		if len(fs.fieldIDs) > 0 {
			for _, fid := range fs.fieldIDs {
				visit(fid, "", p.fieldSlotLen[fid])
			}
		} else {
			for _, f := range fs.fields {
				visit(-1, f, jsonEncodedLen(f)+1)
			}
		}
		return
	}
	u := p.resolveCollapsedLightUnion(setIDs)
	for _, fid := range u.fieldIDs {
		visit(fid, "", p.fieldSlotLen[fid])
	}
	for _, f := range u.fields {
		visit(-1, f, jsonEncodedLen(f)+1)
	}
}

func (p *v3ObligationsPlan) forEachUniqueFieldID(setIDs []int32, visit func(fid int32)) {
	if len(setIDs) == 2 {
		a := p.fieldSets[setIDs[0]].fieldIDs
		b := p.fieldSets[setIDs[1]].fieldIDs
		i, j := 0, 0
		for i < len(a) && j < len(b) {
			switch {
			case a[i] < b[j]:
				visit(a[i])
				i++
			case b[j] < a[i]:
				visit(b[j])
				j++
			default:
				visit(a[i])
				i++
				j++
			}
		}
		for ; i < len(a); i++ {
			visit(a[i])
		}
		for ; j < len(b); j++ {
			visit(b[j])
		}
		return
	}
	type cursor struct {
		ids []int32
		pos int
		val int32
	}
	heap := make([]cursor, 0, len(setIDs))
	for _, sid := range setIDs {
		ids := p.fieldSets[sid].fieldIDs
		if len(ids) > 0 {
			heap = append(heap, cursor{ids: ids, pos: 0, val: ids[0]})
		}
	}
	siftDown := func(i, n int) {
		for {
			l := 2*i + 1
			if l >= n {
				break
			}
			s := l
			if r := l + 1; r < n && heap[r].val < heap[l].val {
				s = r
			}
			if heap[i].val <= heap[s].val {
				break
			}
			heap[i], heap[s] = heap[s], heap[i]
			i = s
		}
	}
	for i := len(heap)/2 - 1; i >= 0; i-- {
		siftDown(i, len(heap))
	}
	for len(heap) > 0 {
		cur := heap[0].val
		visit(cur)
		for len(heap) > 0 && heap[0].val == cur {
			next := heap[0].pos + 1
			if next < len(heap[0].ids) {
				heap[0].pos = next
				heap[0].val = heap[0].ids[next]
				siftDown(0, len(heap))
			} else {
				last := len(heap) - 1
				heap[0] = heap[last]
				heap = heap[:last]
				if len(heap) > 0 {
					siftDown(0, len(heap))
				}
			}
		}
	}
}

func (p *v3ObligationsPlan) forEachUniqueFieldString(setIDs []int32, visit func(s string)) {
	if len(setIDs) == 0 {
		return
	}
	if len(setIDs) == 1 {
		for _, s := range p.fieldSets[setIDs[0]].fields {
			visit(s)
		}
		return
	}
	if len(setIDs) == 2 {
		a := p.fieldSets[setIDs[0]].fields
		b := p.fieldSets[setIDs[1]].fields
		i, j := 0, 0
		for i < len(a) && j < len(b) {
			switch {
			case a[i] < b[j]:
				visit(a[i])
				i++
			case b[j] < a[i]:
				visit(b[j])
				j++
			default:
				visit(a[i])
				i++
				j++
			}
		}
		for ; i < len(a); i++ {
			visit(a[i])
		}
		for ; j < len(b); j++ {
			visit(b[j])
		}
		return
	}
	sets := make([][]string, 0, len(setIDs))
	for _, sid := range setIDs {
		if fs := p.fieldSets[sid].fields; len(fs) > 0 {
			sets = append(sets, fs)
		}
	}
	mergeSortedStringSlices(sets, &p.stringMergeLongCmps, visit, nil)
}

func (p *v3ObligationsPlan) measure(shouldStop func(itemBytes, itemCount int64) bool) (int64, int64, bool, error) {
	var itemBytes, itemCount int64
	p.wildOnlyCacheHits = 0
	p.excLightCacheHits = 0
	p.collapsedLightCacheHits = 0
	p.prollyCacheHits = 0
	p.wildLightUniqueChecks = 0
	baseTenant := v3OblFixedTemplateBytes + int64(len(p.tenantJSON))
	syntheticAllLen := jsonEncodedLen("all")
	numConcrete := len(p.allConcreteRTs)
	allPos := 0
	for allPos < numConcrete && p.rtTable[p.allConcreteRTs[allPos]] < "all" {
		allPos++
	}

	wildReadState := roleWildOpState{
		wildScratch:     p.roleWildReadScratch,
		itemScratchBits: p.roleItemReadScratch,
	}
	wildWriteState := roleWildOpState{
		wildScratch:     p.roleWildWriteScratch,
		itemScratchBits: p.roleItemWriteScratch,
	}

	var wildReadSets, wildWriteSets []int32
	var concReadSets, concWriteSets []int32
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
		roleBase := baseTenant + p.roleJSONLen[roleID]

		wildReadSets = wildReadSets[:0]
		wildWriteSets = wildWriteSets[:0]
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
					wildReadSets = append(wildReadSets, ev.setID)
				}
			}
			if ev.opFlags&v3OblOpWrt != 0 {
				if ev.opFlags&v3OblOpFull != 0 {
					wildWriteFull = true
				} else if ev.setID >= 0 {
					wildWriteSets = append(wildWriteSets, ev.setID)
				}
			}
			cStart++
		}
		wildReadSets = dedupSortedInt32(wildReadSets)
		wildWriteSets = dedupSortedInt32(wildWriteSets)

		// Scan concrete events for this role to find k, excRTJSONBytes,
		// whether concrete exceptions reference heavy sets or add field sets
		// for each operation independently, and whether any concrete exception
		// leaves READ or WRITE without FULL_ACCESS.
		k := 0
		var excRTJSONBytes int64
		concReadHasHeavy, concWriteHasHeavy := false, false
		anyConcNotReadFull, anyConcNotWriteFull := false, false
		anyConcAddsReadSets, anyConcAddsWriteSets := false, false
		for j := cStart; j < len(roleEvents); {
			rtRank := roleEvents[j].rtID
			jEnd := j + 1
			for jEnd < len(roleEvents) && roleEvents[jEnd].rtID == rtRank {
				jEnd++
			}
			k++
			excRTJSONBytes += p.rtJSONLen[p.allConcreteRTs[rtRank]]
			rtReadFull, rtWriteFull := wildReadFull, wildWriteFull
			rtReadHasSets, rtWriteHasSets := false, false
			rtReadHasHeavy, rtWriteHasHeavy := false, false
			for _, ev := range roleEvents[j:jEnd] {
				if ev.opFlags&v3OblOpRead != 0 {
					if ev.opFlags&v3OblOpFull != 0 {
						rtReadFull = true
					} else if ev.setID >= 0 {
						if _, inWild := slices.BinarySearch(wildReadSets, ev.setID); !inWild {
							rtReadHasSets = true
							if p.heavyIDBySet[ev.setID] >= 0 {
								rtReadHasHeavy = true
							}
						}
					}
				}
				if ev.opFlags&v3OblOpWrt != 0 {
					if ev.opFlags&v3OblOpFull != 0 {
						rtWriteFull = true
					} else if ev.setID >= 0 {
						if _, inWild := slices.BinarySearch(wildWriteSets, ev.setID); !inWild {
							rtWriteHasSets = true
							if p.heavyIDBySet[ev.setID] >= 0 {
								rtWriteHasHeavy = true
							}
						}
					}
				}
			}
			if !rtReadFull {
				anyConcNotReadFull = true
				if rtReadHasSets {
					anyConcAddsReadSets = true
				}
				if rtReadHasHeavy {
					concReadHasHeavy = true
				}
			}
			if !rtWriteFull {
				anyConcNotWriteFull = true
				if rtWriteHasSets {
					anyConcAddsWriteSets = true
				}
				if rtWriteHasHeavy {
					concWriteHasHeavy = true
				}
			}
			j = jEnd
		}

		hasWildOnly := hasWild
		needWildRead := hasWild && !wildReadFull && len(wildReadSets) > 0 && (hasWildOnly || anyConcNotReadFull)
		needWildWrite := hasWild && !wildWriteFull && len(wildWriteSets) > 0 && (hasWildOnly || anyConcNotWriteFull)

		var wildReadBytes, wildWriteBytes int64
		if needWildRead {
			wildReadBytes = p.prepareWildOp(&wildReadState, wildReadSets, wildReadFull, concReadHasHeavy, anyConcAddsReadSets)
		} else {
			resetWildOp(&wildReadState, wildReadFull, concReadHasHeavy)
		}
		if needWildWrite {
			wildWriteBytes = p.prepareWildOp(&wildWriteState, wildWriteSets, wildWriteFull, concWriteHasHeavy, anyConcAddsWriteSets)
		} else {
			resetWildOp(&wildWriteState, wildWriteFull, concWriteHasHeavy)
		}

		// Every role with wildcard obligations always retains its "all" item
		// alongside any concrete resource types (ADR-0110 R3).
		if hasWild {
			itemBytes += roleBase + syntheticAllLen + boolJSONLen(wildReadFull) + wildReadBytes + boolJSONLen(wildWriteFull) + wildWriteBytes
			itemCount++
			if shouldStop != nil && shouldStop(itemBytes, itemCount) {
				return itemBytes, itemCount, true, nil
			}
		}
		if numConcrete == 0 {
			continue
		}

		// O(1) aggregation for all M - k wildcard-only concrete RTs.
		if hasWild && numConcrete > k {
			wildOnlyCount := int64(numConcrete - k)
			perWildItem := roleBase + boolJSONLen(wildReadFull) + wildReadBytes + boolJSONLen(wildWriteFull) + wildWriteBytes
			itemBytes += wildOnlyCount*perWildItem + (p.sumConcreteRTLen - excRTJSONBytes)
			itemCount += wildOnlyCount
			if shouldStop != nil && shouldStop(itemBytes, itemCount) {
				return itemBytes, itemCount, true, nil
			}
		}

		// Concrete exception RTs.
		for j := cStart; j < len(roleEvents); {
			rtRank := roleEvents[j].rtID
			jEnd := j + 1
			for jEnd < len(roleEvents) && roleEvents[jEnd].rtID == rtRank {
				jEnd++
			}
			concReadSets = concReadSets[:0]
			concWriteSets = concWriteSets[:0]
			readFull := wildReadFull
			writeFull := wildWriteFull
			for _, ev := range roleEvents[j:jEnd] {
				if ev.opFlags&v3OblOpRead != 0 {
					if ev.opFlags&v3OblOpFull != 0 {
						readFull = true
					} else if ev.setID >= 0 {
						concReadSets = append(concReadSets, ev.setID)
					}
				}
				if ev.opFlags&v3OblOpWrt != 0 {
					if ev.opFlags&v3OblOpFull != 0 {
						writeFull = true
					} else if ev.setID >= 0 {
						concWriteSets = append(concWriteSets, ev.setID)
					}
				}
			}
			concReadSets = dedupSortedInt32(concReadSets)
			concWriteSets = dedupSortedInt32(concWriteSets)
			readBytes := p.computeOpFieldsBytes(readFull, &wildReadState, concReadSets, &concHeavyBuf, &concLightBuf)
			writeBytes := p.computeOpFieldsBytes(writeFull, &wildWriteState, concWriteSets, &concHeavyBuf, &concLightBuf)

			rtID := p.allConcreteRTs[rtRank]
			itemBytes += roleBase + p.rtJSONLen[rtID] + boolJSONLen(readFull) + readBytes + boolJSONLen(writeFull) + writeBytes
			itemCount++
			if shouldStop != nil && shouldStop(itemBytes, itemCount) {
				return itemBytes, itemCount, true, nil
			}
			j = jEnd
		}
	}

	return itemBytes, itemCount, false, nil
}

func (p *v3ObligationsPlan) build(maxBytes int64) ([][]byte, int64, int64, bool, error) {
	var items [][]byte
	var itemBytes, itemCount int64
	baseTenant := v3OblFixedTemplateBytes + int64(len(p.tenantJSON))
	syntheticAllLen := jsonEncodedLen("all")
	numConcrete := len(p.allConcreteRTs)
	allPos := 0
	for allPos < numConcrete && p.rtTable[p.allConcreteRTs[allPos]] < "all" {
		allPos++
	}

	wildReadState := roleWildOpState{
		wildScratch:     p.roleWildReadScratch,
		itemScratchBits: p.roleItemReadScratch,
	}
	wildWriteState := roleWildOpState{
		wildScratch:     p.roleWildWriteScratch,
		itemScratchBits: p.roleItemWriteScratch,
	}

	var wildReadSets, wildWriteSets []int32
	var concReadSets, concWriteSets []int32
	var concHeavyBuf, concLightBuf []int32
	var mergedReadBuf, mergedWriteBuf []string
	fieldSetUnionCache := make(map[string][]string)
	var fieldSetUnionCacheBytes int64
	fieldSetUnionCacheCap := p.maxUnionBitsCacheBytes
	if fieldSetUnionCacheCap <= 0 {
		fieldSetUnionCacheCap = v3MaxUnionBitsCacheBytes
	}
	p.wildMaterializations = 0
	p.concMaterializations = 0
	p.wildOnlyCacheHits = 0
	p.excLightCacheHits = 0
	p.collapsedLightCacheHits = 0
	p.prollyCacheHits = 0
	p.wildLightUniqueChecks = 0

	tenantStr := ""
	_ = json.Unmarshal(p.tenantJSON, &tenantStr)

	materializeInternedCached := func(internedIDs []int32, isWild bool) []string {
		if len(internedIDs) == 0 {
			return nil
		}
		if len(internedIDs) == 1 {
			return p.fieldSets[internedIDs[0]].fields
		}
		key := encodeInt32Key(internedIDs)
		if cached, ok := fieldSetUnionCache[key]; ok {
			return cached
		}
		if isWild {
			p.wildMaterializations++
		} else {
			p.concMaterializations++
		}
		u := p.resolveCollapsedInterned(internedIDs)
		fields := make([]string, len(u.fieldIDs))
		for i, fid := range u.fieldIDs {
			fields[i] = p.fieldTable[fid]
		}
		entryBytes := int64(len(key)) + int64(len(fields))*16
		if len(fieldSetUnionCache) < v3MaxHeavyLenCacheEntries &&
			fieldSetUnionCacheBytes+entryBytes <= fieldSetUnionCacheCap {
			fieldSetUnionCache[key] = fields
			fieldSetUnionCacheBytes += entryBytes
		}
		return fields
	}

	materializeSetUnionCached := func(setIDs []int32, isWild bool) []string {
		if len(setIDs) <= 1 {
			if len(setIDs) == 1 {
				if isWild {
					p.wildMaterializations++
				} else {
					p.concMaterializations++
				}
			}
			return p.materializeFields(setIDs)
		}
		internedCount := 0
		for _, sid := range setIDs {
			if len(p.fieldSets[sid].fieldIDs) > 0 {
				internedCount++
			}
		}
		if internedCount == len(setIDs) {
			return materializeInternedCached(setIDs, isWild)
		}
		if internedCount == 0 {
			if isWild {
				p.wildMaterializations++
			} else {
				p.concMaterializations++
			}
			return p.materializeFields(setIDs)
		}
		internedIDs := make([]int32, 0, internedCount)
		uninternedIDs := make([]int32, 0, len(setIDs)-internedCount)
		for _, sid := range setIDs {
			if len(p.fieldSets[sid].fieldIDs) > 0 {
				internedIDs = append(internedIDs, sid)
			} else {
				uninternedIDs = append(uninternedIDs, sid)
			}
		}
		internedFields := materializeInternedCached(internedIDs, isWild)
		var uninternedFields []string
		if len(uninternedIDs) == 1 {
			uninternedFields = p.fieldSets[uninternedIDs[0]].fields
		} else {
			uninternedFields = p.materializeFields(uninternedIDs)
		}
		return mergeSortedStrings(nil, internedFields, uninternedFields)
	}

	resolveOpFields := func(
		full bool,
		wildSets, concSets []int32,
		wildCached *[]string,
		wildReady *bool,
		mergeBuf *[]string,
	) []string {
		if full {
			return []string{}
		}
		if len(concSets) == 0 {
			if !*wildReady {
				*wildCached = materializeSetUnionCached(wildSets, true)
				*wildReady = true
			}
			return *wildCached
		}
		if len(wildSets) == 0 {
			return materializeSetUnionCached(concSets, false)
		}
		if !*wildReady {
			*wildCached = materializeSetUnionCached(wildSets, true)
			*wildReady = true
		}
		concFields := materializeSetUnionCached(concSets, false)
		merged := mergeSortedStrings((*mergeBuf)[:0], *wildCached, concFields)
		*mergeBuf = merged
		return merged
	}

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
		roleBase := baseTenant + p.roleJSONLen[roleID]

		wildReadSets = wildReadSets[:0]
		wildWriteSets = wildWriteSets[:0]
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
					wildReadSets = append(wildReadSets, ev.setID)
				}
			}
			if ev.opFlags&v3OblOpWrt != 0 {
				if ev.opFlags&v3OblOpFull != 0 {
					wildWriteFull = true
				} else if ev.setID >= 0 {
					wildWriteSets = append(wildWriteSets, ev.setID)
				}
			}
			cStart++
		}
		wildReadSets = dedupSortedInt32(wildReadSets)
		wildWriteSets = dedupSortedInt32(wildWriteSets)

		k := 0
		concReadHasHeavy, concWriteHasHeavy := false, false
		anyConcNotReadFull, anyConcNotWriteFull := false, false
		anyConcAddsReadSets, anyConcAddsWriteSets := false, false
		for j := cStart; j < len(roleEvents); {
			rtRank := roleEvents[j].rtID
			jEnd := j + 1
			for jEnd < len(roleEvents) && roleEvents[jEnd].rtID == rtRank {
				jEnd++
			}
			k++
			rtReadFull, rtWriteFull := wildReadFull, wildWriteFull
			rtReadHasSets, rtWriteHasSets := false, false
			rtReadHasHeavy, rtWriteHasHeavy := false, false
			for _, ev := range roleEvents[j:jEnd] {
				if ev.opFlags&v3OblOpRead != 0 {
					if ev.opFlags&v3OblOpFull != 0 {
						rtReadFull = true
					} else if ev.setID >= 0 {
						if _, inWild := slices.BinarySearch(wildReadSets, ev.setID); !inWild {
							rtReadHasSets = true
							if p.heavyIDBySet[ev.setID] >= 0 {
								rtReadHasHeavy = true
							}
						}
					}
				}
				if ev.opFlags&v3OblOpWrt != 0 {
					if ev.opFlags&v3OblOpFull != 0 {
						rtWriteFull = true
					} else if ev.setID >= 0 {
						if _, inWild := slices.BinarySearch(wildWriteSets, ev.setID); !inWild {
							rtWriteHasSets = true
							if p.heavyIDBySet[ev.setID] >= 0 {
								rtWriteHasHeavy = true
							}
						}
					}
				}
			}
			if !rtReadFull {
				anyConcNotReadFull = true
				if rtReadHasSets {
					anyConcAddsReadSets = true
				}
				if rtReadHasHeavy {
					concReadHasHeavy = true
				}
			}
			if !rtWriteFull {
				anyConcNotWriteFull = true
				if rtWriteHasSets {
					anyConcAddsWriteSets = true
				}
				if rtWriteHasHeavy {
					concWriteHasHeavy = true
				}
			}
			j = jEnd
		}

		hasWildOnly := hasWild
		needWildRead := hasWild && !wildReadFull && len(wildReadSets) > 0 && (hasWildOnly || anyConcNotReadFull)
		needWildWrite := hasWild && !wildWriteFull && len(wildWriteSets) > 0 && (hasWildOnly || anyConcNotWriteFull)

		var wildReadBytes, wildWriteBytes int64
		if needWildRead {
			wildReadBytes = p.prepareWildOp(&wildReadState, wildReadSets, wildReadFull, concReadHasHeavy, anyConcAddsReadSets)
		} else {
			resetWildOp(&wildReadState, wildReadFull, concReadHasHeavy)
		}
		if needWildWrite {
			wildWriteBytes = p.prepareWildOp(&wildWriteState, wildWriteSets, wildWriteFull, concWriteHasHeavy, anyConcAddsWriteSets)
		} else {
			resetWildOp(&wildWriteState, wildWriteFull, concWriteHasHeavy)
		}

		var wildReadFields, wildWriteFields []string
		wildReadMat, wildWriteMat := false, false

		emitItem := func(role, rt string, readFull bool, readConcSets []int32, writeFull bool, writeConcSets []int32, projected int64) (bool, error) {
			if maxBytes > 0 && itemBytes+projected > maxBytes {
				return true, nil
			}
			readFields := resolveOpFields(readFull, wildReadSets, readConcSets, &wildReadFields, &wildReadMat, &mergedReadBuf)
			writeFields := resolveOpFields(writeFull, wildWriteSets, writeConcSets, &wildWriteFields, &wildWriteMat, &mergedWriteBuf)
			raw, err := encode(V3RoleObligation{
				ResourceType: rt,
				Read:         V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: readFull, Fields: readFields}},
				Write:        V3FieldPolicy{Whitelist: V3Whitelist{FullAccess: writeFull, Fields: writeFields}},
				TenantID:     tenantStr,
				Role:         role,
			})
			if err != nil {
				return false, err
			}
			items = append(items, raw)
			itemBytes += int64(len(raw))
			itemCount++
			return false, nil
		}

		if numConcrete == 0 {
			if hasWild {
				proj := roleBase + syntheticAllLen + boolJSONLen(wildReadFull) + wildReadBytes + boolJSONLen(wildWriteFull) + wildWriteBytes
				exceeded, err := emitItem(roleName, "all", wildReadFull, nil, wildWriteFull, nil, proj)
				if err != nil {
					return nil, 0, 0, false, err
				}
				if exceeded {
					return nil, itemBytes, itemCount, true, nil
				}
			}
			continue
		}

		allEmitted := !hasWild
		emitAllIfDue := func(beforeRank int) (bool, error) {
			if allEmitted || beforeRank < allPos {
				return false, nil
			}
			allEmitted = true
			proj := roleBase + syntheticAllLen + boolJSONLen(wildReadFull) + wildReadBytes + boolJSONLen(wildWriteFull) + wildWriteBytes
			return emitItem(roleName, "all", wildReadFull, nil, wildWriteFull, nil, proj)
		}

		// Linear merge of concrete RTs (0..numConcrete-1), "all" at allPos, and exception groups.
		nextWildRT := 0
		emitWildUpTo := func(limit int) (bool, error) {
			if !hasWild {
				nextWildRT = limit
				return false, nil
			}
			perWild := roleBase + boolJSONLen(wildReadFull) + wildReadBytes + boolJSONLen(wildWriteFull) + wildWriteBytes
			for nextWildRT < limit {
				if exceeded, err := emitAllIfDue(nextWildRT); err != nil || exceeded {
					return exceeded, err
				}
				rtID := p.allConcreteRTs[nextWildRT]
				proj := perWild + p.rtJSONLen[rtID]
				exceeded, err := emitItem(roleName, p.rtTable[rtID], wildReadFull, nil, wildWriteFull, nil, proj)
				if err != nil {
					return false, err
				}
				if exceeded {
					return true, nil
				}
				nextWildRT++
			}
			return false, nil
		}

		for j := cStart; j < len(roleEvents); {
			rtRank := int(roleEvents[j].rtID)
			jEnd := j + 1
			for jEnd < len(roleEvents) && int(roleEvents[jEnd].rtID) == rtRank {
				jEnd++
			}
			exceeded, err := emitWildUpTo(rtRank)
			if err != nil {
				return nil, 0, 0, false, err
			}
			if exceeded {
				return nil, itemBytes, itemCount, true, nil
			}
			if exceeded, err := emitAllIfDue(rtRank); err != nil {
				return nil, 0, 0, false, err
			} else if exceeded {
				return nil, itemBytes, itemCount, true, nil
			}
			nextWildRT = rtRank + 1

			concReadSets = concReadSets[:0]
			concWriteSets = concWriteSets[:0]
			readFull := wildReadFull
			writeFull := wildWriteFull
			for _, ev := range roleEvents[j:jEnd] {
				if ev.opFlags&v3OblOpRead != 0 {
					if ev.opFlags&v3OblOpFull != 0 {
						readFull = true
					} else if ev.setID >= 0 {
						concReadSets = append(concReadSets, ev.setID)
					}
				}
				if ev.opFlags&v3OblOpWrt != 0 {
					if ev.opFlags&v3OblOpFull != 0 {
						writeFull = true
					} else if ev.setID >= 0 {
						concWriteSets = append(concWriteSets, ev.setID)
					}
				}
			}
			concReadSets = dedupSortedInt32(concReadSets)
			concWriteSets = dedupSortedInt32(concWriteSets)
			readBytes := p.computeOpFieldsBytes(readFull, &wildReadState, concReadSets, &concHeavyBuf, &concLightBuf)
			writeBytes := p.computeOpFieldsBytes(writeFull, &wildWriteState, concWriteSets, &concHeavyBuf, &concLightBuf)

			rtID := p.allConcreteRTs[rtRank]
			proj := roleBase + p.rtJSONLen[rtID] + boolJSONLen(readFull) + readBytes + boolJSONLen(writeFull) + writeBytes
			exceeded, err = emitItem(roleName, p.rtTable[rtID], readFull, concReadSets, writeFull, concWriteSets, proj)
			if err != nil {
				return nil, 0, 0, false, err
			}
			if exceeded {
				return nil, itemBytes, itemCount, true, nil
			}
			j = jEnd
		}
		exceeded, err := emitWildUpTo(numConcrete)
		if err != nil {
			return nil, 0, 0, false, err
		}
		if exceeded {
			return nil, itemBytes, itemCount, true, nil
		}
		if exceeded, err := emitAllIfDue(numConcrete); err != nil {
			return nil, 0, 0, false, err
		} else if exceeded {
			return nil, itemBytes, itemCount, true, nil
		}
	}

	if items == nil {
		items = [][]byte{}
	}
	return items, itemBytes, itemCount, false, nil
}

func (p *v3ObligationsPlan) materializeFields(setIDs []int32) []string {
	if len(setIDs) == 0 {
		return []string{}
	}
	if len(setIDs) == 1 {
		return slices.Clone(p.fieldSets[setIDs[0]].fields)
	}
	var out []string
	p.forEachUniqueFieldString(setIDs, func(s string) {
		out = append(out, s)
	})
	if out == nil {
		return []string{}
	}
	return out
}

func slotToFieldsBytes(totalSlots int64) int64 {
	if totalSlots <= 0 {
		return 0
	}
	return totalSlots - 1
}

func boolJSONLen(b bool) int64 {
	if b {
		return 4
	}
	return 5
}

func dedupSortedInt32(s []int32) []int32 {
	if len(s) <= 1 {
		return s
	}
	slices.Sort(s)
	return slices.Compact(s)
}

func unionSortedInt32(dst, a, b []int32) []int32 {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] < b[j]:
			dst = append(dst, a[i])
			i++
		case b[j] < a[i]:
			dst = append(dst, b[j])
			j++
		default:
			dst = append(dst, a[i])
			i++
			j++
		}
	}
	dst = append(dst, a[i:]...)
	dst = append(dst, b[j:]...)
	return dst
}

func mergeSortedStrings(dst, a, b []string) []string {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] < b[j]:
			dst = append(dst, a[i])
			i++
		case b[j] < a[i]:
			dst = append(dst, b[j])
			j++
		default:
			dst = append(dst, a[i])
			i++
			j++
		}
	}
	dst = append(dst, a[i:]...)
	dst = append(dst, b[j:]...)
	if dst == nil {
		return []string{}
	}
	return dst
}

func encodeInt32Key(ids []int32) string {
	buf := make([]byte, len(ids)*4)
	for i, id := range ids {
		binary.LittleEndian.PutUint32(buf[i*4:], uint32(id))
	}
	return string(buf)
}
