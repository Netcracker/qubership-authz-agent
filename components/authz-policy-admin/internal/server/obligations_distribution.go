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

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"

	"authz-agent/components/authz-policy-admin/internal/model"
)

var (
	obligationsHashHeader = []byte("obligations-hash-v1\n")
	jsonAllLiteral        = []byte(`"all"`)

	oblItemPrefixRT     = []byte(`{"resourceType":`)
	oblItemMidRead      = []byte(`,"read":`)
	oblItemMidWrite     = []byte(`,"write":`)
	oblItemMidTenant    = []byte(`,"tenantId":`)
	oblItemMidRole      = []byte(`,"role":`)
	oblItemCloseBrace   = []byte(`}`)
	oblItemComma        = []byte(`,`)
	oblEnvelopeSuffix   = []byte(`]}`)
	errStreamWriteLimit = errors.New("obligations response stream exceeded write deadline")
)

// obligationsSnapshot is an immutable cached snapshot of the obligations
// collection at one committed revision.
type obligationsSnapshot struct {
	vec          snapshotVector
	lastModified time.Time
	hash         string
	tenants      []*model.TenantV3ObligationsSnapshot
}

// buildObligationsSnapshot reads all stored domain obligations in one
// REPEATABLE READ READ ONLY transaction and compiles an immutable
// [obligationsSnapshot] outside the transaction, streaming the canonical
// framed SHA-256 hash directly during per-tenant snapshot construction so
// hash-only fingerprints are never retained on the cached snapshot.
func (s *Server) buildObligationsSnapshot(ctx context.Context) (*obligationsSnapshot, int64, error) {
	vec, last, docs, err := s.st.exportedObligations(ctx)
	if err != nil {
		return nil, 0, wrapDBUnavailable(err)
	}
	snap, err := compileObligationsSnapshot(vec, last, docs, s.obligationsPolicyPoolCap)
	if err != nil {
		return nil, 0, err
	}
	return snap, vec.obligations, nil
}

func compileObligationsSnapshot(vec snapshotVector, last time.Time, docs []tenantDocument, policyPoolCap int64) (*obligationsSnapshot, error) {
	h := sha256.New()
	_, _ = h.Write(obligationsHashHeader)
	_, _ = h.Write([]byte{'['})
	var tenants []*model.TenantV3ObligationsSnapshot
	for i := 0; i < len(docs); {
		tenant := docs[i].tenant
		j := i
		for j < len(docs) && docs[j].tenant == tenant {
			j++
		}
		domainDocs := make([][]byte, j-i)
		for k, d := range docs[i:j] {
			domainDocs[k] = d.doc
		}
		tw := &commaHashWriter{w: h, needComma: len(tenants) > 0}
		ts, err := model.BuildTenantV3ObligationsSnapshotWithHashWriter(tenant, domainDocs, false, policyPoolCap, tw)
		if err != nil {
			return nil, err
		}
		if len(ts.Roles) > 0 {
			tenants = append(tenants, ts)
		}
		i = j
	}
	_, _ = h.Write([]byte{']'})
	return &obligationsSnapshot{
		vec:          vec,
		lastModified: last,
		hash:         hex.EncodeToString(h.Sum(nil)),
		tenants:      tenants,
	}, nil
}

// commaHashWriter emits a single leading comma before the first non-empty
// write for a tenant when earlier non-empty tenants have already been hashed.
type commaHashWriter struct {
	w         io.Writer
	needComma bool
}

func (c *commaHashWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.needComma {
		c.needComma = false
		if _, err := c.w.Write([]byte{','}); err != nil {
			return 0, err
		}
	}
	return c.w.Write(p)
}

type resolvedReqKind uint8

const (
	reqKindAll resolvedReqKind = iota
	reqKindConcrete
	reqKindUnlisted
)

type resolvedReqRT struct {
	emittedRT     string
	emittedRTJSON []byte
	kind          resolvedReqKind
	concreteRank  int32
}

// onResolveTenantRTSort is an optional test hook invoked when
// resolveTenantRequestedRTs sorts requested resource types for GET emission.
var onResolveTenantRTSort func()

func resolveTenantRequestedRTs(ts *model.TenantV3ObligationsSnapshot, requested []requestedResourceType) ([]resolvedReqRT, int64, error) {
	out := make([]resolvedReqRT, 0, len(requested))
	var sumJSONLen int64
	for _, req := range requested {
		if req.folded == "all" {
			out = append(out, resolvedReqRT{
				emittedRT:     "all",
				emittedRTJSON: jsonAllLiteral,
				kind:          reqKindAll,
				concreteRank:  -1,
			})
			sumJSONLen += int64(len(jsonAllLiteral))
			continue
		}
		if rank, ok := ts.ConcreteRankByFolded[req.folded]; ok {
			rtJSON := ts.ConcreteRTJSON[rank]
			out = append(out, resolvedReqRT{
				emittedRT:     ts.ConcreteRTs[rank],
				emittedRTJSON: rtJSON,
				kind:          reqKindConcrete,
				concreteRank:  rank,
			})
			sumJSONLen += int64(len(rtJSON))
			continue
		}
		rtJSON, err := encode(req.spelling)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, resolvedReqRT{
			emittedRT:     req.spelling,
			emittedRTJSON: rtJSON,
			kind:          reqKindUnlisted,
			concreteRank:  -1,
		})
		sumJSONLen += int64(len(rtJSON))
	}
	if onResolveTenantRTSort != nil {
		onResolveTenantRTSort()
	}
	slices.SortFunc(out, func(a, b resolvedReqRT) int {
		return strings.Compare(a.emittedRT, b.emittedRT)
	})
	return out, sumJSONLen, nil
}

// responseSize computes the exact byte length of the obligations response for
// requested in O(tenants) unfiltered (using precomputed per-tenant totals) or
// O(tenants*requested + matched_overrides) filtered without sorting requested
// resource types.
func (s *obligationsSnapshot) responseSize(requested []requestedResourceType, visitedOverrides *int64) (int64, error) {
	var itemBytes, itemCount int64
	if len(requested) == 0 {
		for _, ts := range s.tenants {
			itemBytes += ts.UnfilteredItemBytes
			itemCount += ts.UnfilteredItemCount
		}
		return v3ResponseBytes(collectionObligations, itemBytes, itemCount), nil
	}

	reqCount := int64(len(requested))
	for _, ts := range s.tenants {
		tenantBase := model.V3ObligationItemWrapperBytes + int64(len(ts.TenantJSON))
		var sumReqRTJSONLen int64
		for _, req := range requested {
			if req.folded == "all" {
				sumReqRTJSONLen += int64(len(jsonAllLiteral))
				continue
			}
			if rank, ok := ts.ConcreteRankByFolded[req.folded]; ok {
				rtJSONLen := int64(len(ts.ConcreteRTJSON[rank]))
				sumReqRTJSONLen += rtJSONLen
				for _, ref := range ts.OverridesByRTRank[rank] {
					if visitedOverrides != nil {
						*visitedOverrides++
					}
					role := &ts.Roles[ref.RoleIdx]
					ov := &role.Overrides[ref.OverrideIdx]
					if role.HasWild {
						itemBytes += (ov.ReadJSONLen - role.WildRead.JSONLen) + (ov.WriteJSONLen - role.WildWrite.JSONLen)
					} else {
						itemCount++
						itemBytes += tenantBase + int64(len(role.RoleJSON)) + rtJSONLen + ov.ReadJSONLen + ov.WriteJSONLen
					}
				}
				continue
			}
			rtJSON, err := encode(req.spelling)
			if err != nil {
				return 0, err
			}
			sumReqRTJSONLen += int64(len(rtJSON))
		}
		itemCount += ts.WildRoleCount * reqCount
		itemBytes += reqCount*ts.SumWildFixedItemBytes + ts.WildRoleCount*sumReqRTJSONLen
	}
	return v3ResponseBytes(collectionObligations, itemBytes, itemCount), nil
}

func (s *obligationsSnapshot) envelopePrefix() ([]byte, error) {
	hashJSON, err := encode(s.hash)
	if err != nil {
		return nil, err
	}
	stampJSON, err := encode(s.lastModified.UTC().Format(v3TimestampLayout))
	if err != nil {
		return nil, err
	}
	prefix := make([]byte, 0, 160)
	prefix = append(prefix, `{"hash":`...)
	prefix = append(prefix, hashJSON...)
	prefix = append(prefix, `,"lastModificationTimestamp":`...)
	prefix = append(prefix, stampJSON...)
	prefix = append(prefix, `,"obligations":[`...)
	return prefix, nil
}

type oblStreamStage uint8

const (
	oblStagePrefix oblStreamStage = iota
	oblStageNextItem
	oblStageItemComma
	oblStageItemPrefixRT
	oblStageItemRT
	oblStageItemMidRead
	oblStageReadPolicy
	oblStageWriteMid
	oblStageWritePolicy
	oblStageItemMidTenant
	oblStageItemTenant
	oblStageItemMidRole
	oblStageItemRole
	oblStageItemCloseBrace
	oblStageSuffix
	oblStageDone
)

type matchedOverrideRef struct {
	roleIdx   int32
	rtSortPos int32
	ovIdx     int32
}

// obligationsStreamReader streams one GET /access/v3/config/obligations JSON
// response directly from an immutable [obligationsSnapshot] using O(1) framing
// memory and zero background goroutines. Close releases all snapshot and cursor
// references immediately.
type obligationsStreamReader struct {
	snap      *obligationsSnapshot
	requested []requestedResourceType
	deadline  time.Time
	closed    bool

	stage oblStreamStage
	buf   []byte
	pos   int

	emittedAny bool

	// Tenant / role / item traversal cursors.
	tenantIdx   int
	tenantReady bool
	roleIdx     int
	ovPos       int
	rtPos       int
	allEmitted  bool

	// Per-tenant filtered state (populated only when len(requested) > 0).
	resolvedRTs []resolvedReqRT
	matched     []matchedOverrideRef
	matchPos    int
	wildPos     int
	roleSteps   int64

	// Active item fields.
	curTenantJSON []byte
	curRoleJSON   []byte
	curRTJSON     []byte
	curTS         *model.TenantV3ObligationsSnapshot
	curWriteFull  bool
	curWriteCID   int32
	curWriteWild  []int32
	curWriteConc  []int32

	fieldReader model.V3FieldPolicyReader
}

func newObligationsStreamReader(
	snap *obligationsSnapshot,
	requested []requestedResourceType,
	writeTimeout time.Duration,
) (*obligationsStreamReader, error) {
	prefix, err := snap.envelopePrefix()
	if err != nil {
		return nil, err
	}
	var deadline time.Time
	if writeTimeout > 0 {
		deadline = time.Now().Add(writeTimeout)
	}
	return &obligationsStreamReader{
		snap:      snap,
		requested: requested,
		deadline:  deadline,
		stage:     oblStagePrefix,
		buf:       prefix,
	}, nil
}

// Close implements [io.Closer], releasing all snapshot and cursor references
// idempotently so superseded snapshots become eligible for garbage collection.
func (r *obligationsStreamReader) Close() error {
	r.closed = true
	r.snap = nil
	r.requested = nil
	r.buf = nil
	r.resolvedRTs = nil
	r.matched = nil
	r.matchPos = 0
	r.wildPos = 0
	r.curTenantJSON = nil
	r.curRoleJSON = nil
	r.curRTJSON = nil
	r.curTS = nil
	r.curWriteWild = nil
	r.curWriteConc = nil
	r.fieldReader = model.V3FieldPolicyReader{}
	r.stage = oblStageDone
	return nil
}

// Read implements [io.Reader], writing up to len(dst) bytes of the streamed
// JSON response into dst.
func (r *obligationsStreamReader) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if r.closed {
		return 0, io.EOF
	}
	if !r.deadline.IsZero() && time.Now().After(r.deadline) {
		_ = r.Close()
		return 0, errStreamWriteLimit
	}

	written := 0
	for written < len(dst) {
		switch r.stage {
		case oblStagePrefix:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.stage = oblStageNextItem
			}

		case oblStageNextItem:
			ok, err := r.advanceItem()
			if err != nil {
				return written, err
			}
			if !ok {
				r.buf = oblEnvelopeSuffix
				r.pos = 0
				r.stage = oblStageSuffix
				continue
			}
			r.pos = 0
			if r.emittedAny {
				r.buf = oblItemComma
				r.stage = oblStageItemComma
			} else {
				r.emittedAny = true
				r.buf = oblItemPrefixRT
				r.stage = oblStageItemPrefixRT
			}

		case oblStageItemComma:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.buf = oblItemPrefixRT
				r.pos = 0
				r.stage = oblStageItemPrefixRT
			}

		case oblStageItemPrefixRT:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.buf = r.curRTJSON
				r.pos = 0
				r.stage = oblStageItemRT
			}

		case oblStageItemRT:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.buf = oblItemMidRead
				r.pos = 0
				r.stage = oblStageItemMidRead
			}

		case oblStageItemMidRead:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.stage = oblStageReadPolicy
			}

		case oblStageReadPolicy:
			n, err := r.fieldReader.Read(dst[written:])
			written += n
			if errors.Is(err, io.EOF) {
				r.buf = oblItemMidWrite
				r.pos = 0
				r.stage = oblStageWriteMid
			} else if err != nil {
				return written, err
			}

		case oblStageWriteMid:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.fieldReader.Reset(r.curTS, r.curWriteFull, r.curWriteCID, r.curWriteWild, r.curWriteConc)
				r.stage = oblStageWritePolicy
			}

		case oblStageWritePolicy:
			n, err := r.fieldReader.Read(dst[written:])
			written += n
			if errors.Is(err, io.EOF) {
				r.buf = oblItemMidTenant
				r.pos = 0
				r.stage = oblStageItemMidTenant
			} else if err != nil {
				return written, err
			}

		case oblStageItemMidTenant:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.buf = r.curTenantJSON
				r.pos = 0
				r.stage = oblStageItemTenant
			}

		case oblStageItemTenant:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.buf = oblItemMidRole
				r.pos = 0
				r.stage = oblStageItemMidRole
			}

		case oblStageItemMidRole:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.buf = r.curRoleJSON
				r.pos = 0
				r.stage = oblStageItemRole
			}

		case oblStageItemRole:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.buf = oblItemCloseBrace
				r.pos = 0
				r.stage = oblStageItemCloseBrace
			}

		case oblStageItemCloseBrace:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.stage = oblStageNextItem
			}

		case oblStageSuffix:
			n := copy(dst[written:], r.buf[r.pos:])
			r.pos += n
			written += n
			if r.pos >= len(r.buf) {
				r.stage = oblStageDone
			}

		case oblStageDone:
			if written == 0 {
				return 0, io.EOF
			}
			return written, nil
		}
	}
	return written, nil
}

func (r *obligationsStreamReader) setActiveItem(
	ts *model.TenantV3ObligationsSnapshot,
	role *model.V3RoleObligationSummary,
	rtJSON []byte,
	readFull bool, readCID int32, readWild, readConc []int32,
	writeFull bool, writeCID int32, writeWild, writeConc []int32,
) {
	r.curTS = ts
	r.curTenantJSON = ts.TenantJSON
	r.curRoleJSON = role.RoleJSON
	r.curRTJSON = rtJSON
	r.fieldReader.Reset(ts, readFull, readCID, readWild, readConc)
	r.curWriteFull = writeFull
	r.curWriteCID = writeCID
	r.curWriteWild = writeWild
	r.curWriteConc = writeConc
}

func (r *obligationsStreamReader) advanceItem() (bool, error) {
	for r.tenantIdx < len(r.snap.tenants) {
		ts := r.snap.tenants[r.tenantIdx]
		if len(r.requested) == 0 {
			if r.advanceUnfiltered(ts) {
				return true, nil
			}
			r.tenantIdx++
			r.roleIdx = 0
			r.ovPos = 0
			r.rtPos = 0
			r.allEmitted = false
			continue
		}

		if !r.tenantReady {
			resolved, _, err := resolveTenantRequestedRTs(ts, r.requested)
			if err != nil {
				return false, err
			}
			r.resolvedRTs = resolved
			r.matched = r.matched[:0]
			for rtSortPos, rt := range resolved {
				if rt.kind != reqKindConcrete {
					continue
				}
				for _, ref := range ts.OverridesByRTRank[rt.concreteRank] {
					r.matched = append(r.matched, matchedOverrideRef{
						roleIdx:   ref.RoleIdx,
						rtSortPos: int32(rtSortPos),
						ovIdx:     ref.OverrideIdx,
					})
				}
			}
			slices.SortFunc(r.matched, func(a, b matchedOverrideRef) int {
				if a.roleIdx != b.roleIdx {
					if a.roleIdx < b.roleIdx {
						return -1
					}
					return 1
				}
				if a.rtSortPos < b.rtSortPos {
					return -1
				}
				if a.rtSortPos > b.rtSortPos {
					return 1
				}
				return 0
			})
			r.tenantReady = true
			r.roleIdx = 0
			r.rtPos = 0
			r.matchPos = 0
			r.wildPos = 0
		}

		if r.advanceFiltered(ts) {
			return true, nil
		}
		r.tenantIdx++
		r.tenantReady = false
		r.roleIdx = 0
		r.rtPos = 0
		r.matchPos = 0
		r.wildPos = 0
	}
	return false, nil
}

func (r *obligationsStreamReader) advanceUnfiltered(ts *model.TenantV3ObligationsSnapshot) bool {
	for r.roleIdx < len(ts.Roles) {
		role := &ts.Roles[r.roleIdx]
		if !role.HasWild {
			if r.ovPos < len(role.Overrides) {
				ov := &role.Overrides[r.ovPos]
				r.ovPos++
				r.setActiveItem(ts, role, ts.ConcreteRTJSON[ov.RTRank],
					ov.ReadFull, -1, nil, ov.ConcReadSourceIDs,
					ov.WriteFull, -1, nil, ov.ConcWriteSourceIDs,
				)
				return true
			}
			r.roleIdx++
			r.ovPos = 0
			continue
		}

		// Every role with wildcard obligations retains its "all" entry at
		// ts.AllInsertPos in UTF-8 byte order alongside concrete RTs
		// (ADR-0110 R3).
		if !r.allEmitted && r.rtPos == ts.AllInsertPos {
			r.allEmitted = true
			r.setActiveItem(ts, role, jsonAllLiteral,
				role.WildRead.FullAccess, role.WildRead.CachedID, role.WildRead.SourceIDs, nil,
				role.WildWrite.FullAccess, role.WildWrite.CachedID, role.WildWrite.SourceIDs, nil,
			)
			return true
		}

		if r.rtPos < len(ts.ConcreteRTs) {
			rtRank := int32(r.rtPos)
			r.rtPos++
			if r.ovPos < len(role.Overrides) && role.Overrides[r.ovPos].RTRank == rtRank {
				ov := &role.Overrides[r.ovPos]
				r.ovPos++
				r.setActiveItem(ts, role, ts.ConcreteRTJSON[rtRank],
					ov.ReadFull, role.WildRead.CachedID, role.WildRead.SourceIDs, ov.ConcReadSourceIDs,
					ov.WriteFull, role.WildWrite.CachedID, role.WildWrite.SourceIDs, ov.ConcWriteSourceIDs,
				)
				return true
			}
			r.setActiveItem(ts, role, ts.ConcreteRTJSON[rtRank],
				role.WildRead.FullAccess, role.WildRead.CachedID, role.WildRead.SourceIDs, nil,
				role.WildWrite.FullAccess, role.WildWrite.CachedID, role.WildWrite.SourceIDs, nil,
			)
			return true
		}
		r.roleIdx++
		r.rtPos = 0
		r.ovPos = 0
		r.allEmitted = false
	}
	return false
}

func (r *obligationsStreamReader) advanceFiltered(ts *model.TenantV3ObligationsSnapshot) bool {
	// Output-proportional 2-way ordered merge of ts.WildRoleIdxs and r.matched:
	// O(WildRoleCount*len(requested) + len(matched)), never scanning unmatched
	// non-wildcard roles even when WildRoleCount > 0.
	for {
		r.roleSteps++
		hasWild := r.wildPos < len(ts.WildRoleIdxs)
		hasMatch := r.matchPos < len(r.matched)
		if !hasWild && !hasMatch {
			return false
		}

		// Continue emitting remaining requested RTs for the active wildcard role.
		if r.rtPos > 0 {
			return r.emitWildFilteredItem(ts, ts.WildRoleIdxs[r.wildPos])
		}

		if hasMatch && (!hasWild || r.matched[r.matchPos].roleIdx < ts.WildRoleIdxs[r.wildPos]) {
			m := r.matched[r.matchPos]
			r.matchPos++
			role := &ts.Roles[m.roleIdx]
			ov := &role.Overrides[m.ovIdx]
			rt := &r.resolvedRTs[m.rtSortPos]
			r.setActiveItem(ts, role, rt.emittedRTJSON,
				ov.ReadFull, -1, nil, ov.ConcReadSourceIDs,
				ov.WriteFull, -1, nil, ov.ConcWriteSourceIDs,
			)
			return true
		}

		wRoleIdx := ts.WildRoleIdxs[r.wildPos]
		if len(r.resolvedRTs) == 0 {
			r.wildPos++
			continue
		}
		return r.emitWildFilteredItem(ts, wRoleIdx)
	}
}

func (r *obligationsStreamReader) emitWildFilteredItem(ts *model.TenantV3ObligationsSnapshot, wRoleIdx int32) bool {
	role := &ts.Roles[wRoleIdx]
	rtSortPos := int32(r.rtPos)
	rt := &r.resolvedRTs[r.rtPos]
	r.rtPos++
	if r.rtPos == len(r.resolvedRTs) {
		r.rtPos = 0
		r.wildPos++
	}
	if r.matchPos < len(r.matched) &&
		r.matched[r.matchPos].roleIdx == wRoleIdx &&
		r.matched[r.matchPos].rtSortPos == rtSortPos {
		m := r.matched[r.matchPos]
		r.matchPos++
		ov := &role.Overrides[m.ovIdx]
		r.setActiveItem(ts, role, rt.emittedRTJSON,
			ov.ReadFull, role.WildRead.CachedID, role.WildRead.SourceIDs, ov.ConcReadSourceIDs,
			ov.WriteFull, role.WildWrite.CachedID, role.WildWrite.SourceIDs, ov.ConcWriteSourceIDs,
		)
		return true
	}
	r.setActiveItem(ts, role, rt.emittedRTJSON,
		role.WildRead.FullAccess, role.WildRead.CachedID, role.WildRead.SourceIDs, nil,
		role.WildWrite.FullAccess, role.WildWrite.CachedID, role.WildWrite.SourceIDs, nil,
	)
	return true
}

// effectiveWriteTimeout returns the configured Fiber server write timeout for
// c (honoring [Port.WriteTimeout] both below and above [defaultWriteTimeout]),
// falling back to fallback only when the app has no positive write timeout set.
func effectiveWriteTimeout(c fiber.Ctx, fallback time.Duration) time.Duration {
	if app := c.App(); app != nil && app.Server().WriteTimeout > 0 {
		return app.Server().WriteTimeout
	}
	return fallback
}

// sendStream writes the exact-length streamed JSON response for requested onto
// c, arming a bounded write deadline when writeTimeout > 0. When len(requested)
// > 0 and maxFilteredBytes > 0 and the projected response exceeds
// maxFilteredBytes, it aborts before writing headers and returns an error
// wrapping [errFilteredResponseLimit] (ADR-0110 R16).
func (s *obligationsSnapshot) sendStream(
	c fiber.Ctx,
	requested []requestedResourceType,
	maxFilteredBytes int64,
	snapshotHeader string,
	writeTimeout time.Duration,
	wrap func(io.ReadCloser) io.ReadCloser,
) error {
	exactBytes, err := s.responseSize(requested, nil)
	if err != nil {
		return err
	}
	if len(requested) > 0 && maxFilteredBytes > 0 && exactBytes > maxFilteredBytes {
		return fmt.Errorf("filtered v3 obligations response would be %d bytes, exceeding the limit of %d bytes: %w",
			exactBytes, maxFilteredBytes, errFilteredResponseLimit)
	}
	reader, err := newObligationsStreamReader(s, requested, writeTimeout)
	if err != nil {
		return err
	}
	var body io.ReadCloser = reader
	if wrap != nil {
		body = wrap(body)
	}
	if writeTimeout > 0 {
		_ = c.RequestCtx().SetWriteDeadline(time.Now().Add(writeTimeout))
	}
	if snapshotHeader != "" {
		c.Set(snapshotHeaderName, snapshotHeader)
	}
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSONCharsetUTF8)
	c.Status(http.StatusOK)
	streamSize := -1
	if exactBytes <= math.MaxInt {
		streamSize = int(exactBytes)
	}
	return c.SendStream(body, streamSize)
}
