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
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"authz-agent/components/authz-policy-admin/internal/model"
	"authz-agent/components/authz-policy-admin/internal/validate"
)

// putDomainObligations replaces the obligations of domain in tenant
// (PUT /access/v2/obligations/domainObligations/{domain}), returning the
// stored obligations array or the errors that refuse the write. A no-op write
// leaves the database and collection revision unchanged.
func (s *store) putDomainObligations(ctx context.Context, tenant, domain string, incoming []model.Obligation) (
	[]model.Obligation, []model.Error, error) {
	out := incoming
	if out == nil {
		out = []model.Obligation{}
	}
	errs, err := s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT domain, accounted_bytes, document::text FROM obligations WHERE tenant = $1 ORDER BY domain COLLATE "C"`,
			tenant,
		)
		if err != nil {
			return fmt.Errorf("reading obligations of tenant %q: %w", tenant, err)
		}
		defer func() { _ = rows.Close() }()

		var oldOblUsage validate.Usage
		var oldOblAccountedSum int64
		var oldDomainCanon []byte
		var oldDomainBytes int64
		var oldDomainAccounted int64
		oldDomainPresent := false
		otherDomainDocs := make(map[string][]byte)
		var otherDomainSlice [][]byte

		for rows.Next() {
			var dom string
			var accounted int64
			var rawDoc []byte
			if err := rows.Scan(&dom, &accounted, &rawDoc); err != nil {
				return fmt.Errorf("scanning obligation row for tenant %q: %w", tenant, err)
			}
			canon, err := model.Canonical(rawDoc)
			if err != nil {
				return fmt.Errorf("canonicalizing obligation row for domain %q: %w", dom, err)
			}
			sz, err := model.MeasurementBytes(rawDoc)
			if err != nil {
				return fmt.Errorf("measuring obligation row for domain %q: %w", dom, err)
			}
			oldOblUsage.Bytes += sz
			oldOblAccountedSum += accounted
			if dom == domain {
				oldDomainPresent = true
				oldDomainCanon = canon
				oldDomainBytes = sz
				oldDomainAccounted = accounted
			} else {
				otherDomainDocs[dom] = canon
				otherDomainSlice = append(otherDomainSlice, canon)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}

		setsUsage, err := readSetsUsageRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		pipRows, err := readAllPIPsRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}
		pipsUsage := rawPIPsUsage(pipRows)
		otherUsage := validate.Usage{
			Bytes:    setsUsage.Bytes + pipsUsage.Bytes,
			Elements: setsUsage.Elements + pipsUsage.Elements,
		}

		removalOnly := model.RemovalOnlyObligations(oldDomainCanon, incoming)
		written := model.WrittenObligations(oldDomainCanon, incoming)

		var newDomainCanon []byte
		var newDomainBytes int64
		if len(incoming) > 0 {
			rawEnc, err := encode(incoming)
			if err != nil {
				return fmt.Errorf("encoding obligations for domain %q: %w", domain, err)
			}
			newDomainCanon, err = model.Canonical(rawEnc)
			if err != nil {
				return fmt.Errorf("canonicalizing obligations for domain %q: %w", domain, err)
			}
			newDomainBytes, err = model.MeasurementBytes(newDomainCanon)
			if err != nil {
				return fmt.Errorf("measuring obligations for domain %q: %w", domain, err)
			}
		}

		// No-op check before duplicate/limit refusals.
		if len(incoming) == 0 && !oldDomainPresent {
			return nil
		}
		if len(incoming) > 0 && oldDomainPresent && bytes.Equal(oldDomainCanon, newDomainCanon) {
			return nil
		}

		var refused []model.Error
		if !removalOnly {
			refused = append(refused, model.CheckObligationDuplicates(otherDomainDocs, written)...)
		}

		deltaTenantBytes := newDomainBytes - oldDomainBytes
		deltaAccountedBytes := newDomainBytes - oldDomainAccounted
		tenantOblDrift := oldOblUsage.Bytes - oldOblAccountedSum
		var deltaOblCount int64
		switch {
		case !oldDomainPresent && len(incoming) > 0:
			deltaOblCount = 1
		case oldDomainPresent && len(incoming) == 0:
			deltaOblCount = -1
		}

		beforeTenant := validate.Usage{
			Bytes:    otherUsage.Bytes + oldOblUsage.Bytes,
			Elements: otherUsage.Elements,
		}
		afterTenant := validate.Usage{
			Bytes:    beforeTenant.Bytes + deltaTenantBytes,
			Elements: beforeTenant.Elements,
		}
		beforeTotalCheck := validate.Usage{
			Bytes:    max(int64(0), beforeTotal.Bytes+tenantOblDrift),
			Elements: beforeTotal.Elements,
		}
		afterTotalCheck := validate.Usage{
			Bytes:    max(int64(0), beforeTotalCheck.Bytes+deltaTenantBytes),
			Elements: beforeTotal.Elements,
		}
		afterTotalPersist := validate.Usage{
			Bytes:    max(int64(0), beforeTotal.Bytes+deltaAccountedBytes),
			Elements: beforeTotal.Elements,
		}
		refused = append(refused, validate.CheckLimits(beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck, s.limits, removalOnly)...)

		afterDomainDocs := otherDomainSlice
		if len(newDomainCanon) > 0 {
			afterDomainDocs = append(afterDomainDocs, newDomainCanon)
		}
		afterCol, afterTenantCol, v3Errs, err := planTenantObligationsV3Size(ctx, tx, tenant, afterDomainDocs, s.limits, removalOnly)
		if err != nil {
			return err
		}
		refused = append(refused, v3Errs...)
		if len(refused) > 0 {
			return &refusal{refused}
		}

		if len(incoming) == 0 {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM obligations WHERE tenant = $1 AND domain = $2`,
				tenant, domain,
			); err != nil {
				return fmt.Errorf("clearing obligations for domain %q: %w", domain, err)
			}
		} else {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO obligations (tenant, domain, document, accounted_bytes)
				 VALUES ($1, $2, $3::jsonb, $4)
				 ON CONFLICT (tenant, domain) DO UPDATE
				 SET document = EXCLUDED.document, accounted_bytes = EXCLUDED.accounted_bytes`,
				tenant, domain, string(newDomainCanon), newDomainBytes,
			); err != nil {
				return fmt.Errorf("writing obligations for domain %q: %w", domain, err)
			}
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE admin_state
			 SET source_bytes = $1,
			     source_elements = $2,
			     obligations_count = GREATEST(0, obligations_count + $3),
			     obligations_bytes = GREATEST(0, obligations_bytes + $4)
			 WHERE id = 1`,
			afterTotalPersist.Bytes, afterTotalPersist.Elements, deltaOblCount, deltaAccountedBytes,
		); err != nil {
			return fmt.Errorf("updating admin_state for obligations: %w", err)
		}
		if err := updateTenantCollectionSize(ctx, tx, tenant, collectionFormV3Obligations, afterTenantCol); err != nil {
			return err
		}
		if err := updateCollectionSize(ctx, tx, collectionFormV3Obligations, afterCol); err != nil {
			return err
		}
		return bumpRevision(ctx, tx, collectionObligations)
	})
	return out, errs, err
}

func planTenantObligationsV3Size(
	ctx context.Context,
	tx *sql.Tx,
	tenant string,
	afterDomainDocs [][]byte,
	limits validate.Limits,
	removalOnly bool,
) (afterCol, afterTenantCol collectionSize, errs []model.Error, err error) {
	beforeCol, err := readCollectionSize(ctx, tx, collectionFormV3Obligations)
	if err != nil {
		return collectionSize{}, collectionSize{}, nil, err
	}
	beforeTenantCol, err := readTenantCollectionSize(ctx, tx, tenant, collectionFormV3Obligations)
	if err != nil {
		return collectionSize{}, collectionSize{}, nil, err
	}
	beforeResp := v3ResponseBytes(collectionObligations, beforeCol.itemBytes, beforeCol.itemCount)
	otherBytes := beforeCol.itemBytes - beforeTenantCol.itemBytes
	otherCount := beforeCol.itemCount - beforeTenantCol.itemCount
	limitResp := max(limits.MaxCollectionBytes, beforeResp)

	// Always enforce R13 collection response growth limit, even on removalOnly
	// writes (for example, removing a FULL_ACCESS obligation that exposes a
	// larger field list) (ADR-0112 R13, R17).
	shouldStop := func(itemBytes, itemCount int64) bool {
		return v3ResponseBytes(collectionObligations, otherBytes+itemBytes, otherCount+itemCount) > limitResp
	}
	itemBytes, itemCount, exceeded, err := model.MeasureTenantV3Obligations(tenant, afterDomainDocs, true, shouldStop)
	if err != nil {
		return collectionSize{}, collectionSize{}, nil, fmt.Errorf("sizing v3 obligations for tenant %q: %w", tenant, err)
	}
	if exceeded {
		return collectionSize{}, collectionSize{}, []model.Error{{
			Code:   model.LimitExceeded,
			Record: -1,
			Text:   fmt.Sprintf("v3 obligations response would exceed the limit of %d bytes", limits.MaxCollectionBytes),
		}}, nil
	}
	afterTenantCol = collectionSize{itemBytes: itemBytes, itemCount: itemCount}
	afterCol = collectionSize{
		itemBytes: otherBytes + afterTenantCol.itemBytes,
		itemCount: otherCount + afterTenantCol.itemCount,
	}
	afterResp := v3ResponseBytes(collectionObligations, afterCol.itemBytes, afterCol.itemCount)
	errs = validate.CheckCollectionLimit(collectionObligations, beforeResp, afterResp, limits, removalOnly)
	return afterCol, afterTenantCol, errs, nil
}

// listPermissions reads ACTIVE top-level policy sets of tenant and returns the
// bounded JSON array for GET /access/v1/permissions/list.
func (s *store) listPermissions(ctx context.Context, tenant string, maxExportBytes int64) ([]byte, bool, error) {
	db, err := s.open(ctx)
	if err != nil {
		return nil, false, err
	}
	rows, err := db.DB.QueryContext(ctx,
		`SELECT id::text, status, type, domain, document::text FROM policy_sets
		 WHERE tenant = $1 AND status = 'ACTIVE' ORDER BY id`,
		tenant,
	)
	if err != nil {
		return nil, false, fmt.Errorf("reading active policy sets for tenant %q: %w", tenant, err)
	}
	defer func() { _ = rows.Close() }()

	var activeRoots []model.PolicySet
	for rows.Next() {
		var r storedSet
		var doc []byte
		if err := rows.Scan(&r.id, &r.status, &r.typ, &r.domain, &doc); err != nil {
			return nil, false, fmt.Errorf("scanning active policy set for tenant %q: %w", tenant, err)
		}
		if err := json.Unmarshal(doc, &r.set); err != nil {
			return nil, false, fmt.Errorf("reading the policy set %s: %w", r.id, err)
		}
		activeRoots = append(activeRoots, resolveStoredRoot(&r))
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return model.CollectPermissionsBounded(activeRoots, maxExportBytes)
}

// listPermissionsByRole reads permission PIPs of tenant and returns the
// bounded JSON response for GET /access/v1/permissions/list/{role}.
func (s *store) listPermissionsByRole(ctx context.Context, tenant, role, level string, maxExportBytes int64) ([]byte, bool, error) {
	db, err := s.open(ctx)
	if err != nil {
		return nil, false, err
	}
	rows, err := db.DB.QueryContext(ctx,
		`SELECT name, domain, document::text FROM pips
		 WHERE tenant = $1 AND name LIKE '%subject.permissions%'
		 ORDER BY name COLLATE "C"`,
		tenant,
	)
	if err != nil {
		return nil, false, fmt.Errorf("reading permission PIPs for tenant %q: %w", tenant, err)
	}
	defer func() { _ = rows.Close() }()

	var pips []model.PIP
	for rows.Next() {
		var name string
		var dom sql.NullString
		var doc []byte
		if err := rows.Scan(&name, &dom, &doc); err != nil {
			return nil, false, fmt.Errorf("scanning permission PIP for tenant %q: %w", tenant, err)
		}
		var p model.PIP
		if err := json.Unmarshal(doc, &p); err != nil {
			return nil, false, fmt.Errorf("reading the PIP declaration %q: %w", name, err)
		}
		p.Name = name
		if dom.Valid {
			d := dom.String
			p.Domain = &d
		} else {
			p.Domain = nil
		}
		pips = append(pips, p)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return model.FindAndEncodePermissionsByRoleBounded(pips, role, level, maxExportBytes)
}

// assignPermissions atomically updates the tenant's MAPPING PIP declarations
// for POST /access/v1/permissions/assign.
func (s *store) assignPermissions(ctx context.Context, tenant string, req model.AssignPermissionsRequest) ([]model.Error, error) {
	return s.write(ctx, func(ctx context.Context, tx *sql.Tx, beforeTotal validate.Usage) error {
		allPIPRows, err := readAllPIPsRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		setsUsage, err := readSetsUsageRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		oblUsage, oblDrift, err := readObligationsUsageRaw(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if s.afterRead != nil {
			s.afterRead()
		}

		decodedPIPs := make([]model.PIP, 0, len(allPIPRows))
		corruptByName := make(map[string]error)
		rawByName := make(map[string]rawPIPRow, len(allPIPRows))
		for _, r := range allPIPRows {
			rawByName[r.name] = r
			var p model.PIP
			if err := json.Unmarshal(r.canonical, &p); err != nil {
				corruptByName[r.name] = err
				continue
			}
			p.Name = r.name
			if r.domain.Valid {
				d := r.domain.String
				p.Domain = &d
			} else {
				p.Domain = nil
			}
			decodedPIPs = append(decodedPIPs, p)
		}

		oldPIPsUsage := rawPIPsUsage(allPIPRows)
		otherUsage := validate.Usage{
			Bytes:    setsUsage.Bytes + oblUsage.Bytes,
			Elements: setsUsage.Elements,
		}
		beforeTenantBytes := otherUsage.Bytes + oldPIPsUsage.Bytes
		bufCap := max(s.limits.MaxTenantBytes, s.limits.MaxCollectionBytes, beforeTenantBytes) + 1

		var level string
		if req.Level == nil {
			for name, cerr := range corruptByName {
				if strings.Contains(name, "subject.permissions") {
					return fmt.Errorf("corrupt permission PIP %q: %w", name, cerr)
				}
			}
			level, err = model.EffectivePermissionsLevel(decodedPIPs)
			if err != nil {
				return err
			}
		} else {
			level = *req.Level
		}

		res, errs, internalErr := model.ApplyAssignPermissions(
			tenant, decodedPIPs, corruptByName, req.Role, level, req.Mapping, bufCap,
		)
		if internalErr != nil {
			return internalErr
		}
		if len(errs) > 0 {
			return &refusal{errs}
		}
		if len(res.Changed) == 0 && !res.CreatedSubjectPerms && !res.BudgetExceeded {
			return nil
		}

		// Step 5: always validate affected PIPs via validate.PIPs (no R17 exemption).
		afterPIPsMap := make(map[string]string, len(allPIPRows)+1)
		for _, r := range allPIPRows {
			afterPIPsMap[r.name] = extractRawPIPType(r.canonical)
		}
		for i := range res.Changed {
			afterPIPsMap[res.Changed[i].Name] = effectivePIPType(&res.Changed[i])
		}
		refused := validate.PIPs(tenant, res.Changed, afterPIPsMap)
		if len(res.Changed) > 0 {
			changedByName := make(map[string]model.PIP, len(res.Changed))
			skip := make(map[string]struct{}, len(res.Changed))
			for i := range res.Changed {
				changedByName[res.Changed[i].Name] = res.Changed[i]
				skip[res.Changed[i].Name] = struct{}{}
			}
			afterPIPs := make([]model.PIP, 0, len(decodedPIPs)+len(res.Changed))
			seenAfter := make(map[string]struct{}, len(decodedPIPs)+len(res.Changed))
			for i := range decodedPIPs {
				name := decodedPIPs[i].Name
				if repl, ok := changedByName[name]; ok {
					afterPIPs = append(afterPIPs, repl)
				} else {
					afterPIPs = append(afterPIPs, decodedPIPs[i])
				}
				seenAfter[name] = struct{}{}
			}
			for i := range res.Changed {
				if _, ok := seenAfter[res.Changed[i].Name]; !ok {
					afterPIPs = append(afterPIPs, res.Changed[i])
				}
			}
			refused = append(refused, validate.PIPDependencies(decodedPIPs, afterPIPs, skip)...)
		}

		deltaElem := int64(0)
		if res.CreatedSubjectPerms {
			deltaElem = 1
		}

		// Step 7: bounded preflight refusal without allocating oversized mapping JSON.
		if res.BudgetExceeded {
			beforeTenant := validate.Usage{
				Bytes:    beforeTenantBytes,
				Elements: otherUsage.Elements + oldPIPsUsage.Elements,
			}
			beforeTotalCheck := validate.Usage{
				Bytes:    max(int64(0), beforeTotal.Bytes+oblDrift),
				Elements: beforeTotal.Elements,
			}
			hasLimitErr := false
			if deltaElem > 0 {
				if beforeTenant.Elements+deltaElem > s.limits.MaxTenantElements {
					hasLimitErr = true
					refused = append(refused, model.Error{
						Code:   model.LimitExceeded,
						Record: -1,
						Text:   fmt.Sprintf("tenant element count would exceed the limit of %d elements", s.limits.MaxTenantElements),
					})
				}
				if beforeTotalCheck.Elements+deltaElem > s.limits.MaxTotalElements {
					hasLimitErr = true
					refused = append(refused, model.Error{
						Code:   model.LimitExceeded,
						Record: -1,
						Text:   fmt.Sprintf("installation element count would exceed the limit of %d elements", s.limits.MaxTotalElements),
					})
				}
			}
			projectedDelta := res.ProjectedDeltaBytes
			for i := range res.Changed {
				rawRow, ok := rawByName[res.Changed[i].Name]
				if !ok {
					continue
				}
				rawEnc, err := encode(res.Changed[i])
				if err != nil {
					return err
				}
				canonBase, err := model.Canonical(rawEnc)
				if err != nil {
					return err
				}
				baseSize, err := model.MeasurementBytes(canonBase)
				if err != nil {
					return err
				}
				projectedDelta += baseSize - rawRow.size
			}
			if projectedDelta > 0 {
				if beforeTenant.Bytes+projectedDelta > s.limits.MaxTenantBytes {
					hasLimitErr = true
					refused = append(refused, model.Error{
						Code:   model.LimitExceeded,
						Record: -1,
						Text:   fmt.Sprintf("tenant stored size would exceed the limit of %d bytes", s.limits.MaxTenantBytes),
					})
				}
				if beforeTotalCheck.Bytes+projectedDelta > s.limits.MaxTotalBytes {
					hasLimitErr = true
					refused = append(refused, model.Error{
						Code:   model.LimitExceeded,
						Record: -1,
						Text:   fmt.Sprintf("installation stored size would exceed the limit of %d bytes", s.limits.MaxTotalBytes),
					})
				}
			}
			v3Errs, err := checkBoundedMergedV3PIPs(ctx, tx, tenant, res.AfterTenantV3Bytes, res.AfterTenantV3Count, s.limits)
			if err != nil {
				return err
			}
			if len(v3Errs) > 0 {
				hasLimitErr = true
				refused = append(refused, v3Errs...)
			}
			if !hasLimitErr {
				refused = append(refused, model.Error{
					Code:   model.LimitExceeded,
					Record: -1,
					Text:   fmt.Sprintf("tenant stored size would exceed the limit of %d bytes", s.limits.MaxTenantBytes),
				})
			}
			return &refusal{refused}
		}

		// Step 8: bounded canonicalization of res.Changed.
		// Bound buffered canonical documents by the monotonic measurement
		// budget (bufCap - unchangedPIPsBytes) so valid grow-then-shrink
		// multi-PIP writes and verbatim \b/\f/U+2028/U+2029/trailing-zero
		// writes never trip anyPIPExceeded, while measurement overflows stop
		// buffering early and guarantee an R12 refusal.
		unchangedPIPsBytes := oldPIPsUsage.Bytes
		for i := range res.Changed {
			if oldRow, ok := rawByName[res.Changed[i].Name]; ok {
				unchangedPIPsBytes -= oldRow.size
			}
		}
		remainingMeasBuf := bufCap - unchangedPIPsBytes
		anyPIPExceeded := false
		changedDocs := make([][]byte, len(res.Changed))
		changedByName := make(map[string][]byte, len(res.Changed))
		var changedBytesDelta int64

		for i := range res.Changed {
			p := &res.Changed[i]
			rawEnc, err := encode(*p)
			if err != nil {
				return fmt.Errorf("encoding the PIP declaration %q: %w", p.Name, err)
			}
			var outDoc []byte
			var measBytes int64
			var exceeded bool
			if !anyPIPExceeded && remainingMeasBuf > 0 {
				outDoc, _, measBytes, exceeded, err = model.CanonicalBoundedMeasured(rawEnc, remainingMeasBuf)
			} else {
				outDoc, _, measBytes, exceeded, err = model.CanonicalBoundedMeasured(rawEnc, -1)
			}
			if err != nil {
				return fmt.Errorf("canonicalizing the PIP declaration %q: %w", p.Name, err)
			}
			docSize := measBytes
			if exceeded {
				if !anyPIPExceeded {
					clear(changedDocs)
					clear(changedByName)
				}
				anyPIPExceeded = true
				remainingMeasBuf = 0
			} else {
				changedDocs[i] = outDoc
				changedByName[p.Name] = outDoc
				remainingMeasBuf -= measBytes
			}
			if oldRow, existed := rawByName[p.Name]; existed {
				changedBytesDelta += docSize - oldRow.size
			} else {
				changedBytesDelta += docSize
			}
		}

		newPIPsUsage := validate.Usage{
			Bytes:    oldPIPsUsage.Bytes + changedBytesDelta,
			Elements: oldPIPsUsage.Elements + deltaElem,
		}
		beforeTenant, afterTenant, afterTotal := computeUsageDelta(otherUsage, oldPIPsUsage, newPIPsUsage, beforeTotal)
		beforeTotalCheck, afterTotalCheck := applyObligationsDrift(beforeTotal, afterTotal, oblDrift)
		refused = append(refused, validate.CheckLimits(beforeTenant, afterTenant, beforeTotalCheck, afterTotalCheck, s.limits, false)...)

		if anyPIPExceeded {
			if s.onAssignPIPExceeded != nil {
				s.onAssignPIPExceeded()
			}
			v3Errs, err := checkBoundedMergedV3PIPs(ctx, tx, tenant, res.AfterTenantV3Bytes, res.AfterTenantV3Count, s.limits)
			if err != nil {
				return err
			}
			refused = append(refused, v3Errs...)
			hasLimitErr := false
			for _, e := range refused {
				if e.Code == model.LimitExceeded {
					hasLimitErr = true
					break
				}
			}
			if !hasLimitErr {
				refused = append(refused, model.Error{
					Code:   model.LimitExceeded,
					Record: -1,
					Text:   fmt.Sprintf("tenant stored size would exceed the limit of %d bytes", s.limits.MaxTenantBytes),
				})
			}
			return &refusal{refused}
		}

		afterPIPRows := make([]tenantPIPInput, 0, len(allPIPRows)+1)
		for _, r := range allPIPRows {
			if doc, mod := changedByName[r.name]; mod {
				afterPIPRows = append(afterPIPRows, tenantPIPInput{name: r.name, domain: r.domain, raw: doc})
			} else {
				afterPIPRows = append(afterPIPRows, tenantPIPInput{name: r.name, domain: r.domain, raw: r.canonical})
			}
		}
		if res.CreatedSubjectPerms {
			afterPIPRows = append(afterPIPRows, tenantPIPInput{
				name: "subject.permissions",
				raw:  changedByName["subject.permissions"],
			})
		}
		beforeCol, afterCol, afterTenantCol, err := planTenantPIPsV3Size(ctx, tx, tenant, afterPIPRows, true)
		if err != nil {
			return err
		}
		refused = append(refused, validate.CheckCollectionLimit(
			collectionPIPs,
			v3ResponseBytes(collectionPIPs, beforeCol.itemBytes, beforeCol.itemCount),
			v3ResponseBytes(collectionPIPs, afterCol.itemBytes, afterCol.itemCount),
			s.limits,
			false,
		)...)
		if len(refused) > 0 {
			return &refusal{refused}
		}

		// Step 9 & 10: persist updates and update counters.
		for i := range res.Changed {
			p := &res.Changed[i]
			if _, existed := rawByName[p.Name]; existed {
				if _, err := tx.ExecContext(ctx,
					`UPDATE pips SET document = $3::jsonb WHERE tenant = $1 AND name = $2`,
					tenant, p.Name, string(changedDocs[i]),
				); err != nil {
					return fmt.Errorf("updating the PIP declaration %q: %w", p.Name, err)
				}
			} else {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO pips (tenant, name, domain, document) VALUES ($1, $2, NULL, $3::jsonb)`,
					tenant, p.Name, string(changedDocs[i]),
				); err != nil {
					return fmt.Errorf("inserting the PIP declaration %q: %w", p.Name, err)
				}
			}
		}
		return updatePIPState(ctx, tx, tenant, afterTotal, afterTenantCol, afterCol)
	})
}

func checkBoundedMergedV3PIPs(
	ctx context.Context,
	tx *sql.Tx,
	tenant string,
	afterTenantV3Bytes, afterTenantV3Count int64,
	limits validate.Limits,
) ([]model.Error, error) {
	beforeCol, err := readCollectionSize(ctx, tx, collectionFormV3PIPs)
	if err != nil {
		return nil, err
	}
	beforeTenantCol, err := readTenantCollectionSize(ctx, tx, tenant, collectionFormV3PIPs)
	if err != nil {
		return nil, err
	}
	afterCol := collectionSize{
		itemBytes: beforeCol.itemBytes + (afterTenantV3Bytes - beforeTenantCol.itemBytes),
		itemCount: beforeCol.itemCount + (afterTenantV3Count - beforeTenantCol.itemCount),
	}
	return validate.CheckCollectionLimit(
		collectionPIPs,
		v3ResponseBytes(collectionPIPs, beforeCol.itemBytes, beforeCol.itemCount),
		v3ResponseBytes(collectionPIPs, afterCol.itemBytes, afterCol.itemCount),
		limits,
		false,
	), nil
}
