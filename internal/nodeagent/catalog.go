package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/worker"
	"maps"
	"reflect"
	"slices"
	"sort"
	"time"
)

func (a *Agent) describe(ctx context.Context, prove bool) response {
	if !prove {
		return a.routineInfo(ctx)
	}
	p := a.engine.Config()
	var ad worker.ResourceAdmission
	haveAd := false
	diskInodes := a.resources.SandboxHostInodeDemand()
	profileAccepting := a.anyReadyTemplateFits(func(vcpus, memoryMB, diskSizeMB int) bool {
		var diskBytes int64
		if a.resources.DiskQuotaEnabled() {
			diskBytes = worker.SandboxDiskDemand(diskSizeMB)
		}
		cur := a.resources.AdmissionWithDisk(a.resources.StartupCPUDemand(vcpus), int64(memoryMB)<<20, diskBytes, diskInodes)
		if !haveAd {
			ad, haveAd = cur, true
		}
		return cur.Accepting
	}, p.CPUCount, p.MemoryMB, p.DiskSizeMB)
	if !haveAd {
		var diskBytes int64
		if a.resources.DiskQuotaEnabled() {
			diskBytes = worker.SandboxDiskDemand(p.DiskSizeMB)
		}
		ad = a.resources.AdmissionWithDisk(a.resources.StartupCPUDemand(p.CPUCount), int64(p.MemoryMB)<<20, diskBytes, diskInodes)
	}
	a.mu.Lock()
	policy := a.policy
	maxInstances, demotionSource := a.maxInstancesLocked(), a.tieredDemotionSourceLocked()
	admissionReason := a.effectiveAdmissionFenceLocked()
	activeInstances := a.instanceCount
	accepting := a.placementSlotsLocked() > 0
	relocatable := a.relocatableVolumesEnabled()
	a.mu.Unlock()
	pool := ad.MemoryPoolBytes
	if pool < 0 {
		pool = 0
	}
	h := core.NodeHeartbeat{ID: a.cfg.ID, Incarnation: a.Incarnation(), TemplateID: a.cfg.TemplateID, CPUCount: p.CPUCount, MemoryMB: p.MemoryMB, DiskSizeMB: p.DiskSizeMB, Accepting: profileAccepting && accepting, CPUCapacityMilli: ad.CapacityCPU, MemoryPoolBytes: uint64(pool), ActiveInstances: activeInstances}
	info := NodeInfo{Owner: a.owner(1), Heartbeat: h, RouteTag: a.routeTag, PoolIdentity: a.resources.Identity(), NativeHomeIdentity: a.nativeHomeIdentity, PortMin: a.cfg.PortMin, PortMax: a.cfg.PortMax, MaxInstances: maxInstances, MaxSnapshots: policy.MaxSnapshots, PolicyVersion: policy.Version, Diagnostics: true, DynamicPlaceholderSubstitutions: true}
	if info.MaxInstances != policy.MaxInstances {
		info.PolicyMaxInstances = policy.MaxInstances
	}
	info.SupportsRelocatableVolumes = relocatable
	info.AdmissionReasonCode = admissionReason
	info.Conditions = a.observeNodeConditions(ctx, a.resources.ObserveCapacity(ctx), admissionReason)
	catalog := a.templateCatalog()
	if a.hasCatalog {
		info.TemplateCatalog = catalog
	}
	for _, template := range catalog {
		if template.Ready {
			h.ReadyTemplates = append(h.ReadyTemplates, template.TemplateID)
		}
	}
	info.Heartbeat = h
	info.HTTPPorts = append([]int(nil), a.cfg.HTTPPorts...)
	info.DynamicHTTPPorts = a.directPeer != nil
	info.HTTPPortPolicy = policy.HTTPPortPolicy.clone()
	info.TieredDemotionSource = demotionSource
	info.SharedFSExports = maps.Clone(a.sharedFSExports)
	retained, err := a.describeResponsibility()
	if err != nil {
		return pending()
	}
	if retained {
		return response{Info: &info}
	}
	currentHome, homeErr := homeIdentity(a.cfg.Worker.Home)
	if homeErr != nil || currentHome == "" || currentHome != a.nativeHomeIdentity {
		return pending()
	}
	// RunningIDs can synchronously publish custody loss. Let it reach the
	// journal without mu, then recheck authority before declaring quiescence.
	ids, err := a.engine.RunningIDs(ctx)
	if err != nil {
		return pending()
	}
	if proof, ok := a.engine.(interface {
		SnapshotRefs(context.Context) ([]string, error)
	}); ok && len(ids) == 0 {
		refs, err := proof.SnapshotRefs(ctx)
		if err != nil {
			return pending()
		}
		if len(refs) == 0 {
			retained, err := a.describeResponsibility()
			if err != nil {
				return pending()
			}
			info.Quiescent = !retained
		}
	}
	return response{Info: &info}
}

func (a *Agent) describeResponsibility() (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.active) != 0 || len(a.custodyUnknown) != 0 {
		return true, nil
	}
	retained, err := a.hasAuthorityResponsibility()
	if retained || err != nil {
		return retained, err
	}
	return a.resources.HasResponsibility()
}
func (a *Agent) readLocked(ctx context.Context, q command) response {
	switch q.Operation {
	case "instance":
		i, p, payload, e := a.journal.instanceWithPayload(ctx, q.ID)
		if start := a.starts.byID[q.ID]; q.WaitReady && start != nil && e == nil && startupWaitPhase(p) {
			problem := a.waitStartup(ctx, start)
			a.mu.Lock()
			if a.closed || !recheckStartup(problem) {
				return refused("startup_wait_unavailable")
			}
			i, p, payload, e = a.journal.instanceWithPayload(ctx, q.ID)
			if problem != nil && startupWaitPhase(p) {
				if problem == errDataStreamExpired {
					return refused("expired")
				}
				return refused("startup_wait_unavailable")
			}
		}
		if errors.Is(e, sql.ErrNoRows) || p == "cancelled" {
			return refused("not_found")
		}
		if e != nil {
			return pending()
		}
		if p == "removed" {
			if i.State == "queued" {
				return a.asyncFailureLocked(ctx, i)
			}
			return a.terminalFailureLocked(ctx, i, payload)
		}
		if i.State == "queued" && !a.custodyUnknown[q.ID] && !a.egressIntegrityFencedLocked(q.ID) {
			// The admission payload is provisional until the ready publication.
			// The binding phase, not the original response, tracks the handoff.
			if (p == "queued" || p == "starting") && a.starts.byID[q.ID] != nil {
				i.State = p
				d := instanceWire(i)
				return response{Instance: &d}
			}
			if p == "cancelling" || p == "removing" {
				return a.asyncFailureLocked(ctx, i)
			}
		}

		now := a.wallTime()
		if !i.ExpiresAt.IsZero() && a.instanceExpiredAt(i, now) {
			out := refused("expired")
			if p == "ready" && i.AutoPause {
				// The controller can authenticate a traffic waiter before the
				// reaper admits suspension. This is never an active lease.
				i.State = "unknown"
				d := instanceWire(i)
				out.Instance = &d
			}
			return out
		}
		if a.custodyUnknown[q.ID] {
			return custodyUnknownResponse(i)
		}
		if !stableSuspensionPhase(p) || a.egressIntegrityFencedLocked(i.ID) {
			i.State = "unknown"
			if p == "rewind-pending" && !a.egressIntegrityFencedLocked(i.ID) {
				i.State = p
			}
			out := pending()
			d := a.descriptorInstanceAt(ctx, i, now)
			out.Instance = &d
			return out
		}
		if i.ExpiresAt.IsZero() {
			return pending()
		}
		i.State = p
		if p == "ready" {
			i.State = "running"
		}
		d := a.descriptorInstanceAt(ctx, i, now)
		return response{Instance: &d}
	case "snapshot":
		s, p, e := a.journal.snapshotContext(ctx, q.ID)
		if errors.Is(e, sql.ErrNoRows) || p == "removed" || p == "cancelled" || p == suspensionBackingPhase {
			return refused("not_found")
		}
		if e != nil || p != "ready" {
			return pending()
		}
		s.State = "ready"
		d := snapshotWire(s)
		return response{Snapshot: &d}
	}
	req := CatalogRequest{}
	if q.Catalog != nil {
		req = *q.Catalog
	}
	if req.Limit == 0 {
		req.Limit = 100
	}
	if req.Limit < 1 || req.Limit > 1000 || len(req.Cursor) > 101 {
		return refused("invalid_request")
	}
	kind := "instance"
	if q.Operation == "snapshots" {
		kind = "snapshot"
	}
	now := a.wallTime()
	out := response{Complete: true}
	bytesUsed := 0
	count := 0
	if kind == "snapshot" {
		rows, e := a.journal.db.QueryContext(ctx, "SELECT id,payload,phase FROM bindings WHERE kind=? AND id>? AND phase!='runtime-backing' AND (phase IN ('ready','paused','hibernated','remote-hibernated') OR (kind='snapshot' AND phase NOT IN ('removed','cancelled') AND (EXISTS(SELECT 1 FROM checkpoint_imports WHERE checkpoint_imports.id=bindings.id) OR EXISTS(SELECT 1 FROM authority WHERE key GLOB 'suspension:*' AND json_extract(CAST(value AS TEXT),'$.snapshotID')=bindings.id)))) AND (kind='snapshot' OR id IN (SELECT id FROM deadlines WHERE expires>?) OR EXISTS(SELECT 1 FROM operations o WHERE o.sid=bindings.id AND o.key GLOB 'lifetimeSet:*')) ORDER BY id LIMIT ?", kind, req.Cursor, now.UnixNano(), req.Limit+1)
		if e != nil {
			return pending()
		}
		defer rows.Close()
		for rows.Next() {
			var id, p string
			var raw []byte
			if rows.Scan(&id, &raw, &p) != nil {
				return pending()
			}
			if count >= req.Limit || bytesUsed+len(raw) > 1<<20 {
				out.NextCursor = req.Cursor
				out.Complete = false
				if count == 0 {
					return refused("catalog_record_too_large")
				}
				break
			}
			req.Cursor = id
			count++
			bytesUsed += len(raw)
			var dto snapshotDTO
			if json.Unmarshal(raw, &dto) != nil {
				return pending()
			}
			dto.AccessToken = ""
			dto.State = p
			out.Snapshots = append(out.Snapshots, dto)
		}
		if rows.Err() != nil {
			return pending()
		}
		return out
	}

	if req.Drain {
		return a.drainInventoryLocked(ctx, req)
	}
	if req.IncludeFailed {
		return a.catalogIncludingFailed(ctx, req, now, out)
	}
	entries, err := a.journal.cachedCatalogInstances(ctx)
	if err != nil {
		return pending()
	}
	nowNano := now.UnixNano()
	for n := range entries {
		entry := &entries[n]
		if entry.phase == "ready" && entry.deadline.Valid && entry.deadline.Int64 > nowNano && !a.custodyUnknown[entry.id] {
			out.Running++
		}
	}
	start := sort.Search(len(entries), func(i int) bool { return entries[i].id > req.Cursor })
	entries = entries[start:]
	page := make([]catalogItem, 0, min(len(entries), req.Limit))
	var lifetimes map[string]bool
	for n := range entries {
		entry := &entries[n]
		if !entry.deadline.Valid || entry.deadline.Int64 <= nowNano {
			if lifetimes == nil {
				lifetimes, err = a.journal.cachedCatalogLifetimes(ctx)
				if err != nil {
					return pending()
				}
			}
			if !lifetimes[entry.id] {
				continue
			}
		}
		if len(page) >= req.Limit || bytesUsed+entry.payloadLen > 1<<20 {
			out.NextCursor = req.Cursor
			out.Complete = false
			if len(page) == 0 {
				return refused("catalog_record_too_large")
			}
			break
		}
		req.Cursor = entry.id
		bytesUsed += entry.payloadLen
		page = append(page, catalogItem{catalogInstance: entry})
	}
	if err := a.journal.loadCatalogBindings(ctx, page); err != nil {
		return pending()
	}
	return a.projectCatalogPage(ctx, page, now, out)
}

// Keep the hot active-only index unchanged. For opt-in reads SQLite merges
// the two sets in binding key order on one snapshot. Filter stale evidence
// before charging the page or advancing the cursor.
func (a *Agent) catalogIncludingFailed(ctx context.Context, req CatalogRequest, now time.Time, out response) response {
	tx, err := a.journal.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return pending()
	}
	defer tx.Rollback()
	// Finalization commits without mu. Count the entire live set on this
	// snapshot, not the cached index and not just the requested page.
	out.Running, err = a.catalogRunningLocked(ctx, tx, now.UnixNano())
	if err != nil {
		return pending()
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT b.id,b.phase,b.payload,CASE WHEN length(f.value)<=? THEN f.value END,
			CASE WHEN b.phase='removed' AND json_extract(CAST(b.payload AS TEXT),'$.state')='queued'
				THEN (SELECT json_extract(CAST(o.result AS TEXT),'$.code') FROM operations o
					WHERE o.sid=b.id AND (o.key GLOB 'create:*' OR o.key GLOB 'restore:*')) END
		FROM bindings b LEFT JOIN deadlines d ON d.id=b.id
		LEFT JOIN authority f ON b.phase='removed' AND f.key=?||b.id
		WHERE b.id>? AND ((`+catalogInstanceFilter+` AND (d.expires>? OR EXISTS
			(SELECT 1 FROM operations o WHERE o.sid=b.id AND o.key GLOB 'lifetimeSet:*')))
			OR (b.kind='instance' AND b.phase='removed' AND
				(f.key IS NOT NULL OR json_extract(CAST(b.payload AS TEXT),'$.state')='queued')))
		ORDER BY b.id`, exitSummaryBytes, terminalFailureKey, req.Cursor, now.UnixNano())
	if err != nil {
		return pending()
	}
	defer rows.Close()
	var page []catalogItem
	bytesUsed := 0
	for rows.Next() {
		var entry catalogInstance
		var b catalogBinding
		var failure sql.RawBytes
		var startup sql.NullString
		if rows.Scan(&entry.id, &entry.phase, &b.raw, &failure, &startup) != nil || json.Unmarshal(b.raw, &b.dto) != nil {
			return pending()
		}
		size := len(b.raw)
		if entry.phase == "removed" {
			if b.dto.State == "queued" {
				b.dto.ErrorCode = publicAsyncFailure(startup.String)
				if b.dto.ErrorCode == "" {
					continue
				}
				size += len(b.dto.ErrorCode)
			} else {
				rec := decodeTerminalFailure(failure, digestPayload(b.raw))
				if rec == nil {
					continue
				}
				b.dto.ErrorCode, b.dto.Exit = rec.ErrorCode, rec.Exit
				size += len(failure)
			}
		} else if !now.Before(b.dto.ExpiresAt) {
			continue
		}
		if len(page) == req.Limit || bytesUsed+size > 1<<20 {
			if len(page) == 0 {
				return refused("catalog_record_too_large")
			}
			out.NextCursor, out.Complete = req.Cursor, false
			break
		}
		req.Cursor = entry.id
		bytesUsed += size
		page = append(page, catalogItem{catalogInstance: &entry, binding: &b})
	}
	// Release the reader before observation proofs can need another connection.
	if errors.Join(rows.Err(), rows.Close()) != nil || tx.Commit() != nil {
		return pending()
	}
	return a.projectCatalogPage(ctx, page, now, out)
}

func (a *Agent) catalogRunningLocked(ctx context.Context, tx *sql.Tx, nowNano int64) (int, error) {
	const live = ` FROM bindings b JOIN deadlines d ON d.id=b.id
		WHERE b.kind='instance' AND b.phase='ready' AND d.expires>?`
	var count int
	if len(a.custodyUnknown) == 0 {
		err := tx.QueryRowContext(ctx, "SELECT count(*)"+live, nowNano).Scan(&count)
		return count, err
	}
	// A native custody fence can precede its durable projection.
	rows, err := tx.QueryContext(ctx, "SELECT b.id"+live, nowNano)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var id sql.RawBytes
	for rows.Next() {
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		if !a.custodyUnknown[string(id)] {
			count++
		}
	}
	return count, rows.Err()
}

func (a *Agent) projectCatalogPage(ctx context.Context, page []catalogItem, now time.Time, out response) response {
	out.Instances = make([]instanceDTO, 0, len(page))
	for _, entry := range page {
		if ctx.Err() != nil {
			return refused("request_cancelled")
		}
		binding := entry.binding
		if entry.phase == "removed" {
			// This page owns the decoded failure; it never enters a binding cache.
			dto := binding.dto
			dto.State, dto.AccessToken, dto.EnvVars = "failed", "", nil
			dto.EnvdObservation = core.EnvdObservation{}
			out.Instances = append(out.Instances, dto)
			continue
		}
		i := binding.dto.core()
		if a.instanceExpiredAt(i, now) {
			continue
		}
		i.State = entry.phase
		if a.custodyUnknown[i.ID] || a.egressIntegrityFencedLocked(i.ID) {
			i.State = "unknown"
		} else if entry.phase == "ready" {
			i.State = "running"
		}
		dto := instanceWire(i)
		// Prove the projection against the original, unredacted binding.
		if !dto.EnvdObservation.IsZero() && !a.applicableObservationFromBindingAt(ctx, dto, binding.dto, binding.raw, entry.phase, now) {
			dto.EnvdObservation = core.EnvdObservation{}
		}
		// core() already detached Ports. Drop private fields rather than
		// copying them, and detach all other mutable data before delivery.
		dto.EnvVars = nil
		dto.AccessToken = ""
		dto.Metadata = maps.Clone(dto.Metadata)
		detachCatalogEgress(&dto.Egress)
		if dto.QoS != nil {
			dto.QoS = new(dto.QoS.Clone())
		}
		out.Instances = append(out.Instances, dto)
	}
	return out
}

// A drain accounts for physical custody, not just listable, unexpired leases.
// Wait for pre-cordon reservations that have not reached SQLite yet.
func (a *Agent) drainInventoryLocked(ctx context.Context, req CatalogRequest) response {
	for id := range a.journal.admittingIDs {
		if code := a.waitAdmissionLocked(ctx, command{ID: id}); code != "" {
			return refused(code)
		}
	}
	rows, err := a.journal.reader().QueryContext(ctx, `SELECT id, phase, json_extract(CAST(payload AS TEXT), '$.owner')
		FROM bindings WHERE kind='instance' AND phase NOT IN ('removed','cancelled') AND id>? ORDER BY id LIMIT ?`, req.Cursor, req.Limit+1)
	if err != nil {
		return pending()
	}
	defer rows.Close()
	out := response{Complete: true}
	for rows.Next() {
		if len(out.Instances) == req.Limit {
			out.NextCursor, out.Complete = out.Instances[req.Limit-1].ID, false
			break
		}
		var i instanceDTO
		var owner []byte
		if rows.Scan(&i.ID, &i.State, &owner) != nil || json.Unmarshal(owner, &i.Owner) != nil {
			return pending()
		}
		if a.custodyUnknown[i.ID] || a.egressIntegrityFencedLocked(i.ID) {
			i.State = "unknown"
		} else if i.State == "ready" {
			i.State = "running"
		}
		out.Instances = append(out.Instances, i)
	}
	if rows.Err() != nil {
		return pending()
	}
	return out
}

func detachCatalogEgress(c *egress.Captured) {
	rules := func(in []egress.Rule) []egress.Rule {
		out := slices.Clone(in)
		for n := range out {
			out[n].Ports = slices.Clone(out[n].Ports)
		}
		return out
	}
	domains := func(in []egress.DomainRule) []egress.DomainRule {
		out := slices.Clone(in)
		for n := range out {
			out[n].Ports = slices.Clone(out[n].Ports)
		}
		return out
	}
	r := &c.Request
	if r.Internet != nil {
		r.Internet = new(*r.Internet)
	}
	if r.Native != nil {
		r.Native = new(*r.Native)
		r.Native.Rules = rules(r.Native.Rules)
		r.Native.Domains = domains(r.Native.Domains)
		r.Native.CredentialRoutes = slices.Clone(r.Native.CredentialRoutes)
	}
	r.AllowOut = slices.Clone(r.AllowOut)
	r.DenyOut = slices.Clone(r.DenyOut)
	r.AllowDomains = slices.Clone(r.AllowDomains)
	r.DenyDomains = slices.Clone(r.DenyDomains)
	r.CredentialRoutes = slices.Clone(r.CredentialRoutes)
	r.Infrastructure = rules(r.Infrastructure)
	c.Effective = rules(c.Effective)
	c.Domains = domains(c.Domains)
	c.DomainDeny = slices.Clone(c.DomainDeny)
	c.DomainProtectedAllow = rules(c.DomainProtectedAllow)
	c.CredentialRoutes = slices.Clone(c.CredentialRoutes)
	c.CredentialRouteGrants = slices.Clone(c.CredentialRouteGrants)
	c.BrokerHosts = slices.Clone(c.BrokerHosts)
	c.DNS = rules(c.DNS)
	c.Infrastructure = rules(c.Infrastructure)
	c.ProtectedAllow = rules(c.ProtectedAllow)
}

func (a *Agent) policyLocked(ctx context.Context, p *NodePolicy) response {
	if p == nil || p.Version == 0 || p.MaxInstances < 1 || p.MaxSnapshots < 1 {
		return refused("invalid_policy")
	}
	if p.Version < a.policy.Version {
		return refused("policy_version_conflict")
	}
	next := *p
	if p.HTTPPortPolicy == nil {
		next.HTTPPortPolicy = a.policy.HTTPPortPolicy
	} else {
		if a.directPeer == nil || p.HTTPPortPolicy.Validate() != nil {
			return refused("invalid_policy")
		}
		next.HTTPPortPolicy = p.HTTPPortPolicy.clone()
	}
	switch {
	case p.ClearTieredDemotion && p.TieredDemotion != nil:
		return refused("invalid_policy")
	case p.ClearTieredDemotion:
		next.ClearTieredDemotion = false
	case p.TieredDemotion != nil:
		next.TieredDemotion = new(*p.TieredDemotion)
	default:
		next.TieredDemotion = a.policy.TieredDemotion
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return refused("invalid_policy")
	}
	if p.Version == a.policy.Version {
		current, _ := json.Marshal(a.policy)
		if bytes.Equal(raw, current) {
			return a.reconcilePublishedPortsLocked(ctx)
		}
		return refused("policy_version_conflict")
	}
	if next.TieredDemotion != nil && next.TieredDemotion.Validate() != nil {
		return refused("invalid_policy")
	}
	var replacement *TieredDemoter
	replaceDemoter := !reflect.DeepEqual(a.effectiveTieredDemotion(a.policy), a.effectiveTieredDemotion(next))
	if replaceDemoter {
		replacement, err = a.newDemoter(a.effectiveTieredDemotion(next))
		if err != nil {
			return refused("invalid_policy")
		}
	}
	oldPorts, newPorts := a.policy.HTTPPortPolicy, next.HTTPPortPolicy
	_, native := a.directPeer.(publishedPortEngine)
	changed := newPorts != nil && (oldPorts == nil || oldPorts.Mode != newPorts.Mode ||
		!slices.Equal(oldPorts.Ports, newPorts.Ports) || !slices.Equal(oldPorts.Ranges, newPorts.Ranges))
	tx, err := a.journal.db.Begin()
	if err != nil {
		return pending()
	}
	defer tx.Rollback()
	if _, err := tx.Exec("INSERT INTO authority VALUES('policy',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", raw); err != nil {
		return pending()
	}
	if native && changed {
		// A queued or unsettled binding can return to service after this
		// commit. Hibernated bindings have no slot and take the current
		// policy when they next start a namespace.
		if _, err := tx.Exec(`INSERT OR IGNORE INTO authority(key,value)
			SELECT 'publishTCP:' || id, '' FROM bindings WHERE kind='instance'
			AND phase NOT IN ('removed','cancelled','hibernated','remote-hibernated')`); err != nil {
			return pending()
		}
	}
	if tx.Commit() != nil {
		return pending()
	}
	a.policy = next
	if p.HTTPPortPolicy != nil {
		a.revokeDisallowedPortsLocked()
	}
	if replaceDemoter {
		a.replaceRuntimeDemoterLocked(replacement)
	}
	a.cacheInfoEnvelope()
	return a.reconcilePublishedPortsLocked(ctx)
}
func (a *Agent) validInstanceMetadata(i core.Instance) bool {
	tpl, ready := a.templateInfo(i.TemplateID)
	return ready && tpl.Ready && a.validInstanceForTemplate(i, tpl)
}

func (a *Agent) validInstanceForTemplate(i core.Instance, tpl TemplateInfo) bool {
	if !i.EnvdObservation.IsZero() && (!i.EnvdObservation.Valid() || i.EnvdObservation.Origin.SandboxID != i.ID) {
		return false
	}
	_, ok := a.selectedStorage(i.StorageMode, i.StorageBindingID)
	return ok && identifier.MatchString(i.ID) && i.Owner.NodeID == a.cfg.ID && i.Owner.Incarnation == a.Incarnation() && i.Owner.Generation > 0 && len(i.AccessToken) >= 32 && len(i.AccessToken) <= 512 && i.CPUCount == tpl.Profile.CPUCount && i.MemoryMB == tpl.Profile.MemoryMB && i.DiskSizeMB == tpl.Profile.DiskSizeMB
}
func (a *Agent) validInstance(i core.Instance) bool {
	return a.validInstanceMetadata(i) && a.validAllocatedPorts(i.Ports)
}
